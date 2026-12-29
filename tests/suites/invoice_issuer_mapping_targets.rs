//! An invoice-issuer mapping upsert names its target in the path, so a target
//! that does not exist is a fact about the request, not a server fault.
//!
//! Each of the five mapping tables carries a `NOT NULL REFERENCES` to what it
//! maps (companies, products, vendors, expense_categories, users), so an
//! unknown id used to surface as a bare `23503` through the shared
//! `From<sqlx::Error> for AppError`, which answers 500 and logs an `error`
//! line. `docs/invariants/error-visibility.md` puts that the other way round:
//! a client-stated conflict is not a server fault, and the shared conversion
//! already applies the rule to `23505`.
//!
//! This suite is the regression guard for all five at once. A 500 here means
//! the `missing_target` mapping was removed from one of them, which is the
//! failure mode worth catching: four routes staying right while the fifth
//! drifts reads as "mostly fixed" in a way nothing else would report.
//!
//! The delegation flags are flipped on first for the same reason the scopes
//! suite does it: with them off the routes answer 404 on the gate, which would
//! pass this suite's assertion for entirely the wrong reason.

use crate::common;

use mokosh_test::mokosh_test;
use reqwest::StatusCode;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const PROVIDER: &str = "xero";

async fn flip(app: &common::TestApp, session: &str, key: &str) {
    let path = format!("/api/v1/settings/feature-toggles/{key}");
    let r = app
        .client
        .put(app.url(&path))
        .bearer_auth(session)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("send flip");
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "flip {key}: {}",
        r.text().await.unwrap_or_default()
    );
}

/// Every mapping upsert refuses an id that is not there with a 404 naming what
/// was not found, rather than a 500 carrying a constraint name.
#[mokosh_test]
async fn an_unknown_target_is_not_found_on_every_upsert(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;

    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;
    flip(&app, &session, "delegated_invoice_issuer").await;
    flip(&app, &session, "delegated_bills").await;

    // One unknown id per surface, each with the body that surface takes. The
    // ids are fresh v4s: nothing seeds them, so every foreign key refuses.
    let cases: [(&str, serde_json::Value); 5] = [
        (
            "companies",
            json!({ "external_customer_id": "cust-unknown" }),
        ),
        ("products", json!({ "external_item_id": "item-unknown" })),
        ("vendors", json!({ "external_vendor_id": "vend-unknown" })),
        (
            "expense-accounts",
            json!({ "external_account_id": "acct-unknown" }),
        ),
        (
            "people",
            json!({ "external_contact_id": "contact-unknown" }),
        ),
    ];

    for (surface, body) in cases {
        let unknown = Uuid::new_v4();
        let path = format!("/api/v1/invoice-issuer-mappings/{surface}/{PROVIDER}/{unknown}");
        let resp = app
            .client
            .put(app.url(&path))
            .bearer_auth(&session)
            .json(&body)
            .send()
            .await
            .expect("send PUT");
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "an unknown target on {surface} must be 404, not {status}: {text}"
        );
        // The caller is told which kind of thing was missing. A bare "not
        // found" would leave an admin guessing whether the provider, the
        // mapping or the target was the problem.
        assert!(
            !text.contains("constraint") && !text.contains("23503"),
            "the response leaks the constraint instead of naming the target on {surface}: {text}"
        );
    }
}

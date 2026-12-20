//! A personal API key's scopes bound what it can do on the invoice-issuer
//! mapping routes, the same way `invoice_issuer_connect_scopes.rs` pins the
//! connect surface.
//!
//! The five list routes are the read half (`invoices:read`); the five
//! upsert routes are the write half (`invoices:write`). Both the invoice
//! and bill delegation flags are flipped on through the admin HTTP
//! endpoint, which swaps the live snapshot so the mapping routes do not
//! answer 404 on the gate.

use crate::common;

use mokosh_test::mokosh_test;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const PROVIDER: &str = "xero";

async fn create_key(app: &common::TestApp, session: &str, scopes: &[&str]) -> String {
    let resp = app
        .client
        .post(app.url("/api/v1/auth/me/api-keys"))
        .bearer_auth(session)
        .json(&json!({ "name": "scoped", "scopes": scopes }))
        .send()
        .await
        .expect("send create api key");
    assert_eq!(resp.status(), StatusCode::OK, "create api key");
    let body: Value = resp.json().await.expect("create api key JSON");
    body["key"]
        .as_str()
        .expect("create returns the key")
        .to_string()
}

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

async fn turn_delegation_on(app: &common::TestApp, session: &str) {
    flip(app, session, "delegated_invoice_issuer").await;
    flip(app, session, "delegated_bills").await;
}

async fn status_get(app: &common::TestApp, bearer: &str, path: &str) -> StatusCode {
    app.client
        .get(app.url(path))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("send GET")
        .status()
}

async fn status_put(app: &common::TestApp, bearer: &str, path: &str, body: Value) -> StatusCode {
    app.client
        .put(app.url(path))
        .bearer_auth(bearer)
        .json(&body)
        .send()
        .await
        .expect("send PUT")
        .status()
}

/// The acceptance case: a key scoped to only `invoices:read` is refused on
/// every upsert route, and no mapping row is written.
#[mokosh_test]
async fn a_read_scoped_key_cannot_upsert_any_mapping(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let tenant_id: Uuid = sqlx::query_scalar("SELECT tenant_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .expect("the seeded admin's tenant");

    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;
    turn_delegation_on(&app, &session).await;
    let reader = create_key(&app, &session, &["invoices:read"]).await;

    let company_id = Uuid::new_v4();
    let product_id = Uuid::new_v4();
    let vendor_id = Uuid::new_v4();
    let category_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();

    assert_eq!(
        status_put(
            &app,
            &reader,
            &format!("/api/v1/invoice-issuer-mappings/companies/{PROVIDER}/{company_id}"),
            json!({ "external_customer_id": "cust-1" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_put(
            &app,
            &reader,
            &format!("/api/v1/invoice-issuer-mappings/products/{PROVIDER}/{product_id}"),
            json!({ "external_item_id": "item-1" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_put(
            &app,
            &reader,
            &format!("/api/v1/invoice-issuer-mappings/vendors/{PROVIDER}/{vendor_id}"),
            json!({ "external_vendor_id": "vend-1" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_put(
            &app,
            &reader,
            &format!("/api/v1/invoice-issuer-mappings/expense-accounts/{PROVIDER}/{category_id}"),
            json!({ "external_account_id": "acct-1" })
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_put(
            &app,
            &reader,
            &format!("/api/v1/invoice-issuer-mappings/people/{PROVIDER}/{user_id}"),
            json!({ "external_contact_id": "contact-1" })
        )
        .await,
        StatusCode::FORBIDDEN
    );

    let (companies, products, vendors, accounts, people): (i64, i64, i64, i64, i64) = (
        sqlx::query_scalar(
            "SELECT count(*) FROM invoice_issuer_company_mappings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("count companies"),
        sqlx::query_scalar(
            "SELECT count(*) FROM invoice_issuer_product_mappings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("count products"),
        sqlx::query_scalar(
            "SELECT count(*) FROM invoice_issuer_vendor_mappings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("count vendors"),
        sqlx::query_scalar(
            "SELECT count(*) FROM invoice_issuer_expense_account_mappings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("count accounts"),
        sqlx::query_scalar(
            "SELECT count(*) FROM invoice_issuer_user_mappings WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .expect("count people"),
    );
    assert_eq!(
        (companies, products, vendors, accounts, people),
        (0, 0, 0, 0, 0),
        "a refused upsert must not have written any mapping row"
    );
}

/// The read half: a key with `invoices:read` passes every list route, and a
/// key with no `invoices:read` is refused by all five.
#[mokosh_test]
async fn a_read_scope_covers_every_list_route(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;

    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;
    turn_delegation_on(&app, &session).await;
    let reader = create_key(&app, &session, &["invoices:read"]).await;
    let unrelated = create_key(&app, &session, &["tickets:read"]).await;

    for path in [
        "/api/v1/invoice-issuer-mappings/companies",
        "/api/v1/invoice-issuer-mappings/products",
        "/api/v1/invoice-issuer-mappings/vendors",
        "/api/v1/invoice-issuer-mappings/expense-accounts",
        "/api/v1/invoice-issuer-mappings/people",
    ] {
        assert_eq!(
            status_get(&app, &reader, path).await,
            StatusCode::OK,
            "invoices:read must clear the scope gate on {path}"
        );
        assert_eq!(
            status_get(&app, &unrelated, path).await,
            StatusCode::FORBIDDEN,
            "no matching scope must 403 on {path}"
        );
    }
}

/// A session-authenticated admin carries no API-key scope limit, so `.require`
/// is a no-op for it: the list routes answer 200, the upsert routes write.
#[mokosh_test]
async fn a_session_caller_is_unaffected_on_every_route(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;

    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;
    turn_delegation_on(&app, &session).await;

    for path in [
        "/api/v1/invoice-issuer-mappings/companies",
        "/api/v1/invoice-issuer-mappings/products",
        "/api/v1/invoice-issuer-mappings/vendors",
        "/api/v1/invoice-issuer-mappings/expense-accounts",
        "/api/v1/invoice-issuer-mappings/people",
    ] {
        assert_eq!(
            status_get(&app, &session, path).await,
            StatusCode::OK,
            "a session caller must clear every list route: {path}"
        );
    }

    // `invoice_issuer_company_mappings.company_id` is NOT NULL REFERENCES
    // companies(id) (migration 282), so the write needs a company that
    // exists. The scope-refused cases above never reach the database, which
    // is why they can pass a bare `Uuid::new_v4()`.
    let company_id = common::seed_company(&pool).await;
    assert_eq!(
        status_put(
            &app,
            &session,
            &format!("/api/v1/invoice-issuer-mappings/companies/{PROVIDER}/{company_id}"),
            json!({ "external_customer_id": "cust-session" })
        )
        .await,
        StatusCode::OK,
        "a session caller must clear the upsert scope gate"
    );
}

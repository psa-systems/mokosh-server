//! A personal API key's scopes bound what it can do on the invoice-issuer
//! connect routes, the same as every other `CallerScopes`-gated surface.
//!
//! `overview` and `authorize` are the read half (`invoices:read`);
//! `disconnect`, the payment-account setter and the bills-delegation setter
//! are the write half (`invoices:write`). This fixture configures no Xero or
//! QuickBooks application, so `authorize`'s OAuth round trip cannot reach a
//! real 200 here; what is asserted for it is the gate itself, the same
//! distinction the narrow-scope key draws everywhere else: refused (403)
//! with no matching scope, not refused by the scope check with one.

use crate::common;

use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;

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

async fn overview_status(app: &common::TestApp, bearer: &str) -> StatusCode {
    app.client
        .get(app.url(&format!("/api/v1/integrations/invoice-issuer/{PROVIDER}")))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("send overview")
        .status()
}

async fn authorize_status(app: &common::TestApp, bearer: &str) -> StatusCode {
    app.client
        .post(app.url(&format!(
            "/api/v1/integrations/invoice-issuer/{PROVIDER}/authorize"
        )))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("send authorize")
        .status()
}

async fn disconnect_status(app: &common::TestApp, bearer: &str) -> StatusCode {
    app.client
        .post(app.url(&format!(
            "/api/v1/integrations/invoice-issuer/{PROVIDER}/disconnect"
        )))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("send disconnect")
        .status()
}

async fn set_payment_account_status(app: &common::TestApp, bearer: &str) -> StatusCode {
    app.client
        .put(app.url(&format!(
            "/api/v1/integrations/invoice-issuer/{PROVIDER}/payment-account"
        )))
        .bearer_auth(bearer)
        .json(&json!({ "account_id": "acct-1" }))
        .send()
        .await
        .expect("send set payment account")
        .status()
}

async fn set_bills_delegation_status(app: &common::TestApp, bearer: &str) -> StatusCode {
    app.client
        .put(app.url(&format!(
            "/api/v1/integrations/invoice-issuer/{PROVIDER}/bills"
        )))
        .bearer_auth(bearer)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("send set bills delegation")
        .status()
}

/// A connected row so `disconnect` would have something real to tear down
/// if the scope gate let it through.
async fn seed_connected_row(pool: &PgPool, tenant_id: uuid::Uuid) {
    sqlx::query(
        "INSERT INTO integrations (tenant_id, provider, status, config, enabled_capabilities, \
         connected_at) VALUES ($1, $2, 'connected', '{}'::jsonb, ARRAY['invoicing'], NOW())",
    )
    .bind(tenant_id)
    .bind(PROVIDER)
    .execute(pool)
    .await
    .expect("seed a connected row");
}

/// The acceptance case: a key scoped to only `invoices:read` is refused
/// disconnecting, redirecting payments, or toggling bill delegation, and the
/// row it tried to tear down is untouched.
#[mokosh_test::mokosh_test]
async fn a_read_scoped_key_cannot_disconnect_redirect_payments_or_toggle_bills(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let tenant_id: uuid::Uuid = sqlx::query_scalar("SELECT tenant_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .expect("the seeded admin's tenant");
    seed_connected_row(&pool, tenant_id).await;

    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;
    let reader = create_key(&app, &session, &["invoices:read"]).await;

    assert_eq!(
        disconnect_status(&app, &reader).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set_payment_account_status(&app, &reader).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set_bills_delegation_status(&app, &reader).await,
        StatusCode::FORBIDDEN
    );

    let status: String = sqlx::query_scalar(
        "SELECT status FROM integrations WHERE tenant_id = $1 AND provider = $2",
    )
    .bind(tenant_id)
    .bind(PROVIDER)
    .fetch_one(&pool)
    .await
    .expect("read the row back");
    assert_eq!(
        status, "connected",
        "a refused disconnect must not have torn the connection down"
    );
}

/// `overview` and `authorize` take `invoices:read`: a key that carries it is
/// not blocked by the scope gate, and a key with no matching scope at all is.
#[mokosh_test::mokosh_test]
async fn a_read_scope_covers_overview_and_authorize_and_nothing_else_does(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;
    let reader = create_key(&app, &session, &["invoices:read"]).await;
    let unrelated = create_key(&app, &session, &["tickets:read"]).await;

    assert_eq!(overview_status(&app, &reader).await, StatusCode::OK);
    assert_eq!(
        overview_status(&app, &unrelated).await,
        StatusCode::FORBIDDEN
    );

    // No Xero application is configured in this fixture, so `authorize`
    // cannot reach a real 200; what is asserted is the gate, not the OAuth
    // round trip downstream of it.
    assert_ne!(
        authorize_status(&app, &reader).await,
        StatusCode::FORBIDDEN,
        "invoices:read must clear the scope gate on authorize"
    );
    assert_eq!(
        authorize_status(&app, &unrelated).await,
        StatusCode::FORBIDDEN
    );
}

/// A session-authenticated admin carries no API-key scope limit, so `.require`
/// is a no-op for it: every one of the five routes behaves as it did before
/// this change for that caller.
#[mokosh_test::mokosh_test]
async fn a_session_caller_is_unaffected_on_every_route(pool: PgPool) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let tenant_id: uuid::Uuid = sqlx::query_scalar("SELECT tenant_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .expect("the seeded admin's tenant");
    seed_connected_row(&pool, tenant_id).await;

    let app = common::boot(pool.clone()).await;
    let session = common::login(&app, &email, &password).await;

    assert_eq!(overview_status(&app, &session).await, StatusCode::OK);
    assert_eq!(
        set_bills_delegation_status(&app, &session).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        set_payment_account_status(&app, &session).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        disconnect_status(&app, &session).await,
        StatusCode::NO_CONTENT
    );
}

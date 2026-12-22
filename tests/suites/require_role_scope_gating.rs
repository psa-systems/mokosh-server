//! `RequireRole<R>` (the `RequireAdmin`/`RequireSuperAdmin`/`RequireManager`/
//! `RequireFinance` family) used to grant access on the caller's role alone,
//! with no reference to `ApiKeyScopes`. A personal `psa_` key minted by an
//! admin, scoped down to something as narrow as `tickets:read`, inherited
//! the minting user's full admin authority on every `RequireRole`-gated
//! route. These pin the 403 against the two genuinely `RequireAdmin`-gated
//! handlers the issue names: `list_audit_log` and `list_integrations`.
//! `suspend_tenant`/`activate_tenant` are gated by `RequirePlatformAdmin`
//! instead, a separate JWT-based plane a personal API key can never reach
//! (401, not 403) regardless of this fix, so they are not exercised here.

use crate::common::{self, TestApp};

use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;

async fn app_with_session(pool: PgPool) -> (TestApp, String) {
    let (_admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;
    (app, token)
}

async fn create_key(app: &TestApp, session: &str, scopes: &[&str]) -> String {
    let resp = app
        .client
        .post(app.url("/api/v1/auth/me/api-keys"))
        .bearer_auth(session)
        .json(&json!({ "name": "scoped", "scopes": scopes }))
        .send()
        .await
        .expect("send create api key");
    assert_eq!(resp.status(), StatusCode::OK, "create api key");
    let created: Value = resp.json().await.expect("create api key JSON");
    created["key"].as_str().expect("key").to_string()
}

#[mokosh_test::mokosh_test]
async fn a_tickets_read_key_is_forbidden_from_the_audit_log_and_integrations_routes(pool: PgPool) {
    let (app, session) = app_with_session(pool).await;
    let reader = create_key(&app, &session, &["tickets:read"]).await;

    let audit_log = app
        .client
        .get(app.url("/api/v1/audit-log"))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send list_audit_log");
    assert_eq!(audit_log.status(), StatusCode::FORBIDDEN);

    let export = app
        .client
        .get(app.url("/api/v1/audit-log/export.csv"))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send export_audit_log_csv");
    assert_eq!(export.status(), StatusCode::FORBIDDEN);

    let integrations = app
        .client
        .get(app.url("/api/v1/integrations"))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send list_integrations");
    assert_eq!(integrations.status(), StatusCode::FORBIDDEN);
}

#[mokosh_test::mokosh_test]
async fn an_admin_scoped_key_reaches_the_audit_log_and_integrations_routes(pool: PgPool) {
    let (app, session) = app_with_session(pool).await;
    let writer = create_key(&app, &session, &["admin:read"]).await;

    let audit_log = app
        .client
        .get(app.url("/api/v1/audit-log"))
        .bearer_auth(&writer)
        .send()
        .await
        .expect("send list_audit_log");
    assert_eq!(audit_log.status(), StatusCode::OK);

    let integrations = app
        .client
        .get(app.url("/api/v1/integrations"))
        .bearer_auth(&writer)
        .send()
        .await
        .expect("send list_integrations");
    assert_eq!(integrations.status(), StatusCode::OK);
}

#[mokosh_test::mokosh_test]
async fn a_session_admin_is_unaffected_on_the_audit_log_and_integrations_routes(pool: PgPool) {
    let (app, session) = app_with_session(pool).await;

    let audit_log = app
        .client
        .get(app.url("/api/v1/audit-log"))
        .bearer_auth(&session)
        .send()
        .await
        .expect("send list_audit_log");
    assert_eq!(audit_log.status(), StatusCode::OK);

    let integrations = app
        .client
        .get(app.url("/api/v1/integrations"))
        .bearer_auth(&session)
        .send()
        .await
        .expect("send list_integrations");
    assert_eq!(integrations.status(), StatusCode::OK);
}

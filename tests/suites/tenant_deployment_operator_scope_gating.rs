//! Regression tests for the `ApiKeyScopes` gate on
//! `TenantOrPlatformCaller::require_admin_write_access` and the
//! `DeploymentOperator` extractor.
//!
//! Both used to grant access on
//! `u.tenant_id == tenant_id && u.role.is_admin()` alone, with no reference
//! to `ApiKeyScopes`. A personal `psa_` key minted by an admin and scoped
//! down to `tickets:read` inherited the full administrative authority of
//! that admin on the `update_tenant`, `update_module_config` handlers and
//! every `DeploymentOperator`-gated handler (deployment-wide email relay,
//! app name, feature toggles).
//!
//! These pin the 403 against three representative handlers across the
//! three affected extractors: `GET /settings/feature-toggles`
//! (`DeploymentOperator` read), `PUT /settings/feature-toggles/{key}`
//! (`DeploymentOperator` write), and `PUT /tenants/{id}` (direct
//! `TenantOrPlatformCaller` write). Session callers stay unaffected.

use crate::common::{self, TestApp};

use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;

async fn app_with_session(pool: PgPool) -> (TestApp, String, uuid::Uuid) {
    let (admin_id, email, password) = common::seed_admin(&pool).await;
    let app = common::boot(pool).await;
    let token = common::login(&app, &email, &password).await;
    // The seeded admin's tenant id is the one `update_tenant` will target.
    let me: Value = app
        .client
        .get(app.url("/api/v1/auth/me"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("send /auth/me")
        .json()
        .await
        .expect("/auth/me JSON");
    let tenant_id: uuid::Uuid = me["tenant_id"]
        .as_str()
        .expect("tenant_id")
        .parse()
        .expect("tenant_id uuid");
    let _ = admin_id;
    (app, token, tenant_id)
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
async fn a_tickets_read_key_is_forbidden_from_deployment_operator_and_tenant_write_routes(
    pool: PgPool,
) {
    let (app, session, tenant_id) = app_with_session(pool).await;
    let reader = create_key(&app, &session, &["tickets:read"]).await;

    // DeploymentOperator read: GET /settings/feature-toggles
    let list_features = app
        .client
        .get(app.url("/api/v1/settings/feature-toggles"))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send list_features");
    assert_eq!(list_features.status(), StatusCode::FORBIDDEN);

    // DeploymentOperator write: PUT /settings/feature-toggles/{key}
    let set_feature = app
        .client
        .put(app.url("/api/v1/settings/feature-toggles/a_toggle"))
        .bearer_auth(&reader)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("send set_feature");
    assert_eq!(set_feature.status(), StatusCode::FORBIDDEN);

    // TenantOrPlatformCaller direct write: PUT /tenants/{id}
    let update_tenant = app
        .client
        .put(app.url(&format!("/api/v1/tenants/{tenant_id}")))
        .bearer_auth(&reader)
        .json(&json!({ "name": "renamed by scoped key" }))
        .send()
        .await
        .expect("send update_tenant");
    assert_eq!(update_tenant.status(), StatusCode::FORBIDDEN);
}

#[mokosh_test::mokosh_test]
async fn an_admin_read_key_reaches_only_the_deployment_operator_read_route(pool: PgPool) {
    let (app, session, tenant_id) = app_with_session(pool).await;
    let reader = create_key(&app, &session, &["admin:read"]).await;

    // `admin:read` covers the DeploymentOperator read.
    let list_features = app
        .client
        .get(app.url("/api/v1/settings/feature-toggles"))
        .bearer_auth(&reader)
        .send()
        .await
        .expect("send list_features");
    assert_eq!(list_features.status(), StatusCode::OK);

    // `admin:read` does NOT cover a write; 403, not 200.
    let set_feature = app
        .client
        .put(app.url("/api/v1/settings/feature-toggles/a_toggle"))
        .bearer_auth(&reader)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("send set_feature");
    assert_eq!(set_feature.status(), StatusCode::FORBIDDEN);

    let update_tenant = app
        .client
        .put(app.url(&format!("/api/v1/tenants/{tenant_id}")))
        .bearer_auth(&reader)
        .json(&json!({ "name": "renamed by admin:read key" }))
        .send()
        .await
        .expect("send update_tenant");
    assert_eq!(update_tenant.status(), StatusCode::FORBIDDEN);
}

#[mokosh_test::mokosh_test]
async fn a_session_admin_is_unaffected_on_deployment_operator_and_tenant_write_routes(
    pool: PgPool,
) {
    let (app, session, tenant_id) = app_with_session(pool).await;

    // Session callers carry no ApiKeyScopes extension and are not
    // scope-limited, so the gate is a no-op for them.
    let list_features = app
        .client
        .get(app.url("/api/v1/settings/feature-toggles"))
        .bearer_auth(&session)
        .send()
        .await
        .expect("send list_features");
    assert_eq!(list_features.status(), StatusCode::OK);

    let update_tenant = app
        .client
        .put(app.url(&format!("/api/v1/tenants/{tenant_id}")))
        .bearer_auth(&session)
        .json(&json!({ "name": "renamed by session admin" }))
        .send()
        .await
        .expect("send update_tenant");
    assert_eq!(update_tenant.status(), StatusCode::OK);
}

//! HTTP routes for the admin configuration surface.
//!
//! Two admin-gated endpoints paired per `docs/providers.md:168`:
//!
//! - `GET /admin/config/staleness` returns the current divergence between
//!   the recorded generation and the live providers (the OBSERVATION half).
//! - `POST /admin/config/refresh` takes a required-keys body, resolves it
//!   against the registry, refuses Bootstrap-tier keys, and calls
//!   `config::try_refresh` with the caller's operator login (the ACTION
//!   half).
//!
//! The pairing is deliberate: an operator reading the staleness report on
//! one surface should refresh from the same surface, not hunt for a
//! separate control. The two handlers thus share one URL prefix and one
//! auth gate.

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::config::admin::AdminConfigSurface;
use crate::config::{
    EnumerationStatus, RefreshActor, RefreshOutcome, StalenessReport, StalenessRow, StalenessState,
};
use crate::modules::auth::RequireAdminUser;

/// Mount the two routes under the shared `/admin/config` prefix. Nested by
/// `create_api_router` under `/api/v1` so the outer auth middleware and
/// error envelope already wrap it.
pub fn admin_config_routes() -> Router {
    Router::new()
        .route("/admin/config/staleness", get(get_staleness))
        .route("/admin/config/refresh", post(post_refresh))
}

/// Body shape for the refresh endpoint. A list of key NAMES the operator
/// wants refreshed; an empty list is a best-effort refresh (matches the
/// behaviour of `/admin/providers/status/refresh`).
#[derive(Debug, Deserialize)]
pub struct RefreshBody {
    #[serde(default)]
    pub required_keys: Vec<String>,
}

/// GET handler. Serializes [`StalenessReport`] to the operator-facing JSON
/// shape. The report's own `Debug` is redaction-safe; this handler mirrors
/// its field set and adds no new facts.
async fn get_staleness(_user: RequireAdminUser) -> impl IntoResponse {
    let report = AdminConfigSurface.staleness();
    (StatusCode::OK, Json(staleness_json(&report)))
}

/// POST handler. Resolves the requested key names against the registry,
/// refuses Bootstrap-tier keys up front, and triggers a refresh under the
/// operator's identity. Returns the same envelope shape as
/// `/admin/providers/status/refresh`: a fresh staleness report with the
/// outcome nested under `refresh_outcome`.
async fn post_refresh(
    RequireAdminUser(user): RequireAdminUser,
    Json(body): Json<RefreshBody>,
) -> impl IntoResponse {
    let surface = AdminConfigSurface;
    let resolved = match surface.resolve_required_keys(&body.required_keys) {
        Ok(resolved) => resolved,
        Err(err) => {
            // `AppError` renders through its own `IntoResponse`; wrap it so
            // the caller sees the same error envelope the rest of /api/v1
            // produces. Keeping the response layer centralised means a
            // schema change to the envelope reaches this route for free.
            return err.into_response();
        }
    };
    let outcome = surface.refresh(user.email.clone(), resolved);
    let report = surface.staleness();
    let mut envelope = staleness_json(&report);
    let (status, outcome_json) = match outcome {
        RefreshOutcome::Applied { generation, .. } => (
            StatusCode::OK,
            json!({
                "status": "applied",
                "generation_number": generation.number(),
            }),
        ),
        RefreshOutcome::Rejected { reason, previous } => (
            StatusCode::CONFLICT,
            json!({
                "status": "rejected",
                "previous_generation_number": previous.number(),
                "reason": {
                    "required_keys_unresolved": reason
                        .required_keys_unresolved
                        .iter()
                        .map(|k| k.name())
                        .collect::<Vec<_>>(),
                    "bootstrap_keys_refused": reason
                        .bootstrap_keys_refused
                        .iter()
                        .map(|k| k.name())
                        .collect::<Vec<_>>(),
                    "providers_consulted": reason.providers_consulted,
                },
            }),
        ),
    };
    envelope["refresh_outcome"] = outcome_json;
    (status, Json(envelope)).into_response()
}

/// Serialize a [`StalenessReport`] to its operator-facing JSON. Kept near
/// the route rather than on the type itself so the type stays free of
/// `Serialize` and the redaction properties its own `Debug` enforces stay
/// the single source of truth about what leaves the process.
fn staleness_json(report: &StalenessReport) -> serde_json::Value {
    json!({
        "generation_number": report.generation_number,
        "resolved_at": report.resolved_at.to_rfc3339(),
        "actor": actor_json(&report.actor),
        "checked_at": report.checked_at.to_rfc3339(),
        "rows": report.rows.iter().map(staleness_row_json).collect::<Vec<_>>(),
        "divergent_keys": report
            .divergent_keys()
            .iter()
            .map(|row| row.key)
            .collect::<Vec<_>>(),
        "enumeration": enumeration_json(&report.enumeration),
    })
}

/// Render [`RefreshActor`] as plain, structured JSON rather than its
/// `Debug` dump. `Debug` on the enum prints Rust tuple-variant syntax
/// (`Operator("alice@example.com")`) which is a log-line shape, not a wire
/// contract (PMS-1816).
fn actor_json(actor: &RefreshActor) -> serde_json::Value {
    match actor {
        RefreshActor::System => json!({ "kind": "system" }),
        RefreshActor::Operator(login) => json!({ "kind": "operator", "login": login }),
    }
}

/// Render [`EnumerationStatus`] as plain, structured JSON. Its `Debug` impl
/// is a hand-rolled redaction-safe log line (the type's own doc comment
/// says so); it is not a client contract shape. The report lists NAMES only
/// by construction, so emitting them here is safe (PMS-1816).
fn enumeration_json(enumeration: &EnumerationStatus) -> serde_json::Value {
    match enumeration {
        EnumerationStatus::Supported(keys) => json!({
            "status": "supported",
            "keys": keys,
        }),
        EnumerationStatus::Unsupported => json!({ "status": "unsupported" }),
    }
}

fn staleness_row_json(row: &StalenessRow) -> serde_json::Value {
    json!({
        "key": row.key,
        "feature": row.feature,
        "recorded_served_by": row.recorded_served_by,
        "live_holds": row.live_holds,
        "state": staleness_state_name(row.state),
    })
}

fn staleness_state_name(state: StalenessState) -> &'static str {
    match state {
        StalenessState::Unchanged => "unchanged",
        StalenessState::AppearedSinceResolution => "appeared_since_resolution",
        StalenessState::DisappearedSinceResolution => "disappeared_since_resolution",
        StalenessState::ChangedProviderSinceResolution => "changed_provider_since_resolution",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{Method, Request};
    use axum::middleware;
    use tower::ServiceExt;

    use crate::modules::auth::AuthState;
    use mokosh_types::auth::{CurrentUser, UserRole};

    fn with_auth(auth: AuthState) -> impl Fn(Request<Body>) -> Request<Body> + Clone {
        move |mut req: Request<Body>| {
            req.extensions_mut().insert(auth.clone());
            req
        }
    }

    fn test_router(auth: Option<AuthState>) -> Router {
        let base = admin_config_routes();
        match auth {
            Some(auth) => {
                let injector = with_auth(auth);
                base.layer(middleware::from_fn(move |req, next: middleware::Next| {
                    let injector = injector.clone();
                    async move {
                        let req = injector(req);
                        next.run(req).await
                    }
                }))
            }
            None => base,
        }
    }

    fn admin_user() -> CurrentUser {
        CurrentUser {
            id: uuid::Uuid::nil(),
            tenant_id: uuid::Uuid::nil(),
            email: "operator@example.com".to_string(),
            first_name: "Op".to_string(),
            last_name: "Erator".to_string(),
            role: UserRole::Admin,
            timezone: "UTC".to_string(),
            avatar_url: None,
            profile_completed: true,
            date_format_string: None,
            theme_base_mode: None,
            theme_accent_id: None,
            own_company_id: None,
            tenant_kind: String::new(),
        }
    }

    fn non_admin_user() -> CurrentUser {
        let mut u = admin_user();
        u.role = UserRole::Technician;
        u
    }

    #[tokio::test]
    async fn unauthenticated_staleness_is_rejected() {
        let app = test_router(None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/admin/config/staleness")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!response.status().is_success());
    }

    #[tokio::test]
    async fn non_admin_staleness_is_forbidden() {
        let auth = AuthState::authenticated(non_admin_user(), uuid::Uuid::nil());
        let app = test_router(Some(auth));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/admin/config/staleness")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_staleness_returns_the_report() {
        let auth = AuthState::authenticated(admin_user(), uuid::Uuid::nil());
        let app = test_router(Some(auth));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/admin/config/staleness")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(value["generation_number"].is_number());
        assert!(value["rows"].is_array());
        assert!(value["divergent_keys"].is_array());
        assert!(value["enumeration"]["status"].is_string());
        assert!(value["actor"]["kind"].is_string());
    }

    #[tokio::test]
    async fn admin_refresh_with_empty_body_applies() {
        let auth = AuthState::authenticated(admin_user(), uuid::Uuid::nil());
        let app = test_router(Some(auth));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/config/refresh")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"required_keys":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["refresh_outcome"]["status"], "applied");
        assert!(value["refresh_outcome"]["generation_number"].is_number());
        assert!(value["generation_number"].is_number());
        assert!(value["rows"].is_array());
    }

    #[tokio::test]
    async fn admin_refresh_refuses_unknown_key() {
        let auth = AuthState::authenticated(admin_user(), uuid::Uuid::nil());
        let app = test_router(Some(auth));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/config/refresh")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"required_keys":["DEFINITELY_NOT_A_KEY"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        // `AppError::not_found` becomes a 404 through the shared
        // envelope-renderer; the point is a non-2xx refusal before any
        // try_refresh call.
        assert!(!response.status().is_success());
    }

    #[tokio::test]
    async fn non_admin_refresh_is_forbidden() {
        let auth = AuthState::authenticated(non_admin_user(), uuid::Uuid::nil());
        let app = test_router(Some(auth));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/admin/config/refresh")
                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"required_keys":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// PMS-1816: the staleness JSON's `actor` and `enumeration` fields were
    /// rendered through `format!("{:?}", ...)`, which prints Rust tuple-
    /// variant syntax (`Operator("alice@example.com")`) for `RefreshActor`
    /// and hits the hand-rolled redaction-safe `Debug` impl for
    /// `EnumerationStatus`. Neither is a client-contract shape; both now go
    /// through dedicated JSON renderers.
    #[test]
    fn staleness_json_actor_renders_as_structured_json() {
        let system = actor_json(&RefreshActor::System);
        assert_eq!(system, json!({ "kind": "system" }));

        let operator = actor_json(&RefreshActor::Operator("alice@example.com".to_string()));
        assert_eq!(
            operator,
            json!({ "kind": "operator", "login": "alice@example.com" })
        );
        let rendered = operator.to_string();
        assert!(
            !rendered.contains("Operator("),
            "actor JSON must not leak Rust tuple-variant syntax: {rendered}"
        );
        assert!(
            !rendered.contains("\\\""),
            "actor JSON must not double-escape the login: {rendered}"
        );
    }

    #[test]
    fn staleness_json_enumeration_renders_as_structured_json() {
        let supported = enumeration_json(&EnumerationStatus::Supported(vec![
            "KEY_ONE".to_string(),
            "KEY_TWO".to_string(),
        ]));
        assert_eq!(
            supported,
            json!({ "status": "supported", "keys": ["KEY_ONE", "KEY_TWO"] })
        );
        let rendered = supported.to_string();
        assert!(
            !rendered.contains("EnumerationStatus::"),
            "enumeration JSON must not leak the Debug variant path: {rendered}"
        );

        let unsupported = enumeration_json(&EnumerationStatus::Unsupported);
        assert_eq!(unsupported, json!({ "status": "unsupported" }));
    }
}

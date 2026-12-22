//! Authentication middleware for Axum
//!
//! Scope convention for personal API keys: a route reachable with an API key
//! must take a [`CallerScopes`] argument and call `require("<resource>:<read|write>")`
//! before doing work. Session and OIDC callers are not scope-limited, so the
//! call is a no-op for them. Wired so far: invoices, tickets, users,
//! personal API keys; every other route is expected to adopt it as it is
//! touched. A [`RequireRole`]-gated route (`RequireAdmin`, `RequireSuperAdmin`,
//! `RequireManager`, `RequireFinance`) is scope-checked for free by the
//! extractor itself, against the shared `admin:read`/`admin:write` scope;
//! it needs no handler-side `CallerScopes` call.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;

use super::mokosh_bunyip_grants::map_grant_role;
use super::oidc_rs::{Verifier as BunyipVerifier, VerifyError};
use super::service::{is_unresolved_placeholder_email, BunyipPrincipal, UNRESOLVED_EMAIL_DOMAIN};
use super::{AuthService, AuthState, CurrentUser, UserRole};
use crate::utils::error::{AppError, AppResult};
use uuid::Uuid;

/// What happened to the `Authorization: Bearer` credential on this
/// request. Recorded on the request extensions by [`auth_middleware`] (and by
/// the portal middleware) so the extractors can render the RFC 6750
/// `WWW-Authenticate` challenge that matches the actual failure instead of a
/// single opaque 401.
// SPEC-5.140: Absent, Accepted, Expired, SessionEnded, Rejected classify the presented bearer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BearerOutcome {
    /// No `Authorization: Bearer` header was presented.
    #[default]
    Absent,
    /// A bearer was presented and accepted by one of the auth paths.
    Accepted,
    /// A bearer was presented and rejected because it had expired.
    Expired,
    /// A bearer was presented and rejected for any other reason (bad
    /// signature, wrong audience, unknown kid, unusable principal, ...).
    Rejected,
    /// The bearer verified, but the OP has told us its session
    /// ended. Distinct from `Expired` and from `Rejected` because the client
    /// must act on it rather than retry: the token is well formed and still
    /// inside its lifetime, and refreshing it will not help while the session
    /// is gone.
    SessionEnded,
}

/// Whether the OP has told us this token's session ended.
///
/// A token with no `sid` names no session, so it is unaffected - that is
/// every pre-sid-era token emits no claim, and treating the
/// absence as a refusal would 401 every caller the moment this shipped. The
/// lookup is one `HashMap::get` behind a read lock over a map that is empty
/// until a logout arrives.
// SPEC-5.142: a token with no sid is never treated as ended.
async fn session_ended(
    revoked: &crate::modules::auth::backchannel_logout::RevokedSessions,
    claims: &super::oidc_rs::AtClaims,
) -> bool {
    let Some(sid) = claims.sid.as_deref() else {
        return false;
    };
    revoked.is_revoked(sid, chrono::Utc::now()).await
}

/// A rejection any anonymous caller can trigger with a junk
/// token stays at `debug`; only a JWKS or discovery outage is an operator
/// problem and stays at `warn`.
// SPEC-5.143: JWKS/discovery outages log at warn, every other rejection at debug.
fn is_anonymous_rejection(error: &VerifyError) -> bool {
    !matches!(
        error,
        VerifyError::JwksFetch(_) | VerifyError::DiscoveryFetch(_)
    )
}

impl BearerOutcome {
    /// Classify a bunyip verification failure. Only `Expired` is singled out;
    /// every other variant is an ordinary `invalid_token` rejection as far as
    /// RFC 6750 section 3.1 is concerned.
    // SPEC-5.140: only Expired is singled out; other verify errors are Rejected.
    fn from_verify_error(error: &VerifyError) -> Self {
        match error {
            VerifyError::Expired => Self::Expired,
            _ => Self::Rejected,
        }
    }

    /// The `WWW-Authenticate` value a 401 for this outcome must carry
    /// (RFC 6750 section 3).
    // SPEC-5.150: exact WWW-Authenticate values per outcome.
    fn challenge(self) -> &'static str {
        match self {
            Self::Expired => {
                r#"Bearer error="invalid_token", error_description="The access token expired""#
            }
            // SPEC-2.93
            Self::Rejected => r#"Bearer error="invalid_token""#,
            Self::SessionEnded => {
                r#"Bearer error="invalid_token", error_description="The session was ended at the identity provider""#
            }
            // No credential was presented (or one was accepted and the 401
            // came from somewhere else): the bare challenge just names the
            // scheme the resource server expects.
            Self::Absent | Self::Accepted => "Bearer",
        }
    }
}

/// Extractor rejection for the credential gates. Renders exactly the
/// same `AppError` envelope as before and adds the RFC 6750 challenge when the
/// 401 actually concerns a bearer credential. Kept out of
/// `impl IntoResponse for AppError` on purpose: the webhook HMAC gates and the
/// portal password checks also return `AppError::Unauthorized` and must stay
/// challenge-free.
#[derive(Debug)]
pub struct AuthRejection {
    error: AppError,
    challenge: Option<&'static str>,
}

impl AuthRejection {
    /// A 401 raised by a credential gate: carries the challenge for `outcome`.
    pub(crate) fn challenged(error: AppError, outcome: BearerOutcome) -> Self {
        Self {
            error,
            challenge: Some(outcome.challenge()),
        }
    }
}

impl From<AppError> for AuthRejection {
    /// Errors an extractor raises *after* the credential resolved (403
    /// Forbidden, the 404 module gate, the 500 wiring bug) never concern a
    /// bearer, so they render unchanged with no challenge. This also carries
    /// the `?` conversions inside the extractor bodies.
    // SPEC-5.151: post-credential errors carry no challenge.
    fn from(error: AppError) -> Self {
        Self {
            error,
            challenge: None,
        }
    }
}

impl From<AuthRejection> for AppError {
    /// Reverse conversion so extractors whose own `Rejection` is
    /// `AppError` can use `?` on a call that returns `AuthRejection`
    /// (e.g. `RequireAuth::from_request_parts`). The RFC 6750
    /// challenge is dropped, which is correct: an extractor whose
    /// rejection is `AppError` never attaches a challenge anyway,
    /// so the response shape is identical to the direct-`AppError`
    /// path it was already using before the merge.
    fn from(rejection: AuthRejection) -> Self {
        rejection.error
    }
}

impl axum::response::IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let mut response = self.error.into_response();
        if let Some(challenge) = self.challenge {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

/// Read the bearer outcome the middleware recorded. Defaults to `Absent`, so a
/// route somehow mounted without the middleware still answers a bare `Bearer`
/// challenge rather than claiming a credential was rejected.
// SPEC-5.151: a missing extension reads as Absent.
pub(crate) fn bearer_outcome(parts: &axum::http::request::Parts) -> BearerOutcome {
    parts
        .extensions
        .get::<BearerOutcome>()
        .copied()
        .unwrap_or_default()
}

/// Extension to hold the current auth state
#[derive(Clone)]
pub struct AuthMiddleware {
    pub auth_service: Arc<AuthService>,
    /// Optional Resource-Server verifier for the bunyip-as-OP cutover.
    /// When set, the middleware verifies Bearer tokens against bunyip-api's
    /// JWKS first; on success it JIT-mirrors the (sub, email) into the local
    /// users table. See docs/new-auth/mokosh/03-mokosh-server-rs-cutover.md.
    pub bunyip: Option<Arc<BunyipVerifier>>,
    /// Optional tenant service used by the bunyip path to provision a user's
    /// personal tenant on self-signup. When unset, the bunyip path
    /// falls back to the single default tenant.
    pub tenants: Option<Arc<crate::modules::tenants::TenantService>>,
    /// Optional invitations service: the bunyip path resolves a pending invite
    /// for the user's email and places/re-homes them into that tenant.
    pub invitations: Option<Arc<crate::modules::invitations::InvitationsService>>,
    /// Sessions bunyip has told us it ended. Shared with the
    /// back-channel logout receiver; empty (and therefore free) until one
    /// arrives.
    pub revoked_sessions: crate::modules::auth::backchannel_logout::RevokedSessions,
}

impl AuthMiddleware {
    pub fn new(auth_service: AuthService) -> Self {
        Self {
            auth_service: Arc::new(auth_service),
            bunyip: None,
            tenants: None,
            invitations: None,
            revoked_sessions: Default::default(),
        }
    }

    /// Attach the bunyip-as-OP Resource-Server verifier. Call this at startup
    /// once `OIDC_ISSUER` + `OIDC_AUDIENCE` are set; see `oidc_rs::VerifierConfig`.
    pub fn with_bunyip(mut self, verifier: BunyipVerifier) -> Self {
        self.bunyip = Some(Arc::new(verifier));
        self
    }

    /// Wire the tenant service so the bunyip path can provision a user's
    /// personal tenant on self-signup.
    pub fn with_tenants(mut self, tenants: Arc<crate::modules::tenants::TenantService>) -> Self {
        self.tenants = Some(tenants);
        self
    }

    /// Share the revoked-session set with the back-channel logout
    /// receiver, so a session bunyip ended is refused here on the next
    /// request rather than at the access token's expiry.
    pub fn with_revoked_sessions(
        mut self,
        revoked: crate::modules::auth::backchannel_logout::RevokedSessions,
    ) -> Self {
        self.revoked_sessions = revoked;
        self
    }

    /// Wire the invitations service so the bunyip path resolves a pending invite
    /// into a tenant placement on login.
    pub fn with_invitations(
        mut self,
        invitations: Arc<crate::modules::invitations::InvitationsService>,
    ) -> Self {
        self.invitations = Some(invitations);
        self
    }
}

/// Fill `identity_id`,
/// `active_membership_id`, and `memberships` on an authenticated
/// `AuthState`. Safe no-op when the state is unauthenticated or the
/// tenant is missing. `mid_hint` comes from the JWT (`JwtClaims.mid`);
/// when absent, the membership id is resolved from
/// `(email, tenant_id)`. Runs on the migrator pool because both
/// identity-plane tables are RLS-exempt.
// SPEC-5.148: identity, membership id and tenant-scoped memberships; no-op when unauthenticated.
async fn enrich_auth_state_with_identity(
    auth_service: &AuthService,
    state: AuthState,
    mid_hint: Option<uuid::Uuid>,
) -> AuthState {
    let (Some(user), Some(tenant_id)) = (state.user.as_ref(), state.tenant_id) else {
        return state;
    };
    let pool = auth_service.db().migrator_pool();
    // `.ok().flatten()` / `.unwrap_or_default()` on each of
    // the three repo calls used to render a DB failure as "no identity /
    // no membership / no memberships" and the request kept running with
    // no breadcrumb. Preserve the resilient fallback shape (an auth
    // path should not 500 when identity enrichment is best-effort) but
    // WARN per failure with the user id + tenant id.
    let identity_id = match crate::db::identity::IdentityRepo::find_id_by_email(pool, &user.email)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(user_id = %user.id, tenant_id = %tenant_id, error = %e, "enrich_auth_state: identity lookup failed; proceeding without identity");
            None
        }
    };
    let active_membership_id = match mid_hint {
        Some(mid) => Some(mid),
        None => match crate::db::identity::MembershipRepo::find_id_by_email_and_tenant(
            pool,
            &user.email,
            tenant_id,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(user_id = %user.id, tenant_id = %tenant_id, error = %e, "enrich_auth_state: active membership lookup failed");
                None
            }
        },
    };
    let memberships = match identity_id {
        Some(id) => match crate::db::identity::MembershipRepo::list_views_for_identity(
            pool,
            id,
            Some(tenant_id),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(user_id = %user.id, tenant_id = %tenant_id, error = %e, "enrich_auth_state: list_views_for_identity failed");
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    AuthState {
        identity_id,
        active_membership_id,
        memberships,
        ..state
    }
}

// SPEC-5.140 SPEC-5.141 SPEC-5.144 SPEC-5.145: never rejects a bad credential; Bunyip first, legacy second.
// SPEC-5.143: verify failures are logged by severity.
/// Extract auth state from request
pub async fn auth_middleware(
    State(auth_middleware): State<AuthMiddleware>,
    mut request: Request,
    next: Next,
) -> Response {
    // Extract Bearer token from Authorization header. The bunyip-as-OP
    // Resource-Server path is tried first; failing that we fall back to the
    // legacy HS256 Bearer path. The fallback keeps existing sessions working.
    //
    // Track the JWT-verified `sub` from whichever path decodes
    // it. If NEITHER path establishes an auth state (both lookups failed),
    // we probe `is_user_tombstoned(sub)` below - a positive result upgrades
    // the plain "no user" default to `AuthState::deleted()`, which the
    // `RequireAuth` extractor turns into a 410 Gone (`ACCOUNT_DELETED`)
    // instead of the generic 401. Distinguishes "your bunyip account was
    // deleted" from "your session expired / please refresh" at the SPA.
    let mut candidate_sub: Option<uuid::Uuid> = None;
    // Hint the enrich pass with `mid` from the legacy JWT when
    // present. Bunyip tokens never carry it (bunyip does not know about
    // memberships) so the hint stays None on that path and the enrich
    // pass falls back to an (email, tenant_id) lookup.
    let mut mid_hint: Option<uuid::Uuid> = None;
    // Captures a "principal was definitively rejected" AppError (suspended
    // tenant, deactivated user) from either the bunyip path or the legacy
    // path. When set AND no auth path succeeded, short-circuit with the
    // AppError's own response after the block, so the SPA sees the real
    // 403 + copy instead of a generic 401 the AuthGuard reads as
    // "session expired" and loops on.
    let mut principal_rejection: Option<AppError> = None;
    // Which bearer outcome the extractors should challenge on.
    let mut outcome = BearerOutcome::Absent;
    // Set only when a personal API key authenticated this request.
    let mut api_key_scopes: Option<Vec<String>> = None;
    let auth_state = match bearer(&request) {
        // A `psa_` bearer is never a JWT, so it skips both JWT paths.
        Some(token) if token.trim().starts_with("psa_") => {
            outcome = BearerOutcome::Rejected;
            match auth_middleware
                .auth_service
                .authenticate_api_key(token)
                .await
            {
                Ok((user, scopes)) => {
                    api_key_scopes = Some(scopes);
                    let tenant_id = user.tenant_id;
                    AuthState::authenticated(user.to_current_user(), tenant_id)
                }
                Err(AppError::Unauthorized) => AuthState::default(),
                Err(e) => {
                    tracing::warn!(error = %e, "api key bearer rejected");
                    principal_rejection = Some(e);
                    AuthState::default()
                }
            }
        }
        Some(token) => {
            // A credential was presented; assume it is rejected until a path
            // accepts it (settled after both branches have run).
            outcome = BearerOutcome::Rejected;
            // Whether the verifier accepted the token. A verified
            // at+jwt is never a legacy HS256 token, so when its principal
            // cannot be resolved the legacy branch below has nothing to add:
            // it would only log a false `JWT error: InvalidAlgorithm` for
            // the EdDSA header, which is the line that misdirected the
            // 2026-09-07 staging triage.
            let mut bunyip_verified = false;
            // Skip the Bunyip verify entirely when the operator
            // has excluded Bunyip from `AUTH_PROVIDERS`. The token still
            // falls through to the legacy branch below (which is the only
            // other credential path) and, if THAT one is disabled too or
            // rejects, the caller sees the same 401 an invalid token gets.
            // Never a log line naming Bunyip as "disabled": that would
            // disclose the configured set.
            let bunyip_enabled = crate::modules::auth::providers::is_enabled(
                crate::modules::auth::providers::AuthProviderKind::Bunyip,
            );
            // 1. Bunyip-as-OP Resource-Server path (new). Tokens minted by
            //    bunyip-api carry typ=at+jwt + iss=bunyip's OIDC_ISSUER.
            let from_bunyip = match auth_middleware.bunyip.as_ref().filter(|_| bunyip_enabled) {
                Some(v) => match v.verify_at_jwt(token).await {
                    Ok(claims)
                        if session_ended(&auth_middleware.revoked_sessions, &claims).await =>
                    {
                        // The signature and the lifetime both say
                        // this token is good; the OP saying its session ended
                        // outranks both. Checked here rather than inside the
                        // verifier because it is not a property of the token:
                        // the same bytes were acceptable a moment ago, and a
                        // verifier whose answer moved over time would make
                        // its own failures unreproducible.
                        outcome = BearerOutcome::SessionEnded;
                        tracing::debug!(
                            sub = %claims.sub,
                            "bunyip bearer refused: the OP ended this session"
                        );
                        None
                    }
                    Ok(claims) => {
                        bunyip_verified = true;
                        candidate_sub = uuid::Uuid::parse_str(&claims.sub).ok();
                        let (state, rejection) = ensure_user_from_bunyip(
                            &auth_middleware.auth_service,
                            auth_middleware.tenants.as_ref(),
                            auth_middleware.invitations.as_ref(),
                            v.as_ref(),
                            token,
                            &claims,
                        )
                        .await;
                        if principal_rejection.is_none() {
                            principal_rejection = rejection;
                        }
                        state
                    }
                    // This error used to be dropped on the floor, so
                    // an expired token, a wrong-audience token, a forged
                    // signature and a JWKS outage were indistinguishable in
                    // the log (they all ended as a bare 401). Control flow is
                    // unchanged - `None` still falls through to the legacy
                    // branch below - but the cause is now recorded. A routine
                    // expiry stays at `debug` so a junk-token spray cannot
                    // flood the warn stream; everything else is `warn`,
                    // because a misconfiguration or a JWKS outage must be
                    // loud.
                    Err(e) => {
                        outcome = BearerOutcome::from_verify_error(&e);
                        if is_anonymous_rejection(&e) {
                            tracing::debug!(error = %e, "bunyip bearer rejected");
                        } else {
                            tracing::warn!(error = %e, "bunyip bearer rejected");
                        }
                        None
                    }
                },
                None => None,
            };
            if let Some(state) = from_bunyip {
                state
            } else if bunyip_verified {
                // The token is bunyip's and it verified, but no
                // usable principal came back. The branch that refused it has
                // already said why (the principal gate carries its 403 in
                // `principal_rejection`, the uninvited-identity and JIT refusals log
                // their own lines); when none was carried, say so here at
                // warn, so a support report of "everything 401s" has one
                // line to grep for instead of a silence.
                if principal_rejection.is_none() {
                    tracing::warn!(
                        sub = ?candidate_sub,
                        "bunyip bearer verified but no usable principal was resolved; the preceding auth line names the reason"
                    );
                }
                AuthState::default()
            } else {
                // 2. Legacy HS256 Bearer path. Only an `access` token is a
                // valid Bearer credential; `decode_token` runs
                // `Validation::default()` and does not assert `typ`, so a
                // `typ:"refresh"` token would otherwise be accepted here.
                // Guard it explicitly, mirroring `refresh_token()`.
                //
                // The legacy fallback previously authenticated a
                // user as long as the JWT decoded and the row existed,
                // ignoring `users.status` and the tenant's active state.
                // A deactivated user or a suspended tenant kept working
                // until token TTL. `ensure_user_and_tenant_active` mirrors
                // the checks `login()` runs at login time so revocations
                // take effect on the very next request. Those
                // status/tenant checks now live in the shared
                // `ensure_principal_usable`, which the bunyip branch above
                // runs too, so both paths reject the same principal.
                match auth_middleware.auth_service.decode_token(token) {
                    Ok(claims) if claims.typ == "access" => {
                        if candidate_sub.is_none() {
                            candidate_sub = Some(claims.sub);
                        }
                        // Pull `mid` off the JWT for the enrich
                        // pass below. `None` (legacy token) triggers the
                        // fallback lookup by (email, tenant_id).
                        mid_hint = claims.mid;
                        match auth_middleware
                            .auth_service
                            .ensure_user_and_tenant_active(
                                claims.tid, claims.sub, claims.iat, claims.sid,
                            )
                            .await
                        {
                            // ensure_user_and_tenant_active returns the
                            // user it already loaded, so there is no second query.
                            Ok(user) => {
                                AuthState::authenticated(user.to_current_user(), claims.tid)
                            }
                            // The cause (deactivated user, suspended
                            // tenant, post-password-change `iat`,
                            // signed-out session) is logged rather than
                            // discarded, so a support report of "it just 401s"
                            // has server-side evidence. `debug`, not `warn`:
                            // every one of these is an expected revocation,
                            // and the 401 itself is the loud part. The reason
                            // is ALSO captured so the outer function can
                            // return the AppError's own response (e.g. 403
                            // "This organization is not active") instead of
                            // dropping to a generic 401 the SPA reads as
                            // "session expired" and loops on.
                            Err(e) => {
                                tracing::debug!(error = %e, user = %claims.sub, "legacy bearer principal rejected");
                                if principal_rejection.is_none() {
                                    principal_rejection = Some(e);
                                }
                                AuthState::default()
                            }
                        }
                    }
                    // A decoded token with the wrong `typ` (e.g. a refresh
                    // token used as a Bearer).
                    Ok(claims) => {
                        tracing::debug!(typ = %claims.typ, "legacy bearer is not an access token");
                        AuthState::default()
                    }
                    // Suppressed deliberately: `decode_token`'s error is
                    // already logged with its cause by
                    // `From<jsonwebtoken::errors::Error> for AppError`, and
                    // every bunyip at+jwt reaching this fallback trips it, so
                    // re-logging here would only double the line.
                    Err(_) => AuthState::default(),
                }
            }
        }
        None => AuthState::default(),
    };

    // Neither path established an authenticated user, but if we
    // decoded a JWT and its `sub` points at a tombstoned users row, upgrade
    // the state to `deleted` so the extractor returns 410 rather than 401.
    // Probe only on the error branch and only when a sub was successfully
    // decoded - a missing or unparseable token skips the extra query. The
    // probe is unscoped (bypasses the tenant GUC) so it works for both auth
    // paths and for tenant-mismatched tokens.
    // SPEC-5.147: tombstone probe only when unauthenticated and a sub was decoded.
    let auth_state = if !auth_state.is_authenticated {
        if let Some(sub) = candidate_sub {
            let probe = auth_middleware.auth_service.is_user_tombstoned(sub).await;
            resolve_tombstone_probe(auth_state, sub, probe)
        } else {
            auth_state
        }
    } else {
        auth_state
    };

    // When neither auth path succeeded AND we captured a definitive principal
    // rejection (suspended tenant, deactivated user, principal-gate semantics), return
    // the AppError's own response NOW instead of running the request through
    // `next` with an empty AuthState (which downstream extractors turn into a
    // generic 401 the SPA reads as "session expired" and prompts the user to
    // sign in again). The tombstone upgrade above takes precedence
    // over principal_rejection - a deleted-account 410 is more specific than a
    // suspended-tenant 403.
    // SPEC-5.146: a captured principal rejection answers directly, skipping the handler.
    if !auth_state.is_authenticated && !auth_state.deleted {
        if let Some(err) = principal_rejection {
            return err.into_response();
        }
    }

    // Backfill identity + membership fields
    // on the authenticated state so extractors and `GET /auth/memberships`
    // can read them without a second round-trip. No-op when unauthenticated.
    let auth_state =
        enrich_auth_state_with_identity(&auth_middleware.auth_service, auth_state, mid_hint).await;

    // Insert auth state into request extensions
    if auth_state.is_authenticated {
        outcome = BearerOutcome::Accepted;
    }
    if let (true, Some(scopes)) = (auth_state.is_authenticated, api_key_scopes) {
        request.extensions_mut().insert(ApiKeyScopes(scopes));
    }
    request.extensions_mut().insert(auth_state);
    request.extensions_mut().insert(outcome);

    next.run(request).await
}

/// Refuse a `ReadOnly` caller on any request whose method
/// changes state. Runs after [`auth_middleware`] so it can read the
/// `AuthState` the auth pass wrote to the request extensions; a
/// caller who is not authenticated at all skips this check (their
/// request will be refused by the extractors downstream with an
/// ordinary 401, which is the right shape). Non-mutating methods
/// (GET / HEAD / OPTIONS) pass through unchanged, so a read-only
/// grantee can still browse the workspace.
///
/// Reasoning for the middleware shape rather than per-handler
/// extractor swaps: mokosh has ~60 mutating endpoints across ~30
/// files, and touching each of them individually would leave the
/// enforcement scattered and hard to audit. One layer at the router
/// root, tested in one place, is both smaller and easier to reason
/// about. Handlers that gate on a specific role (RequireAdmin /
/// RequireManager / RequireFinance) already refuse `ReadOnly`
/// because their allowlist does not include it; this middleware is
/// what catches the mutating handlers that only asked for
/// `RequireAuth`.
pub async fn require_write_for_mutations(request: Request, next: Next) -> Response {
    use axum::http::Method;
    let method = request.method().clone();
    // Safe methods only ever read; let them through with no lookup.
    if matches!(&method, &Method::GET | &Method::HEAD | &Method::OPTIONS) {
        return next.run(request).await;
    }
    // Look up the caller's role from the AuthState the auth pass
    // wrote. Nothing here = no bearer or a bearer the auth pass did
    // not accept; the downstream extractor answers 401 with the
    // proper `WWW-Authenticate` challenge, so passing through is
    // correct.
    let is_read_only = request
        .extensions()
        .get::<AuthState>()
        .and_then(|s| s.user.as_ref())
        .map(|u| !u.role.can_write())
        .unwrap_or(false);
    if is_read_only {
        return AppError::Forbidden(
            "This account is read-only and cannot make changes here.".to_string(),
        )
        .into_response();
    }
    next.run(request).await
}

/// The tombstone probe's result folded into the next `AuthState`,
/// pulled out of `auth_middleware` so the error branch is unit-testable
/// without a database. `Ok(true)` upgrades to `deleted` (unchanged tombstone
/// behaviour); `Ok(false)` and `Err` both keep `auth_state` as it was, but a
/// database error is logged with the user id first, because reading it as
/// "definitely not tombstoned" the same way a real negative answer is read
/// would hide a database outage behind an identical response.
// SPEC-5.147: Ok(true) deleted, Ok(false) unchanged, Err warned and unchanged.
fn resolve_tombstone_probe(auth_state: AuthState, sub: Uuid, probe: AppResult<bool>) -> AuthState {
    match probe {
        Ok(true) => AuthState::deleted(),
        Ok(false) => auth_state,
        Err(e) => {
            tracing::warn!(user_id = %sub, error = %e, "tombstone probe failed; treating as not tombstoned");
            auth_state
        }
    }
}

/// Scopes of the personal API key that authenticated this request. Absent for
/// session and OIDC callers, who are not scope-limited.
#[derive(Clone, Debug)]
pub struct ApiKeyScopes(pub Vec<String>);

/// Handler-side scope gate. Take it as an argument and call
/// [`CallerScopes::require`] with the route's `<resource>:<read|write>` scope.
/// Infallible to extract: authentication is the job of `RequireAuth` and
/// friends, so an unauthenticated request still answers 401 first.
#[derive(Clone, Debug)]
pub struct CallerScopes(Option<Vec<String>>);

impl CallerScopes {
    /// `Ok` for a session or OIDC caller (no scope limit), or for an API key
    /// holding `*`, `scope`, or `<resource>:*`. Otherwise 403.
    pub fn require(&self, scope: &str) -> AppResult<()> {
        let Some(held) = &self.0 else {
            return Ok(());
        };
        if scope_permits(held, scope) {
            return Ok(());
        }
        tracing::debug!(required = scope, "api key refused: scope not held");
        Err(AppError::Forbidden(format!(
            "This API key lacks the '{scope}' scope"
        )))
    }
}

/// Whether `held` covers `needed`: `*`, an exact match, or `<resource>:*`.
pub fn scope_permits(held: &[String], needed: &str) -> bool {
    let resource_wildcard = needed.split_once(':').map(|(r, _)| format!("{r}:*"));
    held.iter()
        .any(|h| h == "*" || h == needed || resource_wildcard.as_deref() == Some(h.as_str()))
}

impl<S> axum::extract::FromRequestParts<S> for CallerScopes
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(CallerScopes(
            parts.extensions.get::<ApiKeyScopes>().map(|s| s.0.clone()),
        ))
    }
}

// SPEC-5.139: case-sensitive "Bearer " prefix on a text header.
fn bearer(req: &Request) -> Option<&str> {
    req.headers()
        .get("Authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Shared "resolve the current user or map to the right auth
/// error" used by every extractor below. Ordering matters: an
/// `AuthState::deleted()` (JWT verified, row tombstoned) has to short-
/// circuit BEFORE the generic 401 path, so the SPA sees 410 Gone
/// (`ACCOUNT_DELETED`) and can render the terminal modal instead of
/// falling into its 401-refresh-and-retry loop.
///
/// When the request does end at a 401, `outcome` decides both the
/// error code (`TOKEN_EXPIRED` for a presented-but-expired bearer, else
/// `UNAUTHORIZED`) and the RFC 6750 challenge attached to the response.
// SPEC-5.149: deleted is 410, expired is TokenExpired, otherwise Unauthorized.
fn user_or_auth_error(
    auth_state: &AuthState,
    outcome: BearerOutcome,
) -> Result<CurrentUser, AuthRejection> {
    if auth_state.deleted {
        // 410 Gone, and no challenge: the credential itself verified fine.
        return Err(AppError::AccountDeleted.into());
    }
    match auth_state.user.clone() {
        Some(user) => Ok(user),
        None if outcome == BearerOutcome::Expired => {
            Err(AuthRejection::challenged(AppError::TokenExpired, outcome))
        }
        None => Err(AuthRejection::challenged(AppError::Unauthorized, outcome)),
    }
}

// SPEC-5.152: missing AuthState extension is unauthenticated (401).
/// Extractor for requiring authentication
#[derive(Clone)]
pub struct RequireAuth(pub CurrentUser);

impl<S> axum::extract::FromRequestParts<S> for RequireAuth
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let auth_state = parts
            .extensions
            .get::<AuthState>()
            .cloned()
            .unwrap_or_default();

        Ok(RequireAuth(user_or_auth_error(
            &auth_state,
            bearer_outcome(parts),
        )?))
    }
}

/// Extractor that requires an authenticated caller AND
/// refuses any role whose `can_write()` returns false. Wraps
/// `RequireAuth` so a signed-out request still 401s and a signed-in
/// `ReadOnly` request 403s at the router boundary, before the
/// handler runs and before any database write. Handlers that used
/// `RequireAuth` to gate a mutation (POST / PUT / PATCH / DELETE)
/// switch to `RequireWriteAccess` with no other change; role-gated
/// mutations (`RequireAdmin`, `RequireManager`, etc.) already refuse
/// `ReadOnly` by construction because their allowlist does not
/// include it, so no change is needed there.
///
/// The rejection is `AppError::Forbidden` with a message that names
/// the role, so a SPA that renders the button anyway can surface a
/// specific reason rather than a generic 403.
#[derive(Clone)]
pub struct RequireWriteAccess(pub CurrentUser);

impl<S> axum::extract::FromRequestParts<S> for RequireWriteAccess
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let RequireAuth(user) = RequireAuth::from_request_parts(parts, state).await?;
        if !user.role.can_write() {
            return Err(AppError::Forbidden(
                "This account is read-only and cannot make changes here.".to_string(),
            )
            .into());
        }
        Ok(RequireWriteAccess(user))
    }
}

/// Extractor that surfaces the FULL
/// authenticated `AuthState` (identity_id, active_membership_id,
/// memberships, plus the user + tenant). Handlers that need the
/// membership set - currently `GET /auth/memberships` - reach for this
/// instead of `RequireAuth`, which only exposes `CurrentUser`.
// SPEC-5.152: same 401/410 gate as RequireAuth.
#[derive(Clone)]
pub struct RequireAuthState(pub AuthState);

impl<S> axum::extract::FromRequestParts<S> for RequireAuthState
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let auth_state = parts
            .extensions
            .get::<AuthState>()
            .cloned()
            .unwrap_or_default();
        // Reuse the RequireAuth gate: if the state isn't authenticated
        // (or is tombstoned), map to the same 401 / 410.
        user_or_auth_error(&auth_state, bearer_outcome(parts))?;
        Ok(RequireAuthState(auth_state))
    }
}

/// Tenant scope for a protected handler.
///
/// This extractor is the recommended way to access a tenant id inside a
/// handler. The audit (cross-cutting finding #8) called out that every
/// service method takes `tenant_id: Uuid`, but until now there was
/// nothing in the route signature making it obvious where that id
/// comes from - handlers were copying `user.tenant_id` by hand, and a
/// new handler that forgot would have leaked across tenants.
///
/// Use it like `RequireAuth`:
/// ```ignore
/// async fn list_tickets(
///     scope: TenantScope,
///     ...
/// ) -> AppResult<Json<...>> {
///     state.ticket_service.list_ticket_responses(scope.tenant_id, ...).await
/// }
/// ```
///
/// The `tenant_id` field is hard-bound to the authenticated user's
/// claim; handlers that need to switch tenants (super-admin only) must
/// take an additional path / query parameter and gate it on role.
// SPEC-5.152: tenant id comes only from the authenticated user.
#[derive(Clone, Debug)]
pub struct TenantScope {
    pub tenant_id: super::tenant::TenantId,
    pub user: CurrentUser,
}

impl<S> axum::extract::FromRequestParts<S> for TenantScope
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let auth_state = parts
            .extensions
            .get::<AuthState>()
            .cloned()
            .unwrap_or_default();

        let user = user_or_auth_error(&auth_state, bearer_outcome(parts))?;
        Ok(TenantScope {
            tenant_id: super::tenant::TenantScoped::tenant(&user),
            user,
        })
    }
}

/// Trait for role-based authorization requirements
pub trait RoleRequirement {
    fn allowed_roles() -> &'static [&'static str];
}

/// The scope a `psa_` API key must hold to pass a [`RequireRole`] gate, for
/// the given request method. Role-gated routes (audit log, tenant lifecycle,
/// integrations, billing admin, ...) don't map one-to-one onto the
/// `tickets`/`invoices`/`users` resources [`CallerScopes`] already uses, so
/// every `RequireRole` variant shares one `admin` resource rather than
/// inventing a resource per route; `GET`/`HEAD`/`OPTIONS` need `admin:read`,
/// anything else needs `admin:write`. This `admin:*` namespace is a proposal,
/// not yet confirmed by a person; the name may still change before an API
/// key issuer documents or relies on it.
pub(crate) fn admin_scope_for_method(method: &axum::http::Method) -> &'static str {
    use axum::http::Method;
    if matches!(method, &Method::GET | &Method::HEAD | &Method::OPTIONS) {
        "admin:read"
    } else {
        "admin:write"
    }
}

// SPEC-5.152 SPEC-5.153: 401 when unauthenticated, 403 when the role string is
// not allowed, 403 when a `psa_` key's scopes don't cover this method's
// `admin:read`/`admin:write`.
/// Extractor for requiring a specific role
#[derive(Clone)]
pub struct RequireRole<R: RoleRequirement>(pub CurrentUser, std::marker::PhantomData<R>);

impl<S, R> axum::extract::FromRequestParts<S> for RequireRole<R>
where
    S: Send + Sync,
    R: RoleRequirement,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let auth_state = parts
            .extensions
            .get::<AuthState>()
            .cloned()
            .unwrap_or_default();

        let user = user_or_auth_error(&auth_state, bearer_outcome(parts))?;
        let user_role = user.role.as_str();
        if !R::allowed_roles().contains(&user_role) {
            return Err(
                AppError::Forbidden("You do not have permission to do that".to_string()).into(),
            );
        }
        // A `psa_` key inherits the minting user's role unconditionally;
        // without this check a key scoped to e.g. `tickets:read` would reach
        // every RequireRole-gated route the minting admin can reach. Session
        // and OIDC callers carry no ApiKeyScopes extension and are
        // unaffected.
        if let Some(ApiKeyScopes(held)) = parts.extensions.get::<ApiKeyScopes>() {
            let needed = admin_scope_for_method(&parts.method);
            if !scope_permits(held, needed) {
                tracing::debug!(required = needed, "api key refused: scope not held");
                return Err(AppError::Forbidden(format!(
                    "This API key lacks the '{needed}' scope"
                ))
                .into());
            }
        }
        Ok(RequireRole(user, std::marker::PhantomData))
    }
}

// SPEC-5.153: role allow-lists for Admin, SuperAdmin, Manager, Finance gates.
/// Admin role requirement
pub struct AdminRoles;
impl RoleRequirement for AdminRoles {
    fn allowed_roles() -> &'static [&'static str] {
        &["super_admin", "admin"]
    }
}

/// `RequireAdmin` + `RequireAuth` collapsed into one
/// extractor. Saves the `RequireAuth(u): RequireAuth, _admin: RequireAdmin`
/// pair from spelling out the role guard alongside the user grab
/// every admin-gated handler had to spell out before. Yields the
/// `CurrentUser` directly via `RequireAdminUser(user): RequireAdminUser`.
#[derive(Clone)]
pub struct RequireAdminUser(pub CurrentUser);

impl<S> axum::extract::FromRequestParts<S> for RequireAdminUser
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        // Delegate to RequireAdmin so the role list stays a single
        // source of truth. Unwrap the tuple to drop the PhantomData
        // tail; consumers only ever want the user.
        let RequireRole(user, _) = RequireAdmin::from_request_parts(parts, state).await?;
        Ok(Self(user))
    }
}

/// Super-admin role requirement. The narrowest gate: only the platform
/// operator role, never a tenant `admin`. Use it for cross-tenant
/// administrative surfaces (e.g. the `/tenants` CRUD routes) so the
/// "super admin only" rule lives in the route signature instead of a
/// hand-rolled `if user.role != UserRole::SuperAdmin` block in every
/// handler.
pub struct SuperAdminRoles;
impl RoleRequirement for SuperAdminRoles {
    fn allowed_roles() -> &'static [&'static str] {
        &["super_admin"]
    }
}

/// Manager role requirement
pub struct ManagerRoles;
impl RoleRequirement for ManagerRoles {
    fn allowed_roles() -> &'static [&'static str] {
        &["super_admin", "admin", "manager"]
    }
}

/// Finance role requirement
pub struct FinanceRoles;
impl RoleRequirement for FinanceRoles {
    fn allowed_roles() -> &'static [&'static str] {
        &["super_admin", "admin", "finance"]
    }
}

/// Helper type aliases for common role requirements
pub type RequireSuperAdmin = RequireRole<SuperAdminRoles>;
pub type RequireAdmin = RequireRole<AdminRoles>;
pub type RequireManager = RequireRole<ManagerRoles>;
pub type RequireFinance = RequireRole<FinanceRoles>;

// Per-tenant module enable/disable runtime gate ----------------

/// Trait carrying the static module name a `RequireModuleEnabled<G>`
/// gate checks. One unit struct + one trait impl per gated module.
/// The blanket `FromRequestParts` below does the DB lookup.
pub trait ModuleGate: Send + Sync + 'static {
    const NAME: &'static str;
    /// Human noun for the 404 message. `NAME` is the `module_config` key
    /// (`rmm_integration`), which must not reach a user.
    const LABEL: &'static str;
}

/// Extractor that authenticates the caller AND verifies their tenant
/// has the named module enabled via `module_config.is_enabled`. When
/// the module is disabled (or has no row), returns `404 NotFound` so a
/// probing client can't distinguish a disabled feature from an
/// unmounted route.
///
/// Use the per-module type aliases below (`RequireBilling`, etc.) so
/// the module name is compile-time bound to the extractor type, not a
/// magic string in every handler signature.
///
/// **Core modules are NOT gated.** `ticketing`, `contacts`,
/// `notifications`, and portal authentication keep working regardless
/// of `module_config.is_enabled`. The gateable taxonomy is
/// `billing`, `projects`, `calendar`, `contracts`, `assets`,
/// `knowledge_base`, `rmm_integration`, `reports`, `time_tracking`,
/// `timesheets`.
///
/// The extractor reads an `Arc<SettingsService>` from the request's
/// extensions; `create_api_router` adds it via `.layer(Extension(...))`.
// SPEC-5.152 SPEC-5.154: auth first, then settings lookup; disabled or missing row is 404.
#[derive(Clone, Debug)]
pub struct RequireModuleEnabled<G: ModuleGate> {
    pub user: CurrentUser,
    _gate: std::marker::PhantomData<G>,
}

impl<G: ModuleGate, S> axum::extract::FromRequestParts<S> for RequireModuleEnabled<G>
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        // First require authentication; share the same AuthState path
        // as RequireAuth so misconfigured handlers fail-closed on auth
        // before ever touching the gate. `user_or_auth_error`
        // maps a tombstoned row to 410 Gone before falling to 401.
        let auth_state = parts
            .extensions
            .get::<AuthState>()
            .cloned()
            .unwrap_or_default();
        let user = user_or_auth_error(&auth_state, bearer_outcome(parts))?;

        // Read the SettingsService from request extensions. Wired in
        // via `.layer(Extension(settings_service))` on the API v1
        // router; if the layer is missing this fails to compile-link
        // at runtime (which is acceptable - the router setup is one
        // place, easy to spot).
        let settings = parts
            .extensions
            .get::<std::sync::Arc<crate::modules::settings::SettingsService>>()
            .cloned()
            .ok_or_else(|| {
                AppError::Internal(
                    "SettingsService extension missing; routing wiring bug".to_string(),
                )
            })?;

        let enabled = settings
            .is_module_enabled(super::tenant::TenantScoped::tenant(&user), G::NAME)
            .await?;
        if !enabled {
            return Err(AppError::NotFound(format!("{} module", G::LABEL)).into());
        }
        Ok(Self {
            user,
            _gate: std::marker::PhantomData,
        })
    }
}

/// Declare a gated module: defines a unit struct, implements
/// `ModuleGate` on it, and exposes a `RequireFoo` type alias for the
/// extractor.
macro_rules! gated_module {
    ($struct_name:ident, $module_name:expr, $label:expr, $alias:ident) => {
        pub struct $struct_name;
        impl ModuleGate for $struct_name {
            const NAME: &'static str = $module_name;
            const LABEL: &'static str = $label;
        }
        pub type $alias = RequireModuleEnabled<$struct_name>;
    };
}

// SPEC-5.155: the gateable module names and their 404 labels.
gated_module!(BillingModule, "billing", "Billing", RequireBilling);
gated_module!(ProjectsModule, "projects", "Projects", RequireProjects);
gated_module!(CalendarModule, "calendar", "Calendar", RequireCalendar);
gated_module!(ContractsModule, "contracts", "Contracts", RequireContracts);
gated_module!(AssetsModule, "assets", "Assets", RequireAssets);
gated_module!(
    KnowledgeBaseModule,
    "knowledge_base",
    "Knowledge base",
    RequireKnowledgeBase
);
gated_module!(RmmModule, "rmm_integration", "RMM integration", RequireRmm);
gated_module!(ReportsModule, "reports", "Reports", RequireReports);
gated_module!(
    TimeTrackingModule,
    "time_tracking",
    "Time tracking",
    RequireTimeTracking
);
// Timesheets are separate from `time_tracking` on purpose. Logging
// time is not the same feature as submitting a week of it for approval: a
// one-person MSP still logs and still bills, it just has nobody to submit to.
// The timesheet routes carry BOTH gates, so turning time tracking off still
// takes the timesheets with it.
gated_module!(
    TimesheetsModule,
    "timesheets",
    "Timesheets",
    RequireTimesheets
);

// ── Bunyip RS helper ─────────────────────────────────────────────────────────

/// Resolve a Bunyip-issued at+jwt claim set into an `AuthState`.
///
/// First looks up the local users row by `claims.sub` (which equals bunyip's
/// internal user UUID). On first sight of a new sub, calls bunyip's
/// `/oauth2/userinfo` to get `email`, then JIT-inserts a row into
/// `public.users`.
///
/// `tenant_id` falls back to `OIDC_DEFAULT_TENANT_ID` (or the all-zeros UUID
/// with a 1 in the low bits, matching `auth::bootstrap::default_tenant_id`)
/// per docs §3.3: multi-tenant claim plumbing is out of scope for v1.
///
/// Returns `None` when the user can't be resolved AND can't be created, or
/// when the resolved principal fails `AuthService::ensure_principal_usable`
/// (inactive user / non-active tenant). The caller treats `None` as
/// "drop the bunyip path" and falls back to legacy.
// SPEC-5.156: userinfo fetched only when local state is insufficient.
async fn ensure_user_from_bunyip(
    auth_service: &Arc<AuthService>,
    tenants: Option<&Arc<crate::modules::tenants::TenantService>>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    verifier: &BunyipVerifier,
    bearer: &str,
    claims: &super::oidc_rs::AtClaims,
) -> (Option<AuthState>, Option<AppError>) {
    let Some(sub) = uuid::Uuid::parse_str(&claims.sub).ok() else {
        return (None, None);
    };

    // Orgs live in Mokosh (Bunyip is a personal-subscription IdP with
    // no org concept), so the tenant is resolved from Mokosh's own membership
    // state, NOT a token claim. Priority: a pending invite for the user's
    // verified email wins; else their existing placement; else a brand-new user
    // gets their own `personal` tenant (self-signup). Email/name come from
    // /oauth2/userinfo (the at+jwt carries no email claim).
    //
    // `/oauth2/userinfo` is a network round-trip to Bunyip, and this
    // path runs on EVERY authenticated request. Fetching it unconditionally made
    // each request wait on Bunyip; the dashboard fires several API calls on
    // refresh, so the round-trips compounded into a multi-second, main-thread-idle
    // stall that looked like a Dioxus render freeze but is pure I/O wait. userinfo
    // is only needed to JIT-provision a first-sight user, back-fill a user stuck
    // in the legacy default tenant, or match a pending invite (all keyed on the
    // IdP email/name). An already-provisioned, already-placed user with no pending
    // invite needs none of it: `place_bunyip_user` resolves them from local state
    // with `None` email/name, still running the principal gate and the
    // role reconcile. Skip the hop for that (overwhelmingly common) case.
    //
    // The decision below is made from local state, and that state is
    // exactly what `place_bunyip_user` needs next. Carry it across instead of
    // re-reading it (the skip path used to read `users` twice and
    // `tenant_invitations` once, then throw all three results away).
    let (email, email_verified, given_name, family_name) =
        match place_bunyip_user_from_local_state(auth_service, tenants, invitations, sub, claims)
            .await
        {
            LocalPlacement::Placed(outcome) => return *outcome,
            LocalPlacement::UserinfoNeeded => {
                let info = verifier.userinfo(bearer).await;
                // Bind the userinfo response to the verified at+jwt by
                // asserting `info.sub == claims.sub` before reading any other field.
                // Without this guard a misbehaving / compromised /oauth2/userinfo
                // response (load-balancing bug at the OP, attacker-influenced
                // response, etc.) injects ANOTHER user's `email` / `email_verified` /
                // `given_name` / `family_name` into the JIT row keyed on `claims.sub`.
                // The at+jwt's signature is already validated; sub is the canonical
                // join key. Drop the userinfo response (treat as unverified email + no
                // name hints) on mismatch so we never JIT a wrong-identity row, but
                // keep the request alive so a transient OP glitch does not 401 the
                // user across the whole site.
                // SPEC-5.159: userinfo must be for the verified sub; absent email_verified is false below.
                let info = info.filter(|i| {
                    if i.sub == claims.sub {
                        true
                    } else {
                        tracing::warn!(
                            claims_sub = %claims.sub,
                            userinfo_sub = %i.sub,
                            "userinfo sub does not match at+jwt sub; dropping userinfo claims"
                        );
                        false
                    }
                });
                let email = info.as_ref().and_then(|i| i.email.clone());
                let email_verified = info
                    .as_ref()
                    .and_then(|i| i.email_verified)
                    .unwrap_or(false);
                // Standard profile claims off the same userinfo round-trip.
                // Bunyip emits them only when the at+jwt's scope set covers `profile`
                // AND the bunyip-side column is non-NULL; absent here
                // means either "scope not requested" or "user has not filled it in",
                // in both cases the JIT path falls back to `synthetic_name_from_email`.
                let given_name = info.as_ref().and_then(|i| i.given_name.clone());
                let family_name = info.as_ref().and_then(|i| i.family_name.clone());
                // Nothing is carried across on this branch: the userinfo
                // response can change the placement answer, so the full path
                // re-resolves from scratch exactly as it always did.
                (email, email_verified, given_name, family_name)
            }
        };

    place_bunyip_user_with_rejection(
        auth_service,
        tenants,
        invitations,
        sub,
        email,
        email_verified,
        given_name,
        family_name,
        claims,
    )
    .await
}

/// How far [`place_bunyip_user_from_local_state`] got.
pub enum LocalPlacement {
    /// Local state was enough: the caller is placed (or rejected by the
    /// principal gate) with no `/oauth2/userinfo` hop. The second
    /// half is the gate's own error when it refused, so the middleware can
    /// answer its 403 (this path used to keep only the state, and
    /// an inactive user placed in a real tenant, the everyday shape, got a
    /// bare 401 with nothing in the log). Boxed so the `AuthState` (which
    /// carries a whole `CurrentUser`) does not set the size of the empty
    /// `UserinfoNeeded` variant.
    Placed(Box<(Option<AuthState>, Option<AppError>)>),
    /// Local state was not enough - a first-sight user, a user stuck in the
    /// legacy default tenant, a placeholder email, or a waiting invite - so the
    /// caller must fetch `/oauth2/userinfo` and run the full path.
    UserinfoNeeded,
}

/// The whole userinfo-free request path, in two statements.
///
/// `resolve_bunyip_caller` reads the caller's `users` row and the waiting-invite
/// flag in one statement, and hands that row straight to `place_bunyip_caller`,
/// which used to re-read both. The only other statement left is the tenant
/// gate, which folds the status check and the entitlement
/// check into one `LEFT JOIN` (budget restored from three to two);
/// both are security-relevant and deliberately still run on every request.
///
/// Public because it is the branch production takes for an already-provisioned
/// caller, and the query-budget regression test
/// (`tests/suites/bunyip_query_budget.rs`) asserts its cost directly.
// SPEC-5.156 SPEC-5.158 SPEC-5.170: no-userinfo path; read failure places without userinfo; grant tokens go grantee.
pub async fn place_bunyip_user_from_local_state(
    auth_service: &Arc<AuthService>,
    tenants: Option<&Arc<crate::modules::tenants::TenantService>>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    sub: uuid::Uuid,
    claims: &super::oidc_rs::AtClaims,
) -> LocalPlacement {
    let principal = match resolve_bunyip_caller(auth_service, invitations, sub, claims).await {
        UserinfoDecision::Needed => return LocalPlacement::UserinfoNeeded,
        UserinfoDecision::Rejected(e) => return LocalPlacement::Placed(Box::new((None, Some(e)))),
        // The local read failed (a transient DB error), which is not
        // the same thing as reading no row - the caller may well already be
        // placed. Fall straight to `place_bunyip_caller` with no pre-resolved
        // principal and no userinfo hints, the same shortcut the `Skip` arm
        // below takes for the common case, rather than forcing the
        // `/oauth2/userinfo` round trip the fast path exists to skip.
        UserinfoDecision::ReadFailed => {
            return LocalPlacement::Placed(Box::new(
                place_bunyip_caller(
                    auth_service,
                    tenants,
                    invitations,
                    sub,
                    None,
                    false,
                    // The at+jwt carries given_name /
                    // family_name under the `profile` scope now, so a profile
                    // edit on bunyip propagates to a placed user even on the
                    // userinfo-free path. The name-refresh drift check in
                    // `place_bunyip_caller` leaves the stored value untouched
                    // when the hint is `None` or empty, so a pre-profile-claim
                    // token (no claim) is identical to today's behavior.
                    claims.given_name.clone(),
                    claims.family_name.clone(),
                    claims,
                    None,
                )
                .await,
            ));
        }
        UserinfoDecision::Skip(principal) => *principal,
    };
    // Keep grant-scoped tokens off the owner path on
    // the FAST path too. `place_bunyip_user_with_rejection` (the userinfo-
    // needed dispatcher above `place_bunyip_caller`) already branches to
    // `place_grantee_caller` when the token carries a
    // `mokosh_grant_account_id` claim; the same branch was missing here,
    // so a subsequent request from a grantee with an already-placed row
    // hit `place_bunyip_caller` (owner path), which runs
    // `effective_role_from_bunyip` and promoted the grantee's role to
    // Admin. That is a full-privilege escalation on every request the
    // grantee makes: a `read_only` grant becomes an `admin` users row
    // within one round-trip. `place_grantee_caller`
    // reuses the resolved principal when it already sits in the granted
    // tenant and re-reads only otherwise.
    if claims.mokosh_grant_account_id.is_some() {
        return LocalPlacement::Placed(Box::new(
            place_grantee_caller(
                auth_service,
                sub,
                // No userinfo on the fast path: an existing placement
                // reconciles from the grant claim and the row, no name
                // hints needed.
                None,
                false,
                None,
                None,
                claims,
                Some(principal),
            )
            .await,
        ));
    }
    LocalPlacement::Placed(Box::new(
        place_bunyip_caller(
            auth_service,
            tenants,
            invitations,
            sub,
            // No userinfo, so no email hint; the placeholder repair stays a
            // no-op on this path. The at+jwt now
            // carries given_name / family_name under the `profile` scope, so
            // the name-refresh drift check fires for a placed user without
            // the `/oauth2/userinfo` round-trip the fast path exists
            // to skip. A pre-profile-claim token has `None` on both and the
            // behaviour matches the old no-op path exactly.
            None,
            false,
            claims.given_name.clone(),
            claims.family_name.clone(),
            claims,
            Some(principal),
        )
        .await,
    ))
}

/// What `resolve_bunyip_caller` decided, and the state it read to
/// decide it. `Skip` carries the caller forward so `place_bunyip_caller` does
/// not read the same rows again.
enum UserinfoDecision {
    Needed,
    /// The local `users` read itself failed (a transient DB error),
    /// distinct from `Needed`'s "read succeeded and found no row". Treated as
    /// "assume already placed, do not re-provision": a wrongly-skipped
    /// JIT/placement pass on a genuinely new user self-corrects on their very
    /// next request once the read succeeds, while forcing the userinfo round
    /// trip on every request for the duration of a DB outage does not
    /// self-correct until the outage ends.
    ReadFailed,
    /// The row exists and the principal gate refused it. Decided
    /// before any placement question, so a refused principal is never
    /// re-homed or provisioned on its way to the refusal.
    Rejected(AppError),
    // Boxed: the principal carries a whole `User`, and `Needed` (the rarer but
    // still routine variant) would otherwise pay for it on every request.
    Skip(Box<BunyipPrincipal>),
}

/// Whether the Bunyip RS path must fetch `/oauth2/userinfo` for this request
/// userinfo is a per-request network hop to Bunyip; it is only needed
/// to JIT-provision a first-sight user, back-fill a user stuck in the legacy
/// default tenant, or match a pending invite - all of which key on the IdP
/// email/name. An already-provisioned user placed in a real tenant with no
/// pending invite needs none of it and is resolved from local state, so the hop
/// is skipped for that (overwhelmingly common) case. Every check runs
/// off one local `users` read - cheap next to the round-trip it avoids.
pub async fn bunyip_userinfo_needed(
    auth_service: &Arc<AuthService>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    sub: uuid::Uuid,
    claims: &super::oidc_rs::AtClaims,
) -> bool {
    matches!(
        resolve_bunyip_caller(auth_service, invitations, sub, claims).await,
        UserinfoDecision::Needed
    )
}

/// The decision above, plus the state it was made from.
///
/// One statement, one pool checkout: [`AuthService::find_bunyip_principal`]
/// reads the caller's `users` row and the "is an invite waiting" flag together.
/// Everything after that is a pure function of that row, so a `Skip` hands the
/// row straight to [`place_bunyip_caller`] rather than making it re-read.
// SPEC-5.156 SPEC-5.157 SPEC-5.158: gate and grant check precede placement; read error is warned, not Needed.
async fn resolve_bunyip_caller(
    auth_service: &Arc<AuthService>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    sub: uuid::Uuid,
    claims: &super::oidc_rs::AtClaims,
) -> UserinfoDecision {
    // A token carrying a `mokosh_grant_account_id`
    // claim runs the GRANTEE resolver instead of the owner path below.
    // The two gate on different things (the owner path reads the
    // caller's own tenancy; the grantee path reads the mirror and the
    // target tenant's placement) and only one applies to a given
    // request. Runs before the owner-path `find_bunyip_principal` so a
    // first-sight grantee without a Mokosh account of their own does
    // not fall through the owner path's "no placement, no invite"
    // refusal.
    if let Some(target_slug) = claims.mokosh_grant_account_id.as_deref() {
        return resolve_grantee_caller(auth_service, sub, target_slug, claims).await;
    }

    // First sight: no local row yet, so the user must be JIT-provisioned (needs
    // email + name from userinfo).
    let principal = match auth_service.find_bunyip_principal(sub).await {
        Ok(Some(principal)) => principal,
        Ok(None) => return UserinfoDecision::Needed,
        // A read error is NOT "no placement". Collapsing it into
        // `Needed` forced the `/oauth2/userinfo` round trip the fast path exists to
        // skip on every request for as long as the error recurs (a DB pool
        // exhaustion or statement timeout), even for an already-placed user.
        Err(e) => {
            tracing::warn!(error = %e, sub = %sub, "bunyip principal lookup failed");
            return UserinfoDecision::ReadFailed;
        }
    };
    // The principal gate runs on the row as read, BEFORE
    // the placement decisions below. Every branch after this one can move
    // the user (the default-tenant backfill and an invite both re-home, and
    // the backfill provisions a personal tenant first), and `place_bunyip_caller`
    // used to run the gate only after those writes: an inactive user's
    // request re-homed the row and only then was refused, which left the
    // legacy token, whose `tid` still named the old tenant, answering 404
    // "User not found" instead of the gate's 403. A refused principal now
    // causes no side effect at all. The `Skip` path relies on this having
    // run, so `place_bunyip_caller` does not gate a pre-resolved row twice.
    if let Err(e) = auth_service.ensure_principal_usable(&principal.user).await {
        tracing::info!(
            error = %e,
            user = %principal.user.id,
            tenant_id = %principal.user.tenant_id,
            "rejecting bunyip principal"
        );
        return UserinfoDecision::Rejected(e);
    }
    // If the token carries a `mokosh_grant_account_id`
    // claim, check the mirror BEFORE any placement decision below. A
    // revoked grant is refused within the parent ticket's 30-second
    // stale-window budget rather than at the next `at+jwt` refresh;
    // gates like `ensure_principal_usable` above handle the user's own
    // tenancy, but a grantee's access to a DIFFERENT tenant is the
    // grant's own gate. Runs after the principal gate so an inactive
    // grantee gets the same "not active" refusal a non-grant caller
    // would (no need to double-log a grant refusal on a user Bunyip
    // has already told us about).
    if let Err(e) = auth_service
        .ensure_grant_still_active_if_claimed(claims)
        .await
    {
        tracing::info!(
            error = %e,
            user = %principal.user.id,
            "rejecting bunyip principal on inactive mokosh grant"
        );
        return UserinfoDecision::Rejected(e);
    }
    let (tenant, role) = &principal.placement;
    // Stuck in the legacy default tenant: re-home them to their own
    // personal tenant via the full placement path.
    if is_stuck_in_default(Some(*tenant), default_bunyip_tenant_id(), role, false) {
        return UserinfoDecision::Needed;
    }
    // The row still carries the `{sub}@unresolved.invalid` JIT
    // placeholder, so it holds no usable address (every mokosh email to it
    // bounces) and no invite can ever match it. Only userinfo can tell us
    // whether bunyip has since verified the address, so keep fetching it until
    // the row is repaired. This costs the userinfo hop for as long as the user
    // stays unverified, which is a bounded, self-clearing state.
    if is_unresolved_placeholder_email(&principal.user.email) {
        return UserinfoDecision::Needed;
    }
    // A pending invite for the user's verified email re-homes them, so the full
    // path must run. Match on the user's LOCAL verified email (no userinfo): a
    // JIT row carries a verified email only when the IdP reported it verified,
    // which is exactly the condition the invite-consumption path already requires
    // (place_bunyip_user gates the invite match on `email_verified`).
    // `has_pending_invite` already encodes the `email_verified_at IS NOT NULL`
    // half of that gate. The `invitations` check stays because a wiring without
    // the service handles no invites at all, and must not start now.
    if invitations.is_some() && principal.has_pending_invite {
        return UserinfoDecision::Needed;
    }
    UserinfoDecision::Skip(Box::new(principal))
}

/// The resolver for a grant token. Reads the
/// mirror to gate on grant activeness, resolves the target tenant
/// from the slug, and either returns the existing placement in that
/// tenant (Skip) or asks the outer middleware for userinfo (Needed)
/// so [`place_grantee_caller`] can JIT-provision the row.
///
/// A tenant slug that does not resolve is refused as Forbidden with
/// the same copy the owner-path grant gate uses: the token carries a
/// grant claim naming a Mokosh tenant Mokosh does not know about, so
/// from the caller's point of view the grant is not active on this
/// instance.
// SPEC-5.171: grant gate first; unresolved slug is 403; lookup errors request userinfo.
async fn resolve_grantee_caller(
    auth_service: &Arc<AuthService>,
    sub: uuid::Uuid,
    target_slug: &str,
    claims: &super::oidc_rs::AtClaims,
) -> UserinfoDecision {
    // The grant gate runs FIRST: a revoked grantee never sees any
    // downstream read (no tenant resolve, no placement lookup) whose
    // failure could leak information about whose tenant is being
    // named.
    if let Err(e) = auth_service
        .ensure_grant_still_active_if_claimed(claims)
        .await
    {
        tracing::info!(error = %e, sub = %sub, "rejecting bunyip grantee on inactive mokosh grant");
        return UserinfoDecision::Rejected(e);
    }
    let target_tenant = match auth_service.resolve_tenant_slug_opt(target_slug).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            tracing::info!(
                target_slug = %target_slug,
                sub = %sub,
                "grant target slug does not resolve to a Mokosh tenant"
            );
            return UserinfoDecision::Rejected(AppError::Forbidden(
                "Access to this organization is not active".to_string(),
            ));
        }
        Err(e) => {
            tracing::warn!(error = %e, sub = %sub, "grant target slug lookup failed");
            return UserinfoDecision::Needed;
        }
    };
    let principal = match auth_service
        .find_bunyip_principal_in_tenant(sub, target_tenant)
        .await
    {
        Ok(Some(p)) => p,
        // No placement yet: JIT-provision on the userinfo path so
        // `place_grantee_caller` has an email + name to seed the row.
        Ok(None) => return UserinfoDecision::Needed,
        Err(e) => {
            tracing::warn!(error = %e, sub = %sub, tenant_id = %target_tenant, "grantee principal lookup failed");
            return UserinfoDecision::Needed;
        }
    };
    // The row already exists in the granted tenant. Gate on its
    // status, then hand it to the caller. A placeholder
    // email still needs userinfo so the row can be repaired.
    if let Err(e) = auth_service.ensure_principal_usable(&principal.user).await {
        tracing::info!(
            error = %e,
            user = %principal.user.id,
            tenant_id = %principal.user.tenant_id,
            "rejecting bunyip grantee principal"
        );
        return UserinfoDecision::Rejected(e);
    }
    if is_unresolved_placeholder_email(&principal.user.email) {
        return UserinfoDecision::Needed;
    }
    UserinfoDecision::Skip(Box::new(principal))
}

/// The placement path for a grant token. Called
/// from [`place_bunyip_user_with_rejection`] when the token carries a
/// `mokosh_grant_account_id` claim. Distinct from
/// [`place_bunyip_caller`] because a grantee is placed in a tenant
/// they do not own at the grant's role, with no invite consumption,
/// no personal-tenant provisioning, and no single-tenancy admin floor.
///
/// The grant gate runs first (so this function is safe to call
/// directly from a test that skipped [`resolve_bunyip_caller`]),
/// then the slug resolves to the target tenant. An existing
/// placement in that tenant carries whatever role was written the
/// last time this ran; a fresh grant re-syncs it in the same shape
/// the `bunyip_role` reconcile uses on the owner path.
/// Absent placement is JIT-provisioned via
/// [`AuthService::place_grantee_user`], which is where the fresh
/// `users.id` + `bunyip_user_id = sub` axis comes from.
// SPEC-5.170 SPEC-5.171 SPEC-5.172 SPEC-5.173: grant gate, slug, role mapping, verified-email JIT.
#[allow(clippy::too_many_arguments)]
async fn place_grantee_caller(
    auth_service: &Arc<AuthService>,
    sub: uuid::Uuid,
    email: Option<String>,
    email_verified: bool,
    given_name: Option<String>,
    family_name: Option<String>,
    claims: &super::oidc_rs::AtClaims,
    resolved: Option<BunyipPrincipal>,
) -> (Option<AuthState>, Option<AppError>) {
    if let Err(e) = auth_service
        .ensure_grant_still_active_if_claimed(claims)
        .await
    {
        return (None, Some(e));
    }
    let Some(target_slug) = claims.mokosh_grant_account_id.as_deref() else {
        // The caller checked before dispatching to this function, so
        // reaching here is a programmer error rather than a runtime
        // one; a warn line is enough for observability.
        tracing::warn!(sub = %sub, "place_grantee_caller called without a grant claim");
        return (None, None);
    };
    let target_tenant = match auth_service.resolve_tenant_slug_opt(target_slug).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                None,
                Some(AppError::Forbidden(
                    "Access to this organization is not active".to_string(),
                )),
            )
        }
        Err(e) => {
            // The old `_ =>` collapsed Err into the same
            // 403 as Ok(None), so a DB fault on the slug lookup read
            // as "unknown slug" with no breadcrumb. Log and surface
            // Internal so the operator can tell the two apart; the
            // caller still refuses the request.
            tracing::warn!(slug = %target_slug, error = %e, "place_grantee_caller: tenant slug lookup failed");
            return (None, Some(e));
        }
    };

    // Map the grant vocab to a Mokosh role. An unknown value is
    // refused rather than silently falling to Technician: a grant
    // that reaches this codepath was minted by Bunyip out of the
    // shared vocabulary, so an unmapped value means Bunyip and
    // Mokosh disagree on the vocabulary and the request must not
    // proceed under a guess.
    let vocab = claims.mokosh_grant_role.as_deref().unwrap_or("");
    let grant_role = match map_grant_role(vocab) {
        Some(r) => r,
        None => {
            tracing::info!(
                sub = %sub,
                target = %target_slug,
                grant_role = %vocab,
                "unknown mokosh_grant_role vocabulary value; refusing"
            );
            return (
                None,
                Some(AppError::Forbidden(
                    "Access to this organization is not active".to_string(),
                )),
            );
        }
    };

    // The pre-resolved principal is only the grantee's row when it was read from the granted tenant.
    let principal_in_target = match resolved.filter(|p| p.user.tenant_id == target_tenant) {
        Some(p) => Ok(Some(p)),
        None => {
            auth_service
                .find_bunyip_principal_in_tenant(sub, target_tenant)
                .await
        }
    };
    let user = match principal_in_target {
        Ok(Some(principal)) => {
            if let Err(e) = auth_service.ensure_principal_usable(&principal.user).await {
                return (None, Some(e));
            }
            let mut user = principal.user;
            // Reconcile the grant role onto the row. The shape mirrors
            // the `set_user_role` write for the owner path: the
            // request runs with the token-derived role regardless, and
            // a failed persist is a debug log, not a rejection.
            if user.role != grant_role {
                if let Err(e) = auth_service
                    .set_user_role(user.tenant_id, user.id, grant_role)
                    .await
                {
                    tracing::warn!(error = %e, sub = %sub, "grantee role reconcile failed (request still uses grant role)");
                }
                user.role = grant_role;
            }
            user
        }
        _ => {
            // First-sight grantee: JIT-provision the row in the
            // granted tenant. Needs a verified email so the row is not
            // seeded under a placeholder that would then need
            // placeholder-email repair on the very next request; refuse rather than
            // insert a placeholder because the owner-path placeholder
            // only exists to keep first-sight users addressable while
            // Bunyip verifies them, and a grantee whose Bunyip email
            // is not verified is not yet a Bunyip identity worth
            // placing in someone else's tenant.
            let addr = match (email.as_deref(), email_verified) {
                (Some(em), true) if !em.trim().is_empty() => em.to_string(),
                _ => {
                    tracing::info!(
                        sub = %sub,
                        target = %target_slug,
                        has_email = email.as_deref().is_some_and(|s| !s.trim().is_empty()),
                        email_verified = email_verified,
                        "grantee JIT provision refused: no verified email from userinfo"
                    );
                    // Return a specific 403 so the SPA
                    // does not paint the generic "You don't have permission"
                    // copy over a refusal whose cause is logged. The message
                    // does NOT tell the grantee to verify their email in
                    // Bunyip: on the current wire their address IS verified,
                    // but bunyip's userinfo only returns `email` /
                    // `email_verified` under the `email` scope, so a grantee
                    // reading "verify in Bunyip" is sent to the one place
                    // the fix is not. The support-facing wording names the
                    // shape so a support agent can trace the right layer.
                    return (
                        None,
                        Some(AppError::Forbidden(
                            "Couldn't confirm your identity for this shared account. Contact \
                             the account owner or support with the time of this attempt so \
                             they can check the server log."
                                .to_string(),
                        )),
                    );
                }
            };
            match auth_service
                .place_grantee_user(
                    sub,
                    target_tenant,
                    grant_role,
                    &addr,
                    given_name.as_deref(),
                    family_name.as_deref(),
                    email_verified,
                )
                .await
            {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(error = %e, sub = %sub, "grantee JIT provision failed");
                    // A JIT WRITE failure is distinct
                    // from the unverified-email refusal above (unique-index
                    // race, constraint, transient DB error). Same generic-
                    // 403 override reasoning; copy says "try again" rather
                    // than "verify your email".
                    return (
                        None,
                        Some(AppError::Forbidden(
                            "Couldn't place you in this shared account. Try switching again \
                             in a moment; if it keeps failing, ask the account owner to \
                             re-share it with you."
                                .to_string(),
                        )),
                    );
                }
            }
        }
    };

    let tenant_id = user.tenant_id;
    (
        Some(AuthState::authenticated(user.to_current_user(), tenant_id)),
        None,
    )
}

/// The testable core of the bunyip login path. Given the verified
/// `sub` plus the `email` / `email_verified` resolved from userinfo, resolve
/// which Mokosh tenant the user belongs to (invite > existing placement >
/// personal self-signup, with the default-tenant backfill), JIT-mirror
/// the user, accept any consumed invite, reconcile the Bunyip role, and return
/// the `AuthState`. Split out of [`ensure_user_from_bunyip`] (which owns the
/// verifier / userinfo call) so this placement logic is integration-testable
/// without a live OIDC verifier.
// `place_bunyip_user`'s arg count is one over clippy's default
// threshold (8 vs 7) because each `email_verified` / `given_name` /
// `family_name` value is read straight off the userinfo response and bundling
// them into a synthetic struct would force every call site (production + 7
// integration tests) to construct that struct from the same fields. Suppress
// here rather than refactor; the surface is internal to the auth module.
#[allow(clippy::too_many_arguments)]
/// Backward-compatible wrapper: discards any principal-rejection reason and
/// returns only the resolved `AuthState`. The bunyip_login integration test
/// suite calls this directly and does not need the rejection detail.
pub async fn place_bunyip_user(
    auth_service: &Arc<AuthService>,
    tenants: Option<&Arc<crate::modules::tenants::TenantService>>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    sub: uuid::Uuid,
    email: Option<String>,
    email_verified: bool,
    given_name: Option<String>,
    family_name: Option<String>,
    claims: &super::oidc_rs::AtClaims,
) -> Option<AuthState> {
    place_bunyip_user_with_rejection(
        auth_service,
        tenants,
        invitations,
        sub,
        email,
        email_verified,
        given_name,
        family_name,
        claims,
    )
    .await
    .0
}

/// Variant that returns both the resolved `AuthState` AND any principal
/// rejection reason (deactivated user / suspended tenant). The middleware
/// uses this so it can short-circuit the request with the AppError's own
/// 403 response instead of dropping to a generic 401 the SPA reads as
/// "session expired" and loops on.
#[allow(clippy::too_many_arguments)]
// SPEC-5.170: any mokosh_grant_account_id claim routes to the grantee path.
pub async fn place_bunyip_user_with_rejection(
    auth_service: &Arc<AuthService>,
    tenants: Option<&Arc<crate::modules::tenants::TenantService>>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    sub: uuid::Uuid,
    email: Option<String>,
    email_verified: bool,
    given_name: Option<String>,
    family_name: Option<String>,
    claims: &super::oidc_rs::AtClaims,
) -> (Option<AuthState>, Option<AppError>) {
    // A grant token takes the grantee placement
    // path. Runs BEFORE `place_bunyip_caller`, so a first-sight
    // grantee (no owner row of their own) does not trip the
    // "no placement, no invite" refusal in there. The grantee path
    // never provisions a personal tenant, never accepts an invite,
    // and never runs the single-tenancy admin floor: their role IS the
    // grant's role.
    if claims.mokosh_grant_account_id.is_some() {
        return place_grantee_caller(
            auth_service,
            sub,
            email,
            email_verified,
            given_name,
            family_name,
            claims,
            None,
        )
        .await;
    }
    place_bunyip_caller(
        auth_service,
        tenants,
        invitations,
        sub,
        email,
        email_verified,
        given_name,
        family_name,
        claims,
        None,
    )
    .await
}

/// [`place_bunyip_user`] with the local-state fast path: `resolved` is the caller
/// `resolve_bunyip_caller` already read this request. When it is `Some` and
/// the user turns out to stay in the tenant they are already in, the placement
/// and the user row are taken from it instead of being read again. `None`
/// (every test call site, and the userinfo branch) resolves from the database
/// exactly as before.
#[allow(clippy::too_many_arguments)]
// SPEC-5.160 SPEC-5.161 SPEC-5.162 SPEC-5.163 SPEC-5.164 SPEC-5.165 SPEC-5.166 SPEC-5.167 SPEC-5.168 SPEC-5.169:
// owner placement: refusal, tenant choice, best-effort side effects, post-gate, role reconcile.
async fn place_bunyip_caller(
    auth_service: &Arc<AuthService>,
    tenants: Option<&Arc<crate::modules::tenants::TenantService>>,
    invitations: Option<&Arc<crate::modules::invitations::InvitationsService>>,
    sub: uuid::Uuid,
    email: Option<String>,
    email_verified: bool,
    given_name: Option<String>,
    family_name: Option<String>,
    claims: &super::oidc_rs::AtClaims,
    resolved: Option<BunyipPrincipal>,
) -> (Option<AuthState>, Option<AppError>) {
    // A pre-resolved row already passed the principal gate in
    // `resolve_bunyip_caller`, and it stays in the tenant it was read from
    // on that path (no invite, no backfill), so gating it again below would
    // only repeat the tenant-status read the query budget counts once.
    let gated_on_resolve = resolved.is_some();
    let placement = match resolved.as_ref() {
        Some(principal) => Some(principal.placement.clone()),
        None => match auth_service.find_user_placement(sub).await {
            Ok(p) => p,
            Err(e) => {
                // A failed read must not look like "no placement": that path can refuse a real user or provision a personal tenant.
                tracing::warn!(error = %e, sub = %sub, "place_bunyip_caller: placement lookup failed; failing closed");
                return (None, None);
            }
        },
    };
    let current = placement.as_ref().map(|(t, _)| *t);

    // An invite to address X is consumed only by a Bunyip user with verified X.
    let invite = match (invitations, email.as_deref()) {
        (Some(invs), Some(em)) if email_verified => match invs.newest_pending_for(em).await {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!(error = %e, sub = %sub, "place_bunyip_caller: pending invitation lookup failed; failing closed");
                return (None, None);
            }
        },
        _ => None,
    };

    // Bunyip is no longer an onboarding
    // surface. A `sub` that has no existing `users` row AND no pending
    // invitation for the presented email is rejected here; the request
    // returns 401 upstream when `place_bunyip_user` yields `None`.
    // Users arrive via the explicit invitations flow, not silent JIT
    // creation. `placement.is_some()` covers every already-provisioned
    // user (including the stuck-in-default backfill, which is a tenant
    // rehome, not a fresh user creation).
    //
    // Carve-out for the platform admin (`bunyip_role = "admin"`): this
    // is the root/owner of the Mokosh instance in the bunyip model
    // (the root/owner user keeps a
    // Bunyip-backed login). They bootstrap the first tenant, so they
    // must be able to sign in on a fresh instance without a
    // pre-existing invitation - matches the `bootstrap_admin_*`
    // regression pins in `tests/suites/bunyip_login.rs`.
    let is_platform_admin = claims.bunyip_role.as_deref() == Some("admin");
    // The flag opens the door for a first-sight bunyip identity; the
    // verified-email conjunction stays here so an unverified address can
    // never JIT-provision a row.
    let allow_self_signup =
        crate::config::flags::ALLOW_UNINVITED_BUNYIP_SIGNUP.read() && email_verified;
    if placement.is_none() && invite.is_none() && !is_platform_admin && !allow_self_signup {
        tracing::info!(
            sub = %sub,
            email = email.as_deref().unwrap_or("<absent>"),
            "bunyip-authenticated identity has no local placement and no pending invitation; rejecting because self-signup is not allowed"
        );
        return (None, None);
    }

    // A non-admin user still parked in the shared default tenant (dumped
    // there by the pre-personal-tenant funnel) is treated like a fresh user - moved to
    // their own personal tenant - so nobody stays stuck sharing it.
    let stuck_in_default = is_stuck_in_default(
        current,
        default_bunyip_tenant_id(),
        placement.as_ref().map(|(_, r)| r.as_str()).unwrap_or(""),
        invite.is_some(),
    );

    let target = if let Some(inv) = invite.as_ref() {
        inv.tenant_id
    } else if let Some(t) = current.filter(|_| !stuck_in_default) {
        t
    } else {
        // Brand-new user (or one being backfilled off the default tenant), no
        // invite: provision their own personal tenant.
        match tenants {
            Some(svc) => match svc
                .ensure_personal_tenant(sub, given_name.as_deref(), email.as_deref())
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(error = %e, sub = %sub, "personal tenant provisioning failed");
                    return (None, None);
                }
            },
            None => default_bunyip_tenant_id(),
        }
    };

    // The target tenant may have been provisioned off the PSA path - an
    // invite into an auth/SSO-created org tenant, or an existing placement in a
    // manually-created tenant - and so never received `copy_default_config`,
    // leaving ticket creation (which needs a default ticket status + a sequence
    // row) to 500. Seed it idempotently now that `target` is resolved. The
    // personal-tenant branch above already seeded via `ensure_personal_tenant`,
    // so this is a no-op there. Best-effort: a seed failure is logged, not fatal
    // to the request (a tenant lacking config still authenticates).
    if let Some(svc) = tenants {
        if let Err(e) = svc.ensure_default_config(target).await {
            tracing::warn!(error = %e, sub = %sub, tenant_id = %target, "default config seed failed");
        }
    }

    // Re-home an already-placed user into the target tenant - invite acceptance,
    // or the backfill out of the legacy default tenant. Idempotent (a
    // no-op when they are already there); co-mingled data stays put.
    if let Some(cur) = current {
        if cur != target {
            match auth_service
                .rehome_user_between_tenants(sub, cur, target)
                .await
            {
                Ok(true) => {
                    tracing::info!(sub = %sub, tenant_id = %target, "re-homed user into tenant")
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, sub = %sub, "user re-home failed"),
            }
        }
    }

    // Resolve the local shadow row, JIT-creating it on first sight. A brand-new
    // invited user is seeded with the invite's role; otherwise the user owns
    // their own single-tenant Mokosh world so the JIT default is
    // `Admin`, not `Technician`. The Bunyip-role reconciliation below still
    // runs, but a platform admin claim now floors at `Admin`, not
    // `SuperAdmin` (see `effective_role_from_bunyip`).
    let initial_role = invite
        .as_ref()
        .and_then(|i| UserRole::from_str(&i.role))
        .unwrap_or(UserRole::Admin);
    // The pre-resolved row is only usable when the user did not move
    // (no invite, no backfill); a re-home means the row must be re-read from
    // the tenant it landed in.
    let already_loaded = resolved
        .map(|principal| principal.user)
        .filter(|user| user.tenant_id == target);
    let mut user = match already_loaded {
        Some(user) => user,
        None => match auth_service.get_user_by_id(target, sub).await {
            Ok(user) => user,
            Err(e) if !matches!(e, AppError::NotFound(_)) => {
                // Only a missing row may JIT; a DB fault must not mint a row over an existing user.
                tracing::warn!(error = %e, sub = %sub, tenant_id = %target, "place_bunyip_caller: user lookup failed; rejecting");
                return (None, None);
            }
            Err(_) => {
                // Persist the IdP-supplied email on the JIT insert ONLY when
                // the IdP reports it verified.
                // `upsert_user_from_oidc` now binds
                // `email_verified_at` to the actual `email_verified` flag, so
                // an unverified address lands with NULL instead of NOW();
                // writing the placeholder under `sub@unresolved.invalid` keeps
                // the auto-link/capture path against the real owner closed.
                let email_for_insert = match (email.clone(), email_verified) {
                    (Some(em), true) => em,
                    _ => format!("{sub}@{UNRESOLVED_EMAIL_DOMAIN}"),
                };
                // Hand the userinfo profile claims to the JIT path
                // so a bunyip-provisioned user lands with their real name on
                // first sight. Both are Option<String>; None falls back to
                // `synthetic_name_from_email` inside the service.
                match auth_service
                    .upsert_user_from_oidc(
                        sub,
                        target,
                        &email_for_insert,
                        initial_role,
                        given_name.as_deref(),
                        family_name.as_deref(),
                        email_verified,
                    )
                    .await
                {
                    Ok(u) => u,
                    Err(e) => {
                        tracing::warn!(error = %e, sub = %sub, "JIT user upsert failed");
                        return (None, None);
                    }
                }
            }
        },
    };

    // Heal a row still holding the `{sub}@unresolved.invalid`
    // placeholder now that bunyip reports a verified address. The JIT insert
    // runs once, so without this the placeholder was permanent: transactional
    // mail (login-approval codes, notifications) was addressed to a reserved
    // non-routable domain and bounced, and `email_verified_at` stayed NULL so
    // invites never matched. Only ever overwrites the placeholder, never a real
    // address; a failure is logged and the request continues (the next request
    // retries).
    if let (Some(em), true) = (email.as_deref(), email_verified) {
        if is_unresolved_placeholder_email(&user.email) {
            match auth_service
                .repair_placeholder_email(user.tenant_id, user.id, em)
                .await
            {
                Ok(repaired) => {
                    tracing::info!(sub = %sub, "repaired placeholder email from verified userinfo");
                    user = repaired;
                }
                Err(e) => {
                    tracing::warn!(error = %e, sub = %sub, "placeholder email repair failed")
                }
            }
        }
    }

    // Bunyip owns the profile names, so the local columns are a
    // read-only cache refreshed from every login's userinfo claims (the JIT
    // branch above already seeded them, so only the existing-row branch can
    // drift). This helper runs per request, not per login, so only write when
    // a non-empty hint actually differs; an absent or empty hint leaves the
    // NOT NULL column untouched.
    let first_hint = given_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let last_hint = family_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let names_drifted = first_hint.is_some_and(|f| f != user.first_name)
        || last_hint.is_some_and(|l| l != user.last_name);
    if names_drifted {
        match auth_service
            .refresh_names_from_oidc(user.tenant_id, user.id, first_hint, last_hint)
            .await
        {
            Ok(refreshed) => user = refreshed,
            // Best-effort cosmetic name sync. A failure leaves the
            // request unaffected (the user keeps its stored name), and a real DB
            // fault surfaces loudly on the login's own queries, so this is a
            // debug diagnostic rather than a warn on every successful login.
            Err(e) => tracing::debug!(error = %e, sub = %sub, "profile name refresh failed"),
        }
    }

    // Same principal gate the legacy HS256 branch runs, so a
    // deactivated user or a suspended tenant loses access on the very next
    // request on this path too. `None` drops the bunyip path; the legacy
    // fallback cannot decode a bunyip token, so the request ends unauthenticated
    // and the extractors answer 401/403 instead of silently authenticating.
    // Excludes the `iat`-vs-`password_changed_at` cutoff on purpose:
    // bunyip owns the credential here, so a mokosh-side password change is not
    // a revocation signal for a bunyip token.
    //
    // On the production path the gate has already run in
    // `resolve_bunyip_caller` on the row as it was read, before any
    // placement write (see `gated_on_resolve`). This is the gate for the
    // callers that start here with no pre-resolved row: the userinfo branch
    // (a first-sight user, whose row did not exist to gate, or a moved one,
    // whose new tenant must be checked) and the placement tests.
    if !gated_on_resolve {
        if let Err(e) = auth_service.ensure_principal_usable(&user).await {
            tracing::info!(error = %e, user = %user.id, tenant_id = %user.tenant_id, "rejecting bunyip principal");
            // Propagate the rejection so the middleware can short-circuit with the
            // AppError's 403 "This organization is not active" response instead of
            // falling through to legacy + landing on a generic 401 the SPA reads
            // as "session expired" and loops on.
            return (None, Some(e));
        }
    }

    // Mark the invite accepted now the user is placed (best-effort: the user
    // is already placed either way, so a failure here must not turn into an
    // auth rejection). When the invite named a team, `accept` adds
    // the user to it in the same transaction as the invite mark.
    if let (Some(invs), Some(inv)) = (invitations, invite.as_ref()) {
        if let Err(e) = invs.accept(inv, sub).await {
            tracing::warn!(user_id = %sub, invite_id = %inv.id, error = %e, "failed to mark invite accepted");
        }
    }

    // Bunyip governs the top role. Translate the `bunyip_role` claim
    // into mokosh's taxonomy. The translated `effective` role is the
    // AUTHORITATIVE authorization for this request (it is derived from the
    // already-verified at+jwt, so it is exactly the caller's entitlement); the
    // `set_user_role` write below is best-effort PERSISTENCE only, kept so the
    // DB stays accurate for joins/audit/reporting. A failed write therefore
    // does NOT under- or over-grant: the request still runs with `effective`,
    // and the next request re-derives and re-syncs. When the claim is absent
    // the effective role equals the local role, so this is a no-op for legacy /
    // standalone tokens.
    if let Some(raw) = claims.bunyip_role.as_deref() {
        if raw != "admin" && raw != "subscriber" {
            tracing::debug!(
                user = %user.id,
                bunyip_role = %raw,
                "unrecognized bunyip_role claim value; treating as non-admin"
            );
        }
    }
    // Every Mokosh user is an admin of their own instance. The
    // invite-respect branch (preserving least-privilege grants into
    // SHARED org tenants) is removed: even invited joiners floor at `admin`,
    // and a platform-level Bunyip `admin` claim no longer
    // rises to `super_admin` (platform privilege comes only from
    // `platform_admins`; see `effective_role_from_bunyip` below).
    let effective = effective_role_from_bunyip(claims.bunyip_role.as_deref(), user.role);
    if effective != user.role {
        // Role transitions are security-relevant; log every one (fires only on
        // change, so low volume) so an elevation/demotion is observable even
        // though this reconciliation writes no audit-table row (the actor is
        // the login itself, not an operator request carrying an AuditCtx). A
        // first-class audit row would need request-context plumbing; tracked as
        // a follow-up.
        tracing::info!(
            user = %user.id,
            from = %user.role.as_str(),
            to = %effective.as_str(),
            bunyip_role = ?claims.bunyip_role.as_deref(),
            "reconciling user role from Bunyip claim"
        );
        if let Err(e) = auth_service
            .set_user_role(user.tenant_id, user.id, effective)
            .await
        {
            tracing::warn!(error = %e, user = %user.id, "failed to persist bunyip-derived role (request still uses it)");
        }
        user.role = effective;
    }

    let tenant_id = user.tenant_id;
    (
        Some(AuthState::authenticated(user.to_current_user(), tenant_id)),
        None,
    )
}

/// Translate Bunyip's system role (the `bunyip_role` claim) into mokosh's
/// effective role on the Bunyip RS path (revised for the
/// single-tenancy posture and again for the auth-plane split).
///
/// Each Mokosh tenant has exactly one user (the owner), so a
/// signed-in Bunyip user IS the admin of their own world by construction.
///
/// The mokosh platform
/// super-admin persona lives in `platform_admins`, not in a `users` row.
/// Migration 133 deletes every existing `users.role='super_admin'` row,
/// and every previously-`RequireSuperAdmin` handler is now gated on
/// `RequirePlatformAdmin` (a `/platform/login` bearer). This mapping
/// used to promote a bunyip `admin` to `UserRole::SuperAdmin` on the
/// tenant plane, which would silently re-create a super_admin `users`
/// row on the next bunyip JIT - reopening the shared-identity data
/// surface that migration 133 just closed if that bunyip admin shared
/// an email with an existing tenant admin. The mapping now flattens to
/// `Admin`: being a bunyip admin still owns the tenant, but no longer
/// implicitly carries mokosh-platform privilege. Platform-plane
/// privilege comes only from a `platform_admins` row.
///
/// - `admin`      -> mokosh `admin` (single-tenancy floor; owner of the
///   caller's own tenant, nothing more). See the note above.
/// - `subscriber` -> mokosh `admin` (single-tenancy floor). A stale local
///   `super_admin` clamps down to `admin`; anything lower than `admin`
///   (Technician, Manager, etc.) upgrades up to `admin`.
/// - any other / unknown value -> treated like `subscriber`. A future Bunyip
///   role can't silently grant super_admin before mokosh learns to map it,
///   but it still satisfies the single-tenancy floor.
/// - absent claim (`None`) -> keep the local role unchanged. Back-compatible:
///   the legacy HS256 / standalone paths (which never carry the claim) are
///   unaffected.
// SPEC-5.169: any claim value maps to Admin, never SuperAdmin; no claim keeps the local role.
fn effective_role_from_bunyip(bunyip_role: Option<&str>, local: UserRole) -> UserRole {
    match bunyip_role {
        None => local,
        // `admin` no longer promotes to `SuperAdmin`.
        // Every branch below returns `UserRole::Admin`; the regression
        // test at the bottom of this module pins that invariant so a
        // future accidental flip fails a unit test rather than
        // silently reopening the identity-share surface.
        Some(_) => {
            // Bunyip `admin` / `subscriber` / any unknown role
            // -> tenant admin. A stale local `super_admin` clamps down
            // to `admin`; anything lower than `admin` (Technician,
            // Manager, etc.) upgrades up to `admin`.
            UserRole::Admin
        }
    }
}

// SPEC-5.174: configured UUID, else UUID 1; unparseable value warns and falls back.
fn default_bunyip_tenant_id() -> uuid::Uuid {
    let raw = crate::config::get(&crate::config::registry::OIDC_DEFAULT_TENANT_ID);
    match crate::config::parse::parse_optional::<uuid::Uuid>(
        &crate::config::registry::OIDC_DEFAULT_TENANT_ID,
        raw,
    ) {
        Ok(Some(id)) => id,
        Ok(None) => uuid::Uuid::from_u128(1),
        Err(e) => {
            // The boot-time check (`main.rs`) is supposed to have
            // already refused a set-but-unparseable OIDC_DEFAULT_TENANT_ID,
            // but a refresh after boot can still land one; warn so a JIT
            // placement that silently reverted to the hardcoded default is
            // visible.
            tracing::warn!(error = %e, "OIDC_DEFAULT_TENANT_ID failed to parse; serving the hardcoded default tenant");
            uuid::Uuid::from_u128(1)
        }
    }
}

/// Whether an already-placed user should be backfilled off the shared
/// default landing tenant into their own personal tenant. True only for a user
/// currently in `default_tenant`, with no pending invite, who is not a platform
/// `super_admin` (those legitimately belong to the infra/default tenant).
///
/// Post stage B the platform super-admin persona lives in
/// `platform_admins`, not `users`, so no `users.role = 'super_admin'`
/// row is produced by any production code path (bootstrap + Google
/// auto-provision both switched away). The check is retained for the
/// integration-test fixtures that still seed a role='super_admin' row
/// in the default tenant (`common::seed_admin`) to keep those tests
/// stable; it is a no-op in production.
// SPEC-5.175: default tenant, no invite, role other than super_admin.
fn is_stuck_in_default(
    current: Option<uuid::Uuid>,
    default_tenant: uuid::Uuid,
    role: &str,
    has_invite: bool,
) -> bool {
    current == Some(default_tenant) && !has_invite && role != "super_admin"
}

#[cfg(test)]
mod tests {
    use super::{
        default_bunyip_tenant_id, effective_role_from_bunyip, is_stuck_in_default,
        resolve_tombstone_probe, user_or_auth_error, AdminRoles, ApiKeyScopes, AuthRejection,
        AuthState, BearerOutcome, CurrentUser, FinanceRoles, ManagerRoles, RequireRole,
        RoleRequirement, SuperAdminRoles, UserRole, VerifyError,
    };
    use crate::utils::error::AppError;
    use axum::response::IntoResponse;
    use uuid::Uuid;

    /// Render a rejection and return `(status, WWW-Authenticate, error code)`.
    async fn rendered(rejection: AuthRejection) -> (u16, Option<String>, String) {
        let response = rejection.into_response();
        let status = response.status().as_u16();
        let challenge = response
            .headers()
            .get("www-authenticate")
            .map(|v| v.to_str().expect("ascii challenge").to_string());
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let envelope: serde_json::Value = serde_json::from_slice(&body).expect("json envelope");
        let code = envelope["error"]["code"]
            .as_str()
            .expect("error code")
            .to_string();
        (status, challenge, code)
    }

    fn stub_user() -> CurrentUser {
        CurrentUser {
            id: Uuid::from_u128(1),
            tenant_id: Uuid::from_u128(2),
            email: "test@example.com".into(),
            first_name: "T".into(),
            last_name: "U".into(),
            role: UserRole::Admin,
            timezone: "UTC".into(),
            avatar_url: None,
            profile_completed: true,
            date_format_string: None,
            theme_base_mode: None,
            theme_accent_id: None,
            own_company_id: None,
            tenant_kind: String::new(),
        }
    }

    /// A trivial handler behind the given [`RoleRequirement`], for building
    /// a one-route test app per `RequireRole` alias.
    async fn require_role_ok<R: RoleRequirement>(_g: RequireRole<R>) -> &'static str {
        "ok"
    }

    /// A one-route (`GET`+`POST`) app behind `RequireRole<R>`, with
    /// `stub_user()` reassigned to `role` as the authenticated caller.
    /// `scopes` is the `ApiKeyScopes` extension to attach, or `None` to
    /// model a session/OIDC caller that carries no such extension at all.
    fn require_role_app<R: RoleRequirement + Send + Sync + 'static>(
        role: UserRole,
        scopes: Option<Vec<String>>,
    ) -> axum::Router {
        use axum::{body::Body, extract::Request, routing::get};
        axum::Router::new()
            .route("/", get(require_role_ok::<R>).post(require_role_ok::<R>))
            .layer(axum::middleware::from_fn(
                move |mut request: Request<Body>, next: axum::middleware::Next| {
                    let scopes = scopes.clone();
                    let user = CurrentUser {
                        role,
                        ..stub_user()
                    };
                    async move {
                        request
                            .extensions_mut()
                            .insert(AuthState::authenticated(user, Uuid::from_u128(2)));
                        if let Some(scopes) = scopes {
                            request.extensions_mut().insert(ApiKeyScopes(scopes));
                        }
                        next.run(request).await
                    }
                },
            ))
    }

    #[test]
    fn require_auth_returns_account_deleted_when_tombstoned() {
        // `AuthState::deleted()` (JWT decoded, row tombstoned) must
        // short-circuit to `AccountDeleted` (410 Gone) instead of falling
        // through to the generic `Unauthorized` (401). Pins the ordering the
        // SPA relies on to distinguish "account gone" from "session expired".
        // Still true for an EXPIRED bearer, which now has its own
        // error - the 410 keeps precedence over both TokenExpired and
        // Unauthorized, and carries no bearer challenge.
        let deleted = AuthState::deleted();
        for outcome in [
            BearerOutcome::Absent,
            BearerOutcome::Expired,
            BearerOutcome::Rejected,
        ] {
            match user_or_auth_error(&deleted, outcome) {
                Err(AuthRejection {
                    error: AppError::AccountDeleted,
                    challenge: None,
                }) => {}
                other => panic!("expected unchallenged AccountDeleted, got {other:?}"),
            }
        }
    }

    /// `Ok(true)` upgrades to `deleted`; `Ok(false)` and `Err`
    /// both leave `auth_state` exactly as it was, so the response status for
    /// an unauthenticated request is unchanged by a probe failure.
    #[test]
    fn resolve_tombstone_probe_distinguishes_tombstoned_from_not_found_and_error() {
        let sub = Uuid::from_u128(7);
        let before = AuthState::default();

        assert!(
            resolve_tombstone_probe(before.clone(), sub, Ok(true)).deleted,
            "a confirmed tombstone must upgrade to deleted"
        );
        assert!(
            !resolve_tombstone_probe(before.clone(), sub, Ok(false)).deleted,
            "a confirmed non-tombstone must not change auth_state"
        );
        assert!(
            !resolve_tombstone_probe(before.clone(), sub, Err(AppError::NotFound("db".into())))
                .deleted,
            "a database error must fall back to auth_state, not be read as a positive answer"
        );
    }

    #[test]
    fn require_auth_returns_unauthorized_when_no_user_and_not_deleted() {
        // Default AuthState (no bearer, malformed token, verified-but-missing
        // sub) keeps the pre-348 behaviour: plain 401.
        let empty = AuthState::default();
        match user_or_auth_error(&empty, BearerOutcome::Absent) {
            Err(AuthRejection {
                error: AppError::Unauthorized,
                ..
            }) => {}
            other => panic!("expected Unauthorized, got {other:?}"),
        }
    }

    #[test]
    fn require_auth_returns_user_when_authenticated() {
        // Authenticated path is unchanged: the extractor hands back the user
        // and no error path fires.
        let user = stub_user();
        let authed = AuthState::authenticated(user.clone(), Uuid::from_u128(2));
        let got = user_or_auth_error(&authed, BearerOutcome::Accepted).expect("authenticated");
        assert_eq!(got.id, user.id);
    }

    #[test]
    fn only_expired_verification_maps_to_the_expired_outcome() {
        // `VerifyError::Expired` is the one variant that earns
        // `TOKEN_EXPIRED` + the `error_description` challenge; every other
        // cause is a plain `invalid_token`.
        assert_eq!(
            BearerOutcome::from_verify_error(&VerifyError::Expired),
            BearerOutcome::Expired
        );
        for error in [
            VerifyError::Malformed("bad header".into()),
            VerifyError::InvalidSignature,
            VerifyError::UnknownKid,
            VerifyError::InvalidIssuer,
            VerifyError::InvalidAudience,
            VerifyError::JwksFetch("boom".into()),
            VerifyError::DiscoveryFetch("boom".into()),
        ] {
            assert_eq!(
                BearerOutcome::from_verify_error(&error),
                BearerOutcome::Rejected,
                "unexpected outcome for {error}"
            );
        }
    }

    #[tokio::test]
    async fn expired_bearer_yields_token_expired_with_the_rfc6750_challenge() {
        // Incident case: the SPA presented a bunyip token 32 hours past
        // `exp`. The response must name the cause instead of collapsing into
        // the same 401 a credential-less request gets.
        let rejection =
            user_or_auth_error(&AuthState::default(), BearerOutcome::Expired).unwrap_err();
        let (status, challenge, code) = rendered(rejection).await;
        assert_eq!(status, 401);
        assert_eq!(code, "TOKEN_EXPIRED");
        assert_eq!(
            challenge.as_deref(),
            Some(r#"Bearer error="invalid_token", error_description="The access token expired""#)
        );
    }

    #[tokio::test]
    async fn missing_credential_yields_the_bare_bearer_challenge() {
        // No `Authorization` header: RFC 6750 section 3 wants the bare scheme
        // challenge, and no `error` parameter (nothing was rejected).
        let rejection =
            user_or_auth_error(&AuthState::default(), BearerOutcome::Absent).unwrap_err();
        let (status, challenge, code) = rendered(rejection).await;
        assert_eq!(status, 401);
        assert_eq!(code, "UNAUTHORIZED");
        assert_eq!(challenge.as_deref(), Some("Bearer"));
    }

    #[tokio::test]
    async fn rejected_bearer_yields_invalid_token_challenge() {
        // A presented-but-invalid bearer (bad signature, wrong audience,
        // unusable principal) is `invalid_token` without the expiry detail.
        let rejection =
            user_or_auth_error(&AuthState::default(), BearerOutcome::Rejected).unwrap_err();
        let (status, challenge, code) = rendered(rejection).await;
        assert_eq!(status, 401);
        assert_eq!(code, "UNAUTHORIZED");
        assert_eq!(
            challenge.as_deref(),
            Some(r#"Bearer error="invalid_token""#)
        );
    }

    #[tokio::test]
    async fn require_auth_extractor_attaches_the_challenge_end_to_end() {
        // The pieces above are wired through the real `RequireAuth` extractor
        // and axum's response path, so the header survives `IntoResponse` and
        // is not an artefact of the helper.
        use axum::{body::Body, http::Request, routing::get, Router};
        use tower::ServiceExt;

        for (outcome, expected_challenge, expected_code) in [
            (BearerOutcome::Absent, "Bearer", "UNAUTHORIZED"),
            (
                BearerOutcome::Rejected,
                r#"Bearer error="invalid_token""#,
                "UNAUTHORIZED",
            ),
            (
                BearerOutcome::Expired,
                r#"Bearer error="invalid_token", error_description="The access token expired""#,
                "TOKEN_EXPIRED",
            ),
        ] {
            let app = Router::new()
                .route("/", get(|_: super::RequireAuth| async { "ok" }))
                .layer(axum::middleware::from_fn(
                    move |mut request: Request<Body>, next: axum::middleware::Next| async move {
                        request.extensions_mut().insert(outcome);
                        next.run(request).await
                    },
                ));
            let response = app
                .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), 401);
            assert_eq!(
                response.headers().get("www-authenticate").unwrap(),
                expected_challenge
            );
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(envelope["error"]["code"], expected_code);
        }
    }

    #[tokio::test]
    async fn post_authentication_errors_carry_no_challenge() {
        // A 403 from the role gate, the module gate's 404 and the wiring-bug
        // 500 all reach the client through `AuthRejection` too, but none of
        // them concerns a bearer credential, so none gets a challenge.
        for error in [
            AppError::Forbidden("You do not have permission to do that".to_string()),
            AppError::NotFound("module billing".to_string()),
            AppError::Internal("SettingsService extension missing".to_string()),
        ] {
            let (_, challenge, _) = rendered(AuthRejection::from(error)).await;
            assert_eq!(challenge, None);
        }
    }

    #[test]
    fn backfill_only_non_admin_default_tenant_users_without_invite() {
        let default = default_bunyip_tenant_id();
        let other = Uuid::from_u128(99);

        // The target case: a technician parked in the default tenant, no invite.
        assert!(is_stuck_in_default(
            Some(default),
            default,
            "technician",
            false
        ));
        // Exemptions:
        assert!(
            !is_stuck_in_default(Some(default), default, "super_admin", false),
            "super_admins stay in the infra tenant"
        );
        assert!(
            !is_stuck_in_default(Some(default), default, "technician", true),
            "an invite takes precedence - it decides the tenant"
        );
        assert!(
            !is_stuck_in_default(Some(other), default, "technician", false),
            "a user already in a real tenant is left alone"
        );
        assert!(
            !is_stuck_in_default(None, default, "", false),
            "a brand-new user has no current placement to back-fill"
        );
    }

    #[test]
    fn bunyip_admin_maps_to_tenant_admin() {
        // A Bunyip `admin` used
        // to promote to `UserRole::SuperAdmin`, which - combined with
        // the users<->identities mirror - re-created a
        // super_admin `users` row on every bunyip JIT and reopened the
        // shared-identity data surface migration 133 closed. The
        // mapping now flattens to tenant `Admin`: the bunyip admin
        // still owns their tenant (single-tenancy floor), but
        // no longer implicitly carries mokosh-platform privilege.
        // Platform-plane privilege comes only from a `platform_admins`
        // row + `/platform/login`.
        for local in [
            UserRole::Technician,
            UserRole::Manager,
            UserRole::Admin,
            UserRole::SuperAdmin,
        ] {
            assert_eq!(
                effective_role_from_bunyip(Some("admin"), local),
                UserRole::Admin,
                "bunyip admin must not mint a super_admin users row \
                 (regression check for the migration 133 shared-identity surface closure)"
            );
        }
    }

    #[test]
    fn no_bunyip_role_ever_mints_super_admin() {
        // Belt-and-braces regression: for the full cross of
        // known bunyip claims x known local roles, no branch of
        // `effective_role_from_bunyip` may return `SuperAdmin`. A
        // future accidental flip (a new bunyip role, a copy-paste of
        // the old mapping) is caught by this test rather than
        // silently reopening the shared-identity data surface in
        // production.
        //
        // The `None` branch is deliberately excluded here because it
        // preserves the local row verbatim for back-compat with the
        // legacy HS256 / standalone paths; a caller with an existing
        // `local = SuperAdmin` still needs to see it come back
        // unchanged there. Migration 133 already deletes those rows
        // in prod, so no live caller exercises that combination.
        for claim in ["admin", "subscriber", "owner", "member", "guest", ""] {
            for local in [
                UserRole::Technician,
                UserRole::Dispatcher,
                UserRole::Sales,
                UserRole::Finance,
                UserRole::Manager,
                UserRole::Admin,
                UserRole::SuperAdmin,
            ] {
                let effective = effective_role_from_bunyip(Some(claim), local);
                assert_ne!(
                    effective,
                    UserRole::SuperAdmin,
                    "bunyip_role={claim:?} local={local:?} must not \
                     promote to SuperAdmin (regression check for the migration 133 shared-identity surface closure)"
                );
            }
        }
    }

    #[test]
    fn subscriber_floors_local_role_to_tenant_admin() {
        // Every signed-in Bunyip user owns their single-tenant Mokosh
        // world, so a `subscriber` claim always floors at `Admin` regardless
        // of the stored local role - tenant-internal demotions below admin
        // (Technician, Manager, etc.) do not survive token reconciliation.
        for local in [
            UserRole::Technician,
            UserRole::Dispatcher,
            UserRole::Sales,
            UserRole::Finance,
            UserRole::Manager,
            UserRole::Admin,
        ] {
            assert_eq!(
                effective_role_from_bunyip(Some("subscriber"), local),
                UserRole::Admin
            );
        }
    }

    #[test]
    fn subscriber_clamps_stale_super_admin_to_admin() {
        // super_admin is Bunyip-exclusive: a subscriber can never carry it,
        // even if the local row was left at super_admin.
        assert_eq!(
            effective_role_from_bunyip(Some("subscriber"), UserRole::SuperAdmin),
            UserRole::Admin
        );
    }

    #[test]
    fn unknown_bunyip_role_floors_to_admin_and_clamps_super_admin() {
        // A future / unrecognized Bunyip role must not silently grant
        // super_admin, but it still satisfies the single-tenancy
        // floor: the signed-in user is an admin in their own Mokosh.
        assert_eq!(
            effective_role_from_bunyip(Some("owner"), UserRole::Technician),
            UserRole::Admin
        );
        assert_eq!(
            effective_role_from_bunyip(Some("owner"), UserRole::SuperAdmin),
            UserRole::Admin
        );
    }

    #[test]
    fn absent_claim_keeps_local_role_unchanged() {
        // Back-compat: no claim (legacy / standalone / pre-claim-era) leaves
        // the local role exactly as-is, including a local super_admin.
        for local in [
            UserRole::Technician,
            UserRole::Manager,
            UserRole::Admin,
            UserRole::SuperAdmin,
        ] {
            assert_eq!(effective_role_from_bunyip(None, local), local);
        }
    }

    // Security regression: a personal API key inherits the minting user's
    // role in full unless RequireRole itself checks ApiKeyScopes. Each
    // alias is exercised with the narrowest role that actually satisfies
    // it (`super_admin` for `SuperAdminRoles`, `admin` for the other
    // three, which all accept it), covering the four `RequireRole`
    // aliases that gate `list_audit_log`, `list_integrations`, and 32
    // other route files.
    //
    // `list_audit_log` and `list_integrations` are mounted behind
    // `RequireAdmin` (`src/modules/audit/routes.rs`,
    // `src/modules/integrations/routes.rs`) and so are covered directly by
    // the `RequireAdmin` case below. `suspend_tenant`/`activate_tenant`
    // (`src/modules/tenants/routes.rs`) are gated by `RequirePlatformAdmin`
    // instead: a wholly separate auth plane that decodes a `typ="platform"`
    // HS256 JWT (`src/modules/platform/service.rs::decode_token`) and
    // rejects anything else with 401, never reads `AuthState` or
    // `ApiKeyScopes`, and so can never be reached by a `psa_` personal API
    // key bearer regardless of this fix. `RequireSuperAdmin` has no current
    // route (confirmed by `grep -rn "RequireSuperAdmin\b" src/modules/*/routes.rs`
    // matching no route, only the stale comment at tenants/routes.rs:733,752),
    // so it is exercised directly here instead.
    #[tokio::test]
    async fn require_role_extractor_blocks_a_narrowly_scoped_api_key_on_every_role_alias() {
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        // GET (admin:read) and POST (admin:write), mirroring the real route
        // files' mix of list/export (GET) and suspend/activate (POST)
        // handlers.
        for (method, label) in [(Method::GET, "GET"), (Method::POST, "POST")] {
            for (name, app) in [
                (
                    "RequireAdmin",
                    require_role_app::<AdminRoles>(
                        UserRole::Admin,
                        Some(vec!["tickets:read".to_string()]),
                    ),
                ),
                (
                    "RequireSuperAdmin",
                    require_role_app::<SuperAdminRoles>(
                        UserRole::SuperAdmin,
                        Some(vec!["tickets:read".to_string()]),
                    ),
                ),
                (
                    "RequireManager",
                    require_role_app::<ManagerRoles>(
                        UserRole::Admin,
                        Some(vec!["tickets:read".to_string()]),
                    ),
                ),
                (
                    "RequireFinance",
                    require_role_app::<FinanceRoles>(
                        UserRole::Admin,
                        Some(vec!["tickets:read".to_string()]),
                    ),
                ),
            ] {
                let response = app
                    .oneshot(
                        Request::builder()
                            .method(method.clone())
                            .uri("/")
                            .body(axum::body::Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    403,
                    "{name} {label}: an admin-owned key scoped to only `tickets:read` \
                     must not reach a role-gated route, however broad the minting \
                     user's own role is"
                );
            }
        }
    }

    // A session caller (no ApiKeyScopes extension at all) is unaffected: the
    // same admin role, the same four aliases, both methods, still 200.
    #[tokio::test]
    async fn require_role_extractor_is_unaffected_for_a_session_caller() {
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        for method in [Method::GET, Method::POST] {
            for app in [
                require_role_app::<AdminRoles>(UserRole::Admin, None),
                require_role_app::<SuperAdminRoles>(UserRole::SuperAdmin, None),
                require_role_app::<ManagerRoles>(UserRole::Admin, None),
                require_role_app::<FinanceRoles>(UserRole::Admin, None),
            ] {
                let response = app
                    .oneshot(
                        Request::builder()
                            .method(method.clone())
                            .uri("/")
                            .body(axum::body::Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200);
            }
        }
    }

    // A key scoped to the new `admin:read`/`admin:write` namespace is let
    // through only for the scope matching the request method (`scope_permits`
    // has no read/write hierarchy between them), except the `*` wildcard
    // scope, which already covers everything.
    #[tokio::test]
    async fn require_role_extractor_honors_the_admin_scope_namespace() {
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        for (scope, method, expected) in [
            ("admin:read", Method::GET, 200),
            ("admin:read", Method::POST, 403),
            ("admin:write", Method::GET, 403),
            ("admin:write", Method::POST, 200),
            ("*", Method::POST, 200),
        ] {
            let app =
                require_role_app::<AdminRoles>(UserRole::Admin, Some(vec![scope.to_string()]));
            let response = app
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri("/")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "scope={scope} method={method}");
        }
    }
}

#[cfg(test)]
mod rejection_log_tests {
    use super::*;

    #[test]
    fn junk_token_rejections_are_debug_and_outages_are_warn() {
        assert!(is_anonymous_rejection(&VerifyError::Malformed("x".into())));
        assert!(is_anonymous_rejection(&VerifyError::InvalidSignature));
        assert!(is_anonymous_rejection(&VerifyError::UnknownKid));
        assert!(is_anonymous_rejection(&VerifyError::InvalidIssuer));
        assert!(is_anonymous_rejection(&VerifyError::InvalidAudience));
        assert!(is_anonymous_rejection(&VerifyError::Expired));
        assert!(!is_anonymous_rejection(&VerifyError::JwksFetch("x".into())));
        assert!(!is_anonymous_rejection(&VerifyError::DiscoveryFetch(
            "x".into()
        )));
    }
}

/// The back-channel logout refusal, as a caller sees it.
#[cfg(test)]
mod session_challenge_tests {
    use super::*;
    use crate::modules::auth::backchannel_logout::RevokedSessions;
    use chrono::Utc;

    fn claims_with_sid(sid: Option<&str>) -> super::super::oidc_rs::AtClaims {
        serde_json::from_value(serde_json::json!({
            "iss": "https://bunyip.test",
            "sub": "11111111-1111-1111-1111-111111111111",
            "aud": "https://api.mokosh.test",
            "client_id": "mokosh-apps",
            "scope": "openid",
            "exp": Utc::now().timestamp() + 600,
            "iat": Utc::now().timestamp(),
            "sid": sid,
        }))
        .expect("claims fixture")
    }

    /// The whole point of the new outcome: a client can tell "your session
    /// ended, sign in again" from "your token expired, refresh it". Sending
    /// the expired challenge for both would have the SPA refresh forever
    /// against a session that is gone.
    #[test]
    fn the_challenge_distinguishes_an_ended_session_from_an_expiry() {
        let ended = BearerOutcome::SessionEnded.challenge();
        let expired = BearerOutcome::Expired.challenge();
        assert_ne!(ended, expired);
        assert!(ended.contains("invalid_token"), "{ended}");
        assert!(ended.contains("ended at the identity provider"), "{ended}");
        // And it is not the bare rejection either, which carries no
        // description at all.
        assert_ne!(ended, BearerOutcome::Rejected.challenge());
    }

    #[tokio::test]
    async fn only_a_token_naming_a_revoked_session_is_refused() {
        let revoked = RevokedSessions::new();

        // Nothing revoked yet.
        assert!(!session_ended(&revoked, &claims_with_sid(Some("s1"))).await);

        revoked.revoke("s1", Utc::now()).await;
        assert!(session_ended(&revoked, &claims_with_sid(Some("s1"))).await);
        assert!(
            !session_ended(&revoked, &claims_with_sid(Some("s2"))).await,
            "another session is untouched"
        );
        // Every pre-sid-era token carries no sid, and must keep
        // working: treating the absence as a refusal would 401 everyone.
        assert!(!session_ended(&revoked, &claims_with_sid(None)).await);
    }
}

/// The uninvited-identity reject stays a reject, and no by-email placement
/// fallback comes back.
///
/// The history of the bypass is the whole argument for reading this file's own text
/// back. A staging-only bypass let any Bunyip identity with no local placement
/// and no pending invitation JIT-provision a personal tenant, which is the
/// onboarding surface the reject closed; three commits built it up and each said
/// in its own comment to remove it before merging to main, and it reached main
/// anyway, where it sat until `b7aa8af4`. Neither half was visible as a
/// difference in behaviour a test would notice from outside, which is why the
/// guard is a source scan rather than a request:
///
/// * The disabled reject kept the whole `if` block and deleted only its
///   `return`, so every uninvited identity fell through to provisioning. A
///   reader skimming for the block still found it.
/// * The by-email fallback resolved a `users` row by case-insensitive email when
///   the `sub` lookup missed and rebound `sub` to it, without requiring
///   `email_verified`, so a Bunyip token carrying an unverified address was
///   enough to be placed as whoever holds that address locally.
#[cfg(test)]
mod placement_tests {
    /// This file's own text. The needles below are assembled rather than
    /// written out, because a scan whose literal sits in its own source matches
    /// itself and passes for ever.
    const SELF: &str = include_str!("middleware.rs");

    #[test]
    fn the_reject_still_refuses_an_uninvited_identity() {
        // Match on the stable prefix (through `!is_platform_admin`) rather
        // than the whole line, because the condition carries an opt-in
        // operand after it. Then assert the two properties this guard
        // watches: the `return (None, None);` is still present, and when
        // an escape operand is there, it is still gated on BOTH a flag
        // AND `email_verified`. An escape hatch that does not require a
        // verified email accepts any Bunyip token holding an unverified
        // address.
        let guard_prefix = format!(
            "if placement.is_none() && invite.is_none() && {}is_platform_admin",
            '!'
        );
        let at = SELF
            .find(&guard_prefix)
            .expect("the reject block is gone entirely, not merely disabled");
        let block = &SELF[at..at + 800.min(SELF.len() - at)];
        let end = block
            .find("\n    }\n")
            .expect("the reject block does not close within 800 bytes");
        let body = &block[..end];
        assert!(
            body.contains(&format!("{} (None, None);", "return")),
            "the reject no longer returns, so an uninvited Bunyip identity \
             falls through to personal-tenant provisioning (the bypass): {body}"
        );
        let has_escape_operand =
            body.contains("&& !allow_self_signup") || body.contains("&& !is_platform_admin && !");
        if has_escape_operand {
            let preamble = &SELF[at.saturating_sub(600)..at];
            assert!(
                preamble.contains("ALLOW_UNINVITED_BUNYIP_SIGNUP")
                    && preamble.contains("email_verified"),
                "the reject carries an escape hatch, but the preamble no longer derives \
                 it from ALLOW_UNINVITED_BUNYIP_SIGNUP AND email_verified in the same \
                 expression. An escape hatch that does not require a verified email \
                 accepts any Bunyip token holding an unverified address: {preamble}"
            );
        }
    }

    #[test]
    fn no_placement_lookup_falls_back_to_the_email() {
        let needle = format!("find_user_placement_by_{}", "email");
        assert!(
            !SELF.contains(&needle),
            "{needle} is the by-email placement fallback; a `sub` lookup that \
             misses must not be resolved by address, which accepted an unverified one"
        );
    }
}

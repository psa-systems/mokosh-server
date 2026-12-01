//! mokosh-contact-login prompt 004: `ContactAuthService`.
//!
//! The auth engine for the `/api/v1/contact/*` route family. Mints,
//! rotates, and revokes contact sessions; redeems magic links; runs
//! the login handshake (password + TOTP) + the forgot / reset flow.
//!
//! Distinct plane from `AuthService` (staff) and `PlatformAdminService`
//! (super-admin): different token `typ`, different tables
//! (`contact_sessions` instead of `user_sessions`, `contacts` instead
//! of `users`), different capability model (`portal_roles` +
//! `contact_role_assignments`).

use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use uuid::Uuid;

use crate::db::Database;
use crate::modules::audit::{audit_portal_event, AuditAction};
use crate::modules::auth::mfa_secret;
use crate::modules::auth::TenantId;
use crate::modules::notifications::NotificationsService;
use crate::utils::crypto::{
    generate_token, hash_password, sha256_hex, verify_password, verify_password_or_dummy,
};
use crate::utils::error::{AppError, AppResult};

use super::models::*;

/// 15 min. Same as the pre-pivot portal token.
// SPEC-5.437
const ACCESS_TOKEN_TTL_MIN: i64 = 15;
/// 30 days. Same as the pre-pivot portal refresh token.
// SPEC-5.438
const REFRESH_TOKEN_TTL_DAYS: i64 = 30;

/// The JWT `typ` claim value that identifies a contact-plane token.
/// Middleware (`portal_contact_middleware`) checks this string
/// exactly so a staff-plane bearer cannot cross the plane.
// SPEC-5.429
pub const CONTACT_TOKEN_TYP: &str = "contact";

/// mokosh-contact-login prompt 010 (PMS-918): magic-link intent TTL.
/// 15 min - long enough to check email + short enough to blunt
/// exposure of a leaked link.
// SPEC-5.465
pub const LOGIN_INTENT_TTL_MIN: i64 = 15;

/// mokosh-contact-login prompt 010: TTL of the intermediate
/// `contact_login_select` JWT the redeem endpoint hands the SPA when
/// a magic link resolves to two or more portal contacts. 5 min is
/// enough for a human to pick a tile; beyond that the SPA bounces
/// back to `/portal/login` to request a fresh link.
pub const LOGIN_SELECTION_TOKEN_TTL_MIN: i64 = 5;

/// mokosh-contact-login prompt 010: JWT `typ` claim value for the
/// selection token. Distinct from `CONTACT_TOKEN_TYP` so a caller
/// cannot present a selection token as a Bearer on a normal API call
/// (and vice versa).
pub const LOGIN_LINK_TOKEN_TYP: &str = "contact_login_select";

/// mokosh-contact-login prompt 010: rate-limit windows for the
/// finder. Silent-drop shape: an over-limit request still returns
/// 204 so an attacker cannot use the response shape as an
/// enumeration oracle; it just doesn't insert or dispatch.
// SPEC-5.464
const LOGIN_INTENT_MAX_PER_IP_PER_MINUTE: i64 = 20;
const LOGIN_INTENT_MAX_PER_EMAIL_PER_15_MIN: i64 = 5;

/// PMS-1659 finding: eight sites used
/// `serde_json::from_value(...).unwrap_or_default()` on tenant /
/// company branding JSONB, so a corrupt stored document read as "no
/// branding" with no trace. Keep the fallback (the invoice / email
/// path must still render) but WARN with the tenant/company id and
/// the decode error so the drift is findable.
fn decode_branding_or_default<T: Default + serde::de::DeserializeOwned>(
    label: &str,
    scope_id: Uuid,
    raw: serde_json::Value,
) -> T {
    match serde_json::from_value(raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                label = label,
                scope_id = %scope_id,
                error = %e,
                "contact-portal: branding failed to decode; reading as default"
            );
            T::default()
        }
    }
}

/// mokosh-contact-login prompt 004: contact-portal auth service.
///
/// Clone-cheap - holds a `Database` handle + a jwt_secret + a builder
/// slot for the notifications dispatcher. Frontend base URL is only
/// needed where a mail carries a link (the setup link, the magic link);
/// login + refresh + logout do not.
#[derive(Clone)]
pub struct ContactAuthService {
    db: Database,
    jwt_secret: String,
    notifications: Option<NotificationsService>,
    /// Base URL of the SPA (e.g. `http://localhost:4301`) so the
    /// set-password and magic-link emails carry a full-URL link.
    spa_base_url: String,
    /// PMS-1063: the `ENCRYPTION_KEY` that seals `contacts.portal_mfa_secret`
    /// at rest, the PMS-871 rule the staff plane already follows for
    /// `users.mfa_secret`. Zero in fixtures that never enrol.
    encryption_key: [u8; 32],
}

impl ContactAuthService {
    pub fn new(db: Database, jwt_secret: String) -> Self {
        Self {
            db,
            jwt_secret,
            notifications: None,
            spa_base_url: String::new(),
            encryption_key: [0u8; 32],
        }
    }

    /// PMS-1199: the `Database` handle backing this service, for a
    /// caller that needs to run a check through `CallerContext`
    /// (`RequireContactAuth` routes build a `CallerContext::Contact`
    /// from the session and this handle rather than going through
    /// `AuthState`).
    pub(crate) fn db(&self) -> &Database {
        &self.db
    }

    /// PMS-1063: attach the key that protects the TOTP secret at rest.
    #[must_use]
    pub fn with_encryption_key(mut self, encryption_key: [u8; 32]) -> Self {
        self.encryption_key = encryption_key;
        self
    }

    pub fn with_notifications(mut self, notifications: NotificationsService) -> Self {
        self.notifications = Some(notifications);
        self
    }

    pub fn with_spa_base_url(mut self, spa_base_url: String) -> Self {
        self.spa_base_url = spa_base_url;
        self
    }

    /// mokosh-contact-login prompt 004: happy-path login.
    ///
    /// Resolves the caller-supplied portal_id (preferred) or legacy
    /// slug (compat fallback) to `(tenant_id, company_id)`, verifies
    /// the contact's `portal_password_hash`, computes the effective
    /// capability set, mints an access + refresh pair, records the
    /// refresh in `contact_sessions`.
    ///
    /// mokosh-contact-login prompt 011 (PMS-928): body now dual-accepts
    /// `portal_id: Option<i64>` alongside `slug: Option<&str>`. Portal
    /// ID wins if both are supplied so a mixed body cannot be steered
    /// into a different Company via slug injection. `None` for both
    /// (or both supplied but unresolvable to a Company) folds to the
    /// generic 401 shape so the endpoint stays enumeration-resistant.
    ///
    /// Every credential failure returns `AppError::Unauthorized` with
    /// the same message so the endpoint stays enumeration-resistant.
    // Merge cleanup: box the large variant in a follow-up (out of scope for the route-overlap fix)
    // SPEC-5.441, SPEC-5.442, SPEC-5.443, SPEC-5.444, SPEC-5.445, SPEC-5.446, SPEC-5.448, SPEC-5.499
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all)]
    pub async fn login(
        &self,
        portal_id: Option<i64>,
        slug: Option<&str>,
        email: &str,
        password: &str,
        mfa_code: Option<&str>,
        recovery_code: Option<&str>,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<ContactLoginResponse> {
        // (portal_id, slug) -> (tenant_id, company_id). Fail-closed on
        // unknown + suspended tenant. Portal_id wins when both are
        // supplied via the `$1 IS NOT NULL` branch on the OR; slug
        // is only consulted when portal_id is absent, mirroring the
        // "portal_id > slug" resolution the ticket calls for.
        let company_row: Option<(Uuid, Uuid)> = sqlx::query_as(
            r#"
            SELECT c.tenant_id, c.id
            FROM companies c
            INNER JOIN tenants t ON t.id = c.tenant_id
            WHERE t.status = 'active'
              AND (
                ($1::BIGINT IS NOT NULL AND c.portal_id = $1)
                OR ($1::BIGINT IS NULL AND $2::TEXT IS NOT NULL AND c.portal_slug = $2)
              )
            "#,
        )
        .bind(portal_id)
        .bind(slug)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        let Some((tenant_id, company_id)) = company_row else {
            return Err(AppError::Unauthorized);
        };

        // Contact lookup: only rows with is_portal_user = TRUE + a
        // non-empty password_hash. Case-insensitive email match, same
        // shape the pre-pivot portal used.
        #[allow(clippy::type_complexity)]
        let contact_row: Option<(
            Uuid,
            Option<String>,
            bool,
            Option<String>,
            Option<DateTime<Utc>>,
        )> = sqlx::query_as(
            r#"
                SELECT id, portal_password_hash, portal_mfa_enabled, portal_mfa_secret,
                       portal_locked_until
                FROM contacts
                WHERE tenant_id = $1
                  AND company_id = $2
                  AND is_portal_user = TRUE
                  AND LOWER(email) = LOWER($3)
                "#,
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(email)
        .fetch_optional(self.db.migrator_pool())
        .await?;

        let Some((contact_id, password_hash, mfa_enabled, mfa_secret, locked_until)) = contact_row
        else {
            return Err(AppError::Unauthorized);
        };

        // Lockout gate: pre-pivot PMS-501 shape - `portal_locked_until`
        // in the future = 429 with a retry hint.
        if let Some(until) = locked_until {
            if until > Utc::now() {
                // PMS-773: the window's own remaining time is the wait the
                // caller is owed, floored at 1 so a sub-second remainder is
                // never reported as "retry immediately".
                let retry_after = (until - Utc::now()).num_seconds().max(1) as u64;
                return Err(AppError::rate_limited(Some(retry_after)));
            }
        }

        let stored_hash = password_hash.ok_or(AppError::Unauthorized)?;
        if !verify_password(password, &stored_hash).await? {
            // The lockout counter must not silently stop advancing, so a
            // write failure is logged at error; the response still answers
            // Unauthorized for the bad password regardless.
            if let Err(e) = self.register_failed_login(tenant_id, contact_id).await {
                tracing::error!(tenant_id = %tenant_id, contact_id = %contact_id, error = %e, "failed to register failed login attempt");
            }
            self.audit(
                tenant_id,
                Some(contact_id),
                AuditAction::Login,
                "portal.login_failed",
                user_agent,
                ip,
            )
            .await;
            return Err(AppError::Unauthorized);
        }

        // PMS-1063: second factor. Password verified; a contact with
        // MFA on gets no session until a TOTP code or a recovery code
        // verifies. No code at all is the `mfa_required` pre-signal
        // (empty tokens, the SPA re-POSTs with `mfa_code`); a wrong
        // one is a 401 that ticks the PMS-501 lockout counter exactly
        // as a wrong password does, so a second-factor grinder is
        // throttled by the same persistent count.
        if mfa_enabled {
            let supplied_totp = mfa_code.map(str::trim).filter(|s| !s.is_empty());
            let supplied_recovery = recovery_code.map(str::trim).filter(|s| !s.is_empty());
            if supplied_totp.is_none() && supplied_recovery.is_none() {
                return Ok(ContactLoginResponse {
                    access_token: String::new(),
                    refresh_token: String::new(),
                    expires_at: Utc::now(),
                    contact: None,
                    mfa_required: true,
                    password_setup_url: None,
                });
            }
            let second_factor_ok = self
                .verify_second_factor(
                    tenant_id,
                    contact_id,
                    mfa_secret.as_deref(),
                    supplied_totp,
                    supplied_recovery,
                )
                .await?;
            if !second_factor_ok {
                // The lockout counter must not silently stop advancing, so a
                // write failure is logged at error; the response still
                // answers Unauthorized for the bad code regardless.
                if let Err(e) = self.register_failed_login(tenant_id, contact_id).await {
                    tracing::error!(tenant_id = %tenant_id, contact_id = %contact_id, error = %e, "failed to register failed login attempt");
                }
                self.audit(
                    tenant_id,
                    Some(contact_id),
                    AuditAction::Login,
                    "portal.mfa_failed",
                    user_agent,
                    ip,
                )
                .await;
                return Err(AppError::Unauthorized);
            }
        }

        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Login,
            "portal.login",
            user_agent,
            ip,
        )
        .await;

        // Success: reset counters + stamp last-login. Best-effort: the
        // login response does not depend on the stamp landing, but a
        // failure here must not be silent (PMS-1575).
        if let Err(e) = sqlx::query(
            "UPDATE contacts \
             SET portal_failed_login_count = 0, portal_locked_until = NULL, \
                 portal_last_login_at = NOW(), updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await
        {
            tracing::warn!(
                contact_id = %contact_id,
                error = %e,
                "best-effort portal_last_login_at stamp on password login failed; counters not reset"
            );
        }

        let caps = self.load_capabilities(tenant_id, contact_id).await?;
        let session_id = Uuid::new_v4();
        let (access_token, expires_at) =
            self.mint_access_token(tenant_id, contact_id, company_id, email, &caps, session_id)?;
        // PMS-1062: a login starts a rotation family, named by its
        // first session.
        let refresh_token = self
            .mint_refresh_token(
                tenant_id, contact_id, session_id, session_id, user_agent, ip,
            )
            .await?;
        let me = self.me(tenant_id, contact_id).await?;
        Ok(ContactLoginResponse {
            access_token,
            refresh_token,
            expires_at,
            contact: Some(me),
            mfa_required: false,
            password_setup_url: None,
        })
    }

    /// mokosh-contact-login prompt 004: rotate a refresh token.
    ///
    /// Verifies the presented `{session_id}.{secret}` against the row
    /// in `contact_sessions`, revokes it, mints a fresh pair. Any
    /// failure folds to 401 so the wire shape does not leak whether
    /// the token was ever valid, still valid, or freshly detected as
    /// stolen. Belt-and-braces recheck of tenant status + contact
    /// active so a suspend / revoke lands within one tick.
    ///
    /// PMS-1062: the new session inherits the presented one's
    /// `family_id`, and a genuine token presented AFTER it was rotated
    /// is the stolen-token signal: the honest customer rotated it, so
    /// whoever presents it now holds a copy. That revokes the whole
    /// family, the successor the customer is using included, so both
    /// parties are signed out and the customer signs in again. The
    /// secret is verified BEFORE the family is revoked: a session id
    /// is not a secret (it rides in the access token's `sid`), and a
    /// bare id must not be enough to sign a customer out.
    // SPEC-5.450, SPEC-5.451, SPEC-5.452, SPEC-5.453, SPEC-5.454
    #[tracing::instrument(skip_all)]
    pub async fn refresh(
        &self,
        presented: &str,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<ContactLoginResponse> {
        let (session_id, secret) =
            parse_session_bound_token(presented).ok_or(AppError::Unauthorized)?;

        #[allow(clippy::type_complexity)]
        let row: Option<(
            Uuid,
            Uuid,
            String,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
            Uuid,
        )> = sqlx::query_as(
            r#"
            SELECT tenant_id, contact_id, refresh_token_hash, revoked_at, expires_at, family_id
            FROM contact_sessions
            WHERE id = $1
            "#,
        )
        .bind(session_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;

        let Some((tenant_id, contact_id, hash, revoked_at, expires_at, family_id)) = row else {
            return Err(AppError::Unauthorized);
        };
        if !verify_password(secret, &hash).await? {
            return Err(AppError::Unauthorized);
        }
        if revoked_at.is_some() {
            // Replay of a genuine, already-rotated token: theft
            // detected, burn the family (PMS-1062).
            self.revoke_session_family(family_id).await?;
            self.audit(
                tenant_id,
                Some(contact_id),
                AuditAction::Logout,
                "portal.refresh_replay_detected",
                user_agent,
                ip,
            )
            .await;
            return Err(AppError::Unauthorized);
        }
        if expires_at <= Utc::now() {
            return Err(AppError::Unauthorized);
        }

        // Belt-and-braces: tenant must still be active + contact must
        // still be a portal user. Either failure = 401 (drop the
        // session).
        self.ensure_tenant_active(tenant_id).await?;
        let contact_active: Option<(bool, String)> = sqlx::query_as(
            "SELECT is_portal_user, LOWER(email) FROM contacts \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        let Some((is_portal_user, email_lower)) = contact_active else {
            return Err(AppError::Unauthorized);
        };
        if !is_portal_user {
            // Portal access revoked: burn the family so a later
            // re-grant does not resurrect a token the caller still
            // holds (PMS-1062).
            self.revoke_session_family(family_id).await?;
            self.audit(
                tenant_id,
                Some(contact_id),
                AuditAction::Logout,
                "portal.refresh_refused_inactive",
                user_agent,
                ip,
            )
            .await;
            return Err(AppError::Unauthorized);
        }

        // Rotate: revoke the old row BEFORE the successor is minted,
        // and only if nobody else revoked it first. Two presenters
        // racing onto one row would otherwise both get a live
        // successor; the loser is treated as the replay it is.
        let rotated = sqlx::query(
            "UPDATE contact_sessions SET revoked_at = NOW() \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(self.db.migrator_pool())
        .await?
        .rows_affected();
        if rotated == 0 {
            self.revoke_session_family(family_id).await?;
            self.audit(
                tenant_id,
                Some(contact_id),
                AuditAction::Logout,
                "portal.refresh_replay_detected",
                user_agent,
                ip,
            )
            .await;
            return Err(AppError::Unauthorized);
        }

        let caps = self.load_capabilities(tenant_id, contact_id).await?;
        let company_id: Uuid =
            sqlx::query_scalar("SELECT company_id FROM contacts WHERE id = $1 AND tenant_id = $2")
                .bind(contact_id)
                .bind(tenant_id)
                .fetch_one(self.db.migrator_pool())
                .await?;
        let new_session_id = Uuid::new_v4();
        let (access_token, expires_at) = self.mint_access_token(
            tenant_id,
            contact_id,
            company_id,
            &email_lower,
            &caps,
            new_session_id,
        )?;
        let refresh_token = self
            .mint_refresh_token(
                tenant_id,
                contact_id,
                new_session_id,
                family_id,
                user_agent,
                ip,
            )
            .await?;
        let me = self.me(tenant_id, contact_id).await?;
        Ok(ContactLoginResponse {
            access_token,
            refresh_token,
            expires_at,
            contact: Some(me),
            mfa_required: false,
            password_setup_url: None,
        })
    }

    /// mokosh-contact-login prompt 004: revoke the refresh session
    /// backing the presented token. Idempotent + enumeration-resistant:
    /// unknown / already-revoked / malformed all return `Ok(())`.
    ///
    /// PMS-1062: the secret is verified first and the whole rotation
    /// family goes, not the one row. A bare session id rides in every
    /// access token's `sid`, so an id alone must not sign anyone out;
    /// and a family that somehow holds two live rows (a rotation
    /// race the refresh path lost) must not keep one alive past the
    /// customer's sign-out.
    // SPEC-5.455
    #[tracing::instrument(skip_all)]
    pub async fn logout(
        &self,
        presented: &str,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<()> {
        let Some((session_id, secret)) = parse_session_bound_token(presented) else {
            return Ok(());
        };
        let row: Option<(String, Uuid, Uuid, Uuid)> = sqlx::query_as(
            "SELECT refresh_token_hash, family_id, tenant_id, contact_id \
             FROM contact_sessions WHERE id = $1",
        )
        .bind(session_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        let Some((hash, family_id, tenant_id, contact_id)) = row else {
            return Ok(());
        };
        if !verify_password(secret, &hash).await? {
            return Ok(());
        }
        self.revoke_session_family(family_id).await?;
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Logout,
            "portal.logout",
            user_agent,
            ip,
        )
        .await;
        Ok(())
    }

    /// PMS-1062: revoke every live session in one rotation family.
    /// Called by the replay branch of `refresh`, by `logout`, and when
    /// a refresh finds the contact's portal access gone.
    // SPEC-5.456
    async fn revoke_session_family(&self, family_id: Uuid) -> AppResult<()> {
        sqlx::query(
            "UPDATE contact_sessions SET revoked_at = NOW() \
             WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(())
    }

    /// mokosh-contact-login prompt 004: redeem the magic-link setup
    /// token from `grant_portal_access` (prompt 003) + the resend
    /// path. Sets `portal_password_hash`, marks the token used,
    /// deletes any other unredeemed tokens for the same contact, and
    /// (PMS-1062) revokes every live session the contact holds, so a
    /// refresh token stolen before a reset does not survive it. Since
    /// PMS-1343 this is the ONLY redemption path: the self-service
    /// `reset_password` that delegated here is gone, and an MSP reissuing
    /// the link mints another token for this same endpoint.
    ///
    /// Status contract:
    /// - valid, unused, unexpired -> Ok(())
    /// - already redeemed -> `AppError::Gone`
    /// - expired / malformed / unknown -> `AppError::BadRequest`
    // SPEC-5.461
    #[tracing::instrument(skip_all)]
    pub async fn setup_password(&self, token: &str, new_password: &str) -> AppResult<()> {
        self.set_password_with_token(token, new_password, "portal.setup_password")
            .await
    }

    /// The body behind `setup_password`, kept separate from it because it
    /// takes the audit subtype as an argument (PMS-1089): it served
    /// `reset_password` too until PMS-1343, and a later second redemption
    /// flow would name its own subtype the same way.
    // SPEC-5.458, SPEC-5.459, SPEC-5.460, SPEC-5.461
    async fn set_password_with_token(
        &self,
        token: &str,
        new_password: &str,
        audit_subtype: &str,
    ) -> AppResult<()> {
        // Diagnostic-only: log which of the four failure modes fired
        // (parse, no-candidates, no-hash-match, expired), so a "link
        // says expired" bug report tells us which branch it hit
        // without waiting on a DB shell. The response copy stays the
        // enum-resistant "Invalid or expired setup token" for all
        // rejections (nothing new leaks to the caller).
        let token_len = token.len();
        let (contact_id, secret) = match parse_contact_bound_token(token) {
            Some(pair) => pair,
            None => {
                tracing::debug!(
                    token_len = token_len,
                    "setup_password rejected: token did not parse as `{{uuid}}.{{secret}}`"
                );
                return Err(AppError::BadRequest(
                    "Invalid or expired setup token".to_string(),
                ));
            }
        };

        // PMS-1244: look the row up by its equality-matchable SHA-256
        // `lookup_hash` instead of scanning every row for the contact, so
        // exactly one Argon2 verify runs per redemption attempt regardless
        // of how many other rows the contact has (candidate_count is still
        // logged as `0 or 1` in spirit - `row.is_some()` - since there is
        // now at most one row to find).
        let row = sqlx::query_as::<_, (Uuid, Uuid, String, Option<DateTime<Utc>>, DateTime<Utc>)>(
            r#"
                SELECT id, tenant_id, token_hash, used_at, expires_at
                FROM portal_setup_tokens
                WHERE contact_id = $1 AND lookup_hash = $2
                "#,
        )
        .bind(contact_id)
        .bind(sha256_hex(secret))
        .fetch_optional(self.db.migrator_pool())
        .await?;

        let row_hash = row
            .as_ref()
            .map(|(_, _, token_hash, _, _)| token_hash.as_str());
        let verified = verify_password_or_dummy(secret, row_hash).await?;
        let Some((token_id, tenant_id, _, used_at, expires_at)) = row.filter(|_| verified) else {
            tracing::debug!(
                contact_id = %contact_id,
                "setup_password rejected: no portal_setup_tokens row's lookup hash matched the presented secret"
            );
            return Err(AppError::BadRequest(
                "Invalid or expired setup token".to_string(),
            ));
        };
        if used_at.is_some() {
            tracing::debug!(
                contact_id = %contact_id,
                token_id = %token_id,
                "setup_password rejected: token hash matched but row is already used"
            );
            return Err(AppError::Gone("Setup token already used".to_string()));
        }
        if expires_at <= Utc::now() {
            tracing::debug!(
                contact_id = %contact_id,
                token_id = %token_id,
                expires_at = %expires_at,
                now = %Utc::now(),
                "setup_password rejected: token hash matched but row is past expiry"
            );
            return Err(AppError::BadRequest(
                "Invalid or expired setup token".to_string(),
            ));
        }

        // Enforce the shared password policy. mokosh-contact-login
        // prompt 004: same rule as the staff setup + reset flows -
        // 12-char floor + zxcvbn score >= 3 + common-password
        // blocklist (see `utils::password_policy`).
        let hint_strings = self.password_context_hints(contact_id).await?;
        let hint_refs: Vec<&str> = hint_strings.iter().map(|s| s.as_str()).collect();
        crate::utils::password_policy::validate(
            new_password,
            &hint_refs,
            crate::utils::password_policy::PasswordPolicy::default(),
        )
        .map_err(|e| {
            let crate::utils::password_policy::PasswordPolicyError::UserMessage(m) = e;
            AppError::BadRequest(m)
        })?;

        let hash = hash_password(new_password).await?;
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE contacts SET portal_password_hash = $1, is_portal_user = TRUE, \
             portal_failed_login_count = 0, portal_locked_until = NULL, updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(&hash)
        .bind(contact_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE portal_setup_tokens SET used_at = NOW() WHERE id = $1 AND tenant_id = $2",
        )
        .bind(token_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        // Kill any OTHER outstanding setup tokens for the same
        // contact so a second magic-link floating in the customer's
        // inbox cannot redeem after they already set a password.
        sqlx::query(
            "UPDATE portal_setup_tokens SET used_at = NOW() \
             WHERE contact_id = $1 AND tenant_id = $2 AND id <> $3 AND used_at IS NULL",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .bind(token_id)
        .execute(&mut *tx)
        .await?;
        // A new password ends every existing session (PMS-1062): the
        // customer signs in again with it, and a refresh token that
        // leaked before the reset is dead the moment the reset lands.
        sqlx::query(
            "UPDATE contact_sessions SET revoked_at = NOW() \
             WHERE contact_id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Update,
            audit_subtype,
            None,
            None,
        )
        .await;
        Ok(())
    }

    // PMS-1343: `request_password_reset` and `reset_password` went with the
    // two endpoints they served. The MSP reissues a portal password by
    // resending the setup link, which redeems through `set_password_with_token`
    // above under the `portal.setup_password` subtype; there is no
    // customer-initiated reset to write a `portal.password_reset` row.

    /// mokosh-contact-login prompt 004: hydrate every field the SPA
    /// needs after a cold-load or a login. One JOIN so the SPA can
    /// render the top-bar + sidebar + capability gates without a
    /// second round-trip.
    // SPEC-5.471
    pub async fn me(&self, tenant_id: Uuid, contact_id: Uuid) -> AppResult<ContactMe> {
        // MAPPS-617: pull both branding JSONBs alongside the existing
        // top-bar / sidebar fields so `effective_branding` folds into
        // this same round-trip.
        // Merge cleanup: box the large variant in a follow-up (out of scope for the route-overlap fix)
        #[allow(clippy::type_complexity)]
        let row: (
            Uuid,
            Uuid,
            Option<String>,
            String,
            String,
            Uuid,
            String,
            Option<String>,
            bool,
            serde_json::Value,
            serde_json::Value,
            String,
        ) = sqlx::query_as(
            r#"
            SELECT c.id, c.tenant_id, c.email, c.first_name, c.last_name,
                   c.company_id, co.name, co.portal_slug, c.portal_mfa_enabled,
                   t.branding, co.branding, t.name
            FROM contacts c
            INNER JOIN companies co ON co.id = c.company_id
            INNER JOIN tenants t ON t.id = c.tenant_id
            WHERE c.id = $1 AND c.tenant_id = $2
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_one(self.db.migrator_pool())
        .await?;
        let (
            id,
            tid,
            email,
            first_name,
            last_name,
            cid,
            company_name,
            portal_slug,
            mfa_enabled,
            tenant_branding,
            company_branding,
            organization_name,
        ) = row;
        let email = email.unwrap_or_default();
        let portal_slug = portal_slug.unwrap_or_default();
        let roles: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT pr.id, pr.name \
             FROM contact_role_assignments cra \
             INNER JOIN portal_roles pr ON pr.id = cra.role_id \
             WHERE cra.contact_id = $1 AND cra.tenant_id = $2 \
             ORDER BY pr.name",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_all(self.db.migrator_pool())
        .await?;
        let caps = self.load_capabilities(tenant_id, contact_id).await?;
        let tenant_b: mokosh_types::tenants::TenantBranding =
            decode_branding_or_default("tenant", tenant_id, tenant_branding);
        let company_b: mokosh_types::contacts::CompanyBranding =
            decode_branding_or_default("company", cid, company_branding);
        // MAPPS-807: the customer's brand names the MSP even when no branding
        // name was configured, the way the MSP's emails already do.
        let effective_branding = crate::modules::branding::effective::customer_branding(
            &tenant_b,
            &company_b,
            &organization_name,
        );
        Ok(ContactMe {
            id,
            tenant_id: tid,
            company_id: cid,
            email,
            first_name,
            last_name,
            company_name,
            portal_slug,
            roles: roles
                .into_iter()
                .map(|(id, name)| ContactRoleSnippet { id, name })
                .collect(),
            caps,
            mfa_enabled,
            effective_branding,
        })
    }

    /// mokosh-contact-login prompt 004: `/api/v1/contact/portal/{slug}/host`.
    /// Public endpoint that returns branding + tenant status regardless
    /// of the tenant's active state so the SPA can render a suspended
    /// splash. Unknown slugs 404 (enumeration-resistant).
    // SPEC-5.490
    pub async fn resolve_host(&self, slug: &str) -> AppResult<Option<ContactPortalHostHint>> {
        // MAPPS-617: pull both branding JSONBs so `effective_branding`
        // can resolve on this single round-trip; the SPA reads the
        // merged block to paint step-2 login without a second fetch.
        let row: Option<(
            String,
            String,
            String,
            String,
            serde_json::Value,
            serde_json::Value,
        )> = sqlx::query_as(
            r#"
            SELECT co.name, co.portal_slug, t.name, t.status, t.branding, co.branding
            FROM companies co
            INNER JOIN tenants t ON t.id = co.tenant_id
            WHERE co.portal_slug = $1
            "#,
        )
        .bind(slug)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        Ok(row.map(
            |(
                company_name,
                slug,
                tenant_display_name,
                tenant_status,
                tenant_branding,
                company_branding,
            )| {
                // PMS-1659 finding: WARN on decode failure. No tenant /
                // company id in this closure, so key the log off the
                // portal slug (the public identifier for this row).
                let tenant_b: mokosh_types::tenants::TenantBranding =
                    match serde_json::from_value(tenant_branding) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(portal_slug = %slug, error = %e, "contact-portal resolve_host: tenant.branding failed to decode");
                            Default::default()
                        }
                    };
                let company_b: mokosh_types::contacts::CompanyBranding =
                    match serde_json::from_value(company_branding) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(portal_slug = %slug, error = %e, "contact-portal resolve_host: company.branding failed to decode");
                            Default::default()
                        }
                    };
                let effective_branding = crate::modules::branding::effective::customer_branding(
                    &tenant_b,
                    &company_b,
                    &tenant_display_name,
                );
                ContactPortalHostHint {
                    company_name,
                    portal_slug: slug,
                    tenant_display_name,
                    tenant_status,
                    // MAPPS-807: names the MSP on the sign-in page even with
                    // no branding name configured, from the same
                    // `tenants.name` the emails use.
                    effective_branding,
                }
            },
        ))
    }

    /// mokosh-contact-login prompt 011 (PMS-928): sibling of
    /// `resolve_host` keyed on the Company's numeric `portal_id`. Same
    /// wire shape (`ContactPortalHostHint`) so the SPA renders the same
    /// suspended-tenant splash + branding regardless of which URL
    /// (Portal ID or legacy slug) the visitor followed. Unknown ids
    /// return `Ok(None)` (routed to 404 upstream, enum-resistant).
    ///
    /// The row's `portal_slug` may be NULL for a Company created after
    /// the slug column starts being deprecated; the returned hint
    /// carries the (possibly empty) slug value for backward compat with
    /// SPA code that still reads it.
    // SPEC-5.490
    pub async fn resolve_host_by_portal_id(
        &self,
        portal_id: i64,
    ) -> AppResult<Option<ContactPortalHostHint>> {
        // MAPPS-617: same effective-branding wire-up as `resolve_host`.
        let row: Option<(
            String,
            Option<String>,
            String,
            String,
            serde_json::Value,
            serde_json::Value,
        )> = sqlx::query_as(
            r#"
            SELECT co.name, co.portal_slug, t.name, t.status, t.branding, co.branding
            FROM companies co
            INNER JOIN tenants t ON t.id = co.tenant_id
            WHERE co.portal_id = $1
            "#,
        )
        .bind(portal_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        Ok(row.map(
            |(
                company_name,
                slug,
                tenant_display_name,
                tenant_status,
                tenant_branding,
                company_branding,
            )| {
                // PMS-1659 finding: WARN on decode failure. Key by
                // portal_id (the public identifier for this lookup).
                let tenant_b: mokosh_types::tenants::TenantBranding =
                    match serde_json::from_value(tenant_branding) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(portal_id = portal_id, error = %e, "contact-portal resolve_host_by_portal_id: tenant.branding failed to decode");
                            Default::default()
                        }
                    };
                let company_b: mokosh_types::contacts::CompanyBranding =
                    match serde_json::from_value(company_branding) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(portal_id = portal_id, error = %e, "contact-portal resolve_host_by_portal_id: company.branding failed to decode");
                            Default::default()
                        }
                    };
                let effective_branding = crate::modules::branding::effective::customer_branding(
                    &tenant_b,
                    &company_b,
                    &tenant_display_name,
                );
                ContactPortalHostHint {
                    company_name,
                    portal_slug: slug.unwrap_or_default(),
                    tenant_display_name,
                    tenant_status,
                    // MAPPS-807: names the MSP on the sign-in page even with
                    // no branding name configured, from the same
                    // `tenants.name` the emails use.
                    effective_branding,
                }
            },
        ))
    }

    /// mokosh-contact-login prompt 011 (PMS-928): resolve a legacy
    /// `portal_slug` to the Company's numeric `portal_id`. Powers the
    /// client-side compat redirect: a visitor who follows an older
    /// `/portal/{slug}/login` URL hits `GET
    /// /api/v1/contact/portal/{slug}/resolve-to-portal-id`, the SPA
    /// swaps the URL for `/portal/{portal_id}/login` and re-routes.
    /// Returns `Ok(None)` when the slug is unknown OR when the
    /// matching Company has not been assigned a portal_id yet
    /// (upstream 404 either way, enum-resistant).
    // SPEC-5.491
    pub async fn resolve_slug_to_portal_id(&self, slug: &str) -> AppResult<Option<i64>> {
        let row: Option<Option<i64>> =
            sqlx::query_scalar("SELECT portal_id FROM companies WHERE portal_slug = $1")
                .bind(slug)
                .fetch_optional(self.db.migrator_pool())
                .await?;
        Ok(row.flatten())
    }

    /// mokosh-contact-login prompt 010 (PMS-918): request a magic-link
    /// sign-in for `email` on the tenant carrying `slug` (a Company
    /// `portal_slug`) or, when no slug is supplied, drop silently. Always
    /// returns `Ok(())` regardless of outcome so an attacker cannot use
    /// the response shape to tell a matched email from an unmatched one.
    ///
    /// Tenant resolution: this endpoint has no bearer token and the
    /// finder page lives at the tenant-agnostic `/portal/login` URL,
    /// so the SPA passes the Company slug it remembers in
    /// localStorage as `contact_last_slug`. The server maps that slug
    /// to a Company + tenant. If the slug is absent or unknown, no
    /// intent row is inserted (there is no Host-header-based tenant
    /// lookup on this deployment: mokosh tenants share the same
    /// `msp.<apex>` host). If the caller wants cross-tenant discovery
    /// they visit each MSP's URL in turn - the tenant-isolation
    /// invariant from prompt 010's threat model.
    ///
    /// Rate-limited via DB counting on `portal_login_intents`:
    /// per-IP > 20 in 60 s and per-email > 5 in 15 min silently drop.
    /// Both counters query the table directly so no in-process
    /// middleware needs to be wired.
    // SPEC-5.463, SPEC-5.464, SPEC-5.465, SPEC-5.466
    #[tracing::instrument(skip_all)]
    pub async fn request_login_link(
        &self,
        email: &str,
        slug: Option<&str>,
        portal_id: Option<i64>,
        ip: Option<IpAddr>,
        user_agent: Option<&str>,
    ) -> AppResult<()> {
        // (portal_id, slug) -> tenant. When neither is supplied, or
        // neither resolves, silently drop (still 204 upstream so an
        // attacker cannot use the shape to enumerate).
        // SAFETY (PMS-285): pre-auth path with no `app.current_tenant`
        // GUC set; runs on the BYPASSRLS migrator pool. Data returned
        // is only the tenant id (used to write a subsequent row under
        // that tenant).
        //
        // mokosh-contact-login prompt 011 (PMS-928): portal_id wins
        // when both are supplied. When portal_id resolves to a
        // Company that also carries a slug, the finder additionally
        // scopes the eventual contact-match query to that Company so
        // the redeem step is auto-mint (single Company, no picker)
        // even if the same email is on file under another Company in
        // the same tenant. The scoping is captured in `scope_company_id`
        // below.
        let slug = slug.map(str::trim).filter(|s| !s.is_empty());
        // Two entry shapes:
        //   1. Caller supplies portal_id or slug -> scope to that one
        //      Company + tenant (the recurring-user flow: they know
        //      which portal they belong to).
        //   2. Caller supplies neither -> the "find my portal" flow: a
        //      fresh visitor at /portal/find has no prior slug in
        //      localStorage. Match the email across every active-tenant
        //      Company on the mokosh instance and mint one intent per
        //      resulting (tenant, contact.email) pair. Enum-resistant:
        //      zero matches produce zero intents + zero emails, same
        //      shape a hit produces (204 upstream either way).
        // MAPPS-637: a bare-email finder submission (no portal_id, no
        // slug) is the aggregation entry point retired here. Any hit
        // used to fan out one email per matched tenant, then let the
        // redeem step present the receiver with a picker across
        // Companies. Silent drop stays the response shape so the
        // endpoint keeps its enum-resistance posture; the aggregate
        // side-effects (cross-tenant intent rows, multi-email
        // fanout) do not fire.
        if portal_id.is_none() && slug.is_none() {
            tracing::info!(
                "login-link request without portal_id/slug silently dropped (MAPPS-637)"
            );
            return Ok(());
        }
        let scoped_target: Option<(Uuid, Option<Uuid>)> = {
            let resolved: Option<(Uuid, Uuid)> = sqlx::query_as(
                r#"
                SELECT co.tenant_id, co.id
                FROM companies co
                INNER JOIN tenants t ON t.id = co.tenant_id
                WHERE t.status = 'active'
                  AND (
                    ($1::BIGINT IS NOT NULL AND co.portal_id = $1)
                    OR ($1::BIGINT IS NULL AND $2::TEXT IS NOT NULL AND co.portal_slug = $2)
                  )
                "#,
            )
            .bind(portal_id)
            .bind(slug)
            .fetch_optional(self.db.migrator_pool())
            .await?;
            let Some((tid, cid)) = resolved else {
                return Ok(());
            };
            // MAPPS-637: always scope to the one resolved Company so
            // the redeem step is auto-mint (single Company, no
            // picker) even for the legacy slug entry.
            Some((tid, Some(cid)))
        };

        // Per-IP rate limit. Silent drop shape. Fires before either
        // targeting branch so a runaway caller cannot fan out extra
        // "cross-tenant discovery" writes to sidestep the ceiling.
        // SAFETY (PMS-285): the counters are pre-auth and cross-tenant
        // by design (an attacker's IP can fan out across tenants);
        // running on the migrator pool bypasses RLS so the count
        // includes rows from every tenant. That is the intended
        // scope: rate-limit the requester's IP, not one tenant's.
        if let Some(ip_addr) = ip {
            let ip_text = ip_addr.to_string();
            let per_ip: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM portal_login_intents \
                 WHERE ip = $1::inet AND created_at > NOW() - INTERVAL '1 minute'",
            )
            .bind(&ip_text)
            .fetch_one(self.db.migrator_pool())
            .await?;
            if per_ip >= LOGIN_INTENT_MAX_PER_IP_PER_MINUTE {
                tracing::info!(
                    ip = %ip_addr,
                    "login-link request silently dropped: per-IP rate limit reached"
                );
                return Ok(());
            }
        }

        // MAPPS-637: post-fix this is always exactly one target -
        // the (tenant, Company) the caller's portal_id / slug
        // resolved to. Kept as a Vec of one so the downstream loop
        // shape stays unchanged (single site vs. many, no forking
        // per call site).
        let targets: Vec<(Uuid, Option<Uuid>)> = match scoped_target {
            Some(t) => vec![t],
            None => return Ok(()),
        };

        // Per-email rate limit: same counter shape as before, but now
        // summed across every matching tenant so an attacker cannot
        // use the cross-tenant fan-out to escape the ceiling. Counted
        // by the email alone (not per-tenant) because a single visitor
        // requesting a link legitimately covers every portal they hold
        // in one submit.
        let per_email: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM portal_login_intents \
             WHERE LOWER(email) = LOWER($1) \
             AND created_at > NOW() - INTERVAL '15 minutes'",
        )
        .bind(email)
        .fetch_one(self.db.migrator_pool())
        .await?;
        if per_email >= LOGIN_INTENT_MAX_PER_EMAIL_PER_15_MIN {
            tracing::info!("login-link request silently dropped: per-email rate limit reached");
            return Ok(());
        }

        // Fan out. Per-tenant match check + intent + notification.
        for (tenant_id, company_scope_id) in targets {
            let contact_count: i64 = sqlx::query_scalar(
                r#"
                SELECT COUNT(*)
                FROM contacts c
                INNER JOIN companies co ON co.id = c.company_id
                WHERE c.tenant_id = $1
                  AND LOWER(c.email) = LOWER($2)
                  AND c.is_portal_user = TRUE
                  AND co.portal_slug IS NOT NULL
                  AND ($3::UUID IS NULL OR c.company_id = $3)
                "#,
            )
            .bind(tenant_id)
            .bind(email)
            .bind(company_scope_id)
            .fetch_one(self.db.migrator_pool())
            .await?;
            if contact_count == 0 {
                continue;
            }

            let intent_id = Uuid::new_v4();
            let secret = generate_token(32);
            let secret_hash = hash_password(&secret).await?;
            let expires_at = Utc::now() + Duration::minutes(LOGIN_INTENT_TTL_MIN);
            let ip_text = ip.map(|ip| ip.to_string()).unwrap_or_default();
            sqlx::query(
                r#"
                INSERT INTO portal_login_intents
                    (id, tenant_id, email, secret_hash, expires_at, ip, user_agent, company_id)
                VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::inet, $7, $8)
                "#,
            )
            .bind(intent_id)
            .bind(tenant_id)
            .bind(email)
            .bind(&secret_hash)
            .bind(expires_at)
            .bind(&ip_text)
            .bind(user_agent)
            .bind(company_scope_id)
            .execute(self.db.migrator_pool())
            .await?;

            let magic_link_url = format!(
                "{}/portal/pick?token={}.{}",
                self.spa_base_url.trim_end_matches('/'),
                intent_id,
                secret,
            );
            if let Some(notify) = self.notifications.as_ref() {
                let context = serde_json::json!({
                    "recipient_email": email,
                    "magic_link_url": magic_link_url,
                });
                // PMS-1659 F: a failed dispatch used to be swallowed with
                // `let _ = ...`, so a magic-link mail that could not be
                // sent left the caller with a 204 and no trace. The intent
                // is persisted whatever happens (the SPA shape stays the
                // same so a login does not leak existence); WARN with the
                // intent + tenant so the dispatch failure is findable.
                // No credential in the log: only the intent id.
                if let Err(e) = notify
                    .dispatch(
                        TenantId::from_trusted(tenant_id),
                        "auth.login_link",
                        &context,
                    )
                    .await
                {
                    tracing::warn!(
                        intent_id = %intent_id,
                        tenant_id = %tenant_id,
                        error = %e,
                        "auth.login_link dispatch failed; intent persisted"
                    );
                }
            } else {
                // PMS-1663: the magic-link URL carries the live single-use
                // secret; CLAUDE.md invariant "a log line must not carry a
                // usable credential". Record the intent id only.
                tracing::warn!(
                    intent_id = %intent_id,
                    "no notifications dispatcher wired; login-link intent persisted but no message queued"
                );
            }
        }
        Ok(())
    }

    /// mokosh-contact-login prompt 010 (PMS-918): redeem a magic link
    /// minted by `request_login_link` (or by
    /// `ContactService::grant_portal_access`). Parses `{intent_id}.{secret}`,
    /// verifies the hash, loads the matching portal contact, and marks
    /// the intent used in the same transaction that decides to sign
    /// the contact in, so a race between two clicks lands one winner.
    ///
    /// - 0 matches (revoked between mint + click) -> generic
    ///   `AppError::BadRequest("This link is invalid or has expired")`.
    /// - 1 match -> auto-mint access + refresh in
    ///   `LoginLinkRedeemOutcome.auto`.
    /// - >=2 matches -> the same generic 400 (MAPPS-637 retired the
    ///   picker); the intent is consumed.
    ///
    /// PMS-1077: a contact with MFA on is answered `mfa_required: true`
    /// with empty tokens on a POST that carries no code, and the intent
    /// is NOT consumed, so the second POST with `{ token, mfa_code }`
    /// (or `recovery_code`) finds the link still live. The code goes
    /// through the same `verify_second_factor` as the password login:
    /// a wrong one is a 401 that ticks `portal_failed_login_count` and
    /// leaves the link live (bounded by its expiry and by the PMS-501
    /// lockout, which this path honours too); a right one consumes the
    /// link and mints. Before this the intent was consumed before the
    /// gate, so the second POST was refused as a replay and a contact
    /// with MFA on could never finish a magic-link login.
    ///
    /// Every link failure folds to the same generic 400 copy so the
    /// caller cannot tell WHY the token was rejected (expired vs.
    /// already-used vs. revoked vs. malformed).
    // SPEC-5.467, SPEC-5.468, SPEC-5.469, SPEC-5.470
    #[tracing::instrument(skip_all)]
    pub async fn redeem_login_link(
        &self,
        token: &str,
        mfa_code: Option<&str>,
        recovery_code: Option<&str>,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<LoginLinkRedeemOutcome> {
        // Diagnostic-only: log which of the five rejection branches
        // fires (parse, missing intent row, used/expired, hash
        // mismatch, no candidates). Response copy stays the enum-
        // resistant generic "invalid or expired" for every failure.
        let token_len = token.len();
        let invalid = || AppError::BadRequest("This link is invalid or has expired".to_string());

        let (intent_id, secret) = match parse_intent_bound_token(token) {
            Some(pair) => pair,
            None => {
                tracing::warn!(
                    token_len = token_len,
                    "redeem_login_link rejected: token did not parse as `{{intent_uuid}}.{{secret}}`"
                );
                return Err(invalid());
            }
        };

        // Load + verify + mark-used atomically in one BYPASSRLS tx so
        // a race between two clicks lands exactly one winner. This
        // path is unauthenticated (no `app.current_tenant` GUC to
        // set), so it runs on the migrator pool; the tenant id is
        // read off the intent row itself and threaded through the
        // downstream candidate query as an explicit `WHERE tenant_id
        // = $1` filter.
        let mut tx = self.db.migrator_pool().begin().await?;
        #[allow(clippy::type_complexity)]
        let intent: Option<(
            Uuid,
            Uuid,
            String,
            String,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
            Option<Uuid>,
        )> = sqlx::query_as(
            r#"
                SELECT id, tenant_id, email, secret_hash, used_at, expires_at, company_id
                FROM portal_login_intents
                WHERE id = $1
                FOR UPDATE
                "#,
        )
        .bind(intent_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((_, tenant_id, intent_email, secret_hash, used_at, expires_at, scope_company_id)) =
            intent
        else {
            tracing::debug!(
                intent_id = %intent_id,
                "redeem_login_link rejected: no portal_login_intents row for that intent id"
            );
            return Err(invalid());
        };
        if used_at.is_some() {
            tracing::debug!(
                intent_id = %intent_id,
                used_at = ?used_at,
                "redeem_login_link rejected: intent row is already used"
            );
            return Err(invalid());
        }
        if expires_at <= Utc::now() {
            tracing::debug!(
                intent_id = %intent_id,
                expires_at = %expires_at,
                now = %Utc::now(),
                "redeem_login_link rejected: intent row is past expiry"
            );
            return Err(invalid());
        }
        if !verify_password(secret, &secret_hash).await? {
            tracing::debug!(
                intent_id = %intent_id,
                "redeem_login_link rejected: secret hash did not verify against the row"
            );
            return Err(invalid());
        }

        // Candidate lookup, on the same connection while the intent
        // row stays locked: the intent is consumed further down, only
        // once this call has decided to sign the contact in (PMS-1077).
        // Rows where the tenant is suspended or the Company has no
        // portal_slug never appear (a suspended tenant is not a valid
        // destination and a slug-less Company cannot render its
        // `/portal/{slug}/*` URLs anyway). Zero rows = same generic
        // invalid error above; do NOT leak revocation.
        #[allow(clippy::type_complexity)]
        let candidates: Vec<(
            Uuid,
            Uuid,
            Uuid,
            String,
            String,
            String,
            bool,
            Option<String>,
            Option<String>,
            Option<DateTime<Utc>>,
        )> = sqlx::query_as(
            r#"
                SELECT c.id, c.tenant_id, c.company_id, c.email,
                       co.name AS company_name, co.portal_slug,
                       c.portal_mfa_enabled, c.portal_password_hash,
                       c.portal_mfa_secret, c.portal_locked_until
                FROM contacts c
                INNER JOIN companies co ON co.id = c.company_id
                INNER JOIN tenants t ON t.id = c.tenant_id
                WHERE c.tenant_id = $1
                  AND LOWER(c.email) = LOWER($2)
                  AND c.is_portal_user = TRUE
                  AND t.status = 'active'
                  AND co.portal_slug IS NOT NULL
                  AND ($3::UUID IS NULL OR c.company_id = $3)
                ORDER BY co.name
                "#,
        )
        .bind(tenant_id)
        .bind(&intent_email)
        .bind(scope_company_id)
        .fetch_all(&mut *tx)
        .await?;
        if candidates.is_empty() {
            tracing::debug!(
                intent_id = %intent_id,
                tenant_id = %tenant_id,
                scope_company_id = ?scope_company_id,
                "redeem_login_link rejected: intent verified but no portal contact matches (email/is_portal_user/tenant active/portal_slug present)"
            );
            return Err(invalid());
        }

        // Single-match: auto-mint. MFA gate mirrors the shape prompt
        // 004 login returns (empty tokens + mfa_required = true); the
        // SPA re-POSTs here with the code (PMS-1077).
        if candidates.len() == 1 {
            let (
                contact_id,
                tid,
                company_id,
                email_row,
                _company_name,
                slug,
                mfa_enabled,
                pwd_hash,
                mfa_secret,
                locked_until,
            ) = candidates.into_iter().next().unwrap();
            // PMS-1063: the gate is `portal_mfa_enabled`, the same
            // flag the password login reads, not whether a secret
            // happens to be staged: an enrolment that was started and
            // abandoned must not lock the magic link.
            if mfa_enabled {
                let supplied_totp = mfa_code.map(str::trim).filter(|s| !s.is_empty());
                let supplied_recovery = recovery_code.map(str::trim).filter(|s| !s.is_empty());
                if supplied_totp.is_none() && supplied_recovery.is_none() {
                    // Pre-signal. `tx` drops here unconsumed, so the
                    // link is still live for the second POST.
                    return Ok(LoginLinkRedeemOutcome {
                        auto: Some(ContactLoginResponse {
                            access_token: String::new(),
                            refresh_token: String::new(),
                            expires_at: Utc::now(),
                            contact: None,
                            mfa_required: true,
                            password_setup_url: None,
                        }),
                        candidates: None,
                    });
                }
                // The PMS-501 lockout the password login honours: a
                // second-factor grinder on this path meets the same
                // wall.
                if let Some(until) = locked_until {
                    if until > Utc::now() {
                        // PMS-773: the window's own remaining time is the wait
                        // the caller is owed, floored at 1 so a sub-second
                        // remainder is never reported as "retry immediately".
                        let retry_after = (until - Utc::now()).num_seconds().max(1) as u64;
                        return Err(AppError::rate_limited(Some(retry_after)));
                    }
                }
                let second_factor_ok = self
                    .verify_second_factor(
                        tid,
                        contact_id,
                        mfa_secret.as_deref(),
                        supplied_totp,
                        supplied_recovery,
                    )
                    .await?;
                if !second_factor_ok {
                    // Wrong code: tick the counter, leave the link
                    // live (its expiry and the lockout bound the
                    // retries), and say so with the login's 401
                    // rather than the link's 400. The counter must not
                    // silently stop advancing, so a write failure is
                    // logged at error; the response is unchanged.
                    if let Err(e) = self.register_failed_login(tid, contact_id).await {
                        tracing::error!(tenant_id = %tid, contact_id = %contact_id, error = %e, "failed to register failed login attempt");
                    }
                    // PMS-1089: the same row the password login writes
                    // for a wrong code. The transaction is released
                    // first so the audit write does not wait on a
                    // second pool connection while this one is held.
                    drop(tx);
                    self.audit(
                        tid,
                        Some(contact_id),
                        AuditAction::Login,
                        "portal.mfa_failed",
                        user_agent,
                        ip,
                    )
                    .await;
                    return Err(AppError::Unauthorized);
                }
            }
            // Decided: consume the link before anything is minted, so
            // the concurrent click waiting on the row lock sees it
            // used.
            sqlx::query("UPDATE portal_login_intents SET used_at = NOW() WHERE id = $1")
                .bind(intent_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            // Option-1 first-login gate: contact without a password
            // must set one before landing on /dashboard. Do NOT mint
            // the session yet; hand the SPA the set-password URL so
            // the recipient completes the password step. Post-set,
            // the standard login flow takes over.
            if pwd_hash.is_none() {
                let url = self.mint_password_setup_url(tid, contact_id, &slug).await?;
                return Ok(LoginLinkRedeemOutcome {
                    auto: Some(ContactLoginResponse {
                        access_token: String::new(),
                        refresh_token: String::new(),
                        expires_at: Utc::now(),
                        contact: None,
                        mfa_required: false,
                        password_setup_url: Some(url),
                    }),
                    candidates: None,
                });
            }
            let response = self
                .mint_session_for_contact(tid, contact_id, company_id, &email_row, user_agent, ip)
                .await?;
            return Ok(LoginLinkRedeemOutcome {
                auto: Some(response),
                candidates: None,
            });
        }

        // MAPPS-637: multi-match is now an invalid-link outcome. The
        // aggregate-by-email picker retired; a token that would have
        // fed the picker is treated the same as an expired / unknown
        // one, and is consumed the way it was before PMS-1077. The
        // caller must reach for their Portal ID and use the
        // Portal-ID + password login path instead. Enum-resistant:
        // returns the SAME "invalid" AppError the empty-candidates
        // branch above produces, so a probe cannot distinguish
        // "multi-match" from "expired".
        sqlx::query("UPDATE portal_login_intents SET used_at = NOW() WHERE id = $1")
            .bind(intent_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Err(invalid())
    }

    // MAPPS-637: `select_login_candidate` retired. The multi-match
    // magic-link picker + its "one selection token → any of N
    // contacts" primitive were the aggregate-by-email hazard
    // MAPPS-636 removed on the client. Retiring the server method
    // + the selection-token machinery closes the wire path a
    // non-SPA client could still hit.

    /// mokosh-contact-login option-1 first-login gate: mint a fresh
    /// portal_setup_tokens row for `contact_id` and return the
    /// `/portal/{slug}/set-password?token=...` URL the SPA must redirect
    /// to. Called from the magic-link paths (redeem + select) when the
    /// target contact has never set a password: forces the "set a
    /// password to remember it" step before minting the session. On any
    /// pre-existing pending token this deletes it first so only the
    /// freshest link redeems.
    // SPEC-5.469
    async fn mint_password_setup_url(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        portal_slug: &str,
    ) -> AppResult<String> {
        let secret = generate_token(64);
        let token_hash = hash_password(&secret).await?;
        let lookup_hash = sha256_hex(&secret);
        let token = format!("{contact_id}.{secret}");
        let expires_at = Utc::now() + Duration::hours(72);
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE portal_setup_tokens SET used_at = NOW() \
             WHERE contact_id = $1 AND tenant_id = $2 AND used_at IS NULL",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO portal_setup_tokens (tenant_id, contact_id, token_hash, lookup_hash, expires_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .bind(&token_hash)
        .bind(&lookup_hash)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(format!(
            "{}/portal/{}/set-password?token={}",
            self.spa_base_url.trim_end_matches('/'),
            portal_slug,
            token,
        ))
    }

    /// Shared session-minting used by `redeem_login_link` (single
    /// match) and `select_login_candidate` (multi match). Returns the
    /// same `ContactLoginResponse` shape the password login path uses.
    // SPEC-5.449, SPEC-5.469
    async fn mint_session_for_contact(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        company_id: Uuid,
        email: &str,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<ContactLoginResponse> {
        let caps = self.load_capabilities(tenant_id, contact_id).await?;
        let session_id = Uuid::new_v4();
        let (access_token, expires_at) =
            self.mint_access_token(tenant_id, contact_id, company_id, email, &caps, session_id)?;
        // PMS-1062: a login starts a rotation family, named by its
        // first session.
        let refresh_token = self
            .mint_refresh_token(
                tenant_id, contact_id, session_id, session_id, user_agent, ip,
            )
            .await?;
        // Stamp last-login and, as the password login does, clear the
        // PMS-501 failure count a second factor may have ticked
        // (PMS-1077). Best-effort: a failure here must not abort the
        // session mint but also must not stay silent (PMS-1575).
        if let Err(e) = sqlx::query(
            "UPDATE contacts \
             SET portal_last_login_at = NOW(), portal_failed_login_count = 0, \
                 portal_locked_until = NULL, updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await
        {
            tracing::warn!(
                contact_id = %contact_id,
                error = %e,
                "best-effort portal_last_login_at stamp on mint_session_for_contact failed; counters not reset"
            );
        }
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Login,
            "portal.login_link",
            user_agent,
            ip,
        )
        .await;
        let me = self.me(tenant_id, contact_id).await?;
        Ok(ContactLoginResponse {
            access_token,
            refresh_token,
            expires_at,
            contact: Some(me),
            mfa_required: false,
            password_setup_url: None,
        })
    }

    // MAPPS-637: selection-token mint + decode helpers retired
    // alongside `select_login_candidate` above. Nothing on the wire
    // reads or writes `ContactLoginSelectClaims` any more.

    /// mokosh-contact-login prompt 004: fail-closed check that the
    /// contact-portal's owning tenant is `status = 'active'`. Called
    /// by the middleware on every authenticated /api/v1/contact/*
    /// request so a `TenantService::suspend_tenant` (or the future
    /// cancel_tenant if we bring it back) kicks live contact
    /// sessions on the next fetch. Mirrors MAPPS-557 on the retired
    /// portal plane.
    // SPEC-5.436
    pub async fn ensure_tenant_active(&self, tenant_id: Uuid) -> AppResult<()> {
        // SAFETY (PMS-285 / PMS-692): `tenants` is the RLS-exempt isolation
        // root (migration 038: `table_name != 'tenants'`), so this single-
        // row status read is safe on the NOBYPASSRLS app pool with no GUC.
        let status: Option<String> = sqlx::query_scalar("SELECT status FROM tenants WHERE id = $1")
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await?;
        match status.as_deref() {
            Some("active") => Ok(()),
            _ => Err(AppError::Forbidden("This portal is not active".to_string())),
        }
    }

    /// PMS-1224: fail-closed check that the access token's `sid` still
    /// carries authority. Called by the middleware on every
    /// authenticated /api/v1/contact/* request so `revoke_session`, the
    /// revoke inside `change_password`, and `revoke_portal_access`
    /// (`contacts::service`) all kick the bearer on its next use rather
    /// than only at its next refresh.
    ///
    /// PMS-1259: the question is asked of the ROTATION FAMILY, not of
    /// the one row. `revoked_at` carries two meanings, and rotation is
    /// the odd one out: `refresh` stamps it on the presented row before
    /// minting the successor, which means SUPERSEDED, while every other
    /// writer (`revoke_session_family` and its five callers,
    /// `set_password_with_token`, `change_password`,
    /// `revoke_portal_access`) stamps a whole family or every row the
    /// contact holds, which means REVOKED. Reading the row alone
    /// conflated the two and killed a still-unexpired access token the
    /// moment its sibling refresh token rotated, so any request the SPA
    /// had in flight across a refresh came back 401. Asking the family
    /// refuses every real revocation exactly as before, because all of
    /// them take the family or wider.
    ///
    /// A `sid` naming no row leaves the sub-select NULL, which matches
    /// no family, so a purged session stays a refusal.
    // SPEC-5.435
    pub async fn ensure_session_active(&self, tenant_id: Uuid, session_id: Uuid) -> AppResult<()> {
        let family_live: bool = sqlx::query_scalar(
            "SELECT EXISTS(\
               SELECT 1 FROM contact_sessions live \
               WHERE live.tenant_id = $2 \
                 AND live.revoked_at IS NULL \
                 AND live.family_id = ( \
                       SELECT family_id FROM contact_sessions \
                       WHERE id = $1 AND tenant_id = $2))",
        )
        .bind(session_id)
        .bind(tenant_id)
        .fetch_one(self.db.migrator_pool())
        .await?;
        if family_live {
            Ok(())
        } else {
            Err(AppError::Unauthorized)
        }
    }

    /// PMS-1222: re-check, on every request, the subset of `login`'s
    /// gates that stays meaningful after a token has been minted.
    /// `login` (lines 160-210 before this change) resolves a company,
    /// then requires the contact row to still be `is_portal_user = TRUE`
    /// for that tenant, then refuses a locked-out contact; the
    /// middleware used to check none of that, only the owning tenant's
    /// status, so revoking portal access at the contact level (or
    /// locking the account) had no effect until the 15-min access
    /// token expired. Portal_id/slug resolution and the password/MFA
    /// checks stay login-only: they establish a NEW session and have
    /// no per-request analogue to re-check against one already minted.
    ///
    /// Fails closed on a MISSING or SUSPENDED tenant: `Ok(false)` so the
    /// caller only needs one bool check. A database fault, by contrast,
    /// propagates so the middleware's warn path fires (SPEC-5.431) and
    /// an outage does not read as "tenant inactive".
    // SPEC-5.430, SPEC-5.436
    //
    // PMS-1659 F1: the previous `.is_err()` collapsed every error
    // (including DB faults) into `Ok(false)`, which the middleware
    // then logged as an ordinary access-check rejection rather than
    // a fault. Distinguish the two.
    pub async fn contact_access_ok(&self, tenant_id: Uuid, contact_id: Uuid) -> AppResult<bool> {
        match self.ensure_tenant_active(tenant_id).await {
            Ok(()) => {}
            Err(AppError::Forbidden(_)) | Err(AppError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        }
        let row: Option<(bool, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT is_portal_user, portal_locked_until FROM contacts \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        let Some((is_portal_user, locked_until)) = row else {
            return Ok(false);
        };
        if !is_portal_user {
            return Ok(false);
        }
        if let Some(until) = locked_until {
            if until > Utc::now() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// mokosh-contact-login prompt 004: decode a Bearer token from
    /// request headers. Middleware calls this. Verifies signature +
    /// exp + typ.
    // SPEC-5.429
    pub fn decode_token(&self, token: &str) -> AppResult<ContactJwtClaims> {
        let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
        validation.validate_exp = true;
        // Rely on the `typ` claim check below instead of `set_required_spec_claims`
        // so a mis-typ'd token gets a 401 with a clearer error path.
        validation.required_spec_claims.clear();
        validation.required_spec_claims.insert("exp".to_string());
        let decoding_key = DecodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|_| AppError::internal("jwt decoding key: empty secret"))?;
        let data = decode::<ContactJwtClaims>(token, &decoding_key, &validation)
            .map_err(|_| AppError::Unauthorized)?;
        if data.claims.token_type != CONTACT_TOKEN_TYP {
            return Err(AppError::Unauthorized);
        }
        Ok(data.claims)
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    /// Compute the effective capability set for `contact_id`. Called on
    /// every login + refresh so a role revoke lands within one tick.
    ///
    /// PMS-935: `pub(crate)` so the contact-plane routes (which do
    /// not go through `CallerContext::require_capability`) can gate
    /// on `settings:manage_own` for the profile self-edit path.
    /// PMS-1187: ask the MSP for access to an area of the portal.
    ///
    /// A contact who lacks a capability meets an empty screen and has no way
    /// to say so; the MSP hears nothing, because nothing records that a
    /// customer tried to reach something and could not. This is that record,
    /// and the mail that goes with it.
    ///
    /// Three refusals, each for its own reason. An area outside the closed set
    /// is a client bug and is refused rather than stored, so the column never
    /// holds free text an MSP has to interpret. An area the contact can
    /// already reach is refused, because asking for what you hold produces a
    /// task with nothing to do. And a second request for an area that already
    /// has one open is the SAME row: the partial unique index is what makes
    /// that true under a double click, and it is also what bounds this - a
    /// contact can hold at most one open request per area, so the whole
    /// surface is a handful of rows and a handful of mails, which is why there
    /// is no rate limiter beyond it.
    ///
    /// The notification is best effort, after the row commits. A mail relay
    /// that is down must not lose the request: the row is what the MSP answers
    /// from, and the mail is how they find out to look.
    // SPEC-5.485, SPEC-5.486
    pub async fn request_access(
        &self,
        session: &ContactSession,
        area_key: &str,
        note: Option<&str>,
    ) -> AppResult<PortalAccessRequestResponse> {
        let Some(area) = crate::modules::contact_portal::capabilities::access_area(area_key) else {
            return Err(AppError::BadRequest(format!(
                "There is no portal area called {area_key}."
            )));
        };
        let capabilities = self
            .load_capabilities(session.tenant_id, session.id)
            .await?;
        if capabilities.iter().any(|c| c == area.read_capability) {
            return Err(AppError::BadRequest(format!(
                "You can already see {}.",
                area.label
            )));
        }

        let note = note.map(str::trim).filter(|n| !n.is_empty());
        let tenant = TenantId::from_trusted(session.tenant_id);
        let mut tx = self.db.begin_with_tenant(tenant).await?;
        // ON CONFLICT over the partial index, so a second press of the button
        // finds the first request rather than opening a second one. The
        // RETURNING is empty in that case, which is what the follow-up SELECT
        // is for.
        let inserted: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
            "INSERT INTO portal_access_requests \
               (tenant_id, contact_id, company_id, area, note) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT DO NOTHING \
             RETURNING id, requested_at",
        )
        .bind(session.tenant_id)
        .bind(session.id)
        .bind(session.company_id)
        .bind(area.key)
        .bind(note)
        .fetch_optional(&mut *tx)
        .await?;
        let (id, requested_at, is_new) = match inserted {
            Some((id, at)) => (id, at, true),
            None => {
                let existing: (Uuid, DateTime<Utc>) = sqlx::query_as(
                    "SELECT id, requested_at FROM portal_access_requests \
                     WHERE tenant_id = $1 AND contact_id = $2 AND area = $3 AND status = 'open'",
                )
                .bind(session.tenant_id)
                .bind(session.id)
                .bind(area.key)
                .fetch_one(&mut *tx)
                .await?;
                (existing.0, existing.1, false)
            }
        };
        tx.commit().await?;

        if is_new {
            self.audit(
                session.tenant_id,
                Some(session.id),
                AuditAction::Create,
                "portal.access_requested",
                None,
                None,
            )
            .await;
            self.notify_access_requested(session, area, note, id).await;
        }

        Ok(PortalAccessRequestResponse {
            id,
            area: area.key.to_string(),
            status: "open".to_string(),
            requested_at,
        })
    }

    /// PMS-1187: tell the MSP. Best effort, and never the caller's problem.
    ///
    /// The recipient is the company's account manager, supplied as
    /// `recipient_user_id` the way every other staff-facing event names one;
    /// whoever else should hear about it is the tenant's to configure on the
    /// rule. A company with no account manager and an unconfigured rule mails
    /// nobody, and the request is still on the contact record where staff
    /// answer it - a gap that is stated rather than papered over with a guess
    /// at who the right person is.
    // SPEC-5.487
    async fn notify_access_requested(
        &self,
        session: &ContactSession,
        area: &'static crate::modules::contact_portal::capabilities::AccessArea,
        note: Option<&str>,
        request_id: Uuid,
    ) {
        let Some(notifications) = self.notifications.as_ref() else {
            return;
        };
        // PMS-1659 finding: the old `.unwrap_or(None)` discarded the
        // database error, so the warn log below said "the contact or
        // company could not be read" with no indication of what failed.
        // Match on the Result so a real database fault is logged with
        // the cause, distinct from a legitimately-absent row.
        let row: Option<(String, Option<String>, String, Option<Uuid>)> = match sqlx::query_as(
            "SELECT TRIM(c.first_name || ' ' || c.last_name), c.email, co.name, \
                    co.account_manager_id \
             FROM contacts c INNER JOIN companies co ON co.id = $3 \
             WHERE c.tenant_id = $1 AND c.id = $2",
        )
        .bind(session.tenant_id)
        .bind(session.id)
        .bind(session.company_id)
        .fetch_optional(self.db.migrator_pool())
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    contact_id = %session.id,
                    error = %e,
                    "portal access request notified nobody: the contact/company lookup failed"
                );
                return;
            }
        };
        let Some((contact_name, contact_email, company_name, account_manager_id)) = row else {
            tracing::warn!(
                contact_id = %session.id,
                "portal access request notified nobody: the contact or company row is absent"
            );
            return;
        };

        // PMS-1140: the renderer is a flat `{{key}}` replacer with no
        // conditionals, so a value that can be absent is composed HERE or it
        // ships as literal braces to a real person.
        let note_line = match note {
            Some(note) => format!("They said: {note}"),
            None => "They left no note.".to_string(),
        };
        let contact_url = format!(
            "{}/contacts/{}",
            self.spa_base_url.trim_end_matches('/'),
            session.id
        );
        let mut context = serde_json::json!({
            "contact_name": contact_name,
            "contact_email": contact_email.unwrap_or_default(),
            "company_name": company_name,
            "area": area.label,
            "note": note_line,
            "contact_url": contact_url,
            "request_id": request_id.to_string(),
        });
        if let (Some(manager), Some(obj)) = (account_manager_id, context.as_object_mut()) {
            obj.insert(
                "recipient_user_id".to_string(),
                serde_json::Value::String(manager.to_string()),
            );
        }
        if let Err(e) = notifications
            .dispatch(
                TenantId::from_trusted(session.tenant_id),
                "portal.access_requested",
                &context,
            )
            .await
        {
            tracing::warn!(
                contact_id = %session.id,
                area = area.key,
                "portal access request mail failed: {e}"
            );
        }
    }

    // SPEC-5.472
    pub(crate) async fn load_capabilities(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
    ) -> AppResult<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            r#"
            SELECT DISTINCT cap
            FROM contact_role_assignments cra
            INNER JOIN portal_roles pr ON pr.id = cra.role_id,
            LATERAL unnest(pr.capabilities) AS cap
            WHERE cra.contact_id = $1 AND cra.tenant_id = $2
            ORDER BY cap
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_all(self.db.migrator_pool())
        .await?;
        Ok(rows.into_iter().map(|(c,)| c).collect())
    }

    // SPEC-5.437
    fn mint_access_token(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        company_id: Uuid,
        email: &str,
        caps: &[String],
        session_id: Uuid,
    ) -> AppResult<(String, DateTime<Utc>)> {
        let now = Utc::now();
        let exp = now + Duration::minutes(ACCESS_TOKEN_TTL_MIN);
        let claims = ContactJwtClaims {
            sub: contact_id,
            tid: tenant_id,
            cid: company_id,
            email: email.to_string(),
            caps: caps.to_vec(),
            sid: session_id,
            token_type: CONTACT_TOKEN_TYP.to_string(),
            iat: now.timestamp(),
            exp: exp.timestamp(),
        };
        let encoding_key = EncodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|e| AppError::Internal(format!("jwt encoding key: {e}")))?;
        let token = encode(&Header::default(), &claims, &encoding_key)
            .map_err(|e| AppError::Internal(format!("jwt encode: {e}")))?;
        Ok((token, exp))
    }

    /// `family_id` is the first session of the rotation chain this
    /// one belongs to (PMS-1062): a login or a magic-link redeem
    /// passes its own `session_id`, a rotation passes the presented
    /// row's family forward.
    // SPEC-5.438
    async fn mint_refresh_token(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        session_id: Uuid,
        family_id: Uuid,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<String> {
        let secret = generate_token(64);
        let token_hash = hash_password(&secret).await?;
        let expires_at = Utc::now() + Duration::days(REFRESH_TOKEN_TTL_DAYS);
        let ip_text = ip.map(|ip| ip.to_string()).unwrap_or_default();
        sqlx::query(
            r#"
            INSERT INTO contact_sessions (id, tenant_id, contact_id, refresh_token_hash,
                                          expires_at, user_agent, ip_address, family_id)
            VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, '')::inet, $8)
            "#,
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(contact_id)
        .bind(&token_hash)
        .bind(expires_at)
        .bind(user_agent)
        .bind(ip_text)
        .bind(family_id)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(format!("{session_id}.{secret}"))
    }

    /// PMS-1063: verify the second factor on a login. A recovery code
    /// wins when both are supplied (the customer who lost their
    /// authenticator must get in even if the SPA still sends an empty
    /// `mfa_code`); otherwise the TOTP code is checked against the
    /// stored secret with one step of skew, and a secret still stored
    /// in the pre-PMS-871 plaintext shape is rewritten sealed once the
    /// code it produced has verified.
    // SPEC-5.446, SPEC-5.447
    async fn verify_second_factor(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        stored_secret: Option<&str>,
        totp: Option<&str>,
        recovery: Option<&str>,
    ) -> AppResult<bool> {
        if let Some(code) = recovery {
            return self
                .consume_recovery_code(tenant_id, contact_id, code)
                .await;
        }
        let Some(code) = totp else {
            return Ok(false);
        };
        let stored = stored_secret
            .ok_or_else(|| AppError::Internal("MFA enabled but no secret stored".to_string()))?;
        let opened = mfa_secret::open(stored, &self.encryption_key)?;
        let secret = crate::utils::totp::base32_decode(opened.secret_b32())
            .map_err(|_| AppError::Internal("stored MFA secret is corrupt".to_string()))?;
        if crate::utils::totp::verify(&secret, code, Utc::now(), 1).is_none() {
            return Ok(false);
        }
        if opened.needs_upgrade() {
            self.upgrade_legacy_portal_mfa_secret(
                tenant_id,
                contact_id,
                stored,
                opened.secret_b32(),
            )
            .await?;
        }
        Ok(true)
    }

    /// PMS-1063: burn one recovery code. `array_remove` is a no-op when
    /// the hash is absent, and the `ANY` predicate keeps the UPDATE from
    /// matching then, so `rows_affected` says whether a code was spent.
    // SPEC-5.446
    async fn consume_recovery_code(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        code: &str,
    ) -> AppResult<bool> {
        let candidate = crate::utils::recovery::hash_code_hex(code);
        let rows = sqlx::query(
            r#"
            UPDATE contacts
               SET portal_mfa_recovery_codes_hashes =
                     array_remove(portal_mfa_recovery_codes_hashes, $1),
                   updated_at = NOW()
             WHERE id = $2
               AND tenant_id = $3
               AND $1 = ANY(portal_mfa_recovery_codes_hashes)
            "#,
        )
        .bind(&candidate)
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await?
        .rows_affected();
        Ok(rows > 0)
    }

    /// PMS-1063 (the PMS-871 shape): rewrite a plaintext
    /// `portal_mfa_secret` sealed. Guarded on the old value so a
    /// concurrent re-enrolment is never overwritten.
    // SPEC-5.447
    async fn upgrade_legacy_portal_mfa_secret(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        stored: &str,
        secret_b32: &str,
    ) -> AppResult<()> {
        let sealed = mfa_secret::seal(secret_b32, &self.encryption_key)?;
        sqlx::query(
            "UPDATE contacts SET portal_mfa_secret = $1, updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3 AND portal_mfa_secret = $4",
        )
        .bind(&sealed)
        .bind(contact_id)
        .bind(tenant_id)
        .bind(stored)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(())
    }

    /// PMS-1063: re-verify the contact's password before a change to
    /// its second factor. A stolen access token cannot cross this.
    /// Returns the row's `portal_mfa_enabled` and `portal_mfa_secret`
    /// for the caller's next step.
    // SPEC-5.477
    async fn reauthenticate(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        current_password: &str,
    ) -> AppResult<(bool, Option<String>, String)> {
        #[allow(clippy::type_complexity)]
        let row: Option<(bool, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT portal_mfa_enabled, portal_mfa_secret, portal_password_hash, email \
             FROM contacts WHERE id = $1 AND tenant_id = $2 AND is_portal_user = TRUE",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        let Some((enabled, secret, password_hash, email)) = row else {
            return Err(AppError::Unauthorized);
        };
        let hash = password_hash.ok_or(AppError::Unauthorized)?;
        if !verify_password(current_password, &hash).await? {
            return Err(AppError::Unauthorized);
        }
        Ok((enabled, secret, email.unwrap_or_default()))
    }

    /// PMS-1086: change the password while signed in. Re-verifies the
    /// current password (`reauthenticate`), holds the new one to the
    /// shared policy `setup_password` applies, writes the hash, and
    /// revokes every session family EXCEPT the caller's own (`sid`
    /// names the row the access token was minted from), so a device
    /// the customer no longer holds is signed out while the one they
    /// are typing on keeps its refresh token: the PMS-1062 reset rule,
    /// minus the changer. Refusals: 401 on a wrong current password
    /// (the route spends re-auth budget on that one, PMS-881), 400
    /// with the policy message on a weak new password, and the hash
    /// is untouched on either.
    // SPEC-5.475
    #[tracing::instrument(skip_all)]
    pub async fn change_password(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        current_sid: Uuid,
        current_password: &str,
        new_password: &str,
    ) -> AppResult<()> {
        self.reauthenticate(tenant_id, contact_id, current_password)
            .await?;
        let hint_strings = self.password_context_hints(contact_id).await?;
        let hint_refs: Vec<&str> = hint_strings.iter().map(|s| s.as_str()).collect();
        crate::utils::password_policy::validate(
            new_password,
            &hint_refs,
            crate::utils::password_policy::PasswordPolicy::default(),
        )
        .map_err(|e| {
            let crate::utils::password_policy::PasswordPolicyError::UserMessage(m) = e;
            AppError::BadRequest(m)
        })?;
        let hash = hash_password(new_password).await?;
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE contacts SET portal_password_hash = $1, updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(&hash)
        .bind(contact_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        // PMS-1236: `<>` against a subquery that returns NULL (the current
        // session row was purged by retention) evaluates to NULL for every
        // row, so the UPDATE matched nothing and "revoke every other
        // session" silently revoked zero. `IS DISTINCT FROM` treats a NULL
        // right-hand side as distinct from any family_id, so a missing
        // current-session row now means "revoke everything" instead of
        // "revoke nothing".
        sqlx::query(
            "UPDATE contact_sessions SET revoked_at = NOW() \
             WHERE contact_id = $1 AND tenant_id = $2 AND revoked_at IS NULL \
               AND family_id IS DISTINCT FROM (SELECT family_id FROM contact_sessions WHERE id = $3)",
        )
        .bind(contact_id)
        .bind(tenant_id)
        .bind(current_sid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Update,
            "portal.password_changed",
            None,
            None,
        )
        .await;
        Ok(())
    }

    /// PMS-1085: the family the caller's access token belongs to, from
    /// its `sid`. `None` when the row is gone (a revoked-and-purged
    /// session), which the callers treat as "matches nothing".
    async fn family_of_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
    ) -> AppResult<Option<Uuid>> {
        let family: Option<Uuid> = sqlx::query_scalar(
            "SELECT family_id FROM contact_sessions WHERE id = $1 AND tenant_id = $2",
        )
        .bind(session_id)
        .bind(tenant_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        Ok(family)
    }

    /// PMS-1085: the contact's live sessions, one per rotation family
    /// (the newest unrevoked, unexpired row of each), newest login
    /// first. `current` marks the family the caller's `sid` is in.
    ///
    /// SAFETY (PMS-285): both filters are the caller's own tenant and
    /// contact ids from the verified JWT; the migrator pool is what
    /// every `contact_sessions` read here uses.
    // SPEC-5.481
    #[tracing::instrument(skip_all)]
    pub async fn list_sessions(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        current_sid: Uuid,
    ) -> AppResult<Vec<ContactSessionResponse>> {
        let current_family = self.family_of_session(tenant_id, current_sid).await?;
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            Uuid,
            DateTime<Utc>,
            DateTime<Utc>,
            DateTime<Utc>,
            Option<String>,
            Option<ipnetwork::IpNetwork>,
        )> = sqlx::query_as(
            r#"
            SELECT DISTINCT ON (s.family_id)
                   s.family_id,
                   (SELECT MIN(f.created_at) FROM contact_sessions f
                     WHERE f.family_id = s.family_id) AS issued_at,
                   s.created_at AS last_seen_at,
                   s.expires_at, s.user_agent, s.ip_address
            FROM contact_sessions s
            WHERE s.contact_id = $1
              AND s.tenant_id = $2
              AND s.revoked_at IS NULL
              AND s.expires_at > NOW()
            ORDER BY s.family_id, s.created_at DESC
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_all(self.db.migrator_pool())
        .await?;
        let mut sessions: Vec<ContactSessionResponse> = rows
            .into_iter()
            .map(
                |(family_id, issued_at, last_seen_at, expires_at, user_agent, ip)| {
                    ContactSessionResponse {
                        id: family_id,
                        issued_at,
                        last_seen_at,
                        expires_at,
                        user_agent,
                        ip_address: ip.map(|ip| ip.ip().to_string()),
                        current: current_family == Some(family_id),
                    }
                },
            )
            .collect();
        sessions.sort_by_key(|a| std::cmp::Reverse(a.issued_at));
        Ok(sessions)
    }

    /// PMS-1085: end one of the caller's OTHER sessions by family id.
    /// The caller's own family is refused with a 400 pointing at
    /// `/auth/logout`, which also clears the SPA's in-memory token; a
    /// family that is not the caller's (unknown, or another contact's)
    /// is a silent 204, the enumeration-resistant shape logout has.
    // SPEC-5.482
    #[tracing::instrument(skip_all)]
    pub async fn revoke_session(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        current_sid: Uuid,
        family_id: Uuid,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) -> AppResult<()> {
        if self.family_of_session(tenant_id, current_sid).await? == Some(family_id) {
            return Err(AppError::BadRequest(
                "Use /auth/logout to sign out of the current session".to_string(),
            ));
        }
        let owns: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM contact_sessions \
             WHERE family_id = $1 AND contact_id = $2 AND tenant_id = $3)",
        )
        .bind(family_id)
        .bind(contact_id)
        .bind(tenant_id)
        .fetch_one(self.db.migrator_pool())
        .await?;
        if !owns {
            return Ok(());
        }
        self.revoke_session_family(family_id).await?;
        // PMS-1089: the row names the contact who revoked, not the
        // family that died; the family id rides in the tracing span.
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Logout,
            "portal.session_revoked",
            user_agent,
            ip,
        )
        .await;
        Ok(())
    }

    /// PMS-1063: start MFA enrolment. Stages a fresh TOTP secret on the
    /// contact row, sealed at rest, WITHOUT flipping
    /// `portal_mfa_enabled`: only `enable_mfa`, after a live code has
    /// verified, turns it on, so a mis-set authenticator cannot lock
    /// the customer out. Calling this again before enable replaces the
    /// staged secret. 409 when MFA is already on: disable first.
    // SPEC-5.478
    #[tracing::instrument(skip_all)]
    pub async fn start_mfa_enrollment(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        current_password: &str,
    ) -> AppResult<ContactMfaSetupResponse> {
        let (enabled, _, email) = self
            .reauthenticate(tenant_id, contact_id, current_password)
            .await?;
        if enabled {
            return Err(AppError::Conflict("MFA is already enabled".to_string()));
        }
        let secret = crate::utils::totp::generate_secret();
        let secret_b32 = crate::utils::totp::base32_encode(&secret);
        let sealed = mfa_secret::seal(&secret_b32, &self.encryption_key)?;
        sqlx::query(
            "UPDATE contacts SET portal_mfa_secret = $1, updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(&sealed)
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await?;
        // The issuer the authenticator shows beside the code, the way
        // the staff plane labels it (PMS-789): a colon inside the name
        // would split the otpauth label once the app decodes it.
        let app = crate::utils::app_name::app_name().replace(':', " ");
        // A contact with no email is labelled by id, not an empty "app:" label.
        let account = if email.trim().is_empty() {
            contact_id.to_string()
        } else {
            email
        };
        let label = format!("{app}:{account}");
        let provisioning_uri = crate::utils::totp::provisioning_uri(&secret_b32, &label, &app);
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Update,
            "portal.mfa_setup_started",
            None,
            None,
        )
        .await;
        Ok(ContactMfaSetupResponse {
            secret: secret_b32,
            provisioning_uri,
        })
    }

    /// PMS-1063: finish MFA enrolment. Re-verifies the password, checks
    /// one live code against the staged secret, flips
    /// `portal_mfa_enabled`, and mints the single-use recovery codes,
    /// returned once and stored as hashes.
    // SPEC-5.479
    #[tracing::instrument(skip_all)]
    pub async fn enable_mfa(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        code: &str,
        current_password: &str,
    ) -> AppResult<ContactMfaEnableResponse> {
        let (enabled, stored, _) = self
            .reauthenticate(tenant_id, contact_id, current_password)
            .await?;
        if enabled {
            return Err(AppError::Conflict("MFA is already enabled".to_string()));
        }
        let stored = stored.ok_or_else(|| {
            AppError::BadRequest("MFA enrollment has not been started".to_string())
        })?;
        let opened = mfa_secret::open(&stored, &self.encryption_key)?;
        let secret = crate::utils::totp::base32_decode(opened.secret_b32())
            .map_err(|_| AppError::Internal("stored MFA secret is corrupt".to_string()))?;
        if crate::utils::totp::verify(&secret, code, Utc::now(), 1).is_none() {
            return Err(AppError::BadRequest("Invalid MFA code".to_string()));
        }
        let recovery_codes = crate::utils::recovery::generate_set();
        let hashes: Vec<String> = recovery_codes
            .iter()
            .map(|c| crate::utils::recovery::hash_code_hex(c))
            .collect();
        // Seal on the way in too, so a secret staged before the key
        // was wired (or by a seed) does not stay plaintext past this.
        let sealed = mfa_secret::seal(opened.secret_b32(), &self.encryption_key)?;
        sqlx::query(
            r#"
            UPDATE contacts
               SET portal_mfa_enabled = TRUE,
                   portal_mfa_secret = $1,
                   portal_mfa_enrolled_at = NOW(),
                   portal_mfa_recovery_codes_hashes = $2,
                   updated_at = NOW()
             WHERE id = $3 AND tenant_id = $4
            "#,
        )
        .bind(&sealed)
        .bind(&hashes)
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await?;
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Update,
            "portal.mfa_enabled",
            None,
            None,
        )
        .await;
        Ok(ContactMfaEnableResponse { recovery_codes })
    }

    /// PMS-1063: remove MFA. Needs the current password AND a live code
    /// or an unspent recovery code, so a stolen access token cannot
    /// quietly weaken the account. Not enabled is the same 401 as a
    /// wrong password, so the response does not say which.
    // SPEC-5.480
    #[tracing::instrument(skip_all)]
    pub async fn disable_mfa(
        &self,
        tenant_id: Uuid,
        contact_id: Uuid,
        current_password: &str,
        code: &str,
    ) -> AppResult<()> {
        let (enabled, stored, _) = self
            .reauthenticate(tenant_id, contact_id, current_password)
            .await?;
        if !enabled {
            return Err(AppError::Unauthorized);
        }
        let code = code.trim();
        let looks_like_totp = code.chars().all(|c| c.is_ascii_digit());
        let (totp, recovery) = if looks_like_totp {
            (Some(code), None)
        } else {
            (None, Some(code))
        };
        if !self
            .verify_second_factor(tenant_id, contact_id, stored.as_deref(), totp, recovery)
            .await?
        {
            return Err(AppError::Unauthorized);
        }
        sqlx::query(
            r#"
            UPDATE contacts
               SET portal_mfa_enabled = FALSE,
                   portal_mfa_secret = NULL,
                   portal_mfa_enrolled_at = NULL,
                   portal_mfa_recovery_codes_hashes = '{}',
                   updated_at = NOW()
             WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await?;
        self.audit(
            tenant_id,
            Some(contact_id),
            AuditAction::Update,
            "portal.mfa_disabled",
            None,
            None,
        )
        .await;
        Ok(())
    }

    /// PMS-1089: record a contact-plane auth event in `audit_log`
    /// (`entity_type = 'portal_contact'`, the contact in `entity_id`,
    /// the subtype in `new_values.event`), the shape the retired portal
    /// wrote and `AuditService` already reads. Best-effort: a failed
    /// audit write is logged and never changes the auth response.
    // SPEC-5.499
    async fn audit(
        &self,
        tenant_id: Uuid,
        contact_id: Option<Uuid>,
        action: AuditAction,
        subtype: &str,
        user_agent: Option<&str>,
        ip: Option<IpAddr>,
    ) {
        if let Err(err) = audit_portal_event(
            self.db.migrator_pool(),
            tenant_id,
            contact_id,
            action,
            subtype,
            ip.map(|ip| ip.to_string()),
            user_agent.map(str::to_string),
        )
        .await
        {
            tracing::warn!(
                tenant_id = %tenant_id,
                contact_id = ?contact_id,
                subtype,
                error = %err,
                "contact audit row was not written"
            );
        }
    }

    /// Best-effort: increment `portal_failed_login_count` and arm
    /// `portal_locked_until` per the PMS-501 doubling schedule when
    /// the counter crosses the threshold. Errors are absorbed by the
    /// caller.
    // SPEC-5.444
    async fn register_failed_login(&self, tenant_id: Uuid, contact_id: Uuid) -> AppResult<()> {
        // Simple constant-window lockout for now: 5 failures locks
        // for 5 min. A future ticket can port the PMS-501 doubling
        // schedule wholesale; for prompt 004 the shape is
        // straightforward + already prevents brute-force.
        sqlx::query(
            r#"
            UPDATE contacts
            SET portal_failed_login_count = portal_failed_login_count + 1,
                portal_locked_until = CASE
                    WHEN portal_failed_login_count + 1 >= 5
                    THEN NOW() + INTERVAL '5 minutes'
                    ELSE portal_locked_until
                END,
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(())
    }

    async fn password_context_hints(&self, contact_id: Uuid) -> AppResult<Vec<String>> {
        let row: Option<(Option<String>, String, String, String)> = sqlx::query_as(
            r#"
            SELECT c.email, c.first_name, c.last_name, t.name
            FROM contacts c INNER JOIN tenants t ON t.id = c.tenant_id
            WHERE c.id = $1
            "#,
        )
        .bind(contact_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;
        let Some((email, first, last, tenant)) = row else {
            return Ok(Vec::new());
        };
        let mut hints = vec![first, last, tenant];
        if let Some(e) = email {
            hints.push(e);
        }
        Ok(hints.into_iter().filter(|s| !s.trim().is_empty()).collect())
    }

    /// PMS-935: aggregate Company-scoped counters + the last 10
    /// events for the contact dashboard. Every counter is scoped by
    /// `company_id = $2` so a Contact can never see another
    /// Company's tickets even if this endpoint is later exposed to a
    /// broader capability set. Runs four small scalar queries + one
    /// UNION ALL for the activity feed; the whole call is under a
    /// dozen rows in the current data volume, so a materialised view
    /// is deferred.
    ///
    /// The counters use each entity's own "still-open" definition:
    /// - Tickets: `ticket_statuses.is_closed = FALSE` (matches the
    ///   staff Tickets tab default filter).
    /// - Invoices: `balance_due > 0 AND status NOT IN ('paid',
    ///   'void', 'written_off')` (mirrors the "unpaid" pill on the
    ///   billing detail view).
    /// - Quotes: `status = 'sent'` (open for the Contact's decision).
    /// - Contracts: `status = 'active'`.
    ///   MAPPS-618 (mokosh-branding prompt 002): load the raw tenant +
    ///   Company branding blocks plus the resolved effective set, for
    ///   the contact-plane branding editor. Handler has already
    ///   verified `settings:manage_company_branding`.
    // SPEC-5.483
    pub async fn load_own_company_branding(
        &self,
        tenant_id: Uuid,
        company_id: Uuid,
    ) -> AppResult<super::models::ContactOwnCompanyBranding> {
        let row: (serde_json::Value, serde_json::Value) = sqlx::query_as(
            r#"
            SELECT t.branding, co.branding
            FROM companies co
            INNER JOIN tenants t ON t.id = co.tenant_id
            WHERE co.tenant_id = $1 AND co.id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_optional(self.db.migrator_pool())
        .await?
        .ok_or_else(|| AppError::not_found("company"))?;
        let (tenant_json, company_json) = row;
        let tenant: mokosh_types::tenants::TenantBranding =
            decode_branding_or_default("tenant", tenant_id, tenant_json);
        let company: mokosh_types::contacts::CompanyBranding =
            decode_branding_or_default("company", company_id, company_json);
        let effective = crate::modules::branding::effective::effective_branding(&tenant, &company);
        Ok(super::models::ContactOwnCompanyBranding {
            tenant,
            company,
            effective,
        })
    }

    /// MAPPS-618 (mokosh-branding prompt 002): JSONB-merge the
    /// caller's branding patch into the Company row. Matches the
    /// tenant-side PMS-758 pattern: a caller sends the subset they
    /// own, an explicit `null` clears a key. Handler has already
    /// verified the payload is an object and the caller holds
    /// `settings:manage_company_branding`.
    // SPEC-5.484
    pub async fn update_own_company_branding(
        &self,
        tenant_id: Uuid,
        company_id: Uuid,
        patch: &serde_json::Value,
    ) -> AppResult<super::models::ContactOwnCompanyBranding> {
        // PMS-1197: the same table that decides what a tenant's branding
        // value is, or a portal contact could write an arbitrary
        // `primary_color`, an off-path `logo_url`, or an unknown key that
        // then overrides the tenant's own validated value everywhere
        // `effective_branding` reads it.
        crate::modules::tenants::branding::validate_company_branding_patch(patch)?;
        // PMS-1371: a contact-plane submission is just as able to name another
        // tenant's asset path as the staff-plane one is, so it gets the same
        // ownership check: the id following the prefix must be this tenant's
        // own, or one of its own companies'.
        crate::modules::tenants::branding::assert_branding_patch_owned_by_tenant(
            patch, tenant_id, &self.db,
        )
        .await?;
        let mut tx = self
            .db
            .begin_with_tenant(TenantId::from_trusted(tenant_id))
            .await?;
        let affected = sqlx::query(
            "UPDATE companies \
             SET branding = branding || $3::jsonb, updated_at = NOW() \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(patch)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if affected == 0 {
            return Err(AppError::not_found("company"));
        }
        tx.commit().await?;
        self.load_own_company_branding(tenant_id, company_id).await
    }

    // SPEC-5.488, SPEC-5.489
    pub async fn dashboard_summary(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
        contact_id: Uuid,
    ) -> AppResult<super::models::ContactDashboardSummary> {
        // MAPPS-705: gate each aggregate + activity section on the
        // caller's capabilities. A tile whose underlying list the
        // caller cannot open must not surface its count, and the
        // recent-activity feed must not leak the existence of rows the
        // caller could not click into. A contact holding zero caps
        // sees zero rows across the board, which is what the
        // empty-state SPA landing renders.
        //
        // PMS-985: the set is loaded here rather than taken as an
        // argument, so no caller can hand this a stale snapshot.
        let caps = self.load_capabilities(tenant_id.get(), contact_id).await?;
        let has = |cap: &str| caps.iter().any(|c| c == cap);
        let can_read_tickets = has(super::capabilities::TICKETS_READ);
        let can_read_invoices = has(super::capabilities::INVOICES_READ);
        let can_read_quotes = has(super::capabilities::QUOTES_READ);
        let can_read_contracts = has(super::capabilities::CONTRACTS_READ);

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let open_tickets: i64 = if can_read_tickets {
            sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM tickets t \
                 INNER JOIN ticket_statuses s ON s.id = t.status_id \
                 WHERE t.tenant_id = $1 AND t.company_id = $2 AND s.is_closed = FALSE",
            )
            .bind(tenant_id)
            .bind(company_id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };
        let unpaid_invoices: i64 = if can_read_invoices {
            sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM invoices \
                 WHERE tenant_id = $1 AND company_id = $2 \
                   AND balance_due > 0 \
                   AND status NOT IN ('paid', 'void', 'written_off')",
            )
            .bind(tenant_id)
            .bind(company_id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };
        let active_quotes: i64 = if can_read_quotes {
            sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM quotes \
                 WHERE tenant_id = $1 AND company_id = $2 AND status = 'sent'",
            )
            .bind(tenant_id)
            .bind(company_id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };
        let active_contracts: i64 = if can_read_contracts {
            sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM contracts \
                 WHERE tenant_id = $1 AND company_id = $2 AND status = 'active'",
            )
            .bind(tenant_id)
            .bind(company_id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };
        // Recent-activity feed: one UNION ALL across the four
        // Company-scoped entities so the top-10 slice is a single
        // round-trip. The `kind` column doubles as the SPA's routing
        // discriminator (ticket vs invoice vs quote vs contract).
        // MAPPS-705: each arm is gated by its capability so a
        // contact without `invoices:read` never sees an invoice row
        // in this list. A `SELECT ... WHERE FALSE` collapses to
        // zero rows, which the query planner drops entirely, so the
        // shape stays a single statement.
        let activity_rows: Vec<(String, Uuid, String, chrono::DateTime<chrono::Utc>)> =
            sqlx::query_as(
                r#"
                SELECT kind, id, summary, occurred_at FROM (
                    SELECT 'ticket'::TEXT AS kind, t.id AS id, t.title AS summary,
                           GREATEST(t.updated_at, t.created_at) AS occurred_at
                    FROM tickets t
                    WHERE t.tenant_id = $1 AND t.company_id = $2 AND $3
                    UNION ALL
                    SELECT 'invoice'::TEXT, i.id, i.invoice_number,
                           GREATEST(i.updated_at, i.created_at)
                    FROM invoices i
                    WHERE i.tenant_id = $1 AND i.company_id = $2 AND $4
                    UNION ALL
                    SELECT 'quote'::TEXT, q.id, COALESCE(q.title, q.quote_number),
                           GREATEST(q.updated_at, q.created_at)
                    FROM quotes q
                    WHERE q.tenant_id = $1 AND q.company_id = $2 AND $5
                    UNION ALL
                    SELECT 'contract'::TEXT, c.id, c.name,
                           GREATEST(c.updated_at, c.created_at)
                    FROM contracts c
                    WHERE c.tenant_id = $1 AND c.company_id = $2 AND $6
                ) feed
                ORDER BY occurred_at DESC
                LIMIT 10
                "#,
            )
            .bind(tenant_id)
            .bind(company_id)
            .bind(can_read_tickets)
            .bind(can_read_invoices)
            .bind(can_read_quotes)
            .bind(can_read_contracts)
            .fetch_all(&mut *tx)
            .await?;
        drop(tx);
        let recent_activity = activity_rows
            .into_iter()
            .map(
                |(kind, id, summary, occurred_at)| super::models::ActivityItem {
                    kind,
                    id,
                    summary,
                    occurred_at,
                },
            )
            .collect();
        Ok(super::models::ContactDashboardSummary {
            open_tickets,
            unpaid_invoices,
            active_quotes,
            active_contracts,
            recent_activity,
        })
    }

    /// PMS-935: `PUT /api/v1/contact/auth/me`. Persists the contact's
    /// own profile edits (names, phone, mobile, timezone).
    /// Notification preferences live on `contact_notification_preferences`
    /// (per-event-type rows, migration 120), not on the contacts row, so
    /// a non-null `notification_preferences` is refused with 400 rather
    /// than accepted and dropped. `timezone` must be an IANA zone name.
    ///
    /// Email is NOT accepted: staff CRM owns portal identity via
    /// `contacts.email`, so a portal contact cannot change their own
    /// login email through this endpoint.
    ///
    /// COALESCE-style UPDATE: `NULL` inputs leave the underlying
    /// column unchanged so the SPA can PATCH a single field without
    /// having to round-trip the entire contact row.
    // SPEC-5.473, SPEC-5.474
    pub async fn update_self(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        request: &super::models::ContactSelfUpdateRequest,
    ) -> AppResult<ContactMe> {
        if request.notification_preferences.is_some() {
            return Err(AppError::BadRequest(
                "notification_preferences cannot be changed through this endpoint".to_string(),
            ));
        }
        if let Some(tz) = request.timezone.as_deref() {
            if tz.parse::<chrono_tz::Tz>().is_err() {
                return Err(AppError::BadRequest(format!(
                    "The timezone must be an IANA zone name (e.g. America/New_York), got {tz}"
                )));
            }
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // PMS-1214: a customer correcting their own name on a synced contact
        // is an edit in Mokosh like any other, and locks the same way.
        let sync_before = crate::modules::contact_sync::locks::EditSnapshot::capture_if_linked(
            &mut tx, tenant_id, contact_id,
        )
        .await?;
        let rows = sqlx::query(
            r#"
            UPDATE contacts SET
                first_name = COALESCE($3, first_name),
                last_name = COALESCE($4, last_name),
                phone = COALESCE($5, phone),
                mobile = COALESCE($6, mobile),
                timezone = COALESCE($7, timezone),
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .bind(&request.first_name)
        .bind(&request.last_name)
        .bind(&request.phone)
        .bind(&request.mobile)
        .bind(&request.timezone)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if rows == 0 {
            return Err(AppError::NotFound("Contact".to_string()));
        }
        if let Some(sync_before) = sync_before {
            // The actor is a contact, not a `users` row, so the lock names
            // nobody in `locked_by_user_id` (the PMS-1089 audit shape).
            let ctx = crate::modules::audit::AuditCtx::system(tenant_id.get());
            crate::modules::contact_sync::locks::lock_edited_fields(
                &mut tx,
                tenant_id,
                contact_id,
                &sync_before,
                &ctx,
            )
            .await?;
        }
        tx.commit().await?;
        self.me(tenant_id.get(), contact_id).await
    }
}

/// Also used by prompt 003. Kept here for parse-symmetry with
/// `parse_session_bound_token` (both split on `.`, both parse the
/// first half as a UUID, both return the tail as an untrusted secret
/// the caller verifies against a stored hash).
// SPEC-5.439
pub(crate) fn parse_contact_bound_token(token: &str) -> Option<(Uuid, &str)> {
    let (id, secret) = token.split_once('.')?;
    if secret.is_empty() {
        return None;
    }
    let contact_id = Uuid::parse_str(id).ok()?;
    Some((contact_id, secret))
}

// SPEC-5.439
pub(crate) fn parse_session_bound_token(token: &str) -> Option<(Uuid, &str)> {
    let (id, secret) = token.split_once('.')?;
    if secret.is_empty() {
        return None;
    }
    let session_id = Uuid::parse_str(id).ok()?;
    Some((session_id, secret))
}

/// mokosh-contact-login prompt 010: `{intent_id}.{secret}` parser
/// used by `redeem_login_link`. Same split-shape as
/// `parse_session_bound_token` / `parse_contact_bound_token` above;
/// duplicated for readability at the call site (the first half is
/// keyed to a different table).
// SPEC-5.439
pub(crate) fn parse_intent_bound_token(token: &str) -> Option<(Uuid, &str)> {
    let (id, secret) = token.split_once('.')?;
    if secret.is_empty() {
        return None;
    }
    let intent_id = Uuid::parse_str(id).ok()?;
    Some((intent_id, secret))
}

/// Trait-object alias so the middleware can take an `Arc<...>` handle
/// without knowing the exact concrete type.
pub type ContactAuthServiceHandle = Arc<ContactAuthService>;

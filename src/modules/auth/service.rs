//! Authentication service implementation

use crate::modules::auth::TenantId;
#[cfg(feature = "server")]
use chrono::{Duration, Utc};
#[cfg(feature = "server")]
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};

/// MAPPS-334: mokosh-server self-issuer string stamped on every legacy
/// HS256 access / refresh token. A future strict `decode_token` will
/// pin `iss` to this value; today it is emitted at mint time so the flip
/// is a no-op once the rolling refresh-TTL window has expired every
/// legacy live token.
pub const MOKOSH_JWT_ISSUER: &str = "mokosh-server";

/// MAPPS-334: self-audience string stamped on every legacy HS256 token.
/// Same migration shape as `MOKOSH_JWT_ISSUER`: minted now, validated
/// strictly in a follow-up ticket.
pub const MOKOSH_JWT_AUDIENCE: &str = "mokosh-server";
#[cfg(feature = "server")]
use std::sync::Arc;
#[cfg(feature = "server")]
use uuid::Uuid;

#[cfg(feature = "server")]
use crate::db::Database;
use crate::modules::audit::{audit_auth_event, audit_write, AuditAction, AuditCtx};
#[cfg(feature = "server")]
use crate::modules::notifications::NotificationsService;
#[cfg(feature = "server")]
use crate::utils::crypto::{
    generate_token, hash_password, sha256_hex, verify_password, verify_password_or_dummy,
};
use crate::utils::deployment::DeploymentMode;
#[cfg(feature = "server")]
use crate::utils::email::{salutation, LogMailer, Mailer};
#[cfg(feature = "server")]
use crate::utils::error::{AppError, AppResult};
use crate::utils::geoip::GeoIpService;
use crate::utils::net::is_non_public_ip;
use std::net::IpAddr;

#[cfg(feature = "server")]
use super::mfa_secret;
#[cfg(feature = "server")]
use super::models::*;

/// Authentication service
#[cfg(feature = "server")]
#[derive(Clone)]
pub struct AuthService {
    db: Database,
    jwt_secret: String,
    access_token_ttl: Duration,
    refresh_token_ttl: Duration,
    /// Outbound transactional email. Defaults to `LogMailer` so unit
    /// constructions that do not need real SMTP keep working. Kept as
    /// a fallback for builds that do not wire a `NotificationsService`
    /// (e.g. older test fixtures); see [`Self::with_dispatcher`].
    mailer: Arc<dyn Mailer>,
    /// When `Some`, password-reset and welcome emails are enqueued via
    /// the notifications dispatcher (templates from
    /// `notification_templates`, delivery driven by `DispatcherWorker`).
    /// When `None`, the service falls back to calling `mailer`
    /// directly for backwards-compatible test fixtures.
    notifications: Option<NotificationsService>,
    /// Public-facing SPA origin used as the prefix for password-reset
    /// and welcome links sent in transactional email. Equal to
    /// `AppConfig::client_origin`.
    frontend_base_url: String,
    /// PMS-657: IP -> country resolver for login-location alerts. `None` when
    /// `IP2LOCATION_DB_PATH` is unset or the DB failed to load, which disables
    /// the alert (login is never blocked). Wired via [`Self::with_geoip`].
    geoip: Option<Arc<GeoIpService>>,
    /// PMS-658: master switch for the suspicious-login notify-and-approve gate.
    /// Default false: the gate can withhold a login, so it is opt-in per
    /// deployment for a safe rollout (PMS-289 lesson). When false, login behaves
    /// exactly as before (PMS-657 alert only). Wired via
    /// [`Self::with_login_approval`].
    login_approval_enabled: bool,
    /// PMS-904: whether this deployment federates platform identity to Bunyip
    /// SSO. In `saas` the mokosh-side password is not the credential anybody
    /// signs in with, so the mail that exists only to service it is suppressed.
    /// Defaults to self-hosted; wired via [`Self::with_deployment_mode`].
    deployment_mode: DeploymentMode,
    /// PMS-905: whether the bunyip Resource-Server verifier is mounted, i.e.
    /// whether this instance has a working alternative to the local password.
    /// Set from `bunyip_verifier.is_some()` in `create_api_router`; false in
    /// fixtures. See [`Self::local_password_auth_disabled`].
    sso_mounted: bool,
    /// PMS-871: 32-byte AES-256-GCM key protecting `users.mfa_secret` at rest.
    /// Sourced from `AppConfig::encryption_key` exactly as the payment-gateway
    /// configs are; falls back to a zero key for the fixture constructors so
    /// non-production callers stay compilable (the `BillingService` pattern).
    /// Wired via [`Self::with_encryption_key`].
    encryption_key: [u8; 32],
}

/// PMS-658: outcome of screening a login for suspicious signals. `country` and
/// `device_hash` are the resolved values to record once the login clears (either
/// because it was not suspicious, or after the emailed approval code is entered).
#[cfg(feature = "server")]
struct LoginAssessment {
    country: Option<String>,
    device_hash: Option<String>,
    suspicious: bool,
}

#[cfg(feature = "server")]
impl AuthService {
    /// Create a new auth service.
    pub fn new(db: Database, jwt_secret: String) -> Self {
        Self::with_mailer(
            db,
            jwt_secret,
            Arc::new(LogMailer),
            "http://localhost:4301".to_string(),
        )
    }

    /// Database accessor so auth handlers can open a tenant-scoped
    /// transaction (`begin_with_tenant`) for out-of-band audit writes
    /// that must still carry the RLS `app.current_tenant` GUC (PMS-256).
    pub(crate) fn db(&self) -> &crate::db::Database {
        &self.db
    }

    /// Create a new auth service with an explicit mailer + frontend
    /// origin. `frontend_base_url` is used as the prefix for any link
    /// the service emails to a user (password reset, welcome).
    pub fn with_mailer(
        db: Database,
        jwt_secret: String,
        mailer: Arc<dyn Mailer>,
        frontend_base_url: String,
    ) -> Self {
        Self {
            db,
            jwt_secret,
            access_token_ttl: Duration::hours(1),
            refresh_token_ttl: Duration::days(7),
            mailer,
            notifications: None,
            frontend_base_url: frontend_base_url.trim_end_matches('/').to_string(),
            geoip: None,
            login_approval_enabled: false,
            deployment_mode: DeploymentMode::SelfHosted,
            sso_mounted: false,
            encryption_key: [0u8; 32],
        }
    }

    /// Like [`Self::with_mailer`] but additionally wires the
    /// notifications dispatcher. The server uses this constructor in
    /// `create_api_router` so password-reset and welcome emails flow
    /// through the queue (templates from `notification_templates`,
    /// retries handled by `DispatcherWorker`) instead of calling SMTP
    /// inline. The `mailer` argument is retained so any future
    /// short-circuit path (or operator that disables the worker) keeps
    /// the direct send available.
    pub fn with_dispatcher(
        db: Database,
        jwt_secret: String,
        mailer: Arc<dyn Mailer>,
        frontend_base_url: String,
        notifications: NotificationsService,
    ) -> Self {
        Self {
            db,
            jwt_secret,
            access_token_ttl: Duration::hours(1),
            refresh_token_ttl: Duration::days(7),
            mailer,
            notifications: Some(notifications),
            frontend_base_url: frontend_base_url.trim_end_matches('/').to_string(),
            geoip: None,
            login_approval_enabled: false,
            deployment_mode: DeploymentMode::SelfHosted,
            sso_mounted: false,
            encryption_key: [0u8; 32],
        }
    }

    /// PMS-657: attach the IP -> country resolver used for login-location
    /// alerts. Called once at server startup (see `create_api_router`); absent
    /// in test fixtures, which leaves the feature disabled.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Option<Arc<GeoIpService>>) -> Self {
        self.geoip = geoip;
        self
    }

    /// PMS-658: enable the suspicious-login notify-and-approve gate. Off by
    /// default; set from `LOGIN_APPROVAL_ENABLED` at server startup. Requires
    /// geoip for the country signal and/or a client-supplied `device_id` for the
    /// device signal; with neither available the gate never fires.
    #[must_use]
    pub fn with_login_approval(mut self, enabled: bool) -> Self {
        self.login_approval_enabled = enabled;
        self
    }

    /// PMS-904: declare the deployment shape. Set from `MOKOSH_DEPLOYMENT_MODE`
    /// at server startup (see `create_api_router`); test fixtures leave it at
    /// the self-hosted default, which is today's behaviour unchanged.
    #[must_use]
    pub fn with_deployment_mode(mut self, mode: DeploymentMode) -> Self {
        self.deployment_mode = mode;
        self
    }

    /// PMS-905: declare whether the bunyip Resource-Server verifier is mounted.
    /// Set from `bunyip_verifier.is_some()` at server startup; fixtures leave it
    /// false, which is the "no alternative credential exists" posture.
    #[must_use]
    pub fn with_sso_mounted(mut self, mounted: bool) -> Self {
        self.sso_mounted = mounted;
        self
    }

    /// PMS-871: attach the `ENCRYPTION_KEY` that protects `users.mfa_secret`
    /// at rest. Set once at server startup (see `create_api_router`), from the
    /// same `AppConfig::encryption_key` the payment-gateway configs use.
    #[must_use]
    pub fn with_encryption_key(mut self, encryption_key: [u8; 32]) -> Self {
        self.encryption_key = encryption_key;
        self
    }

    /// PMS-905: whether the local password is a credential on this instance.
    ///
    /// Disabled only when BOTH conditions hold: this is a `saas` deployment,
    /// AND the bunyip verifier is mounted so a working alternative demonstrably
    /// exists. The conjunction is the whole design.
    ///
    /// Rejecting on the mode alone would mean a `saas` instance whose OIDC
    /// configuration is missing or broken has no way in at all: SSO cannot
    /// authenticate anyone (that is what broken means) and the local path has
    /// been closed behind it. That is the PMS-289 shape - a misconfigured IdP
    /// made fatal, which took staging and production down and needed PMS-292 to
    /// restore service. Keeping the local path open in exactly that state is
    /// the break-glass, and it is narrow: a bunyip-provisioned user has no
    /// `password_hash` at all (`upsert_user_from_oidc` writes none) and is
    /// already refused by the `ok_or(Unauthorized)` in `login`, so the only
    /// accounts it admits are the bootstrap admin and pre-migration ones.
    ///
    /// `create_api_router` reports the misconfigured state at `error` on the
    /// way past, so it is loud without being fatal.
    fn local_password_auth_disabled(&self) -> bool {
        self.deployment_mode.is_saas() && self.sso_mounted
    }

    /// PMS-904: whether account email for the local platform credential should
    /// be sent at all.
    ///
    /// Defined as the negation of [`Self::local_password_auth_disabled`] rather
    /// than as its own test of the mode, so the mail and the endpoints can
    /// never disagree. The state that would otherwise fall between them is
    /// `saas` with no verifier: mail keyed on the mode alone would suppress the
    /// reset email there while login stayed open, leaving a break-glass path
    /// nobody could recover a password for - the exact silent dead end PMS-905
    /// exists to remove.
    fn sends_local_account_email(&self) -> bool {
        !self.local_password_auth_disabled()
    }

    /// The rejection every closed local-credential entry point returns.
    ///
    /// One message, so a customer who tries the password box, then "forgot
    /// password", then their old reset link is told the same thing three times
    /// instead of assembling three different guesses about what is wrong.
    fn sso_only_rejection() -> AppError {
        AppError::Forbidden(
            "This deployment signs in with single sign-on. Use your organisation's \
             sign-in page; a password set here would not sign you in."
                .to_string(),
        )
    }

    /// PMS-657: on a genuine login, resolve the client IP to a country and, when
    /// it differs from the country recorded at the user's previous login (and
    /// the user has not opted out), email a "new sign-in" alert, then persist the
    /// new country. The first geolocatable login records the country silently.
    /// Entirely best-effort: every failure is logged and swallowed so it can
    /// never block a login, and the whole check no-ops when no IP2Location DB is
    /// configured.
    // SPEC-5.56 SPEC-5.58 SPEC-5.59: no-op guards; detached spawn via direct mailer; country persisted even when email suppressed.
    async fn check_login_location(&self, user: &User, ip: Option<&str>, user_agent: Option<&str>) {
        let Some(geoip) = self.geoip.as_ref() else {
            return;
        };
        let Some(parsed) = ip.and_then(|s| s.parse::<IpAddr>().ok()) else {
            return;
        };
        // Private / loopback / link-local / unspecified addresses never map to a
        // public country and only show up behind a proxy or in dev; skip them so
        // they cannot spuriously "change country".
        if is_non_public_ip(&parsed) {
            return;
        }
        let Some(country) = geoip.country_code(parsed) else {
            return;
        };

        match login_location_decision(user.last_login_country.as_deref(), &country) {
            // Same country as last time: nothing to do.
            LoginLocationDecision::Unchanged => {}
            // First login we can attribute to a country: record it, no alert.
            LoginLocationDecision::Record => {
                if let Err(e) = self
                    .set_last_login_country(user.tenant_id, user.id, &country)
                    .await
                {
                    tracing::warn!(user_id = %user.id, error = %e, "Failed to record initial login country");
                }
            }
            // Country changed: alert (unless opted out), then persist the new one.
            LoginLocationDecision::Alert => {
                let previous = user.last_login_country.as_deref().unwrap_or("?");
                // PMS-904: this alert is about a LOCAL password sign-in, which
                // is the only path that reaches here - a Bunyip-issued token
                // never runs `login`. In a SaaS deployment Bunyip owns sign-in
                // and therefore owns telling the user about an unfamiliar one,
                // so a mokosh alert is at best a duplicate and at worst points
                // the user at a mokosh password that is not their credential.
                // The country is still recorded below either way: it is the
                // state this decision is made from next time, not a message.
                if user.login_location_alerts && self.sends_local_account_email() {
                    // Send the alert on a detached task so a slow or failing SMTP
                    // round-trip never adds latency to (or fails) the login. The
                    // direct mailer is used rather than the notifications
                    // dispatcher because no template is seeded for this event at
                    // all, so a queued dispatch would find no rule and drop the
                    // alert (PMS-701). Retry is intentionally not added here
                    // (best-effort security signal); see PMS-657.
                    let mailer = self.mailer.clone();
                    let email = user.email.clone();
                    let country = country.clone();
                    let ip = parsed.to_string();
                    let when = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
                    let ua = user_agent.unwrap_or("unknown").to_string();
                    // No known deep-linkable SPA sessions route (only
                    // /reset-password/<token>, which needs a token), so point at
                    // the app root; the body tells them what to do there.
                    let security_link = self.frontend_base_url.clone();
                    let user_id = user.id;
                    tokio::spawn(async move {
                        if let Err(e) = mailer
                            .send_new_login_location(
                                &email,
                                &country,
                                &ip,
                                &when,
                                &ua,
                                &security_link,
                            )
                            .await
                        {
                            tracing::warn!(user_id = %user_id, error = %e, "Failed to send new-login-location email");
                        }
                    });
                }
                tracing::info!(user_id = %user.id, from = %previous, to = %country, "Login country changed");
                if let Err(e) = self
                    .set_last_login_country(user.tenant_id, user.id, &country)
                    .await
                {
                    tracing::warn!(user_id = %user.id, error = %e, "Failed to update login country");
                }
            }
        }
    }

    /// PMS-657: persist the ISO country of the user's most recent geolocatable
    /// login. Tenant-scoped like `update_last_login` so it carries the RLS GUC.
    async fn set_last_login_country(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        country: &str,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE users SET last_login_country = $1, updated_at = NOW() WHERE id = $2 AND tenant_id = $3",
        )
        .bind(country)
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ===================== PMS-658: suspicious-login gate =====================
    //
    // After password + MFA succeed, a login is screened for a new country (the
    // PMS-657 signal) or a new device (a client-supplied `device_id`, hashed into
    // `user_login_devices`). When `login_approval_enabled` and the login looks
    // suspicious, the session/tokens are withheld: a single-use 6-digit code is
    // emailed and a `login_approvals` row is created; the client re-POSTs the
    // login with `approval_code` to complete it. A disabled or geoip-less
    // deployment keeps the PMS-657 alert-only behaviour untouched.

    /// Wrong-code attempts tolerated against a single approval challenge before
    /// it is destroyed and a fresh code must be requested.
    // SPEC-5.51: constant pinned at 5; must not change without spec amendment.
    const LOGIN_APPROVAL_MAX_ATTEMPTS: i32 = 5;

    /// Resolve a client IP string to a public ISO country, or `None` when geoip
    /// is unconfigured or the IP is missing / unparseable / non-public.
    fn resolve_login_country(&self, ip: Option<&str>) -> Option<String> {
        let geoip = self.geoip.as_ref()?;
        let parsed = ip.and_then(|s| s.parse::<IpAddr>().ok())?;
        if is_non_public_ip(&parsed) {
            return None;
        }
        geoip.country_code(parsed)
    }

    /// PMS-658: screen a login. Suspicious when the country changed (PMS-657
    /// `Alert`) OR the device is new. A device is "new" only once the user has at
    /// least one known device, so the first device(s) are baseline (mirroring how
    /// the first login country is recorded, not alerted). An absent/blank
    /// `device_id` contributes no device signal (country only). Returns the
    /// resolved country + device hash to record once the login clears.
    // SPEC-5.38: suspicious = country_new OR device_new; device_new requires non-blank hash + prior device + unseen hash.
    async fn assess_login(
        &self,
        user: &User,
        ip: Option<&str>,
        device_id: Option<&str>,
    ) -> AppResult<LoginAssessment> {
        let country = self.resolve_login_country(ip);
        let country_new = country.as_deref().is_some_and(|c| {
            matches!(
                login_location_decision(user.last_login_country.as_deref(), c),
                LoginLocationDecision::Alert
            )
        });

        let device_hash = device_id
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(sha256_hex);
        let device_new = match device_hash.as_deref() {
            Some(h) => {
                self.has_known_device(user.tenant_id, user.id).await?
                    && !self.is_known_device(user.tenant_id, user.id, h).await?
            }
            None => false,
        };

        Ok(LoginAssessment {
            country,
            device_hash,
            suspicious: country_new || device_new,
        })
    }

    /// PMS-658: does the user have any recorded login device yet?
    async fn has_known_device(&self, tenant_id: Uuid, user_id: Uuid) -> AppResult<bool> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_login_devices WHERE tenant_id = $1 AND user_id = $2)",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(exists)
    }

    /// PMS-658: is this device hash already known for the user?
    async fn is_known_device(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        device_hash: &str,
    ) -> AppResult<bool> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_login_devices WHERE tenant_id = $1 AND user_id = $2 AND device_hash = $3)",
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(device_hash)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(exists)
    }

    /// PMS-658: record (or refresh) a device as known for the user.
    async fn record_known_device(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        device_hash: &str,
        user_agent: Option<&str>,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            r#"
            INSERT INTO user_login_devices (tenant_id, user_id, device_hash, user_agent)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (tenant_id, user_id, device_hash)
            DO UPDATE SET last_seen_at = NOW(), user_agent = EXCLUDED.user_agent
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(device_hash)
        .bind(user_agent)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// PMS-658: record the country + device of a cleared login (not suspicious,
    /// or suspicious-then-approved) so the next login from here is recognised.
    /// Best-effort: a write failure is logged, never fatal to the login.
    async fn record_login_success(&self, user: &User, assessment: &LoginAssessment) {
        if let Some(country) = assessment.country.as_deref() {
            if user.last_login_country.as_deref() != Some(country) {
                if let Err(e) = self
                    .set_last_login_country(user.tenant_id, user.id, country)
                    .await
                {
                    tracing::warn!(user_id = %user.id, error = %e, "PMS-658: failed to record login country");
                }
            }
        }
        if let Some(device_hash) = assessment.device_hash.as_deref() {
            if let Err(e) = self
                .record_known_device(user.tenant_id, user.id, device_hash, None)
                .await
            {
                tracing::warn!(user_id = %user.id, error = %e, "PMS-658: failed to record login device");
            }
        }
    }

    /// PMS-658: mint a login-approval challenge - store the hashed 6-digit code,
    /// email the plaintext, and (by returning `Ok`) signal `approval_required`.
    /// Supersedes any prior unconsumed challenge so only the freshest code works.
    /// The email send is detached so it never adds latency to or fails the login.
    // SPEC-5.52: 6-digit code, SHA-256 hash, DELETE prior unconsumed, 15-min expiry; detached-spawn email ungated.
    async fn issue_login_approval(
        &self,
        user: &User,
        assessment: &LoginAssessment,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> AppResult<()> {
        let code = crate::utils::crypto::generate_numeric_code(6);
        let code_hash = sha256_hex(&code);
        let expires_at = Utc::now() + Duration::minutes(15);

        let mut tx = self.db.begin_with_tenant(user.tenant_id).await?;
        sqlx::query(
            "DELETE FROM login_approvals WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL",
        )
        .bind(user.tenant_id)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            INSERT INTO login_approvals
                (tenant_id, user_id, code_hash, country, device_hash, ip_address, user_agent, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(user.tenant_id)
        .bind(user.id)
        .bind(&code_hash)
        .bind(assessment.country.as_deref())
        .bind(assessment.device_hash.as_deref())
        .bind(ip)
        .bind(user_agent)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        // PMS-904: deliberately NOT gated on the deployment mode, unlike the
        // password-reset, welcome and new-login-location mail.
        //
        // This is not a notification about an account, it is one half of a
        // challenge-response. `login` returns `approval_required: true` with
        // empty tokens and `verify_login_approval` demands the code that was
        // emailed here, so suppressing the send in `saas` would strand the
        // caller mid-login with nothing able to complete it - a lockout
        // introduced by a mail-dispatch change, which is worse than the
        // redundant email it would have saved.
        //
        // In practice the question rarely arises: the gate is opt-in via
        // `LOGIN_APPROVAL_ENABLED` and only local password logins reach here,
        // which a SaaS deployment does not use. Whether those endpoints should
        // answer at all in `saas` is PMS-905, and that is the right place to
        // remove this path rather than half-removing it here.
        let mailer = self.mailer.clone();
        let email = user.email.clone();
        let country = assessment.country.clone();
        let ip_s = ip.map(str::to_string);
        let ua = user_agent.unwrap_or("unknown").to_string();
        let when = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
        let user_id = user.id;
        tokio::spawn(async move {
            if let Err(e) = mailer
                .send_login_approval_code(
                    &email,
                    &code,
                    country.as_deref(),
                    ip_s.as_deref(),
                    &when,
                    &ua,
                )
                .await
            {
                tracing::warn!(user_id = %user_id, error = %e, "PMS-658: failed to send login-approval email");
            }
        });
        Ok(())
    }

    /// PMS-658: verify an `approval_code` re-POSTed to complete a challenged
    /// login. On the freshest unconsumed, unexpired challenge: a matching code
    /// marks it consumed and returns `Ok`; a mismatch increments `attempts` and,
    /// past [`Self::LOGIN_APPROVAL_MAX_ATTEMPTS`], destroys the challenge (forcing
    /// a fresh code). Absent / expired / over-limit challenges are `Unauthorized`.
    // SPEC-5.53 SPEC-5.54: freshest unconsumed/unexpired; UPDATE RETURNING attempts; destroy at >=5; absent/over = 401.
    async fn verify_login_approval(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        code: &str,
    ) -> AppResult<()> {
        let code_hash = sha256_hex(code.trim());
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT id, code_hash
              FROM login_approvals
             WHERE tenant_id = $1 AND user_id = $2
               AND consumed_at IS NULL AND expires_at > NOW()
             ORDER BY created_at DESC
             LIMIT 1
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((id, stored_hash)) = row else {
            tx.commit().await?;
            return Err(AppError::Unauthorized);
        };

        if constant_time_eq::constant_time_eq(stored_hash.as_bytes(), code_hash.as_bytes()) {
            sqlx::query("UPDATE login_approvals SET consumed_at = NOW() WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        } else {
            // PMS-693: increment relatively and decide from the value the
            // UPDATE returns. Reading `attempts` and writing back `attempts +
            // 1` let a burst of concurrent guesses all read the same value and
            // collapse into a single tick, so the cap never bit. The UPDATE's
            // row lock serialises the burst instead.
            let next: i32 = sqlx::query_scalar(
                "UPDATE login_approvals SET attempts = attempts + 1 \
                 WHERE id = $1 RETURNING attempts",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if next >= Self::LOGIN_APPROVAL_MAX_ATTEMPTS {
                sqlx::query("DELETE FROM login_approvals WHERE id = $1")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Err(AppError::Unauthorized)
        }
    }

    /// Authenticate user with email and password
    #[tracing::instrument(skip_all)]
    // SPEC-5.32: refuse before any credential check when Local provider disabled; same Unauthorized shape.
    pub async fn login(
        &self,
        request: &LoginRequest,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AppResult<LoginResponse> {
        // Captured for audit (PMS-117 AC3); the originals flow into
        // create_session below.
        let audit_ip = ip_address.clone();
        let audit_ua = user_agent.clone();

        // PMS-981: refuse the local password path when the operator has
        // excluded Local from `AUTH_PROVIDERS`. Same rejection message
        // as an invalid credential, and the same `AppError::Unauthorized`
        // shape, so nothing here discloses which providers are enabled.
        if !crate::modules::auth::providers::is_enabled(
            crate::modules::auth::providers::AuthProviderKind::Local,
        ) {
            return Err(AppError::Unauthorized);
        }

        // PMS-138: bind the lookup to (tenant_id, email). Replaces
        // the prior email-only lookup with `ORDER BY created_at ASC
        // LIMIT 1` tiebreaker that silently routed multi-tenant
        // collisions to the wrong account.
        //
        // MAPPS-396: the standalone login form types a tenant slug
        // (e.g. `acme`) rather than a UUID, so the request may carry
        // `tenant_slug` instead of `tenant_id`. Resolve the slug here
        // to the same `tenant_id` shape the downstream lookup already
        // expects. When both are set `tenant_id` wins so a
        // host-derived hint is not silently overridden by a mistyped
        // slug. Falls closed (401) on an unknown or suspended slug so
        // the endpoint cannot enumerate valid tenants.
        //
        // PMS-728 AC1: the local password path now REJECTS a
        // credential presented without an explicit tenant identifier.
        // The historical fallback to the default tenant
        // (`00000000-0000-0000-0000-000000000001`) let a bare
        // email/password reach the default tenant's admin bootstrap
        // by accident; making the identifier mandatory closes that
        // seam and matches how `PortalAuthService::login` already
        // resolves its tenant. Google OAuth (`login_with_google`) is
        // unaffected: its JIT path still uses
        // `resolve_tenant_for_login(None)` deliberately, so that
        // helper is left untouched and only this local-password
        // branch takes the stricter posture.
        // SPEC-5.33: tenant_id wins; else trimmed non-blank tenant_slug; neither = Unauthorized (no default fallback).
        let tenant_hint = match request.tenant_id {
            Some(id) => Some(id),
            None => match request.tenant_slug.as_deref().map(str::trim) {
                Some(slug) if !slug.is_empty() => Some(self.resolve_tenant_slug(slug).await?),
                _ => None,
            },
        };
        let Some(tenant_id) = tenant_hint else {
            // Fail-closed with the same 401 shape as a bad-password
            // outcome so the endpoint does not distinguish "no tenant
            // identifier" from "wrong credentials" to an unauth caller.
            return Err(AppError::Unauthorized);
        };
        // SPEC-5.34: missing row = Unauthorized; non-Active status = Forbidden("Account is not active").
        let user = self
            .find_user_by_email_for_tenant(tenant_id, &request.email)
            .await?;

        // Check if user is active
        if user.status != UserStatus::Active {
            return Err(AppError::Forbidden("Account is not active".to_string()));
        }

        // PMS-905: the local password is not a credential on this instance.
        //
        // Placed after the user lookup and the status check so the answer does
        // not depend on whether the address exists, and before the password
        // verify so no Argon2 work is spent on a credential that cannot be
        // accepted. `warn`, not `info`: in a deployment that federates identity
        // this is somebody presenting a password at a door that is supposed to
        // be closed, which is worth seeing in the log even though the outcome
        // is correct.
        // SPEC-5.35: SSO-only refusal runs after user lookup/status check, before any password verify.
        if self.local_password_auth_disabled() {
            tracing::warn!(
                user_id = %user.id,
                deployment_mode = %self.deployment_mode,
                "local password login refused: platform identity is federated to Bunyip SSO (PMS-905)",
            );
            return Err(Self::sso_only_rejection());
        }

        // SPEC-5.36: tenant-active check before password verify; suspended/entitlement-expired 403s here.
        self.ensure_tenant_active(user.tenant_id).await?;

        // Verify password
        let password_hash = user.password_hash.as_ref().ok_or(AppError::Unauthorized)?;

        // SPEC-5.37: failed password audits on best-effort tenant-scoped tx; lost commit logged at error, still 401.
        if !verify_password(&request.password, password_hash).await? {
            // Record the failed attempt (PMS-117 AC3) before bailing.
            let ctx = AuditCtx {
                tenant_id: Some(user.tenant_id),
                user_id: Some(user.id),
                ip: audit_ip.clone(),
                user_agent: audit_ua.clone(),
            };
            // Out-of-band on its own tenant-scoped tx; a log-write failure
            // must not fail the login. PMS-256: carry the RLS GUC even here.
            if let Ok(mut tx) = self.db.begin_with_tenant(user.tenant_id).await {
                let _ = audit_write(
                    &mut *tx,
                    // SAFETY (PMS-285): `user.tenant_id` is from the user row just
                    // resolved for this login (the caller's own authenticated
                    // tenant), and the row is written under the matching
                    // `begin_with_tenant(user.tenant_id)` GUC above.
                    TenantId::from_trusted(user.tenant_id),
                    &ctx,
                    AuditAction::Login,
                    "auth",
                    Some(user.id),
                    None,
                    Some(serde_json::json!({ "outcome": "failed", "reason": "bad_password" })),
                )
                .await;
                // The client still sees the 401 below either way; a lost
                // audit row is logged at error so it is not silent.
                if let Err(e) = tx.commit().await {
                    tracing::error!(user_id = %user.id, tenant_id = %user.tenant_id, error = %e, "failed to commit failed-login audit row");
                }
            }
            return Err(AppError::Unauthorized);
        }

        // Check MFA if enabled. Accept either a recovery code (single
        // use) or a TOTP code. Absent both: signal mfa_required so the
        // SPA can prompt for the second factor.
        if user.mfa_enabled {
            // PMS-502: persistent second-factor lockout. Read the per-account
            // MFA attempt state once; if the account is inside an active
            // backoff window, reject before checking any code so the lockout
            // actually cuts the attacker's guess rate. Unlike the in-memory
            // login limiter, this survives a process restart, coordinates
            // across replicas (it lives in Postgres), and is budgeted
            // independently of the password-attempt bucket.
            let locked_until = self.mfa_locked_until(user.tenant_id, user.id).await?;
            if let Some(until) = locked_until.filter(|until| *until > Utc::now()) {
                // PMS-773: the window's own remaining time is the wait the
                // caller is owed, floored at 1 so a sub-second remainder is
                // never reported as "retry immediately".
                let retry_after = (until - Utc::now()).num_seconds().max(1) as u64;
                return Err(AppError::rate_limited(Some(retry_after)));
            }

            if let Some(rc) = request.recovery_code.as_deref() {
                let candidate = recovery_code_hex_hash(rc);
                let mut tx = self.db.begin_with_tenant(user.tenant_id).await?;
                let removed: bool = sqlx::query_scalar(
                    r#"
                    WITH popped AS (
                        UPDATE users
                           SET mfa_recovery_codes_hashes = array_remove(mfa_recovery_codes_hashes, $1),
                               updated_at = NOW()
                         WHERE id = $2
                           AND tenant_id = $3
                           AND $1 = ANY(mfa_recovery_codes_hashes)
                        RETURNING TRUE
                    )
                    SELECT COALESCE((SELECT TRUE FROM popped), FALSE)
                    "#,
                )
                .bind(&candidate)
                .bind(user.id)
                .bind(user.tenant_id)
                .fetch_one(&mut *tx)
                .await?;
                tx.commit().await?;
                // PMS-694: a wrong recovery code is a failed second factor
                // like any other, so it feeds the same per-account counter.
                // Leaving it out gave an attacker unlimited guesses (and, since
                // nothing else arms the lockout, neutralised it for TOTP too).
                if !removed {
                    self.register_failed_mfa(user.tenant_id, user.id).await?;
                    return Err(AppError::Unauthorized);
                }
                // Symmetrically, a good recovery code clears the counter and
                // lockout. Not `record_mfa_success`: a recovery code is not a
                // TOTP step, so the anti-replay watermark must not advance.
                self.clear_mfa_lockout(user.tenant_id, user.id).await?;
            } else if let Some(code) = request.mfa_code.as_deref() {
                let stored = user
                    .mfa_secret
                    .as_ref()
                    .ok_or_else(|| AppError::Internal("MFA enabled without secret".to_string()))?;
                // PMS-871: the column is AES-256-GCM ciphertext, except on a
                // row enrolled before that change. `open` classifies it; a
                // legacy plaintext row is rewritten encrypted below, once the
                // code it presented has actually verified.
                let stored = mfa_secret::open(stored, &self.encryption_key)?;
                let secret = crate::utils::totp::base32_decode(stored.secret_b32())
                    .map_err(|_| AppError::Internal("stored MFA secret is corrupt".to_string()))?;
                // +-1 step (30s) tolerance handles modest clock skew. The
                // verifier returns the matched step so we can enforce
                // anti-replay (PMS-502).
                // PMS-502 anti-replay: a captured code stays valid for its
                // whole +/-1 window, so only honour a step STRICTLY GREATER
                // than the last accepted one. PMS-693: that comparison is the
                // watermark UPDATE's own WHERE clause, so two concurrent
                // logins presenting the same code cannot both win it.
                let accepted = match crate::utils::totp::verify(&secret, code, Utc::now(), 1) {
                    Some(step) => {
                        self.record_mfa_success(user.tenant_id, user.id, step)
                            .await?
                    }
                    None => false,
                };
                // Wrong code, or a replay of an already-spent step: count it
                // against the per-account cap and (re)arm the lockout, then
                // fail closed.
                if !accepted {
                    self.register_failed_mfa(user.tenant_id, user.id).await?;
                    return Err(AppError::Unauthorized);
                }
                // PMS-871: the code verified against a pre-encryption row, so
                // rewrite it as ciphertext now. Gated on success so a guess
                // cannot drive the write, and idempotent (the UPDATE matches
                // the plaintext it read), so a concurrent re-enrolment wins.
                if stored.needs_upgrade() {
                    self.upgrade_legacy_mfa_secret(&user.email, stored.secret_b32())
                        .await?;
                }
            } else {
                return Ok(LoginResponse {
                    access_token: String::new(),
                    refresh_token: String::new(),
                    expires_at: Utc::now(),
                    // Withhold the user profile until the second factor
                    // is satisfied: no pre-2FA data leak.
                    user: None,
                    mfa_required: true,
                    approval_required: false,
                    needs_selection: false,
                    needs_setup: false,
                    identity_token: None,
                    memberships: None,
                });
            }
        }

        // SPEC-5.55: suspicious gate runs AFTER password/MFA; missing code issues approval, present code verifies.
        // PMS-658: suspicious-login gate. Only when enabled; otherwise fall
        // through to the PMS-657 post-hoc alert below (unchanged). Runs after
        // password + MFA, so a flagged sign-in is a genuine authenticated one.
        let assessment = if self.login_approval_enabled {
            let a = self
                .assess_login(&user, audit_ip.as_deref(), request.device_id.as_deref())
                .await?;
            if a.suspicious {
                match request.approval_code.as_deref() {
                    Some(code) if !code.trim().is_empty() => {
                        // Completing a challenge: the emailed code must match.
                        self.verify_login_approval(user.tenant_id, user.id, code)
                            .await?;
                    }
                    _ => {
                        // First suspicious hit: email a code, withhold tokens.
                        self.issue_login_approval(
                            &user,
                            &a,
                            audit_ip.as_deref(),
                            audit_ua.as_deref(),
                        )
                        .await?;
                        return Ok(LoginResponse {
                            access_token: String::new(),
                            refresh_token: String::new(),
                            expires_at: Utc::now(),
                            user: None,
                            mfa_required: false,
                            approval_required: true,
                            needs_selection: false,
                            needs_setup: false,
                            identity_token: None,
                            memberships: None,
                        });
                    }
                }
            }
            Some(a)
        } else {
            None
        };

        // Create session
        let session_id = self
            .create_session(
                user.tenant_id,
                user.id,
                ip_address,
                user_agent,
                request.remember_me,
            )
            .await?;

        // Generate tokens
        let (access_token, refresh_token, expires_at) =
            self.generate_tokens(&user, session_id).await?;

        // Update last login
        self.update_last_login(user.tenant_id, user.id).await?;
        // PMS-658/657: when the gate ran, record the cleared login's country +
        // device so it is recognised next time; otherwise fall back to the
        // PMS-657 post-hoc country alert (unchanged). Borrow the audit IP/UA
        // before the audit block below consumes them.
        match &assessment {
            Some(a) => self.record_login_success(&user, a).await,
            None => {
                self.check_login_location(&user, audit_ip.as_deref(), audit_ua.as_deref())
                    .await
            }
        }

        // Record the successful login (PMS-117 AC3). Out-of-band on its own
        // tenant-scoped tx; a log-write failure must not fail the login
        // itself. PMS-256: carry the RLS GUC even here.
        if let Ok(mut tx) = self.db.begin_with_tenant(user.tenant_id).await {
            let _ = audit_auth_event(
                &mut *tx,
                user.tenant_id,
                Some(user.id),
                AuditAction::Login,
                audit_ip,
                audit_ua,
            )
            .await;
            // The log-write failure must not fail the login itself (see
            // above), so this still returns Ok below; the lost audit row
            // is logged at error so it is not silent.
            if let Err(e) = tx.commit().await {
                tracing::error!(user_id = %user.id, tenant_id = %user.tenant_id, error = %e, "failed to commit successful-login audit row");
            }
        }

        Ok(LoginResponse {
            access_token,
            refresh_token,
            expires_at,
            user: Some(user.to_current_user()),
            mfa_required: false,
            approval_required: false,
            needs_selection: false,
            needs_setup: false,
            identity_token: None,
            memberships: None,
        })
    }

    /// Reject access when the owning tenant is not active (suspended or
    /// cancelled). Threaded into every session-minting path (password login,
    /// refresh) so a tenant suspension takes effect immediately
    /// instead of lingering until token expiry.
    /// MAPPS-337: cheap public guard the auth middleware can run after
    /// decoding a legacy HS256 access token. Loads the user, asserts
    /// `status == Active`, and asserts the owning tenant is active.
    /// Mirrors the checks `login()` runs at login time so a deactivated
    /// user or tenant cannot keep authenticating until token expiry.
    /// Validate a legacy access token against the live user + tenant on every
    /// request: the user must exist and be Active, the token must not predate
    /// the user's last password change (PMS-681), and the tenant must be active.
    /// Returns the user it loaded so the caller (the auth middleware) does not
    /// re-query it.
    // SPEC-5.60: load+status+tenant+session_is_live, then token_iat < password_changed_at = 401 (not 403).
    pub async fn ensure_user_and_tenant_active(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        token_iat: i64,
        session_id: Uuid,
    ) -> AppResult<User> {
        let user = self.get_user_by_id(tenant_id, user_id).await?;
        self.ensure_principal_usable(&user).await?;
        // MAPPS-531: the session the token names must still exist.
        //
        // `logout` deletes the `user_sessions` row, which until now revoked
        // only the REFRESH capability: nothing on the access path consulted
        // that table, so a bearer minted just before sign-out kept
        // authenticating every request for the rest of its hour. That is the
        // residual half of the defect MAPPS-522 was filed to close, and it is
        // the half that lets a signed-out bearer read tenant data.
        //
        // Keyed on `sid` rather than stamped on the user (the shape PMS-681
        // used for password changes) because a stamp cannot distinguish
        // sessions: signing out of one device would sign the user out of all
        // of them. Refresh reuses the same `sid` rather than rotating it, so a
        // long-lived session stays valid across refreshes.
        //
        // PMS-880 (audit F3) considered the cheaper alternative - stamp the user
        // row on `logout_all` only, and leave single-session sign-out revoking
        // just the refresh - and settled on this one instead: it is what makes
        // BOTH sign-out paths immediate, and it costs one indexed primary-key
        // read per authenticated legacy request. `logout_all` needs nothing of
        // its own, because deleting every row for the user is the same check
        // failing for every one of their tokens.
        if !self.session_is_live(tenant_id, session_id).await? {
            return Err(AppError::Forbidden(
                "Session has been signed out".to_string(),
            ));
        }
        // PMS-681: reject an access token minted before the user's last password
        // change (reset or self-service), so a stolen token dies the moment the
        // password changes instead of living out its TTL. Read straight off the
        // row loaded above - no extra query. NULL = no cutoff.
        //
        // PMS-698: deliberately NOT part of `ensure_principal_usable`. Bunyip
        // owns the credential on the RS path, so a mokosh-side password change
        // is not a revocation signal for a bunyip token.
        if let Some(changed_at) = user.password_changed_at {
            if token_iat < changed_at.timestamp() {
                // Return Unauthorized (401), not Forbidden (403), so the SPA's
                // 401-refresh-and-retry flow kicks in and mints a fresh token
                // instead of surfacing a permanent 403. Distinct from the
                // suspended-tenant / deactivated-user case above, which stays
                // 403 and short-circuits the middleware so the SPA can render
                // the "This organization is not active" splash. The prior 403
                // shape here was defensible but conflated a stale-token
                // condition (recoverable via refresh) with a policy denial
                // (not recoverable).
                return Err(AppError::Unauthorized);
            }
        }
        Ok(user)
    }

    /// MAPPS-459 (PMS-728 slice 3): upsert the per-tenant Bunyip
    /// entitlement row consulted by [`ensure_tenant_active`]. Called
    /// from the webhook path (or any future integration surface) with
    /// the Bunyip-supplied membership status. `unknown` is legal here
    /// so a "we lost contact, do not know" event can explicitly clear
    /// a prior state without inventing a new value.
    ///
    /// Runs on the migrator pool because the write is a cross-tenant
    /// integration write with no session GUC; the table is RLS-exempt
    /// for the same reason (auth reads on the pre-session path).
    // SPEC-5.63: UPSERT on migrator pool; status must be one of active/suspended/unknown.
    pub async fn set_tenant_entitlement(
        &self,
        tenant_id: Uuid,
        status: &str,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<&str>,
    ) -> AppResult<()> {
        if !matches!(status, "active" | "suspended" | "unknown") {
            return Err(AppError::validation_field(
                "status",
                "must be one of: active, suspended, unknown",
            ));
        }
        sqlx::query(
            r#"
            INSERT INTO tenant_membership_entitlements
                (tenant_id, status, checked_at, expires_at, reason, created_at, updated_at)
            VALUES ($1, $2, NOW(), $3, $4, NOW(), NOW())
            ON CONFLICT (tenant_id) DO UPDATE SET
                status = EXCLUDED.status,
                checked_at = NOW(),
                expires_at = EXCLUDED.expires_at,
                reason = EXCLUDED.reason,
                updated_at = NOW()
            "#,
        )
        .bind(tenant_id)
        .bind(status)
        .bind(expires_at)
        .bind(reason)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(())
    }

    /// MAPPS-531: is the session behind an access token still live?
    ///
    /// `expires_at > NOW()` as well as existence, matching what
    /// [`Self::get_session`] has always required of the refresh path. Session
    /// lifetimes are 7 days (30 with "remember me") against a one-hour access
    /// token, so this cannot expire a token early; it is the same row going
    /// stale by the same clock.
    ///
    /// `user_sessions` is RLS-covered, so the read runs inside the tenant
    /// transaction rather than on the bare pool, where it would fail closed to
    /// "no session" and 403 every request.
    // SPEC-5.61: runs under begin_with_tenant; EXISTS with id+tenant+expires_at>NOW().
    pub async fn session_is_live(&self, tenant_id: Uuid, session_id: Uuid) -> AppResult<bool> {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_sessions \
             WHERE id = $1 AND tenant_id = $2 AND expires_at > NOW())",
        )
        .bind(session_id)
        .bind(tenant_id)
        .fetch_one(&mut *self.db.begin_with_tenant(tenant_id).await?)
        .await?;
        Ok(live)
    }

    /// PMS-698: the shared "is this principal still usable" gate. Both auth
    /// paths run it - the legacy HS256 branch via
    /// [`Self::ensure_user_and_tenant_active`] and the bunyip RS branch via
    /// `middleware::place_bunyip_user` - so a deactivated user or a suspended
    /// tenant loses access on the very next request on either path.
    pub async fn ensure_principal_usable(&self, user: &User) -> AppResult<()> {
        if user.status != UserStatus::Active {
            return Err(AppError::Forbidden("Account is not active".to_string()));
        }
        self.ensure_tenant_active(user.tenant_id).await
    }

    /// BUNYIP-674: if the caller's `at+jwt` carries a
    /// `mokosh_grant_account_id` claim (populated by Bunyip's
    /// `mint_grant_access_token`), verify the grant is still active
    /// against the local `mokosh_bunyip_grants` mirror. Called by the
    /// middleware BEFORE `ensure_principal_usable`, so a revoked grant
    /// refuses a request within the parent BUNYIP-674 ticket's 30-
    /// second stale-window budget: the webhook keeps the mirror
    /// current, and any request past that window falls back to the
    /// same read on the same table.
    ///
    /// A missing claim is a no-op (`Ok(())`) - the caller is on their
    /// own tenancy, and BUNYIP-673's normal-access path is unaffected.
    /// A present claim whose (sub, mokosh_grant_account_id) does not
    /// name an active row returns `Forbidden` with copy that does not
    /// disclose which half of the check failed; the audit log names
    /// the caller.
    pub async fn ensure_grant_still_active_if_claimed(
        &self,
        claims: &super::oidc_rs::AtClaims,
    ) -> AppResult<()> {
        let Some(account_id) = claims.mokosh_grant_account_id.as_deref() else {
            return Ok(());
        };
        let sub = uuid::Uuid::parse_str(&claims.sub).map_err(|e| {
            tracing::warn!(sub = %claims.sub, error = %e, "grant claim carries a non-UUID sub");
            AppError::Unauthorized
        })?;
        // SAFETY (PMS-285 / PMS-692): `mokosh_bunyip_grants` has no tenant_id and no RLS
        // (TENANTLESS_WITHOUT_RLS); this lookup decides which tenant the caller may act in.
        let active = super::mokosh_bunyip_grants::MokoshBunyipGrantService::is_grant_active(
            self.db.pool(),
            sub,
            account_id,
        )
        .await?;
        if !active {
            return Err(AppError::Forbidden(
                "Access to this organization is not active".to_string(),
            ));
        }
        Ok(())
    }

    // SPEC-5.62: one-shot LEFT JOIN on .pool() of RLS-exempt tables; three failure branches share identical copy.
    async fn ensure_tenant_active(&self, tenant_id: Uuid) -> AppResult<()> {
        // The tenant-status gate and the per-tenant Bunyip entitlement gate
        // are read in ONE statement: the auth path already spends the whole
        // per-request query budget on this stretch, and two round trips for
        // a check on the same row's id was the third statement per
        // authenticated call for every caller in every tenant.
        //
        // SAFETY (PMS-285 / PMS-692): both `tenants` and
        // `tenant_membership_entitlements` are RLS-exempt. The `tenants`
        // table is the isolation root and is excluded by migration 038
        // (`table_name != 'tenants'`); migration 154's header states the
        // "pre-auth / cross-tenant entitlement lookup path" reason for the
        // second table's exemption, and 038's ENABLE-RLS loop runs at
        // migration time only. Both tables are named in `ALLOWED_WITHOUT_RLS`
        // (`tests/suites/rls_coverage.rs`), so a migration that gives either a
        // policy fails the guard instead of silently fail-closing this read.
        //
        // The `LEFT JOIN` preserves the "no entitlement row passes through"
        // contract: an unknown entitlement, and a fresh instance with no
        // integration wired, both leave the entitlement columns NULL and
        // reach the `None` arm of the match.
        let row: Option<(
            String,
            Option<String>,
            Option<chrono::DateTime<chrono::Utc>>,
        )> = sqlx::query_as(
            "SELECT t.status, e.status, e.expires_at \
                 FROM tenants t \
                 LEFT JOIN tenant_membership_entitlements e ON e.tenant_id = t.id \
                 WHERE t.id = $1",
        )
        .bind(tenant_id)
        // SAFETY (PMS-285 / PMS-692): `tenants` and `tenant_membership_entitlements`
        // are both RLS-exempt (see the block above and `ALLOWED_WITHOUT_RLS`); this
        // .pool() serving read is deliberate. Inlined here so `check-pool-safety.nu`
        // sees the note inside its 8-line lookback.
        .fetch_optional(self.db.pool())
        .await?;

        let Some((tenant_status, entitlement_status, expires_at)) = row else {
            return Err(AppError::Forbidden(
                "This organization is not active".to_string(),
            ));
        };
        if tenant_status != "active" {
            return Err(AppError::Forbidden(
                "This organization is not active".to_string(),
            ));
        }
        // `unknown` and an absent row both pass; `suspended` and an expired
        // entitlement reject with the same "not active" copy so the endpoint
        // does not distinguish billing lifecycle from operator lifecycle to
        // a caller.
        if let Some(status) = entitlement_status {
            let expired = expires_at.is_some_and(|t| t < chrono::Utc::now());
            if status == "suspended" || expired {
                return Err(AppError::Forbidden(
                    "This organization is not active".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Refresh access token
    #[tracing::instrument(skip_all)]
    // SPEC-5.67: typ=="refresh"; get_session; non-Active = 403; ensure_tenant_active; same sid reused; update_session_activity.
    pub async fn refresh_token(&self, refresh_token: &str) -> AppResult<RefreshTokenResponse> {
        // Decode and validate refresh token
        let claims = self.decode_token(refresh_token)?;

        if claims.typ != "refresh" {
            return Err(AppError::Unauthorized);
        }

        // Verify session exists and is valid. PMS-4 AC6: bind both
        // tenant and id so a forged refresh token whose `tid` does
        // not match the session's tenant cannot rotate tokens.
        let session = self.get_session(claims.tid, claims.sid).await?;

        if session.is_none() {
            return Err(AppError::Unauthorized);
        }

        // Get user
        let user = self.get_user_by_id(claims.tid, claims.sub).await?;

        if user.status != UserStatus::Active {
            return Err(AppError::Forbidden("Account is not active".to_string()));
        }
        // A tenant suspended after the session was minted is rejected here, so
        // refreshing can't outlive the suspension.
        self.ensure_tenant_active(user.tenant_id).await?;

        // Generate new tokens
        let (access_token, new_refresh_token, expires_at) =
            self.generate_tokens(&user, claims.sid).await?;

        // Update session activity
        self.update_session_activity(claims.tid, claims.sid).await?;

        Ok(RefreshTokenResponse {
            access_token,
            refresh_token: new_refresh_token,
            expires_at,
        })
    }

    /// Logout - invalidate session
    #[tracing::instrument(skip_all)]
    // SPEC-5.68: single-row DELETE by primary key on migrator pool; unguessable id confines blast radius.
    pub async fn logout(&self, session_id: Uuid) -> AppResult<()> {
        // SAFETY (PMS-285): logout targets a single session by its primary key,
        // the unguessable session id the caller already holds. The handler does
        // not thread the tenant here, so it runs on the migrator pool; the
        // `WHERE id = $1` predicate keeps the blast radius to exactly that one
        // session. `user_sessions` carries `tenant_id` and is RLS-covered, so an
        // app-pool delete with no GUC would silently no-op instead.
        sqlx::query("DELETE FROM user_sessions WHERE id = $1")
            .bind(session_id)
            .execute(self.db.migrator_pool())
            .await?;

        Ok(())
    }

    /// Logout all sessions for a user. PMS-260: scoped to the caller's tenant
    /// as well as the user so logout cannot span tenants when a `user_id`
    /// exists under more than one tenant.
    ///
    /// PMS-880: served by `POST /api/v1/auth/logout-all`. Deleting the rows
    /// revokes the access tokens too, not only the refresh capability, because
    /// [`Self::ensure_user_and_tenant_active`] fails every legacy request whose
    /// `sid` no longer names a live row.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.68: logout_all DELETEs every row for the user under begin_with_tenant.
    pub async fn logout_all(&self, tenant_id: Uuid, user_id: Uuid) -> AppResult<()> {
        // Tenant is in scope, so run under the GUC: RLS scopes the delete to the
        // caller's tenant in addition to the explicit `WHERE tenant_id`.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query("DELETE FROM user_sessions WHERE user_id = $1 AND tenant_id = $2")
            .bind(user_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(())
    }

    /// Request password reset. PMS-138: the optional `tenant_hint`
    /// flows in from `ForgotPasswordRequest::tenant_id` so a
    /// multi-tenant deployment can target the correct user when
    /// the same email exists under several tenants. `None` falls
    /// back to the default tenant.
    #[tracing::instrument(skip_all)]
    // SPEC-5.74 SPEC-5.75: SSO-only refusal first; unknown email silently Ok; dual-hash store; dispatch "auth.password_reset".
    pub async fn request_password_reset(
        &self,
        tenant_hint: Option<Uuid>,
        email: &str,
    ) -> AppResult<()> {
        // PMS-905: refused BEFORE the user lookup, and the ordering is
        // load-bearing.
        //
        // This endpoint answers the same way for a known and an unknown address
        // on purpose, so it never reveals whether an account exists. Placing the
        // refusal after the lookup would have handed a known address a 403 while
        // an unknown one kept the silent `Ok(())` below - turning the fix into
        // the account oracle the endpoint is written to avoid. The deployment
        // mode is not a property of the address, so it is decided before any
        // address is resolved and every caller gets one answer.
        if self.local_password_auth_disabled() {
            tracing::info!(
                deployment_mode = %self.deployment_mode,
                "password-reset refused: platform identity is federated to Bunyip SSO, so a \
                 mokosh-side password is not a credential on this instance (PMS-905)",
            );
            return Err(Self::sso_only_rejection());
        }

        // Find user - don't reveal if user exists
        let tenant_id = Self::resolve_tenant_for_login(tenant_hint);
        let user = match self.find_user_by_email_for_tenant(tenant_id, email).await {
            Ok(user) => user,
            Err(_) => return Ok(()), // Silently succeed to not reveal user existence
        };

        // PMS-904: in a SaaS deployment the platform credential lives in Bunyip,
        // so a mokosh-side reset link would set a password nobody signs in with
        // and read as though it had fixed the user's problem. Nothing below this
        // point runs: the token is only ever delivered by the mail being
        // suppressed, so minting one would leave a live credential-bearing row
        // that no recipient can redeem and no code path can retire.
        //
        // Placed AFTER the user lookup so the early `Ok(())` for an unknown
        // address still comes first, and returning the same `Ok(())` here keeps
        // this endpoint's contract intact: it never reveals whether an address
        // has an account, in either mode.
        // Generate a reset token bound to the user. The emailed token is
        // `{user_id}.{secret}`; only the secret is hashed and stored so
        // reset_password can scope its lookup to this user.
        let secret = generate_token(64);
        let token_hash = hash_password(&secret).await?;
        let lookup_hash = sha256_hex(&secret);
        let token = format!("{}.{}", user.id, secret);
        let expires_at = Utc::now() + Duration::hours(24);

        // Store token
        let mut tx = self.db.begin_with_tenant(user.tenant_id).await?;
        sqlx::query(
            r#"
            INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, lookup_hash, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(user.tenant_id)
        .bind(user.id)
        .bind(&token_hash)
        .bind(&lookup_hash)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let reset_link = format!("{}/reset-password/{}", self.frontend_base_url, token);
        match &self.notifications {
            Some(notify) => {
                let context = serde_json::json!({
                    "recipient_user_id": user.id.to_string(),
                    "recipient_email": user.email,
                    "reset_link": reset_link,
                });
                // SAFETY (PMS-261): `user.tenant_id` is read off the `users`
                // row resolved by the reset request (a real tenant id, not
                // caller input); `dispatch` re-derives the GUC per query via
                // `begin_with_tenant`. `from_trusted` bridges the legacy auth
                // path (not yet swept to `TenantScoped`) into the typed scope.
                if let Err(e) = notify
                    .dispatch(
                        TenantId::from_trusted(user.tenant_id),
                        "auth.password_reset",
                        &context,
                    )
                    .await
                {
                    tracing::warn!(
                        user_id = %user.id,
                        error = ?e,
                        "password reset notify dispatch failed; token persisted but no message queued",
                    );
                } else {
                    tracing::info!(user_id = %user.id, "password reset queued via notifications dispatcher");
                }
            }
            // PMS-700: the body copy lives in the `auth.password_reset`
            // template, so there is no direct-send fallback to duplicate it.
            // Only fixtures built without a dispatcher land here.
            None => {
                tracing::warn!(
                    user_id = %user.id,
                    "no notifications dispatcher wired; password reset token persisted but no message queued",
                );
            }
        }

        Ok(())
    }

    /// Reset password with token
    #[tracing::instrument(skip_all)]
    /// MAPPS-552: pre-render metadata for the SPA's SetPasswordPage.
    /// Consumes the same `{user_id}.{secret}` token shape the
    /// welcome email carries, verifies it against
    /// `password_reset_tokens`, and returns the tenant's
    /// human-readable name + slug so the SPA can render
    /// "Set your password for [Client Name]". No side effect: does
    /// NOT mark the token used - the actual password write happens
    /// on the subsequent `POST /reset-password`.
    ///
    /// Fail-closed: returns `NotFound` for any invalid, unknown,
    /// expired, or already-redeemed token. Same error shape for
    /// every failure mode so an attacker cannot enumerate valid
    /// tokens through this surface.
    // SPEC-5.76: NotFound("token") for every failure mode; verify_password_or_dummy preserves timing; no side-effect.
    pub async fn set_password_context(&self, token: &str) -> AppResult<(String, String)> {
        let (user_id, secret) =
            parse_user_bound_token(token).ok_or_else(|| AppError::NotFound("token".to_string()))?;
        // PMS-1244: look the row up by its equality-matchable SHA-256
        // `lookup_hash` instead of scanning every candidate row, so exactly
        // one Argon2 verify runs per redemption attempt.
        let row: Option<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT tenant_id, token_hash
            FROM password_reset_tokens
            WHERE user_id = $1 AND lookup_hash = $2 AND used_at IS NULL AND expires_at > NOW()
            "#,
        )
        .bind(user_id)
        .bind(sha256_hex(secret))
        .fetch_optional(self.db.migrator_pool())
        .await
        .map_err(|_| AppError::NotFound("token".to_string()))?;

        let (candidate_tenant, row_hash) = match &row {
            Some((tenant_id, token_hash)) => (Some(*tenant_id), Some(token_hash.as_str())),
            None => (None, None),
        };
        // PMS-1577: a verification error is not the same answer as a
        // genuine wrong/missing token, so it is logged distinctly before
        // falling through to the same `NotFound` refusal below.
        let verified = match verify_password_or_dummy(secret, row_hash).await {
            Ok(matches) => matches,
            Err(e) => {
                tracing::warn!(user_id = %user_id, error = %e, "password reset token verification failed; treating as invalid");
                false
            }
        };
        let tenant_id = match (verified, candidate_tenant) {
            (true, Some(tenant_id)) => tenant_id,
            _ => return Err(AppError::NotFound("token".to_string())),
        };

        let row: Option<(String, String)> =
            sqlx::query_as("SELECT name, slug FROM tenants WHERE id = $1")
                .bind(tenant_id)
                .fetch_optional(self.db.migrator_pool())
                .await
                .map_err(|_| AppError::NotFound("token".to_string()))?;
        let (name, slug) = row.ok_or_else(|| AppError::NotFound("token".to_string()))?;
        Ok((name, slug))
    }

    // SPEC-5.77 SPEC-5.78: SSO-only refusal first; confirm_password check; one tx revokes sessions fail-closed; skip-mirror GUC.
    pub async fn reset_password(&self, request: &ResetPasswordRequest) -> AppResult<()> {
        // PMS-905: refuse to redeem, ahead of every other check.
        //
        // No new token is minted in this state (PMS-904 stops that), but one
        // issued before the deployment was switched over stays valid for its
        // 24h - or 7 days for a welcome link - and redeeming it would set a
        // password that signs nobody in. Answering 403 says so; succeeding
        // would be the dead end this issue exists to remove, and the most
        // convincing kind, because the customer would have just been told their
        // password was changed.
        if self.local_password_auth_disabled() {
            tracing::info!(
                deployment_mode = %self.deployment_mode,
                "password-reset redemption refused: platform identity is federated to Bunyip SSO (PMS-905)",
            );
            return Err(Self::sso_only_rejection());
        }

        if request.new_password != request.confirm_password {
            return Err(AppError::validation_field(
                "confirm_password",
                "passwords do not match",
            ));
        }

        // The emailed token is `{user_id}.{secret}`; only the secret half is
        // hashed and stored. Bind the lookup to that user so a leaked or
        // guessed token can only reset its own account. (Tokens are salted
        // Argon2 hashes and cannot be looked up by value, which is why the old
        // code grabbed the most-recent token across ALL users - the bug.)
        let (user_id, secret) = parse_user_bound_token(&request.token)
            .ok_or_else(|| AppError::BadRequest("Invalid or expired reset token".to_string()))?;

        // Pull tenant_id alongside the token hash so the subsequent
        // user UPDATE can bind it (PMS-4 AC6). PMS-1244: look the row up by
        // its equality-matchable SHA-256 `lookup_hash` instead of scanning
        // every candidate row for the user, so exactly one Argon2 verify
        // runs per redemption attempt.
        // SAFETY (PMS-285): password reset runs pre-auth - the user is not in a
        // session, so there is no `app.current_tenant` to set, and the row's
        // tenant is exactly what this lookup resolves (the user can live under
        // one tenant only via the user-bound token's `user_id`). Runs on the
        // migrator pool; `password_reset_tokens` is RLS-covered, so an app-pool
        // read with no GUC would fail closed and break reset entirely.
        let row: Option<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT tenant_id, token_hash
            FROM password_reset_tokens
            WHERE user_id = $1 AND lookup_hash = $2 AND used_at IS NULL AND expires_at > NOW()
            "#,
        )
        .bind(user_id)
        .bind(sha256_hex(secret))
        .fetch_optional(self.db.migrator_pool())
        .await?;

        let (candidate_tenant, row_hash) = match &row {
            Some((tenant_id, token_hash)) => (Some(*tenant_id), Some(token_hash.as_str())),
            None => (None, None),
        };
        let verified = verify_password_or_dummy(secret, row_hash).await?;
        let tenant_id = match (verified, candidate_tenant) {
            (true, Some(tenant_id)) => tenant_id,
            _ => {
                return Err(AppError::BadRequest(
                    "Invalid or expired reset token".to_string(),
                ));
            }
        };

        // Hash new password
        let new_hash = hash_password(&request.new_password).await?;

        // MAPPS-551: password_hash lives per-tenant on `users`. The
        // MAPPS-498 mirror no longer touches password (see migration
        // 135), and the MAPPS-548 setup/reset distinction is retired
        // here - every redemption of a reset token, whether it is a
        // first-time client-admin setup or a forgot-password by an
        // existing tenant user, writes ONLY the users row the token
        // resolves to. Two portals sharing an email keep independent
        // passwords, forever.
        //
        // `status = 'active'` promotes a pending users row (fresh
        // client-admin from `TenantService::create_tenant`) so the
        // newly-set password is usable at login. Idempotent for a
        // user already 'active' - the SET is a no-op write.
        //
        // The MAPPS-548 `app.skip_users_identity_mirror` flag is
        // kept as belt-and-braces: post-135 the trigger no longer
        // touches password, but a future column addition to the
        // mirror should not silently escape this write. Cheap.
        //
        // PMS-681: stamp `password_changed_at` so the auth middleware rejects
        // every access token issued before now. Since MAPPS-531 the session
        // DELETE below independently kills them too (the access path checks
        // the token's `sid`); the two cutoffs stay separate because one is
        // keyed on the credential changing and the other on the session
        // ending.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query("SELECT set_config('app.skip_users_identity_mirror', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE users SET password_hash = $1, status = 'active', \
             password_changed_at = NOW(), updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(&new_hash)
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        // Mark token as used
        sqlx::query(
            "UPDATE password_reset_tokens SET used_at = NOW() \
             WHERE user_id = $1 AND tenant_id = $2 AND used_at IS NULL",
        )
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        // PMS-681: revoke all refresh sessions in the SAME transaction as the
        // password change, so a revoke failure rolls the whole reset back
        // (fail-closed) instead of leaving a usable refresh token behind. The
        // password_changed_at stamp above kills the already-issued access tokens.
        sqlx::query("DELETE FROM user_sessions WHERE user_id = $1 AND tenant_id = $2")
            .bind(user_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(())
    }

    /// Change password (when logged in). PMS-4 AC6: bound to the
    /// caller's tenant on both SELECT and UPDATE.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.78 SPEC-5.79: NULL password_hash = Forbidden(no local); wrong current = validation error; sessions deleted in same tx.
    pub async fn change_password(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        request: &ChangePasswordRequest,
    ) -> AppResult<()> {
        if request.new_password != request.confirm_password {
            return Err(AppError::validation_field(
                "confirm_password",
                "passwords do not match",
            ));
        }

        // Get current password hash + email (need the email to
        // resolve the identity row for the MAPPS-499 write).
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<(Option<String>, String)> = sqlx::query_as(
            "SELECT password_hash, email FROM users WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (current_hash, email) = row.ok_or_else(|| AppError::NotFound("User".to_string()))?;
        // PMS-1236: migrations 162 and 166 deliberately write a NULL
        // password_hash for a bunyip-only user (no local password set).
        // That is "no password to change", not a server error.
        let current_hash = current_hash.ok_or_else(|| {
            AppError::Forbidden("This account has no local password set".to_string())
        })?;

        // Verify current password
        if !verify_password(&request.current_password, &current_hash).await? {
            return Err(AppError::validation_field(
                "current_password",
                "current password is incorrect",
            ));
        }

        // Hash and update new password
        let new_hash = hash_password(&request.new_password).await?;

        // MAPPS-551: retire the identity write. Password lives on the
        // per-tenant users row only; migration 135's mirror no longer
        // touches password_hash in either direction. Two portals
        // sharing an email hold independent passwords, and this
        // signed-in change writes ONLY the caller's own (user_id,
        // tenant_id) row. `email` is still bound above for the
        // pre-551 identity write path and is now unused; leaving the
        // binding in place is a tiny inefficiency, kept for the
        // audit trail hooks below that reference `current_hash`.
        //
        // MAPPS-548 belt-and-braces flag stays set on the tx: the
        // trigger is already toothless for password_hash post-135,
        // but a future mirror addition should not silently escape.
        let _ = &email;
        sqlx::query("SELECT set_config('app.skip_users_identity_mirror', 'on', true)")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE users SET password_hash = $1, password_changed_at = NOW(), \
             updated_at = NOW() WHERE id = $2 AND tenant_id = $3",
        )
        .bind(&new_hash)
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        // PMS-681: a self-service password change logs the user out everywhere.
        // Revoke all refresh sessions in the SAME transaction as the password
        // update (so a revoke failure rolls the change back); the
        // `password_changed_at` stamp above makes the middleware reject every
        // already-issued access token on its next request, including this
        // device's, so the user signs in again after changing their password.
        sqlx::query("DELETE FROM user_sessions WHERE user_id = $1 AND tenant_id = $2")
            .bind(user_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(())
    }

    /// Create a new user
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.85: EXISTS check -> conflict; INSERT status='pending'; secret-stripped audit; welcome mail gated by SSO policy.
    pub async fn create_user(
        &self,
        tenant_id: Uuid,
        request: &CreateUserRequest,
        ctx: &AuditCtx,
    ) -> AppResult<User> {
        // Check if email already exists
        let exists: bool = {
            let mut tx = self.db.begin_with_tenant(tenant_id).await?;
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id = $1 AND email = $2)",
            )
            .bind(tenant_id)
            .bind(&request.email)
            .fetch_one(&mut *tx)
            .await?
        };

        if exists {
            return Err(AppError::conflict("A user with this email already exists"));
        }

        let user_id = Uuid::new_v4();
        let timezone = request
            .timezone
            .clone()
            .unwrap_or_else(|| "UTC".to_string());

        // Mutation + audit row in one transaction so a rollback drops
        // both. CREATE: old = None, after captured by the new row id.
        // Secret columns (password_hash, mfa_secret) are stripped from the
        // snapshot. PMS-117.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            r#"
            INSERT INTO users (
                id, tenant_id, email, first_name, last_name, phone, mobile,
                title, role, timezone, date_format_string, theme_base_mode,
                theme_accent_id, status
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending')
            "#,
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(&request.email)
        .bind(&request.first_name)
        .bind(&request.last_name)
        .bind(&request.phone)
        .bind(&request.mobile)
        .bind(&request.title)
        .bind(request.role.as_str())
        .bind(&timezone)
        .bind(&request.date_format_string)
        .bind(&request.theme_base_mode)
        .bind(&request.theme_accent_id)
        .execute(&mut *tx)
        .await?;

        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(t) - 'password_hash' - 'mfa_secret' FROM users t WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        // SAFETY (PMS-261): `tenant_id` is the authenticated scope `create_user`
        // was called with; the whole method runs inside `begin_with_tenant`, so
        // the audit row is written under the same GUC. `from_trusted` only
        // bridges the legacy auth `Uuid` into the typed scope `audit_write`
        // requires (auth not yet swept to `TenantScoped`).
        audit_write(
            &mut *tx,
            TenantId::from_trusted(tenant_id),
            ctx,
            AuditAction::Create,
            "users",
            Some(user_id),
            None,
            after,
        )
        .await?;
        tx.commit().await?;

        // PMS-904: `send_welcome_email` asks for a "set your password" link,
        // and in a SaaS deployment there is no password to set: the user will
        // sign in through Bunyip with an identity mokosh does not own. The
        // account row above is still created, because that is what scopes the
        // user to this tenant; only the mail about the local credential goes.
        if request.send_welcome_email && !self.sends_local_account_email() {
            tracing::info!(
                user_id = %user_id,
                deployment_mode = %self.deployment_mode,
                "welcome email suppressed: the account was created, but its sign-in credential \
                 lives in Bunyip SSO, so there is no password for this mail to set (PMS-904)",
            );
        } else if request.send_welcome_email {
            // Reuse the password_reset_tokens machinery so the recipient
            // can pick a password without going through "Forgot password"
            // first. 7-day window: long enough for admins who batch-create
            // accounts ahead of an onboarding day, short enough that a
            // leaked link is bounded.
            // Same user-bound `{user_id}.{secret}` token shape as
            // request_password_reset so reset_password can scope the lookup.
            let secret = generate_token(64);
            let token_hash = hash_password(&secret).await?;
            let lookup_hash = sha256_hex(&secret);
            let token = format!("{}.{}", user_id, secret);
            let expires_at = Utc::now() + Duration::days(7);
            let mut tx = self.db.begin_with_tenant(tenant_id).await?;
            sqlx::query(
                r#"
                INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, lookup_hash, expires_at)
                VALUES ($1, $2, $3, $4, $5)
                "#,
            )
            .bind(tenant_id)
            .bind(user_id)
            .bind(&token_hash)
            .bind(&lookup_hash)
            .bind(expires_at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            let setup_link = format!("{}/reset-password/{}", self.frontend_base_url, token);
            let display_name = match (request.first_name.trim(), request.last_name.trim()) {
                ("", "") => String::new(),
                (f, "") => f.to_string(),
                ("", l) => l.to_string(),
                (f, l) => format!("{f} {l}"),
            };
            match &self.notifications {
                Some(notify) => {
                    let context = serde_json::json!({
                        "recipient_user_id": user_id.to_string(),
                        "recipient_email": request.email,
                        // PMS-774: the template opens with `{{salutation}}`,
                        // which reads correctly for a user created with no
                        // names. `display_name` stays the bare name so a
                        // customised tenant template that names it keeps
                        // rendering rather than showing literal braces.
                        "salutation": salutation(&display_name),
                        "display_name": display_name,
                        "setup_link": setup_link,
                    });
                    // SAFETY (PMS-261): same authenticated `tenant_id` scope as
                    // the surrounding `create_user`; `dispatch` sets the GUC per
                    // query via `begin_with_tenant`. `from_trusted` bridges the
                    // legacy auth `Uuid` into the typed scope.
                    if let Err(e) = notify
                        .dispatch(TenantId::from_trusted(tenant_id), "auth.welcome", &context)
                        .await
                    {
                        tracing::warn!(
                            user_id = %user_id,
                            error = ?e,
                            "welcome notify dispatch failed; setup token persisted but no message queued",
                        );
                    } else {
                        tracing::info!(user_id = %user_id, "welcome email queued via notifications dispatcher");
                    }
                }
                // PMS-700: the body copy lives in the `auth.welcome` template,
                // so there is no direct-send fallback to duplicate it. Only
                // fixtures built without a dispatcher land here.
                None => {
                    tracing::warn!(
                        user_id = %user_id,
                        "no notifications dispatcher wired; setup token persisted but no welcome message queued",
                    );
                }
            }
        }

        self.get_user_by_id(tenant_id, user_id).await
    }

    /// Update user
    #[allow(unused_assignments)]
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.88: dynamic UPDATE over exactly the allow-listed columns; first_name/last_name/phone not writable; empty = no-op.
    pub async fn update_user(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        request: &UpdateUserRequest,
        ctx: &AuditCtx,
    ) -> AppResult<User> {
        // Build dynamic update query. `$1 = user_id`, `$2 = tenant_id`,
        // remaining params for field binds.
        let mut updates = Vec::new();
        let mut param_idx = 3;

        if request.email.is_some() {
            updates.push(format!("email = ${}", param_idx));
            param_idx += 1;
        }
        // PMS-512: no `first_name` / `last_name` / `phone` branches. The names
        // are a read-only cache of bunyip's claims and `phone` has no source
        // yet, so none of the three is settable through this API.
        if request.mobile.is_some() {
            updates.push(format!("mobile = ${}", param_idx));
            param_idx += 1;
        }
        if request.title.is_some() {
            updates.push(format!("title = ${}", param_idx));
            param_idx += 1;
        }
        if request.role.is_some() {
            updates.push(format!("role = ${}", param_idx));
            param_idx += 1;
        }
        if request.status.is_some() {
            updates.push(format!("status = ${}", param_idx));
            param_idx += 1;
        }
        if request.timezone.is_some() {
            updates.push(format!("timezone = ${}", param_idx));
            param_idx += 1;
        }
        if request.date_format_string.is_some() {
            updates.push(format!("date_format_string = ${}", param_idx));
            // Invariant: every conditional update advances `param_idx` so
            // the next field added below is numbered correctly (PMS-197).
            param_idx += 1;
        }
        if request.theme_base_mode.is_some() {
            updates.push(format!("theme_base_mode = ${}", param_idx));
            param_idx += 1;
        }
        if request.theme_accent_id.is_some() {
            updates.push(format!("theme_accent_id = ${}", param_idx));
            param_idx += 1;
        }
        if request.login_location_alerts.is_some() {
            updates.push(format!("login_location_alerts = ${}", param_idx));
            // Last field today, so this increment is currently unread
            // (`#[allow(unused_assignments)]` on the fn); keep it so the
            // pattern stays copy-paste safe (PMS-197).
            param_idx += 1;
        }

        if updates.is_empty() {
            return self.get_user_by_id(tenant_id, user_id).await;
        }

        updates.push("updated_at = NOW()".to_string());

        // PMS-512: this handler no longer accepts names, so it can no longer
        // be the thing that completes a profile. `profile_completed_at` is
        // stamped by `upsert_user_from_oidc` on the login whose bunyip claims
        // carry both names.

        // $1 = user_id, $2 = tenant_id (PMS-4 AC6).
        let query = format!(
            "UPDATE users SET {} WHERE id = $1 AND tenant_id = $2",
            updates.join(", ")
        );

        let mut query_builder = sqlx::query(&query).bind(user_id).bind(tenant_id);

        if let Some(ref email) = request.email {
            query_builder = query_builder.bind(email);
        }
        if let Some(ref mobile) = request.mobile {
            query_builder = query_builder.bind(mobile);
        }
        if let Some(ref title) = request.title {
            query_builder = query_builder.bind(title);
        }
        if let Some(ref role) = request.role {
            query_builder = query_builder.bind(role.as_str());
        }
        if let Some(ref status) = request.status {
            query_builder = query_builder.bind(status.as_str());
        }
        if let Some(ref timezone) = request.timezone {
            query_builder = query_builder.bind(timezone);
        }
        if let Some(ref date_format_string) = request.date_format_string {
            query_builder = query_builder.bind(date_format_string);
        }
        if let Some(ref theme_base_mode) = request.theme_base_mode {
            query_builder = query_builder.bind(theme_base_mode);
        }
        if let Some(ref theme_accent_id) = request.theme_accent_id {
            query_builder = query_builder.bind(theme_accent_id);
        }
        if let Some(login_location_alerts) = request.login_location_alerts {
            query_builder = query_builder.bind(login_location_alerts);
        }

        // Mutation + audit row in one transaction: snapshot the row
        // before and after (Postgres to_jsonb captures exact stored
        // state, secret columns stripped) and write the audit entry on
        // the same tx so a rollback drops both. The snapshot SELECTs
        // include `AND tenant_id = $2` so the audit cannot accidentally
        // capture another tenant's row even if the caller threads a
        // wrong user_id. PMS-117 + PMS-4 AC6.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        let before: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(t) - 'password_hash' - 'mfa_secret' FROM users t \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        query_builder.execute(&mut *tx).await?;

        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(t) - 'password_hash' - 'mfa_secret' FROM users t \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        // SAFETY (PMS-261): `tenant_id` is the authenticated scope `update_user`
        // was called with; the snapshot SELECTs above filter `AND tenant_id =
        // $2` and the whole method runs inside `begin_with_tenant`, so the audit
        // row is confined to that tenant. `from_trusted` bridges the legacy auth
        // `Uuid` into the typed scope (auth not yet swept to `TenantScoped`).
        audit_write(
            &mut *tx,
            TenantId::from_trusted(tenant_id),
            ctx,
            AuditAction::Update,
            "users",
            Some(user_id),
            before,
            after,
        )
        .await?;
        tx.commit().await?;

        self.get_user_by_id(tenant_id, user_id).await
    }

    /// PMS-1055: `mfa_secret` has ONE value per human, written to both planes
    /// and to every `users` row at that email, by this method and nothing else.
    ///
    /// Migration 195 took the column out of both directions of the users <->
    /// identities mirror (a mirror that copies a secret verbatim can turn a
    /// sealed one back into plaintext), so the application owns the fan-out
    /// that trigger used to perform. It has to cover every users row at the
    /// email, not just the caller's, because `enable_mfa` and `disable_mfa`
    /// fan `mfa_enabled` out through [`Self::write_mfa_enabled`] rather than
    /// through the mirror trigger (PMS-1223), so a users row left without the
    /// secret is a row whose next tenant-scoped login reads `mfa_enabled`
    /// true with nothing to verify against and answers 500.
    ///
    /// `value` is the sealed secret, or `None` to clear it. `previous` is the
    /// idempotency guard for the PMS-871 in-place legacy upgrade (`AND
    /// mfa_secret = $previous`): a row holding anything else - already sealed,
    /// re-enrolled, cleared - is left alone rather than pinned back to a secret
    /// nobody holds. `None` writes unconditionally.
    ///
    /// SAFETY (PMS-285): the migrator pool, because one human's secret spans
    /// every tenant they hold a seat in and `identities` has no tenant column
    /// at all, so no single tenant GUC covers the write. Both statements are
    /// pinned to the one email whose password (or, on the identity-first path,
    /// whose TOTP code) has already verified, and they write one column.
    // SPEC-5.43: migrator pool; identities + users at lower(email) in one tx; AND mfa_secret=$previous when Some.
    async fn write_mfa_secret(
        &self,
        email: &str,
        value: Option<&str>,
        previous: Option<&str>,
    ) -> AppResult<()> {
        let guard = if previous.is_some() {
            " AND mfa_secret = $3"
        } else {
            ""
        };
        let mut tx = self.db.migrator_pool().begin().await?;
        for table in ["identities", "users"] {
            sqlx::query(&format!(
                "UPDATE {table} SET mfa_secret = $1, updated_at = NOW() \
                 WHERE lower(email) = lower($2){guard}"
            ))
            .bind(value)
            .bind(email)
            .bind(previous)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// PMS-1223: `mfa_enabled` goes to every `identities` and `users` row at
    /// this email, on the same bypass-RLS migrator pool [`Self::write_mfa_secret`]
    /// uses, so the flag lands in the same row set the secret does.
    ///
    /// Before this, `enable_mfa` and `disable_mfa` flipped the flag only on
    /// the caller's tenant-scoped `identities` row and relied on the
    /// `sync_identity_to_users` trigger to mirror it onto every `users` row.
    /// That trigger carries no `SECURITY DEFINER` (migration
    /// `196_mfa_secret_leaves_the_mirror.sql`), so its own `UPDATE users`
    /// runs under the caller's `app.current_tenant` GUC and is filtered by
    /// RLS to that one tenant. A user with a seat in a second tenant was left
    /// with `mfa_enabled` stuck at its old value there even though
    /// `write_mfa_secret` had already sealed (or cleared) the secret on
    /// every tenant's row: enabling in one tenant left another tenant's login
    /// reading `mfa_enabled = FALSE` with a live secret (second factor
    /// silently skipped), and disabling left it reading `mfa_enabled = TRUE`
    /// with the secret gone (a hard 500, and no way to re-enroll).
    ///
    /// SAFETY (PMS-285): the migrator pool, for the same reason
    /// `write_mfa_secret` uses it - the flag has to reach every tenant seat
    /// the human holds, not just the caller's, and `identities` has no
    /// tenant column for a single GUC to cover anyway.
    // SPEC-5.44: users FIRST then identities in one tx on migrator pool; identities also resets mfa_last_totp_step=0.
    async fn write_mfa_enabled(&self, email: &str, enabled: bool) -> AppResult<()> {
        let mut tx = self.db.migrator_pool().begin().await?;
        // PMS-1120: `users` FIRST. The forward mirror locks `users`, then
        // `tenant_memberships`, then `identities`, so that is the order every
        // writer of either plane takes; this one took it the other way round
        // and was one half of the cycle by itself. Both statements stay
        // explicit rather than letting the mirror carry the flag, for the
        // PMS-1223 reason: the flag has to reach every tenant seat the human
        // holds, and the mirror would copy one seat's whole profile row onto
        // the identity as a side effect.
        sqlx::query(
            "UPDATE users SET mfa_enabled = $1, updated_at = NOW() \
             WHERE lower(email) = lower($2)",
        )
        .bind(enabled)
        .bind(email)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE identities SET mfa_enabled = $1, mfa_last_totp_step = 0, \
                                   updated_at = NOW() \
             WHERE lower(email) = lower($2)",
        )
        .bind(enabled)
        .bind(email)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// PMS-871: rewrite a pre-encryption `mfa_secret` as ciphertext.
    ///
    /// Called only after the presented code has verified against that very
    /// plaintext, so a wrong guess never triggers a write, and guarded on the
    /// plaintext so a re-enrolment that landed in between wins.
    // SPEC-5.45: seal plaintext and call write_mfa_secret with previous=secret_b32; only after verified code.
    async fn upgrade_legacy_mfa_secret(&self, email: &str, secret_b32: &str) -> AppResult<()> {
        let sealed = mfa_secret::seal(secret_b32, &self.encryption_key)?;
        self.write_mfa_secret(email, Some(&sealed), Some(secret_b32))
            .await
    }

    /// Begin MFA enrollment. Generates a fresh TOTP secret, persists it
    /// on `users.mfa_secret`, and returns the base32 secret plus the
    /// `otpauth://` provisioning URI. `mfa_enabled` is NOT flipped here
    /// — the caller must complete enrollment by submitting a valid code
    /// via [`AuthService::enable_mfa`]. Refusing partial enrollment
    /// guarantees that an authenticator that was misconfigured (wrong
    /// time, wrong algorithm) cannot lock the user out.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.39 SPEC-5.40: Conflict if already enabled; seal+fan-out secret; issuer uses app_name().replace(':', " ").
    pub async fn start_mfa_enrollment(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<crate::modules::auth::models::MfaSetupResponse> {
        let user = self.get_user_by_id(tenant_id, user_id).await?;
        if user.mfa_enabled {
            return Err(AppError::Conflict("MFA is already enabled".to_string()));
        }

        let secret = crate::utils::totp::generate_secret();
        let secret_b32 = crate::utils::totp::base32_encode(&secret);
        // PMS-871: the column stores ciphertext. The base32 secret leaves this
        // method only in the response the enrolling user's own authenticator
        // needs; it is never at rest in the clear.
        let stored = mfa_secret::seal(&secret_b32, &self.encryption_key)?;

        // PMS-1055: one seal, written wherever this human's secret lives.
        // Migration 195 took `mfa_secret` out of the mirror, so the identity
        // plane - which `authenticate_identity_first` verifies against - is
        // this method's to write. Sealing twice would be two ciphertexts for
        // one secret and no way to tell they agree.
        self.write_mfa_secret(&user.email, Some(&stored), None)
            .await?;

        // PMS-789: the issuer an authenticator app shows next to the code.
        // The colon is the otpauth label separator, so one inside the operator's
        // name would split the label in the wrong place once the app decodes
        // the percent-encoding.
        let app = crate::utils::app_name::app_name().replace(':', " ");
        let label = format!("{app}:{}", user.email);
        let provisioning_uri = crate::utils::totp::provisioning_uri(&secret_b32, &label, &app);

        Ok(crate::modules::auth::models::MfaSetupResponse {
            secret: secret_b32,
            provisioning_uri,
        })
    }

    /// Finish MFA enrollment. Verifies one TOTP code against the secret
    /// staged by [`AuthService::start_mfa_enrollment`]; on success flips
    /// `mfa_enabled = true` AND mints 10 single-use recovery codes
    /// (PMS-4 AC3). The recovery codes are returned to the caller
    /// ONCE in [`MfaEnableResponse`]; only their SHA-256 hashes are
    /// persisted to `users.mfa_recovery_codes_hashes`.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.41: BadRequest when secret absent; +/-1 step verify; fan-out mfa_enabled; per-tenant recovery hashes; codes once.
    pub async fn enable_mfa(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        code: &str,
    ) -> AppResult<crate::modules::auth::models::MfaEnableResponse> {
        // PMS-4 AC6: `get_user_by_id` binds `AND tenant_id = $2`, so
        // any user_id from another tenant comes back as NotFound here.
        let user = self.get_user_by_id(tenant_id, user_id).await?;
        let stored = user.mfa_secret.as_ref().ok_or_else(|| {
            AppError::BadRequest("MFA enrollment has not been started".to_string())
        })?;
        // PMS-871: normally ciphertext staged by `start_mfa_enrollment`. It can
        // still be plaintext for an enrolment that was started before the
        // upgrade and is being completed after it.
        let stored = mfa_secret::open(stored, &self.encryption_key)?;
        let secret = crate::utils::totp::base32_decode(stored.secret_b32())
            .map_err(|_| AppError::Internal("stored MFA secret is corrupt".to_string()))?;
        if crate::utils::totp::verify(&secret, code, Utc::now(), 1).is_none() {
            return Err(AppError::BadRequest("Invalid MFA code".to_string()));
        }
        if stored.needs_upgrade() {
            self.upgrade_legacy_mfa_secret(&user.email, stored.secret_b32())
                .await?;
        }

        let recovery_codes = crate::utils::recovery::generate_set();
        let hashes: Vec<String> = recovery_codes
            .iter()
            .map(|c| recovery_code_hex_hash(c))
            .collect();

        // PMS-1223: flip mfa_enabled on every identities and users row at
        // this email, on the migrator pool - see `write_mfa_enabled` for why
        // the caller's tenant-scoped identities UPDATE this used to run
        // (relying on the mirror trigger to fan it to `users`) left every
        // other tenant seat's flag unchanged.
        self.write_mfa_enabled(&user.email, true).await?;

        // Recovery-code hashes remain a users-only column (added by
        // migration 029, not mirrored to identities) and stay scoped to the
        // tenant the caller enrolled from.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE users SET mfa_recovery_codes_hashes = $1, updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3",
        )
        .bind(&hashes)
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(crate::modules::auth::models::MfaEnableResponse { recovery_codes })
    }

    /// Disable MFA. Requires the user's current password (re-auth) so a
    /// stolen session cannot quietly weaken the account. Zeroes the
    /// recovery code set for symmetry with `enable_mfa`.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.42: write order flag-off, clear recovery, then write secret=None; reverse order would lock out.
    pub async fn disable_mfa(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        password: &str,
    ) -> AppResult<()> {
        let user = self.get_user_by_id(tenant_id, user_id).await?;
        let hash = user
            .password_hash
            .as_ref()
            .ok_or_else(|| AppError::BadRequest("This account has no password".to_string()))?;
        if !verify_password(password, hash).await? {
            return Err(AppError::Unauthorized);
        }

        // PMS-1223: clear mfa_enabled on every identities and users row at
        // this email, on the migrator pool - see `write_mfa_enabled`. Then
        // clear recovery hashes on the caller's own users row (a
        // users-only column, tenant-scoped like the rest of this method).
        //
        // PMS-1055: the secret is cleared through `write_mfa_secret`, on both
        // planes and on every users row at this email; that write stays
        // AFTER the flag write and not before, so a failure leaves MFA off
        // with an unusable secret still stored (the next enrolment overwrites
        // it), where the other order would leave it ON with nothing to
        // verify against, which is a lockout.
        self.write_mfa_enabled(&user.email, false).await?;

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE users SET mfa_recovery_codes_hashes = '{}', updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.write_mfa_secret(&user.email, None, None).await?;

        Ok(())
    }

    /// Issue a personal API key. Returns the raw key once; thereafter
    /// only the `key_prefix` and an argon2 hash of the full key are
    /// persisted. The first 10 chars of `psa_xxxx...` become the
    /// `key_prefix` lookup column so future bearer auth can find the
    /// row in O(log n) before doing the expensive hash compare.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.91: 44-char psa_ key; key_prefix first 10; argon2 hash; scopes default ["*"]; audit strips key_hash; raw once.
    pub async fn create_api_key(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        request: &crate::modules::auth::models::CreateApiKeyRequest,
        ctx: &AuditCtx,
    ) -> AppResult<crate::modules::auth::models::CreateApiKeyResponse> {
        use crate::utils::crypto::generate_api_key;

        let raw_key = generate_api_key();
        // `psa_` + 40 alnum = 44 chars; prefix is 10 chars.
        let key_prefix: String = raw_key.chars().take(10).collect();
        let key_hash = hash_password(&raw_key).await?;

        let id = Uuid::new_v4();
        let scopes = request
            .scopes
            .clone()
            .unwrap_or_else(|| vec!["*".to_string()]);
        let scopes_json = serde_json::to_value(&scopes)
            .map_err(|e| AppError::Internal(format!("api key scopes serialise: {e}")))?;

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let created_at: chrono::DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO api_keys (
                id, tenant_id, user_id, name, key_prefix, key_hash, scopes,
                expires_at, is_active
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE)
            RETURNING created_at
            "#,
        )
        .bind(id)
        .bind(tenant_id)
        .bind(user_id)
        .bind(&request.name)
        .bind(&key_prefix)
        .bind(&key_hash)
        .bind(scopes_json)
        .bind(request.expires_at)
        .fetch_one(&mut *tx)
        .await?;

        // CREATE: old = None. Strip `key_hash` (the argon2 secret) from the
        // snapshot so the audit row never persists key material. PMS-117.
        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(t) - 'key_hash' FROM api_keys t WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        audit_write(
            &mut *tx,
            TenantId::from_trusted(tenant_id),
            ctx,
            AuditAction::Create,
            "api_keys",
            Some(id),
            None,
            after,
        )
        .await?;
        tx.commit().await?;

        Ok(crate::modules::auth::models::CreateApiKeyResponse {
            id,
            name: request.name.clone(),
            key: raw_key,
            key_prefix,
            scopes,
            expires_at: request.expires_at,
            created_at,
        })
    }

    /// List API keys owned by `user_id`. Never returns secret material.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.92: runs under tenant GUC; key_hash column never selected.
    pub async fn list_api_keys(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        pagination: &crate::utils::pagination::PaginationParams,
    ) -> AppResult<(Vec<crate::modules::auth::models::ApiKeyResponse>, u64)> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM api_keys WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        let rows = sqlx::query_as::<_, ApiKeyRow>(
            r#"
            SELECT id, name, key_prefix, scopes, last_used_at, expires_at,
                   is_active, revoked_at, created_at
            FROM api_keys
            WHERE tenant_id = $1 AND user_id = $2
            ORDER BY created_at DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(pagination.limit() as i64)
        .bind(pagination.offset() as i64)
        .fetch_all(&mut *tx)
        .await?;

        Ok((rows.into_iter().map(Into::into).collect(), total as u64))
    }

    /// Revoke an API key (soft: the row stays listed with `revoked_at`).
    /// Scoped to the calling user + tenant so a stolen session for user A
    /// cannot kill user B's keys. A repeat keeps the first timestamp.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.93: soft revoke scoped (id, tenant_id, user_id); 0 rows -> NotFound("API key").
    pub async fn revoke_api_key(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        key_id: Uuid,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let affected = sqlx::query(
            "UPDATE api_keys \
             SET revoked_at = COALESCE(revoked_at, NOW()), is_active = FALSE, updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2 AND user_id = $3",
        )
        .bind(key_id)
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        if affected == 0 {
            return Err(AppError::NotFound("API key".to_string()));
        }
        Ok(())
    }

    /// Authenticate a `psa_` bearer. Returns the owning user and the key's
    /// scopes. Every refusal is `Unauthorized` (identical to the caller), but
    /// each cause is logged distinctly at debug.
    // SPEC-5.572: shape check before any DB or hash work; hash match, then revoked/expired refusal; last_used_at stamped off the request path.
    pub async fn authenticate_api_key(&self, raw: &str) -> AppResult<(User, Vec<String>)> {
        let raw = raw.trim();
        if !is_api_key_shape(raw) {
            tracing::debug!("api key refused: malformed shape");
            return Err(AppError::Unauthorized);
        }
        let prefix: String = raw.chars().take(10).collect();

        // SAFETY (PMS-285): deliberately tenant-unscoped - the tenant is what
        // this lookup discovers. Migrator pool because `api_keys` is RLS-covered.
        let candidates: Vec<ApiKeyAuthRow> = sqlx::query_as(
            "SELECT id, tenant_id, user_id, key_hash, scopes, expires_at, revoked_at, is_active \
             FROM api_keys WHERE key_prefix = $1 AND user_id IS NOT NULL",
        )
        .bind(&prefix)
        .fetch_all(self.db.migrator_pool())
        .await?;

        if candidates.is_empty() {
            // Burn one hash so an unknown prefix costs what a wrong key costs.
            verify_password_or_dummy(raw, None).await?;
            tracing::debug!("api key refused: unknown prefix");
            return Err(AppError::Unauthorized);
        }

        let mut matched: Option<ApiKeyAuthRow> = None;
        for row in candidates {
            if verify_password(raw, &row.key_hash).await? {
                matched = Some(row);
                break;
            }
        }
        let Some(key) = matched else {
            tracing::debug!("api key refused: hash mismatch");
            return Err(AppError::Unauthorized);
        };
        if key.revoked_at.is_some() || !key.is_active {
            tracing::debug!(key_id = %key.id, "api key refused: revoked");
            return Err(AppError::Unauthorized);
        }
        if key.expires_at.is_some_and(|at| at <= Utc::now()) {
            tracing::debug!(key_id = %key.id, "api key refused: expired");
            return Err(AppError::Unauthorized);
        }
        let Some(user_id) = key.user_id else {
            return Err(AppError::Unauthorized);
        };
        let user = self.get_user_by_id(key.tenant_id, user_id).await?;
        self.ensure_principal_usable(&user).await?;

        let pool = self.db.migrator_pool().clone();
        let key_id = key.id;
        tokio::spawn(async move {
            // SAFETY (PMS-285): keyed on the primary key of a row just authenticated.
            if let Err(e) = sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
                .bind(key_id)
                .execute(&pool)
                .await
            {
                tracing::warn!(key_id = %key_id, error = %e, "api key last_used_at update failed");
            }
        });

        let scopes = match key.scopes {
            serde_json::Value::Array(arr) => arr
                .into_iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
            // Fail closed: an unreadable scope set grants nothing.
            _ => Vec::new(),
        };
        Ok((user, scopes))
    }

    /// List users in a tenant, paginated and filterable. Audit F1 +
    /// PMS-4 AC1 closeout. Two parallel WHERE clauses are built so
    /// the data query and the count query can have different param
    /// numbering: data has `$1 = tenant_id, $2 = limit, $3 = offset,
    /// $4+ = filters`; count has `$1 = tenant_id, $2+ = filters`.
    /// Same condition set, different placeholder offsets.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    /// PMS-921: the tenant's staff, as the minimum needed to name one.
    ///
    /// Separate from [`Self::list_users`] rather than a filtered call into it.
    /// That method serves user management: it selects the whole `users` row,
    /// including `password_hash`, MFA secret, login history and notification
    /// preferences, and maps it through `UserResponse`. Reusing it for an
    /// unprivileged caller would mean the projection is the only thing standing
    /// between a Technician and a colleague's security posture, and a
    /// projection is easy to widen by accident. This query selects three
    /// columns, so there is nothing to leak.
    ///
    /// Active users only. The directory answers "who can I name", and a mention
    /// is normally about current work; a mention of somebody who has left then
    /// renders as the plain text it always was, which is a truthful signal
    /// rather than a broken one.
    // SPEC-5.89: three-column projection; email never enters response; log_unresolved_person_names on "Unnamed User" rows.
    pub async fn list_directory(
        &self,
        tenant_id: TenantId,
        pagination: &crate::utils::pagination::PaginationParams,
    ) -> AppResult<(Vec<mokosh_types::auth::DirectoryEntry>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i64;

        // Ordered by name then id: name alone is not unique, and an unstable
        // ORDER BY makes paging repeat and skip rows.
        //
        // `split_part(email, '@', 1)` is the handle. Doing it in SQL keeps the
        // address itself from ever entering the response type, so there is no
        // point in the call path where a full email is in hand and could be
        // returned by mistake.
        // One transaction for both queries, as `list_users` does: the RLS
        // tenant GUC is set per transaction, so a second one would repeat the
        // round trip for nothing.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
            r#"
            SELECT id,
                   COALESCE(NULLIF(TRIM(first_name || ' ' || last_name), ''), 'Unnamed User') AS name,
                   LOWER(split_part(email, '@', 1)) AS handle
            FROM users
            WHERE tenant_id = $1 AND status = 'active'
            ORDER BY name, id
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(tenant_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND status = 'active'",
        )
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await?;

        let unresolved: Vec<Uuid> = rows
            .iter()
            .filter(|(_, name, _)| name == "Unnamed User")
            .map(|(id, _, _)| *id)
            .collect();
        crate::utils::unresolved_person::log_unresolved_person_names("auth.directory", &unresolved);
        Ok((
            rows.into_iter()
                .map(|(id, name, handle)| mokosh_types::auth::DirectoryEntry { id, name, handle })
                .collect(),
            total as u64,
        ))
    }

    // SPEC-5.90: hardcodes NOT LIKE 'system+%@mokosh.local'; supports q/role/status filters.
    pub async fn list_users(
        &self,
        tenant_id: Uuid,
        filter: &crate::modules::auth::ListUsersFilter,
        pagination: &crate::utils::pagination::PaginationParams,
    ) -> AppResult<(Vec<User>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i64;

        // MAPPS-562: the auto-provisioned system attribution users row
        // (email = 'system+<slug>@mokosh.local', password_hash NULL,
        // unloginable) exists only to satisfy the tickets.created_by_id
        // FK on client-plane tenants. It's not a human user and must
        // not appear in the operator-facing users list. Hide by the
        // reserved email suffix so a future rename of the row shape
        // doesn't quietly leak.
        let mut data_conds: Vec<String> = vec![
            "tenant_id = $1".to_string(),
            "email NOT LIKE 'system+%@mokosh.local'".to_string(),
        ];
        let mut count_conds: Vec<String> = vec![
            "tenant_id = $1".to_string(),
            "email NOT LIKE 'system+%@mokosh.local'".to_string(),
        ];
        let mut data_idx: i32 = 4;
        let mut count_idx: i32 = 2;

        if filter.q.is_some() {
            data_conds.push(format!(
                "(email ILIKE ${idx} OR first_name ILIKE ${idx} OR last_name ILIKE ${idx})",
                idx = data_idx
            ));
            count_conds.push(format!(
                "(email ILIKE ${idx} OR first_name ILIKE ${idx} OR last_name ILIKE ${idx})",
                idx = count_idx
            ));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.role.is_some() {
            data_conds.push(format!("role = ${data_idx}"));
            count_conds.push(format!("role = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.status.is_some() {
            data_conds.push(format!("status = ${data_idx}"));
            count_conds.push(format!("status = ${count_idx}"));
            // last bind; intentionally no increment.
        }
        let data_where = data_conds.join(" AND ");
        let count_where = count_conds.join(" AND ");

        let order_by = pagination.order_by("created_at", mokosh_types::sort::USERS)?;

        let data_query = format!(
            r#"
            SELECT id, tenant_id, email, password_hash, first_name, last_name,
                   phone, mobile, title, avatar_url, timezone, locale,
                   date_format_string, theme_base_mode, theme_accent_id, role,
                   status, email_verified_at, last_login_at, last_login_country,
                   login_location_alerts, mfa_enabled,
                   mfa_secret, notification_preferences, settings,
                   created_at, updated_at, profile_completed_at,
                   (SELECT own_company_id FROM tenants WHERE id = users.tenant_id) AS own_company_id,
                   (SELECT kind FROM tenants WHERE id = users.tenant_id) AS tenant_kind
            FROM users
            WHERE {data_where}
            ORDER BY {order_by}
            LIMIT $2 OFFSET $3
            "#
        );
        let count_query = format!("SELECT COUNT(*) FROM users WHERE {count_where}");

        let mut data = sqlx::query_as::<_, UserRow>(&data_query)
            .bind(tenant_id)
            .bind(limit)
            .bind(offset);
        let mut count = sqlx::query_scalar::<_, i64>(&count_query).bind(tenant_id);

        if let Some(ref needle) = filter.q {
            let pat = format!("%{needle}%");
            data = data.bind(pat.clone());
            count = count.bind(pat);
        }
        if let Some(role) = filter.role {
            data = data.bind(role.as_str());
            count = count.bind(role.as_str());
        }
        if let Some(status) = filter.status {
            data = data.bind(status.as_str());
            count = count.bind(status.as_str());
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows = data.fetch_all(&mut *tx).await?;
        let total = count.fetch_one(&mut *tx).await?;

        Ok((rows.into_iter().map(Into::into).collect(), total as u64))
    }

    /// Get user by ID, scoped to a tenant. PMS-4 AC6 closeout (cross-
    /// cutting issue #8 for the auth module): every read of `users`
    /// binds `tenant_id` in WHERE so an internal caller that forgets
    /// to thread the boundary cannot leak rows across tenants.
    /// Cross-tenant lookups return `NotFound` so the response shape
    /// stays opaque to a probing client.
    ///
    /// Where a user currently lives, by global user id (`sub`): `(tenant_id,
    /// role)`. `None` if the user has no row yet. The bunyip path uses this
    /// (PMS-244) to decide between joining an invited tenant, staying put, or
    /// self-signup, and (PMS-245) to back-fill non-admin users out of the shared
    /// default tenant - the `role` lets it exempt platform `super_admin`s.
    ///
    /// PMS-260: this lookup is deliberately NOT tenant-scoped - resolving which
    /// tenant a `sub` belongs to is its whole job, so it must read across
    /// tenants. That is only safe because its sole caller is the pre-session
    /// bunyip login/placement path (`middleware::place_bunyip_user`), which runs
    /// before any `AuthState`/tenant context exists. It must NEVER be wired into
    /// a request handler, where it would let an authenticated caller probe other
    /// tenants' placement. The `routes_do_not_reach_global_login_helpers`
    /// regression test (`tests/suites/auth.rs`) pins that no `routes.rs` references it.
    pub async fn find_user_placement(&self, user_id: Uuid) -> AppResult<Option<(Uuid, String)>> {
        // SAFETY (PMS-285/PMS-260): resolving which tenant a `sub` belongs to is
        // this helper's whole job, so it reads `users` across tenants. It runs
        // only on the pre-session bunyip placement path before any tenant
        // context exists (pinned by `routes_do_not_reach_global_login_helpers`),
        // so it has no GUC to set and runs on the privileged migrator pool;
        // `users` is RLS-covered and would otherwise fail closed to `None`.
        // PMS-591: skip tombstoned users so a stale Bunyip JWT that arrives
        // after the account_deleted webhook has landed cannot resurrect a
        // deleted account through the JIT placement path. A live user has
        // `deleted_at IS NULL`; a tombstoned row here reads as "no placement",
        // which the caller treats as "drop the bunyip path" and short-circuits
        // to legacy auth (which then fails closed at get_user_by_id).
        Ok(sqlx::query_as::<_, (Uuid, String)>(
            "SELECT tenant_id, role FROM users WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(user_id)
        .fetch_optional(self.db.migrator_pool())
        .await?)
    }

    /// PMS-777: everything the bunyip RS path needs to know about the caller,
    /// in ONE statement on ONE pool checkout.
    ///
    /// The path used to read `users` twice (`find_user_placement` on the
    /// migrator pool, then `get_user_by_id` inside a `begin_with_tenant`
    /// transaction) and `tenant_invitations` once, and then threw the results
    /// away and re-read them. This returns the same three facts together so the
    /// caller resolves once and passes the result down.
    ///
    /// The invite answer is an EXISTS probe only, gated in SQL on the same
    /// `email_verified_at IS NOT NULL` condition the Rust caller used: it says
    /// *whether* a live invite is waiting, never which tenant sent it.
    /// Consuming an invite still goes through
    /// `InvitationsService::newest_pending_for`, which stays the only reader of
    /// the invite payload.
    ///
    /// PMS-260: like [`Self::find_user_placement`], this is deliberately NOT
    /// tenant-scoped, so it must NEVER be wired into a request handler; the
    /// `routes_do_not_reach_global_login_helpers` regression test
    /// (`tests/suites/auth.rs`) pins that no `routes.rs` references it.
    pub async fn find_bunyip_principal(&self, user_id: Uuid) -> AppResult<Option<BunyipPrincipal>> {
        // SAFETY (PMS-285/PMS-260/PMS-777): both tables this reads are already
        // read on the migrator (BYPASSRLS) pool on this exact path
        // (`find_user_placement`, `newest_pending_for`), for the same reason:
        // the caller is not yet placed in a tenant, so there is no
        // `app.current_tenant` GUC to set and both tables are RLS-covered.
        // Merging them crosses no pool boundary. `id = $1` is the JWT-verified
        // `sub`, so the widened column list still exposes exactly one row - the
        // caller's own.
        // PMS-591: `deleted_at IS NULL` keeps a tombstoned account unresolvable,
        // matching `find_user_placement`.
        let row = sqlx::query_as::<_, BunyipPrincipalRow>(
            r#"
            SELECT u.id, u.tenant_id, u.email, u.password_hash, u.first_name, u.last_name,
                   u.phone, u.mobile, u.title, u.avatar_url, u.timezone, u.locale,
                   u.date_format_string, u.theme_base_mode, u.theme_accent_id, u.role,
                   u.status, u.email_verified_at, u.last_login_at, u.last_login_country,
                   u.login_location_alerts, u.mfa_enabled,
                   u.mfa_secret, u.notification_preferences, u.settings,
                   u.created_at, u.updated_at, u.password_changed_at, u.profile_completed_at,
                   (SELECT own_company_id FROM tenants WHERE id = u.tenant_id) AS own_company_id,
                   EXISTS (
                       SELECT 1 FROM tenant_invitations i
                       WHERE u.email_verified_at IS NOT NULL
                         AND lower(i.email) = lower(btrim(u.email))
                         AND i.status = 'pending'
                         AND i.expires_at > NOW()
                   ) AS has_pending_invite
            FROM users u
            WHERE u.id = $1 AND u.deleted_at IS NULL
            "#,
        )
        .bind(user_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;

        Ok(row.map(|row| {
            // The raw `users.role` text, so the placement tuple is byte-for-byte
            // what `find_user_placement` would have returned.
            let placement = (row.user.tenant_id, row.user.role.clone());
            BunyipPrincipal {
                placement,
                user: row.user.into(),
                has_pending_invite: row.has_pending_invite,
            }
        }))
    }

    /// BUNYIP-674 (option B): find the caller's placement inside a
    /// SPECIFIC tenant, keyed on the bunyip sub rather than on the local
    /// `users.id`. This is what the grant-scoped request path uses: a
    /// grantee has their own `users` row in their own tenant AND a
    /// separately-provisioned row in each granted tenant, so the sub
    /// alone is not enough to pick which one this request runs under.
    ///
    /// Migration 221 backfilled `bunyip_user_id = id` for every existing
    /// row, so for the OWNER call site (the caller's own tenant) this
    /// returns the same row [`Self::find_bunyip_principal`] would.
    ///
    /// SAFETY (PMS-285/PMS-260): reads the migrator pool for the same
    /// reason `find_bunyip_principal` does - the caller is not yet
    /// placed, there is no `app.current_tenant` GUC to set, and the
    /// (bunyip_user_id, tenant_id) predicate names exactly one row per
    /// migration 226's partial UNIQUE index.
    pub async fn find_bunyip_principal_in_tenant(
        &self,
        bunyip_user_id: Uuid,
        tenant_id: Uuid,
    ) -> AppResult<Option<BunyipPrincipal>> {
        let row = sqlx::query_as::<_, BunyipPrincipalRow>(
            r#"
            SELECT u.id, u.tenant_id, u.email, u.password_hash, u.first_name, u.last_name,
                   u.phone, u.mobile, u.title, u.avatar_url, u.timezone, u.locale,
                   u.date_format_string, u.theme_base_mode, u.theme_accent_id, u.role,
                   u.status, u.email_verified_at, u.last_login_at, u.last_login_country,
                   u.login_location_alerts, u.mfa_enabled,
                   u.mfa_secret, u.notification_preferences, u.settings,
                   u.created_at, u.updated_at, u.password_changed_at, u.profile_completed_at,
                   (SELECT own_company_id FROM tenants WHERE id = u.tenant_id) AS own_company_id,
                   EXISTS (
                       SELECT 1 FROM tenant_invitations i
                       WHERE u.email_verified_at IS NOT NULL
                         AND lower(i.email) = lower(btrim(u.email))
                         AND i.status = 'pending'
                         AND i.expires_at > NOW()
                   ) AS has_pending_invite
            FROM users u
            WHERE u.bunyip_user_id = $1 AND u.tenant_id = $2 AND u.deleted_at IS NULL
            "#,
        )
        .bind(bunyip_user_id)
        .bind(tenant_id)
        .fetch_optional(self.db.migrator_pool())
        .await?;

        Ok(row.map(|row| {
            let placement = (row.user.tenant_id, row.user.role.clone());
            BunyipPrincipal {
                placement,
                user: row.user.into(),
                has_pending_invite: row.has_pending_invite,
            }
        }))
    }

    /// MAPPS-348: probe whether a user row exists in the tombstoned state.
    /// The auth middleware runs this on the error path (when the normal
    /// `deleted_at IS NULL` lookup returned nothing) to distinguish
    /// "the user's Bunyip account was deleted" from "no matching row at
    /// all" (a stale JWT for a sub that never mirrored, a tenant mismatch,
    /// etc). Returns true only when the row physically exists AND its
    /// `deleted_at` is set - both a truly-missing row and an active row
    /// return false. Runs unscoped by tenant so it works both for the
    /// bunyip-RS path (which knows only the sub) and the legacy HS256
    /// path.
    pub async fn is_user_tombstoned(&self, user_id: Uuid) -> AppResult<bool> {
        let found: Option<(bool,)> =
            sqlx::query_as("SELECT (deleted_at IS NOT NULL) FROM users WHERE id = $1")
                .bind(user_id)
                // SAFETY (PMS-285 / PMS-692): deliberately tenant-unscoped - the
                // middleware error path knows only the sub, not the tenant, so
                // there is no `app.current_tenant` GUC to set. Runs on the
                // migrator pool; `users` is RLS-covered, so on the app pool this
                // would always read "not tombstoned" (case E) and the MAPPS-348
                // 410 ACCOUNT_DELETED branch would be dead code.
                .fetch_optional(self.db.migrator_pool())
                .await?;
        Ok(found.map(|(is_deleted,)| is_deleted).unwrap_or(false))
    }

    /// PMS-752: stamp `profile_completed_at` for a user who has been through
    /// the SPA's onboarding screen.
    ///
    /// PMS-512 left `upsert_user_from_oidc` as the only writer of this column,
    /// stamping it on a login whose bunyip claims carry both names. A user
    /// whose claims did not carry them landed on the onboarding screen with no
    /// way to leave it: the screen's `PUT /auth/me` cannot set names (bunyip
    /// owns them) and therefore could not complete the profile either.
    ///
    /// `COALESCE` keeps the first timestamp, so this is idempotent: a double
    /// submit records when onboarding was actually finished, not when it was
    /// last re-submitted.
    ///
    /// The optional `first_name` / `last_name` args are the standalone
    /// bootstrap fallback: the onboarding screen collects them for users whose
    /// bunyip claims did not carry names. Names are written ONLY on first
    /// completion (guarded by `WHERE profile_completed_at IS NULL` on the
    /// name UPDATE) so a replay after a subsequent bunyip login refreshed the
    /// row cannot overwrite the authoritative name from the IdP. Bunyip
    /// remains the identity source of truth on the OIDC path (PMS-512); this
    /// path fills the gap only when it is genuinely empty.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    // SPEC-5.83: name UPDATE gated on profile_completed_at IS NULL; timestamp stamp uses COALESCE for idempotency.
    pub async fn mark_profile_completed(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        first_name: Option<&str>,
        last_name: Option<&str>,
    ) -> AppResult<User> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // Names first (under the write-once guard) so the timestamp
        // stamp below decides idempotency, not the name write. The
        // UPDATE's `WHERE profile_completed_at IS NULL` clause is
        // what turns a replay into a no-op even if a different name
        // shows up in the body: an already-onboarded user cannot
        // rewrite their name through this endpoint.
        let first_trim = first_name.map(str::trim).filter(|s| !s.is_empty());
        let last_trim = last_name.map(str::trim).filter(|s| !s.is_empty());
        if first_trim.is_some() || last_trim.is_some() {
            sqlx::query(
                "UPDATE users \
                 SET first_name = COALESCE($1, first_name), \
                     last_name  = COALESCE($2, last_name), \
                     updated_at = NOW() \
                 WHERE id = $3 AND tenant_id = $4 \
                   AND profile_completed_at IS NULL",
            )
            .bind(first_trim)
            .bind(last_trim)
            .bind(user_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE users SET profile_completed_at = COALESCE(profile_completed_at, NOW()), \
                              updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_user_by_id(tenant_id, user_id).await
    }

    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_user_by_id(&self, tenant_id: Uuid, user_id: Uuid) -> AppResult<User> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT id, tenant_id, email, password_hash, first_name, last_name,
                   phone, mobile, title, avatar_url, timezone, locale,
                   date_format_string, theme_base_mode, theme_accent_id, role,
                   status, email_verified_at, last_login_at, last_login_country,
                   login_location_alerts, mfa_enabled,
                   mfa_secret, notification_preferences, settings,
                   created_at, updated_at, password_changed_at, profile_completed_at,
                   (SELECT own_company_id FROM tenants WHERE id = users.tenant_id) AS own_company_id,
                   (SELECT kind FROM tenants WHERE id = users.tenant_id) AS tenant_kind
            FROM users
            -- PMS-591: a tombstoned user (deleted via the Bunyip
            -- account_deleted webhook) reads as NotFound so every
            -- extractor that resolves the current user through this
            -- path fails closed with 401. The tombstoned row itself
            -- stays for FK-owned history (time_entries, audit_log, ...).
            WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL
            "#,
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("User".to_string()))?;

        Ok(row.into())
    }

    /// JIT-mirror an OIDC subject into the local `users` table.
    ///
    /// Called from `AuthMiddleware` on first sight of a bunyip-issued `at+jwt`
    /// whose `sub` doesn't yet match a local row. The local `users.id` is set
    /// to `sub` so subsequent requests resolve via `get_user_by_id` without
    /// another userinfo round-trip. See docs/new-auth/mokosh/03-mokosh-server-rs-cutover.md §3.3.
    ///
    /// BUNYIP-141 (slice C of BUNYIP-103): `given_name` and `family_name`
    /// hints come from the bunyip `/oauth2/userinfo` response when the user
    /// consented to the `profile` scope. Both are optional:
    /// - `Some(non-empty)`: seed the column with the claim value on insert.
    /// - `None` or empty: fall back to `synthetic_name_from_email`.
    ///
    /// PMS-512: bunyip is the identity source of truth, so `first_name` /
    /// `last_name` are a read-only local cache. The `ON CONFLICT DO UPDATE`
    /// branch OVERWRITES both from the hints on every run, not just on
    /// insert; the local columns are no longer editable through the mokosh
    /// API. Both columns are `NOT NULL`, so an absent or empty hint binds
    /// NULL and `COALESCE` leaves the existing value intact rather than
    /// writing an empty string. See [`Self::refresh_names_from_oidc`] for the
    /// already-provisioned-user half of the same refresh.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn upsert_user_from_oidc(
        &self,
        sub: Uuid,
        tenant_id: Uuid,
        email: &str,
        role: UserRole,
        given_name_hint: Option<&str>,
        family_name_hint: Option<&str>,
        // MAPPS-335: stamp `email_verified_at = NOW()` only when the IdP
        // (Bunyip via `/oauth2/userinfo`) actually reports the email
        // verified. Previously this column was unconditionally NOW(),
        // including the placeholder `sub@unresolved.invalid` branch
        // taken when `email_verified=false`. Downstream gates that read
        // `email_verified_at IS NOT NULL` (invite consumption, certain
        // admin paths) were getting a false positive.
        email_verified: bool,
    ) -> AppResult<User> {
        // Use the bunyip claim hints when both are present and non-empty;
        // fall back to the email-derived placeholder otherwise. `users.
        // first_name` / `last_name` are NOT NULL, so an empty hint must
        // never reach the INSERT - the synthetic helper always returns
        // non-empty strings (its tests pin that contract).
        let first_hint = given_name_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let last_hint = family_name_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // MAPPS-329: when both hints came in non-empty, the user already
        // entered their first + last name in Bunyip (BUNYIP-206 forces it
        // pre-signup), so the mokosh `/onboarding/profile` page would just
        // re-collect the same data. Stamp `profile_completed_at` on first
        // INSERT so the AuthGuard never bounces the user there. Hints
        // missing -> seed_name falls back to the email-derived placeholder
        // AND `profile_completed_at` stays NULL so the existing onboarding
        // page kicks in as the fallback.
        let names_complete = first_hint.is_some() && last_hint.is_some();
        let (default_first, default_last) = synthetic_name_from_email(email);
        let seed_first = first_hint.clone().unwrap_or(default_first);
        let seed_last = last_hint.clone().unwrap_or(default_last);
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // `COALESCE` on UPDATE keeps a pre-existing `profile_completed_at`
        // intact (legacy user who already completed mokosh-side onboarding
        // pre-MAPPS-329 - the timestamp stands). On INSERT, when
        // `names_complete`, the `$7` arg is `Some(NOW())`-equivalent (we
        // bind a fresh `Utc::now()`); otherwise `None` so the column stays
        // NULL and the SPA's fallback onboarding page gates.
        let profile_completed_at = if names_complete {
            Some(chrono::Utc::now())
        } else {
            None
        };
        // MAPPS-335: bind `email_verified_at` to the actual outcome
        // reported by the IdP. The placeholder `sub@unresolved.invalid`
        // branch passes `email_verified=false` and lands with a NULL
        // column so downstream gates (invite consumption, admin paths)
        // get the truthful answer.
        let email_verified_at = if email_verified {
            Some(chrono::Utc::now())
        } else {
            None
        };
        sqlx::query(
            r#"
            INSERT INTO users (
                id, tenant_id, email, role, status, email_verified_at, timezone,
                first_name, last_name, profile_completed_at
            )
            VALUES ($1, $2, $3, $4, 'active', $8, 'UTC', $5, $6, $7)
            ON CONFLICT (id) DO UPDATE SET
                -- PMS-1236: a failed userinfo read (or one that comes back
                -- unverified) has already been forced to the
                -- `{sub}@unresolved.invalid` placeholder above, and that
                -- placeholder must never overwrite a real address already on
                -- the row. Only a verified email from the IdP is trusted to
                -- replace what is there.
                email = CASE WHEN $11 THEN EXCLUDED.email ELSE users.email END,
                -- PMS-512: bunyip owns the names; refresh them on every run.
                -- $9 / $10 are the raw hints (NULL when absent or empty), so
                -- COALESCE keeps the existing NOT NULL value rather than
                -- overwriting it with the synthetic EXCLUDED placeholder.
                first_name = COALESCE($9, users.first_name),
                last_name = COALESCE($10, users.last_name),
                email_verified_at = COALESCE(
                    users.email_verified_at,
                    EXCLUDED.email_verified_at
                ),
                profile_completed_at = COALESCE(
                    users.profile_completed_at,
                    EXCLUDED.profile_completed_at
                ),
                updated_at = NOW()
            WHERE users.tenant_id = EXCLUDED.tenant_id
            "#,
        )
        .bind(sub)
        .bind(tenant_id)
        .bind(email)
        .bind(role.as_str())
        .bind(&seed_first)
        .bind(&seed_last)
        .bind(profile_completed_at)
        .bind(email_verified_at)
        .bind(&first_hint)
        .bind(&last_hint)
        .bind(email_verified)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_user_by_id(tenant_id, sub).await
    }

    /// BUNYIP-674 option B: JIT-provision a GRANTEE placement row in a
    /// tenant the caller does not own. Unlike
    /// [`Self::upsert_user_from_oidc`] this does not use `sub` as
    /// `users.id` (which would collide with the grantee's own tenant
    /// row on the primary key) - it mints a fresh `users.id` and
    /// records the bunyip sub in `users.bunyip_user_id`. The unique
    /// index migration 226 added on (bunyip_user_id, tenant_id) is
    /// the idempotency guard: a duplicate call for the same
    /// (sub, tenant) upserts through it, un-tombstoning
    /// `deleted_at` and refreshing role / names in the process (the
    /// same shape the receiver uses on a re-grant after a revoke).
    ///
    /// The grantee's `role` is what the grant carries; there is no
    /// PMS-447 admin floor here (that floor exists so an owner is at
    /// least admin of their own tenant, and a grantee is not the
    /// owner). Every write goes through the migrator pool because
    /// this row is being CREATED in a tenant the caller has no other
    /// placement in, so there is no `app.current_tenant` GUC that
    /// would already be set for the request.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn place_grantee_user(
        &self,
        bunyip_user_id: Uuid,
        tenant_id: Uuid,
        role: UserRole,
        email: &str,
        given_name_hint: Option<&str>,
        family_name_hint: Option<&str>,
        email_verified: bool,
    ) -> AppResult<User> {
        let first_hint = given_name_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let last_hint = family_name_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let (default_first, default_last) = synthetic_name_from_email(email);
        let seed_first = first_hint.clone().unwrap_or(default_first);
        let seed_last = last_hint.clone().unwrap_or(default_last);
        let email_verified_at = if email_verified {
            Some(chrono::Utc::now())
        } else {
            None
        };
        // Fresh row id so the grantee's placement is distinct from
        // their own-tenant placement (which uses `id = sub`). A
        // brand-new placement mints this id; the ON CONFLICT branch
        // keeps the existing id so referential integrity elsewhere
        // (user_sessions, audit_log, ticket assignments, ...) is
        // preserved across a revoke/re-grant cycle.
        let fresh_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO users (
                id, tenant_id, bunyip_user_id, email, role, status,
                email_verified_at, timezone, first_name, last_name
            )
            VALUES ($1, $2, $3, $4, $5, 'active', $6, 'UTC', $7, $8)
            ON CONFLICT (bunyip_user_id, tenant_id)
                WHERE bunyip_user_id IS NOT NULL
            DO UPDATE SET
                -- A re-grant after a revoke reopens the row: clear the
                -- tombstone, refresh role from the new grant, and re-stamp
                -- the address from what userinfo now reports (which the
                -- caller of this method has already resolved to the same
                -- verified value the owner path uses). Names stay COALESCE-
                -- guarded so an empty hint cannot overwrite a real one.
                deleted_at = NULL,
                role = EXCLUDED.role,
                status = 'active',
                email = EXCLUDED.email,
                first_name = COALESCE($9, users.first_name),
                last_name = COALESCE($10, users.last_name),
                email_verified_at = COALESCE(
                    users.email_verified_at,
                    EXCLUDED.email_verified_at
                ),
                updated_at = NOW()
            "#,
        )
        .bind(fresh_id)
        .bind(tenant_id)
        .bind(bunyip_user_id)
        .bind(email)
        .bind(role.as_str())
        .bind(email_verified_at)
        .bind(&seed_first)
        .bind(&seed_last)
        .bind(&first_hint)
        .bind(&last_hint)
        .execute(self.db.migrator_pool())
        .await?;

        // Read the row back by the unique axis rather than by the id
        // we bound (the ON CONFLICT branch keeps the existing id, not
        // `fresh_id`).
        let row: BunyipPrincipalRow = sqlx::query_as(
            r#"
            SELECT u.id, u.tenant_id, u.email, u.password_hash, u.first_name, u.last_name,
                   u.phone, u.mobile, u.title, u.avatar_url, u.timezone, u.locale,
                   u.date_format_string, u.theme_base_mode, u.theme_accent_id, u.role,
                   u.status, u.email_verified_at, u.last_login_at, u.last_login_country,
                   u.login_location_alerts, u.mfa_enabled,
                   u.mfa_secret, u.notification_preferences, u.settings,
                   u.created_at, u.updated_at, u.password_changed_at, u.profile_completed_at,
                   (SELECT own_company_id FROM tenants WHERE id = u.tenant_id) AS own_company_id,
                   FALSE AS has_pending_invite
            FROM users u
            WHERE u.bunyip_user_id = $1 AND u.tenant_id = $2 AND u.deleted_at IS NULL
            "#,
        )
        .bind(bunyip_user_id)
        .bind(tenant_id)
        .fetch_one(self.db.migrator_pool())
        .await?;
        Ok(row.user.into())
    }

    /// BUNYIP-674 option B: tombstone a grantee's placement row when
    /// Bunyip revokes the grant. Soft-deletes via `deleted_at` (the
    /// same tombstone shape the owner path uses on account deletion)
    /// so all the FKs on `users.id` stay valid; the placement becomes
    /// invisible to `find_bunyip_principal_in_tenant` on its next
    /// read. Idempotent: a second revoke leaves the timestamp on the
    /// first one.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn tombstone_grantee_placement(
        &self,
        bunyip_user_id: Uuid,
        tenant_id: Uuid,
    ) -> AppResult<()> {
        sqlx::query(
            "UPDATE users SET deleted_at = COALESCE(deleted_at, NOW()), updated_at = NOW() \
             WHERE bunyip_user_id = $1 AND tenant_id = $2",
        )
        .bind(bunyip_user_id)
        .bind(tenant_id)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(())
    }

    /// PMS-635: replace the JIT placeholder address with the real one once the
    /// IdP reports the email verified. [`Self::upsert_user_from_oidc`] runs on
    /// first sight only, so a user provisioned before verifying kept
    /// `{sub}@unresolved.invalid` forever: every mokosh-side email to them was
    /// addressed to a reserved, non-routable domain and bounced, and every
    /// `email_verified_at IS NOT NULL` gate (invite consumption) stayed shut.
    ///
    /// The `WHERE` clause re-checks the placeholder domain so a concurrent
    /// request can never overwrite a real address, which also makes the repair
    /// idempotent (the second run matches no row and just re-reads).
    /// `email_verified_at` is stamped in the same statement because the caller
    /// only reaches here on a verified address.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn repair_placeholder_email(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        email: &str,
    ) -> AppResult<User> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            r#"
            UPDATE users
            SET email = $3,
                email_verified_at = COALESCE(email_verified_at, NOW()),
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
              AND split_part(email, '@', 2) = $4
            "#,
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(email)
        .bind(UNRESOLVED_EMAIL_DOMAIN)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_user_by_id(tenant_id, user_id).await
    }

    /// PMS-512: refresh the read-only `first_name` / `last_name` cache from
    /// bunyip's `given_name` / `family_name` claims for a user who already
    /// has a local row (so [`Self::upsert_user_from_oidc`] never runs again).
    ///
    /// Both columns are `NOT NULL`: a hint that is `None` (or empty after
    /// trimming) binds NULL and `COALESCE` leaves the stored value alone, so
    /// a user whose bunyip profile has no name keeps their seeded synthetic
    /// one. Callers skip this entirely when neither hint differs from the
    /// cached value; the bunyip path runs per request, not per login.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn refresh_names_from_oidc(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        given_name_hint: Option<&str>,
        family_name_hint: Option<&str>,
    ) -> AppResult<User> {
        let first_hint = given_name_hint.map(str::trim).filter(|s| !s.is_empty());
        let last_hint = family_name_hint.map(str::trim).filter(|s| !s.is_empty());
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            r#"
            UPDATE users
            SET first_name = COALESCE($3, first_name),
                last_name = COALESCE($4, last_name),
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
            "#,
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(first_hint)
        .bind(last_hint)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_user_by_id(tenant_id, user_id).await
    }

    /// Lazy backfill (PMS-243): re-home a user row from `from_tenant` to
    /// `to_tenant`, but ONLY if it is currently in `from_tenant`. Used by the
    /// bunyip path to migrate users who were JIT-mirrored into the shared
    /// default tenant before per-org tenants existed (PMS-240): on the first
    /// login whose token resolves to a real org tenant, the user's row moves
    /// there. Scoped to `from_tenant` so a user already correctly placed in
    /// another tenant is never moved, and idempotent (a no-op once moved).
    ///
    /// Only the `users` row moves. Data created while many orgs shared the
    /// default tenant is co-mingled and cannot be auto-attributed to one org,
    /// so it stays put for separate triage (see PMS-243). Returns whether a row
    /// was actually moved.
    pub async fn rehome_user_between_tenants(
        &self,
        user_id: Uuid,
        from_tenant: Uuid,
        to_tenant: Uuid,
    ) -> AppResult<bool> {
        if from_tenant == to_tenant {
            return Ok(false);
        }
        // SAFETY (PMS-285): this moves a `users` row BETWEEN tenants
        // (`from_tenant` -> `to_tenant`), which by definition no single
        // `app.current_tenant` GUC can satisfy under WITH CHECK. It runs only on
        // the pre-session bunyip placement/backfill path (PMS-243/245), so it
        // uses the privileged migrator pool. The `id` + `from_tenant` predicate
        // makes it idempotent and confines it to the one row being rehomed.
        let res = sqlx::query(
            "UPDATE users SET tenant_id = $1, updated_at = NOW() WHERE id = $2 AND tenant_id = $3",
        )
        .bind(to_tenant)
        .bind(user_id)
        .bind(from_tenant)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Find a user by `(tenant_id, email)`. PMS-138 closeout of
    /// PMS-4 AC6's residual cross-cutting #8 leak: the previous
    /// shape keyed on email alone and used `ORDER BY created_at
    /// ASC LIMIT 1` as a deterministic-but-wrong tiebreaker for
    /// multi-tenant deployments. Now the lookup binds both
    /// columns; the `users.UNIQUE(tenant_id, email)` constraint
    /// guarantees at most one row.
    async fn find_user_by_email_for_tenant(&self, tenant_id: Uuid, email: &str) -> AppResult<User> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row = sqlx::query_as::<_, UserRow>(
            r#"
            SELECT id, tenant_id, email, password_hash, first_name, last_name,
                   phone, mobile, title, avatar_url, timezone, locale,
                   date_format_string, theme_base_mode, theme_accent_id, role,
                   status, email_verified_at, last_login_at, last_login_country,
                   login_location_alerts, mfa_enabled,
                   mfa_secret, notification_preferences, settings,
                   created_at, updated_at, profile_completed_at,
                   (SELECT own_company_id FROM tenants WHERE id = users.tenant_id) AS own_company_id,
                   (SELECT kind FROM tenants WHERE id = users.tenant_id) AS tenant_kind
            FROM users
            WHERE tenant_id = $1 AND email = $2
            "#,
        )
        .bind(tenant_id)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::Unauthorized)?;

        Ok(row.into())
    }

    /// PMS-502: read the per-account second-factor lockout window for
    /// `user_id`. Tenant-scoped (`begin_with_tenant`) like every other `users`
    /// access on the login path so RLS is satisfied.
    // SPEC-5.46: reads mfa_locked_until under begin_with_tenant.
    async fn mfa_locked_until(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> AppResult<Option<chrono::DateTime<Utc>>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: (Option<chrono::DateTime<Utc>>,) =
            sqlx::query_as("SELECT mfa_locked_until FROM users WHERE id = $1 AND tenant_id = $2")
                .bind(user_id)
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(row.0)
    }

    /// PMS-502: record one more failed (or replayed) second-factor code for
    /// `user_id` and (re)arm the exponential-backoff lockout once the
    /// failures cross the threshold (see [`mfa_lockout_until`]).
    ///
    /// PMS-693: the increment is relative (`mfa_failed_attempts + 1`) and the
    /// new lock window is derived from the post-increment value inside the
    /// same statement, so a burst of concurrent wrong codes counts every one
    /// of them. Taking no `prior_count` makes the stale-read defect
    /// unrepresentable.
    // SPEC-5.46: relative increment + COALESCE(new window, existing) derived inside UPDATE (never from stale read).
    async fn register_failed_mfa(&self, tenant_id: Uuid, user_id: Uuid) -> AppResult<()> {
        // A NULL window (still under the threshold) leaves any existing
        // lockout in place rather than clearing it.
        let sql = format!(
            "UPDATE users \
             SET mfa_failed_attempts = mfa_failed_attempts + 1, \
                 mfa_locked_until = COALESCE( \
                     NOW() + make_interval(secs => {secs}), mfa_locked_until), \
                 updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
            secs = mfa_lock_seconds_sql("mfa_failed_attempts + 1"),
        );
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(&sql)
            .bind(user_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// PMS-502: an accepted TOTP code advances the anti-replay watermark to
    /// its step and clears the failed-attempt counter + lockout so a later
    /// legitimate login is never penalised.
    ///
    /// PMS-693: the watermark comparison lives in the `WHERE` clause, so the
    /// advance is a compare-and-set. Returns `false` when no row moved, which
    /// means the step was already spent (a replay, possibly by a concurrent
    /// request that won the race); the caller must then fail closed.
    // SPEC-5.47: CAS UPDATE where last_used_step IS NULL OR < used_step; 0 rows = replay (caller fails closed).
    async fn record_mfa_success(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        used_step: i64,
    ) -> AppResult<bool> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let result = sqlx::query(
            "UPDATE users \
             SET mfa_last_used_step = $1, mfa_failed_attempts = 0, \
                 mfa_locked_until = NULL, updated_at = NOW() \
             WHERE id = $2 AND tenant_id = $3 \
               AND (mfa_last_used_step IS NULL OR mfa_last_used_step < $1)",
        )
        .bind(used_step)
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// PMS-694: clear the failed-attempt counter and lockout after a second
    /// factor that is not a TOTP step (an accepted recovery code), leaving
    /// `mfa_last_used_step` untouched so the anti-replay watermark cannot be
    /// dragged forward by a non-TOTP credential.
    // SPEC-5.48: zeros attempts + lockout without advancing mfa_last_used_step (recovery code != TOTP step).
    async fn clear_mfa_lockout(&self, tenant_id: Uuid, user_id: Uuid) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE users \
             SET mfa_failed_attempts = 0, mfa_locked_until = NULL, updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// PMS-138 backward-compat fallback: when the caller does not
    /// supply a tenant hint, resolve to the default tenant
    /// `Uuid::from_u128(1)`. This matches `OIDC_DEFAULT_TENANT_ID` in
    /// `auth::middleware` (`default_bunyip_tenant_id`), so behaviour
    /// converges across the legacy login path and the Bunyip-issued
    /// at+jwt path. Keep the literal value in lockstep with that site
    /// if it ever changes. PMS-262: the `single-tenant` feature's
    /// `db::tenant::default_tenant_id()` that this used to mirror has
    /// been removed; the default tenant is now infra-only.
    fn resolve_tenant_for_login(hint: Option<Uuid>) -> Uuid {
        hint.unwrap_or_else(|| Uuid::from_u128(1))
    }

    /// MAPPS-396: resolve a tenant slug (e.g. `acme`) to its `tenant_id`
    /// for the standalone login form. Only `status = 'active'` rows
    /// match so a suspended tenant reads as "not a tenant" from the
    /// login endpoint's point of view, matching the fail-closed posture
    /// the portal side already uses for its host-to-tenant mapping
    /// (`src/modules/portal/host_tenant.rs`). Runs on the migrator pool
    /// because the request is pre-auth (no session GUC to set).
    ///
    /// Returns `AppError::Unauthorized` on an unknown or suspended
    /// slug so the response is indistinguishable from a wrong password
    /// (same status the downstream password-verify path returns), so
    /// the endpoint cannot be walked to enumerate tenant slugs.
    /// BUNYIP-674 option B: resolve a tenant slug the way the grant
    /// path needs, returning `Ok(None)` when the slug is unknown
    /// rather than 401. The grant claim came off a verified at+jwt,
    /// so an unknown slug is not a bad login attempt to obscure - it
    /// is an inconsistency between what Bunyip minted and what Mokosh
    /// mirrors, and the caller logs and refuses at 403 instead of
    /// pretending it was a wrong password.
    pub async fn resolve_tenant_slug_opt(&self, slug: &str) -> AppResult<Option<Uuid>> {
        let row: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM tenants WHERE slug = $1")
            .bind(slug)
            .fetch_optional(self.db.migrator_pool())
            .await?;
        Ok(row.map(|(id,)| id))
    }

    async fn resolve_tenant_slug(&self, slug: &str) -> AppResult<Uuid> {
        // Deliberately does NOT filter on `status = 'active'`: a filtered lookup
        // collapses a suspended tenant into "unknown slug" and returns 401, which
        // the SPA then reads as a session-expired prompt and asks the user to
        // sign in again (into a tenant they cannot access). Return the id
        // regardless of status; `ensure_tenant_active` runs downstream and turns
        // the non-active case into a 403 with the "This organization is not
        // active" copy the SPA renders instead of the sign-in prompt.
        let row: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM tenants WHERE slug = $1")
            .bind(slug)
            .fetch_optional(self.db.migrator_pool())
            .await?;
        row.map(|(id,)| id).ok_or(AppError::Unauthorized)
    }

    /// Validate token and return claims.
    ///
    /// MAPPS-334: explicit `Validation::new(Algorithm::HS256)` instead of
    /// `Validation::default()`. The default already defaults to HS256, but
    /// pinning the algorithm explicitly makes the protocol contract
    /// readable + greppable and stops a future jsonwebtoken bump from
    /// silently changing the default. `validate_exp` stays on; iss / aud
    /// pinning is intentionally deferred to a follow-up ticket: enabling
    /// it today would 401 every legacy access + refresh token in flight
    /// (they were minted without iss / aud claims), forcing a re-login
    /// storm. The mint side now emits iss / aud / nbf so the strict flip
    /// becomes a no-op after a rolling refresh-TTL window has rotated
    /// every live token.
    // SPEC-5.66: explicit HS256; validate_exp=true; validate_aud=false (deferred); 30s leeway.
    pub fn decode_token(&self, token: &str) -> AppResult<JwtClaims> {
        let decoding_key = DecodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|_| AppError::internal("jwt decoding key: empty secret"))?;
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        // MAPPS-334: iss / aud pinning is deferred to the follow-up
        // ticket; the mint side now stamps both, but flipping strict
        // validation today would 401 every in-flight legacy token.
        // `Validation::new` defaults `validate_aud = true` with no
        // allowed-aud set, which would reject the newly-minted tokens
        // outright with `InvalidAudience`. Disable it explicitly until
        // the follow-up ticket pins the expected values.
        validation.validate_aud = false;
        // Modest clock-skew tolerance, matching the Bunyip RS verifier
        // at `src/modules/auth/oidc_rs.rs`. 30s is a defensible default.
        validation.leeway = 30;

        let token_data = decode::<JwtClaims>(token, &decoding_key, &validation)?;

        Ok(token_data.claims)
    }

    /// Create a new session
    // SPEC-5.64: fresh UUID; sha256_hex of generate_token(32); expires_at = NOW()+30d (remember) else +7d.
    async fn create_session(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
        remember_me: bool,
    ) -> AppResult<Uuid> {
        let session_id = Uuid::new_v4();
        // The `user_sessions.token_hash` column must never hold a plaintext
        // secret. Generate a random token and store only its SHA-256 hex
        // digest. (The session is keyed and validated by `id` + `tenant_id`;
        // this column is a defence-in-depth opaque handle, not a credential
        // returned to the client.)
        let token_hash = sha256_hex(&generate_token(32));
        let expires_at = if remember_me {
            Utc::now() + Duration::days(30)
        } else {
            Utc::now() + Duration::days(7)
        };

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            r#"
            INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, ip_address, user_agent, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(user_id)
        .bind(&token_hash)
        .bind(&ip_address)
        .bind(&user_agent)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(session_id)
    }

    /// Get session by ID, scoped to a tenant. PMS-4 AC6.
    async fn get_session(&self, tenant_id: Uuid, session_id: Uuid) -> AppResult<Option<Uuid>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let result: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM user_sessions \
             WHERE id = $1 AND tenant_id = $2 AND expires_at > NOW()",
        )
        .bind(session_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        Ok(result)
    }

    /// Update session last activity. PMS-4 AC6.
    async fn update_session_activity(&self, tenant_id: Uuid, session_id: Uuid) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE user_sessions SET last_activity_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(session_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(())
    }

    /// Update user's last login timestamp. PMS-4 AC6.
    ///
    /// MAPPS-500 (MAPPS-496 stage 2b) made `identities` the source of truth
    /// and wrote it there, leaving the MAPPS-498 back-mirror to carry the
    /// timestamp onto the `users` rows. PMS-1120 retired that mirror, so this
    /// writes the `users` row and the FORWARD mirror carries it to the
    /// identity. One statement, and the lock order every other writer of this
    /// plane takes.
    ///
    /// The reach is unchanged, and the old comment overstated it. This runs on
    /// the tenant-GUC connection and the back-mirror's `UPDATE users` carried
    /// no `SECURITY DEFINER`, so RLS filtered it to the caller's tenant: the
    /// promised fan-out to "every users row this identity backs across all
    /// tenants" never happened. PMS-1223 found the same gap in
    /// `write_mfa_enabled` and fixed it by writing both planes on the migrator
    /// pool. It is not fixed here because it is not a gap: which tenant a
    /// person last signed into is a per-seat fact, and the identity's own
    /// `last_login_at` is what answers "when did this human last sign in
    /// anywhere".
    ///
    /// A `user_id` that does not belong to `tenant_id` matches no row and the
    /// write is silently a no-op, which is the pre-MAPPS-500 shape.
    async fn update_last_login(&self, tenant_id: Uuid, user_id: Uuid) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE users SET last_login_at = NOW(), updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(())
    }

    /// Reconcile a user's role (PMS-172). The Bunyip RS auth path calls this
    /// to keep the local `users.role` in sync with the role derived from the
    /// Bunyip `bunyip_role` claim. Deliberately a plain UPDATE with no audit
    /// row: this is a system reconciliation on login, not an operator action,
    /// and the caller only invokes it when the role actually changed.
    pub async fn set_user_role(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        role: UserRole,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "UPDATE users SET role = $1, updated_at = NOW() WHERE id = $2 AND tenant_id = $3",
        )
        .bind(role.as_str())
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(())
    }

    /// Generate access and refresh tokens
    // SPEC-5.65: iat=nbf=now; access exp +1h; refresh exp +7d; iss/aud/typ stamped; sid threaded; mid via repo; HS256.
    async fn generate_tokens(
        &self,
        user: &User,
        session_id: Uuid,
    ) -> AppResult<(String, String, chrono::DateTime<Utc>)> {
        let now = Utc::now();
        let access_expires = now + self.access_token_ttl;
        let refresh_expires = now + self.refresh_token_ttl;

        // MAPPS-334: every freshly minted token now carries iss / aud / nbf
        // so a future strict-validation flip is a no-op once the rolling
        // refresh-TTL window has rotated every live legacy token.
        let iss = MOKOSH_JWT_ISSUER.to_string();
        let aud = MOKOSH_JWT_AUDIENCE.to_string();

        // MAPPS-491 (phase 2): mint carries the active `tenant_memberships.id`.
        // `None` is tolerated (bootstrap paths may run before the identity
        // plane is populated); verify falls back to a repo lookup so a
        // missing `mid` never fails a request.
        let mid = crate::db::identity::MembershipRepo::find_id_by_email_and_tenant(
            self.db.migrator_pool(),
            &user.email,
            user.tenant_id,
        )
        .await
        .ok()
        .flatten();

        let access_claims = JwtClaims {
            sub: user.id,
            tid: user.tenant_id,
            email: user.email.clone(),
            role: user.role,
            iat: now.timestamp(),
            nbf: now.timestamp(),
            exp: access_expires.timestamp(),
            iss: iss.clone(),
            aud: aud.clone(),
            typ: "access".to_string(),
            sid: session_id,
            mid,
        };

        let refresh_claims = JwtClaims {
            sub: user.id,
            tid: user.tenant_id,
            email: user.email.clone(),
            role: user.role,
            iat: now.timestamp(),
            nbf: now.timestamp(),
            exp: refresh_expires.timestamp(),
            iss,
            aud,
            typ: "refresh".to_string(),
            sid: session_id,
            mid,
        };

        let encoding_key = EncodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|e| AppError::internal(format!("jwt encoding key: {e}")))?;

        let access_token = encode(&Header::default(), &access_claims, &encoding_key)?;
        let refresh_token = encode(&Header::default(), &refresh_claims, &encoding_key)?;

        Ok((access_token, refresh_token, access_expires))
    }

    // ========================================================================
    // MAPPS-492 (MAPPS-474 phase 3): identity-first login primitives.
    // ========================================================================

    /// Mint a short-lived (5 min) identity token used to bridge the login
    /// picker step. `typ="identity"` so `auth_middleware` (which only
    /// accepts `typ="access"`) never treats it as a general-purpose
    /// bearer. Carries `sub=identity_id` and `email` only; `tid` is
    /// `Uuid::nil()` (no tenant is scoped yet); `role`/`sid`/`mid`
    /// are placeholders.
    // SPEC-5.97: 5-min token; typ="identity"; tid/sid=Uuid::nil(); mid=None; placeholder role.
    pub fn mint_identity_token(&self, identity_id: Uuid, email: &str) -> AppResult<String> {
        let now = Utc::now();
        let claims = JwtClaims {
            sub: identity_id,
            tid: Uuid::nil(),
            email: email.to_string(),
            role: UserRole::Technician,
            iat: now.timestamp(),
            nbf: now.timestamp(),
            exp: (now + Duration::minutes(5)).timestamp(),
            iss: MOKOSH_JWT_ISSUER.to_string(),
            aud: MOKOSH_JWT_AUDIENCE.to_string(),
            typ: "identity".to_string(),
            sid: Uuid::nil(),
            mid: None,
        };
        let encoding_key = EncodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|e| AppError::internal(format!("jwt encoding key: {e}")))?;
        Ok(encode(&Header::default(), &claims, &encoding_key)?)
    }

    /// Verify an identity token and return `(identity_id, email)`.
    /// Enforces `typ == "identity"` and standard exp validation. Wrong
    /// type or expired -> `AppError::Unauthorized`. Mirrors the
    /// `decode_token` validation shape: audience pinning is deferred
    /// (MAPPS-334 follow-up), 30s leeway matches the bunyip RS verifier.
    // SPEC-5.97: any decode error or typ != "identity" returns Unauthorized.
    pub fn decode_identity_token(&self, token: &str) -> AppResult<(Uuid, String)> {
        let decoding_key = DecodingKey::from_secret(self.jwt_secret.as_bytes())
            .map_err(|_| AppError::internal("jwt decoding key: empty secret"))?;
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.validate_aud = false;
        validation.leeway = 30;
        let claims = decode::<JwtClaims>(token, &decoding_key, &validation)
            .map_err(|_| AppError::Unauthorized)?
            .claims;
        if claims.typ != "identity" {
            return Err(AppError::Unauthorized);
        }
        Ok((claims.sub, claims.email))
    }

    /// Identity-first login (MAPPS-492 phase 3). Called when the login
    /// request has no tenant hint. Verifies (email, password) against
    /// `identities`, runs the identity-level MFA gate, enumerates active
    /// memberships, and branches:
    ///
    /// - 1 membership: mints a full session for that tenant and returns
    ///   a scoped `LoginResponse` (single membership auto-scope).
    /// - N > 1: returns a `needs_selection` response with the
    ///   `identity_token` + membership list. Client re-POSTs to
    ///   `/auth/select-tenant` to finish.
    /// - 0: returns a `needs_setup` response with the `identity_token`.
    ///   Phase 4 wires the "create your organization" flow that
    ///   redeems it.
    ///
    /// Login-approval (PMS-658) is intentionally NOT applied on this
    /// branch in phase 3; the follow-up plan tracks integration. The
    /// tenant-hint `login()` path keeps its existing approval gate.
    // SPEC-5.94 SPEC-5.95 SPEC-5.96: IdentityRepo::find_by_email on migrator pool; verify per-tenant or against identity hash when empty; MFA on identity; branch on 0/1/N memberships.
    pub async fn authenticate_identity_first(
        &self,
        request: &LoginRequest,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AppResult<LoginResponse> {
        // 1. Resolve identity by email. Unauthorized rather than 404 so
        //    email enumeration is no easier than the tenant-hint path.
        let pool = self.db.migrator_pool();
        let identity = crate::db::identity::IdentityRepo::find_by_email(pool, &request.email)
            .await
            .map_err(|_| AppError::Unauthorized)?
            .ok_or(AppError::Unauthorized)?;

        // 2. MAPPS-551: password is authoritative per-tenant on
        //    `users`, not on identities. Verify the supplied password
        //    against each active membership's users row and collect
        //    the memberships that verified. Empty match set ->
        //    Unauthorized (same 401 an unknown identity yields, so
        //    timing does not leak "identity exists but password wrong"
        //    vs "identity does not exist").
        //
        //    Pre-551 this branch verified against
        //    `identities.password_hash`; that value is no longer
        //    authoritative post-135 (the mirror no longer writes it
        //    on UPDATE, so it stales the moment any per-tenant
        //    password changes). Walking memberships is O(N) verifies;
        //    Argon2 is ~50ms so a caller with 5 memberships pays
        //    ~250ms on identity-first login. Acceptable - the caller
        //    typed a password and expects to wait, and MAPPS-549
        //    auto-picks so the picker case is rare.
        let all_memberships =
            crate::db::identity::MembershipRepo::list_views_for_identity(pool, identity.id, None)
                .await
                .map_err(|_| AppError::Unauthorized)?;
        let mut matched_memberships = Vec::with_capacity(all_memberships.len());
        let mut any_verified_user: Option<User> = None;
        if all_memberships.is_empty() {
            // MAPPS-551: orphan identity (no memberships) is the
            // needs_setup case. Post-551 the identity's
            // password_hash is not authoritative for
            // per-membership login, but it IS authoritative for
            // this specific "no memberships yet" state - the
            // MAPPS-498 INSERT branch of the mirror seeded it from
            // the first users row, and until a membership exists
            // there is no per-tenant users row to verify against.
            // Preserves the MAPPS-492 phase-3 self-serve flow
            // (identity signs up, verifies password, lands on
            // /create-org to mint their first tenant).
            let identity_hash = identity
                .password_hash
                .as_deref()
                .ok_or(AppError::Unauthorized)?;
            if !verify_password(&request.password, identity_hash).await? {
                return Err(AppError::Unauthorized);
            }
        } else {
            for m in &all_memberships {
                let user = match self
                    .find_user_by_email_for_tenant(m.tenant_id, &identity.email)
                    .await
                {
                    Ok(u) => u,
                    Err(_) => continue,
                };
                let Some(hash) = user.password_hash.as_deref() else {
                    continue;
                };
                match verify_password(&request.password, hash).await {
                    Ok(true) => {
                        matched_memberships.push(m.clone());
                        if any_verified_user.is_none() {
                            any_verified_user = Some(user);
                        }
                    }
                    Ok(false) => continue,
                    // PMS-1577: a verification error (corrupt stored hash)
                    // is not the same answer as a genuine wrong password,
                    // so it is logged distinctly before moving on to the
                    // next membership.
                    Err(e) => {
                        tracing::warn!(
                            user_id = %user.id,
                            tenant_id = %m.tenant_id,
                            error = %e,
                            "password verification failed; treating as not matched",
                        );
                        continue;
                    }
                }
            }
            if matched_memberships.is_empty() {
                return Err(AppError::Unauthorized);
            }
        }

        // 3. MFA at the identity level. Mirrors the tenant-hint branch's
        //    contract: no code -> `mfa_required` shape (empty tokens,
        //    user=None). Verification uses the identity's mfa_secret,
        //    which PMS-1055 keeps in step with users.mfa_secret from
        //    the application (enrolment, legacy upgrade and disable all
        //    write both planes) rather than from the mirror trigger.
        if identity.mfa_enabled {
            let code = request
                .mfa_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match code {
                None => {
                    return Ok(LoginResponse {
                        access_token: String::new(),
                        refresh_token: String::new(),
                        expires_at: Utc::now(),
                        user: None,
                        mfa_required: true,
                        approval_required: false,
                        needs_selection: false,
                        needs_setup: false,
                        identity_token: None,
                        memberships: None,
                    });
                }
                Some(code) => {
                    // Same base32-decode + +/-1 step tolerance the
                    // tenant-hint path uses (see MFA branch above).
                    // MAPPS-497 item 4 (PMS-502 identity extension):
                    // burn the accepted step on the identity plane so
                    // a captured code cannot be replayed against this
                    // path within its ~60s window. Compare-and-set on
                    // `identities.mfa_last_totp_step`; 0 rows
                    // affected == replay.
                    let stored = identity.mfa_secret.as_deref().ok_or_else(|| {
                        AppError::Internal("MFA enabled without secret".to_string())
                    })?;
                    // PMS-1055: `identities.mfa_secret` holds the SAME
                    // AES-256-GCM ciphertext `users.mfa_secret` has
                    // held since PMS-871 - one representation, both
                    // planes - so it is classified and decrypted the
                    // way the tenant-hint branch does it. Handing the
                    // raw column to `base32_decode` was a hard 500
                    // ("Internal error: stored MFA secret is corrupt")
                    // for every user enrolled after PMS-871, because
                    // base64 routinely carries `0`, `1`, `8`, `9`, `+`
                    // and `/` and the base32 alphabet is `A-Z2-7`.
                    let stored = mfa_secret::open(stored, &self.encryption_key)?;
                    let secret =
                        crate::utils::totp::base32_decode(stored.secret_b32()).map_err(|_| {
                            AppError::Internal("stored MFA secret is corrupt".to_string())
                        })?;
                    let step = match crate::utils::totp::verify(&secret, code, Utc::now(), 1) {
                        Some(step) => step,
                        None => return Err(AppError::Unauthorized),
                    };
                    let advanced = crate::db::identity::IdentityRepo::record_identity_mfa_success(
                        pool,
                        identity.id,
                        step,
                    )
                    .await
                    .map_err(|_| AppError::Unauthorized)?;
                    if !advanced {
                        // Replay of an already-spent step. Fail closed;
                        // the caller sees the same 401 a wrong code
                        // yields, so timing does not leak "replay vs
                        // wrong code" to an attacker.
                        return Err(AppError::Unauthorized);
                    }
                    // PMS-871's in-place upgrade, on this plane: the code
                    // verified against a pre-encryption row and was not a
                    // replay, so seal it now. Gated on both so a guess cannot
                    // drive the write.
                    if stored.needs_upgrade() {
                        self.upgrade_legacy_mfa_secret(&identity.email, stored.secret_b32())
                            .await?;
                    }
                }
            }
        }

        // 4. MAPPS-551: the "how many places does this identity live"
        //    branch operates over the memberships whose users row
        //    password actually verified in step 2 above. A caller
        //    with memberships whose passwords do not match is
        //    treated as if those memberships did not exist for this
        //    request; only matching memberships count toward
        //    auto-scope vs picker.
        //
        //    `needs_setup` (zero memberships branch) is preserved
        //    for the orphan-identity case: an identity with no
        //    memberships whose password verified against
        //    `identities.password_hash` in step 2's "no memberships"
        //    branch. `all_memberships` empty AND we did not 401
        //    above means the caller is a self-serve signup landing
        //    on the create-org flow (MAPPS-492 phase 3 /
        //    MAPPS-493 phase 4).
        if all_memberships.is_empty() {
            let identity_token = self.mint_identity_token(identity.id, &identity.email)?;
            return Ok(LoginResponse {
                access_token: String::new(),
                refresh_token: String::new(),
                expires_at: Utc::now(),
                user: None,
                mfa_required: false,
                approval_required: false,
                needs_selection: false,
                needs_setup: true,
                identity_token: Some(identity_token),
                memberships: None,
            });
        }
        match matched_memberships.len() {
            1 => {
                // MAPPS-497 item 5 (PMS-658 identity-first extension):
                // resolve the user + run the approval gate BEFORE
                // session mint. The tenant-hint `login` path runs the
                // same gate at the same spot; identity-first now
                // matches for the single-membership (auto-scope) case.
                //
                // MAPPS-551: reuse the users row already loaded +
                // password-verified in step 2 rather than fetching it
                // again. `any_verified_user` is `Some` whenever
                // `matched_memberships` is non-empty (both are
                // populated in the same loop).
                let user = any_verified_user.expect(
                    "MAPPS-551: any_verified_user set when matched_memberships is non-empty",
                );
                self.ensure_principal_usable(&user).await?;
                if let Some(response) = self
                    .check_login_approval(
                        &user,
                        request.device_id.as_deref(),
                        request.approval_code.as_deref(),
                        ip_address.as_deref(),
                        user_agent.as_deref(),
                    )
                    .await?
                {
                    return Ok(response);
                }
                self.mint_session_for_user(&user, ip_address, user_agent)
                    .await
            }
            _ => {
                let identity_token = self.mint_identity_token(identity.id, &identity.email)?;
                Ok(LoginResponse {
                    access_token: String::new(),
                    refresh_token: String::new(),
                    expires_at: Utc::now(),
                    user: None,
                    mfa_required: false,
                    approval_required: false,
                    needs_selection: true,
                    needs_setup: false,
                    identity_token: Some(identity_token),
                    memberships: Some(matched_memberships),
                })
            }
        }
    }

    /// MAPPS-492: helper. Given an identity/email that has just
    /// authenticated and a specific tenant_id it holds a membership in,
    /// resolve the users row, run the principal gate, create a session,
    /// mint tokens, and return the scoped `LoginResponse`. Shared by the
    /// auto-scope branch of `authenticate_identity_first`, by
    /// `select_tenant_for_identity`, and (phase 4, MAPPS-493) by the
    /// `/tenants/self-serve` handler which needs to mint a session for
    /// the freshly-created admin of a self-serve tenant.
    pub(crate) async fn mint_session_for_membership(
        &self,
        tenant_id: Uuid,
        email: &str,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AppResult<LoginResponse> {
        let user = self.find_user_by_email_for_tenant(tenant_id, email).await?;
        self.ensure_principal_usable(&user).await?;
        self.mint_session_for_user(&user, ip_address, user_agent)
            .await
    }

    /// MAPPS-497 item 5: session-mint tail extracted from
    /// `mint_session_for_membership` so the PMS-658 approval gate can
    /// run BETWEEN principal-check and session-mint on the identity-
    /// first branch. Callers that have already resolved a user and run
    /// `ensure_principal_usable` invoke this directly.
    pub(crate) async fn mint_session_for_user(
        &self,
        user: &User,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AppResult<LoginResponse> {
        let session_id = self
            .create_session(user.tenant_id, user.id, ip_address, user_agent, false)
            .await?;
        let (access_token, refresh_token, expires_at) =
            self.generate_tokens(user, session_id).await?;
        self.update_last_login(user.tenant_id, user.id).await?;

        Ok(LoginResponse {
            access_token,
            refresh_token,
            expires_at,
            user: Some(user.to_current_user()),
            mfa_required: false,
            approval_required: false,
            needs_selection: false,
            needs_setup: false,
            identity_token: None,
            memberships: None,
        })
    }

    /// MAPPS-497 item 5 (PMS-658 identity-first extension): apply the
    /// suspicious-login approval gate on any code path that has already
    /// resolved a `User`. Returns:
    /// - `Ok(None)` when the gate is disabled, the login is not
    ///   suspicious, OR the emailed approval code was supplied and
    ///   verified. Caller continues with session mint.
    /// - `Ok(Some(response))` when suspicious + no code was supplied.
    ///   The response carries `approval_required: true` + empty tokens
    ///   (same shape the tenant-hint `login` path emits); the caller
    ///   propagates it up so the SPA prompts for the code.
    ///
    /// Wired into `authenticate_identity_first` for the auto-scope
    /// branch (single-membership case). The multi-membership picker
    /// branch defers the gate to a follow-up ticket (would require
    /// adding `approval_code` + `device_id` to `SelectTenantRequest`).
    async fn check_login_approval(
        &self,
        user: &User,
        device_id: Option<&str>,
        approval_code: Option<&str>,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> AppResult<Option<LoginResponse>> {
        if !self.login_approval_enabled {
            return Ok(None);
        }
        let assessment = self.assess_login(user, ip, device_id).await?;
        if !assessment.suspicious {
            return Ok(None);
        }
        match approval_code.map(str::trim).filter(|s| !s.is_empty()) {
            Some(code) => {
                self.verify_login_approval(user.tenant_id, user.id, code)
                    .await?;
                Ok(None)
            }
            None => {
                self.issue_login_approval(user, &assessment, ip, ua).await?;
                Ok(Some(LoginResponse {
                    access_token: String::new(),
                    refresh_token: String::new(),
                    expires_at: Utc::now(),
                    user: None,
                    mfa_required: false,
                    approval_required: true,
                    needs_selection: false,
                    needs_setup: false,
                    identity_token: None,
                    memberships: None,
                }))
            }
        }
    }

    /// MAPPS-492: complete a `needs_selection` login. Consumes an
    /// identity token minted by `authenticate_identity_first`, verifies
    /// the caller has a membership in the chosen tenant, and returns a
    /// full scoped session.
    ///
    /// Errors:
    /// - `Unauthorized` on token decode failure, wrong `typ`, or expiry.
    /// - `NotFound` when the identity holds no active membership in
    ///   `tenant_id`.
    // SPEC-5.98: decode identity token, MembershipRepo::find; missing/not-active -> NotFound; delegate to mint_session_for_membership.
    pub async fn select_tenant_for_identity(
        &self,
        identity_token: &str,
        tenant_id: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AppResult<LoginResponse> {
        let (identity_id, email) = self.decode_identity_token(identity_token)?;
        // Reject when the identity holds no active membership in the
        // requested tenant. Consulted via the shared repo helper so the
        // (identity, tenant) status filter stays in one place.
        let membership = crate::db::identity::MembershipRepo::find(
            self.db.migrator_pool(),
            identity_id,
            tenant_id,
        )
        .await
        .map_err(|_| AppError::Unauthorized)?
        .ok_or_else(|| AppError::NotFound("Membership in this tenant".to_string()))?;
        if membership.status != "active" {
            return Err(AppError::NotFound("Membership is not active".to_string()));
        }

        self.mint_session_for_membership(tenant_id, &email, ip_address, user_agent)
            .await
    }

    /// Get all active sessions for a user. PMS-260: scoped to the caller's
    /// tenant as well as the user so a `user_id` that exists under more than
    /// one tenant cannot enumerate sessions outside the caller's tenant.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_user_sessions(
        &self,
        tenant_id: Uuid,
        user_id: Uuid,
        current_session_id: Uuid,
        pagination: &crate::utils::pagination::PaginationParams,
    ) -> AppResult<(Vec<SessionInfo>, u64)> {
        // Tenant is in scope: run both reads under the GUC so RLS scopes them.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_sessions \
             WHERE user_id = $1 AND tenant_id = $2 AND expires_at > NOW()",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await?;

        let rows = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT id, ip_address, user_agent, last_activity_at, created_at
            FROM user_sessions
            WHERE user_id = $1 AND tenant_id = $2 AND expires_at > NOW()
            ORDER BY last_activity_at DESC
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(user_id)
        .bind(tenant_id)
        .bind(pagination.limit() as i64)
        .bind(pagination.offset() as i64)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        let items = rows
            .into_iter()
            .map(|r| SessionInfo {
                id: r.id,
                ip_address: r.ip_address,
                user_agent: r.user_agent,
                last_activity_at: r.last_activity_at,
                created_at: r.created_at,
                is_current: r.id == current_session_id,
            })
            .collect();
        Ok((items, total as u64))
    }

    /// Delete a specific session
    #[tracing::instrument(skip_all)]
    // SPEC-5.73: DELETE WHERE id AND user_id on migrator pool; silent no-op when absent.
    pub async fn delete_session(&self, user_id: Uuid, session_id: Uuid) -> AppResult<()> {
        // SAFETY (PMS-285): self-service delete of one session by its primary key
        // plus owning `user_id`; the handler does not thread the tenant here, so
        // it runs on the migrator pool. The `id` + `user_id` predicate confines
        // it to the caller's own session row. `user_sessions` is RLS-covered, so
        // an app-pool delete with no GUC would silently no-op.
        sqlx::query("DELETE FROM user_sessions WHERE id = $1 AND user_id = $2")
            .bind(session_id)
            .bind(user_id)
            .execute(self.db.migrator_pool())
            .await?;

        Ok(())
    }
}

/// PMS-777: the caller of a bunyip-issued token, resolved in one statement by
/// [`AuthService::find_bunyip_principal`].
#[cfg(feature = "server")]
pub struct BunyipPrincipal {
    /// `(tenant_id, raw users.role)` - identical to what
    /// [`AuthService::find_user_placement`] returns for the same `sub`.
    pub placement: (Uuid, String),
    /// The full local shadow row, as [`AuthService::get_user_by_id`] would
    /// have loaded it.
    pub user: User,
    /// Whether a live (pending, unexpired) invite is waiting for the user's
    /// verified local address. `false` when the address is unverified.
    pub has_pending_invite: bool,
}

/// Wire shape behind [`AuthService::find_bunyip_principal`]: the `users` row
/// plus the invite EXISTS flag selected alongside it.
#[cfg(feature = "server")]
#[derive(sqlx::FromRow)]
struct BunyipPrincipalRow {
    #[sqlx(flatten)]
    user: UserRow,
    has_pending_invite: bool,
}

// Database row types for sqlx
#[cfg(feature = "server")]
#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    tenant_id: Uuid,
    email: String,
    password_hash: Option<String>,
    first_name: String,
    last_name: String,
    phone: Option<String>,
    mobile: Option<String>,
    title: Option<String>,
    avatar_url: Option<String>,
    timezone: String,
    locale: String,
    date_format_string: Option<String>,
    theme_base_mode: Option<String>,
    theme_accent_id: Option<String>,
    role: String,
    status: String,
    email_verified_at: Option<chrono::DateTime<Utc>>,
    last_login_at: Option<chrono::DateTime<Utc>>,
    last_login_country: Option<String>,
    login_location_alerts: bool,
    mfa_enabled: bool,
    mfa_secret: Option<String>,
    notification_preferences: serde_json::Value,
    settings: serde_json::Value,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
    // PMS-681: only `get_user_by_id` (the per-request auth load) selects this;
    // the other UserRow queries omit it, so `#[sqlx(default)]` maps it to None
    // there - those paths never read it.
    #[sqlx(default)]
    password_changed_at: Option<chrono::DateTime<Utc>>,
    profile_completed_at: Option<chrono::DateTime<Utc>>,
    // PMS-413: the owning tenant's own-company id, pulled in by a correlated
    // subquery against `tenants` in each user-load query (tenant-scoped, not a
    // `users` column).
    own_company_id: Option<Uuid>,
    // PMS-791 / MAPPS-462: the owning tenant's `kind` column, pulled in by
    // the same correlated-subquery pattern. `#[sqlx(default)]` so the JIT
    // placement path in middleware (which constructs a UserRow from claims,
    // not a live SELECT) does not have to know about this column.
    #[sqlx(default)]
    tenant_kind: Option<String>,
}

#[cfg(feature = "server")]
impl From<UserRow> for User {
    fn from(row: UserRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            email: row.email,
            password_hash: row.password_hash,
            first_name: row.first_name,
            last_name: row.last_name,
            phone: row.phone,
            mobile: row.mobile,
            title: row.title,
            avatar_url: row.avatar_url,
            timezone: row.timezone,
            locale: row.locale,
            date_format_string: row.date_format_string,
            theme_base_mode: row.theme_base_mode,
            theme_accent_id: row.theme_accent_id,
            role: UserRole::from_str(&row.role).unwrap_or_default(),
            status: UserStatus::from_str(&row.status).unwrap_or_default(),
            email_verified_at: row.email_verified_at,
            last_login_at: row.last_login_at,
            last_login_country: row.last_login_country,
            login_location_alerts: row.login_location_alerts,
            mfa_enabled: row.mfa_enabled,
            mfa_secret: row.mfa_secret,
            notification_preferences: row.notification_preferences,
            settings: row.settings,
            created_at: row.created_at,
            updated_at: row.updated_at,
            password_changed_at: row.password_changed_at,
            profile_completed_at: row.profile_completed_at,
            own_company_id: row.own_company_id,
            tenant_kind: row.tenant_kind.unwrap_or_default(),
        }
    }
}

/// `psa_` + 40 ASCII alphanumerics, exactly what `generate_api_key` mints.
pub fn is_api_key_shape(s: &str) -> bool {
    s.len() == 44
        && s.strip_prefix("psa_")
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

#[cfg(feature = "server")]
#[derive(sqlx::FromRow)]
struct ApiKeyAuthRow {
    id: Uuid,
    tenant_id: Uuid,
    user_id: Option<Uuid>,
    key_hash: String,
    scopes: serde_json::Value,
    expires_at: Option<chrono::DateTime<Utc>>,
    revoked_at: Option<chrono::DateTime<Utc>>,
    is_active: bool,
}

#[cfg(feature = "server")]
#[derive(sqlx::FromRow)]
struct ApiKeyRow {
    id: Uuid,
    name: String,
    key_prefix: String,
    scopes: serde_json::Value,
    last_used_at: Option<chrono::DateTime<Utc>>,
    expires_at: Option<chrono::DateTime<Utc>>,
    is_active: bool,
    revoked_at: Option<chrono::DateTime<Utc>>,
    created_at: chrono::DateTime<Utc>,
}

#[cfg(feature = "server")]
impl From<ApiKeyRow> for crate::modules::auth::models::ApiKeyResponse {
    fn from(row: ApiKeyRow) -> Self {
        // Stored as JSONB; tolerate either ["scope1", ...] or other
        // shapes by falling back to `["*"]` rather than 500ing on a
        // hand-edited DB.
        let scopes = match row.scopes {
            serde_json::Value::Array(arr) => arr
                .into_iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect(),
            _ => vec!["*".to_string()],
        };
        Self {
            id: row.id,
            name: row.name,
            key_prefix: row.key_prefix,
            scopes,
            last_used_at: row.last_used_at,
            expires_at: row.expires_at,
            is_active: row.is_active,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

#[cfg(feature = "server")]
#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    ip_address: Option<String>,
    user_agent: Option<String>,
    last_activity_at: chrono::DateTime<Utc>,
    created_at: chrono::DateTime<Utc>,
}

/// PMS-502: exponential-backoff lockout schedule for failed second-factor
/// codes. Mirrors the portal-login schedule
/// (`portal::service::lockout_until`) but is STRICTER: a TOTP code is
/// machine-generated, so it has none of the legitimate fat-finger budget a
/// typed password does, and the lockout arms after fewer failures.
///
/// | failed_count | lock window |
/// |--------------|-------------|
/// | 1..=2        | none        |
/// | 3            | 30s         |
/// | 4            | 60s         |
/// | 5            | 120s        |
/// | ...          | ...         |
/// | 10+          | 3600s (cap) |
///
/// Returns `None` while under the threshold (no lockout yet).
///
/// PMS-693: `pub` so the DB-backed parity test can pin
/// [`mfa_lock_seconds_sql`], the SQL twin that `register_failed_mfa` runs,
/// against this Rust definition of the schedule.
#[cfg(feature = "server")]
// SPEC-5.49: <3 = None; >=3 = now + 30 * 2^(count-3) seconds, capped at 3600; exponent clamped against overflow.
pub fn mfa_lockout_until(
    failed_count: i32,
    now: chrono::DateTime<Utc>,
) -> Option<chrono::DateTime<Utc>> {
    /// Failed codes tolerated before any lockout arms. Lower than the
    /// password threshold (5): a couple of mistypes is plausible, a third
    /// failed second-factor code is suspicious.
    const LOCKOUT_THRESHOLD: i32 = 3;
    /// Lock window for the first threshold-crossing failure.
    const LOCKOUT_BASE_SECONDS: i64 = 30;
    /// Ceiling on a single lock window.
    const LOCKOUT_MAX_SECONDS: i64 = 3600;

    if failed_count < LOCKOUT_THRESHOLD {
        return None;
    }
    // Exponent capped so the shift cannot overflow; the value is clamped to
    // the max window anyway, so a larger exponent buys nothing.
    let exp = (failed_count - LOCKOUT_THRESHOLD).min(20) as u32;
    let secs = LOCKOUT_BASE_SECONDS
        .checked_shl(exp)
        .unwrap_or(LOCKOUT_MAX_SECONDS)
        .min(LOCKOUT_MAX_SECONDS);
    Some(now + Duration::seconds(secs))
}

/// PMS-693: SQL twin of [`mfa_lockout_until`], as an expression yielding the
/// lock window in seconds (NULL under the threshold) for the post-increment
/// failure count `count_expr`. `register_failed_mfa` needs the schedule
/// evaluated inside its `UPDATE` so the window is derived from the counter
/// value the database just produced, never from a stale read. Keeping it in
/// one place lets `mfa_lock_seconds_sql_matches_rust_schedule`
/// (`tests/suites/auth.rs`) pin it against the Rust helper.
///
/// `count_expr` is a caller-supplied SQL fragment (a column expression or a
/// bind placeholder), never user input.
#[cfg(feature = "server")]
// SPEC-5.50: SQL twin of mfa_lockout_until; count_expr is SQL fragment never user input; parity test pins both.
pub fn mfa_lock_seconds_sql(count_expr: &str) -> String {
    format!(
        "CASE WHEN ({count_expr}) >= 3 \
         THEN LEAST(3600, 30 * 2 ^ LEAST(20, ({count_expr}) - 3))::double precision END"
    )
}

/// Split a user-bound credential token of the form `{user_id}.{secret}` into
/// its parts. Returns None if the shape is wrong or either half is empty. Lets
/// password-reset / welcome-setup verification scope its lookup to the user the
/// token was minted for instead of grabbing any user's token.
#[cfg(feature = "server")]
fn parse_user_bound_token(token: &str) -> Option<(Uuid, &str)> {
    let (id, secret) = token.split_once('.')?;
    if secret.is_empty() {
        return None;
    }
    let user_id = Uuid::parse_str(id).ok()?;
    Some((user_id, secret))
}

/// Hex SHA-256 of the canonical MFA recovery code form. Mirrors
/// `crate::utils::recovery::hash_code` but returns lowercase hex
/// so the hash fits a `TEXT[]` column instead of `BYTEA[]`. Reusing
/// `recovery::hash_code` keeps canonicalisation (strip whitespace
/// + hyphens, uppercase) consistent with code generation.
#[cfg(feature = "server")]
fn recovery_code_hex_hash(code: &str) -> String {
    crate::utils::recovery::hash_code_hex(code)
}

/// Domain of the JIT placeholder address (`{sub}@unresolved.invalid`) stored
/// when bunyip has not yet verified the user's email. `.invalid` is reserved by
/// RFC 2606 and never resolves, so mail addressed to it is guaranteed to bounce.
pub const UNRESOLVED_EMAIL_DOMAIN: &str = "unresolved.invalid";

/// Whether `email` is mokosh's own JIT placeholder rather than a real address
/// (PMS-635). Used to decide when a mirrored user row still needs repairing.
pub fn is_unresolved_placeholder_email(email: &str) -> bool {
    email
        .rsplit_once('@')
        .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(UNRESOLVED_EMAIL_DOMAIN))
}

/// Build a placeholder `(first_name, last_name)` from an email for JIT
/// inserts. The OIDC at+jwt has no name claims so the local row needs a
/// default for the NOT NULL schema columns. Splits the local-part on
/// `.`, `_`, or `-` and title-cases the first two segments; the user is
/// expected to overwrite this later from Settings.
///
/// `(first, last)` falls back to `("Mokosh", "User")` when the email
/// is shaped like `…@unresolved.invalid` (mokosh-server's own JIT
/// placeholder, see `ensure_user_from_bunyip`), when the local-part
/// reads as a UUID (the placeholder is `{sub}@unresolved.invalid`, so
/// `sub` lands in the local-part), or when the local-part has no
/// usable segments. Empty strings are still valid VARCHAR values for
/// NOT NULL columns, so the insert always succeeds.
///
/// The earlier version of this helper only checked the segment
/// splitter; on a UUID local-part like `7fa2b249-6132-4abc-90de-...`
/// it happily produced first_name = "7fa2b249", last_name = "6132",
/// which then surfaced on the profile page as a UUID-fragment name.
/// The fallback name is meant to be a clearly-placeholder string the
/// user is expected to overwrite from the profile screen.
/// The `(first, last)` this helper returns when it could not derive anything
/// real. PMS-743 reads it so tenant naming can tell "derived from the user"
/// from "gave up", rather than naming a tenant after the placeholder.
#[cfg(feature = "server")]
pub(crate) const SYNTHETIC_NAME_FALLBACK: (&str, &str) = ("Mokosh", "User");

#[cfg(feature = "server")]
pub(crate) fn synthetic_name_from_email(email: &str) -> (String, String) {
    const FALLBACK: (&str, &str) = SYNTHETIC_NAME_FALLBACK;

    let local = email.split_once('@').map(|(l, _)| l).unwrap_or(email);

    // mokosh-server's own JIT placeholder: there is no real email here,
    // so anything we synthesise from the local-part would just look
    // like the user's bunyip sub. Land on the explicit placeholder.
    if is_unresolved_placeholder_email(email) {
        return (FALLBACK.0.to_string(), FALLBACK.1.to_string());
    }

    let parts: Vec<&str> = local
        .split(['.', '_', '-'])
        .filter(|p| !p.is_empty())
        .collect();

    // UUIDs have five hex-only segments at canonical widths 8-4-4-4-12.
    // If splitting the local-part produced any segment that's hex-only
    // and at least 4 characters, treat the whole local-part as opaque
    // (a stray UUID fragment, or some other machine-generated id) and
    // fall back to the placeholder rather than name the user after a
    // database id. Real first/last names contain non-hex letters.
    let looks_like_uuid_fragment = parts
        .iter()
        .any(|p| p.len() >= 4 && p.chars().all(|c| c.is_ascii_hexdigit()));
    if looks_like_uuid_fragment {
        return (FALLBACK.0.to_string(), FALLBACK.1.to_string());
    }

    let titlecase = |s: &str| {
        let mut chars = s.chars();
        match chars.next() {
            Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
            None => String::new(),
        }
    };
    match parts.as_slice() {
        [] => (FALLBACK.0.to_string(), FALLBACK.1.to_string()),
        [one] => (titlecase(one), String::new()),
        [one, two, ..] => (titlecase(one), titlecase(two)),
    }
}

// Post-code-review finding #10: agent-side login-location types moved
// to `crate::utils::login_location`. Both the enum and the branch
// function are aliased through so existing call sites at auth/service.rs
// keep resolving.
#[cfg(feature = "server")]
use crate::utils::login_location::{login_location_decision, LoginLocationDecision};

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;

    /// PMS-904: the predicate the three gated mail sites consult.
    ///
    /// Covered here rather than only through the two integration tests because
    /// the third site, the new-login-location alert, cannot be reached in the
    /// test suite at all: `check_login_location` returns immediately with no
    /// IP2Location DB configured, and the harness configures none. Its gate is
    /// this predicate, so this is the level at which it is testable.
    /// PMS-904 / PMS-905: the predicate every gated site consults, over all
    /// four configurations.
    ///
    /// A truth table rather than the two cases PMS-904 needed, because PMS-905
    /// made the condition a conjunction and the interesting cell is the one
    /// neither issue's happy path visits: `saas` with no verifier, where the
    /// local path must stay open because it is the only one the instance has.
    ///
    /// Covered here rather than only through the integration suites because the
    /// third gated mail site, the new-login-location alert, cannot be reached in
    /// a test at all: `check_login_location` returns immediately with no
    /// IP2Location DB and no harness configures one. This is the level at which
    /// its gate is testable.
    #[tokio::test]
    // SPEC-5.99: four-cell truth table pins (deployment_mode, sso_mounted); only (Saas, true) closes.
    async fn local_password_auth_closes_only_when_a_working_alternative_exists() {
        // `connect_lazy` opens no socket and nothing here issues a query: what
        // is under test is a pair of field reads, so a live database would be
        // scaffolding around the thing being measured. It still needs a Tokio
        // context to build the pool, hence `#[tokio::test]`.
        let build = |mode, sso| {
            let pool = sqlx::postgres::PgPool::connect_lazy("postgres://unused/unused")
                .expect("a lazy pool needs no server");
            AuthService::new(crate::db::Database::from_pool(pool), "test-secret".into())
                .with_deployment_mode(mode)
                .with_sso_mounted(sso)
        };

        for (mode, sso, closed, why) in [
            (
                DeploymentMode::SelfHosted,
                false,
                false,
                "self-hosted owns its passwords",
            ),
            (
                DeploymentMode::SelfHosted,
                true,
                false,
                "a self-hosted operator may run SSO alongside local accounts and expect both",
            ),
            (
                DeploymentMode::Saas,
                false,
                false,
                "no verifier means SSO can authenticate nobody, so closing the local path \
                 would leave no way in at all (PMS-289)",
            ),
            (
                DeploymentMode::Saas,
                true,
                true,
                "the credential lives in Bunyip and a working alternative is mounted",
            ),
        ] {
            let service = build(mode, sso);
            assert_eq!(
                service.local_password_auth_disabled(),
                closed,
                "mode={mode} sso_mounted={sso}: {why}"
            );
            // The mail follows the endpoints by construction, never separately.
            assert_eq!(
                service.sends_local_account_email(),
                !closed,
                "mode={mode} sso_mounted={sso}: the mail and the endpoints must agree"
            );
        }

        // The default, with nothing configured, is the fully open one.
        assert!(build(DeploymentMode::default(), false).sends_local_account_email());
    }

    #[test]
    fn parse_user_bound_token_splits_valid() {
        let uid = Uuid::new_v4();
        let token = format!("{uid}.secretpart");
        let (got, secret) = parse_user_bound_token(&token).expect("valid token parses");
        assert_eq!(got, uid);
        assert_eq!(secret, "secretpart");
    }

    #[test]
    fn parse_user_bound_token_rejects_bad_shapes() {
        assert!(parse_user_bound_token("no-dot-here").is_none());
        assert!(parse_user_bound_token("not-a-uuid.secret").is_none());
        let uid = Uuid::new_v4();
        assert!(
            parse_user_bound_token(&format!("{uid}.")).is_none(),
            "empty secret rejected"
        );
    }

    #[test]
    fn parse_user_bound_token_keeps_dots_in_secret() {
        // split_once stops at the first '.', so a dotted secret stays intact.
        let uid = Uuid::new_v4();
        let token = format!("{uid}.a.b.c");
        let (_, secret) = parse_user_bound_token(&token).unwrap();
        assert_eq!(secret, "a.b.c");
    }

    // ── mfa_lockout_until (PMS-502) ────────────────────────────────────────

    #[test]
    fn mfa_no_lockout_under_threshold() {
        let now = Utc::now();
        for count in 0..3 {
            assert!(
                mfa_lockout_until(count, now).is_none(),
                "count {count} should not lock the second factor"
            );
        }
    }

    #[test]
    fn mfa_lockout_arms_at_threshold() {
        let now = Utc::now();
        let until = mfa_lockout_until(3, now).expect("3rd failed code locks");
        assert_eq!((until - now).num_seconds(), 30);
    }

    #[test]
    fn mfa_lockout_window_doubles() {
        let now = Utc::now();
        assert_eq!((mfa_lockout_until(4, now).unwrap() - now).num_seconds(), 60);
        assert_eq!(
            (mfa_lockout_until(5, now).unwrap() - now).num_seconds(),
            120
        );
        assert_eq!(
            (mfa_lockout_until(6, now).unwrap() - now).num_seconds(),
            240
        );
    }

    #[test]
    fn mfa_lockout_window_is_capped() {
        let now = Utc::now();
        // Far past the doubling sequence: clamped to the 1h ceiling, and a
        // huge count must not panic on shift overflow.
        assert_eq!(
            (mfa_lockout_until(50, now).unwrap() - now).num_seconds(),
            3600
        );
        assert_eq!(
            (mfa_lockout_until(i32::MAX, now).unwrap() - now).num_seconds(),
            3600
        );
    }

    /// PMS-693: the persistent attempt counters must never go back to being
    /// computed from a value read in an earlier transaction. Fail if any
    /// counter write assigns a bind placeholder instead of incrementing the
    /// column, or if either `register_failed_*` regrows a count parameter.
    #[test]
    // SPEC-5.99: source-scan refuses banned stale-read shapes or pre-PMS-693 helper signatures.
    fn attempt_counters_are_incremented_in_sql() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // mokosh-contact-login prompt 001: portal/service.rs retired.
        // Contact-plane replacement lands in prompt 004; extend this
        // list to include it once that lands.
        let sources = [root.join("src/modules/auth/service.rs")];
        let banned = [
            concat!("SET mfa_failed_attempts", " = $"),
            concat!("SET portal_failed_login_count", " = $"),
            concat!("SET attempts", " = $"),
            concat!(
                "register_failed_mfa(&self, tenant_id: Uuid, ",
                "user_id: Uuid,"
            ),
            concat!("register_failed_login(&self, ", "contact_id: Uuid,"),
        ];
        let mut hits: Vec<String> = Vec::new();
        for path in sources {
            let text = std::fs::read_to_string(&path).expect("read source file");
            for needle in banned {
                if text.contains(needle) {
                    hits.push(format!("{}: {needle}", path.display()));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "a stale-read attempt counter is back: {hits:?}"
        );
    }

    /// PMS-635: the predicate that decides whether a mirrored row still needs
    /// its address repaired. It must match the JIT placeholder (in any case)
    /// and nothing that could be a real, routable address.
    #[test]
    fn placeholder_email_predicate_matches_only_the_jit_placeholder() {
        let sub = "7fa2b249-6132-4abc-90de-1234567890ab";
        assert!(is_unresolved_placeholder_email(&format!(
            "{sub}@{UNRESOLVED_EMAIL_DOMAIN}"
        )));
        assert!(is_unresolved_placeholder_email(&format!(
            "{sub}@UNRESOLVED.INVALID"
        )));
        assert!(!is_unresolved_placeholder_email("david@niceguyit.biz"));
        assert!(
            !is_unresolved_placeholder_email("david@unresolved.invalid.example.com"),
            "a real domain that merely contains the placeholder is not a placeholder"
        );
        assert!(!is_unresolved_placeholder_email("no-at-sign"));
    }

    // ── synthetic_name_from_email ──────────────────────────────────────────

    #[test]
    fn synthetic_name_unresolved_invalid_returns_placeholder() {
        // The JIT placeholder shape: `{sub}@unresolved.invalid`. The local-
        // part is the bunyip user uuid and must not surface as a "name".
        let (first, last) =
            synthetic_name_from_email("7fa2b249-6132-4abc-90de-1234567890ab@unresolved.invalid");
        assert_eq!(first, "Mokosh");
        assert_eq!(last, "User");
    }

    #[test]
    fn synthetic_name_uuid_fragment_local_part_returns_placeholder() {
        // Even if the domain is real, a UUID-shaped local-part is a database
        // id and must not be split into a "first / last name".
        let (first, last) =
            synthetic_name_from_email("7fa2b249-6132-4abc-90de-1234567890ab@example.com");
        assert_eq!(first, "Mokosh");
        assert_eq!(last, "User");
    }

    #[test]
    fn synthetic_name_normal_first_last() {
        let (first, last) = synthetic_name_from_email("alex.foo@a8n.run");
        assert_eq!(first, "Alex");
        assert_eq!(last, "Foo");
    }

    #[test]
    fn synthetic_name_first_only() {
        let (first, last) = synthetic_name_from_email("alex@a8n.run");
        assert_eq!(first, "Alex");
        assert_eq!(last, "");
    }

    #[test]
    fn synthetic_name_underscore_separator() {
        let (first, last) = synthetic_name_from_email("first_last@a8n.run");
        assert_eq!(first, "First");
        assert_eq!(last, "Last");
    }

    // PMS-657: None -> Record / same -> Unchanged / differ -> Alert decides
    // whether a login sends the new-location email.
    #[test]
    // SPEC-5.57: None->Record / equal->Unchanged / differ->Alert (first geolocatable login records silently).
    fn login_location_decision_branches() {
        assert_eq!(
            login_location_decision(None, "US"),
            LoginLocationDecision::Record
        );
        assert_eq!(
            login_location_decision(Some("US"), "US"),
            LoginLocationDecision::Unchanged
        );
        assert_eq!(
            login_location_decision(Some("US"), "GB"),
            LoginLocationDecision::Alert
        );
    }

    // PMS-657's non-public-IP coverage moved with the predicate itself in
    // PMS-805: see `crate::utils::net::tests::non_public_ip_detection`.
}

/// PMS-1120: the mirror is one way, and the source is what keeps it that way.
#[cfg(test)]
mod mirror_direction {
    /// Every `UPDATE identities` in `src/` either writes only columns the
    /// mirror does not carry, or writes `users` too, in that order.
    ///
    /// The `users` -> `identities` trigger locks `users`, then
    /// `tenant_memberships`, then `identities`. That is the only lock order in
    /// the system now that the reverse trigger is gone (migration 245), and a
    /// writer that takes the identity row first and the `users` row second
    /// reintroduces the cycle the whole change exists to close - not by
    /// restoring the trigger, but in its own transaction. `write_mfa_enabled`
    /// was exactly that shape before this, and it was the cycle by itself.
    ///
    /// The rule cannot be a type: these are raw `sqlx::query` statements the
    /// compiler has no opinion about, so the source is what gets read, the way
    /// `contacts::service::mirror_writers` and
    /// `billing::routes::finance_gate` do, under `cargo test --lib` with no
    /// script, recipe or CI step to add.
    ///
    /// A site that must write both planes is listed in `BOTH_PLANES` with the
    /// order asserted, rather than being waved through: naming it here is
    /// cheap, and the next person adding one has to say which order they took.
    #[test]
    // SPEC-5.99: source scan of src/*.rs for identity-plane writes of mirrored columns; allowed only in BOTH_PLANES writers, users first.
    fn no_writer_takes_the_identity_row_before_the_users_row() {
        // Assembled so the needle is not its own hit; the prose above names
        // the statement.
        let needle = format!("UPDATE {}", "identities");
        // The columns the forward mirror carries. A write confined to anything
        // else cannot make the two planes disagree, so it does not have to
        // touch `users` at all - `record_identity_mfa_success` is the case,
        // and stamping a TOTP watermark used to rewrite thirteen columns on
        // every seat at that email for nothing.
        const MIRRORED: &[&str] = &[
            "first_name",
            "last_name",
            "phone",
            "mobile",
            "avatar_url",
            "timezone",
            "locale",
            "email_verified_at",
            "last_login_at",
            "mfa_enabled",
            "notification_preferences",
            "settings",
        ];
        // Functions allowed to write both planes, each of which writes `users`
        // first. Kept as names rather than a count so a new one is a
        // deliberate edit here.
        const BOTH_PLANES: &[&str] = &["write_mfa_enabled", "write_mfa_secret"];
        // Enough to cover the statement and its binds.
        const WINDOW: usize = 1200;

        let mut offenders: Vec<String> = Vec::new();
        let mut seen = 0usize;
        let mut pending = vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];

        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("read source directory") {
                let entry = entry.expect("read directory entry");
                let path = entry.path();
                if entry.file_type().expect("read entry type").is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source file");
                for (offset, _) in text.match_indices(&needle) {
                    // A backticked mention is prose, never a statement.
                    if text[..offset].ends_with('`') {
                        continue;
                    }
                    seen += 1;
                    let rest = &text[offset..];
                    let window = &rest[..rest.len().min(WINDOW)];
                    let sets: Vec<&str> = MIRRORED
                        .iter()
                        .copied()
                        .filter(|c| window.contains(*c))
                        .collect();
                    if sets.is_empty() {
                        continue;
                    }
                    // A mirrored column is being written on the identity
                    // plane. The enclosing function has to be one that writes
                    // both planes, users first.
                    let head = &text[..offset];
                    let enclosing = BOTH_PLANES.iter().find(|name| {
                        head.rfind(&format!("fn {name}"))
                            .is_some_and(|at| head[at..].matches("\n    }").count() == 0)
                    });
                    match enclosing {
                        None => offenders.push(format!(
                            "{}: writes mirrored column(s) {:?} on the identity plane outside \
                             any BOTH_PLANES writer",
                            path.display(),
                            sets
                        )),
                        Some(name) => {
                            // The `users` write has to come FIRST, so it is
                            // above this statement in the same function.
                            let at = head.rfind(&format!("fn {name}")).expect("found above");
                            let body_so_far = &head[at..];
                            if !body_so_far.contains(&format!("UPDATE {}", "users")) {
                                offenders.push(format!(
                                    "{}: {name} writes the identity plane before the users \
                                     plane, which is the lock order the forward mirror forbids",
                                    path.display()
                                ));
                            }
                        }
                    }
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "PMS-1120: the mirror runs one way, users to identities.\n{}",
            offenders.join("\n")
        );
        // Tripwire: if the statement is ever renamed or reformatted past this
        // scan, the loop above would report clean over nothing. Two sites
        // today, and both are deliberate: `write_mfa_enabled` writes the flag
        // on both planes, and `record_identity_mfa_success` stamps the TOTP
        // watermark, which the mirror does not carry.
        assert!(
            seen >= 2,
            "expected to see the identity-plane writers; saw {seen}"
        );
    }
}

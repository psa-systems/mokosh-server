//! How this instance is deployed, and what that changes.
//!
//! Mokosh runs in two shapes. A **self-hosted** instance owns its platform
//! identities: `users` rows with `password_hash`, the `/auth/*` local login,
//! and the account email that supports it (password reset, welcome). A
//! **SaaS** instance federates platform identity to Bunyip: the SPA runs the
//! PKCE flow against bunyip-api and mokosh is only a Resource Server for the
//! resulting `at+jwt` (`src/modules/auth/oidc_rs.rs`). There, a mokosh-side
//! password is not the credential anybody signs in with, so mail whose only
//! job is to service that password is mail about an account nobody uses.
//!
//! What this flag does NOT cover:
//!
//! - **Portal identity.** The portal plane keeps `contacts.portal_password_hash` and
//!   `PortalAuthService` on a plane of their own, and that plane is not
//!   federated through Bunyip in either mode, so portal mail is unaffected.
//! - **Business notifications.** A quote, invoice, ticket, appointment or SLA
//!   email is about work, not about an account, and sends in both modes.
//! - **Whether the local endpoints still answer.** This gates dispatch only.
//!   `/auth/login`'s password branch and `/auth/forgot-password` still exist
//!   in `saas`; restricting them is tracked separately.
//!
//! Mail TRANSPORT (direct SMTP vs. Bunyip's shared mailer API) is a separate,
//! already-answered question: `MAIL_PROVIDER` selects it independently, and
//! `bunyip` (`ApiMailer`) is a known selection alongside `log` and
//! `smtp` (see [`ProviderKind::known_providers`] below). This module
//! deliberately carries no transport knowledge of its own; see
//! `docs/dev-docs/self-hosted-vs-saas-mail.md`, which documents the two-mode
//! mail data flow in full.
//!
//! # The mode is also the hosting profile
//!
//! Each mode carries a default provider table: one row per [`ProviderKind`],
//! naming the providers that kind starts with and the priority order they
//! resolve in. The table is data ([`SELF_HOSTED_PROVIDER_DEFAULTS`],
//! [`SAAS_PROVIDER_DEFAULTS`]), so a third mode later is a data addition
//! rather than a new `match` at every selection point, and there is no second
//! deployment-shape variable competing with `MOKOSH_DEPLOYMENT_MODE`.
//!
//! The profile supplies defaults and locks nothing. Explicit configuration
//! wins per kind, and [`DeploymentMode::resolve_providers`] records which of
//! the two decided each one ([`EnablementSource`]), so a provider left on by a
//! default is visible in the boot log rather than assumed. The status
//! collector reports the deviations from that record.
//!
//! ## The parse behaviour is split by consequence, deliberately
//!
//! Two functions read one variable with two different failure modes, which is
//! a trap unless the reason is written down, so:
//!
//! - [`DeploymentMode::parse`] and [`DeploymentMode::from_env`] warn and fall
//!   back to `self-hosted` on an unrecognised value. That protects **mail
//!   dispatch**, and the argument the original design made for it still holds: a typo must
//!   not silently stop a self-hosted deployment's password-reset mail, and the
//!   opposite mistake costs a redundant email.
//! - [`DeploymentMode::parse_for_providers`] and
//!   [`DeploymentMode::from_env_for_providers`] refuse an unrecognised value
//!   and name the legal ones. That reasoning does NOT carry to **provider
//!   selection**: there the same typo would silently select a different set of
//!   providers, which is the failure this epic exists to remove, and a boot
//!   that ends with a message naming the legal values is far the cheaper
//!   failure.
//!
//! Call the lenient pair when the answer only gates behaviour that has a safe
//! default; call the strict pair when the answer chooses a provider.

use std::fmt;

use crate::utils::error::{AppError, AppResult};

/// The deployment shape, from `MOKOSH_DEPLOYMENT_MODE`.
///
/// `self-hosted` is the default, and an unset or unrecognised value resolves
/// to it. That direction is deliberate: the failure this ordering protects
/// against is a self-hosted operator's password-reset mail silently not
/// sending because of a typo in an env var, which presents as "the product is
/// broken and nothing says why". The opposite mistake - a SaaS instance
/// sending a reset mail it did not need to - is a redundant email, not a
/// lockout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeploymentMode {
    /// This instance owns its platform identities and its own mail.
    #[default]
    SelfHosted,
    /// Platform identity is federated to Bunyip SSO.
    Saas,
}

impl DeploymentMode {
    /// Read `MOKOSH_DEPLOYMENT_MODE`.
    ///
    /// Not a `FromStr` returning `Err`, because there is no caller that could
    /// do anything useful with a failure: boot has to continue, and the safe
    /// continuation is the self-hosted default. An unrecognised value is
    /// logged at `warn` so a typo is visible in the log rather than only in
    /// the absence of email a week later.
    // SPEC-4.59: mail dispatch's reader falls back to self-hosted on an unrecognized value.
    pub fn from_env() -> Self {
        Self::parse(&raw_from_env())
    }

    /// The strict half, for provider selection: an unrecognised value is a
    /// boot failure naming the legal values rather than a silent fall back to
    /// a different set of providers. See the module doc for why the two
    /// readers disagree on purpose.
    // SPEC-4.60: provider selection's reader errors, naming the accepted values, on an unrecognized value.
    // SPEC-6.37
    pub fn from_env_for_providers() -> AppResult<Self> {
        Self::parse_for_providers(&raw_from_env())
    }

    /// The pure half of [`from_env`](Self::from_env), so the vocabulary is
    /// testable without touching the process environment.
    pub fn parse(raw: &str) -> Self {
        match Self::recognise(raw) {
            Some(mode) => mode,
            None => {
                tracing::warn!(
                    value = %raw.trim(),
                    // SPEC-2.237
                    "unrecognised MOKOSH_DEPLOYMENT_MODE; falling back to self-hosted. \
                     Valid values are `self-hosted` and `saas`",
                );
                Self::SelfHosted
            }
        }
    }

    // SPEC-2.236
    /// The pure half of [`from_env_for_providers`](Self::from_env_for_providers).
    pub fn parse_for_providers(raw: &str) -> AppResult<Self> {
        Self::recognise(raw).ok_or_else(|| {
            AppError::Configuration(format!(
                "MOKOSH_DEPLOYMENT_MODE {:?} is not a known deployment mode; expected \
                 'self-hosted' or 'saas'. Provider selection refuses an unrecognised mode \
                 rather than starting on another profile's providers",
                raw.trim()
            ))
        })
    }

    /// The vocabulary, in one place, so the lenient and the strict reader
    /// cannot come to accept different values.
    // SPEC-4.61: case-insensitive, trimmed; an empty value means self-hosted, same as absent.
    fn recognise(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            // An empty value is what a forwarded-but-unset compose key looks
            // like, so it means "not configured", not "invalid".
            "" | "self-hosted" | "self_hosted" | "selfhosted" => Some(Self::SelfHosted),
            "saas" => Some(Self::Saas),
            _ => None,
        }
    }

    /// Whether platform identity is federated, i.e. whether a mokosh-side
    /// password is something anybody signs in with.
    ///
    /// Read this rather than matching on the variant at call sites: it is the
    /// question every gate is actually asking, and a third mode later would
    /// otherwise have to be added to every `match`.
    pub fn is_saas(self) -> bool {
        matches!(self, Self::Saas)
    }

    /// The mode's default provider table: one row per [`ProviderKind`], in
    /// [`ProviderKind::ALL`] order, each naming its providers in priority
    /// order.
    pub fn default_providers(self) -> &'static [ProviderDefaults] {
        match self {
            Self::SelfHosted => &SELF_HOSTED_PROVIDER_DEFAULTS,
            Self::Saas => &SAAS_PROVIDER_DEFAULTS,
        }
    }

    /// The profile's per-secret provider declarations. Empty for
    /// every profile that declares none, which is the common case.
    ///
    /// This is the pure data accessor. Callers that boot a process read
    /// [`effective_secret_providers`](Self::effective_secret_providers) instead,
    /// so the `MOKOSH_BUNYIP_SECRETS_ENABLED` kill switch can neutralize the
    /// saas-mode bunyip declarations without a redeploy to self-hosted.
    pub fn default_secret_providers(self) -> &'static [SecretProviderDefault] {
        match self {
            Self::SelfHosted => &SELF_HOSTED_SECRET_PROVIDERS,
            Self::Saas => &SAAS_SECRET_PROVIDERS,
        }
    }

    /// The effective per-secret declarations for this boot.
    ///
    /// Returns [`default_secret_providers`](Self::default_secret_providers)
    /// except on saas with the bunyip-secrets toggle off, where it collapses
    /// to the empty table so the keys fall through to the default app-secret
    /// provider (`database`) instead of refusing boot on missing
    /// `BUNYIP_SECRETS_*` credentials.
    ///
    /// Default OFF: a saas boot does NOT reach for bunyip host-secrets unless
    /// `MOKOSH_BUNYIP_SECRETS_ENABLED` is explicitly on. The bunyip
    /// host-secrets protocol is new and needs opt-in per tenant until it is
    /// validated end-to-end.
    pub fn effective_secret_providers(self) -> &'static [SecretProviderDefault] {
        self.effective_secret_providers_with_toggle(bunyip_secrets_enabled_from_env())
    }

    /// Pure half of [`effective_secret_providers`](Self::effective_secret_providers):
    /// the toggle state is passed in rather than read from the process env, so
    /// tests do not touch `MOKOSH_BUNYIP_SECRETS_ENABLED`.
    pub fn effective_secret_providers_with_toggle(
        self,
        bunyip_secrets_enabled: bool,
    ) -> &'static [SecretProviderDefault] {
        if self.is_saas() && !bunyip_secrets_enabled {
            &SELF_HOSTED_SECRET_PROVIDERS
        } else {
            self.default_secret_providers()
        }
    }

    /// One row of that table. Never empty: every kind has a default, which is
    /// what makes "the deployment starts with something" true rather than
    /// dependent on the operator having configured it.
    pub fn default_providers_for(self, kind: ProviderKind) -> &'static [&'static str] {
        self.default_providers()[kind.index()].providers
    }

    // SPEC-2.240
    /// The kind's FIRST default, which is the provider a capability starts on
    /// when the operator configured nothing.
    ///
    /// This exists so a capability module never has to hold a `DeploymentMode`
    /// of its own: the startup wiring reads the profile once and hands each
    /// module the NAME it defaults to. The deployment-mode guard depends on that (only
    /// the auth service and the startup wiring may ask which mode this is),
    /// and the layering is the better shape anyway, since `secrets` and
    /// `storage` care which provider they got, not which deployment shape
    /// chose it.
    pub fn default_provider_for(self, kind: ProviderKind) -> AppResult<&'static str> {
        self.default_providers_for(kind)
            .first()
            .copied()
            .ok_or_else(|| {
                AppError::Configuration(format!(
                    "hosting profile {self} names no {} provider",
                    kind.as_str()
                ))
            })
    }

    /// Resolve the whole table against what the operator explicitly
    /// configured, recording per kind which of the two decided it.
    ///
    /// The profile supplies defaults and locks nothing, so an override always
    /// wins for its kind; the kinds nobody overrode keep the profile's row and
    /// are recorded as such, which is what makes a provider left on by a
    /// default visible rather than assumed.
    // SPEC-4.62: an explicit per-capability override wins for that capability only; the source of each choice is recorded.
    // SPEC-2.241
    pub fn resolve_providers(self, overrides: &ProviderOverrides) -> ProviderSelection {
        let choices = ProviderKind::ALL
            .iter()
            .map(|&kind| match overrides.get(kind) {
                Some(providers) => ProviderChoice {
                    kind,
                    providers: providers.to_vec(),
                    source: EnablementSource::Explicit,
                },
                None => ProviderChoice {
                    kind,
                    providers: self.default_providers_for(kind).to_vec(),
                    source: EnablementSource::Profile,
                },
            })
            .collect();
        ProviderSelection {
            mode: self,
            choices,
        }
    }
}

/// The ONE reader of `MOKOSH_DEPLOYMENT_MODE`, shared by the lenient and the
/// strict entry point so they cannot come to read different variables.
///
/// An absent variable and a blank one collapse here on purpose: a
/// forwarded-but-unset compose key arrives as `""`, and both mean
/// "not configured".
fn raw_from_env() -> String {
    std::env::var("MOKOSH_DEPLOYMENT_MODE").unwrap_or_default()
}

/// The env var that gates saas-mode bunyip per-secret declarations.
pub const BUNYIP_SECRETS_ENABLED_VAR: &str = "MOKOSH_BUNYIP_SECRETS_ENABLED";

/// Parse `MOKOSH_BUNYIP_SECRETS_ENABLED`. Default off: the variable has to be
/// on for a saas boot to demand `BUNYIP_SECRETS_*`.
///
/// Accepted on-values: `true`, `1`, `yes`, case-insensitive and trimmed.
/// Anything else, including an empty or unset value, is off.
pub fn parse_bunyip_secrets_enabled(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes"
    )
}

fn bunyip_secrets_enabled_from_env() -> bool {
    parse_bunyip_secrets_enabled(&std::env::var(BUNYIP_SECRETS_ENABLED_VAR).unwrap_or_default())
}

/// The raw `MOKOSH_DEPLOYMENT_MODE` value, exposed for the fail-loud
/// boot check that refuses to start when an essential deployment-shape var is
/// unset. `main.rs` is deliberately not in the config-provider `ENTRY_POINTS`,
/// so the check reaches through this module (which IS an entry point, because
/// the deployment mode chooses the configuration provider and cannot be
/// resolved through one) instead of reading the environment itself.
///
/// Returns `None` for both an unset variable and a blank one, the same "not
/// configured" shape [`raw_from_env`] already collapses them into.
pub fn raw_deployment_mode() -> Option<String> {
    let raw = raw_from_env();
    if raw.trim().is_empty() {
        None
    } else {
        Some(raw)
    }
}

/// A capability with exactly one selected provider per deployment.
///
/// One variant per capability named by the provider contract. The kind is the trait, a
/// provider is an implementation of it, and a caller cannot tell which is
/// serving it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProviderKind {
    /// Where configuration values come from. Today the only implementation
    /// of the seam is the process environment.
    Configuration,
    /// Where a tenant's secrets live (`crate::secrets`).
    Secrets,
    /// What authenticates a platform principal (`src/modules/auth`).
    Authentication,
    /// What carries outbound mail (`crate::utils::email`).
    Email,
    /// Where stored objects live (`crate::storage`).
    Storage,
}

impl ProviderKind {
    /// Every kind, in the order a profile table lists them and a boot record
    /// logs them.
    pub const ALL: [ProviderKind; 5] = [
        ProviderKind::Configuration,
        ProviderKind::Secrets,
        ProviderKind::Authentication,
        ProviderKind::Email,
        ProviderKind::Storage,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Secrets => "secrets",
            Self::Authentication => "authentication",
            Self::Email => "email",
            Self::Storage => "storage",
        }
    }

    /// Every provider name this kind may name, so a table row or an override
    /// cannot quietly name a provider that does not exist.
    // SPEC-4.1020: providers each kind may name; ProviderKind::ALL order is fixed.
    pub fn known_providers(self) -> &'static [&'static str] {
        match self {
            Self::Configuration => &[provider::ENVIRONMENT],
            Self::Secrets => &[provider::DATABASE, provider::INFISICAL],
            Self::Authentication => &[provider::LOCAL, provider::BUNYIP],
            // `bunyip` (ApiMailer) is a known selection for
            // `MAIL_PROVIDER` even though it is nobody's profile default yet
            // (the `saas` deployment already sends through `smtp`
            // directly); `known_providers` lists what MAY be named, not what
            // a profile row defaults to.
            Self::Email => &[provider::LOG, provider::SMTP, provider::BUNYIP],
            Self::Storage => &[provider::LOCAL, provider::S3],
        }
    }

    /// Position in [`ALL`](Self::ALL), which is also the row order of every
    /// profile table and the slot order of [`ProviderOverrides`].
    fn index(self) -> usize {
        match self {
            Self::Configuration => 0,
            Self::Secrets => 1,
            Self::Authentication => 2,
            Self::Email => 3,
            Self::Storage => 4,
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The provider names, spelled once.
///
/// They are the strings an operator already writes: `SECRET_BACKEND=database`,
/// `STORAGE_BACKEND=s3`. A profile row and an explicit setting therefore name
/// providers in one vocabulary rather than two.
pub mod provider {
    /// Configuration read from the process environment.
    pub const ENVIRONMENT: &str = "environment";
    /// Secrets in this deployment's own Postgres.
    pub const DATABASE: &str = "database";
    /// Secrets in Infisical.
    pub const INFISICAL: &str = "infisical";
    /// This instance's own plane: `users` rows for authentication, the
    /// filesystem for storage.
    pub const LOCAL: &str = "local";
    /// Bunyip: platform identity federated to it as the OP.
    pub const BUNYIP: &str = "bunyip";
    /// Mail written to the log instead of sent (`LogMailer`).
    pub const LOG: &str = "log";
    /// Mail sent through an SMTP relay (`SmtpMailer`).
    pub const SMTP: &str = "smtp";
    /// An S3-compatible object store.
    pub const S3: &str = "s3";
}

/// Providers a deployment cannot run without reaching something outside
/// itself.
///
/// The self-hosted profile names none of them, which is what "the customer
/// image boots and serves with no Bunyip, no Infisical and no object store"
/// means concretely; `the_self_hosted_defaults_need_no_external_service`
/// enforces it.
// SPEC-4.63: the self-hosted profile's defaults name none of these.
pub const EXTERNAL_SERVICE_PROVIDERS: &[&str] = &[
    provider::INFISICAL,
    provider::BUNYIP,
    provider::SMTP,
    provider::S3,
];

/// One row of a profile's default provider table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderDefaults {
    pub kind: ProviderKind,
    /// In priority order: a value resolves to the first enabled provider that
    /// holds it.
    pub providers: &'static [&'static str],
}

// SPEC-2.238
/// The `self-hosted` defaults.
///
/// Every provider here needs no external service, because the customer image
/// has to boot and serve on its own: local files, secrets in the deployment's
/// own Postgres, configuration from the environment, this instance's own
/// `users` rows, and mail to the log until an operator points it at a relay.
pub const SELF_HOSTED_PROVIDER_DEFAULTS: [ProviderDefaults; 5] = [
    ProviderDefaults {
        kind: ProviderKind::Configuration,
        providers: &[provider::ENVIRONMENT],
    },
    ProviderDefaults {
        kind: ProviderKind::Secrets,
        providers: &[provider::DATABASE],
    },
    ProviderDefaults {
        kind: ProviderKind::Authentication,
        providers: &[provider::LOCAL],
    },
    ProviderDefaults {
        kind: ProviderKind::Email,
        providers: &[provider::LOG],
    },
    ProviderDefaults {
        kind: ProviderKind::Storage,
        providers: &[provider::LOCAL],
    },
];

// SPEC-2.239
/// The `saas` defaults.
///
/// Two rows differ from `self-hosted`, and both reflect what the deployed
/// SaaS instance actually runs today (confirmed against the deployment's
/// configuration):
///
/// - authentication: `bunyip` first, with the legacy local path still enabled
///   behind it until the deprecation lands, which is what `create_api_router`
///   already mounts.
/// - email: `smtp`, because the SaaS deployment sets `SMTP_HOST` explicitly
///   (in production: `mail.example.net`), so `MailerConfig::from_env` selects
///   `SmtpMailer` in every real boot. The `log` default was correct only in
///   the sense that it was safe when the deployed value was unknown; with
///   the value confirmed, the profile now names the provider the deployment
///   uses.
///
/// The other three rows (configuration, secrets, storage) still match
/// `self-hosted`. The SaaS deployment sets neither `SECRET_BACKEND` nor
/// `STORAGE_BACKEND`, so both resolve to the code default today, and moving
/// their profile rows would change nothing until the deployment names an
/// alternate provider explicitly. Writing `infisical` or `s3` here without
/// the deployment setting either would boot-fail a deployment that sets
/// neither, because `InfisicalSecretProvider::from_env` (and `S3Provider`)
/// refuse to build without their variables.
// SPEC-4.1021: self-hosted and SaaS default tables; SaaS declares the Google client pair to bunyip.
pub const SAAS_PROVIDER_DEFAULTS: [ProviderDefaults; 5] = [
    ProviderDefaults {
        kind: ProviderKind::Configuration,
        providers: &[provider::ENVIRONMENT],
    },
    ProviderDefaults {
        kind: ProviderKind::Secrets,
        providers: &[provider::DATABASE],
    },
    ProviderDefaults {
        kind: ProviderKind::Authentication,
        providers: &[provider::BUNYIP, provider::LOCAL],
    },
    ProviderDefaults {
        kind: ProviderKind::Email,
        providers: &[provider::SMTP],
    },
    ProviderDefaults {
        kind: ProviderKind::Storage,
        providers: &[provider::LOCAL],
    },
];

/// The secrets a hosting profile declares to a provider OTHER than
/// the one its `ProviderKind::Secrets` row names, as `(secret name, provider
/// name)`.
///
/// A per-secret declaration, not a precedence chain: every secret still has
/// exactly one provider, and this table says which when it is not the
/// process's. It exists because bunyip holds the suite's Google OAuth client
/// and nothing else of Mokosh's: declaring the whole tier to
/// bunyip would leave `SMTP_PASSWORD` and the three invoicing client pairs
/// resolving to nothing.
///
/// Secret NAMES rather than `GovernedSecret` values, for the reason the
/// provider rows are names: this module holds the deployment shape and must
/// not depend on the secret registry, which depends on it.
pub struct SecretProviderDefault {
    pub secret: &'static str,
    pub provider: &'static str,
}

/// `self-hosted` declares none: a self-hosted Mokosh has no bunyip to read
/// from, and its Google client (if it has one) is its own.
pub const SELF_HOSTED_SECRET_PROVIDERS: [SecretProviderDefault; 0] = [];

// SPEC-2.242
/// `saas` reads the Google OAuth client pair from bunyip, which is where an
/// operator sets it once for the whole suite. Both
/// halves, because they are one key over there and a half-declared pair is
/// a boot error.
pub const SAAS_SECRET_PROVIDERS: [SecretProviderDefault; 2] = [
    SecretProviderDefault {
        secret: "GOOGLE_CONTACTS_CLIENT_ID",
        provider: provider::BUNYIP,
    },
    SecretProviderDefault {
        secret: "GOOGLE_CONTACTS_CLIENT_SECRET",
        provider: provider::BUNYIP,
    },
];

/// Who decided a kind's providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnablementSource {
    /// Nobody configured this kind, so the hosting profile's default stands.
    Profile,
    /// The operator configured it, and it overrode the profile.
    Explicit,
}

impl EnablementSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Explicit => "explicit",
        }
    }
}

impl fmt::Display for EnablementSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the operator explicitly configured, per kind.
///
/// A kind with no entry takes the profile's default. This is deliberately not
/// an env reader: each capability already owns the one reader of its own
/// selection variable (`SECRET_BACKEND` in `crate::secrets`, `STORAGE_PROVIDER`
/// in `crate::storage`, `SMTP_HOST` in `crate::utils::email`), and a second
/// reader here is exactly how two parts of one process come to disagree about
/// what is serving a capability. The callers hand over what they resolved, so
/// the record describes the selection rather than re-deriving it.
#[derive(Debug, Clone, Default)]
pub struct ProviderOverrides {
    per_kind: [Option<Vec<&'static str>>; ProviderKind::ALL.len()],
}

impl ProviderOverrides {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an explicit selection for one kind.
    pub fn with(self, kind: ProviderKind, providers: Vec<&'static str>) -> Self {
        self.with_opt(kind, Some(providers))
    }

    /// The same, for a caller holding an `Option` because the capability may
    /// simply not be configured. `None`, and an empty list, both mean "not
    /// configured" and leave the profile's default in place: an override that
    /// enables nothing is not an override, it is a kind nobody set.
    // SPEC-4.1022: an empty provider list is no override.
    pub fn with_opt(mut self, kind: ProviderKind, providers: Option<Vec<&'static str>>) -> Self {
        self.per_kind[kind.index()] = providers.filter(|p| !p.is_empty());
        self
    }

    pub fn get(&self, kind: ProviderKind) -> Option<&[&'static str]> {
        self.per_kind[kind.index()].as_deref()
    }
}

/// One kind's resolved providers and where they came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderChoice {
    pub kind: ProviderKind,
    /// In priority order.
    pub providers: Vec<&'static str>,
    pub source: EnablementSource,
}

/// The resolved provider table for this process: one [`ProviderChoice`] per
/// kind, in [`ProviderKind::ALL`] order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSelection {
    mode: DeploymentMode,
    choices: Vec<ProviderChoice>,
}

impl ProviderSelection {
    pub fn mode(&self) -> DeploymentMode {
        self.mode
    }

    pub fn choices(&self) -> &[ProviderChoice] {
        &self.choices
    }

    /// The resolution for one kind. Total, because [`resolve_providers`]
    /// produces one choice per kind and nothing else constructs this.
    ///
    /// [`resolve_providers`]: DeploymentMode::resolve_providers
    pub fn get(&self, kind: ProviderKind) -> &ProviderChoice {
        &self.choices[kind.index()]
    }

    /// The kind's highest-priority provider: the one that serves unless it
    /// does not hold the value.
    pub fn primary(&self, kind: ProviderKind) -> &'static str {
        self.get(kind).providers[0]
    }

    /// The kinds an operator configured away from the profile. The status
    /// collector reports these; a deployment that configured nothing yields
    /// an empty iterator.
    pub fn deviations(&self) -> impl Iterator<Item = &ProviderChoice> {
        self.choices
            .iter()
            .filter(|c| c.source == EnablementSource::Explicit)
    }

    /// Write the record to the boot log, one line per kind.
    ///
    /// Every kind is logged, not only the deviations: the point of recording
    /// the source is that a provider left on by a default is visible, and a
    /// log that only mentions what was overridden leaves the defaults to be
    /// assumed, which is the state this issue exists to end.
    // SPEC-4.1023: one info line per capability (mode, providers, source), not only deviations.
    pub fn record(&self) {
        for choice in &self.choices {
            tracing::info!(
                mode = %self.mode,
                kind = choice.kind.as_str(),
                providers = %choice.providers.join(","),
                source = choice.source.as_str(),
                "provider selected",
            );
        }
    }
}

impl fmt::Display for DeploymentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SelfHosted => "self-hosted",
            Self::Saas => "saas",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_self_hosted() {
        assert_eq!(DeploymentMode::default(), DeploymentMode::SelfHosted);
        assert!(!DeploymentMode::default().is_saas());
    }

    /// `saas` reads the Google client pair from bunyip and nothing
    /// else, and `self-hosted` reads nothing from bunyip.
    ///
    /// BOTH halves or neither: a half-configured pair is a boot
    /// error, so a table that declared the id to bunyip and left the secret on
    /// the process provider would turn a working deployment into a refusing
    /// one the first time somebody rotated either half.
    #[test]
    fn saas_declares_both_halves_of_the_google_client_to_bunyip() {
        let declared: Vec<(&str, &str)> = DeploymentMode::Saas
            .default_secret_providers()
            .iter()
            .map(|row| (row.secret, row.provider))
            .collect();
        assert_eq!(
            declared,
            vec![
                ("GOOGLE_CONTACTS_CLIENT_ID", provider::BUNYIP),
                ("GOOGLE_CONTACTS_CLIENT_SECRET", provider::BUNYIP),
            ]
        );
        assert!(
            DeploymentMode::SelfHosted
                .default_secret_providers()
                .is_empty(),
            "a self-hosted deployment has no bunyip to read from"
        );
    }

    /// Every per-secret declaration names a provider the parser knows, in
    /// every profile. A name this build cannot parse would refuse boot on the
    /// deployment that uses that profile and nowhere else, which is the worst
    /// place to find out.
    #[test]
    fn every_per_secret_declaration_names_a_real_provider() {
        for mode in [DeploymentMode::SelfHosted, DeploymentMode::Saas] {
            for row in mode.default_secret_providers() {
                crate::app_secrets::AppSecretProviderKind::parse_name(row.provider)
                    .unwrap_or_else(|e| panic!("{mode:?} declares {}: {e}", row.secret));
            }
        }
    }

    /// The kill switch neutralizes the saas-mode bunyip declarations. With
    /// the toggle off a saas boot behaves, for the per-secret table, as if
    /// it were self-hosted: GOOGLE_CONTACTS_* fall through to the default
    /// app-secret provider (`database`) instead of refusing boot on missing
    /// `BUNYIP_SECRETS_*` credentials.
    #[test]
    fn saas_with_the_bunyip_secrets_toggle_off_declares_nothing_to_bunyip() {
        assert!(
            DeploymentMode::Saas
                .effective_secret_providers_with_toggle(false)
                .is_empty(),
            "toggle off collapses the saas table to empty"
        );
        let declared: Vec<(&str, &str)> = DeploymentMode::Saas
            .effective_secret_providers_with_toggle(true)
            .iter()
            .map(|row| (row.secret, row.provider))
            .collect();
        assert_eq!(
            declared,
            vec![
                ("GOOGLE_CONTACTS_CLIENT_ID", provider::BUNYIP),
                ("GOOGLE_CONTACTS_CLIENT_SECRET", provider::BUNYIP),
            ],
            "toggle on restores the saas table"
        );
    }

    #[test]
    fn self_hosted_is_unaffected_by_the_bunyip_secrets_toggle() {
        for enabled in [false, true] {
            assert!(
                DeploymentMode::SelfHosted
                    .effective_secret_providers_with_toggle(enabled)
                    .is_empty(),
                "self-hosted declares none regardless of toggle={enabled}"
            );
        }
    }

    #[test]
    fn parse_bunyip_secrets_enabled_accepts_the_three_truthy_spellings() {
        for raw in ["true", "TRUE", " True ", "1", "yes", "YES"] {
            assert!(parse_bunyip_secrets_enabled(raw), "{raw:?}");
        }
    }

    #[test]
    fn parse_bunyip_secrets_enabled_defaults_off_for_anything_else() {
        for raw in ["", "   ", "false", "0", "no", "off", "on", "nope", "2"] {
            assert!(!parse_bunyip_secrets_enabled(raw), "{raw:?}");
        }
    }

    #[test]
    fn saas_is_recognised_however_it_is_cased_or_padded() {
        for raw in ["saas", "SaaS", "SAAS", "  saas  "] {
            assert_eq!(DeploymentMode::parse(raw), DeploymentMode::Saas, "{raw:?}");
        }
    }

    #[test]
    fn the_self_hosted_spellings_all_resolve() {
        for raw in ["self-hosted", "self_hosted", "selfhosted", "SELF-HOSTED"] {
            assert_eq!(
                DeploymentMode::parse(raw),
                DeploymentMode::SelfHosted,
                "{raw:?}"
            );
        }
    }

    #[test]
    fn an_empty_value_is_not_configured_rather_than_invalid() {
        // Compose forwards every declared key, so a variable the
        // operator left blank arrives as `""` rather than absent. Treating
        // that as a bad value would log a warning on every boot of a stack
        // that is simply not using the flag.
        assert_eq!(DeploymentMode::parse(""), DeploymentMode::SelfHosted);
        assert_eq!(DeploymentMode::parse("   "), DeploymentMode::SelfHosted);
    }

    #[test]
    fn an_unrecognised_value_falls_back_to_self_hosted_not_saas() {
        // The asymmetry is the point. Falling back to `saas` on a typo would
        // silently stop a self-hosted deployment's password-reset mail, which
        // presents to the operator as a broken product with no error anywhere.
        // Falling back to `self-hosted` costs a SaaS instance a redundant
        // email at worst.
        for raw in ["cloud", "hosted", "sass", "true"] {
            assert_eq!(
                DeploymentMode::parse(raw),
                DeploymentMode::SelfHosted,
                "{raw:?}"
            );
        }
    }

    #[test]
    fn the_display_form_round_trips_through_parse() {
        for mode in [DeploymentMode::SelfHosted, DeploymentMode::Saas] {
            assert_eq!(DeploymentMode::parse(&mode.to_string()), mode);
        }
    }

    /// The lenient reader keeps the original fallback; the strict one refuses and
    /// says what it would have accepted. Both halves are asserted together so
    /// the split cannot be half-removed by a later edit.
    #[test]
    fn an_unrecognised_value_is_fatal_for_providers_and_not_for_mail() {
        for raw in ["cloud", "hosted", "sass", "true"] {
            assert_eq!(
                DeploymentMode::parse(raw),
                DeploymentMode::SelfHosted,
                "mail dispatch keeps the warn-and-default for {raw:?}"
            );
            let err = DeploymentMode::parse_for_providers(raw)
                .expect_err("provider selection must refuse {raw:?}")
                .to_string();
            assert!(err.contains("self-hosted"), "{err}");
            assert!(err.contains("saas"), "{err}");
        }
    }

    /// Unset, blank and every recognised spelling stay recognised by the
    /// strict reader too: it refuses typos, not configurations that work.
    #[test]
    fn the_strict_reader_accepts_everything_the_lenient_one_recognises() {
        for raw in ["", "   ", "self-hosted", "self_hosted", "SELF-HOSTED"] {
            assert_eq!(
                DeploymentMode::parse_for_providers(raw).unwrap(),
                DeploymentMode::SelfHosted,
                "{raw:?}"
            );
        }
        assert_eq!(
            DeploymentMode::parse_for_providers("  SaaS ").unwrap(),
            DeploymentMode::Saas
        );
    }

    #[test]
    fn every_profile_has_one_row_per_kind_in_kind_order() {
        for mode in [DeploymentMode::SelfHosted, DeploymentMode::Saas] {
            let table = mode.default_providers();
            assert_eq!(table.len(), ProviderKind::ALL.len(), "{mode}");
            for (row, kind) in table.iter().zip(ProviderKind::ALL) {
                assert_eq!(row.kind, kind, "{mode} rows are in ProviderKind::ALL order");
                assert!(!row.providers.is_empty(), "{mode} {kind} has no default");
                assert_eq!(mode.default_providers_for(kind), row.providers);
            }
        }
    }

    /// A row may not name a provider that does not exist. Without this the
    /// table is prose: it would happily declare `vault` and nothing would say
    /// otherwise until an operator's deployment failed to boot.
    #[test]
    fn every_default_names_a_provider_its_kind_knows() {
        for mode in [DeploymentMode::SelfHosted, DeploymentMode::Saas] {
            for row in mode.default_providers() {
                for name in row.providers {
                    assert!(
                        row.kind.known_providers().contains(name),
                        "{mode} {} names unknown provider {name:?}",
                        row.kind
                    );
                }
            }
        }
    }

    /// The acceptance criterion in executable form: the customer image boots
    /// and serves with no Bunyip, no Infisical and no object store, because
    /// nothing the self-hosted profile enables by default reaches outside the
    /// deployment.
    #[test]
    fn the_self_hosted_defaults_need_no_external_service() {
        for row in DeploymentMode::SelfHosted.default_providers() {
            for name in row.providers {
                assert!(
                    !EXTERNAL_SERVICE_PROVIDERS.contains(name),
                    "self-hosted {} defaults to {name:?}, which needs an external service",
                    row.kind
                );
            }
        }
    }

    /// The `saas` profile reproduces current deployed behaviour, which is why
    /// its rows can be moved off `self-hosted` only after the deployed values
    /// are confirmed. They are: the SaaS deployment mounts
    /// bunyip alongside the legacy local path (already true through
    /// `create_api_router` when the mode is `saas`) AND sets `SMTP_HOST`
    /// explicitly, so `MailerConfig::from_env` selects `SmtpMailer` on every
    /// real boot. Secrets, storage and configuration stay on the self-hosted
    /// row because the deployment sets none of `SECRET_BACKEND`,
    /// `STORAGE_BACKEND` and no configuration provider selection today.
    #[test]
    fn the_saas_defaults_reflect_confirmed_deployed_providers() {
        for kind in ProviderKind::ALL {
            let self_hosted = DeploymentMode::SelfHosted.default_providers_for(kind);
            let saas = DeploymentMode::Saas.default_providers_for(kind);
            match kind {
                ProviderKind::Authentication => {
                    assert_eq!(self_hosted, [provider::LOCAL]);
                    assert_eq!(saas, [provider::BUNYIP, provider::LOCAL]);
                }
                ProviderKind::Email => {
                    assert_eq!(self_hosted, [provider::LOG]);
                    assert_eq!(saas, [provider::SMTP]);
                }
                _ => assert_eq!(saas, self_hosted, "{kind}"),
            }
        }
    }

    #[test]
    fn an_unconfigured_kind_takes_the_profile_default_and_says_so() {
        let selection = DeploymentMode::Saas.resolve_providers(&ProviderOverrides::new());
        for kind in ProviderKind::ALL {
            let choice = selection.get(kind);
            assert_eq!(choice.kind, kind);
            assert_eq!(choice.source, EnablementSource::Profile, "{kind}");
            assert_eq!(
                choice.providers,
                DeploymentMode::Saas.default_providers_for(kind)
            );
        }
        assert_eq!(
            selection.primary(ProviderKind::Authentication),
            provider::BUNYIP
        );
        assert_eq!(selection.deviations().count(), 0);
    }

    #[test]
    fn an_explicit_selection_overrides_the_default_for_its_kind_only() {
        let overrides = ProviderOverrides::new()
            .with(ProviderKind::Secrets, vec![provider::INFISICAL])
            .with(ProviderKind::Storage, vec![provider::S3]);
        let selection = DeploymentMode::SelfHosted.resolve_providers(&overrides);

        assert_eq!(
            selection.get(ProviderKind::Secrets),
            &ProviderChoice {
                kind: ProviderKind::Secrets,
                providers: vec![provider::INFISICAL],
                source: EnablementSource::Explicit,
            }
        );
        assert_eq!(selection.primary(ProviderKind::Storage), provider::S3);
        // Untouched kinds keep the profile, and keep saying they did.
        assert_eq!(
            selection.get(ProviderKind::Email).source,
            EnablementSource::Profile
        );
        assert_eq!(selection.primary(ProviderKind::Email), provider::LOG);

        let deviations: Vec<_> = selection.deviations().map(|c| c.kind).collect();
        assert_eq!(
            deviations,
            [ProviderKind::Secrets, ProviderKind::Storage],
            "only the overridden kinds are deviations"
        );
    }

    /// `None` and an empty list are the same thing: a capability nobody
    /// configured. Recording an empty override as `Explicit` would report a
    /// deviation to nothing and leave `primary` with no provider to name.
    #[test]
    fn an_empty_override_is_not_an_override() {
        let overrides = ProviderOverrides::new()
            .with_opt(ProviderKind::Email, None)
            .with_opt(ProviderKind::Secrets, Some(Vec::new()));
        let selection = DeploymentMode::SelfHosted.resolve_providers(&overrides);
        for kind in [ProviderKind::Email, ProviderKind::Secrets] {
            assert_eq!(
                selection.get(kind).source,
                EnablementSource::Profile,
                "{kind}"
            );
            assert_eq!(
                selection.get(kind).providers,
                DeploymentMode::SelfHosted.default_providers_for(kind)
            );
        }
    }

    /// One reader of the mode variable, the way `crate::secrets` pins one
    /// reader of `SECRET_BACKEND`. Two readers is how the lenient and the
    /// strict entry point come to read different things.
    #[test]
    fn there_is_one_reader_of_the_mode_variable() {
        const SRC: &str = include_str!("deployment.rs");
        assert_eq!(
            SRC.matches(concat!("var(\"MOKOSH_DEPLOYMENT", "_MODE\")"))
                .count(),
            1,
            "MOKOSH_DEPLOYMENT_MODE is read in exactly one place"
        );
    }

    /// AC4: business, portal and diagnostic mail is not identity mail, and
    /// must be untouched by the mode in both directions.
    ///
    /// The regression worth guarding against is a gate placed one level too
    /// high. Put the check in `NotificationsService::dispatch`, in the
    /// dispatcher worker, or behind the `Mailer` trait, and a SaaS tenant
    /// silently stops sending its customers quotes and invoices - a far larger
    /// failure than the one the mode gate set out to fix, and one nothing would
    /// report.
    ///
    /// A source scan rather than fifteen behavioural tests, because what is
    /// being pinned is exactly a negative about WHERE the knowledge lives:
    /// that no module other than the auth service and the startup wiring can
    /// even ask which mode this is. Each of those fifteen dispatch sites
    /// already has its own suite; a second copy here would pin their
    /// behaviour, not this boundary.
    ///
    /// Kept as a lib test so `cargo test --workspace --lib` runs it: this is
    /// a static source scan with no database, so `check.yml` reports an
    /// offender in seconds rather than waiting on `integration.yml`'s
    /// Postgres-backed suite.
    #[test]
    fn only_the_auth_service_and_the_startup_wiring_know_the_deployment_mode() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let src_root = manifest_dir.join("src");
        let mut offenders: Vec<String> = Vec::new();
        let permitted = [
            // Defines the vocabulary.
            "src/utils/deployment.rs",
            // Owns the three gated sites.
            "src/modules/auth/service.rs",
            // Startup wiring: reads the env var and threads it in.
            "src/main.rs",
            "src/api/router.rs",
            // Re-export only.
            "src/utils/mod.rs",
            // Names the variable in the stated reason for its entry
            // in `config::guard::ENTRY_POINTS` (it locates the providers, so
            // it cannot be served by one). Prose, not a consultation: nothing
            // in `src/config/` asks which mode this is, which is why the
            // module takes a provider NAME rather than a `DeploymentMode`.
            "src/config/guard.rs",
            // `FlagDefault::PerProfile` needs the hosting profile to
            // resolve a flag default at read time. Not a mail gate, not a
            // duplicated auth decision: the profile IS one input to the
            // flag's default.
            "src/config/flags.rs",
            // The authentication provider selection reads the
            // profile's default set. Adjacent to `AuthService` but distinct:
            // this module OWNS the enable/available shape the profile drives.
            "src/modules/auth/providers/mod.rs",
            // The status collector reports the hosting profile in
            // the presence matrix, and names every per-kind deviation from
            // it. That reporting is what makes the profile visible to an
            // operator.
            "src/providers/status/mod.rs",
            // The operator CLI resolves the profile's default
            // provider per kind when the caller does not name one, so
            // `provider-status` and its siblings behave the same as the boot
            // record.
            "src/cli/providers.rs",
            // `verify-providers` reproduces main's boot
            // wiring per capability, so it takes the same profile default and
            // resolves it exactly as the startup wiring does. Not a
            // duplicated auth decision, not a mail gate: it is the startup
            // wiring reused in a one-shot the operator runs.
            "src/cli/verify.rs",
        ];

        let mut stack = vec![src_root];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let rel = path
                    .strip_prefix(&manifest_dir)
                    .expect("source path is under the manifest dir")
                    .to_string_lossy()
                    .replace('\\', "/");
                if permitted.contains(&rel.as_str()) {
                    continue;
                }
                let src = std::fs::read_to_string(&path).expect("read source");
                if src.contains("DeploymentMode") || src.contains("MOKOSH_DEPLOYMENT_MODE") {
                    offenders.push(rel);
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "The deployment mode gates mail for the LOCAL platform credential and nothing else. A module \
             that consults the deployment mode is either gating business, portal or diagnostic \
             mail (which must send in both modes), or duplicating a decision that belongs to \
             AuthService. Found in: {offenders:?}"
        );
    }
}

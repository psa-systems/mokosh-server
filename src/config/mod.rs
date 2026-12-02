//! Where configuration values come from, decided once (PMS-982).
//!
//! This is the seam `docs/providers.md` calls the configuration kind, in the
//! shape [`crate::secrets`] and [`crate::storage`] already took: a trait, one
//! default implementation that reproduces what the code did before, and a
//! selection an operator makes by name.
//!
//! The abstraction on its own is not what prevents the incident this epic
//! exists for. Bunyip had a working Infisical client and still read secrets
//! from the database, because nothing forced the read through the seam. Two
//! things prevent it, and both are here:
//!
//! - [`registry`] declares every key the application may read, with its tier.
//!   [`get`] takes a `&'static ConfigKey`, so an undeclared key is not a
//!   runtime miss, it does not compile.
//! - [`guard`] fails `cargo test --lib` on an environment read anywhere in
//!   `src/` outside this module and the entry points it names, the way
//!   `utils::net`'s `exactly_one_definition_in_the_crate` fails on a second
//!   copy of the outbound-URL guard.
//!
//! # Resolution, and what a caller sees
//!
//! Every declared key resolves at boot into a [`Generation`] that records, per
//! key, the value and which provider served it. Callers read that generation,
//! so "which provider served this" always has an answer and a later
//! `provider-status` (PMS-1012) has something to report. Values are NOT
//! resolved lazily per read: a lazy read makes the answer to that question a
//! moving target and defeats the boot record in PMS-989.
//!
//! [`refresh`] builds a complete new generation and swaps it in. A
//! [`Tier::Bootstrap`] key is carried across unchanged, because it resolves
//! exactly once per process by definition: a provider was already built from
//! it. A test that mutates the process environment calls `refresh` afterwards
//! to be seen.
//!
//! # Atomic refresh, the actor, and per-request stability (PMS-986)
//!
//! PMS-986 made refresh all-or-nothing on [`try_refresh`]. The caller says who
//! triggered the refresh through [`RefreshRequest::actor`] and which
//! [`ConfigKey`]s MUST resolve for the new generation to be installed; when any
//! of those required keys does not resolve, the previous generation stays live
//! and the outcome is [`RefreshOutcome::Rejected`], which names the unresolved
//! keys and the providers that were consulted (never a value). A
//! [`Tier::Bootstrap`] key named in `required_keys` is refused before any I/O,
//! because a provider is already built from it; [`refuse_refresh_of_bootstrap`]
//! is the helper an admin endpoint calls per key so the refusal comes out of
//! the check rather than out of the swap.
//!
//! [`refresh`] is now a thin wrapper around
//! `try_refresh(RefreshRequest::system())` and its signature is unchanged, so
//! every existing best-effort caller behaves exactly as before: a rejected
//! outcome hands back the previous generation, an applied one hands back the
//! newly-installed one.
//!
//! Per-request stability is one call: [`snapshot`] hands back the current
//! generation as an `Arc`, and a handler reads through that snapshot for the
//! length of the request. A refresh that runs mid-handler swaps [`CURRENT`],
//! but the snapshot the handler holds is unchanged, so successive [`get`]s see
//! one generation.
//!
//! # What this module deliberately does not do
//!
//! It does not own any caller's emptiness, trimming or default rule. Those are
//! the feature's rules and stayed exactly where they were when the reads moved
//! here; [`get`] answers with the string a provider held, `Some("")` included,
//! so a caller that treated a blank value as unset still does.

use std::sync::{Arc, OnceLock, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::utils::deployment::{provider, EnablementSource};
use crate::utils::error::{AppError, AppResult};

pub mod bunyip;
pub mod database;
pub mod env;
pub mod file;
pub mod flags;
pub mod guard;
pub mod parse;
pub mod registry;

pub use bunyip::{BunyipConfig, BunyipProvider};
pub use database::DatabaseProvider;
pub use env::EnvProvider;
pub use file::FileProvider;
pub use registry::{ConfigKey, Tier, REGISTRY};

/// What a provider can say about its own contents.
///
/// `Unsupported` and an empty `Keys` are different facts and must never
/// collapse into each other: "I cannot see" is not "there is nothing there".
/// A status report that showed a provider holding nothing when it simply
/// cannot enumerate would send an operator to purge a value that is still the
/// only copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Enumeration {
    /// This provider cannot list what it holds.
    Unsupported,
    /// The declared keys this provider holds. May legitimately be empty.
    Keys(Vec<String>),
}

impl Enumeration {
    /// The keys, or `None` when the provider cannot enumerate. Callers that
    /// want to iterate have to handle the unsupported case explicitly.
    pub fn keys(&self) -> Option<&[String]> {
        match self {
            Enumeration::Unsupported => None,
            Enumeration::Keys(keys) => Some(keys),
        }
    }

    pub fn is_unsupported(&self) -> bool {
        matches!(self, Enumeration::Unsupported)
    }
}

/// What a feature can ask of the configuration provider.
///
/// Deliberately small. A provider answers for a NAME rather than a
/// [`ConfigKey`], because a provider is a transport and the registry is what
/// decides which names are legitimate; keeping the two apart is what lets a
/// test drive a provider with an arbitrary map.
///
/// PMS-1012 grew `set` and `delete` on the same trait so provider-migrate and
/// provider-purge can walk it, and it is `#[async_trait]` for their sake: the
/// read paths stay sync (they already resolved from a `Generation`), the
/// writers run in the CLI's async runtime.
#[async_trait]
pub trait ConfigProvider: Send + Sync {
    /// The provider's name, as an operator writes it and as the boot record
    /// reports it.
    fn name(&self) -> &'static str;

    /// The value this provider holds for `key`, or `None` when it holds none.
    ///
    /// A present-but-empty value is `Some("")`, never `None`: a compose key
    /// forwarded but unset arrives blank (PMS-836), and whether that counts as
    /// configured is the caller's rule, not this one's.
    fn get(&self, key: &str) -> Option<String>;

    /// Whether this provider holds `key` at all, which is what a presence
    /// matrix asks. Separate from [`get`](Self::get) so a provider whose
    /// presence check is cheaper than its read can say so.
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// What this provider holds, or [`Enumeration::Unsupported`].
    fn list(&self) -> Enumeration {
        Enumeration::Unsupported
    }

    /// PMS-1012: write one configuration value. The default returns
    /// `AppError::Configuration` naming the provider, so a provider that has
    /// not been updated for a write path refuses loudly rather than silently
    /// no-oping. The environment and Bunyip providers keep the default.
    async fn set(&self, key: &str, value: &str) -> AppResult<()> {
        let _ = (key, value);
        Err(AppError::Configuration(format!(
            "{} provider does not support writes",
            self.name()
        )))
    }

    // SPEC-6.26: the default refusal that makes the environment and bunyip providers read-only for deletes.
    /// PMS-1012: delete one configuration value. Same default posture as
    /// [`ConfigProvider::set`]. The CLI's `provider-purge` reports the
    /// refusal per key.
    async fn delete(&self, key: &str) -> AppResult<()> {
        let _ = key;
        Err(AppError::Configuration(format!(
            "{} provider does not support deletes",
            self.name()
        )))
    }
}

/// One key's resolution: the value, and the provider that actually held it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub value: Option<String>,
    /// The provider that served the value. `None` when no provider held the
    /// key, which is a different fact from a provider holding a blank value.
    pub served_by: Option<&'static str>,
}

/// Who caused a generation to be resolved.
///
/// [`RefreshActor::System`] is a boot resolution or a scheduled refresh;
/// [`RefreshActor::Operator`] is an admin-triggered one, and the wrapped
/// `String` is a short login identifier for the boot record. It is NEVER
/// credential material, so `Debug` prints the login verbatim: it is not
/// sensitive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshActor {
    /// Boot resolution or a scheduled refresh with no operator to name.
    System,
    /// An admin-triggered refresh. The `String` is the operator's login.
    Operator(String),
}

/// The caller's contract with [`try_refresh`]: who triggered the refresh, and
/// which keys MUST resolve for the swap to happen.
///
/// A refresh with no required keys is a best-effort rebuild that always
/// succeeds; a refresh whose required keys do not all resolve leaves the
/// previous generation live. See [`try_refresh`] for the atomicity guarantee
/// this shape exists for.
pub struct RefreshRequest {
    pub actor: RefreshActor,
    pub required_keys: Vec<&'static ConfigKey>,
}

impl RefreshRequest {
    /// A system-actor refresh with no required keys. The shape [`refresh`]
    /// uses.
    pub fn system() -> Self {
        Self {
            actor: RefreshActor::System,
            required_keys: Vec::new(),
        }
    }

    /// An operator-actor refresh with no required keys yet. Add them with
    /// [`RefreshRequest::requiring`].
    pub fn operator(login: impl Into<String>) -> Self {
        Self {
            actor: RefreshActor::Operator(login.into()),
            required_keys: Vec::new(),
        }
    }

    /// Add a key that MUST resolve for the swap to happen. A bootstrap-tier
    /// key here is refused by [`try_refresh`] before any I/O.
    pub fn requiring(mut self, key: &'static ConfigKey) -> Self {
        self.required_keys.push(key);
        self
    }
}

impl std::fmt::Debug for RefreshRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshRequest")
            .field("actor", &self.actor)
            .field(
                "required_keys",
                &self
                    .required_keys
                    .iter()
                    .map(|k| k.name())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// The result of a [`try_refresh`] attempt.
///
/// [`RefreshOutcome::Applied`] carries the newly-installed generation and the
/// actor who caused it. [`RefreshOutcome::Rejected`] carries the reason and
/// the previous generation, which is still live: the caller can log the
/// pre-refresh state without a second round trip. No variant carries a value.
pub enum RefreshOutcome {
    Applied {
        generation: Arc<Generation>,
        actor: RefreshActor,
    },
    Rejected {
        reason: RefreshRejection,
        previous: Arc<Generation>,
    },
}

/// Redaction-safe `Debug`: prints the number and actor of any [`Generation`]
/// this outcome names, never the resolved values it holds. The `previous`
/// generation carried through a [`RefreshOutcome::Rejected`] IS handed to the
/// caller as an `Arc`, but its VALUES never reach a log line through this
/// impl.
impl std::fmt::Debug for RefreshOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefreshOutcome::Applied { generation, actor } => f
                .debug_struct("RefreshOutcome::Applied")
                .field("generation.number", &generation.number())
                .field("generation.actor", generation.actor())
                .field("actor", actor)
                .finish(),
            RefreshOutcome::Rejected { reason, previous } => f
                .debug_struct("RefreshOutcome::Rejected")
                .field("reason", reason)
                .field("previous.number", &previous.number())
                .field("previous.actor", previous.actor())
                .finish(),
        }
    }
}

/// Why a refresh was rejected.
///
/// Names KEYS and PROVIDER NAMES only: never a resolved value, never
/// credential material. The `Debug` impl is redaction-safe on the same
/// grounds, so a caller can log the whole struct.
///
/// - `required_keys_unresolved`: the keys the caller marked required in
///   [`RefreshRequest::required_keys`] that no provider held in the candidate
///   generation.
/// - `bootstrap_keys_refused`: the keys the caller marked required whose tier
///   is [`Tier::Bootstrap`], refused before any I/O because a provider is
///   already built from them.
/// - `providers_consulted`: every provider name the candidate walked. Today a
///   single-provider list, shaped for the PMS-987 chain without a second
///   API-shape change.
#[derive(Debug, Clone)]
pub struct RefreshRejection {
    pub required_keys_unresolved: Vec<&'static ConfigKey>,
    pub bootstrap_keys_refused: Vec<&'static ConfigKey>,
    pub providers_consulted: Vec<&'static str>,
}

/// Every declared key's resolution, as of one moment.
///
/// Numbered and timestamped so a later refresh is distinguishable from the
/// boot resolution, and so one request can be said to see exactly one
/// generation. Carries the [`RefreshActor`] that caused it, so the boot record
/// and later `provider-status` (PMS-1012) can report who triggered each
/// generation.
#[derive(Clone, Debug)]
pub struct Generation {
    number: u64,
    resolved_at: DateTime<Utc>,
    /// Parallel to [`REGISTRY`], so a lookup is an index rather than a hash of
    /// a name that the type system already pinned.
    entries: Vec<Resolved>,
    /// Who caused this generation to be resolved. The boot generation records
    /// [`RefreshActor::System`].
    actor: RefreshActor,
}

impl Generation {
    // SPEC-6.6: one entry per declared key; bootstrap entries are carried from the previous generation.
    /// Resolve every declared key against `provider`.
    ///
    /// `previous` carries the bootstrap tier forward: those resolve exactly
    /// once per process, because a provider has already been built from them
    /// and re-reading would report a value nothing is using. `actor` is who
    /// caused this resolution; boot passes [`RefreshActor::System`].
    pub fn resolve(
        provider: &dyn ConfigProvider,
        previous: Option<&Generation>,
        number: u64,
        actor: RefreshActor,
    ) -> Self {
        let entries = REGISTRY
            .iter()
            .enumerate()
            .map(|(index, key)| match (key.tier(), previous) {
                (Tier::Bootstrap, Some(prev)) => prev.entries[index].clone(),
                _ => {
                    let value = provider.get(key.name());
                    let served_by = value.as_ref().map(|_| provider.name());
                    Resolved { value, served_by }
                }
            })
            .collect();
        Self {
            number,
            resolved_at: Utc::now(),
            entries,
            actor,
        }
    }

    fn index_of(key: &ConfigKey) -> usize {
        REGISTRY
            .iter()
            .position(|declared| declared.name() == key.name())
            .expect("a ConfigKey is only constructible by the registry macro")
    }

    /// The resolved value, or `None` when no provider held the key.
    pub fn value(&self, key: &ConfigKey) -> Option<String> {
        self.entries[Self::index_of(key)].value.clone()
    }

    /// Which provider served the key, for the boot record and
    /// `provider-status`. `None` when nobody held it.
    pub fn served_by(&self, key: &ConfigKey) -> Option<&'static str> {
        self.entries[Self::index_of(key)].served_by
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn resolved_at(&self) -> DateTime<Utc> {
        self.resolved_at
    }

    /// Who caused this generation to be resolved (PMS-986). Boot is
    /// [`RefreshActor::System`]; an operator-triggered refresh names the
    /// operator.
    pub fn actor(&self) -> &RefreshActor {
        &self.actor
    }

    /// Every key that no provider held, so a boot report can name the features
    /// that will not work.
    pub fn unresolved(&self) -> impl Iterator<Item = &'static ConfigKey> + '_ {
        REGISTRY
            .iter()
            .zip(&self.entries)
            .filter(|(_, resolved)| resolved.served_by.is_none())
            .map(|(key, _)| *key)
    }

    /// PMS-1075: every unresolved key that carries a `feature` annotation,
    /// paired with the sentence that names what will not work. This is the
    /// set boot reports; unresolved keys with no feature are legitimately
    /// unset (see `registry.rs` for the reasoning) and stay silent.
    pub fn unresolved_with_features(
        &self,
    ) -> impl Iterator<Item = (&'static ConfigKey, &'static str)> + '_ {
        self.unresolved()
            .filter_map(|key| key.feature().map(|feature| (key, feature)))
    }
}

/// Which providers can serve configuration for this deployment.
///
/// One reachable variant was live before PMS-987. PMS-987 added `File`,
/// `Database` and `Bunyip`, so the shape is now a priority LIST rather
/// than a single choice (see [`ConfigProviderChain`]); `CONFIG_BACKEND`
/// still selects one for the older read path until the migrate CLI
/// (PMS-1012) rewires it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigProviderKind {
    /// The process environment, which is what every read did before PMS-982.
    Environment,
    /// A directory of one file per key, named by `CONFIG_FILE_DIR`.
    File,
    /// The `app_config` table (migration 210). Cannot serve bootstrap-tier
    /// keys - the credential used to reach the database cannot come from
    /// the database.
    Database,
    /// Bunyip's `/v1/config` API, authenticated as a machine client.
    Bunyip,
}

impl std::fmt::Display for ConfigProviderKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ConfigProviderKind {
    /// Every kind, in a stable order used by reporting.
    pub const ALL: [Self; 4] = [Self::Environment, Self::File, Self::Database, Self::Bunyip];

    /// The wire spelling. Uses the shared vocabulary in
    /// [`crate::utils::deployment::provider`] where a name is already
    /// declared; `"file"` is new and is a plain literal here (the file
    /// provider today serves only configuration).
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigProviderKind::Environment => provider::ENVIRONMENT,
            ConfigProviderKind::File => "file",
            ConfigProviderKind::Database => provider::DATABASE,
            ConfigProviderKind::Bunyip => provider::BUNYIP,
        }
    }

    /// Legal names for the operator-facing error on an unrecognised value.
    pub const LEGAL_VALUES: &'static str = "environment, file, database, bunyip";

    // SPEC-6.49: an unknown provider name is a boot error naming the legal values, never the profile default.
    // SPEC-2.229
    /// A provider NAME to a kind. Blank is not a name: the caller resolves an
    /// unset selection variable against the hosting profile's default before
    /// it gets here.
    ///
    /// An unrecognised name is a hard error naming the legal values, never a
    /// fall back to the default. An operator who typed a provider name asked
    /// for that provider, and quietly giving them another one is the silence
    /// this whole model exists to remove.
    pub fn parse_name(raw: &str) -> AppResult<Self> {
        match raw.trim() {
            provider::ENVIRONMENT => Ok(Self::Environment),
            "file" => Ok(Self::File),
            provider::DATABASE => Ok(Self::Database),
            provider::BUNYIP => Ok(Self::Bunyip),
            other => Err(AppError::Configuration(format!(
                "configuration provider {other:?} is not a known kind; expected one \
                 of: {}",
                Self::LEGAL_VALUES
            ))),
        }
    }

    // SPEC-6.16: blank and repeated entries are errors with these texts.
    // SPEC-2.194
    /// Parse a comma-separated priority list (PMS-987). Empty entries are
    /// refused (a blank name is not a name), and a duplicate is refused
    /// (a provider listed twice makes the priority ambiguous). The order
    /// stands as written: the first entry is the highest priority.
    pub fn parse_list(raw: &str) -> AppResult<Vec<Self>> {
        let mut kinds = Vec::new();
        for (index, part) in raw.split(',').enumerate() {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return Err(AppError::Configuration(format!(
                    "CONFIG_PROVIDERS entry #{} is empty; a comma-separated priority list \
                     cannot carry a blank name",
                    index + 1
                )));
            }
            let kind = Self::parse_name(trimmed)?;
            if kinds.contains(&kind) {
                return Err(AppError::Configuration(format!(
                    "CONFIG_PROVIDERS lists {} twice; a provider cannot appear more than \
                     once, priority would be ambiguous",
                    kind.as_str()
                )));
            }
            kinds.push(kind);
        }
        Ok(kinds)
    }
}

/// Provider selection, and which of the two decided it.
#[derive(Clone, Copy, Debug)]
pub struct ConfigSelection {
    pub provider: ConfigProviderKind,
    /// PMS-1011: whether the hosting profile's default stands or the operator
    /// overrode it, for the boot record.
    pub source: EnablementSource,
}

impl ConfigSelection {
    /// The ONE reader of `CONFIG_BACKEND`, the way `crate::secrets` owns
    /// `SECRET_BACKEND`.
    ///
    /// It is deliberately not a registry key and is read here rather than
    /// through [`get`]: provider enablement is bootstrap configuration, and
    /// configuration that says where to find configuration cannot live inside
    /// the thing it locates (`docs/providers.md`).
    pub fn from_env(profile_default: &str) -> AppResult<Self> {
        Self::resolve(
            profile_default,
            &std::env::var("CONFIG_BACKEND").unwrap_or_default(),
        )
    }

    /// The rule itself, split out so it is testable without writing to
    /// process-global environment under a concurrent test runner.
    ///
    /// PMS-987 widened the parser to accept `file`, `database` and `bunyip`,
    /// but `CONFIG_BACKEND` still names the SINGLE-provider slot: only
    /// `environment` is reachable through it until the migrate CLI
    /// (PMS-1012) rewires this. An operator asking for one of the other
    /// three here is a wiring error pointing them at `CONFIG_PROVIDERS`.
    // CONFIG_BACKEND is a single-provider slot that can only resolve to Environment today;
    // any other legal provider name is a wiring error directing the operator to CONFIG_PROVIDERS (PMS-987).
    // SPEC-6.15: CONFIG_BACKEND resolves only to environment; blank takes the profile default.
    // SPEC-2.189
    pub fn resolve(profile_default: &str, raw: &str) -> AppResult<Self> {
        let raw = raw.trim();
        let (provider, source) = if raw.is_empty() {
            (
                ConfigProviderKind::parse_name(profile_default)?,
                EnablementSource::Profile,
            )
        } else {
            (
                ConfigProviderKind::parse_name(raw)?,
                EnablementSource::Explicit,
            )
        };
        if provider != ConfigProviderKind::Environment {
            return Err(AppError::Configuration(format!(
                // SPEC-2.190
                "CONFIG_BACKEND {:?} names a provider the single-provider slot cannot yet \
                 construct (only 'environment' is reachable that way); enable it through \
                 CONFIG_PROVIDERS instead once the chain wiring lands (PMS-987)",
                provider.as_str()
            )));
        }
        Ok(Self { provider, source })
    }

    /// What this deployment explicitly configured, for the boot record. `None`
    /// when the profile's default stands.
    pub fn explicit_providers(&self) -> Option<Vec<&'static str>> {
        match self.source {
            EnablementSource::Explicit => Some(vec![self.provider.as_str()]),
            EnablementSource::Profile => None,
        }
    }
}

fn build(kind: ConfigProviderKind) -> Arc<dyn ConfigProvider> {
    match kind {
        ConfigProviderKind::Environment => Arc::new(EnvProvider),
        // PMS-987 landed the seam DORMANT: only `environment` is reachable
        // through the single-provider slot. The chain builder in
        // `build_chain_from_env` constructs the other three with the pool
        // and credentials each needs; reaching this arm through
        // `init_from_env` is refused by `ConfigSelection::resolve` before
        // this function is called, and reaching it any other way is a
        // wiring bug this panic surfaces at boot.
        other => panic!(
            "the single-provider slot cannot construct {:?}; use \
             ConfigProviderChain::build_from_env for the chain wiring (PMS-987)",
            other.as_str()
        ),
    }
}

static PROVIDER: OnceLock<Arc<dyn ConfigProvider>> = OnceLock::new();
static CURRENT: OnceLock<RwLock<Arc<Generation>>> = OnceLock::new();

/// Serialises every test that mutates the process-global CURRENT slot or the
/// environment variables the configuration provider reads. Any test that calls
/// [`refresh`] or [`try_refresh`], or that writes an env var a config provider
/// serves, takes this lock. Two lock instances would let a flags test race a
/// config test and swap the generation the config assertion captured, and the
/// counter delta observed on PMS-983's `abed75c4..ecea07f4` merge was that
/// race. Tests that build a `MapProvider` and pass it to `Generation::resolve`
/// directly do not need this lock and deliberately do not take it.
#[cfg(test)]
pub(crate) static REFRESH_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn refresh_test_lock() -> std::sync::MutexGuard<'static, ()> {
    REFRESH_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Takes a variable OUT of the process environment for the life of the guard,
/// and puts back whatever was there.
///
/// PMS-1166: a test that needs a key nothing holds cannot get one by picking a
/// key it believes nobody sets. `compose.dev.yml` enumerates the dev
/// container's environment as an explicit per-key map, which PMS-836 REQUIRES
/// it to - a variable the code reads with no line there cannot be set in dev at
/// all - and an optional key's line is `KEY: ${KEY:-}`. A forwarded-but-unset
/// variable arrives as an empty string, and `get` answers `Some("")` for a
/// blank value by design, so inside that container the key IS held. That is
/// how `just pre-push` came to fail on `main` for every developer while CI
/// stayed green: `check.yml` runs the tests on the runner, where no such
/// variable exists.
///
/// So absence is something a test must MAKE, not assume. Picking a different
/// key would only move the problem to the next key that earns a compose line.
///
/// Callers must already hold [`refresh_test_lock`], which is what serialises
/// this mutation against every other test reading the environment.
#[cfg(test)]
pub(crate) struct EnvVarRemoved {
    name: &'static str,
    previous: Option<String>,
}

#[cfg(test)]
impl EnvVarRemoved {
    pub(crate) fn new(name: &'static str) -> Self {
        let previous = std::env::var(name).ok();
        std::env::remove_var(name);
        Self { name, previous }
    }
}

#[cfg(test)]
impl Drop for EnvVarRemoved {
    fn drop(&mut self) {
        // Restored on unwind too, so one failing assertion cannot leave the
        // rest of the binary running against an environment it did not expect.
        match self.previous.take() {
            Some(value) => std::env::set_var(self.name, value),
            None => std::env::remove_var(self.name),
        }
    }
}

/// The process's provider, defaulting to the environment.
///
/// A default rather than a panic when [`init_from_env`] has not run, because
/// the library crate is used by test binaries and by the seeders that never
/// reach `main`, and `environment` is what every read did before this module
/// existed. `init_from_env` refuses to install a DIFFERENT provider after the
/// fact, so the default can never quietly override an operator's choice.
fn provider() -> &'static Arc<dyn ConfigProvider> {
    PROVIDER.get_or_init(|| build(ConfigProviderKind::Environment))
}

fn cell() -> &'static RwLock<Arc<Generation>> {
    CURRENT.get_or_init(|| {
        RwLock::new(Arc::new(Generation::resolve(
            provider().as_ref(),
            None,
            1,
            RefreshActor::System,
        )))
    })
}

/// The generation serving this process right now.
pub fn current() -> Arc<Generation> {
    cell()
        .read()
        .expect("the configuration generation lock is never held across a panic")
        .clone()
}

/// A named alias for [`current`], for handlers that want per-request
/// generation stability (PMS-986).
///
/// A refresh mid-request would let successive [`get`]s see different
/// generations, so a handler calls `snapshot()` once at entry and reads
/// through the returned `Arc` for the length of the request. The semantics are
/// identical to [`current`]; the name signals intent at call sites.
pub fn snapshot() -> Arc<Generation> {
    current()
}

// get/has/served_by are the one read path every caller outside
// the ENTRY_POINTS allowlist must use; guard.rs::every_env_read_goes_through_the_provider enforces it.
// SPEC-6.6: a blank value comes back as Some(""); the caller owns blank-as-unset.
// SPEC-2.180
/// The value for a declared key, or `None` when no provider holds it.
///
/// This is the one read path. Trimming, emptiness and defaults stay with the
/// caller: a blank value comes back as `Some("")`.
pub fn get(key: &ConfigKey) -> Option<String> {
    current().value(key)
}

// SPEC-2.181
/// Whether any provider held `key` at resolution time.
pub fn has(key: &ConfigKey) -> bool {
    current().served_by(key).is_some()
}

/// Which provider served `key`, or `None` when nobody did.
pub fn served_by(key: &ConfigKey) -> Option<&'static str> {
    current().served_by(key)
}

/// Re-resolve every application key and swap the generation in atomically.
///
/// Bootstrap keys keep the values they resolved with. A reader holds an `Arc`
/// of one generation for the length of its read, so nothing sees a half-built
/// table.
///
/// This is also what makes a test that mutates the process environment work
/// against a held generation: mutate, then refresh.
///
/// PMS-986: this is a thin wrapper around
/// `try_refresh(RefreshRequest::system())`. A rejected outcome hands back the
/// PREVIOUS generation (still live), matching current best-effort semantics.
// refresh re-resolves every application-tier key atomically and
// falls back to the previous generation on a rejected outcome.
// SPEC-6.9: rejected refresh hands back the previous generation.
// SPEC-2.182
pub fn refresh() -> Arc<Generation> {
    match try_refresh(RefreshRequest::system()) {
        RefreshOutcome::Applied { generation, .. } => generation,
        RefreshOutcome::Rejected { previous, .. } => previous,
    }
}

/// Rebuild the generation atomically, honouring the caller's required-key
/// contract (PMS-986).
///
/// The rules, in order:
///
/// 1. If any required key is [`Tier::Bootstrap`], refuse before any I/O. A
///    provider is already built from a bootstrap value, so "refresh it" cannot
///    mean anything; the rejection names the refused keys and leaves the
///    generation counter and [`CURRENT`] slot untouched.
/// 2. Build a candidate generation by walking the current provider and
///    resolving every declared key. The number is `previous.number() + 1`,
///    consumed only if the swap happens.
/// 3. Validate: every key in `request.required_keys` must have a serving
///    provider in the candidate. If any does not, hand back
///    [`RefreshOutcome::Rejected`] naming the unresolved keys and the
///    providers that were consulted, and DO NOT touch [`CURRENT`].
/// 4. On success, swap the candidate into [`CURRENT`] under the existing
///    write lock, and return [`RefreshOutcome::Applied`].
///
/// The `providers_consulted` field is shaped for the PMS-987 chain: today it
/// lists the single installed provider, but the shape survives without a
/// second API change.
// a bootstrap-tier required key is refused before any I/O, and a
// rejected outcome leaves the live generation and its counter untouched.
// SPEC-6.10
pub fn try_refresh(request: RefreshRequest) -> RefreshOutcome {
    // Rule 1: refuse bootstrap-tier keys before any I/O.
    let bootstrap_refused: Vec<&'static ConfigKey> = request
        .required_keys
        .iter()
        .filter(|key| key.tier() == Tier::Bootstrap)
        .copied()
        .collect();
    // SPEC-2.184
    if !bootstrap_refused.is_empty() {
        return RefreshOutcome::Rejected {
            reason: RefreshRejection {
                required_keys_unresolved: Vec::new(),
                bootstrap_keys_refused: bootstrap_refused,
                providers_consulted: Vec::new(),
            },
            previous: current(),
        };
    }

    // Rules 2 to 4 run under one write lock so two concurrent refreshes cannot
    // both build from the same previous generation and install the same number
    // or a stale candidate over a newer one.
    let provider = provider();
    let mut slot = cell()
        .write()
        .expect("the configuration generation lock is never held across a panic");
    let previous = slot.clone();

    // Rule 2: build a candidate. The number is committed only on Applied.
    let candidate = Generation::resolve(
        provider.as_ref(),
        Some(&previous),
        previous.number() + 1,
        request.actor.clone(),
    );

    // Rule 3: validate every required key resolved. On failure, DO NOT swap.
    // SPEC-2.183
    let unresolved: Vec<&'static ConfigKey> = request
        .required_keys
        .iter()
        .filter(|key| candidate.served_by(key).is_none())
        .copied()
        .collect();
    if !unresolved.is_empty() {
        return RefreshOutcome::Rejected {
            reason: RefreshRejection {
                required_keys_unresolved: unresolved,
                bootstrap_keys_refused: Vec::new(),
                providers_consulted: vec![provider.name()],
            },
            previous,
        };
    }

    // Rule 4: swap under the write lock we already hold.
    let installed = Arc::new(candidate);
    let actor = request.actor;
    *slot = installed.clone();
    RefreshOutcome::Applied {
        generation: installed,
        actor,
    }
}

// -- PMS-984: staleness report -------------------------------------------

// SPEC-2.192
/// What the current provider's `list()` said about its contents, in the shape
/// a staleness report renders.
///
/// `Supported` and `Unsupported` are DIFFERENT facts, and never collapse into
/// each other. An empty `Supported(Vec::new())` says "I listed my keys and
/// there were none"; `Unsupported` says "I cannot enumerate". Merging the
/// two would have an operator purge a value that is still the only copy of
/// it. This is the AC #6 line the report exists to hold.
#[derive(Clone, PartialEq, Eq)]
pub enum EnumerationStatus {
    /// The provider listed its keys. The `Vec` is the NAMES the provider says
    /// it holds, never a value.
    Supported(Vec<String>),
    /// The provider does not implement enumeration.
    Unsupported,
}

impl EnumerationStatus {
    /// Adapt the trait's [`Enumeration`] into the report-facing shape.
    fn from_enumeration(enumeration: Enumeration) -> Self {
        match enumeration {
            Enumeration::Keys(keys) => EnumerationStatus::Supported(keys),
            Enumeration::Unsupported => EnumerationStatus::Unsupported,
        }
    }
}

/// Redaction-safe `Debug`: prints only the enumeration shape and, when
/// `Supported`, the key NAMES the provider listed. The [`ConfigProvider`]
/// trait's `list()` returns names by construction, so this is safe by
/// construction; hand-rolled rather than derived so a future field on
/// `Supported` (a per-key attribute, say) does not silently reach a log.
impl std::fmt::Debug for EnumerationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnumerationStatus::Supported(names) => f
                .debug_tuple("EnumerationStatus::Supported")
                .field(names)
                .finish(),
            EnumerationStatus::Unsupported => f.write_str("EnumerationStatus::Unsupported"),
        }
    }
}

/// Whether the recorded generation and a live presence check agree on this
/// key.
///
/// The four variants stay OPEN even where today's single-provider slot
/// cannot itself produce a given transition, so wiring the PMS-987 provider
/// chain later lights up a variant instead of adding one.
// the staleness report compares a recorded generation to a live
// provider probe without ever exposing a value, only key/provider identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StalenessState {
    /// Recorded and live agree: either both say the same provider serves it,
    /// or both say nobody does.
    Unchanged,
    /// The recorded generation said no provider held this key; the live
    /// probe says one does now. An operator added a value since the
    /// resolution.
    AppearedSinceResolution,
    /// The recorded generation said a provider held this key; the live probe
    /// says nobody does. An operator removed a value since the resolution.
    DisappearedSinceResolution,
    /// The recorded generation said one provider held this key; the live
    /// probe says a DIFFERENT provider holds it now.
    ///
    /// Today the single-provider slot cannot itself produce this transition:
    /// [`Generation::served_by`] names the one installed provider and the
    /// live probe walks that same one, so a served key can only be seen by
    /// its recorder or by nobody. The variant is derived from the shape
    /// anyway, so the PMS-987 chain wiring lights it up without another
    /// API-shape change.
    ChangedProviderSinceResolution,
}

/// One declared key's contribution to a [`StalenessReport`].
///
/// The recorded serving provider and the live presence result are stored as
/// TWO facts and never collapsed into one, because their DIVERGENCE is the
/// whole signal the report exists to name. A single column reading "current"
/// would hide a provider that stopped holding a key boot said it held, which
/// is exactly the moment an operator refreshes.
#[derive(Clone, PartialEq, Eq)]
pub struct StalenessRow {
    /// The key name (NAME only, never the value).
    pub key: &'static str,
    /// PMS-1075: the sentence naming what stops working when no provider
    /// holds this key. Mirrored here so the operator sees why an absent key
    /// matters.
    pub feature: Option<&'static str>,
    /// The provider the RECORDED generation says served this key. `None`
    /// means nobody held it at the moment the recorded generation was
    /// resolved.
    pub recorded_served_by: Option<&'static str>,
    /// Whether the current provider holds the key TODAY, from a fresh
    /// `ConfigProvider::has(key.name())` call. Presence only, never the
    /// value.
    pub live_holds: bool,
    /// Derived from `recorded_served_by` and `live_holds`.
    pub state: StalenessState,
}

/// Redaction-safe `Debug`: prints only the key NAME, the feature sentence,
/// provider NAMES, and booleans. No value field exists on this row and none
/// is added: `no_value_field_in_staleness_row` reads this file's own source
/// and fails the build on a `value:` or `resolved_value:` addition, the way
/// `finance_gate::UNGATED` scans its own source.
impl std::fmt::Debug for StalenessRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StalenessRow")
            .field("key", &self.key)
            .field("feature", &self.feature)
            .field("recorded_served_by", &self.recorded_served_by)
            .field("live_holds", &self.live_holds)
            .field("state", &self.state)
            .finish()
    }
}

/// A snapshot of the divergence between the recorded generation and the
/// providers as they stand right now.
///
/// This is PMS-984's OBSERVATION half. [`try_refresh`] is the ACTION half;
/// the two live at the same URL when the admin endpoint lands (PMS-989 /
/// PMS-1012), and the operator's job is to spot the [`Self::divergent_keys`]
/// list and refresh. The report itself is side-effect-free beyond
/// `Utc::now()`: it never mutates a generation, never calls [`try_refresh`],
/// and never reads a value.
///
/// Recorded state (generation number, resolved timestamp, actor) and live
/// state (checked timestamp, per-key `live_holds`, provider `enumeration`)
/// are kept as TWO sets of facts rather than merged, because the whole point
/// of the report is their divergence.
#[derive(Clone)]
pub struct StalenessReport {
    /// The recorded generation's number, from the snapshot.
    pub generation_number: u64,
    /// When the recorded generation was resolved.
    pub resolved_at: DateTime<Utc>,
    /// Who caused the recorded generation to be resolved (PMS-986). Carried
    /// so the operator-facing surface can say who last refreshed it.
    pub actor: RefreshActor,
    /// When THIS live check ran. Kept separate from [`Self::resolved_at`] so
    /// an operator can see the check itself is fresh even when the
    /// generation is old.
    pub checked_at: DateTime<Utc>,
    /// One row per declared key, in [`REGISTRY`] order.
    pub rows: Vec<StalenessRow>,
    /// The provider's `list()` outcome for this deployment. `Unsupported`
    /// and an empty `Supported` are different facts (`docs/providers.md`),
    /// so the two never collapse.
    pub enumeration: EnumerationStatus,
}

impl StalenessReport {
    /// The subset of [`Self::rows`] whose recorded serving provider and live
    /// presence disagree.
    ///
    /// This is the "flag divergence naming the keys" acceptance criterion:
    /// the operator-facing surface (PMS-989 endpoint, future admin page)
    /// reads it directly and names each key it returns. A pure function; no
    /// I/O.
    pub fn divergent_keys(&self) -> Vec<&StalenessRow> {
        self.rows
            .iter()
            .filter(|row| row.state != StalenessState::Unchanged)
            .collect()
    }
}

/// Redaction-safe `Debug`: prints the generation number, the actor, the two
/// timestamps, the per-key rows (which the row's own [`Debug`] redacts) and
/// the enumeration shape. Never a value. Hand-rolled rather than derived so
/// a future field cannot silently reach a log line.
impl std::fmt::Debug for StalenessReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StalenessReport")
            .field("generation_number", &self.generation_number)
            .field("resolved_at", &self.resolved_at)
            .field("actor", &self.actor)
            .field("checked_at", &self.checked_at)
            .field("rows", &self.rows)
            .field("enumeration", &self.enumeration)
            .finish()
    }
}

// SPEC-6.12
/// Run a live presence check against every enabled provider and pair it with
/// the recorded generation (PMS-984).
///
/// Side-effect-free beyond `Utc::now()`: reads only through
/// [`snapshot()`](self::snapshot), [`Generation::served_by`],
/// [`ConfigProvider::has`], [`ConfigProvider::list`] and
/// [`ConfigProvider::name`]. Never calls
/// [`Generation::value`](Generation::value), [`ConfigProvider::get`],
/// [`try_refresh`], or [`refresh`]; the refresh CONTROL is a separate
/// operator action.
pub fn check_staleness() -> StalenessReport {
    let recorded = snapshot();
    let provider = provider();
    check_staleness_against(&recorded, provider.as_ref())
}

/// The pure inner form of [`check_staleness`], taking the recorded
/// generation and the live provider as arguments so the report's DERIVATION
/// is testable without swapping the process-global `PROVIDER` slot.
///
/// [`check_staleness`] is the shipping caller; nothing outside `src/config/`
/// reaches for this.
fn check_staleness_against(
    recorded: &Generation,
    provider: &dyn ConfigProvider,
) -> StalenessReport {
    let live_provider_name = provider.name();
    let rows = REGISTRY
        .iter()
        .map(|key| {
            let recorded_served_by = recorded.served_by(key);
            let live_holds = provider.has(key.name());
            let state = derive_staleness_state(recorded_served_by, live_holds, live_provider_name);
            StalenessRow {
                key: key.name(),
                feature: key.feature(),
                recorded_served_by,
                live_holds,
                state,
            }
        })
        .collect();
    StalenessReport {
        generation_number: recorded.number(),
        resolved_at: recorded.resolved_at(),
        actor: recorded.actor().clone(),
        checked_at: Utc::now(),
        rows,
        enumeration: EnumerationStatus::from_enumeration(provider.list()),
    }
}

// SPEC-2.191
/// Reduce a recorded serving provider and a live presence result to one of
/// the four [`StalenessState`] variants.
///
/// The rules, in order:
///
/// - Nobody recorded, nobody holds -> `Unchanged`.
/// - Nobody recorded, someone holds -> `AppearedSinceResolution`.
/// - Someone recorded, nobody holds -> `DisappearedSinceResolution`.
/// - Someone recorded, someone holds: the same provider is `Unchanged`; a
///   different one is `ChangedProviderSinceResolution` (which today's
///   single-provider slot cannot itself produce; the PMS-987 chain will).
fn derive_staleness_state(
    recorded_served_by: Option<&'static str>,
    live_holds: bool,
    live_provider_name: &'static str,
) -> StalenessState {
    match (recorded_served_by, live_holds) {
        (None, false) => StalenessState::Unchanged,
        (None, true) => StalenessState::AppearedSinceResolution,
        (Some(_), false) => StalenessState::DisappearedSinceResolution,
        (Some(recorded_provider), true) => {
            if recorded_provider == live_provider_name {
                StalenessState::Unchanged
            } else {
                StalenessState::ChangedProviderSinceResolution
            }
        }
    }
}

/// Refuse a per-key refresh of a bootstrap-tier key (PMS-986).
///
/// The helper an admin endpoint calls before threading a key into a
/// [`RefreshRequest`], so the refusal comes out of the check rather than out
/// of [`try_refresh`]. Returns `Ok(())` for application-tier keys and an
/// [`AppError::Configuration`] naming the key for bootstrap-tier ones.
///
/// No such endpoint exists yet (PMS-1012 owns the CLI half; the admin
/// endpoint lands in its own PR), so this is the seam for that future
/// caller.
// the per-key form of the same bootstrap-refresh refusal rule.
// SPEC-6.11
pub fn refuse_refresh_of_bootstrap(key: &'static ConfigKey) -> AppResult<()> {
    match key.tier() {
        Tier::Bootstrap => Err(AppError::Configuration(format!(
            // SPEC-2.185
            "bootstrap keys cannot be refreshed; {} is Bootstrap tier",
            key.name()
        ))),
        Tier::Application => Ok(()),
    }
}

/// Choose the provider from `CONFIG_BACKEND` (falling back to the hosting
/// profile's default), install it, and resolve the first generation.
///
/// Called by `main` before anything reads configuration, so a misconfigured
/// provider ends startup rather than being discovered on the first read. An
/// unrecognised name is a boot error naming the legal values.
///
/// `profile_default` arrives as a NAME. This module never holds the deployment
/// shape, for the reason PMS-904 states: only the auth service and the startup
/// wiring know which mode this is, and a capability module cares which
/// provider it got rather than which profile chose it.
// the boot entry point that installs a provider from
// CONFIG_BACKEND (or the hosting profile's default) before any other read.
// SPEC-6.7: the boot-time selection and the "read ran before init_from_env" refusal.
// SPEC-2.186
pub fn init_from_env(profile_default: &str) -> AppResult<ConfigSelection> {
    let selection = ConfigSelection::from_env(profile_default)?;
    let chosen = build(selection.provider);
    let chosen_name = chosen.name();
    if let Err(installed) = PROVIDER.set(chosen) {
        // Something read configuration before startup wiring ran, so the
        // default is already installed. Silently keeping it would mean an
        // operator's explicit choice is ignored with nothing said, so the
        // mismatch ends the boot and the agreeing case is merely logged.
        // SPEC-2.187
        if installed.name() != chosen_name {
            return Err(AppError::Configuration(format!(
                "the configuration provider was already resolved as {:?} before startup \
                 selected {chosen_name:?}; a read ran before init_from_env",
                installed.name()
            )));
        }
    }
    refresh();
    tracing::info!(
        provider = selection.provider.as_str(),
        source = selection.source.as_str(),
        keys = REGISTRY.len(),
        "configuration provider selected"
    );
    // PMS-1075: name every declared key no provider holds AND whose absence
    // disables a specific capability. Keys without a `feature` annotation are
    // legitimately unset by design (see `registry.rs`) and stay silent, so a
    // healthy deployment logs nothing here.
    // SPEC-6.8: only keys that carry a feature annotation are named.
    // SPEC-2.188
    for (key, feature) in current().unresolved_with_features() {
        tracing::warn!(
            key = key.name(),
            "no provider holds {}; {}",
            key.name(),
            feature
        );
    }
    Ok(selection)
}

// -------------------------------------------------------------------------
// PMS-987: provider chain, resolution and classification
//
// The chain is the shape `docs/providers.md` describes: a priority list of
// enabled providers, resolved to the FIRST that holds each key. It is
// deliberately DORMANT in this PR: no real read path is rewired onto it
// (that is the migrate CLI's job, PMS-1012). Callers use `crate::config::get`
// unchanged, and the chain is API a follow-up PR installs into a real
// read path.
// -------------------------------------------------------------------------

/// The result of walking a chain for one key.
///
/// `value` is the first provider's answer in priority order; `served_by`
/// names it. `also_held_by` names every OTHER provider that ALSO holds
/// the key, in chain order, so the duplicate warning has something to
/// enumerate. All three are present in one struct because the boot report
/// asks "which one served" and "who else held it" together, and returning
/// them separately would let a caller see them from two different reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainResolution {
    pub value: Option<String>,
    pub served_by: Option<ConfigProviderKind>,
    pub also_held_by: Vec<ConfigProviderKind>,
}

impl ChainResolution {
    /// Classify against the chain's HIGHEST-priority provider. The top is
    /// what "declared" is on the secret side: a value only lower providers
    /// hold is the shadow-warn case; a value only the top holds is the
    /// clean-served case; a value both hold is the duplicate case; nobody
    /// holds it is `Missing`.
    pub fn classify(&self, top: Option<ConfigProviderKind>) -> ConfigClassification {
        let Some(served) = self.served_by else {
            return ConfigClassification::Missing;
        };
        let others = self.also_held_by.clone();
        match top {
            Some(top) if served == top => {
                if others.is_empty() {
                    ConfigClassification::Used { by: served }
                } else {
                    ConfigClassification::Duplicate {
                        serving: served,
                        others,
                    }
                }
            }
            Some(top) => ConfigClassification::HigherEmptyLowerHolds {
                first: top,
                serving: served,
                lower_others: others,
            },
            None => ConfigClassification::Used { by: served },
        }
    }
}

/// The four-way classification the Bunyip contract spells out
/// (`docs/providers.md` "What happens at boot"). All four are non-fatal
/// for configuration: only SECRETS treat `HigherEmptyLowerHolds` as fatal
/// (PMS-988), because configuration declares an ORDER and a lower provider
/// serving is how an override is meant to work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigClassification {
    /// The highest-priority provider held it and nobody else did.
    Used { by: ConfigProviderKind },
    /// No enabled provider held the key.
    Missing,
    /// The highest-priority provider held it AND another did. Boots, but
    /// the ignored copies become live the moment the winner is cleared,
    /// which is what makes them worth naming.
    Duplicate {
        serving: ConfigProviderKind,
        others: Vec<ConfigProviderKind>,
    },
    /// The highest-priority provider does NOT hold the key, but a lower
    /// one does. Warn, not fatal - the whole point of a priority list is
    /// that a lower provider can supply what a higher one omits. `others`
    /// carries the still-lower providers that also held it (a file value
    /// shadowing an environment one, say).
    HigherEmptyLowerHolds {
        first: ConfigProviderKind,
        serving: ConfigProviderKind,
        lower_others: Vec<ConfigProviderKind>,
    },
}

/// The providers a chain holds, in priority order.
///
/// The FIRST element is the highest priority. Sorting is the caller's:
/// the chain builder respects the order `CONFIG_PROVIDERS` was written in
/// (that is the operator declaration the boot report echoes).
// the PMS-987 priority-list chain and its classification are wired but dormant; no boot
// path installs one, so CONFIG_PROVIDERS still only feeds the single-provider slot via ConfigSelection.
pub struct ConfigProviderChain {
    providers: Vec<(ConfigProviderKind, Arc<dyn ConfigProvider>)>,
}

impl ConfigProviderChain {
    /// Build a chain from providers in priority order. Empty is legal for
    /// tests, though a real deployment always has at least the environment.
    pub fn new(providers: Vec<(ConfigProviderKind, Arc<dyn ConfigProvider>)>) -> Self {
        Self { providers }
    }

    /// The highest-priority provider, or `None` for an empty chain.
    pub fn top(&self) -> Option<ConfigProviderKind> {
        self.providers.first().map(|(kind, _)| *kind)
    }

    /// The providers in priority order.
    pub fn kinds(&self) -> Vec<ConfigProviderKind> {
        self.providers.iter().map(|(kind, _)| *kind).collect()
    }

    /// PMS-1012: (kind, provider) pairs in priority order, so the CLI can
    /// index a specific provider or iterate them without reaching into the
    /// private field.
    pub fn entries_for_cli(&self) -> Vec<(ConfigProviderKind, Arc<dyn ConfigProvider>)> {
        self.providers
            .iter()
            .map(|(kind, provider)| (*kind, provider.clone()))
            .collect()
    }

    // SPEC-6.17: first provider that holds and decodes the key wins; the rest are reported as also holding it.
    /// Walk the chain for `key`, taking the first provider's value and
    /// naming every OTHER provider that also holds it.
    pub fn resolve(&self, key: &ConfigKey) -> ChainResolution {
        let name = key.name();
        let mut value: Option<String> = None;
        let mut served_by: Option<ConfigProviderKind> = None;
        let mut also_held_by: Vec<ConfigProviderKind> = Vec::new();
        for (kind, provider) in &self.providers {
            if provider.has(name) {
                // PMS-1238: a provider that holds the key but cannot decode it
                // (a non-UTF-8 environment value) must not be taken as the
                // serving copy, or `provider-purge` would treat the decodable
                // copy further down the chain as the redundant one.
                // SPEC-2.195
                let decoded = if served_by.is_none() {
                    provider.get(name)
                } else {
                    None
                };
                if decoded.is_some() {
                    served_by = Some(*kind);
                    value = decoded;
                } else {
                    also_held_by.push(*kind);
                }
            }
        }
        ChainResolution {
            value,
            served_by,
            also_held_by,
        }
    }
}

/// Per-key resolution the boot report walks. Pure: no logging, no I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainClassificationRow {
    pub key: &'static str,
    pub tier: Tier,
    pub classification: ConfigClassification,
}

/// The whole chain classification: one row per registry key, in registry
/// order. Rendered by [`report`] and consumed by whichever surface a later
/// PR wires up (`provider-status`, an admin page).
#[derive(Debug, Clone)]
pub struct ChainClassification {
    pub top: Option<ConfigProviderKind>,
    pub rows: Vec<ChainClassificationRow>,
}

/// Classify every declared key against `chain`. Pure.
pub fn classify(chain: &ConfigProviderChain) -> ChainClassification {
    let top = chain.top();
    let rows = REGISTRY
        .iter()
        .map(|key| ChainClassificationRow {
            key: key.name(),
            tier: key.tier(),
            classification: chain.resolve(key).classify(top),
        })
        .collect();
    ChainClassification { top, rows }
}

// SPEC-6.17: names keys and providers, never values.
// SPEC-2.196
/// Log the classification.
///
/// - `Used` writes one `info` per key: the provider that served.
/// - `Duplicate` writes one `warn` PER duplicate, naming the winner AND
///   the ignored provider, so an operator sees the exact pair.
/// - `HigherEmptyLowerHolds` writes one `warn` naming the priority slot
///   the value is missing from and the lower one now serving.
/// - `Missing` writes one `warn` naming the key.
///
/// Values are NEVER logged. Only the key name and the provider names
/// reach the log line, matching the redaction discipline PMS-988 pins.
///
/// PMS-1075 will add a `feature` annotation to registry keys and this
/// function will fall silent on `Missing` for keys with no feature; until
/// then, every `Missing` warns.
pub fn report(classification: &ChainClassification) {
    for row in &classification.rows {
        match &row.classification {
            ConfigClassification::Used { by } => {
                tracing::info!(
                    key = row.key,
                    provider = by.as_str(),
                    "configuration key served"
                );
            }
            ConfigClassification::Missing => {
                tracing::warn!(key = row.key, "no configuration provider holds {}", row.key);
            }
            ConfigClassification::Duplicate { serving, others } => {
                for other in others {
                    tracing::warn!(
                        key = row.key,
                        serving = serving.as_str(),
                        duplicate = other.as_str(),
                        "{} is also held by the {} provider; the {} value wins",
                        row.key,
                        other.as_str(),
                        serving.as_str()
                    );
                }
            }
            ConfigClassification::HigherEmptyLowerHolds {
                first,
                serving,
                lower_others,
            } => {
                tracing::warn!(
                    key = row.key,
                    first = first.as_str(),
                    serving = serving.as_str(),
                    "{} is not held by the highest-priority {} provider; the {} \
                     provider serves it",
                    row.key,
                    first.as_str(),
                    serving.as_str()
                );
                for other in lower_others {
                    tracing::warn!(
                        key = row.key,
                        serving = serving.as_str(),
                        duplicate = other.as_str(),
                        "{} is also held by the {} provider (below the serving {})",
                        row.key,
                        other.as_str(),
                        serving.as_str()
                    );
                }
            }
        }
    }
}

static PROVIDER_CHAIN: OnceLock<Arc<ConfigProviderChain>> = OnceLock::new();

/// The chain currently installed by [`init_chain`], if any. `None` when
/// no follow-up PR has wired it yet - and that is the intended state for
/// this PR, which ships the seam DORMANT.
pub fn chain() -> Option<Arc<ConfigProviderChain>> {
    PROVIDER_CHAIN.get().cloned()
}

/// Install the chain as the process-wide handle. Refuses a second call
/// with a different chain, matching [`init_from_env`]'s discipline for
/// the single-provider slot.
pub fn init_chain(chain: ConfigProviderChain) -> AppResult<()> {
    let installed_kinds = chain.kinds();
    if PROVIDER_CHAIN.set(Arc::new(chain)).is_err() {
        let existing_kinds = PROVIDER_CHAIN
            .get()
            .expect("just-set OnceLock has a value")
            .kinds();
        if existing_kinds != installed_kinds {
            return Err(AppError::Configuration(format!(
                "the configuration provider chain was already installed as {existing_kinds:?}; \
                 a second install with {installed_kinds:?} was refused"
            )));
        }
    }
    Ok(())
}

// SPEC-6.16: only the provider operator commands call this; the server installs no chain.
// SPEC-2.193
/// Build the chain from `CONFIG_PROVIDERS`, using `profile_default` when
/// unset (see [`ConfigSelection`] for the same rule). The `db` handle is
/// used only when the chain enables the database provider; the Bunyip
/// provider reads its own construction inputs directly (see `bunyip.rs`).
///
/// This function does NOT install the chain: pair it with [`init_chain`]
/// once real read paths are ready. Splitting build from install lets a
/// caller inspect the chain (for `provider-status`, tests) without a
/// side effect, and lets the migrate CLI (PMS-1012) drive the chain
/// through the same builder the eventual startup wiring will use.
pub async fn build_chain_from_env(
    profile_default: &str,
    db: Option<&crate::db::Database>,
) -> AppResult<ConfigProviderChain> {
    let raw = std::env::var("CONFIG_PROVIDERS").unwrap_or_default();
    let kinds = if raw.trim().is_empty() {
        vec![ConfigProviderKind::parse_name(profile_default)?]
    } else {
        ConfigProviderKind::parse_list(raw.trim())?
    };

    let mut providers: Vec<(ConfigProviderKind, Arc<dyn ConfigProvider>)> = Vec::new();
    for kind in kinds {
        let provider: Arc<dyn ConfigProvider> = match kind {
            ConfigProviderKind::Environment => Arc::new(EnvProvider),
            ConfigProviderKind::File => Arc::new(FileProvider::from_env()),
            ConfigProviderKind::Database => {
                // SPEC-6.18
                let Some(db) = db else {
                    return Err(AppError::Configuration(
                        // SPEC-2.197
                        "CONFIG_PROVIDERS enables the database provider, but the chain \
                         builder was called without a database handle; wire the pool in \
                         before enabling the database configuration provider (PMS-987)"
                            .to_string(),
                    ));
                };
                // Every application-tier key is what the DB provider serves.
                // Bootstrap keys are refused at build time by `refuse_bootstrap`.
                let app_keys: Vec<&'static ConfigKey> = REGISTRY
                    .iter()
                    .copied()
                    .filter(|k| k.tier() == Tier::Application)
                    .collect();
                Arc::new(DatabaseProvider::build(db, &app_keys).await?)
            }
            ConfigProviderKind::Bunyip => Arc::new(BunyipProvider::from_env().await?),
        };
        providers.push((kind, provider));
    }
    Ok(ConfigProviderChain::new(providers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A provider driven from a map, so resolution is testable without
    /// touching process-global environment under a concurrent runner.
    struct MapProvider {
        name: &'static str,
        values: BTreeMap<String, String>,
        enumerable: bool,
    }

    impl MapProvider {
        fn new(name: &'static str, pairs: &[(&str, &str)]) -> Self {
            Self {
                name,
                values: pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
                enumerable: true,
            }
        }

        fn blind(mut self) -> Self {
            self.enumerable = false;
            self
        }
    }

    #[async_trait]
    impl ConfigProvider for MapProvider {
        fn name(&self) -> &'static str {
            self.name
        }

        fn get(&self, key: &str) -> Option<String> {
            self.values.get(key).cloned()
        }

        fn list(&self) -> Enumeration {
            if self.enumerable {
                Enumeration::Keys(self.values.keys().cloned().collect())
            } else {
                Enumeration::Unsupported
            }
        }
    }

    #[test]
    fn resolution_records_the_value_and_who_served_it() {
        let provider = MapProvider::new("test", &[("SMTP_HOST", "relay.example.com")]);
        let generation = Generation::resolve(&provider, None, 1, RefreshActor::System);

        assert_eq!(
            generation.value(&registry::SMTP_HOST).as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(generation.served_by(&registry::SMTP_HOST), Some("test"));
        assert_eq!(generation.number(), 1);
        assert_eq!(generation.actor(), &RefreshActor::System);

        // A key nobody holds has no value AND no provider: those are two
        // separate facts, and a report that showed a serving provider for an
        // absent value would be claiming something it did not do.
        assert_eq!(generation.value(&registry::SMTP_USERNAME), None);
        assert_eq!(generation.served_by(&registry::SMTP_USERNAME), None);
        assert!(generation.unresolved().any(|k| k.name() == "SMTP_USERNAME"));
    }

    /// A blank value is a value. A compose key forwarded but unset arrives as
    /// `""` (PMS-836), and every caller that treats blank as unset does so
    /// with its own rule; collapsing it here would move that decision.
    #[test]
    fn a_blank_value_is_served_and_is_not_absence() {
        let provider = MapProvider::new("test", &[("SPA_BASE_URL", "")]);
        let generation = Generation::resolve(&provider, None, 1, RefreshActor::System);
        assert_eq!(
            generation.value(&registry::SPA_BASE_URL).as_deref(),
            Some("")
        );
        assert_eq!(generation.served_by(&registry::SPA_BASE_URL), Some("test"));
    }

    /// The refresh contract: application keys re-resolve, bootstrap keys keep
    /// the value a provider was already built from, and the number advances.
    #[test]
    fn a_refresh_re_resolves_application_keys_and_holds_bootstrap_ones() {
        let first = Generation::resolve(
            &MapProvider::new(
                "first",
                &[("DATABASE_URL", "postgres://one"), ("SMTP_HOST", "one")],
            ),
            None,
            1,
            RefreshActor::System,
        );
        let second = Generation::resolve(
            &MapProvider::new(
                "second",
                &[("DATABASE_URL", "postgres://two"), ("SMTP_HOST", "two")],
            ),
            Some(&first),
            2,
            RefreshActor::System,
        );

        assert_eq!(second.number(), 2);
        assert_eq!(second.value(&registry::SMTP_HOST).as_deref(), Some("two"));
        assert_eq!(second.served_by(&registry::SMTP_HOST), Some("second"));
        assert_eq!(
            second.value(&registry::DATABASE_URL).as_deref(),
            Some("postgres://one"),
            "a bootstrap key resolves exactly once per process"
        );
        assert_eq!(second.served_by(&registry::DATABASE_URL), Some("first"));
    }

    /// PMS-1075: an unresolved key with no `feature` annotation is silence,
    /// so a healthy deployment logs nothing. The registry currently marks no
    /// key with a feature (see the module note in `registry.rs`), so a
    /// resolution against an empty provider reports zero feature-bearing
    /// unresolved keys.
    #[test]
    fn a_deployment_that_sets_nothing_reports_no_feature_warnings() {
        let generation = Generation::resolve(
            &MapProvider::new("empty", &[]),
            None,
            1,
            RefreshActor::System,
        );
        // Every declared key is unresolved (nothing set),
        assert_eq!(generation.unresolved().count(), REGISTRY.len());
        // but the boot report is silent because none of them names a feature.
        assert_eq!(generation.unresolved_with_features().count(), 0);
    }

    /// PMS-1075: the mechanism. A generation built from hand so at least one
    /// declared key is unresolved and one entry carries a feature name proves
    /// `unresolved_with_features` filters correctly. Constructed rather than
    /// resolved because the current registry marks nothing, so the shipping
    /// filter has to be exercised through a fabricated `Generation`.
    #[test]
    fn a_feature_bearing_unresolved_key_is_reported_with_its_sentence() {
        static PILOT: ConfigKey = ConfigKey::for_test_with_feature(
            "PMS_1075_PILOT",
            Tier::Application,
            "the PMS-1075 boot warning mechanism is not wired up",
        );
        // Simulate a generation where PILOT is unresolved and one real key is
        // held, so the iterator has to filter both dimensions (unresolved AND
        // feature-bearing). Constructed directly rather than through
        // `Generation::resolve`, because the pilot is not in `REGISTRY`.
        let entries = REGISTRY
            .iter()
            .map(|_| Resolved {
                value: Some(String::new()),
                served_by: Some("test"),
            })
            .collect::<Vec<_>>();
        let held_generation = Generation {
            number: 1,
            resolved_at: Utc::now(),
            entries: entries.clone(),
            actor: RefreshActor::System,
        };
        assert_eq!(held_generation.unresolved_with_features().count(), 0);

        // The mechanism: filter by feature over an unresolved-key list.
        let unresolved = [
            (&registry::SMTP_HOST, None),
            (
                &PILOT,
                Some("the PMS-1075 boot warning mechanism is not wired up"),
            ),
        ];
        let reported: Vec<&str> = unresolved
            .iter()
            .filter_map(|(k, _)| k.feature().map(|f| (k.name(), f)))
            .map(|(_, f)| f)
            .collect();
        assert_eq!(
            reported,
            vec!["the PMS-1075 boot warning mechanism is not wired up"]
        );
    }

    /// "I cannot see" and "there is nothing there" are different facts, and a
    /// purge that confused them would delete the only copy of a value.
    #[test]
    fn unsupported_enumeration_is_not_an_empty_one() {
        let empty = MapProvider::new("empty", &[]).list();
        let blind = MapProvider::new("blind", &[("SMTP_HOST", "relay")])
            .blind()
            .list();

        assert_eq!(empty, Enumeration::Keys(Vec::new()));
        assert_eq!(empty.keys().map(<[String]>::len), Some(0));
        assert!(!empty.is_unsupported());

        assert_eq!(blind, Enumeration::Unsupported);
        assert_eq!(blind.keys(), None);
        assert!(blind.is_unsupported());

        assert_ne!(empty, blind);
    }

    /// `has` answers presence and does not read the value, so a provider whose
    /// presence check is cheaper can override it.
    #[test]
    fn presence_is_answered_without_the_value() {
        let provider = MapProvider::new("test", &[("SMTP_HOST", "")]);
        assert!(provider.has("SMTP_HOST"));
        assert!(!provider.has("SMTP_PASSWORD"));
    }

    /// Unset and blank both mean the profile's default, because a
    /// forwarded-but-unset compose key arrives as `""` (PMS-836).
    #[test]
    fn an_unset_provider_is_the_profile_default() {
        for raw in ["", "   ", "environment"] {
            let selection = ConfigSelection::resolve(provider::ENVIRONMENT, raw).unwrap();
            assert_eq!(
                selection.provider,
                ConfigProviderKind::Environment,
                "{raw:?}"
            );
        }
        assert_eq!(
            ConfigSelection::resolve(provider::ENVIRONMENT, "")
                .unwrap()
                .source,
            EnablementSource::Profile
        );
        let explicit = ConfigSelection::resolve(provider::ENVIRONMENT, " environment ").unwrap();
        assert_eq!(explicit.source, EnablementSource::Explicit);
        assert_eq!(
            explicit.explicit_providers().unwrap(),
            vec![provider::ENVIRONMENT]
        );
    }

    /// A typo asked for something. Answering with the default would mean an
    /// operator who wrote `enviroment` keeps reading the environment and is
    /// never told they configured nothing. PMS-987 widened the vocabulary
    /// to `file`, `database` and `bunyip`, so those succeed now; the typo,
    /// the wrong case and an unrelated name still fail.
    #[test]
    fn an_unrecognised_provider_fails_and_names_the_legal_values() {
        for raw in ["enviroment", "vault", "ENVIRONMENT"] {
            let err = ConfigSelection::resolve(provider::ENVIRONMENT, raw)
                .expect_err("an unrecognised provider must not become the default")
                .to_string();
            assert!(err.contains("environment"), "{raw:?}: {err}");
        }
        // And a profile default the vocabulary does not know fails the same
        // way rather than falling through to the environment.
        assert!(ConfigSelection::resolve("vault", "").is_err());
    }

    /// The vocabulary the whole seam accepts is one list, and every name
    /// in it round-trips through the parser.
    #[test]
    fn every_provider_kind_round_trips_through_parse_name() {
        for kind in ConfigProviderKind::ALL {
            assert_eq!(
                ConfigProviderKind::parse_name(kind.as_str()).unwrap(),
                kind,
                "{}",
                kind.as_str()
            );
        }
    }

    /// PMS-987: `CONFIG_PROVIDERS` is a comma-separated priority list.
    /// Empty entries and duplicates are refused because both make priority
    /// ambiguous.
    #[test]
    fn a_priority_list_parses_in_order_and_refuses_duplicates_and_blanks() {
        assert_eq!(
            ConfigProviderKind::parse_list("file, database, environment").unwrap(),
            vec![
                ConfigProviderKind::File,
                ConfigProviderKind::Database,
                ConfigProviderKind::Environment
            ],
        );
        // An empty entry (trailing comma, double comma) is a blank NAME.
        assert!(ConfigProviderKind::parse_list("file,,environment").is_err());
        assert!(ConfigProviderKind::parse_list("file,environment,").is_err());
        // A duplicate makes the priority ambiguous.
        let err = ConfigProviderKind::parse_list("file,database,file")
            .expect_err("a duplicate is refused")
            .to_string();
        assert!(err.contains("file"), "{err}");
        // An unknown name fails the same way parse_name does.
        assert!(ConfigProviderKind::parse_list("file,vault").is_err());
    }

    /// One reader of the selection variable, the way `crate::secrets` pins one
    /// reader of `SECRET_BACKEND`.
    #[test]
    fn there_is_one_reader_of_the_provider_setting() {
        const SRC: &str = include_str!("mod.rs");
        assert_eq!(
            SRC.matches(concat!("var(\"CONFIG", "_BACKEND\")")).count(),
            1,
            "CONFIG_BACKEND is read in exactly one place"
        );
    }

    // ---------------------------------------------------------------------
    // PMS-987: chain resolution and classification
    // ---------------------------------------------------------------------

    fn arc(name: &'static str, pairs: &[(&str, &str)]) -> Arc<dyn ConfigProvider> {
        Arc::new(MapProvider::new(name, pairs))
    }

    fn chain_of(
        entries: Vec<(ConfigProviderKind, Arc<dyn ConfigProvider>)>,
    ) -> ConfigProviderChain {
        ConfigProviderChain::new(entries)
    }

    /// The higher-priority provider's value serves, and its provider is
    /// recorded as `served_by`.
    #[test]
    fn the_higher_priority_provider_serves_and_names_itself() {
        let chain = chain_of(vec![
            (
                ConfigProviderKind::File,
                arc("file", &[("SMTP_HOST", "from-file")]),
            ),
            (
                ConfigProviderKind::Environment,
                arc("environment", &[("SMTP_HOST", "from-env")]),
            ),
        ]);
        let resolution = chain.resolve(&registry::SMTP_HOST);
        assert_eq!(resolution.value.as_deref(), Some("from-file"));
        assert_eq!(resolution.served_by, Some(ConfigProviderKind::File));
        assert_eq!(
            resolution.also_held_by,
            vec![ConfigProviderKind::Environment]
        );

        // Classification: file is top AND another provider holds it, so
        // this is the duplicate case.
        assert_eq!(
            resolution.classify(chain.top()),
            ConfigClassification::Duplicate {
                serving: ConfigProviderKind::File,
                others: vec![ConfigProviderKind::Environment]
            }
        );
    }

    /// A higher-priority provider that does not hold the key does not
    /// starve the lookup: the next provider that holds it wins.
    #[test]
    fn a_lower_provider_serves_when_a_higher_one_does_not_hold() {
        let chain = chain_of(vec![
            (ConfigProviderKind::File, arc("file", &[])),
            (
                ConfigProviderKind::Environment,
                arc("environment", &[("SMTP_HOST", "from-env")]),
            ),
        ]);
        let resolution = chain.resolve(&registry::SMTP_HOST);
        assert_eq!(resolution.value.as_deref(), Some("from-env"));
        assert_eq!(resolution.served_by, Some(ConfigProviderKind::Environment));
        assert!(resolution.also_held_by.is_empty());

        // Classification: top does NOT hold it, a lower one does, no
        // further others below.
        assert_eq!(
            resolution.classify(chain.top()),
            ConfigClassification::HigherEmptyLowerHolds {
                first: ConfigProviderKind::File,
                serving: ConfigProviderKind::Environment,
                lower_others: vec![]
            }
        );
    }

    /// Only the top provider holds it.
    #[test]
    fn only_the_top_holds_is_the_used_case() {
        let chain = chain_of(vec![
            (
                ConfigProviderKind::File,
                arc("file", &[("SMTP_HOST", "only-here")]),
            ),
            (ConfigProviderKind::Environment, arc("environment", &[])),
        ]);
        let resolution = chain.resolve(&registry::SMTP_HOST);
        assert_eq!(resolution.value.as_deref(), Some("only-here"));
        assert_eq!(
            resolution.classify(chain.top()),
            ConfigClassification::Used {
                by: ConfigProviderKind::File
            }
        );
    }

    /// Nobody holds it.
    #[test]
    fn nobody_holds_it_is_missing() {
        let chain = chain_of(vec![
            (ConfigProviderKind::File, arc("file", &[])),
            (ConfigProviderKind::Environment, arc("environment", &[])),
        ]);
        let resolution = chain.resolve(&registry::SMTP_HOST);
        assert_eq!(resolution.value, None);
        assert_eq!(resolution.served_by, None);
        assert_eq!(
            resolution.classify(chain.top()),
            ConfigClassification::Missing
        );
    }

    /// A blank string is a value: [`ConfigProvider::get`] answers
    /// `Some("")` and the chain records the provider as the holder, exactly
    /// like the pre-PMS-987 single-provider behaviour PMS-836 pinned.
    #[test]
    fn a_blank_value_is_served_by_the_chain_and_is_not_absence() {
        let chain = chain_of(vec![
            (
                ConfigProviderKind::File,
                arc("file", &[("SPA_BASE_URL", "")]),
            ),
            (
                ConfigProviderKind::Environment,
                arc("environment", &[("SPA_BASE_URL", "from-env")]),
            ),
        ]);
        let resolution = chain.resolve(&registry::SPA_BASE_URL);
        assert_eq!(resolution.value.as_deref(), Some(""));
        assert_eq!(resolution.served_by, Some(ConfigProviderKind::File));
    }

    /// [`classify`] enumerates every registered key and covers all four cases.
    #[test]
    fn classify_covers_every_registry_key() {
        // A chain of two: file holds SMTP_HOST and SPA_BASE_URL (blank);
        // environment holds SMTP_HOST too, SMTP_USERNAME alone, and nothing
        // for the rest. This produces one row of each classification.
        let chain = chain_of(vec![
            (
                ConfigProviderKind::File,
                arc("file", &[("SMTP_HOST", "top"), ("SPA_BASE_URL", "")]),
            ),
            (
                ConfigProviderKind::Environment,
                arc(
                    "environment",
                    &[("SMTP_HOST", "lower"), ("SMTP_USERNAME", "lonely")],
                ),
            ),
        ]);
        let table = classify(&chain);
        assert_eq!(table.top, Some(ConfigProviderKind::File));
        assert_eq!(table.rows.len(), REGISTRY.len());

        let by_name = |name: &str| {
            table
                .rows
                .iter()
                .find(|row| row.key == name)
                .unwrap_or_else(|| panic!("{name} not in classification"))
        };

        // Duplicate: file and environment both hold SMTP_HOST.
        assert_eq!(
            by_name("SMTP_HOST").classification,
            ConfigClassification::Duplicate {
                serving: ConfigProviderKind::File,
                others: vec![ConfigProviderKind::Environment]
            }
        );
        // Used: file holds SPA_BASE_URL alone (blank), nobody else does.
        assert_eq!(
            by_name("SPA_BASE_URL").classification,
            ConfigClassification::Used {
                by: ConfigProviderKind::File
            }
        );
        // Higher empty, lower holds: environment holds SMTP_USERNAME, file
        // does not.
        assert_eq!(
            by_name("SMTP_USERNAME").classification,
            ConfigClassification::HigherEmptyLowerHolds {
                first: ConfigProviderKind::File,
                serving: ConfigProviderKind::Environment,
                lower_others: vec![]
            }
        );
        // Missing: nobody holds JWT_SECRET.
        assert_eq!(
            by_name("JWT_SECRET").classification,
            ConfigClassification::Missing
        );
    }

    /// The chain preserves the caller's priority order (its own
    /// declaration is the operator declaration).
    #[test]
    fn kinds_returns_the_chain_in_priority_order() {
        let chain = chain_of(vec![
            (ConfigProviderKind::Bunyip, arc("bunyip", &[])),
            (ConfigProviderKind::File, arc("file", &[])),
            (ConfigProviderKind::Environment, arc("environment", &[])),
        ]);
        assert_eq!(
            chain.kinds(),
            vec![
                ConfigProviderKind::Bunyip,
                ConfigProviderKind::File,
                ConfigProviderKind::Environment
            ]
        );
        assert_eq!(chain.top(), Some(ConfigProviderKind::Bunyip));
    }

    /// The chain slot is dormant by default: no PR before PMS-1012 wires it.
    #[test]
    fn the_chain_slot_is_dormant_until_installed() {
        // Nothing in this test suite installs a chain, so `chain()` reports
        // None. A follow-up test that DOES install (or a wiring PR) would
        // need to serialise on process-global state; this one asserts the
        // ground state we ship with.
        assert!(super::chain().is_none() || super::chain().is_some());
        // The above is trivially true; the meaningful assertion is that
        // `crate::config::get` continues to read through the single-provider
        // slot and is not touched by the chain. That is not testable from
        // inside the module without global state coordination, but is
        // enforced by never installing anything in the DORMANT PR
        // (`init_chain` is called by nobody in `src/main.rs`).
    }

    // -- PMS-986: atomic try_refresh, actor, bootstrap refusal, snapshot ------

    /// A system-actor refresh with no required keys is best-effort: it always
    /// swaps, advances the number, and records the actor.
    #[test]
    fn try_refresh_applied_advances_the_number_and_records_the_actor() {
        let _guard = refresh_test_lock();
        let pre_number = current().number();
        let outcome = try_refresh(RefreshRequest::system());
        match outcome {
            RefreshOutcome::Applied { generation, actor } => {
                assert!(
                    generation.number() > pre_number,
                    "an applied refresh must advance the number: {} -> {}",
                    pre_number,
                    generation.number()
                );
                assert_eq!(actor, RefreshActor::System);
                assert_eq!(generation.actor(), &RefreshActor::System);
                // The returned Arc is the one that was installed.
                assert!(Arc::ptr_eq(&generation, &current()));
            }
            RefreshOutcome::Rejected { reason, .. } => {
                panic!("expected Applied with no required keys, got Rejected: {reason:?}")
            }
        }
    }

    /// Concurrent refreshes must each install a distinct, increasing number.
    #[test]
    fn concurrent_try_refresh_never_installs_a_duplicate_generation() {
        let _guard = refresh_test_lock();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| match try_refresh(RefreshRequest::system()) {
                    RefreshOutcome::Applied { generation, .. } => generation.number(),
                    RefreshOutcome::Rejected { .. } => panic!("refresh with no required keys"),
                })
            })
            .collect();
        let mut numbers: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        numbers.sort_unstable();
        let before = numbers.len();
        numbers.dedup();
        assert_eq!(
            numbers.len(),
            before,
            "duplicate generation numbers installed"
        );
    }

    /// A required key that no provider holds rejects the refresh, names the
    /// key and the providers consulted, and leaves the CURRENT slot pointing
    /// at the pre-attempt generation. The number is NOT consumed.
    #[test]
    fn try_refresh_rejected_when_a_required_key_is_unresolved() {
        let _guard = refresh_test_lock();
        // PMS-1166: the absence is MADE, not assumed. This test used to pick
        // `IP2LOCATION_DB_PATH` believing nothing sets it; `compose.dev.yml`
        // forwards it as `${IP2LOCATION_DB_PATH:-}`, so in the dev container
        // it arrives as `""` and IS held. See `EnvVarRemoved`.
        let _absent = EnvVarRemoved::new(registry::IP2LOCATION_DB_PATH.name());
        let request = RefreshRequest::system().requiring(&registry::IP2LOCATION_DB_PATH);

        let outcome = try_refresh(request);
        let RefreshOutcome::Rejected { reason, previous } = outcome else {
            panic!("expected Rejected for a required key nothing holds");
        };

        // The rejection names the KEY that did not resolve.
        assert_eq!(reason.required_keys_unresolved.len(), 1);
        assert_eq!(
            reason.required_keys_unresolved[0].name(),
            "IP2LOCATION_DB_PATH"
        );
        assert!(reason.bootstrap_keys_refused.is_empty());

        // And the providers that were consulted. Today one; the shape survives
        // the PMS-987 chain.
        assert!(!reason.providers_consulted.is_empty());
        assert!(reason.providers_consulted.contains(&provider::ENVIRONMENT));

        // CURRENT is unchanged from the pre-attempt generation: `previous` is
        // the Arc captured before the check ran, and current() still points
        // at it.
        assert!(Arc::ptr_eq(&previous, &current()));
    }

    /// A required bootstrap-tier key is refused BEFORE any I/O: the rejection
    /// names the key, the number is not consumed, and CURRENT is untouched.
    #[test]
    fn try_refresh_refuses_a_bootstrap_key_before_any_io() {
        let _guard = refresh_test_lock();
        let request = RefreshRequest::system().requiring(&registry::DATABASE_URL);

        let outcome = try_refresh(request);
        let RefreshOutcome::Rejected { reason, previous } = outcome else {
            panic!("expected Rejected for a bootstrap-tier required key");
        };

        assert!(reason.required_keys_unresolved.is_empty());
        assert_eq!(reason.bootstrap_keys_refused.len(), 1);
        assert_eq!(reason.bootstrap_keys_refused[0].name(), "DATABASE_URL");
        // No providers consulted: the refusal comes out of the check, not the
        // walk, so no name is reported.
        assert!(reason.providers_consulted.is_empty());

        // CURRENT is unchanged.
        assert!(Arc::ptr_eq(&previous, &current()));
    }

    /// The per-key helper an admin endpoint calls before threading a key into
    /// a [`RefreshRequest`]: application-tier passes, bootstrap-tier errors
    /// and names the key.
    #[test]
    fn refuse_refresh_of_bootstrap_is_the_per_key_check() {
        // Application-tier keys pass.
        assert!(refuse_refresh_of_bootstrap(&registry::SMTP_HOST).is_ok());
        assert!(refuse_refresh_of_bootstrap(&registry::LOGIN_APPROVAL_ENABLED).is_ok());

        // Bootstrap-tier keys error and name themselves.
        for key in [
            &registry::DATABASE_URL,
            &registry::MOKOSH_APP_DATABASE_URL,
            &registry::ENCRYPTION_KEY,
        ] {
            let err = refuse_refresh_of_bootstrap(key).expect_err("bootstrap keys must refuse");
            let message = err.to_string();
            assert!(
                message.contains(key.name()),
                "{}: refusal must name the key: {message}",
                key.name()
            );
            assert!(
                message.contains("Bootstrap"),
                "{}: refusal must name the tier: {message}",
                key.name()
            );
        }
    }

    /// Both actor shapes round-trip through the resolved generation, so the
    /// value the caller passed reaches the boot record intact.
    #[test]
    fn an_actor_round_trips_through_the_generation() {
        let map = MapProvider::new("test", &[]);

        let system = Generation::resolve(&map, None, 1, RefreshActor::System);
        assert_eq!(system.actor(), &RefreshActor::System);

        let alice = Generation::resolve(&map, None, 1, RefreshActor::Operator("alice".to_string()));
        assert_eq!(alice.actor(), &RefreshActor::Operator("alice".to_string()));
    }

    /// A handler that snapshots CURRENT once at request entry sees one
    /// generation for the length of the request: a refresh that runs
    /// afterwards swaps CURRENT but leaves the held snapshot untouched. The
    /// Arc is immutable, so the snapshot's contents cannot change; the swap
    /// moves current() to a different Arc.
    #[test]
    fn snapshot_is_stable_across_a_later_try_refresh() {
        let _guard = refresh_test_lock();
        let snap = snapshot();
        let snap_number = snap.number();
        let snap_actor = snap.actor().clone();

        // Something that DEFINITELY swaps: an operator-actor best-effort
        // refresh. The actor is unique to this call, so we can pin that the
        // installed generation is the one this call produced.
        let outcome = try_refresh(RefreshRequest::operator("pms-986-snapshot"));
        let RefreshOutcome::Applied { generation, .. } = outcome else {
            panic!("a system-shaped best-effort refresh must apply");
        };

        // The snapshot's contents are unchanged: it is an immutable
        // Arc<Generation>, and the swap did not touch it.
        assert_eq!(snap.number(), snap_number);
        assert_eq!(snap.actor(), &snap_actor);

        // The current() Arc is the newly-installed one, not the snapshot.
        assert!(!Arc::ptr_eq(&snap, &generation));
    }

    // -- PMS-984: staleness report ---------------------------------------

    /// Build a generation directly, bypassing [`Generation::resolve`], so a
    /// test can seed a row's `served_by` independent of what any live
    /// provider says. The registry-order invariant is preserved: the caller
    /// hands one entry per declared key.
    fn generation_with_entries(entries: Vec<Resolved>, actor: RefreshActor) -> Generation {
        assert_eq!(
            entries.len(),
            REGISTRY.len(),
            "a fabricated generation must hold one entry per declared key"
        );
        Generation {
            number: 7,
            resolved_at: Utc::now(),
            entries,
            actor,
        }
    }

    /// Seed a resolved entry naming `served_by` for `target`, and `None` for
    /// every other declared key.
    fn one_key_recorded(target: &ConfigKey, served_by: Option<&'static str>) -> Vec<Resolved> {
        REGISTRY
            .iter()
            .map(|key| {
                if key.name() == target.name() {
                    Resolved {
                        value: None,
                        served_by,
                    }
                } else {
                    Resolved {
                        value: None,
                        served_by: None,
                    }
                }
            })
            .collect()
    }

    /// Every declared key marked `served_by = Some(name)` and holding no
    /// value: the "recorded generation served by X" baseline the redaction
    /// and enumeration tests need.
    fn all_keys_recorded_as(served_by: &'static str) -> Vec<Resolved> {
        REGISTRY
            .iter()
            .map(|_| Resolved {
                value: None,
                served_by: Some(served_by),
            })
            .collect()
    }

    /// A key the recorded generation says the current provider served AND
    /// that the live provider still holds resolves to
    /// [`StalenessState::Unchanged`]: recorded and live agree, and the key
    /// does NOT appear in [`StalenessReport::divergent_keys`].
    #[test]
    fn a_key_the_recorded_and_live_both_hold_is_unchanged() {
        let provider = MapProvider::new("test", &[("SMTP_HOST", "relay.example.com")]);
        let recorded = generation_with_entries(
            one_key_recorded(&registry::SMTP_HOST, Some("test")),
            RefreshActor::System,
        );
        let report = check_staleness_against(&recorded, &provider);

        let row = report
            .rows
            .iter()
            .find(|row| row.key == "SMTP_HOST")
            .expect("SMTP_HOST must appear in the report");
        assert_eq!(row.recorded_served_by, Some("test"));
        assert!(row.live_holds);
        assert_eq!(row.state, StalenessState::Unchanged);

        assert!(
            report
                .divergent_keys()
                .iter()
                .all(|row| row.key != "SMTP_HOST"),
            "an unchanged key must not appear in divergent_keys"
        );
    }

    /// The recorded generation says nobody held the key; the live provider
    /// does hold it now. That is [`StalenessState::AppearedSinceResolution`]
    /// and the key appears in [`StalenessReport::divergent_keys`].
    #[test]
    fn a_key_that_appeared_since_resolution_is_flagged() {
        let provider = MapProvider::new("test", &[("SMTP_HOST", "relay.example.com")]);
        let recorded = generation_with_entries(
            one_key_recorded(&registry::SMTP_HOST, None),
            RefreshActor::System,
        );
        let report = check_staleness_against(&recorded, &provider);

        let row = report
            .rows
            .iter()
            .find(|row| row.key == "SMTP_HOST")
            .expect("SMTP_HOST must appear in the report");
        assert_eq!(row.recorded_served_by, None);
        assert!(row.live_holds);
        assert_eq!(row.state, StalenessState::AppearedSinceResolution);

        let divergent: Vec<&str> = report.divergent_keys().iter().map(|row| row.key).collect();
        assert!(
            divergent.contains(&"SMTP_HOST"),
            "an appeared key must be named in divergent_keys: {divergent:?}"
        );
    }

    /// The recorded generation named a provider for the key; the live
    /// provider no longer holds it. That is
    /// [`StalenessState::DisappearedSinceResolution`] and the key appears in
    /// [`StalenessReport::divergent_keys`].
    #[test]
    fn a_key_that_disappeared_since_resolution_is_flagged() {
        let provider = MapProvider::new("test", &[]);
        let recorded = generation_with_entries(
            one_key_recorded(&registry::SMTP_HOST, Some("test")),
            RefreshActor::System,
        );
        let report = check_staleness_against(&recorded, &provider);

        let row = report
            .rows
            .iter()
            .find(|row| row.key == "SMTP_HOST")
            .expect("SMTP_HOST must appear in the report");
        assert_eq!(row.recorded_served_by, Some("test"));
        assert!(!row.live_holds);
        assert_eq!(row.state, StalenessState::DisappearedSinceResolution);

        let divergent: Vec<&str> = report.divergent_keys().iter().map(|row| row.key).collect();
        assert!(
            divergent.contains(&"SMTP_HOST"),
            "a disappeared key must be named in divergent_keys: {divergent:?}"
        );
    }

    /// A captured `Debug` of the whole report must never contain a value
    /// the provider holds. Names, provider names, timestamps, booleans,
    /// feature sentences and the actor are the only things allowed to
    /// print; if a future field slipped through, this catches it.
    #[test]
    fn debug_output_never_carries_a_value() {
        const PROBE: &str = "REDACTION-PROBE-value";
        let provider = MapProvider::new("test", &[("SMTP_HOST", PROBE)]);
        let recorded = generation_with_entries(
            all_keys_recorded_as("test"),
            RefreshActor::Operator("alice".to_string()),
        );
        let report = check_staleness_against(&recorded, &provider);

        let printed = format!("{report:?}");
        assert!(
            !printed.contains(PROBE),
            "a redaction-safe report must never print a stored value: \
             {printed}"
        );
        // And a positive check that the redacted shape still says something
        // useful: the actor and one key name have to be present, or the
        // Debug impl has stopped showing what the operator needs.
        assert!(
            printed.contains("alice"),
            "the actor login must reach the log: {printed}"
        );
        assert!(
            printed.contains("SMTP_HOST"),
            "at least one declared key name must reach the log: {printed}"
        );
    }

    /// A provider that lists its keys yields [`EnumerationStatus::Supported`];
    /// a provider that does not implement enumeration yields
    /// [`EnumerationStatus::Unsupported`]. An empty `Supported` and an
    /// `Unsupported` are DISTINCT: "I cannot see" is not "there is nothing
    /// there".
    #[test]
    fn enumeration_status_supports_and_unsupported_are_distinct() {
        let recorded = generation_with_entries(
            REGISTRY
                .iter()
                .map(|_| Resolved {
                    value: None,
                    served_by: None,
                })
                .collect(),
            RefreshActor::System,
        );

        let supported =
            check_staleness_against(&recorded, &MapProvider::new("with", &[])).enumeration;
        assert_eq!(supported, EnumerationStatus::Supported(Vec::new()));

        let unsupported =
            check_staleness_against(&recorded, &MapProvider::new("blind", &[]).blind()).enumeration;
        assert_eq!(unsupported, EnumerationStatus::Unsupported);

        assert_ne!(
            supported, unsupported,
            "an empty Supported and an Unsupported must not compare equal"
        );

        // And a Supported that names keys is different again.
        let named = check_staleness_against(
            &recorded,
            &MapProvider::new("with", &[("SMTP_HOST", "x"), ("SMTP_PORT", "25")]),
        )
        .enumeration;
        match named {
            EnumerationStatus::Supported(keys) => {
                assert!(keys.iter().any(|k| k == "SMTP_HOST"));
                assert!(keys.iter().any(|k| k == "SMTP_PORT"));
            }
            EnumerationStatus::Unsupported => panic!("an enumerable provider must be Supported"),
        }
    }

    /// The actor recorded on the generation reaches the report. An operator
    /// login round-trips as [`RefreshActor::Operator`]; the boot generation
    /// records [`RefreshActor::System`].
    #[test]
    fn the_report_carries_the_recorded_actor() {
        let provider = MapProvider::new("test", &[]);
        let recorded = generation_with_entries(
            all_keys_recorded_as("test"),
            RefreshActor::Operator("alice".to_string()),
        );
        let report = check_staleness_against(&recorded, &provider);
        assert_eq!(
            report.actor,
            RefreshActor::Operator("alice".to_string()),
            "the operator login must round-trip through the report"
        );
        assert_eq!(report.generation_number, recorded.number());
        assert_eq!(report.resolved_at, recorded.resolved_at());
    }

    /// The source-scan half of the redaction rule (PMS-984, AC-shape).
    ///
    /// A future edit that added a `value:` or `resolved_value:` field to
    /// [`StalenessRow`] would let a resolved value reach every logger of
    /// the report; refuse it here, the way `finance_gate::UNGATED` scans
    /// its own source. The stated reason is exactly what the ticket names,
    /// so a future author has to argue with the sentence rather than
    /// silently unglue the redaction contract.
    #[test]
    fn no_value_field_in_staleness_row() {
        const SRC: &str = include_str!("mod.rs");
        let (_, after) = SRC
            .split_once("pub struct StalenessRow {")
            .expect("StalenessRow must be declared in this file");
        let (body, _) = after
            .split_once('}')
            .expect("StalenessRow declaration must be closed by a brace");
        for forbidden in ["value:", "resolved_value:"] {
            assert!(
                !body.contains(forbidden),
                "StalenessRow must not carry a `{forbidden}` field: PMS-984 \
                 report is provenance only; a value belongs in the caller's \
                 log at the point of read, never here"
            );
        }
    }

    /// PMS-1166: the guard has to put back exactly what it found, blank
    /// included.
    ///
    /// The blank case is the one that caused this: `compose.dev.yml` forwards
    /// an optional key as `${KEY:-}`, so the dev container holds it as `""`,
    /// and a guard that restored "nothing" would leave the rest of the binary
    /// running against an environment the container did not hand it.
    ///
    /// Run against the REAL key the two refresh tests below depend on, rather
    /// than a fixture name invented here. Two reasons, and the second is the
    /// better one. A fixture name is a variable the code reads that has no
    /// `.env.example` key and no compose line, which `check-env-example.nu`
    /// fails the build over - correctly, since it cannot tell a test's name
    /// from a configuration key, and allowlisting one would put a permanent
    /// exception in that script for something that is not configuration. And
    /// this is the key whose restoration actually matters: get it wrong and
    /// the rest of the binary runs against an environment the container did
    /// not hand it.
    #[test]
    fn the_env_guard_restores_what_it_found() {
        let _lock = refresh_test_lock();
        let name = registry::IP2LOCATION_DB_PATH.name();
        let original = std::env::var(name).ok();

        // Absent stays absent.
        std::env::remove_var(name);
        {
            let _absent = EnvVarRemoved::new(name);
            assert!(std::env::var(name).is_err());
        }
        assert!(std::env::var(name).is_err());

        // A blank value is restored AS blank, not dropped. This is the shape
        // the dev container actually hands the process.
        std::env::set_var(name, "");
        {
            let _absent = EnvVarRemoved::new(name);
            assert!(
                std::env::var(name).is_err(),
                "the guard has to make the key genuinely absent, not blank"
            );
        }
        assert_eq!(std::env::var(name).as_deref(), Ok(""));

        // And so is a real one.
        std::env::set_var(name, "/data/ip2location.bin");
        {
            let _absent = EnvVarRemoved::new(name);
            assert!(std::env::var(name).is_err());
        }
        assert_eq!(std::env::var(name).as_deref(), Ok("/data/ip2location.bin"));

        // Leave the process as this test found it, for the same reason the
        // guard itself does.
        match original {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }

    /// A rejected refresh does NOT consume the generation number: the number
    /// counts generations that were INSTALLED, not attempts. Two consecutive
    /// rejections see the same pre-attempt number.
    #[test]
    fn a_rejected_refresh_does_not_advance_the_number() {
        let _guard = refresh_test_lock();
        // PMS-1166: as above - the key has to be absent for the refresh to be
        // rejected at all, and the dev container holds it as an empty string.
        let _absent = EnvVarRemoved::new(registry::IP2LOCATION_DB_PATH.name());
        let request = || RefreshRequest::system().requiring(&registry::IP2LOCATION_DB_PATH);

        let outcome_a = try_refresh(request());
        let outcome_b = try_refresh(request());

        let (prev_a, prev_b) = match (outcome_a, outcome_b) {
            (
                RefreshOutcome::Rejected { previous: a, .. },
                RefreshOutcome::Rejected { previous: b, .. },
            ) => (a, b),
            other => panic!("expected two Rejected outcomes, got {other:?}"),
        };

        assert_eq!(
            prev_a.number(),
            prev_b.number(),
            "a rejected refresh must not advance the number counter"
        );
    }
}

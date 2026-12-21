//! Shared data model for the admin configuration surface.
//!
//! Collects the ACTION half of `try_refresh` and the OBSERVATION half of
//! `check_staleness` behind one module so a future CLI call site reuses the
//! same code path as the HTTP handlers. `docs/providers.md:168` pairs the
//! two intentionally: an operator sees the divergent-keys list and the
//! action that fixes it at the same URL.
//!
//! This module holds NO HTTP concerns. The routes in `admin_routes.rs`
//! translate between HTTP bodies and these methods; a future `mokosh-server`
//! subcommand under `src/cli/` calls these same methods directly.

use crate::config::{
    check_staleness, refuse_refresh_of_bootstrap, try_refresh, ConfigKey, RefreshOutcome,
    RefreshRequest, StalenessReport, REGISTRY,
};
use crate::utils::error::{AppError, AppResult};

/// The shared surface both the HTTP route and a future CLI call into.
///
/// Unit struct; the methods are the whole API. Associated functions would
/// work too, but a struct lets a future test fixture replace it if the CLI
/// subcommand needs to stub refresh for a dry-run pass.
pub struct AdminConfigSurface;

/// The operator-supplied list of required keys for a refresh request.
///
/// The HTTP body carries key NAMES (strings); this type carries resolved
/// `&'static ConfigKey` references after the lookup. Separating the two
/// means an unknown name becomes an `AppError::not_found` before the
/// request ever touches `try_refresh`, which is where the Bootstrap-tier
/// refusal already lives.
#[derive(Debug)]
pub struct ResolvedRequiredKeys {
    pub keys: Vec<&'static ConfigKey>,
}

impl AdminConfigSurface {
    /// Return the current staleness snapshot.
    ///
    /// Thin delegation to [`check_staleness`]; separated so a CLI call site
    /// reads the same function name the operator runs as `nu config:
    /// staleness` without learning the lower-level API.
    pub fn staleness(&self) -> StalenessReport {
        check_staleness()
    }

    /// Resolve a list of key names against [`REGISTRY`], refusing any
    /// Bootstrap-tier key up front per `docs/invariants/config-providers.md`.
    ///
    /// Unknown names return `AppError::not_found`; a Bootstrap-tier key
    /// returns whatever [`refuse_refresh_of_bootstrap`] decides (today a
    /// validation error naming the key). Both refusals happen BEFORE any
    /// I/O, so a mixed list that includes one bad name never partially
    /// refreshes.
    pub fn resolve_required_keys(&self, names: &[String]) -> AppResult<ResolvedRequiredKeys> {
        let mut keys = Vec::with_capacity(names.len());
        for name in names {
            let key = key_by_name(name)
                .ok_or_else(|| AppError::not_found(format!("unknown config key: {name}")))?;
            refuse_refresh_of_bootstrap(key)?;
            keys.push(key);
        }
        Ok(ResolvedRequiredKeys { keys })
    }

    /// Run a refresh under the supplied operator login + required keys.
    ///
    /// The caller supplies the operator identity so the resulting
    /// generation records the human who triggered the swap. Returns the
    /// `RefreshOutcome` directly; the HTTP route maps the two variants
    /// to status codes and bodies.
    pub fn refresh(
        &self,
        operator_login: String,
        required: ResolvedRequiredKeys,
    ) -> RefreshOutcome {
        let mut request = RefreshRequest::operator(operator_login);
        for key in required.keys {
            request = request.requiring(key);
        }
        try_refresh(request)
    }
}

/// Look up a key by its declared name. Mirrors the private pattern used by
/// [`crate::config::tier_of`]; exposed here because the admin surface is
/// the first caller that needs the whole `ConfigKey` rather than just one
/// of its attributes.
fn key_by_name(name: &str) -> Option<&'static ConfigKey> {
    REGISTRY.iter().copied().find(|key| key.name() == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::registry;

    #[test]
    fn resolve_required_keys_accepts_a_non_bootstrap_name() {
        let surface = AdminConfigSurface;
        let resolved = surface
            .resolve_required_keys(&[registry::SMTP_HOST.name().to_string()])
            .expect("SMTP_HOST is Application-tier and resolves cleanly");
        assert_eq!(resolved.keys.len(), 1);
        assert_eq!(resolved.keys[0].name(), registry::SMTP_HOST.name());
    }

    #[test]
    fn resolve_required_keys_refuses_an_unknown_name() {
        let surface = AdminConfigSurface;
        let err = surface
            .resolve_required_keys(&["DEFINITELY_NOT_A_REAL_KEY".to_string()])
            .expect_err("unknown names must not resolve");
        // The error carries the offending name so the operator sees which one.
        let msg = format!("{err:?}");
        assert!(
            msg.contains("DEFINITELY_NOT_A_REAL_KEY"),
            "error must name the unknown key, got {msg}"
        );
    }

    #[test]
    fn resolve_required_keys_refuses_a_bootstrap_name_before_io() {
        let surface = AdminConfigSurface;
        // Find any Bootstrap-tier key from the registry; the point is
        // generic bootstrap refusal, not a specific key's name.
        let bootstrap_name = REGISTRY
            .iter()
            .find(|k| matches!(k.tier(), crate::config::registry::Tier::Bootstrap))
            .map(|k| k.name())
            .expect("the registry declares at least one Bootstrap-tier key");
        let err = surface
            .resolve_required_keys(&[bootstrap_name.to_string()])
            .expect_err("a Bootstrap-tier key must refuse before I/O");
        let msg = format!("{err:?}");
        assert!(
            msg.contains(bootstrap_name),
            "error must name the refused bootstrap key, got {msg}"
        );
    }

    #[test]
    fn resolve_required_keys_accepts_an_empty_list() {
        let surface = AdminConfigSurface;
        let resolved = surface
            .resolve_required_keys(&[])
            .expect("an empty list is a best-effort refresh");
        assert!(resolved.keys.is_empty());
    }

    #[test]
    fn staleness_returns_the_shared_report() {
        let surface = AdminConfigSurface;
        let report = surface.staleness();
        // The report is a snapshot; its shape is what this surface exposes.
        // Existence of generation_number and rows list is the contract.
        assert!(report.rows.iter().all(|row| !row.key.is_empty()));
    }
}

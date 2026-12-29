//! Database module for PostgreSQL connection and operations

#[cfg(feature = "server")]
mod checksum_repair;

#[cfg(feature = "server")]
pub mod contact_duplicate_resolve;

// SPEC-2.3
#[cfg(feature = "server")]
mod pool;

#[cfg(feature = "server")]
pub use pool::{Database, TenantTransaction};

// Self-provision the split DB roles at server startup. Called from
// `main` before `Database::new` and migrations.
#[cfg(feature = "server")]
pub mod provision;

// Read helpers over `identities` and `tenant_memberships`. Called live
// from the auth middleware/service and the tenant routes
// (`modules/auth/middleware.rs`, `modules/auth/service.rs`,
// `modules/tenants/routes.rs`).
#[cfg(feature = "server")]
pub mod identity;

// Read + write helpers for `platform_admins`. Distinct credential store
// for the platform super-admin persona (created by migration 160,
// backfilled from the `users` rows by 161, which 162 then retired; the
// "131 + 132" wording that appeared in 162's own comment was wrong, and
// 162 is immutable, so a later migration carries the correction beside
// the fix).
#[cfg(feature = "server")]
pub mod platform_admin;

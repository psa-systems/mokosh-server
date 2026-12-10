//! Utility modules for Mokosh Server

// the deployment's product name, cached in-process so the DB-free
// paths (the catch-all 404 page, mail built inside an open transaction) can
// read it synchronously.
pub mod app_name;
pub mod client_ip;
// the one `Content-Disposition` builder every download response
// (ticket attachments, report/billing/audit exports, the tenant data export)
// calls, so a filename edge case is handled the same way everywhere.
pub mod content_disposition;
pub mod crypto;
pub mod datetime;
// self-hosted vs SaaS. Decides whether mokosh owns platform identity
// or federates it to Bunyip, which is what makes local-account email moot.
pub mod deployment;
pub mod email;
pub mod email_layout;
pub mod error;
pub mod geoip;
pub mod html;
pub mod login_location;
// the one money formatter every rendered surface calls (a report
// PDF cell, a JSON `_display` field).
pub mod money;
// the one image allowlist every publicly-readable image route shares
// (tenant logo, KB article image, ticket inline image). SVG is refused there.
pub mod inline_image;
// `Json<T>` extractor that reads the `sanitize_json_body`
// middleware's already-parsed tree instead of re-parsing the raw body.
#[cfg(feature = "server")]
pub mod json;
// Shared IP classification: one `is_non_public_ip`, used by the
// login-location check and by the website probe's SSRF guard.
pub mod net;
pub mod pagination;
// shared password-strength policy consumed by every
// portal password write site (setup, reset, change). Agent surface will
// migrate onto this in a follow-up.
pub mod password_policy;
#[cfg(feature = "server")]
pub mod security_headers;
// TOTP (RFC 6238) + MFA recovery codes for the legacy HS256 auth flow.
// Relocated here from the removed `mokosh-auth-crypto` crate: the
// legacy login path is the only consumer, so the primitives live in the host
// crate now that the mokosh-auth (mechanism 2) workspace members are gone.
pub mod recovery;
// invisible-character normalization plus the JSON-body middleware
// that applies it before any handler deserializes a request.
pub mod text;
pub mod totp;
// the one place a server response logs that it could not resolve a
// person's name for an id it was asked to resolve.
pub mod unresolved_person;
// the one size-limit refusal every upload site shares (one status
// code, one wording), so a ticket attachment, a KB image, a tenant logo and a
// branding asset stop disagreeing on how "too big" is reported.
pub mod upload_limits;
pub mod validation;

// Re-exports
pub use error::{AppError, AppResult};
pub use pagination::{PaginatedResponse, PaginationParams};

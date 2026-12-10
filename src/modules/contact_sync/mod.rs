//! one-way contact import from an external directory.
//!
//! Mokosh never writes back: the scope requested is `contacts.readonly`
//!, so one-way is a permission rather than a promise this code
//! keeps. Supported providers are listed in [`provider::SUPPORTED`]: Google
//! Contacts (People API), Microsoft 365 (Graph), iCloud (CardDAV) and
//! locally-uploaded vCard files.
//!
//! * `provider`: the read-only seam, with `google`, `microsoft`, `icloud`
//!   and `vcard` implementations.
//! * `oauth`, `service`, `routes`: connecting and keeping a usable token
//!   .
//! * `normalize`, `matching`, `mapping`: what a source record means to the
//!   CRM, all pure.
//! * `sync`: one pass of one connection.
//! * `runs`: the queue of import runs and the scheduled worker that drains it
//!   .
//! * `locks`: an edit in Mokosh locks the field against the source; the
//!   service's provenance, unlink and data-removal methods are the rest of what
//!   decides whether a person trusts the integration.
//! * `vcard`: an uploaded `.vcf` file read into the same canonical records,
//!   bounded and never fetching what a card links to.
//! * `file_import`: that file uploaded, previewed and imported through the
//!   same engine, run queue and review queue as Google.

pub mod carddav;
pub mod client_cleanup;
pub mod file_import;
pub mod google;
pub mod icloud;
pub mod locks;
pub mod mapping;
pub mod matching;
pub mod microsoft;
pub mod microsoft_oauth;
pub mod normalize;
pub mod oauth;
pub mod provider;
pub mod routes;
pub mod runs;
pub mod service;
pub mod switch;
pub mod sync;
pub mod vcard;

pub use client_cleanup::ClientSecretCleanup;
pub use oauth::{OauthClient, SharedGoogleClient};
pub use service::ContactSyncService;

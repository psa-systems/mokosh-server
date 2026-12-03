//! Mokosh Server Modules
//!
//! This module contains all the business logic modules for Mokosh Server.
//! Each module is designed to be a discrete unit with its own API.

pub mod approvals;
pub mod asset_catalog;
pub mod assets;
pub mod audit;
pub mod auth;
pub mod billing;
/// Shared branding helpers. Owns the tenant + Company brand merge
/// (`effective::effective_branding`) and the parameterized asset store +
/// Company-scoped multipart handlers.
pub mod branding;
pub mod calendar;
pub mod contact_portal;
pub mod contact_sync;
pub mod contacts;
pub mod contracts;
/// Write-read-back-compare invariant, extracted from
/// `billing::credential_move` so provider-migrate reuses it rather than
/// re-implementing it beside a job the shape it named.
pub mod credential_move;
pub mod dashboards;
pub mod data_transfer;
/// Per-client documentation aggregate (assets with typed fields + credential
/// references + company-scoped KB articles). Composition over the three
/// owning modules; no new store, no secrets on the wire.
pub mod documentation;
pub mod email_intake;
// The Bills and Expenses subsystem. Phase 0 ships schema + models only;
// routes/service/worker land in later phases.
pub mod expenses;
pub mod features;
pub mod forms;
// Installed integrations per tenant, and which capabilities each one is
// handed. The registry declares what a provider supports; the row records
// what this tenant delegated.
pub mod integrations;
pub mod invitations;
pub mod ip_enrich;
pub mod knowledge_base;
pub mod members;
pub mod mileage_tracking;
pub mod notifications;
pub mod opportunities;
pub mod platform;
pub mod portal_roles;
pub mod projects;
pub mod quotes;
pub mod reports;
pub mod rmm;
pub mod saved_reports;
pub mod search;
pub mod seed;
pub mod settings;
pub mod sla;
pub mod status;
pub mod teams;
pub mod tenants;
pub mod ticket_templates;
pub mod tickets;
pub mod time_tracking;
pub mod workflows;

//! Phase 2b-rest: Mokosh -> external invoice-issuer mapping
//! service.
//!
//! A delegated invoice carries three ids the local path never cared
//! about: the external customer id (Xero `ContactID` / QuickBooks
//! `CustomerRef.value`) the invoice is billed to, the external item id
//! each line references, and the external organisation / realm the
//! whole call is scoped to. The customer and item mappings live in
//! their own tables (`invoice_issuer_company_mappings`,
//! `invoice_issuer_product_mappings`, migration 282); the external
//! organisation / realm sits on `integrations.external_organisation_id`.
//!
//! This module is the read-side surface over all three. Both halves
//! that used to be deferred are live: `invoice_issuer_dispatch.rs`
//! reads these mappings on the `create_invoice` dispatch path, and
//! `invoice_issuer_mapping_routes.rs` writes them through the admin
//! HTTP surface (mounted from `src/api/router.rs`).

use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::Database;
use crate::modules::auth::TenantId;
use crate::modules::billing::invoice_issuer::InvoiceProviderKind;
use crate::utils::error::{AppError, AppResult};

/// Turn a foreign-key violation on a mapping's own target column into a
/// `NotFound` naming what was missing.
///
/// Every upsert here writes a row whose target id came from the request path,
/// so a `23503` on the target FK means the caller named a company, product,
/// vendor, expense category or user that is not there. That is a fact about
/// the request, and `docs/invariants/error-visibility.md` is explicit that a
/// client-stated conflict is not a server fault: without this the shared
/// `From<sqlx::Error> for AppError` falls through to a 500 and an `error` log
/// line, which is the server reporting its own correct refusal as a fault.
/// The shared conversion already does this for `23505`; it cannot do it for
/// `23503`, because only the call site knows which of a request's references
/// the constraint was about.
///
/// 404 rather than 409 because the id is in the path and names a resource that
/// does not exist, which is how an unknown asset is already answered on
/// `POST /assets/{id}/credentials`. `ExpensesService::delete_vendor` is the
/// 409 case for comparison: there the row the caller named DOES exist and the
/// reference is what refuses.
///
/// Scoped to a specific constraint name rather than any `23503`: each mapping
/// row also carries FKs on `tenant_id` and (via `integrations`) `provider`,
/// and a violation on one of those is a seed or migration fault, not a
/// client-named-missing-resource case. Matching only on SQLSTATE would answer
/// "Vendor not found" for a tenant_id miss, misleading the admin and the
/// dashboard. A non-target `23503` and every other database error fall
/// through to the shared `From<sqlx::Error> for AppError` path, which still
/// logs at `error` and still answers 500.
fn missing_target(e: sqlx::Error, target_fk: &'static str, entity: &'static str) -> AppError {
    if let Some(d) = e.as_database_error() {
        if d.code().as_deref() == Some("23503") && d.constraint() == Some(target_fk) {
            return AppError::NotFound(entity.to_string());
        }
    }
    e.into()
}

/// One row of `invoice_issuer_company_mappings`: a Mokosh company
/// maps to the external customer the provider knows it as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow)]
pub struct CompanyMapping {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub company_id: Uuid,
    pub external_customer_id: String,
}

/// One row of `invoice_issuer_vendor_mappings`: a Mokosh vendor maps to
/// the vendor a bill is raised against in the provider.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct VendorMapping {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub vendor_id: Uuid,
    pub external_vendor_id: String,
}

/// One row of `invoice_issuer_user_mappings`: a member of the tenant maps
/// to the contact the provider knows them as.
///
/// A reimbursement names the person who was paid back, and Xero refuses a
/// bank transaction with no `Contact` at all.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct UserMapping {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub user_id: Uuid,
    pub external_contact_id: String,
}

/// One row of `invoice_issuer_expense_account_mappings`: a Mokosh
/// expense category maps to the ledger account a delegated bill line
/// posts to.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ExpenseAccountMapping {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub category_id: Uuid,
    pub external_account_id: String,
}

/// One row of `invoice_issuer_product_mappings`: a Mokosh product
/// maps to the external item each line of a delegated invoice has to
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow)]
pub struct ProductMapping {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub provider: String,
    pub product_id: Uuid,
    pub external_item_id: String,
}

// SPEC-13.1072: every query is tenant-scoped
/// Read-side service over the three mapping surfaces an external
/// delegated issue needs. Writes land in Phase 2c with the admin SPA
/// surfaces that build the mappings.
#[derive(Clone)]
pub struct InvoiceIssuerMappingService {
    db: Database,
}

impl InvoiceIssuerMappingService {
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Takes a transaction-scoped advisory lock for one tenant and provider
    /// and returns the transaction holding it. Dropping or committing the
    /// transaction releases it. Serialises the OAuth refresh: providers rotate
    /// the refresh token on every refresh, so two concurrent refreshes from the
    /// same old token would fail the loser with `invalid_grant`.
    pub async fn lock_credential_refresh(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
    ) -> AppResult<crate::db::TenantTransaction<'_>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!(
                "invoice-issuer-refresh:{}:{}",
                *tenant_id,
                provider.as_str()
            ))
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    // SPEC-13.1073
    /// Resolve the external customer id for one Mokosh company. Returns
    /// `None` when no mapping has been set for this `(tenant, provider,
    /// company)` triple; the dispatcher turns that into a well-known
    /// refusal ("company X is not mapped to a <provider> customer")
    /// rather than silently sending the row without a `ContactID`.
    pub async fn get_customer_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        company_id: Uuid,
    ) -> AppResult<Option<CompanyMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<CompanyMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, company_id, external_customer_id
               FROM invoice_issuer_company_mappings
               WHERE tenant_id = $1 AND provider = $2 AND company_id = $3"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(company_id)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(row)
    }

    // SPEC-13.1073
    /// Batched sibling of [`Self::get_customer_mapping`] for the lines
    /// of one invoice. Returns a map keyed by `product_id` so the
    /// caller resolves every line's `external_item_id` with one round
    /// trip; an unmapped product id is absent from the map and the
    /// dispatcher refuses the issue at a named line.
    pub async fn get_product_mappings(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        product_ids: &[Uuid],
    ) -> AppResult<std::collections::HashMap<Uuid, ProductMapping>> {
        if product_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<ProductMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, product_id, external_item_id
               FROM invoice_issuer_product_mappings
               WHERE tenant_id = $1 AND provider = $2 AND product_id = ANY($3)"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(product_ids)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows.into_iter().map(|r| (r.product_id, r)).collect())
    }

    // SPEC-13.1073
    /// Resolve the external vendor id for one Mokosh vendor.
    ///
    /// The bill half of [`Self::get_customer_mapping`]. A bill names a
    /// vendor over there the way an invoice names a customer, and the
    /// two cannot share a table: the company mapping's `company_id` is
    /// a foreign key into `companies` and a vendor is a row in
    /// `vendors`.
    pub async fn get_vendor_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        vendor_id: Uuid,
    ) -> AppResult<Option<VendorMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<VendorMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, vendor_id, external_vendor_id
               FROM invoice_issuer_vendor_mappings
               WHERE tenant_id = $1 AND provider = $2 AND vendor_id = $3"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(vendor_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    // SPEC-13.1075: returns every provider
    /// Every vendor mapping this tenant holds, across every provider, for the
    /// admin surface that lists vendors beside what they are over there.
    pub async fn list_vendor_mappings(&self, tenant_id: TenantId) -> AppResult<Vec<VendorMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<VendorMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, vendor_id, external_vendor_id
               FROM invoice_issuer_vendor_mappings
               WHERE tenant_id = $1
               ORDER BY created_at"#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }

    // SPEC-13.1076
    /// Set (or replace) the vendor mapping for a `(tenant, provider,
    /// vendor)` triple.
    ///
    /// The upsert is an `INSERT ... SELECT FROM vendors WHERE id = $3
    /// AND tenant_id = $1`: a vendor outside the caller's tenant yields
    /// zero source rows, so the insert does nothing and the caller sees
    /// the same `NotFound("Vendor")` as a vendor that does not exist
    /// anywhere. Without the tenant-scoped SELECT, a bare FK check runs
    /// with RLS bypassed and a sibling-tenant's UUID would insert fine,
    /// turning the surface into a cross-tenant existence oracle.
    pub async fn upsert_vendor_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        vendor_id: Uuid,
        external_vendor_id: &str,
    ) -> AppResult<VendorMapping> {
        if external_vendor_id.trim().is_empty() {
            return Err(AppError::BadRequest(
                "external_vendor_id cannot be blank".to_string(),
            ));
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<VendorMapping> = sqlx::query_as(
            r#"INSERT INTO invoice_issuer_vendor_mappings
                 (tenant_id, provider, vendor_id, external_vendor_id)
               SELECT $1, $2, $3, $4
                 FROM vendors
                 WHERE vendors.id = $3 AND vendors.tenant_id = $1
               ON CONFLICT (tenant_id, provider, vendor_id) DO UPDATE
                 SET external_vendor_id = EXCLUDED.external_vendor_id,
                     updated_at = NOW()
               RETURNING id, tenant_id, provider, vendor_id, external_vendor_id"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(vendor_id)
        .bind(external_vendor_id.trim())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.ok_or_else(|| AppError::NotFound("Vendor".to_string()))
    }

    // SPEC-13.1073
    /// Resolve the ledger account for each expense category one bill
    /// touches.
    ///
    /// Batched for the same reason [`Self::get_product_mappings`] is:
    /// one round trip for the whole bill, and a category absent from the
    /// map is the refusal the dispatcher names a line with.
    pub async fn get_expense_account_mappings(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        category_ids: &[Uuid],
    ) -> AppResult<std::collections::HashMap<Uuid, ExpenseAccountMapping>> {
        if category_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<ExpenseAccountMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, category_id, external_account_id
               FROM invoice_issuer_expense_account_mappings
               WHERE tenant_id = $1 AND provider = $2 AND category_id = ANY($3)"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(category_ids)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| (r.category_id, r)).collect())
    }

    // SPEC-13.1075
    /// Every expense-account mapping this tenant holds, both providers,
    /// for the admin surface that lists categories beside the account
    /// they post to.
    pub async fn list_expense_account_mappings(
        &self,
        tenant_id: TenantId,
    ) -> AppResult<Vec<ExpenseAccountMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<ExpenseAccountMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, category_id, external_account_id
               FROM invoice_issuer_expense_account_mappings
               WHERE tenant_id = $1
               ORDER BY provider, category_id"#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }

    // SPEC-13.1076
    /// Set (or replace) the account mapping for a `(tenant, provider,
    /// category)` triple.
    ///
    /// Tenant-scoped the same way [`Self::upsert_vendor_mapping`] is:
    /// an expense category id outside the caller's tenant yields zero
    /// source rows and answers `NotFound("Expense category")` instead of
    /// signalling that the id exists somewhere.
    pub async fn upsert_expense_account_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        category_id: Uuid,
        external_account_id: &str,
    ) -> AppResult<ExpenseAccountMapping> {
        if external_account_id.trim().is_empty() {
            return Err(AppError::BadRequest(
                "external_account_id cannot be blank".to_string(),
            ));
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<ExpenseAccountMapping> = sqlx::query_as(
            r#"INSERT INTO invoice_issuer_expense_account_mappings
                 (tenant_id, provider, category_id, external_account_id)
               SELECT $1, $2, $3, $4
                 FROM expense_categories
                 WHERE expense_categories.id = $3
                   AND expense_categories.tenant_id = $1
               ON CONFLICT (tenant_id, provider, category_id) DO UPDATE
                 SET external_account_id = EXCLUDED.external_account_id,
                     updated_at = NOW()
               RETURNING id, tenant_id, provider, category_id, external_account_id"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(category_id)
        .bind(external_account_id.trim())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.ok_or_else(|| AppError::NotFound("Expense category".to_string()))
    }

    // SPEC-13.1074
    /// The provider account a reimbursement is paid from.
    ///
    /// Read from the `integrations` row rather than a mapping table,
    /// because one value per tenant per provider is what it is; it lives
    /// here rather than on `IntegrationResponse` so the dispatcher reads
    /// every provider-side id through one seam, and so a widely used
    /// response type does not grow a field only this path wants.
    pub async fn get_payment_account(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
    ) -> AppResult<Option<String>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let value: Option<Option<String>> = sqlx::query_scalar(
            "SELECT external_payment_account_id FROM integrations \
             WHERE tenant_id = $1 AND provider = $2",
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        // Two layers of absence collapse to one on purpose: no integration
        // row and a row with no account set are the same answer to "can
        // this tenant be reimbursed through the provider", and the
        // dispatcher's refusal names the same route either way.
        Ok(value.flatten().filter(|v| !v.trim().is_empty()))
    }

    // SPEC-13.1073
    /// Resolve the provider contact for one member of the tenant
    ///.
    ///
    /// One per reimbursement rather than a batch: a claim names one
    /// submitter, where a bill names one vendor and many categories.
    pub async fn get_user_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        user_id: Uuid,
    ) -> AppResult<Option<UserMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<UserMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, user_id, external_contact_id
               FROM invoice_issuer_user_mappings
               WHERE tenant_id = $1 AND provider = $2 AND user_id = $3"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    // SPEC-13.1075
    /// Every people mapping this tenant holds, for the admin surface that
    /// lists members beside who they are over there.
    pub async fn list_user_mappings(&self, tenant_id: TenantId) -> AppResult<Vec<UserMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<UserMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, user_id, external_contact_id
               FROM invoice_issuer_user_mappings
               WHERE tenant_id = $1
               ORDER BY provider, user_id"#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }

    // SPEC-13.1076
    /// Set (or replace) the people mapping for a `(tenant, provider,
    /// user)` triple.
    ///
    /// Tenant-scoped the same way [`Self::upsert_vendor_mapping`] is.
    /// The `users` table already carries `tenant_id NOT NULL REFERENCES
    /// tenants(id)` (see `migrations/003_auth.sql`), so the SELECT
    /// filter is straight.
    pub async fn upsert_user_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        user_id: Uuid,
        external_contact_id: &str,
    ) -> AppResult<UserMapping> {
        if external_contact_id.trim().is_empty() {
            return Err(AppError::BadRequest(
                "external_contact_id cannot be blank".to_string(),
            ));
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<UserMapping> = sqlx::query_as(
            r#"INSERT INTO invoice_issuer_user_mappings
                 (tenant_id, provider, user_id, external_contact_id)
               SELECT $1, $2, $3, $4
                 FROM users
                 WHERE users.id = $3 AND users.tenant_id = $1
               ON CONFLICT (tenant_id, provider, user_id) DO UPDATE
                 SET external_contact_id = EXCLUDED.external_contact_id,
                     updated_at = NOW()
               RETURNING id, tenant_id, provider, user_id, external_contact_id"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(user_id)
        .bind(external_contact_id.trim())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.ok_or_else(|| AppError::NotFound("User".to_string()))
    }

    // SPEC-13.1076
    /// Set (or replace) the customer mapping for a `(tenant, provider,
    /// company)` triple. Phase 2c's admin SPA calls this through a
    /// dedicated handler; the service method ships now so Phase 2c
    /// does not have to touch two files at once.
    ///
    /// Tenant-scoped the same way [`Self::upsert_vendor_mapping`] is.
    pub async fn upsert_customer_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        company_id: Uuid,
        external_customer_id: &str,
    ) -> AppResult<CompanyMapping> {
        if external_customer_id.trim().is_empty() {
            return Err(AppError::BadRequest(
                "external_customer_id cannot be blank".to_string(),
            ));
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<CompanyMapping> = sqlx::query_as(
            r#"INSERT INTO invoice_issuer_company_mappings
                 (tenant_id, provider, company_id, external_customer_id)
               SELECT $1, $2, $3, $4
                 FROM companies
                 WHERE companies.id = $3 AND companies.tenant_id = $1
               ON CONFLICT (tenant_id, provider, company_id) DO UPDATE
                 SET external_customer_id = EXCLUDED.external_customer_id,
                     updated_at = NOW()
               RETURNING id, tenant_id, provider, company_id, external_customer_id"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(company_id)
        .bind(external_customer_id.trim())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.ok_or_else(|| AppError::NotFound("Company".to_string()))
    }

    // SPEC-13.1075
    /// Every company mapping this tenant has, both providers. Used by
    /// the admin SPA's listing surface.
    pub async fn list_company_mappings(
        &self,
        tenant_id: TenantId,
    ) -> AppResult<Vec<CompanyMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<CompanyMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, company_id, external_customer_id
               FROM invoice_issuer_company_mappings
               WHERE tenant_id = $1
               ORDER BY provider, company_id"#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows)
    }

    // SPEC-13.1075
    /// Every product mapping this tenant has, both providers. Same
    /// shape as [`Self::list_company_mappings`].
    pub async fn list_product_mappings(
        &self,
        tenant_id: TenantId,
    ) -> AppResult<Vec<ProductMapping>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<ProductMapping> = sqlx::query_as(
            r#"SELECT id, tenant_id, provider, product_id, external_item_id
               FROM invoice_issuer_product_mappings
               WHERE tenant_id = $1
               ORDER BY provider, product_id"#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows)
    }

    // SPEC-13.1076
    /// Set (or replace) the product mapping for one `(tenant, provider,
    /// product)` triple. Same shape as [`Self::upsert_customer_mapping`].
    ///
    /// Tenant-scoped the same way [`Self::upsert_vendor_mapping`] is.
    pub async fn upsert_product_mapping(
        &self,
        tenant_id: TenantId,
        provider: InvoiceProviderKind,
        product_id: Uuid,
        external_item_id: &str,
    ) -> AppResult<ProductMapping> {
        if external_item_id.trim().is_empty() {
            return Err(AppError::BadRequest(
                "external_item_id cannot be blank".to_string(),
            ));
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: Option<ProductMapping> = sqlx::query_as(
            r#"INSERT INTO invoice_issuer_product_mappings
                 (tenant_id, provider, product_id, external_item_id)
               SELECT $1, $2, $3, $4
                 FROM products
                 WHERE products.id = $3 AND products.tenant_id = $1
               ON CONFLICT (tenant_id, provider, product_id) DO UPDATE
                 SET external_item_id = EXCLUDED.external_item_id,
                     updated_at = NOW()
               RETURNING id, tenant_id, provider, product_id, external_item_id"#,
        )
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(product_id)
        .bind(external_item_id.trim())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.ok_or_else(|| AppError::NotFound("Product".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimum stub of `sqlx::error::DatabaseError` to wrap into a
    /// `sqlx::Error::Database` without a live Postgres. Only the two fields
    /// `missing_target` inspects need plausible values; the rest satisfy the
    /// trait signature.
    #[derive(Debug)]
    struct FakeDbErr {
        code: Option<String>,
        constraint: Option<String>,
    }

    impl std::fmt::Display for FakeDbErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "fake db error")
        }
    }

    impl std::error::Error for FakeDbErr {}

    impl sqlx::error::DatabaseError for FakeDbErr {
        fn message(&self) -> &str {
            "fake db error"
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.as_deref().map(std::borrow::Cow::Borrowed)
        }
        fn constraint(&self) -> Option<&str> {
            self.constraint.as_deref()
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::ForeignKeyViolation
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
    }

    fn fk_err(code: &str, constraint: &str) -> sqlx::Error {
        sqlx::Error::Database(Box::new(FakeDbErr {
            code: Some(code.to_string()),
            constraint: Some(constraint.to_string()),
        }))
    }

    #[test]
    fn target_fk_miss_is_notfound() {
        let err = fk_err("23503", "invoice_issuer_vendor_mappings_vendor_id_fkey");
        match missing_target(
            err,
            "invoice_issuer_vendor_mappings_vendor_id_fkey",
            "Vendor",
        ) {
            AppError::NotFound(entity) => assert_eq!(entity, "Vendor"),
            other => panic!("expected NotFound(Vendor), got {other:?}"),
        }
    }

    #[test]
    fn tenant_id_fk_miss_falls_through_to_database_error() {
        // A seed or migration bug can land a mapping row whose tenant_id
        // points nowhere; the request named a real vendor and is not at
        // fault. The shared `From<sqlx::Error>` path answers 500 and logs
        // at error, which is what the dashboard should see.
        let err = fk_err("23503", "invoice_issuer_vendor_mappings_tenant_id_fkey");
        match missing_target(
            err,
            "invoice_issuer_vendor_mappings_vendor_id_fkey",
            "Vendor",
        ) {
            AppError::Database(_) => {}
            other => panic!("expected Database(_), got {other:?}"),
        }
    }

    #[test]
    fn non_23503_passes_through() {
        // A 23505 is the shared conversion's own 409 case, and a 42P01
        // (relation does not exist) is a genuine fault. Either must bypass
        // the NotFound shortcut regardless of the constraint name.
        let dup = fk_err("23505", "invoice_issuer_vendor_mappings_vendor_id_fkey");
        assert!(matches!(
            missing_target(
                dup,
                "invoice_issuer_vendor_mappings_vendor_id_fkey",
                "Vendor"
            ),
            AppError::Conflict(_)
        ));

        let bad = fk_err("42P01", "invoice_issuer_vendor_mappings_vendor_id_fkey");
        assert!(matches!(
            missing_target(
                bad,
                "invoice_issuer_vendor_mappings_vendor_id_fkey",
                "Vendor"
            ),
            AppError::Database(_)
        ));
    }
}

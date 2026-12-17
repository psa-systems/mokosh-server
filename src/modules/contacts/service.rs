//! Contact service implementation

use crate::modules::auth::TenantId;
use chrono::{Duration, Utc};
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

use crate::db::Database;
use crate::modules::audit::{audit_write, AuditAction, AuditCtx};
use crate::modules::contact_portal::PaymentMethodsService;
use crate::modules::notifications::NotificationsService;
use crate::utils::crypto::{generate_token, hash_password, sha256_hex};
use crate::utils::email::salutation;
use crate::utils::error::{AppError, AppResult};
use crate::utils::pagination::PaginationParams;

use super::models::*;

/// The alternative every company-delete refusal ends with.
///
/// Phrased as the data change rather than as a UI gesture. The field has
/// existed since migration 004 and `UpdateCompanyRequest` already accepts it,
/// so this stays true regardless of whether a given client has caught up
/// (the SPA half tracks this separately).
const ARCHIVE_INSTEAD: &str =
    "archive it instead by setting its status to Inactive, which keeps its history \
     and takes it out of your active lists";

/// Turn a `23503` on the company DELETE into a refusal that says which records
/// blocked it and what to do about them.
///
/// The previous message listed every table that could block and told
/// the operator to "remove them first". For half of them that is advice they
/// must not take: deleting invoices, payments, contracts or time entries to
/// tidy a client list destroys the financial and billing record the deletion
/// was refused to protect. Those two cases now read differently, and both name
/// archiving, which is what the operator almost always actually wants.
///
/// Driven off the constraint name Postgres reports rather than a pre-flight
/// count per table: it is the authority on which FK actually fired, it costs no
/// extra queries, and a table added later cannot silently fall out of a
/// hand-maintained list - it lands on the generic arm instead.
/// One kind of record that stops a company being deleted.
pub struct CompanyBlocker {
    /// The foreign key Postgres names when it fires. Empty for `tickets`, which
    /// has its own pre-flight guard and never reaches the 23503 arm.
    pub constraint: &'static str,
    /// The table to count, for the deletion preview.
    pub table: &'static str,
    /// What to call it in a message a person reads.
    pub label: &'static str,
    /// Whether these records exist to be KEPT. Telling somebody to
    /// delete their invoices to tidy a client list destroys exactly the record
    /// the refusal is protecting, so retained blockers must never be phrased as
    /// something to clear first.
    pub retained: bool,
}

/// Every record that can stop a company delete.
///
/// Lifted out of `company_delete_blocked` so the refusal message
/// and the deletion preview read the same table. Two lists that have to agree
/// is how the CLIENT's hardcoded copy of these rules went stale within a week
/// of the blocker set changing; a second copy on the server would go the same way.
///
/// Anything NOT here either unlinks on delete (`projects`, `appointments`,
/// `active_timers`, `rmm_device_mappings`, `parent_company_id`, and `contacts`
/// via the contact-unlink rule) or cascades (`sites`, `contact_companies`,
/// `form_request_tokens`). See migration 113.
// SPEC-15.40: the one blocker list; refusal and preview both read it
pub const COMPANY_BLOCKERS: &[CompanyBlocker] = &[
    CompanyBlocker {
        constraint: "invoices_company_id_fkey",
        table: "invoices",
        label: "invoices",
        retained: true,
    },
    CompanyBlocker {
        constraint: "payments_company_id_fkey",
        table: "payments",
        label: "payments",
        retained: true,
    },
    CompanyBlocker {
        constraint: "contracts_company_id_fkey",
        table: "contracts",
        label: "contracts",
        retained: true,
    },
    CompanyBlocker {
        constraint: "time_entries_company_id_fkey",
        table: "time_entries",
        label: "time entries",
        retained: true,
    },
    CompanyBlocker {
        constraint: "mileage_entries_company_id_fkey",
        table: "mileage_entries",
        label: "mileage entries",
        retained: true,
    },
    // `tickets` is guarded by an explicit pre-flight count in `delete_company`
    // rather than by its FK, so it has no constraint name to match. It is a
    // blocker all the same, and the preview has to say so.
    CompanyBlocker {
        constraint: "",
        table: "tickets",
        label: "tickets",
        retained: false,
    },
    CompanyBlocker {
        constraint: "assets_company_id_fkey",
        table: "assets",
        label: "assets",
        retained: false,
    },
    CompanyBlocker {
        constraint: "quotes_company_id_fkey",
        table: "quotes",
        label: "quotes",
        retained: false,
    },
    CompanyBlocker {
        constraint: "credential_vault_company_id_fkey",
        table: "credential_vault",
        label: "stored credentials",
        retained: false,
    },
];

/// The wire shape lives in `mokosh_types` so mokosh-apps reads the same
/// definition instead of mirroring it, and `BlockingRecords` there is
/// `DeletionRecords` (the client-side name that survived the merge).
pub use mokosh_types::contacts::{CompanyDeletionPreview, DeletionRecords as BlockingRecords};

/// What a delete would unlink rather than destroy. Mirrors migration 113 plus
/// the `contacts` unlink rule.
// SPEC-15.44: preview "unlinked" kinds
const COMPANY_UNLINKED: &[(&str, &str)] = &[
    ("contacts", "contacts"),
    ("projects", "projects"),
    ("appointments", "appointments"),
    ("active_timers", "running timers"),
    ("rmm_device_mappings", "RMM device mappings"),
];

/// What a delete destroys outright.
// SPEC-15.44: preview "removed" kinds
const COMPANY_REMOVED: &[(&str, &str)] = &[
    ("sites", "sites"),
    ("form_request_tokens", "request form links"),
    ("contact_companies", "contact company links"),
    ("portal_exports", "portal exports"),
    ("portal_login_intents", "portal login links"),
    ("portal_roles", "company-scoped portal roles"),
];

// SPEC-15.38, SPEC-15.39: 23503 becomes a 400 naming the blocker
fn company_delete_blocked(constraint: Option<&str>) -> AppError {
    let named = constraint.and_then(|c| {
        COMPANY_BLOCKERS
            .iter()
            // An empty constraint never matches a real one Postgres reports.
            .find(|b| !b.constraint.is_empty() && b.constraint == c)
            .map(|b| (b.label, b.retained))
    });

    let message = match named {
        Some((label, true)) => format!(
            "Cannot delete company: it has {label}, which are kept as a permanent \
             financial and billing record and must not be removed to allow a \
             deletion. You can {ARCHIVE_INSTEAD}"
        ),
        Some((label, false)) => format!(
            "Cannot delete company: it has {label}. Remove or reassign them first, \
             or {ARCHIVE_INSTEAD}"
        ),
        // An FK this function has not been taught about. Say so plainly rather
        // than guessing which half it belongs to; the alternative still holds.
        None => format!(
            "Cannot delete company: other records still reference it. Remove or \
             reassign whatever can be moved, or {ARCHIVE_INSTEAD}"
        ),
    };
    AppError::BadRequest(message)
}

/// How long a portal setup link remains redeemable. Mirrors the
/// password-reset redemption window.
// SPEC-15.57: setup token lifetime
const PORTAL_SETUP_TOKEN_TTL_HOURS: i64 = 72;

/// Contact management service
#[derive(Clone)]
pub struct ContactService {
    db: Database,
    /// Base URL of the customer-facing SPA. The setup link is
    /// `{app_url}/portal/set-password?token=...`.
    app_url: String,
    /// The setup mail is queued through the same `auth.welcome`
    /// dispatch the staff welcome mail uses, so both render one template and
    /// both get the worker's retries. `None` in fixtures built without a
    /// dispatcher, which then queue nothing.
    notifications: Option<NotificationsService>,
    /// `delete_contact` detaches every card the contact saved
    /// (`contact_payment_methods`) on the provider side before removing the
    /// row, mirroring the standalone portal removal path's contract so the
    /// `ON DELETE CASCADE` on that table never drops a local reference to a
    /// card still attached on the provider. `None` in fixtures that never
    /// seed a payment method before deleting a contact; `delete_contact`
    /// only reaches for this when the contact actually has rows to detach.
    payment_methods: Option<Arc<PaymentMethodsService>>,
}

impl ContactService {
    pub fn new(db: Database) -> Self {
        Self {
            db,
            app_url: String::new(),
            notifications: None,
            payment_methods: None,
        }
    }

    /// Construct with the SPA base URL (the setup-link prefix) and the
    /// notifications dispatcher, so granting portal access queues the
    /// contact a setup link through the `auth.welcome` template.
    /// The server uses this constructor in `create_api_router`.
    pub fn with_dispatcher(
        db: Database,
        app_url: String,
        notifications: NotificationsService,
    ) -> Self {
        Self {
            db,
            app_url,
            notifications: Some(notifications),
            payment_methods: None,
        }
    }

    /// Attach the payment-methods service so `delete_contact` can detach a
    /// contact's saved cards on the provider side before removing the row.
    /// The server uses this in `create_api_router`, where the
    /// same `PaymentMethodsService` instance already serves the portal's own
    /// payment-method routes.
    pub fn with_payment_methods(mut self, payment_methods: Arc<PaymentMethodsService>) -> Self {
        self.payment_methods = Some(payment_methods);
        self
    }

    /// Reject a foreign id that does not belong to this tenant, so a request
    /// body cannot link a row to another tenant's data. `table` is a
    /// compile-time constant, never user input.
    async fn validate_fk(
        &self,
        tenant_id: TenantId,
        table: &'static str,
        id: Uuid,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let exists: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS(SELECT 1 FROM {table} WHERE tenant_id = $1 AND id = $2)"
        ))
        .bind(tenant_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if exists {
            Ok(())
        } else {
            Err(AppError::BadRequest(format!(
                "Referenced {table} not found in this tenant"
            )))
        }
    }

    async fn validate_fk_opt(
        &self,
        tenant_id: TenantId,
        table: &'static str,
        id: Option<Uuid>,
    ) -> AppResult<()> {
        match id {
            Some(id) => self.validate_fk(tenant_id, table, id).await,
            None => Ok(()),
        }
    }

    /// Validate every named foreign id in ONE query inside ONE transaction,
    /// rather than [`Self::validate_fk_opt`]'s one transaction per id.
    /// `checks` pairs each table with the id a request named for
    /// it; a `None` id is skipped, matching `validate_fk_opt`. Reports the
    /// same `"Referenced {table} not found in this tenant"` error the
    /// per-key checks did, for the first table (in `checks` order) whose id
    /// was not found.
    // SPEC-15.21: one query, one transaction; 400 on first missing id
    async fn validate_fks(
        &self,
        tenant_id: TenantId,
        checks: &[(&'static str, Option<Uuid>)],
    ) -> AppResult<()> {
        let present: Vec<(&'static str, Uuid)> = checks
            .iter()
            .filter_map(|(table, id)| id.map(|id| (*table, id)))
            .collect();
        if present.is_empty() {
            return Ok(());
        }
        let mut sql = String::from("SELECT ");
        for (i, (table, _)) in present.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!(
                "EXISTS(SELECT 1 FROM {table} WHERE tenant_id = $1 AND id = ${})",
                i + 2
            ));
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let mut query = sqlx::query(&sql).bind(tenant_id);
        for (_, id) in &present {
            query = query.bind(id);
        }
        let row = query.fetch_one(&mut *tx).await?;
        tx.commit().await?;
        for (i, (table, _)) in present.iter().enumerate() {
            let exists: bool = row.try_get(i)?;
            if !exists {
                return Err(AppError::BadRequest(format!(
                    "Referenced {table} not found in this tenant"
                )));
            }
        }
        Ok(())
    }

    /// `validate_fk` proves a contact is in the tenant; this proves it
    /// is a contact OF this company. The billing contact is both the invoice
    /// recipient and the portal invoice grant, so a stranger in the pointer
    /// would address the bill to someone outside the account.
    ///
    /// Membership accepts either carrier, because both are live: the legacy
    /// `contacts.company_id` scalar (kept as the mirror of the
    /// primary link) and a `contact_companies` row for a multi-company contact.
    // SPEC-15.26: billing contact must belong to the company
    async fn assert_contact_of_company(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
        contact_id: Option<Uuid>,
    ) -> AppResult<()> {
        let Some(contact_id) = contact_id else {
            return Ok(());
        };
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM contacts c \
             WHERE c.tenant_id = $1 AND c.id = $3 \
               AND (c.company_id = $2 \
                    OR EXISTS(SELECT 1 FROM contact_companies l \
                              WHERE l.tenant_id = $1 AND l.contact_id = c.id \
                                AND l.company_id = $2)))",
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(contact_id)
        .fetch_one(&mut *tx)
        .await?;
        if !member {
            return Err(AppError::BadRequest(
                "default_billing_contact_id must reference a contact of this company".to_string(),
            ));
        }
        Ok(())
    }

    // ========================================================================
    // COMPANIES
    // ========================================================================

    /// Create a new company
    // SPEC-15.20: foreign ids checked before any write
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn create_company(
        &self,
        tenant_id: TenantId,
        request: &CreateCompanyRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Company> {
        let company_id = Uuid::new_v4();
        // SPEC-15.24: absent addresses become empty parts
        let address = request.address.clone().unwrap_or_default();
        let billing_address = request.billing_address.clone().unwrap_or_default();

        // PSA audit: every foreign id from the request body must belong to
        // this tenant before it is linked.
        self.validate_fks(
            tenant_id,
            &[
                ("companies", request.parent_company_id),
                ("users", request.account_manager_id),
                ("sla_policies", request.sla_id),
            ],
        )
        .await?;

        // Mutation + audit row in one transaction so a rollback drops
        // both. CREATE: old = None, after captured by the new row id.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // Reject a duplicate name within the tenant
        // (case-insensitive, trimmed) before the INSERT so the common path
        // returns a friendly 409. The unique index added in migration 054
        // closes the TOCTOU race between two concurrent creates.
        // SPEC-15.22: trimmed, case-insensitive name check; internal excluded
        let name_taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM companies \
             WHERE tenant_id = $1 AND company_type <> 'internal' \
             AND lower(btrim(name)) = lower(btrim($2)))",
        )
        .bind(tenant_id)
        .bind(&request.name)
        .fetch_one(&mut *tx)
        .await?;
        if name_taken {
            return Err(AppError::Conflict(
                "A company with this name already exists".to_string(),
            ));
        }

        if let Err(e) = sqlx::query(
            r#"
            INSERT INTO companies (
                id, tenant_id, name, parent_company_id, company_type, status,
                industry, website, phone, fax,
                address_line1, address_line2, city, state, postal_code, country,
                billing_address_line1, billing_address_line2, billing_city,
                billing_state, billing_postal_code, billing_country,
                tax_id, account_number, account_manager_id, sla_id,
                payment_terms, tax_exempt, custom_fields, tags, notes, portal_enabled
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22,
                $23, $24, $25, $26, $27, $28, $29, $30, $31, $32
            )
            "#,
        )
        .bind(company_id)
        .bind(tenant_id)
        .bind(&request.name)
        .bind(request.parent_company_id)
        .bind(request.company_type.as_str())
        .bind(request.status.as_str())
        .bind(&request.industry)
        .bind(&request.website)
        .bind(&request.phone)
        .bind(&request.fax)
        .bind(&address.line1)
        .bind(&address.line2)
        .bind(&address.city)
        .bind(&address.state)
        .bind(&address.postal_code)
        .bind(&address.country)
        .bind(&billing_address.line1)
        .bind(&billing_address.line2)
        .bind(&billing_address.city)
        .bind(&billing_address.state)
        .bind(&billing_address.postal_code)
        .bind(&billing_address.country)
        .bind(&request.tax_id)
        .bind(&request.account_number)
        .bind(request.account_manager_id)
        .bind(request.sla_id)
        .bind(&request.payment_terms)
        .bind(request.tax_exempt)
        .bind(&request.custom_fields)
        .bind(&request.tags)
        .bind(&request.notes)
        .bind(request.portal_enabled)
        .execute(&mut *tx)
        .await
        {
            // Race backstop: another concurrent create won the unique index
            // (migration 054). Map 23505 to the same friendly 409 the
            // pre-flight check returns instead of a 500.
            // SPEC-15.23: lost race on the name index is a 409
            if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("23505") {
                return Err(AppError::Conflict(
                    "A company with this name already exists".to_string(),
                ));
            }
            return Err(e.into());
        }

        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM companies c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_optional(&mut *tx)
        .await?;

        // SPEC-15.24: create audit row in the same transaction
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Create,
            "companies",
            Some(company_id),
            None,
            after,
        )
        .await?;
        tx.commit().await?;

        self.get_company(tenant_id, company_id).await
    }

    /// Get company by ID
    /// Populate the optional rollup fields on a `CompanyResponse`
    /// (`account_manager_name`, `contact_count`, `site_count`,
    /// `open_ticket_count`). The base list / get queries are kept on
    /// the lean `Company` shape so internal callers that only need the
    /// row keep working; this method runs ONE follow-up query per page
    /// of results, regardless of page size, to fill in the counts the
    /// list page renders.
    // SPEC-15.30: rollup fields, one query per page
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn enrich_companies(
        &self,
        tenant_id: TenantId,
        mut responses: Vec<CompanyResponse>,
    ) -> AppResult<Vec<CompanyResponse>> {
        if responses.is_empty() {
            return Ok(responses);
        }
        let ids: Vec<Uuid> = responses.iter().map(|r| r.id).collect();
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows = sqlx::query_as::<_, CompanyRollupRow>(
            r#"
            SELECT
                c.id AS company_id,
                CASE
                    WHEN u.id IS NULL THEN NULL
                    ELSE u.first_name || ' ' || u.last_name
                END AS account_manager_name,
                -- count through the link table so a contact linked to
                -- this company as a secondary shows up, and one holding several
                -- links to it (impossible today, UNIQUE) is still counted once.
                (SELECT COUNT(DISTINCT cc.contact_id) FROM contact_companies cc
                    WHERE cc.tenant_id = c.tenant_id
                      AND cc.company_id = c.id) AS contact_count,
                (SELECT COUNT(*) FROM sites s
                    WHERE s.tenant_id = c.tenant_id
                      AND s.company_id = c.id) AS site_count,
                (SELECT COUNT(*) FROM tickets t
                    WHERE t.tenant_id = c.tenant_id
                      AND t.company_id = c.id
                      AND t.closed_at IS NULL) AS open_ticket_count
            FROM companies c
            LEFT JOIN users u ON u.id = c.account_manager_id
            WHERE c.tenant_id = $1
              AND c.id = ANY($2)
            "#,
        )
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut by_id: std::collections::HashMap<Uuid, CompanyRollupRow> =
            rows.into_iter().map(|r| (r.company_id, r)).collect();
        for resp in responses.iter_mut() {
            if let Some(row) = by_id.remove(&resp.id) {
                resp.account_manager_name = row.account_manager_name;
                resp.contact_count = Some(row.contact_count);
                resp.site_count = Some(row.site_count);
                resp.open_ticket_count = Some(row.open_ticket_count);
            }
        }
        // The CASE above resolves `account_manager_name` to NULL
        // both when there is no account manager (`u.id IS NULL`, legitimate)
        // and when `u.first_name`/`u.last_name` themselves are NULL (a failed
        // lookup); `account_manager_id` distinguishes the two.
        // SPEC-15.31: unresolved manager names are logged with ids
        let unresolved: Vec<Uuid> = responses
            .iter()
            .filter(|r| r.account_manager_id.is_some() && r.account_manager_name.is_none())
            .filter_map(|r| r.account_manager_id)
            .collect();
        crate::utils::unresolved_person::log_unresolved_person_names(
            "contacts.companies.account_manager",
            &unresolved,
        );
        Ok(responses)
    }

    // SPEC-15.4: 404 outside the tenant
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_company(&self, tenant_id: TenantId, company_id: Uuid) -> AppResult<Company> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row = sqlx::query_as::<_, CompanyRow>(
            r#"
            SELECT id, tenant_id, name, parent_company_id, company_type, status,
                   industry, website, phone, fax,
                   address_line1, address_line2, city, state, postal_code, country,
                   billing_address_line1, billing_address_line2, billing_city,
                   billing_state, billing_postal_code, billing_country,
                   tax_id, account_number, default_billing_contact_id,
                   default_technical_contact_id, account_manager_id, sla_id,
                   default_contract_id, payment_terms, tax_exempt,
                   custom_fields, tags, notes, logo_url, portal_enabled,
                   portal_id, portal_slug,
                   branding,
                   created_at, updated_at
            FROM companies
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Company".to_string()))?;

        Ok(row.into())
    }

    /// List companies with filters
    // SPEC-15.32: AND-combined filters with total
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn list_companies(
        &self,
        tenant_id: TenantId,
        filter: &CompanyFilter,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<Company>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i32;

        // Parallel WHERE clauses so the data and count queries each get
        // correctly numbered placeholders. data has $1 tenant + $2 limit
        // + $3 offset → filter binds at $4+; count has $1 tenant only →
        // filter binds at $2+. Sharing one WHERE string between them
        // misaligns the count_query bind sequence and trips postgres
        // 42P18 ("could not determine data type of parameter").
        let mut data_conds = vec!["tenant_id = $1".to_string()];
        let mut count_conds = vec!["tenant_id = $1".to_string()];
        let mut data_idx = 4;
        let mut count_idx = 2;

        if filter.q.is_some() {
            data_conds.push(format!("name ILIKE ${data_idx}"));
            count_conds.push(format!("name ILIKE ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.company_type.is_some() {
            data_conds.push(format!("company_type = ${data_idx}"));
            count_conds.push(format!("company_type = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        } else {
            // The default customer list excludes the tenant's internal
            // own-company so it never appears as a fake client in pickers. An
            // explicit `company_type=internal` filter (above branch) still
            // surfaces it, and lookup-by-id (`get_company`) is unaffected.
            // SPEC-15.33: default list hides the internal company
            data_conds.push("company_type <> 'internal'".to_string());
            count_conds.push("company_type <> 'internal'".to_string());
        }
        if filter.status.is_some() {
            data_conds.push(format!("status = ${data_idx}"));
            count_conds.push(format!("status = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.account_manager_id.is_some() {
            data_conds.push(format!("account_manager_id = ${data_idx}"));
            count_conds.push(format!("account_manager_id = ${count_idx}"));
        }

        let data_where = data_conds.join(" AND ");
        let count_where = count_conds.join(" AND ");
        // SPEC-15.34: unknown sort is 422
        let order_by = pagination.order_by("name", mokosh_types::sort::COMPANIES)?;

        let query = format!(
            r#"
            SELECT id, tenant_id, name, parent_company_id, company_type, status,
                   industry, website, phone, fax,
                   address_line1, address_line2, city, state, postal_code, country,
                   billing_address_line1, billing_address_line2, billing_city,
                   billing_state, billing_postal_code, billing_country,
                   tax_id, account_number, default_billing_contact_id,
                   default_technical_contact_id, account_manager_id, sla_id,
                   default_contract_id, payment_terms, tax_exempt,
                   custom_fields, tags, notes, logo_url, portal_enabled,
                   portal_id, portal_slug,
                   branding,
                   created_at, updated_at
            FROM companies
            WHERE {data_where}
            ORDER BY {order_by}
            LIMIT $2 OFFSET $3
            "#
        );

        let count_query = format!("SELECT COUNT(*) FROM companies WHERE {count_where}");

        // Execute queries
        let mut query_builder = sqlx::query_as::<_, CompanyRow>(&query)
            .bind(tenant_id)
            .bind(limit)
            .bind(offset);

        let mut count_builder = sqlx::query_scalar::<_, i64>(&count_query).bind(tenant_id);

        if let Some(ref q) = filter.q {
            let search = format!("%{}%", crate::utils::text::escape_like_wildcards(q));
            query_builder = query_builder.bind(search.clone());
            count_builder = count_builder.bind(search);
        }
        if let Some(ref ct) = filter.company_type {
            query_builder = query_builder.bind(ct.as_str());
            count_builder = count_builder.bind(ct.as_str());
        }
        if let Some(ref status) = filter.status {
            query_builder = query_builder.bind(status.as_str());
            count_builder = count_builder.bind(status.as_str());
        }
        if let Some(ref am_id) = filter.account_manager_id {
            query_builder = query_builder.bind(am_id);
            count_builder = count_builder.bind(am_id);
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows = query_builder.fetch_all(&mut *tx).await?;
        let total = count_builder.fetch_one(&mut *tx).await?;

        Ok((rows.into_iter().map(Into::into).collect(), total as u64))
    }

    /// Update company
    // The dynamic-update pattern increments `param_idx` after each
    // conditional bind so additional fields can be appended without
    // reflowing the chain. The final `+= 1` looks dead today but keeps
    // the next added field one diff away.
    // SPEC-15.25, SPEC-15.29: partial update; audit in one transaction
    #[allow(unused_assignments)]
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn update_company(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
        request: &UpdateCompanyRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Company> {
        // Verify company exists
        self.get_company(tenant_id, company_id).await?;

        // PSA audit: validate any foreign id being set so an update cannot
        // re-link this company to another tenant's rows.
        // Assigning the billing contact IS the role grant again, so it is
        // checked harder than a plain foreign id - tenant AND company. It
        // stopped being one when the old portal router that read this column
        // as the gate was retired, and the grant below is what makes the
        // sentence true a second time.
        self.validate_fks(
            tenant_id,
            &[
                ("companies", request.parent_company_id),
                ("users", request.account_manager_id),
                ("sla_policies", request.sla_id),
                ("contacts", request.default_billing_contact_id),
            ],
        )
        .await?;
        self.assert_contact_of_company(tenant_id, company_id, request.default_billing_contact_id)
            .await?;

        // Build the dynamic UPDATE the same way update_site does. The
        // previous implementation only handled name / company_type /
        // status; everything else on UpdateCompanyRequest (industry,
        // website, phone, address, billing_address, payment_terms,
        // tax_exempt, custom_fields, tags, notes, portal_enabled) was
        // silently dropped on a 200 OK. Same family of bug as F4 was
        // for sites.
        let mut updates = vec!["updated_at = NOW()".to_string()];
        let mut param_idx = 3;

        if request.name.is_some() {
            updates.push(format!("name = ${param_idx}"));
            param_idx += 1;
        }
        if request.parent_company_id.is_some() {
            updates.push(format!("parent_company_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.company_type.is_some() {
            updates.push(format!("company_type = ${param_idx}"));
            param_idx += 1;
        }
        if request.status.is_some() {
            updates.push(format!("status = ${param_idx}"));
            param_idx += 1;
        }
        if request.industry.is_some() {
            updates.push(format!("industry = ${param_idx}"));
            param_idx += 1;
        }
        if request.website.is_some() {
            updates.push(format!("website = ${param_idx}"));
            param_idx += 1;
        }
        if request.phone.is_some() {
            updates.push(format!("phone = ${param_idx}"));
            param_idx += 1;
        }
        if request.fax.is_some() {
            updates.push(format!("fax = ${param_idx}"));
            param_idx += 1;
        }
        if request.address.is_some() {
            updates.push(format!("address_line1 = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("address_line2 = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("city = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("state = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("postal_code = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("country = ${param_idx}"));
            param_idx += 1;
        }
        if request.billing_address.is_some() {
            updates.push(format!("billing_address_line1 = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("billing_address_line2 = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("billing_city = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("billing_state = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("billing_postal_code = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("billing_country = ${param_idx}"));
            param_idx += 1;
        }
        if request.tax_id.is_some() {
            updates.push(format!("tax_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.account_number.is_some() {
            updates.push(format!("account_number = ${param_idx}"));
            param_idx += 1;
        }
        if request.default_billing_contact_id.is_some() {
            updates.push(format!("default_billing_contact_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.default_technical_contact_id.is_some() {
            updates.push(format!("default_technical_contact_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.account_manager_id.is_some() {
            updates.push(format!("account_manager_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.sla_id.is_some() {
            updates.push(format!("sla_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.default_contract_id.is_some() {
            updates.push(format!("default_contract_id = ${param_idx}"));
            param_idx += 1;
        }
        if request.payment_terms.is_some() {
            updates.push(format!("payment_terms = ${param_idx}"));
            param_idx += 1;
        }
        if request.tax_exempt.is_some() {
            updates.push(format!("tax_exempt = ${param_idx}"));
            param_idx += 1;
        }
        if request.custom_fields.is_some() {
            updates.push(format!("custom_fields = ${param_idx}"));
            param_idx += 1;
        }
        if request.tags.is_some() {
            updates.push(format!("tags = ${param_idx}"));
            param_idx += 1;
        }
        if request.notes.is_some() {
            updates.push(format!("notes = ${param_idx}"));
            param_idx += 1;
        }
        if request.portal_enabled.is_some() {
            updates.push(format!("portal_enabled = ${param_idx}"));
            param_idx += 1;
        }
        // JSONB merge, matching the tenant branding pattern.
        // A caller sends only the subset they own; an
        // explicit `null` clears that key so the resolver falls back
        // to the tenant default on the next fetch.
        // SPEC-15.28: validated patch, merged with ||
        if let Some(branding) = request.branding.as_ref() {
            // The same table `TenantService::update_tenant` already calls,
            // minus the two tenant-only keys. The object check is folded
            // into this: an unrecognised shape is refused the same way an
            // invalid value is.
            crate::modules::tenants::branding::validate_company_branding_patch(branding)?;
            // Confirm the id following an accepted prefix is the
            // caller's own tenant or one of its own companies, not merely
            // that the prefix is legal.
            crate::modules::tenants::branding::assert_branding_patch_owned_by_tenant(
                branding,
                tenant_id.get(),
                &self.db,
            )
            .await?;
        }
        if request.branding.is_some() {
            updates.push(format!("branding = branding || ${param_idx}::jsonb"));
            // Invariant: every conditional SET advances `param_idx` so
            // the next field is numbered correctly. `branding` is the
            // last field today; keep the increment so the pattern
            // stays copy-paste safe.
            #[allow(unused_assignments)]
            {
                param_idx += 1;
            }
        }

        let query = format!(
            "UPDATE companies SET {} WHERE tenant_id = $1 AND id = $2",
            updates.join(", ")
        );

        let mut q = sqlx::query(&query).bind(tenant_id).bind(company_id);

        if let Some(ref name) = request.name {
            q = q.bind(name);
        }
        if let Some(pcid) = request.parent_company_id {
            q = q.bind(pcid);
        }
        if let Some(ct) = request.company_type {
            q = q.bind(ct.as_str());
        }
        if let Some(status) = request.status {
            q = q.bind(status.as_str());
        }
        if let Some(ref industry) = request.industry {
            q = q.bind(industry);
        }
        if let Some(ref website) = request.website {
            q = q.bind(website.clone());
        }
        if let Some(ref phone) = request.phone {
            q = q.bind(phone.clone());
        }
        if let Some(ref fax) = request.fax {
            q = q.bind(fax.clone());
        }
        if let Some(ref addr) = request.address {
            q = q
                .bind(&addr.line1)
                .bind(&addr.line2)
                .bind(&addr.city)
                .bind(&addr.state)
                .bind(&addr.postal_code)
                .bind(&addr.country);
        }
        if let Some(ref billing) = request.billing_address {
            q = q
                .bind(&billing.line1)
                .bind(&billing.line2)
                .bind(&billing.city)
                .bind(&billing.state)
                .bind(&billing.postal_code)
                .bind(&billing.country);
        }
        if let Some(ref tax_id) = request.tax_id {
            q = q.bind(tax_id);
        }
        if let Some(ref account_number) = request.account_number {
            q = q.bind(account_number);
        }
        if let Some(billing_id) = request.default_billing_contact_id {
            q = q.bind(billing_id);
        }
        if let Some(technical_id) = request.default_technical_contact_id {
            q = q.bind(technical_id);
        }
        if let Some(am_id) = request.account_manager_id {
            q = q.bind(am_id);
        }
        if let Some(sla_id) = request.sla_id {
            q = q.bind(sla_id);
        }
        if let Some(contract_id) = request.default_contract_id {
            q = q.bind(contract_id);
        }
        if let Some(ref payment_terms) = request.payment_terms {
            q = q.bind(payment_terms);
        }
        if let Some(tax_exempt) = request.tax_exempt {
            q = q.bind(tax_exempt);
        }
        if let Some(ref custom_fields) = request.custom_fields {
            q = q.bind(custom_fields);
        }
        if let Some(ref tags) = request.tags {
            q = q.bind(tags);
        }
        if let Some(ref notes) = request.notes {
            q = q.bind(notes);
        }
        if let Some(portal_enabled) = request.portal_enabled {
            q = q.bind(portal_enabled);
        }
        if let Some(ref branding) = request.branding {
            q = q.bind(branding);
        }

        // Mutation + audit row in one transaction: snapshot the row
        // before and after (Postgres to_jsonb captures exact stored
        // state) and write the audit entry on the same tx so a rollback
        // drops both.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // Close a parent-cycle TOCTOU race: the cycle check has to run
        // inside this same transaction, after locking both the company
        // being updated and its proposed parent `FOR UPDATE`, or two
        // concurrent requests that would together close a cycle (A's parent
        // set to B, B's parent set to A) can each pass the check against
        // the other's not-yet-committed state. Lock in ascending id order
        // so the two concurrent requests wait on each other's lock in the
        // same order instead of deadlocking.
        self.assert_no_parent_cycle(&mut tx, tenant_id, company_id, request.parent_company_id)
            .await?;

        // When renaming, reject a name already held by ANOTHER
        // company in the tenant (case-insensitive, trimmed). Excluding this
        // company's own id lets a re-save with the name unchanged succeed.
        if let Some(ref name) = request.name {
            // SPEC-15.27: rename conflict ignores itself and internal
            let name_taken: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM companies \
                 WHERE tenant_id = $1 AND id <> $2 AND company_type <> 'internal' \
                 AND lower(btrim(name)) = lower(btrim($3)))",
            )
            .bind(tenant_id)
            .bind(company_id)
            .bind(name)
            .fetch_one(&mut *tx)
            .await?;
            if name_taken {
                return Err(AppError::Conflict(
                    "A company with this name already exists".to_string(),
                ));
            }
        }

        let before: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM companies c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Err(e) = q.execute(&mut *tx).await {
            // Race backstop against the unique index (migration 054).
            // SPEC-15.23: lost race on the name index is a 409
            if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("23505") {
                return Err(AppError::Conflict(
                    "A company with this name already exists".to_string(),
                ));
            }
            return Err(e.into());
        }

        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM companies c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_optional(&mut *tx)
        .await?;

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "companies",
            Some(company_id),
            before,
            after,
        )
        .await?;
        // Naming somebody the billing contact is what makes them one,
        // so it is also what lets them read the invoices they will be sent.
        // Inside this transaction, so a rolled-back update grants nothing.
        // SPEC-15.29: invoice read grant inside the update transaction
        if let Some(billing_id) = request.default_billing_contact_id {
            crate::modules::contacts::portal_access::ensure_can_read_invoices(
                &mut tx, tenant_id, billing_id, ctx,
            )
            .await?;
        }
        tx.commit().await?;

        self.get_company(tenant_id, company_id).await
    }

    /// The access requests a contact has open, newest first.
    ///
    /// Resolved ones are kept and returned too: an MSP looking at a contact
    /// wants to see that they asked for invoices last month and it was
    /// granted, not just what is outstanding today.
    // SPEC-15.108: newest first, resolved included
    pub async fn list_access_requests(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
    ) -> AppResult<Vec<PortalAccessRequestRow>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // An unknown or foreign-tenant contact is a 404, like the other
        // contact-scoped calls, not an empty list.
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM contacts WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(AppError::NotFound("Contact".to_string()));
        }
        let rows = sqlx::query_as::<_, PortalAccessRequestRow>(
            "SELECT id, contact_id, company_id, area, note, status, requested_at, \
                    resolved_by_id, resolved_at \
             FROM portal_access_requests \
             WHERE tenant_id = $1 AND contact_id = $2 \
             ORDER BY requested_at DESC",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows)
    }

    /// Answer one request.
    ///
    /// Granting assigns the area's built-in role AND closes the request in one
    /// transaction, which is the point of the endpoint: the alternative is
    /// "read the mail, find the contact, remember which role, edit it", and
    /// the step most likely to be skipped is the one that tells the customer
    /// anything happened.
    ///
    /// Declining closes it without granting. Both record who answered, so a
    /// request cannot be quietly disposed of.
    // SPEC-15.109: row lock serializes concurrent resolutions
    pub async fn resolve_access_request(
        &self,
        tenant_id: TenantId,
        request_id: Uuid,
        grant: bool,
        resolved_by: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<PortalAccessRequestRow> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // Lock the row before deciding anything. Without this, a
        // concurrent grant and decline both read `status = 'open'`, both pass
        // the check below, and both apply their side effects (the grant's
        // role INSERT included) before either commits its UPDATE - leaving
        // the request's final status disagreeing with what actually happened.
        // The lock serializes the second caller behind the first's commit, so
        // it re-reads the now-resolved status and takes the conflict branch.
        let existing: Option<(Uuid, String, String)> = sqlx::query_as(
            "SELECT contact_id, area, status FROM portal_access_requests \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((contact_id, area_key, status)) = existing else {
            return Err(AppError::NotFound("access request".to_string()));
        };
        if status != "open" {
            return Err(AppError::Conflict(format!(
                "This request was already {status}."
            )));
        }

        if grant {
            // SPEC-15.110: unknown area or missing role is a 500, never another role
            let Some(area) = crate::modules::contact_portal::capabilities::access_area(&area_key)
            else {
                // A row whose area left the closed set, which only a code
                // change can produce. Refused rather than granting some other
                // role, because the one thing worse than not granting access
                // is granting the wrong access.
                return Err(AppError::Configuration(format!(
                    "The portal area {area_key:?} no longer exists, so this request cannot be granted."
                )));
            };
            // Keyed on the stable `builtin_key` so a rename does not
            // silently reroute a grant to another role. The message still
            // names the display, which is what an operator reads.
            let role_id: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM portal_roles \
                 WHERE tenant_id = $1 AND company_id IS NULL AND is_builtin = TRUE \
                   AND builtin_key = $2",
            )
            .bind(tenant_id)
            .bind(area.granting_role_key)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(role_id) = role_id else {
                return Err(AppError::Configuration(format!(
                    "This tenant has no built-in {} role to grant.",
                    area.granting_role
                )));
            };
            sqlx::query(
                "INSERT INTO contact_role_assignments (contact_id, role_id, tenant_id) \
                 VALUES ($1, $2, $3) ON CONFLICT (contact_id, role_id) DO NOTHING",
            )
            .bind(contact_id)
            .bind(role_id)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;
        }

        // SPEC-15.111: status, resolver and time recorded
        let row = sqlx::query_as::<_, PortalAccessRequestRow>(
            "UPDATE portal_access_requests \
             SET status = $3, resolved_by_id = $4, resolved_at = NOW() \
             WHERE tenant_id = $1 AND id = $2 AND status = 'open' \
             RETURNING id, contact_id, company_id, area, note, status, requested_at, \
                       resolved_by_id, resolved_at",
        )
        .bind(tenant_id)
        .bind(request_id)
        .bind(if grant { "granted" } else { "declined" })
        .bind(resolved_by)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(AppError::Conflict(
                "This request was already resolved.".to_string(),
            ));
        };

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "contacts",
            Some(contact_id),
            None,
            Some(serde_json::json!({
                "portal_access_request": request_id,
                "area": area_key,
                "resolution": row.status,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// What deleting this company would do, without doing it.
    ///
    /// Exists because the CLIENT was keeping its own English copy of these
    /// rules, and that copy went stale the moment the blocker set changed.
    /// Reporting the rules from the place that enforces them is the only
    /// arrangement that cannot drift.
    ///
    /// Counts are read the way the delete reads them, in particular `tickets`
    /// with no `closed_at` filter: `open_ticket_count` on the company response
    /// counts only OPEN tickets, so a company with five closed tickets and none
    /// open reports zero there and is still refused. A preview built on that
    /// number would promise a delete that then fails.
    // SPEC-15.43: 404 for unknown company; can_delete rule
    pub async fn deletion_preview(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
    ) -> AppResult<CompanyDeletionPreview> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // 404 rather than an empty preview for a company that is not there, so
        // this cannot be used to probe ids in another tenant.
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM companies WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(AppError::NotFound("Company".to_string()));
        }

        let is_own_company: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND own_company_id = $2)",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;

        // Every table name here is a compile-time constant from
        // `COMPANY_BLOCKERS` and the two lists beside it, never anything a
        // caller supplied, so the interpolation cannot carry input.
        async fn count_in(
            tx: &mut sqlx::PgConnection,
            table: &str,
            tenant_id: TenantId,
            company_id: Uuid,
        ) -> AppResult<i64> {
            let sql =
                format!("SELECT COUNT(*) FROM {table} WHERE tenant_id = $1 AND company_id = $2");
            Ok(sqlx::query_scalar(&sql)
                .bind(tenant_id)
                .bind(company_id)
                .fetch_one(&mut *tx)
                .await?)
        }

        let mut blocking = Vec::new();
        // SPEC-15.44: only non-zero kinds, tickets counted closed or open
        for b in COMPANY_BLOCKERS {
            let count = count_in(&mut tx, b.table, tenant_id, company_id).await?;
            if count > 0 {
                blocking.push(BlockingRecords {
                    label: b.label.to_string(),
                    count,
                    retained: b.retained,
                });
            }
        }

        let mut unlinked = Vec::new();
        for (table, label) in COMPANY_UNLINKED {
            let count = count_in(&mut tx, table, tenant_id, company_id).await?;
            if count > 0 {
                unlinked.push(BlockingRecords {
                    label: label.to_string(),
                    count,
                    retained: false,
                });
            }
        }

        let mut removed = Vec::new();
        for (table, label) in COMPANY_REMOVED {
            let count = count_in(&mut tx, table, tenant_id, company_id).await?;
            if count > 0 {
                removed.push(BlockingRecords {
                    label: label.to_string(),
                    count,
                    retained: false,
                });
            }
        }

        // Sub-companies unlink rather than block (promoted to top
        // level), and they hang off `parent_company_id` rather than a
        // `company_id`, so they need their own count.
        let children: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM companies WHERE tenant_id = $1 AND parent_company_id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;
        if children > 0 {
            unlinked.push(BlockingRecords {
                label: "sub-companies".to_string(),
                count: children,
                retained: false,
            });
        }

        Ok(CompanyDeletionPreview {
            can_delete: blocking.is_empty() && !is_own_company,
            is_own_company,
            blocking,
            unlinked,
            removed,
        })
    }

    /// Delete a company.
    // SPEC-15.41, SPEC-15.42: audit in one transaction; unknown id must be 404
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn delete_company(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        // Mutation + audit row in one transaction. DELETE: snapshot
        // before, old = before, after = None. The pre-flight ticket guard
        // runs inside the same tenant-scoped tx so the RLS GUC is set for
        // it too.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // The tenant's own company is refused here rather than by its
        // foreign key, because the FK is the wrong messenger twice over. It is
        // nullable, so it does not block on a fresh tenant at all: the delete
        // would succeed, `own_company_id` would go NULL, and the failure would
        // surface later as a NOT NULL violation on `time_entries` the next time
        // someone logged overhead time (this is the anchor for that, and the
        // SPA sends it as the company). On a tenant that already has
        // overhead time it blocks, but as a generic related-records error
        // naming `time_entries`, which does not tell the operator that the real
        // problem is the company's role. Checked first because it is a
        // statement about what this company IS, not about what references it.
        let is_own_company: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND own_company_id = $2)",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;

        // SPEC-15.35: own company refused first
        if is_own_company {
            return Err(AppError::BadRequest(
                "This is your organisation's own company record, which general and \
                 overhead time is logged against; it cannot be deleted"
                    .to_string(),
            ));
        }

        // Check for related records
        let ticket_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tickets WHERE tenant_id = $1 AND company_id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;

        // SPEC-15.36: any ticket blocks, open or closed
        if ticket_count > 0 {
            // Tickets are removable, so "delete them first" is advice
            // the operator can actually take, but it is rarely the one they
            // want. Name the alternative alongside it.
            return Err(AppError::BadRequest(format!(
                "Cannot delete company: it has {ticket_count} ticket(s). Delete or \
                 reassign them first, or {ARCHIVE_INSTEAD}"
            )));
        }

        let before: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM companies c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_optional(&mut *tx)
        .await?;

        // An id that names no row used to answer 200 and write an audit
        // row with a null before-snapshot, so the stale caller saw a successful
        // delete and the audit stream grew a bogus entry. Refuse before the
        // unlink + DELETE + audit sequence runs.
        if before.is_none() {
            return Err(AppError::NotFound("Company".to_string()));
        }

        // Unlink this company's contacts, never delete them. Runs
        // BEFORE the company DELETE so `recompute_contact_mirrors` - the single
        // writer of `contacts.company_id` - leaves no mirror pointing
        // at the row that is about to go. The `ON DELETE SET NULL` action added
        // in migration 110 is only the backstop for a direct SQL delete.
        // SPEC-15.37: contacts are unlinked, never deleted
        let unlinked: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM contact_companies WHERE tenant_id = $1 AND company_id = $2 \
             RETURNING contact_id",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_all(&mut *tx)
        .await?;

        if !unlinked.is_empty() {
            // Same promotion rule as `write_contact_companies`: a contact that
            // just lost its primary gets its OLDEST remaining link, ordered by
            // `(created_at, sort_order, id)`. `DISTINCT ON` picks one
            // row per contact and the `NOT EXISTS` skips contacts that still
            // have a primary, so the partial unique index cannot collide.
            sqlx::query(
                r#"
                UPDATE contact_companies l
                SET is_primary = TRUE, updated_at = NOW()
                FROM (
                    SELECT DISTINCT ON (contact_id) id, contact_id
                    FROM contact_companies
                    WHERE tenant_id = $1 AND contact_id = ANY($2)
                    ORDER BY contact_id, created_at, sort_order, id
                ) oldest
                WHERE l.id = oldest.id
                  AND NOT EXISTS (
                      SELECT 1 FROM contact_companies p
                      WHERE p.contact_id = oldest.contact_id AND p.is_primary
                  )
                "#,
            )
            .bind(tenant_id)
            .bind(&unlinked)
            .execute(&mut *tx)
            .await?;

            for contact_id in &unlinked {
                self.recompute_contact_mirrors(&mut tx, tenant_id, *contact_id)
                    .await?;
            }
        }

        // The explicit ticket guard above only covers one of the tables that
        // foreign-key `companies`. The rest still default to NO ACTION, so the
        // DELETE raises Postgres `23503`; map it to a 400 instead of letting
        // the generic `From<sqlx::Error>` turn it into a 500, same shape as
        // the ticket-delete fix.
        //
        // Migration 113 narrowed which tables can reach this. `projects`,
        // `appointments`, `active_timers`, `rmm_device_mappings` and
        // `parent_company_id` are nullable and now `ON DELETE SET NULL`
        // (migration 113), so they unlink rather than block and must not be
        // named. What is left is the `NOT NULL` group, where a company-less row
        // is not a valid state, plus `credential_vault`, which is nullable but
        // keeps blocking on purpose: nulling it would leave encrypted secrets
        // owned by nothing and cascading would destroy them silently.
        // SPEC-15.38: FK violation becomes a 400, not a 500
        if let Err(e) = sqlx::query("DELETE FROM companies WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(company_id)
            .execute(&mut *tx)
            .await
        {
            let db_err = e.as_database_error();
            if db_err.and_then(|d| d.code()).as_deref() == Some("23503") {
                return Err(company_delete_blocked(db_err.and_then(|d| d.constraint())));
            }
            return Err(e.into());
        }

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Delete,
            "companies",
            Some(company_id),
            before,
            None,
        )
        .await?;
        tx.commit().await?;

        Ok(())
    }

    // ========================================================================
    // CONTACTS
    // ========================================================================

    /// Mint a single-use portal setup token bound to `contact_id` and
    /// insert it within the caller's transaction. The emailed token is
    /// `{contact_id}.{secret}`; only the Argon2 hash of the secret is
    /// stored (mirrors the password-reset token shape in
    /// `auth::service`). Returns the full token to email after the
    /// transaction commits.
    // SPEC-15.57: token format, hashes and expiry
    async fn insert_setup_token(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        contact_id: Uuid,
    ) -> AppResult<String> {
        let secret = generate_token(64);
        let token_hash = hash_password(&secret).await?;
        let lookup_hash = sha256_hex(&secret);
        let token = format!("{contact_id}.{secret}");
        let expires_at = Utc::now() + Duration::hours(PORTAL_SETUP_TOKEN_TTL_HOURS);
        sqlx::query(
            r#"
            INSERT INTO portal_setup_tokens (tenant_id, contact_id, token_hash, lookup_hash, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(tenant_id)
        .bind(contact_id)
        .bind(&token_hash)
        .bind(&lookup_hash)
        .bind(expires_at)
        .execute(conn)
        .await?;
        Ok(token)
    }

    /// Best-effort delivery of the portal setup-link email. Called AFTER
    /// the grant transaction commits, so a failed send never rolls back
    /// the flag flip / token row; the token is persisted and the link can
    /// be resent later. A contact with no email address is skipped (the
    /// agent owns following up out of band).
    ///
    /// Portal-setup email dispatched at contact create + update time when
    /// `is_portal_user` flips true. Delegates to `send_grant_email` (prompt
    /// 011) so the URL carries the Company's portal_slug segment
    /// (`/portal/{slug}/set-password?token=...`), the Portal ID is surfaced,
    /// and the correct `auth.portal_grant` template renders. The prior
    /// implementation dispatched `auth.welcome` with a slug-less
    /// `/portal/set-password?token=...` URL that the SPA router 404'd on,
    /// stranding every fresh contact.
    // SPEC-15.58: skipped with a warn when it cannot be sent
    async fn send_setup_email(&self, contact: &Contact, token: &str) {
        if contact.email.is_none() {
            tracing::warn!(
                contact_id = %contact.id,
                "portal access granted but contact has no email; setup link not delivered",
            );
            return;
        }
        let Some(company_id) = contact.company_id else {
            tracing::warn!(
                contact_id = %contact.id,
                "portal setup token minted but contact has no company_id; no Company portal to sign into, setup email not delivered",
            );
            return;
        };
        let portal_id = match self.ensure_portal_id(company_id, contact.tenant_id).await {
            Ok(id) => id,
            Err(e) => {
                tracing::warn!(
                    contact_id = %contact.id,
                    company_id = %company_id,
                    error = ?e,
                    "failed to ensure portal_id for grant email; setup email not delivered (token still redeemable via /portal/login finder)",
                );
                return;
            }
        };
        let portal_slug = match self.ensure_portal_slug(company_id, contact.tenant_id).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    contact_id = %contact.id,
                    company_id = %company_id,
                    error = ?e,
                    "failed to ensure portal_slug for grant email; setup email not delivered (token still redeemable via /portal/login finder)",
                );
                return;
            }
        };
        self.send_grant_email(contact, &portal_slug, portal_id, token)
            .await;
    }

    /// Assign (or read) a Company's portal_slug. Mirrors `ensure_portal_id`'s
    /// shape: fast-path returns the existing value, retry-loop on UNIQUE
    /// collisions when minting a fresh candidate. `grant_portal_access` still
    /// runs its own inline slug-mint inside the grant tx so the assignment is
    /// atomic with the role writes; this helper covers the create + update
    /// paths where the enclosing tx is not the grant tx.
    // SPEC-15.98: reuse or mint a slug, bounded retries
    async fn ensure_portal_slug(&self, company_id: Uuid, tenant_id: Uuid) -> AppResult<String> {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT portal_slug FROM companies WHERE id = $1 AND tenant_id = $2",
        )
        .bind(company_id)
        .bind(tenant_id)
        .fetch_optional(self.db.migrator_pool())
        .await?
        .flatten();
        if let Some(s) = existing {
            return Ok(s);
        }

        for _ in 0..5 {
            let candidate = crate::utils::crypto::generate_portal_slug();
            let update_result = sqlx::query(
                "UPDATE companies SET portal_slug = $1, updated_at = NOW() \
                 WHERE id = $2 AND tenant_id = $3 AND portal_slug IS NULL",
            )
            .bind(&candidate)
            .bind(company_id)
            .bind(tenant_id)
            .execute(self.db.migrator_pool())
            .await;

            match update_result {
                Ok(res) if res.rows_affected() == 1 => return Ok(candidate),
                Ok(_) => {
                    let now: Option<String> = sqlx::query_scalar(
                        "SELECT portal_slug FROM companies \
                         WHERE id = $1 AND tenant_id = $2",
                    )
                    .bind(company_id)
                    .bind(tenant_id)
                    .fetch_optional(self.db.migrator_pool())
                    .await?
                    .flatten();
                    if let Some(s) = now {
                        return Ok(s);
                    }
                    continue;
                }
                Err(sqlx::Error::Database(dbe)) if dbe.code().as_deref() == Some("23505") => {
                    continue;
                }
                Err(other) => return Err(other.into()),
            }
        }
        Err(AppError::Internal(
            "could not assign a unique portal_slug after 5 attempts".to_string(),
        ))
    }

    /// mokosh-contact-login prompt 003: list the portal roles the MSP
    /// admin can pick from when granting a contact portal access.
    /// Returns every row in `portal_roles` for the caller's tenant
    /// (including the three built-ins seeded by migration 142 +
    /// `TenantService::seed_builtin_portal_roles`).
    ///
    /// Prompt 012: `company_id = None` returns tenant-wide
    /// roles only (the historical shape; every existing caller still
    /// passes `None`). `company_id = Some(cid)` returns the union of
    /// tenant-wide roles plus that Company's own scoped roles, ordered
    /// built-in first, then tenant-wide customs, then Company-scoped,
    /// name-alphabetical inside each band. Same-name across scopes is
    /// intentionally allowed so both rows appear in the list.
    // SPEC-15.91, SPEC-15.92: role summaries with holder counts
    pub async fn list_portal_roles(
        &self,
        tenant_id: TenantId,
        company_id: Option<Uuid>,
    ) -> AppResult<Vec<PortalRoleSummary>> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        // The client's Settings > Contact Roles table had
        // a CONTACTS column that read "-" on every row because the
        // SELECT projected only id/name/caps/is_builtin/company_id.
        // A per-role LATERAL subquery over `contact_role_assignments`
        // is the cheapest way to fill the count without a second
        // round-trip; the assignments table already carries the
        // (tenant_id, role_id) pair, so this stays inside the same
        // tenant slice.
        // Merge cleanup: box the large variant in a follow-up (out of scope for the route-overlap fix)
        #[allow(clippy::type_complexity)]
        let rows: Vec<(Uuid, String, Vec<String>, bool, Option<Uuid>, i64)> = match company_id {
            None => {
                sqlx::query_as(
                    "SELECT pr.id, pr.name, pr.capabilities, pr.is_builtin, pr.company_id, \
                            COALESCE((SELECT COUNT(*) FROM contact_role_assignments cra \
                                      WHERE cra.tenant_id = pr.tenant_id AND cra.role_id = pr.id), 0) \
                     FROM portal_roles pr \
                     WHERE pr.tenant_id = $1 AND pr.company_id IS NULL \
                     ORDER BY pr.is_builtin DESC, pr.name",
                )
                .bind(*tenant_id)
                .fetch_all(&mut *tx)
                .await?
            }
            Some(cid) => {
                sqlx::query_as(
                    "SELECT pr.id, pr.name, pr.capabilities, pr.is_builtin, pr.company_id, \
                            COALESCE((SELECT COUNT(*) FROM contact_role_assignments cra \
                                      WHERE cra.tenant_id = pr.tenant_id AND cra.role_id = pr.id), 0) \
                     FROM portal_roles pr \
                     WHERE pr.tenant_id = $1 AND (pr.company_id IS NULL OR pr.company_id = $2) \
                     ORDER BY pr.is_builtin DESC, pr.company_id NULLS FIRST, pr.name",
                )
                .bind(*tenant_id)
                .bind(cid)
                .fetch_all(&mut *tx)
                .await?
            }
        };
        Ok(rows
            .into_iter()
            .map(
                |(id, name, capabilities, is_builtin, company_id, contacts_count)| {
                    PortalRoleSummary {
                        id,
                        name,
                        capabilities,
                        is_builtin,
                        company_id,
                        contacts_count,
                    }
                },
            )
            .collect())
    }

    /// mokosh-contact-login prompt 003: return the role ids currently
    /// assigned to a contact. Used by the SPA to pre-check boxes in the
    /// grant modal when opened on an already-portal-user contact.
    // SPEC-15.93: 404 for a contact outside the tenant
    pub async fn list_contact_portal_role_ids(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
    ) -> AppResult<Vec<Uuid>> {
        // Verify the contact belongs to this tenant before returning
        // any row so a foreign contact_id fails closed with 404.
        let _contact = self.get_contact(tenant_id, contact_id).await?;
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT role_id FROM contact_role_assignments \
             WHERE contact_id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .fetch_all(&mut *tx)
        .await?;
        Ok(ids)
    }

    /// mokosh-contact-login prompt 003: grant portal access to a
    /// contact + assign one or more portal roles atomically.
    ///
    /// Mints (or reuses) the Company's `portal_slug`, rewrites the
    /// contact's `contact_role_assignments` to exactly `role_ids`,
    /// flips `contacts.is_portal_user = TRUE`, invalidates any prior
    /// unredeemed setup token, mints a fresh one, and dispatches the
    /// `auth.welcome` email carrying
    /// `{app_url}/portal/{slug}/set-password?token={contact_id}.{secret}`.
    ///
    /// Steps in one transaction (so a rollback wipes both the role
    /// assignments and the token row); the email dispatch is
    /// best-effort AFTER the tx commits so a mailer outage does not
    /// undo the grant. Returns `PortalGrantOutcome { portal_slug,
    /// portal_id, password_email_queued }`; the setup token itself is
    /// no longer serialised to the SPA and reaches the contact only
    /// through the queued email.
    ///
    /// Guards:
    /// - Contact must exist under `tenant_id`.
    /// - Contact's `company_id` must NOT be the tenant's own_company
    ///   (own_company contacts are bookkeeping placeholders).
    /// - Every `role_ids[i]` must belong to the same tenant.
    /// - `role_ids` must be non-empty (a contact needs at least one
    ///   role to hold any capability).
    // SPEC-15.94, SPEC-15.95: preconditions before any write
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id, contact_id = %contact_id))]
    pub async fn grant_portal_access(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        role_ids: &[Uuid],
        ctx: &AuditCtx,
    ) -> AppResult<PortalGrantOutcome> {
        if role_ids.is_empty() {
            return Err(AppError::validation_field(
                "role_ids",
                "at least one portal role is required",
            ));
        }

        let contact = self.get_contact(tenant_id, contact_id).await?;

        // Portal access needs a company - the slug lives on the
        // companies row and every scoped query filters on
        // company_id. Freeform-company contacts do not
        // have a company_id and cannot get portal access without
        // being linked to a real Company first.
        let Some(company_id) = contact.company_id else {
            return Err(AppError::BadRequest(
                "This contact has no company_id. Link the contact to a Company before granting portal access."
                    .to_string(),
            ));
        };

        // Refuse to grant on an own_company contact. Those rows are
        // internal bookkeeping (see `TenantService::ensure_own_company`)
        // and are never a real customer.
        // SAFETY: `tenants` is the RLS-exempt isolation
        // root (migration 038 excludes `table_name != 'tenants'` from the
        // fail-closed policy), so this single-row read is safe on the
        // NOBYPASSRLS app pool with no `app.current_tenant` GUC.
        let own_company_id: Option<Uuid> =
            sqlx::query_scalar("SELECT own_company_id FROM tenants WHERE id = $1")
                .bind(*tenant_id)
                .fetch_optional(self.db.pool())
                .await?
                .flatten();
        if own_company_id == Some(company_id) {
            return Err(AppError::BadRequest(
                "Portal access cannot be granted to a contact on the tenant's own_company."
                    .to_string(),
            ));
        }

        // Every submitted role must belong to this tenant AND be
        // scope-compatible with the target contact (tenant-wide, or
        // scoped to the SAME Company as the contact).
        //
        // Prompt 012: parallel to the scope check in
        // `replace_portal_role_assignments`. A wrong-Company role
        // would let the contact hold a capability scoped to a Company
        // they don't belong to. Read the (id, company_id) pairs in
        // one shot; a role missing from the result is either a foreign
        // tenant id or a scoped-to-other-Company id (invisible under
        // this query), both mapped to the same 400 shape so the
        // response never leaks scope existence.
        // Uses migrator_pool() (RLS-bypass) with the explicit `WHERE
        // tenant_id = $1` filter. Reading through self.db.pool() without a
        // begin_with_tenant() to set app.current_tenant makes RLS fail-close
        // to zero rows, which turned every submitted role_id into "role
        // missing" and 400'd every grant with the scope-mismatch message.
        // The explicit tenant_id in the WHERE clause is the tenant guard.
        let role_rows: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, company_id FROM portal_roles WHERE tenant_id = $1 AND id = ANY($2)",
        )
        .bind(*tenant_id)
        .bind(role_ids)
        .fetch_all(self.db.migrator_pool())
        .await?;
        // SPEC-15.96: missing and foreign-scope roles share one 400
        let role_map: std::collections::HashMap<Uuid, Option<Uuid>> =
            role_rows.into_iter().collect();
        for role_id in role_ids {
            match role_map.get(role_id) {
                Some(role_company) => {
                    if let Some(rcid) = role_company {
                        if *rcid != company_id {
                            return Err(AppError::BadRequest(format!(
                                "Role {role_id} is scoped to a different Company than the target contact"
                            )));
                        }
                    }
                }
                None => {
                    return Err(AppError::BadRequest(format!(
                        "Role {role_id} is scoped to a different Company than the target contact"
                    )));
                }
            }
        }

        // mokosh-contact-login prompt 011: ensure the Company
        // has a numeric portal_id. Runs BEFORE the tenant-bound
        // transaction opens because it does its own UPDATE (with
        // UNIQUE-constraint retries) against `companies`; running it
        // inside the grant tx would race the slug-assignment UPDATE
        // that follows and deadlock on the same row. Idempotent + safe
        // to run first: on grant failure the assigned portal_id stays,
        // which is harmless (a follow-up grant reuses it).
        let portal_id = self.ensure_portal_id(company_id, *tenant_id).await?;

        // Mint or reuse the Company's slug. Uses a small retry loop
        // in case `generate_portal_slug` returns a value already taken
        // by another Company (astronomically unlikely at 80 bits of
        // entropy, but cheap to guard).
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let existing_slug: Option<String> = sqlx::query_scalar(
            "SELECT portal_slug FROM companies WHERE id = $1 AND tenant_id = $2",
        )
        .bind(company_id)
        .bind(*tenant_id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        // SPEC-15.98: slug minted inside the grant transaction
        let portal_slug: String = match existing_slug {
            Some(s) => s,
            None => {
                let mut candidate = crate::utils::crypto::generate_portal_slug();
                for _ in 0..3 {
                    // `.ok().flatten()` used to discard a DB
                    // error here, so a real fault looked like "somebody
                    // else set the slug" and the loop fell to the
                    // re-read. The tx is already poisoned on a DB error
                    // (sqlx aborts the whole thing), so propagate the
                    // error directly - the caller's tenant-scoped tx
                    // will unwind.
                    let updated: Option<String> = sqlx::query_scalar(
                        "UPDATE companies SET portal_slug = $1, updated_at = NOW() \
                         WHERE id = $2 AND tenant_id = $3 AND portal_slug IS NULL \
                         RETURNING portal_slug",
                    )
                    .bind(&candidate)
                    .bind(company_id)
                    .bind(*tenant_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if let Some(_s) = updated {
                        break;
                    }
                    // Either the slug was taken elsewhere (unique
                    // violation - refresh from disk) or a concurrent
                    // grant on the same Company populated it first.
                    // Re-read the row to see which.
                    let now: Option<String> = sqlx::query_scalar(
                        "SELECT portal_slug FROM companies \
                         WHERE id = $1 AND tenant_id = $2",
                    )
                    .bind(company_id)
                    .bind(*tenant_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .flatten();
                    if now.is_some() {
                        break;
                    }
                    // Neither branch fired: the candidate collided with
                    // ANOTHER Company. Mint a fresh one and retry.
                    candidate = crate::utils::crypto::generate_portal_slug();
                }
                // At this point either the UPDATE landed our candidate
                // (companies.portal_slug now holds it) or we absorbed
                // an existing value. Re-read to confirm.
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT portal_slug FROM companies WHERE id = $1 AND tenant_id = $2",
                )
                .bind(company_id)
                .bind(*tenant_id)
                .fetch_one(&mut *tx)
                .await?
                .ok_or_else(|| {
                    AppError::Internal(
                        "portal slug still NULL after generate_portal_slug retries".to_string(),
                    )
                })?
            }
        };

        // SPEC-15.99: roles replaced and flag set in one transaction
        // Rewrite the role assignments: delete anything not in the new
        // set, upsert the new set. Atomic + idempotent so re-invoking
        // with the same set is a no-op and re-invoking with a smaller
        // set drops the removed rows.
        sqlx::query(
            "DELETE FROM contact_role_assignments \
             WHERE contact_id = $1 AND tenant_id = $2 AND NOT (role_id = ANY($3))",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .bind(role_ids)
        .execute(&mut *tx)
        .await?;
        for role_id in role_ids {
            sqlx::query(
                "INSERT INTO contact_role_assignments (contact_id, role_id, tenant_id) \
                 VALUES ($1, $2, $3) \
                 ON CONFLICT (contact_id, role_id) DO NOTHING",
            )
            .bind(contact_id)
            .bind(role_id)
            .bind(*tenant_id)
            .execute(&mut *tx)
            .await?;
        }

        // Flip is_portal_user if it is not already TRUE. Bookkeeping,
        // and (post-pivot) belt-and-braces: the contact plane's login
        // handler will also gate on `is_portal_user = TRUE`.
        sqlx::query(
            "UPDATE contacts SET is_portal_user = TRUE, updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .execute(&mut *tx)
        .await?;

        // A role-only edit on an ALREADY granted contact
        // (is_portal_user = TRUE, portal_password_hash set) must NOT
        // invalidate their existing password + mint a fresh setup
        // token + fire another portal-setup email. The pre-fix
        // behaviour ran the full grant flow on every "Update roles"
        // click, which read (correctly) to the client as "I just
        // sent that person a new account-setup email for no reason".
        // Detect the "already granted, has a password" state and
        // skip the token/email work; a role edit becomes just the
        // role-assignment rewrite above + the audit line.
        // SPEC-15.100: role-only edit sends no token or email
        //
        // `.unwrap_or(false)` used to turn "row not found"
        // into "not credentialled", which would mint a token and send
        // a setup email for a contact that no longer exists. By the
        // time this fn runs, the caller must have resolved a real
        // contact row, so a missing row here is a bug, not a state.
        // Refuse with 404 so we never email a credential to an
        // orphaned contact id.
        let already_credentialled: bool = sqlx::query_scalar(
            "SELECT is_portal_user AND portal_password_hash IS NOT NULL \
             FROM contacts WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Contact".to_string()))?;

        // The token stays server-side; the response carries only whether
        // an email was queued so the SPA can distinguish a fresh grant
        // from a role-only edit. `setup_link` is `#[serde(skip)]` on the
        // wire and populated for the integration suite's benefit.
        let token_for_email: Option<String> = if already_credentialled {
            audit_write(
                &mut *tx,
                tenant_id,
                ctx,
                AuditAction::Update,
                "contacts",
                Some(contact_id),
                None,
                Some(serde_json::json!({
                    "portal_roles_updated": true,
                    "role_ids": role_ids,
                })),
            )
            .await?;
            tx.commit().await?;
            None
        } else {
            // SPEC-15.101: fresh grant replaces unused tokens and emails
            // Fresh grant OR re-grant of a previously revoked account
            // whose password was cleared: mint a token + queue the
            // setup email. Invalidate any prior unredeemed setup
            // token so only the freshly minted link works.
            sqlx::query(
                "DELETE FROM portal_setup_tokens \
                 WHERE tenant_id = $1 AND contact_id = $2 AND used_at IS NULL",
            )
            .bind(*tenant_id)
            .bind(contact_id)
            .execute(&mut *tx)
            .await?;
            let token = self
                .insert_setup_token(&mut tx, tenant_id, contact_id)
                .await?;
            audit_write(
                &mut *tx,
                tenant_id,
                ctx,
                AuditAction::Update,
                "contacts",
                Some(contact_id),
                None,
                Some(serde_json::json!({
                    "portal_access_granted": true,
                    "role_ids": role_ids,
                })),
            )
            .await?;
            tx.commit().await?;
            Some(token)
        };

        // Fire the setup email ONLY on the fresh-grant branch. A
        // role edit stays silent as promised in the client toast.
        let password_email_queued = token_for_email.is_some();
        let setup_link = if let Some(t) = token_for_email.as_ref() {
            self.send_grant_email(&contact, &portal_slug, portal_id, t)
                .await;
            format!(
                "{}/portal/{}/set-password?token={}",
                self.app_url.trim_end_matches('/'),
                portal_slug,
                t,
            )
        } else {
            String::new()
        };

        Ok(PortalGrantOutcome {
            portal_slug,
            portal_id,
            password_email_queued,
            setup_link,
        })
    }

    /// mokosh-contact-login prompt 011: assign a 9-digit
    /// numeric Portal ID to the Company if one is not set. Fast-path
    /// returns the existing value; otherwise loops up to 5 attempts
    /// against `generate_portal_id`, UPDATE'ing only when
    /// `portal_id IS NULL` (so a concurrent grant that already won
    /// doesn't get overwritten). On a UNIQUE-constraint bounce (astro-
    /// nomically unlikely at 10M Companies over a 900M space, but
    /// cheap to guard) we retry with a fresh value; on 0 rows affected
    /// we re-read the row (someone else raced us and won), returning
    /// the value they installed. On 5 failed retries we surface an
    /// `Internal` so the grant fails loud rather than sitting on a
    /// slug-only Company.
    ///
    /// Not tenant-scoped inside the query (`WHERE id = $2 AND
    /// tenant_id = $3`) because the caller already validated the
    /// Company belongs to this tenant, but the `AND tenant_id = $3`
    /// keeps a stray cross-tenant call from silently touching another
    /// tenant's row.
    // SPEC-15.97: nine-digit Portal ID, bounded retries
    async fn ensure_portal_id(&self, company_id: Uuid, tenant_id: Uuid) -> AppResult<i64> {
        // Fast path: already assigned.
        let existing: Option<i64> =
            sqlx::query_scalar("SELECT portal_id FROM companies WHERE id = $1 AND tenant_id = $2")
                .bind(company_id)
                .bind(tenant_id)
                .fetch_optional(self.db.migrator_pool())
                .await?
                .flatten();
        if let Some(v) = existing {
            return Ok(v);
        }

        for _ in 0..5 {
            let candidate = crate::utils::crypto::generate_portal_id();
            let update_result = sqlx::query(
                "UPDATE companies SET portal_id = $1, updated_at = NOW() \
                 WHERE id = $2 AND tenant_id = $3 AND portal_id IS NULL",
            )
            .bind(candidate)
            .bind(company_id)
            .bind(tenant_id)
            .execute(self.db.migrator_pool())
            .await;

            match update_result {
                Ok(res) if res.rows_affected() == 1 => return Ok(candidate),
                Ok(_) => {
                    // 0 rows affected: another writer beat us and
                    // populated the row. Re-read and return their
                    // value. If somehow still NULL, fall through to
                    // the retry loop (the guard we just lost was
                    // rolled back by the same writer, which is
                    // impossible given `SET portal_id = ...` cannot
                    // set back to NULL, so a NULL here means the row
                    // was deleted mid-flight and the caller should
                    // fail).
                    let now: Option<i64> = sqlx::query_scalar(
                        "SELECT portal_id FROM companies \
                         WHERE id = $1 AND tenant_id = $2",
                    )
                    .bind(company_id)
                    .bind(tenant_id)
                    .fetch_optional(self.db.migrator_pool())
                    .await?
                    .flatten();
                    if let Some(v) = now {
                        return Ok(v);
                    }
                    // Row missing or still NULL: continue the retry
                    // loop; on the last iteration we surface Internal.
                    continue;
                }
                Err(sqlx::Error::Database(dbe)) if dbe.code().as_deref() == Some("23505") => {
                    // Value collided with another Company's portal_id.
                    // Retry with a fresh candidate.
                    continue;
                }
                Err(other) => return Err(other.into()),
            }
        }

        Err(AppError::Internal(
            "could not assign a unique Portal ID after 5 attempts".to_string(),
        ))
    }

    /// mokosh-contact-login prompt 003: resend the setup link to an
    /// existing portal contact. Invalidates any prior unredeemed
    /// token, mints a fresh one, dispatches the email. 409 when the
    /// contact is not `is_portal_user = TRUE` (grant first) or has no
    /// email on file - the body states a condition the caller must
    /// change before the retry can succeed, which is the `Conflict`
    /// shape (SPEC-15.60).
    // SPEC-15.104, SPEC-15.105: 409 preconditions; new token and email
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id, contact_id = %contact_id))]
    pub async fn resend_portal_invite(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        let contact = self.get_contact(tenant_id, contact_id).await?;
        if !contact.is_portal_user {
            return Err(AppError::conflict(
                "contact does not have portal access; grant it first",
            ));
        }
        if contact.email.as_deref().unwrap_or("").trim().is_empty() {
            return Err(AppError::conflict(
                "contact has no email on file; add one before resending",
            ));
        }
        // mokosh-contact-login prompt 011: a resend on an
        // older Company (granted before the portal_id migration
        // landed) may still hold a NULL portal_id. Ensure one is
        // present so the resent email carries the Portal ID header
        // and the new IAM-style login flow can use it.
        //
        // Self-heals a Company still missing portal_slug too - the
        // prior fail-hard branch left operators stuck ("portal access
        // is on but company has no portal_slug; re-grant") on any
        // Company granted before the ensure-slug landed in
        // create/update. Both ensure_ helpers are fast-path + retry
        // shaped so the happy path (slug already assigned) is a
        // single SELECT.
        let Some(company_id) = contact.company_id else {
            return Err(AppError::conflict(
                "contact has no company; attach one before resending the portal invite",
            ));
        };
        let portal_id = self.ensure_portal_id(company_id, *tenant_id).await?;
        let slug = self.ensure_portal_slug(company_id, *tenant_id).await?;

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "DELETE FROM portal_setup_tokens \
             WHERE tenant_id = $1 AND contact_id = $2 AND used_at IS NULL",
        )
        .bind(*tenant_id)
        .bind(contact_id)
        .execute(&mut *tx)
        .await?;
        let token = self
            .insert_setup_token(&mut tx, tenant_id, contact_id)
            .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "contacts",
            Some(contact_id),
            None,
            Some(serde_json::json!({ "portal_invite_resent": true })),
        )
        .await?;
        tx.commit().await?;

        self.send_grant_email(&contact, &slug, portal_id, &token)
            .await;
        Ok(())
    }

    /// mokosh-contact-login prompt 003: revoke portal access. Deletes
    /// the contact's role assignments, flips `is_portal_user = FALSE`,
    /// deletes any pending setup tokens, and marks every live
    /// `contact_sessions` row for this contact revoked so an in-flight
    /// access token dies on the next request-tick.
    ///
    /// Does NOT rotate the Company's slug; a later re-grant reuses it.
    /// Does NOT clear `portal_password_hash` so a re-grant preserves
    /// the customer's chosen password (they can log in again without
    /// re-setting).
    // SPEC-15.106: roles, flag, tokens and sessions revoked together
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id, contact_id = %contact_id))]
    pub async fn revoke_portal_access(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        // Verify the contact exists under this tenant before mutating.
        let _contact = self.get_contact(tenant_id, contact_id).await?;

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "DELETE FROM contact_role_assignments WHERE contact_id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE contacts SET is_portal_user = FALSE, updated_at = NOW() \
             WHERE id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM portal_setup_tokens \
             WHERE tenant_id = $1 AND contact_id = $2 AND used_at IS NULL",
        )
        .bind(*tenant_id)
        .bind(contact_id)
        .execute(&mut *tx)
        .await?;
        // Revoke live sessions so the pre-revoke access token dies on
        // the next request (mirrors the retired portal
        // plane; prompt 004's contact-auth middleware re-checks this
        // on every hit).
        sqlx::query(
            "UPDATE contact_sessions SET revoked_at = NOW() \
             WHERE tenant_id = $1 AND contact_id = $2 AND revoked_at IS NULL",
        )
        .bind(*tenant_id)
        .bind(contact_id)
        .execute(&mut *tx)
        .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "contacts",
            Some(contact_id),
            None,
            Some(serde_json::json!({ "portal_access_revoked": true })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// mokosh-contact-login prompt 007: replace the contact's portal
    /// role assignments with `role_ids`. Distinct from
    /// `grant_portal_access` (which mints/rotates the setup token,
    /// flips `is_portal_user`, and emails the invite): the role editor
    /// on the contact page just rewires the assignment set for an
    /// already-portal contact. No side effects on `is_portal_user`, no
    /// token churn, no email.
    ///
    /// Empty `role_ids` is allowed and clears the assignment set (a
    /// portal user with zero roles has no capabilities and can log in
    /// but see nothing gated; the operator either re-adds a role or
    /// revokes access outright).
    // SPEC-15.107: replace without token, flag or email changes
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id, contact_id = %contact_id))]
    pub async fn replace_portal_role_assignments(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        role_ids: &[Uuid],
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        let contact = self.get_contact(tenant_id, contact_id).await?;

        // Dedup the caller's list so a repeated id doesn't fight the
        // (contact_id, role_id) primary key.
        let mut unique: Vec<Uuid> = role_ids.to_vec();
        unique.sort();
        unique.dedup();

        // Prompt 012: every role must both exist in this
        // tenant AND (be tenant-wide OR be scoped to the SAME Company
        // as the contact). Wrong-Company assignments would let a
        // contact hold a capability scoped to a Company they don't
        // belong to; the picker filters on read, this is the write-side
        // enforcement. Read the (tenant_id, company_id) pair of every
        // role in one shot; a role missing from the result means
        // either the id doesn't exist under this tenant OR it's
        // scoped to a different Company, both of which we surface as
        // the same 400 (not 404) so the response never leaks which
        // Company a foreign role belongs to.
        // Uses migrator_pool() for the same reason as grant_portal_access
        // above: self.db.pool() without begin_with_tenant collapses under
        // RLS to zero rows, so every role_id read as "missing" and 400'd.
        // Explicit `WHERE tenant_id = $1` is the tenant guard.
        let role_rows: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT id, company_id FROM portal_roles WHERE tenant_id = $1 AND id = ANY($2)",
        )
        .bind(*tenant_id)
        .bind(&unique)
        .fetch_all(self.db.migrator_pool())
        .await?;
        // SPEC-15.96: same scope rule as the grant
        let role_map: std::collections::HashMap<Uuid, Option<Uuid>> =
            role_rows.into_iter().collect();
        for role_id in &unique {
            match role_map.get(role_id) {
                Some(role_company) => {
                    if let Some(rcid) = role_company {
                        if Some(*rcid) != contact.company_id {
                            return Err(AppError::BadRequest(format!(
                                "Role {role_id} is scoped to a different Company than the target contact"
                            )));
                        }
                    }
                }
                None => {
                    // Role missing from this tenant OR scoped to a
                    // different Company (invisible under this query).
                    // Return the same 400 shape as the scope-mismatch
                    // branch above so the response never distinguishes
                    // "does not exist" from "exists under a different
                    // Company".
                    return Err(AppError::BadRequest(format!(
                        "Role {role_id} is scoped to a different Company than the target contact"
                    )));
                }
            }
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        sqlx::query(
            "DELETE FROM contact_role_assignments \
             WHERE contact_id = $1 AND tenant_id = $2",
        )
        .bind(contact_id)
        .bind(*tenant_id)
        .execute(&mut *tx)
        .await?;
        for role_id in &unique {
            sqlx::query(
                "INSERT INTO contact_role_assignments (contact_id, role_id, tenant_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(contact_id)
            .bind(role_id)
            .bind(*tenant_id)
            .execute(&mut *tx)
            .await?;
        }
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "contacts",
            Some(contact_id),
            None,
            Some(serde_json::json!({
                "portal_roles_replaced": true,
                "role_ids": unique,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// mokosh-contact-login prompt 010: the grant email
    /// changes shape from the prompt-003 single-CTA "Set your
    /// password" to a two-block "Sign in now via magic link (primary)
    /// + Prefer a password? (secondary)" template.
    ///
    /// Both tokens are minted at grant time so the recipient can pick
    /// whichever path they prefer without a second server round-trip.
    /// The magic-link intent expires in 15 min (per the intent TTL);
    /// if not clicked, the recipient can request a fresh one via
    /// `/portal/login` or use the still-valid 72h set-password link.
    ///
    /// Best-effort dispatch: a failed send never rolls back the grant
    /// transaction (both tokens are already persisted).
    // SPEC-15.102, SPEC-15.103: template, links, best-effort dispatch
    async fn send_grant_email(
        &self,
        contact: &Contact,
        portal_slug: &str,
        portal_id: i64,
        token: &str,
    ) {
        let Some(ref email) = contact.email else {
            tracing::warn!(
                contact_id = %contact.id,
                "portal access granted but contact has no email; sign-in links not delivered",
            );
            return;
        };
        let password_setup_link = format!(
            "{}/portal/{}/set-password?token={}",
            self.app_url.trim_end_matches('/'),
            portal_slug,
            token,
        );

        // Mint the magic-link intent for this contact's email so the
        // recipient can one-click into the portal without ever
        // choosing a password. Failure to mint (DB error) skips the
        // magic-link block but still dispatches the set-password
        // link, so a partially-unreachable DB does not lose the whole
        // grant email.
        let magic_link_url = match self
            .mint_grant_magic_link_url(contact.tenant_id, email)
            .await
        {
            Ok(u) => Some(u),
            Err(e) => {
                tracing::warn!(
                    contact_id = %contact.id,
                    error = ?e,
                    "failed to mint magic-link intent for grant email; falling back to password-only email",
                );
                None
            }
        };

        let Some(notify) = self.notifications.as_ref() else {
            // The setup link carries the live single-use secret;
            // CLAUDE.md invariant "a log line must not carry a usable
            // credential". Record the contact id only and let an operator
            // who needs the link re-mint one via the normal flow.
            tracing::warn!(
                contact_id = %contact.id,
                "no notifications dispatcher wired; portal setup token persisted but no message queued",
            );
            return;
        };
        let mut context = serde_json::json!({
            "recipient_email": email,
            // `contacts.first_name` is NOT NULL but may hold an empty
            // string, so the greeting word comes from `salutation` rather than
            // from the name. `display_name` stays the bare name so a customised
            // tenant template that names it keeps rendering.
            "salutation": salutation(&contact.first_name),
            "display_name": contact.first_name,
            "password_setup_link": password_setup_link,
            // mokosh-contact-login prompt 011: the grant
            // email now surfaces the 9-digit Portal ID prominently so
            // the recipient can dictate it over the phone and future
            // logins (which take Portal ID + email + password) already
            // know the value.
            "portal_id": portal_id.to_string(),
        });
        if let (Some(url), Some(obj)) = (magic_link_url.as_ref(), context.as_object_mut()) {
            obj.insert(
                "magic_link_url".to_string(),
                serde_json::Value::String(url.clone()),
            );
        }
        match notify
            .dispatch(
                TenantId::from_trusted(contact.tenant_id),
                "auth.portal_grant",
                &context,
            )
            .await
        {
            Ok(_) => tracing::info!(
                contact_id = %contact.id,
                // The two URLs each carry a live single-use
                // secret; log only whether a magic-link accompanied the
                // setup link, not the links themselves.
                magic_link_included = magic_link_url.is_some(),
                "portal grant email queued"
            ),
            Err(e) => tracing::warn!(
                contact_id = %contact.id,
                error = ?e,
                "portal grant email dispatch failed; tokens persisted but links unreachable",
            ),
        }
    }

    /// mokosh-contact-login prompt 010: insert a fresh
    /// `portal_login_intents` row for the granted contact's email so
    /// the grant email's primary CTA drops them straight into the
    /// portal. TTL matches `ContactAuthService::LOGIN_INTENT_TTL_MIN`
    /// (15 min).
    ///
    /// Kept as a local helper (rather than a call into
    /// `ContactAuthService`) to avoid wiring the auth service into
    /// `ContactService`; the insert shape is small and any future
    /// drift is caught by the shared test that asserts the emitted
    /// URL redeems.
    // SPEC-15.102, SPEC-15.103: 15-minute login intent
    async fn mint_grant_magic_link_url(
        &self,
        tenant_id: uuid::Uuid,
        email: &str,
    ) -> AppResult<String> {
        // 15 min - matches ContactAuthService::LOGIN_INTENT_TTL_MIN.
        // A magic-link intent minted here shares the redeem path with
        // the finder-issued intents.
        const LOGIN_INTENT_TTL_MIN: i64 = 15;
        let intent_id = Uuid::new_v4();
        let secret = crate::utils::crypto::generate_token(32);
        let secret_hash = crate::utils::crypto::hash_password(&secret).await?;
        let expires_at = Utc::now() + Duration::minutes(LOGIN_INTENT_TTL_MIN);
        // SAFETY: grant email is called post-commit from
        // `grant_portal_access` and there is no `app.current_tenant`
        // GUC set at this point (the grant tx has already committed).
        // Runs on the migrator pool; the tenant id is threaded
        // explicitly onto the row so the write lands under the right
        // tenant.
        sqlx::query(
            r#"
            INSERT INTO portal_login_intents
                (id, tenant_id, email, secret_hash, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(intent_id)
        .bind(tenant_id)
        .bind(email)
        .bind(&secret_hash)
        .bind(expires_at)
        .execute(self.db.migrator_pool())
        .await?;
        Ok(format!(
            "{}/portal/pick?token={}.{}",
            self.app_url.trim_end_matches('/'),
            intent_id,
            secret,
        ))
    }

    // ------------------------------------------------------------------
    // Contact child collections (`contact_phones`, `contact_companies`)
    // and the mirror columns derived from them.
    // ------------------------------------------------------------------

    /// Reject any `company_id` in a link list that does not belong to this
    /// tenant. Runs BEFORE the write transaction opens, so a foreign id never
    /// reaches an INSERT. Every link is checked in the one query
    /// `validate_fks` builds, rather than one `validate_fk` transaction per
    /// link, so a contact linked to N companies costs one round trip.
    async fn validate_company_links(
        &self,
        tenant_id: TenantId,
        links: &[ContactCompanyLinkInput],
    ) -> AppResult<()> {
        let checks: Vec<(&'static str, Option<Uuid>)> = links
            .iter()
            .map(|link| ("companies", Some(link.company_id)))
            .collect();
        self.validate_fks(tenant_id, &checks).await
    }

    /// Replace a contact's phone rows with `phones`, in list order.
    ///
    /// Phone entries carry no stable natural key, so the list is rewritten
    /// wholesale and `contact_phones.id` is not stable across writes. The
    /// partial unique index allows one primary row per contact; deleting the
    /// old rows first is what keeps a primary swap from colliding with it.
    // SPEC-15.48, SPEC-15.61: phone rows rewritten wholesale
    async fn write_contact_phones(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        contact_id: Uuid,
        phones: &[ResolvedPhone],
    ) -> AppResult<()> {
        sqlx::query("DELETE FROM contact_phones WHERE tenant_id = $1 AND contact_id = $2")
            .bind(tenant_id)
            .bind(contact_id)
            .execute(&mut *conn)
            .await?;
        for phone in phones {
            sqlx::query(
                r#"
                INSERT INTO contact_phones
                    (tenant_id, contact_id, phone_type, number, extension, is_primary, sort_order)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
            )
            .bind(tenant_id)
            .bind(contact_id)
            .bind(phone.phone_type.as_str())
            .bind(&phone.number)
            .bind(&phone.extension)
            .bind(phone.is_primary)
            .bind(phone.sort_order)
            .execute(&mut *conn)
            .await?;
        }
        Ok(())
    }

    /// Replace a contact's company links with `links`.
    ///
    /// Unlike phones, a link HAS a natural key (`contact_id, company_id`), so
    /// surviving links are upserted rather than recreated and keep their
    /// `created_at`. That is what makes "promote the oldest remaining link"
    /// meaningful after the primary link is removed.
    ///
    /// Which link ends up primary, in order:
    ///
    /// 1. the one the caller flagged (two flagged is a 422 at the request layer);
    /// 2. else the OLDEST link that already existed and survives this write, so
    ///    removing the primary promotes the oldest remaining link and an
    ///    unflagged rewrite does not silently reshuffle the primary;
    /// 3. else the first entry in the list, which is the create case (nothing
    ///    pre-existed) and the "promote the first entry" rule.
    ///
    /// "Oldest" is `(created_at, sort_order)`, not `created_at` alone: NOW() is
    /// the transaction timestamp, so every link written by one call shares one
    /// `created_at` and only `sort_order` separates them. It is set
    /// on INSERT and left alone on conflict, so a surviving link keeps its
    /// original position.
    // SPEC-15.50: upsert links, delete the rest, one primary
    async fn write_contact_companies(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        contact_id: Uuid,
        links: &[ResolvedLink],
    ) -> AppResult<()> {
        let existing_order: Vec<Uuid> = sqlx::query_scalar(
            "SELECT company_id FROM contact_companies \
             WHERE tenant_id = $1 AND contact_id = $2 \
             ORDER BY created_at, sort_order, id",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_all(&mut *conn)
        .await?;

        let keep: Vec<Uuid> = links.iter().map(|l| l.company_id).collect();
        sqlx::query(
            "DELETE FROM contact_companies \
             WHERE tenant_id = $1 AND contact_id = $2 AND NOT (company_id = ANY($3))",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .bind(&keep)
        .execute(&mut *conn)
        .await?;

        // SPEC-15.51: a dropped link clears the billing-contact pointer
        // The DELETE above rewrites the whole link set, and
        // `PUT /contacts/{id}` synthesizes a single-element set from the legacy
        // scalar `company_id`, so an unrelated edit can unlink this contact from
        // a company that still names it `default_billing_contact_id`. A pointer
        // at a non-member addresses invoices to a stranger and grants portal
        // invoice access to somebody who left, so the grant goes with the link.
        sqlx::query(
            "UPDATE companies SET default_billing_contact_id = NULL, updated_at = NOW() \
             WHERE tenant_id = $1 AND default_billing_contact_id = $2 \
               AND NOT (id = ANY($3))",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .bind(&keep)
        .execute(&mut *conn)
        .await?;

        // Every row lands non-primary first. The partial unique index permits
        // one primary per contact, so promoting before demoting would collide;
        // a single promotion at the end sidesteps the ordering entirely.
        sqlx::query(
            "UPDATE contact_companies SET is_primary = FALSE \
             WHERE tenant_id = $1 AND contact_id = $2 AND is_primary",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .execute(&mut *conn)
        .await?;

        for (position, link) in links.iter().enumerate() {
            sqlx::query(
                r#"
                INSERT INTO contact_companies
                    (tenant_id, contact_id, company_id, title, is_primary, sort_order)
                VALUES ($1, $2, $3, $4, FALSE, $5)
                ON CONFLICT (contact_id, company_id) DO UPDATE
                    SET title = EXCLUDED.title,
                        updated_at = NOW()
                "#,
            )
            .bind(tenant_id)
            .bind(contact_id)
            .bind(link.company_id)
            .bind(&link.title)
            .bind(position as i32)
            .execute(&mut *conn)
            .await?;
        }

        let primary = links
            .iter()
            .find(|l| l.is_primary)
            .map(|l| l.company_id)
            .or_else(|| existing_order.iter().copied().find(|id| keep.contains(id)))
            .or_else(|| links.first().map(|l| l.company_id));
        if let Some(primary) = primary {
            sqlx::query(
                "UPDATE contact_companies SET is_primary = TRUE, updated_at = NOW() \
                 WHERE tenant_id = $1 AND contact_id = $2 AND company_id = $3",
            )
            .bind(tenant_id)
            .bind(contact_id)
            .bind(primary)
            .execute(&mut *conn)
            .await?;
        }
        Ok(())
    }

    /// THE one place that writes the derived `contacts` columns.
    ///
    /// `phone` / `mobile` / `fax` / `company_id` are maintained mirrors of the
    /// child tables, kept so every pre-mirror query, index, seed fixture,
    /// portal lookup and the current SPA keep working unchanged. Every create
    /// and update calls this inside its own transaction, right after writing
    /// the child rows.
    ///
    /// `company_name` (the freeform label) is cleared whenever a primary link
    /// exists: the two are mutually exclusive, and the read side
    /// resolves `COALESCE(co.name, c.company_name)` anyway.
    // SPEC-15.52: mirrors derived from the child rows
    async fn recompute_contact_mirrors(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        contact_id: Uuid,
    ) -> AppResult<()> {
        sqlx::query(
            r#"
            UPDATE contacts c SET
                phone = (
                    SELECT p.number FROM contact_phones p
                    WHERE p.contact_id = c.id AND p.is_primary
                    ORDER BY p.sort_order, p.created_at LIMIT 1
                ),
                mobile = (
                    SELECT p.number FROM contact_phones p
                    WHERE p.contact_id = c.id AND p.phone_type = 'mobile'
                    ORDER BY p.sort_order, p.created_at LIMIT 1
                ),
                fax = (
                    SELECT p.number FROM contact_phones p
                    WHERE p.contact_id = c.id AND p.phone_type = 'fax'
                    ORDER BY p.sort_order, p.created_at LIMIT 1
                ),
                company_id = (
                    SELECT l.company_id FROM contact_companies l
                    WHERE l.contact_id = c.id AND l.is_primary LIMIT 1
                ),
                company_name = CASE
                    WHEN EXISTS (
                        SELECT 1 FROM contact_companies l
                        WHERE l.contact_id = c.id AND l.is_primary
                    ) THEN NULL
                    ELSE c.company_name
                END,
                updated_at = NOW()
            WHERE c.tenant_id = $1 AND c.id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(contact_id)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Load `phones` and `companies` for a page of contacts with ONE query per
    /// child table, then attach them. No per-row query: `list_contacts` and
    /// `get_company_contacts` both hydrate a whole page this way.
    // SPEC-15.63: one query per child kind for the page
    async fn hydrate_contacts(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        rows: Vec<ContactRow>,
    ) -> AppResult<Vec<Contact>> {
        let mut contacts: Vec<Contact> = rows.into_iter().map(Into::into).collect();
        if contacts.is_empty() {
            return Ok(contacts);
        }
        let ids: Vec<Uuid> = contacts.iter().map(|c| c.id).collect();

        let phone_rows = sqlx::query_as::<_, ContactPhoneRow>(
            r#"
            SELECT id, contact_id, phone_type, number, extension, is_primary, sort_order
            FROM contact_phones
            WHERE tenant_id = $1 AND contact_id = ANY($2)
            ORDER BY contact_id, sort_order, created_at
            "#,
        )
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;

        let link_rows = sqlx::query_as::<_, ContactCompanyLinkRow>(
            r#"
            SELECT l.contact_id, l.company_id, co.name AS company_name, l.title, l.is_primary
            FROM contact_companies l
            LEFT JOIN companies co ON co.id = l.company_id AND co.tenant_id = l.tenant_id
            WHERE l.tenant_id = $1 AND l.contact_id = ANY($2)
            ORDER BY l.contact_id, l.is_primary DESC, l.created_at, l.sort_order, l.id
            "#,
        )
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;

        // Provenance, one row per imported contact - its live link
        // if it has one, else its most recent - in the same pass.
        let origin_rows: Vec<(Uuid, String, String, bool, bool)> = sqlx::query_as(
            r#"
            SELECT DISTINCT ON (l.contact_id)
                   l.contact_id, l.provider, l.source_account_email,
                   l.unlinked_at IS NULL AND l.connection_id IS NOT NULL AS linked,
                   l.deleted_in_source_at IS NOT NULL AS deleted_in_source
            FROM contact_sync_links l
            WHERE l.tenant_id = $1 AND l.contact_id = ANY($2)
            ORDER BY l.contact_id, (l.unlinked_at IS NULL) DESC, l.created_at DESC
            "#,
        )
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut origin_by_contact: std::collections::HashMap<Uuid, ContactOrigin> = origin_rows
            .into_iter()
            .map(
                |(contact_id, provider, account_email, linked, deleted_in_source)| {
                    (
                        contact_id,
                        ContactOrigin {
                            provider,
                            account_email,
                            linked,
                            deleted_in_source,
                        },
                    )
                },
            )
            .collect();

        let mut phones_by_contact: std::collections::HashMap<Uuid, Vec<ContactPhone>> =
            std::collections::HashMap::new();
        for row in phone_rows {
            phones_by_contact
                .entry(row.contact_id)
                .or_default()
                .push(ContactPhone {
                    id: row.id,
                    // The column's CHECK constrains it to exactly the enum's
                    // five values, so the fallback is unreachable; it matches
                    // the `contact_type` / `status` handling above. A drift
                    // past the CHECK can only come from a hand-written row;
                    // WARN so it is findable.
                    phone_type: {
                        let raw = &row.phone_type;
                        let parsed = PhoneType::from_str(raw);
                        if parsed.is_none() {
                            tracing::warn!(
                                phone_id = %row.id,
                                stored = %raw,
                                "contact_phones.phone_type is not one of the known values; reading as default"
                            );
                        }
                        parsed.unwrap_or_default()
                    },
                    number: row.number,
                    extension: row.extension,
                    is_primary: row.is_primary,
                    sort_order: row.sort_order,
                });
        }
        let mut links_by_contact: std::collections::HashMap<Uuid, Vec<ContactCompanyLink>> =
            std::collections::HashMap::new();
        for row in link_rows {
            links_by_contact
                .entry(row.contact_id)
                .or_default()
                .push(ContactCompanyLink {
                    company_id: row.company_id,
                    company_name: row.company_name,
                    title: row.title,
                    is_primary: row.is_primary,
                });
        }

        // Portal role display names, batched, so the list stops
        // the SPA from firing one `/contacts/{id}/portal-roles` per row.
        let role_rows: Vec<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT cra.contact_id, pr.name
            FROM contact_role_assignments cra
            INNER JOIN portal_roles pr ON pr.id = cra.role_id AND pr.tenant_id = cra.tenant_id
            WHERE cra.tenant_id = $1 AND cra.contact_id = ANY($2)
            ORDER BY cra.contact_id, pr.name
            "#,
        )
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut role_names_by_contact: std::collections::HashMap<Uuid, Vec<String>> =
            std::collections::HashMap::new();
        for (contact_id, name) in role_rows {
            role_names_by_contact
                .entry(contact_id)
                .or_default()
                .push(name);
        }

        for contact in contacts.iter_mut() {
            contact.phones = phones_by_contact.remove(&contact.id).unwrap_or_default();
            contact.companies = links_by_contact.remove(&contact.id).unwrap_or_default();
            contact.imported_from = origin_by_contact.remove(&contact.id);
            contact.portal_role_names = role_names_by_contact
                .remove(&contact.id)
                .unwrap_or_default();
        }
        Ok(contacts)
    }

    /// Create a new contact
    // SPEC-15.59: one transaction; hydrated result
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn create_contact(
        &self,
        tenant_id: TenantId,
        request: &CreateContactRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Contact> {
        // A contact with no address cannot be invited, cannot be sent an
        // invoice, and silently produces a dead entry the moment a mail is
        // queued. The DTO carries `email: Option<String>` for compatibility
        // with the SPA's older shape, so the gate lives here rather than as
        // a `#[validate(...)]` on the type. Contact-sync imports have their
        // own path (`insert_contact_in` via `import_contact_in`), so an
        // address-less row from a CSV still lands the way it always has.
        if request
            .email
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .is_none()
        {
            // SPEC-15.45: email is required on create
            return Err(AppError::validation_required("email"));
        }
        // Only verify a CRM company exists when one is linked. A
        // freeform or company-less contact skips the existence check.
        // SPEC-15.46: linked company must exist in the tenant
        if let Some(company_id) = request.company_id {
            self.get_company(tenant_id, company_id).await?;
        }
        // Every company named in the list is checked against this
        // tenant before any row is written.
        if let Some(links) = request.companies.as_deref() {
            self.validate_company_links(tenant_id, links).await?;
        }

        // An explicit list is authoritative and the matching scalars
        // in the same request are ignored; an absent list is materialized from
        // those scalars, which is what keeps a pre-mirror request creating
        // exactly the same contact.
        // SPEC-15.47: explicit list wins over the scalars
        let phones = match request.phones.as_deref() {
            Some(entries) => resolve_phone_list(entries)?,
            None => phones_from_scalars(
                request.phone.as_deref(),
                request.mobile.as_deref(),
                request.fax.as_deref(),
            ),
        };
        // SPEC-15.49: explicit list wins over company_id
        let links = match request.companies.as_deref() {
            Some(entries) => resolve_company_list(entries),
            None => request
                .company_id
                .map(|company_id| ResolvedLink {
                    company_id,
                    title: request.title.clone(),
                    is_primary: true,
                })
                .into_iter()
                .collect(),
        };

        // MAPPS: bug reproduced on the post-main-merge branch where the
        // SPA "+ New Contact" flow from a Company page CREATED the
        // contact successfully but `contacts.company_id` stayed NULL,
        // so `grant_portal_access` refused with "contact has no
        // company_id". The row DID exist in `contact_companies` (the
        // write and the primary promotion both succeeded), but
        // whichever of the write / recompute pair failed left the
        // scalar mirror empty. Belt-and-suspenders: derive the
        // scalar `contacts.company_id` at INSERT time from the
        // primary link (or the first, matching write_contact_companies'
        // fallback) so the mirror lands populated regardless of what
        // recompute_contact_mirrors sees when it runs a few lines
        // later.
        let insert_company_id = request.company_id.or_else(|| {
            links
                .iter()
                .find(|l| l.is_primary)
                .or_else(|| links.first())
                .map(|l| l.company_id)
        });

        // MAPPS: diagnostic for the post-merge "created contact lands
        // with company_id = NULL" report. Every isolated + integration
        // test in this file shows write_contact_companies +
        // recompute_contact_mirrors populate the scalar mirror
        // correctly, so if the dev instance still hits the empty
        // mirror the divergence is upstream of this handler (stale
        // binary, per-tenant DB behind on schema, or a request body
        // that isn't what the SPA claims). Log the three values the
        // handler actually sees so the next repro's server log
        // narrows it down; drop this line once a repro confirms the
        // cause. Debug-level so a normal deploy stays quiet unless
        // an operator opts in via `RUST_LOG=mokosh_server=debug`.
        tracing::debug!(
            request_company_id = ?request.company_id,
            request_companies_count = links.len(),
            request_companies_primary_at = ?links.iter().position(|l| l.is_primary),
            resolved_insert_company_id = ?insert_company_id,
            "create_contact: mirror-column diagnostic (MAPPS follow-up)"
        );

        // The stored freeform name is mutually exclusive with the FK.
        // When company_id is set, the CRM name is authoritative (resolved via
        // the read-side join), so persist NULL; otherwise store the freeform
        // label. An empty freeform string normalizes to NULL. A non-empty
        // `companies` list makes a CRM name authoritative the same way
        // (the request layer already rejects both at once).
        // SPEC-15.53: freeform name only without a link
        let stored_company_name: Option<&str> = if request.company_id.is_some() || !links.is_empty()
        {
            None
        } else {
            request.company_name.as_deref().filter(|s| !s.is_empty())
        };

        // Full-name search lands on the existing row now (the paired
        // search fix), but an operator who still submits a second create
        // for the same (first, last, email, Company) shape has to get a
        // 409 instead of a silent duplicate row. The schema index
        // `contacts_unique_name_email_company` (migration 303) backstops
        // the race; this pre-check gives the SPA the existing contact id
        // on the normal happy path.
        if let Some(existing_contact_id) = self
            .find_duplicate_contact(tenant_id, insert_company_id, request, &phones)
            .await?
        {
            return Err(AppError::DuplicateContact {
                existing_contact_id,
            });
        }

        // Mutation + audit row in one transaction so a rollback drops
        // both. CREATE: old = None, after captured by the new row id.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let (contact_id, setup_token) = match self
            .insert_contact_in(
                &mut tx,
                tenant_id,
                request,
                &phones,
                &links,
                insert_company_id,
                stored_company_name,
                ctx,
            )
            .await
        {
            Ok(result) => result,
            Err(AppError::Database(raw)) if raw.contains("contacts_unique_name_email_company") => {
                // Lost the race against a concurrent create. Resolve
                // the id the winner planted so the SPA still gets the
                // "Open existing" affordance on the retry.
                drop(tx);
                let existing_contact_id = self
                    .find_duplicate_contact(tenant_id, insert_company_id, request, &phones)
                    .await?
                    .ok_or_else(|| {
                        AppError::Internal(
                            "unique-violation on contacts_unique_name_email_company without a \
                             resolvable existing row"
                                .to_string(),
                        )
                    })?;
                return Err(AppError::DuplicateContact {
                    existing_contact_id,
                });
            }
            Err(e) => return Err(e),
        };
        tx.commit().await?;

        let contact = self.get_contact(tenant_id, contact_id).await?;
        // Email the setup link only after the grant transaction committed.
        if let Some(token) = setup_token {
            self.send_setup_email(&contact, &token).await;
        }
        Ok(contact)
    }

    /// Return the id of a contact that already exists under
    /// `company_id` with the same (lower(first_name), lower(last_name))
    /// as `request` and either a case-insensitive email match or, when
    /// `email` is null on both sides, the same set of (type, number)
    /// phone entries. Returns `None` when no row collides.
    ///
    /// The check only fires when the create is actually scoped to a
    /// Company; a freeform (company-less) row has no natural cohort to
    /// collide against, matching the partial-index predicate.
    async fn find_duplicate_contact(
        &self,
        tenant_id: TenantId,
        company_id: Option<Uuid>,
        request: &CreateContactRequest,
        phones: &[ResolvedPhone],
    ) -> AppResult<Option<Uuid>> {
        let Some(company_id) = company_id else {
            return Ok(None);
        };
        let email = request
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        if let Some(email) = email {
            let row: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM contacts \
                 WHERE tenant_id = $1 AND company_id = $2 \
                   AND LOWER(first_name) = LOWER($3) \
                   AND LOWER(last_name) = LOWER($4) \
                   AND LOWER(email) = LOWER($5) \
                 LIMIT 1",
            )
            .bind(tenant_id)
            .bind(company_id)
            .bind(&request.first_name)
            .bind(&request.last_name)
            .bind(email)
            .fetch_optional(&mut *tx)
            .await?;
            return Ok(row.map(|(id,)| id));
        }

        // Phone-only case. The lower(first_name)+lower(last_name) cohort
        // is only a duplicate when the set of (type, number) phones is
        // identical; a same-name row with a different number is a
        // different person at the same Company.
        let name_matches: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM contacts \
             WHERE tenant_id = $1 AND company_id = $2 \
               AND LOWER(first_name) = LOWER($3) \
               AND LOWER(last_name) = LOWER($4) \
               AND email IS NULL",
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(&request.first_name)
        .bind(&request.last_name)
        .fetch_all(&mut *tx)
        .await?;

        let mut request_phones: Vec<(String, String)> = phones
            .iter()
            .map(|p| (p.phone_type.as_str().to_string(), p.number.clone()))
            .collect();
        request_phones.sort();

        for (candidate_id,) in name_matches {
            let existing_phones: Vec<(String, String)> = sqlx::query_as(
                "SELECT phone_type, number FROM contact_phones \
                 WHERE tenant_id = $1 AND contact_id = $2",
            )
            .bind(tenant_id)
            .bind(candidate_id)
            .fetch_all(&mut *tx)
            .await?;
            let mut existing_sorted = existing_phones;
            existing_sorted.sort();
            if existing_sorted == request_phones {
                return Ok(Some(candidate_id));
            }
        }

        Ok(None)
    }

    /// The rows a new contact is: the INSERT, its phones and company links,
    /// the recomputed mirrors, the optional portal grant and the audit row,
    /// all on the caller's transaction.
    ///
    /// Split out of [`Self::create_contact`] for the contact-sync importer
    /// ([`Self::import_contact_in`]). The caller has already
    /// resolved and validated `phones` and `links` against the tenant, which
    /// `create_contact` does before it opens the transaction.
    // SPEC-15.54, SPEC-15.59: defaults; rows written on the caller transaction
    #[allow(clippy::too_many_arguments)]
    async fn insert_contact_in(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        request: &CreateContactRequest,
        phones: &[ResolvedPhone],
        links: &[ResolvedLink],
        insert_company_id: Option<Uuid>,
        stored_company_name: Option<&str>,
        ctx: &AuditCtx,
    ) -> AppResult<(Uuid, Option<String>)> {
        let contact_id = Uuid::new_v4();
        let timezone = request
            .timezone
            .clone()
            .unwrap_or_else(|| "UTC".to_string());

        // When the create request also grants portal
        // access, refuse a duplicate portal email under the same
        // Company BEFORE the INSERT so the caller gets a
        // field-level validation error on `email` instead of a raw
        // UNIQUE_VIOLATION on the migration-154 index. Runs only
        // when every field the index cares about is set (email +
        // company_id + will-be-portal-user). Non-portal freeform /
        // stub contacts stay unaffected.
        // SPEC-15.55: duplicate portal email per company is a 422
        if request.create_portal_access {
            if let (Some(cid), Some(email)) = (
                request.company_id,
                request
                    .email
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                let clash: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM contacts \
                     WHERE tenant_id = $1 AND company_id = $2 \
                       AND LOWER(email) = LOWER($3) AND is_portal_user = TRUE)",
                )
                .bind(tenant_id)
                .bind(cid)
                .bind(email)
                .fetch_one(&mut *conn)
                .await?;
                if clash {
                    return Err(AppError::validation_field(
                        "email",
                        "another portal contact at this Company already uses this email; each portal account needs a unique email per Company",
                    ));
                }
            }
        }

        sqlx::query(
            r#"
            INSERT INTO contacts (
                id, tenant_id, company_id, company_name, first_name, last_name, email,
                phone, mobile, fax, title, department, contact_type,
                preferred_contact_method, timezone, custom_fields, tags, notes
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18
            )
            "#,
        )
        .bind(contact_id)
        .bind(tenant_id)
        .bind(insert_company_id)
        .bind(stored_company_name)
        .bind(&request.first_name)
        .bind(&request.last_name)
        .bind(&request.email)
        .bind(&request.phone)
        .bind(&request.mobile)
        .bind(&request.fax)
        .bind(&request.title)
        .bind(&request.department)
        .bind(request.contact_type.as_str())
        .bind("email") // preferred_contact_method
        .bind(&timezone)
        .bind(&request.custom_fields)
        .bind(&request.tags)
        .bind(&request.notes)
        .execute(&mut *conn)
        .await?;

        // The child collections are authoritative; the scalar columns
        // written above are then recomputed from them in the same transaction,
        // so the audit `after` snapshot below already shows the mirrors.
        self.write_contact_phones(&mut *conn, tenant_id, contact_id, phones)
            .await?;
        self.write_contact_companies(&mut *conn, tenant_id, contact_id, links)
            .await?;
        self.recompute_contact_mirrors(&mut *conn, tenant_id, contact_id)
            .await?;

        // Flip the contact's `is_portal_user` flag so the
        // portal-login flow treats it as a valid identity, and mint
        // a single-use setup token. We deliberately do NOT mint a
        // `portal_password_hash` here: the password-set step belongs to the
        // customer, who redeems the emailed `/portal/set-password` link. The
        // token row is written inside this transaction so a rollback drops it
        // with the contact; the email is sent only after commit.
        // SPEC-15.56: token stored in the transaction, email after commit
        let setup_token = if request.create_portal_access {
            sqlx::query(
                "UPDATE contacts SET is_portal_user = TRUE, updated_at = NOW() WHERE id = $1",
            )
            .bind(contact_id)
            .execute(&mut *conn)
            .await?;
            Some(
                self.insert_setup_token(&mut *conn, tenant_id, contact_id)
                    .await?,
            )
        } else {
            None
        };

        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM contacts c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_optional(&mut *conn)
        .await?;

        audit_write(
            &mut *conn,
            tenant_id,
            ctx,
            AuditAction::Create,
            "contacts",
            Some(contact_id),
            None,
            after,
        )
        .await?;
        Ok((contact_id, setup_token))
    }

    /// Create an imported contact on the caller's transaction.
    ///
    /// The importer has to write the contact and its provenance link in ONE
    /// transaction: a contact committed without its link is imported again by
    /// the next sync. It links no company (an organisation name from
    /// the source is free text, never a `companies` row) and grants no portal
    /// access, so both are refused here rather than trusted to be absent.
    // SPEC-15.60: imports link no company and grant no access
    pub(crate) async fn import_contact_in(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        request: &CreateContactRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Uuid> {
        if request.company_id.is_some()
            || request.companies.as_ref().is_some_and(|c| !c.is_empty())
            || request.create_portal_access
        {
            return Err(AppError::Internal(
                "an imported contact links no company and grants no portal access".to_string(),
            ));
        }
        let phones = resolve_phone_list(request.phones.as_deref().unwrap_or_default())?;
        let company_name = request.company_name.as_deref().filter(|s| !s.is_empty());
        let (contact_id, _) = self
            .insert_contact_in(
                conn,
                tenant_id,
                request,
                &phones,
                &[],
                None,
                company_name,
                ctx,
            )
            .await?;
        Ok(contact_id)
    }

    /// Replace a contact's phone list on the caller's transaction and
    /// recompute the mirrors from it.
    // SPEC-15.61: phones replaced, mirrors recomputed
    pub(crate) async fn replace_contact_phones_in(
        &self,
        conn: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        contact_id: Uuid,
        entries: &[ContactPhoneInput],
    ) -> AppResult<()> {
        let phones = resolve_phone_list(entries)?;
        self.write_contact_phones(&mut *conn, tenant_id, contact_id, &phones)
            .await?;
        self.recompute_contact_mirrors(&mut *conn, tenant_id, contact_id)
            .await
    }

    /// Get contact by ID
    // SPEC-15.62: 404 outside the tenant; company name resolved
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_contact(&self, tenant_id: TenantId, contact_id: Uuid) -> AppResult<Contact> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row = sqlx::query_as::<_, ContactRow>(
            r#"
            SELECT c.id, c.tenant_id, c.company_id, COALESCE(co.name, c.company_name) AS company_name,
                   c.first_name, c.last_name, c.email,
                   c.phone, c.mobile, c.fax, c.title, c.department, c.contact_type,
                   c.is_portal_user, c.portal_user_id, c.preferred_contact_method,
                   c.timezone, c.locale, c.custom_fields, c.tags, c.notes, c.avatar_url,
                   c.status, c.created_at, c.updated_at
            FROM contacts c
            LEFT JOIN companies co
                ON co.id = c.company_id AND co.tenant_id = c.tenant_id
            WHERE c.tenant_id = $1 AND c.id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Contact".to_string()))?;

        let mut contacts = self.hydrate_contacts(&mut tx, tenant_id, vec![row]).await?;
        contacts
            .pop()
            .ok_or_else(|| AppError::NotFound("Contact".to_string()))
    }

    /// List contacts with filters
    // SPEC-15.64: AND-combined filters with total
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn list_contacts(
        &self,
        tenant_id: TenantId,
        filter: &ContactFilter,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<Contact>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i32;

        // Parallel WHERE clauses so the data and count queries each get
        // correctly numbered placeholders. data has $1 tenant + $2 limit
        // + $3 offset → filter binds at $4+; count has $1 tenant only →
        // filter binds at $2+.
        // The data query joins companies (alias `co`) to resolve
        // company_name, so its conditions and ORDER BY are
        // qualified with the contacts alias `c` to stay unambiguous
        // (both tables expose tenant_id / status / created_at). The
        // count query has no JOIN, so its conditions stay unqualified.
        let mut data_conds = vec!["c.tenant_id = $1".to_string()];
        let mut count_conds = vec!["tenant_id = $1".to_string()];
        let mut data_idx = 4;
        let mut count_idx = 2;

        // Full-name search works across first/last/email: tokenize the query
        // and require each token to match ANY of the three columns, so
        // `Jane Doe`, `Doe Jane`, and `Jane-Doe` all land on the same row.
        let q_tokens: Vec<String> = filter
            .q
            .as_deref()
            .map(crate::utils::text::tokenize_search_query)
            .unwrap_or_default();
        for _ in &q_tokens {
            data_conds.push(format!(
                "(c.first_name ILIKE ${idx} OR c.last_name ILIKE ${idx} OR c.email ILIKE ${idx})",
                idx = data_idx
            ));
            count_conds.push(format!(
                "(first_name ILIKE ${idx} OR last_name ILIKE ${idx} OR email ILIKE ${idx})",
                idx = count_idx
            ));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.company_id.is_some() {
            // Match through ANY link, not just the primary one that
            // `contacts.company_id` mirrors. `contacts` is aliased `c` in the
            // data query and unaliased in the count query, hence the two forms.
            data_conds.push(format!(
                "EXISTS (SELECT 1 FROM contact_companies cc \
                 WHERE cc.tenant_id = c.tenant_id AND cc.contact_id = c.id \
                   AND cc.company_id = ${data_idx})"
            ));
            count_conds.push(format!(
                "EXISTS (SELECT 1 FROM contact_companies cc \
                 WHERE cc.tenant_id = contacts.tenant_id AND cc.contact_id = contacts.id \
                   AND cc.company_id = ${count_idx})"
            ));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.contact_type.is_some() {
            data_conds.push(format!("c.contact_type = ${data_idx}"));
            count_conds.push(format!("contact_type = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.status.is_some() {
            data_conds.push(format!("c.status = ${data_idx}"));
            count_conds.push(format!("status = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        // Both were deserialized and never applied, so the list's
        // "Portal users only" filter returned everyone and said nothing.
        if filter.is_portal_user.is_some() {
            data_conds.push(format!("c.is_portal_user = ${data_idx}"));
            count_conds.push(format!("is_portal_user = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        // Comma-separated; a contact carrying ANY of them matches. Blank
        // entries are dropped, and a filter of only blanks filters nothing.
        // SPEC-15.65: any-of tags; blanks dropped
        let tags: Vec<String> = filter
            .tags
            .as_deref()
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        if !tags.is_empty() {
            data_conds.push(format!("c.tags && ${data_idx}::text[]"));
            count_conds.push(format!("tags && ${count_idx}::text[]"));
        }
        // Origin takes no bind - the provider is a closed enum, so
        // its literal is written from a match, never from the request.
        // SPEC-15.66: manual, google and vcard origins
        match filter.origin {
            Some(ContactOriginFilter::Manual) => {
                data_conds.push(
                    "NOT EXISTS (SELECT 1 FROM contact_sync_links sl \
                     WHERE sl.tenant_id = c.tenant_id AND sl.contact_id = c.id)"
                        .to_string(),
                );
                count_conds.push(
                    "NOT EXISTS (SELECT 1 FROM contact_sync_links sl \
                     WHERE sl.tenant_id = contacts.tenant_id AND sl.contact_id = contacts.id)"
                        .to_string(),
                );
            }
            Some(ContactOriginFilter::Google) => {
                data_conds.push(
                    "EXISTS (SELECT 1 FROM contact_sync_links sl \
                     WHERE sl.tenant_id = c.tenant_id AND sl.contact_id = c.id \
                       AND sl.provider = 'google')"
                        .to_string(),
                );
                count_conds.push(
                    "EXISTS (SELECT 1 FROM contact_sync_links sl \
                     WHERE sl.tenant_id = contacts.tenant_id AND sl.contact_id = contacts.id \
                       AND sl.provider = 'google')"
                        .to_string(),
                );
            }
            // An uploaded vCard file, the same shape as Google.
            Some(ContactOriginFilter::Vcard) => {
                data_conds.push(
                    "EXISTS (SELECT 1 FROM contact_sync_links sl \
                     WHERE sl.tenant_id = c.tenant_id AND sl.contact_id = c.id \
                       AND sl.provider = 'vcard')"
                        .to_string(),
                );
                count_conds.push(
                    "EXISTS (SELECT 1 FROM contact_sync_links sl \
                     WHERE sl.tenant_id = contacts.tenant_id AND sl.contact_id = contacts.id \
                       AND sl.provider = 'vcard')"
                        .to_string(),
                );
            }
            None => {}
        }

        let data_where = data_conds.join(" AND ");
        let count_where = count_conds.join(" AND ");
        // SPEC-15.67: unknown sort is 422
        let order_by = pagination.order_by("last_name", mokosh_types::sort::CONTACTS)?;

        let query = format!(
            r#"
            SELECT c.id, c.tenant_id, c.company_id, COALESCE(co.name, c.company_name) AS company_name,
                   c.first_name, c.last_name, c.email,
                   c.phone, c.mobile, c.fax, c.title, c.department, c.contact_type,
                   c.is_portal_user, c.portal_user_id, c.preferred_contact_method,
                   c.timezone, c.locale, c.custom_fields, c.tags, c.notes, c.avatar_url,
                   c.status, c.created_at, c.updated_at
            FROM contacts c
            LEFT JOIN companies co
                ON co.id = c.company_id AND co.tenant_id = c.tenant_id
            WHERE {data_where}
            ORDER BY c.{order_by}
            LIMIT $2 OFFSET $3
            "#
        );

        let count_query = format!("SELECT COUNT(*) FROM contacts WHERE {count_where}");

        let mut query_builder = sqlx::query_as::<_, ContactRow>(&query)
            .bind(tenant_id)
            .bind(limit)
            .bind(offset);

        let mut count_builder = sqlx::query_scalar::<_, i64>(&count_query).bind(tenant_id);

        for token in &q_tokens {
            let pattern = format!("%{}%", crate::utils::text::escape_like_wildcards(token));
            query_builder = query_builder.bind(pattern.clone());
            count_builder = count_builder.bind(pattern);
        }
        if let Some(ref company_id) = filter.company_id {
            query_builder = query_builder.bind(company_id);
            count_builder = count_builder.bind(company_id);
        }
        if let Some(ref ct) = filter.contact_type {
            query_builder = query_builder.bind(ct.as_str());
            count_builder = count_builder.bind(ct.as_str());
        }
        if let Some(ref status) = filter.status {
            query_builder = query_builder.bind(status.as_str());
            count_builder = count_builder.bind(status.as_str());
        }
        if let Some(portal) = filter.is_portal_user {
            query_builder = query_builder.bind(portal);
            count_builder = count_builder.bind(portal);
        }
        if !tags.is_empty() {
            query_builder = query_builder.bind(tags.clone());
            count_builder = count_builder.bind(tags);
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows = query_builder.fetch_all(&mut *tx).await?;
        let total = count_builder.fetch_one(&mut *tx).await?;
        // Two more queries for the whole page, not one per row.
        let contacts = self.hydrate_contacts(&mut tx, tenant_id, rows).await?;

        Ok((contacts, total as u64))
    }

    /// Distinct non-empty values of a free-text contact field
    /// (title / department) for this tenant, powering the free-text
    /// autocomplete on the contact form. Ranked by frequency so the values
    /// the team already uses most surface first, then alphabetically, and
    /// capped at 20. `q`, when present, is a case-insensitive substring
    /// filter. The column comes from a closed enum (`ContactSuggestField`),
    /// so it is safe to interpolate; the user-supplied `q` is always bound.
    // SPEC-15.68: ranked suggestions, capped at 20
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn distinct_contact_field_values(
        &self,
        tenant_id: TenantId,
        field: ContactSuggestField,
        q: Option<&str>,
    ) -> AppResult<Vec<String>> {
        let column = field.column();
        let sql = format!(
            r#"
            SELECT {column} AS value
            FROM contacts
            WHERE tenant_id = $1
              AND {column} IS NOT NULL
              AND {column} <> ''
              AND ($2::text IS NULL OR {column} ILIKE $2)
            GROUP BY {column}
            ORDER BY COUNT(*) DESC, {column} ASC
            LIMIT 20
            "#
        );

        // Bound substring pattern; an empty/whitespace `q` means "no filter".
        let pattern = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", crate::utils::text::escape_like_wildcards(s)));

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let values: Vec<String> = sqlx::query_scalar(&sql)
            .bind(tenant_id)
            .bind(pattern)
            .fetch_all(&mut *tx)
            .await?;

        Ok(values)
    }

    // ========================================================================
    // Company-industry lookup CRUD. Backs the company Industry
    // combobox's suggestions; admin-managed from the Settings hub. The unique
    // (tenant_id, lower(name)) index keeps the list canonical - a duplicate
    // insert/update surfaces as 409 via the AppError From<sqlx::Error> mapping.
    // ========================================================================

    /// List this tenant's industry lookup rows (paginated, alphabetical).
    // SPEC-15.87: alphabetical, paginated
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn list_company_industries(
        &self,
        tenant_id: TenantId,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<CompanyIndustryResponse>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i32;
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM company_industries WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
        let rows: Vec<CompanyIndustryRow> = sqlx::query_as(
            "SELECT id, name, is_active FROM company_industries \
             WHERE tenant_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
        )
        .bind(tenant_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;
        Ok((rows.into_iter().map(Into::into).collect(), total as u64))
    }

    /// Create an industry. A duplicate name (case-insensitive) returns 409.
    // SPEC-15.88: trimmed name; duplicate is 409; audited
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn create_company_industry(
        &self,
        tenant_id: TenantId,
        request: &UpsertCompanyIndustryRequest,
        ctx: &AuditCtx,
    ) -> AppResult<CompanyIndustryResponse> {
        let id = Uuid::new_v4();
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row: CompanyIndustryRow = sqlx::query_as(
            "INSERT INTO company_industries (id, tenant_id, name, is_active) \
             VALUES ($1, $2, $3, $4) RETURNING id, name, is_active",
        )
        .bind(id)
        .bind(tenant_id)
        .bind(request.name.trim())
        .bind(request.is_active)
        .fetch_one(&mut *tx)
        .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Create,
            "company_industries",
            Some(id),
            None,
            Some(serde_json::json!({ "name": row.name, "is_active": row.is_active })),
        )
        .await?;
        tx.commit().await?;
        Ok(row.into())
    }

    /// Update an industry's name / active flag. 404 if not in this tenant; a
    /// duplicate name returns 409.
    // SPEC-15.89: 404 unknown; duplicate is 409
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn update_company_industry(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        request: &UpsertCompanyIndustryRequest,
        ctx: &AuditCtx,
    ) -> AppResult<CompanyIndustryResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let before: Option<CompanyIndustryRow> = sqlx::query_as(
            "SELECT id, name, is_active FROM company_industries \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let before = before.ok_or_else(|| AppError::NotFound("Company industry".to_string()))?;
        let row: Option<CompanyIndustryRow> = sqlx::query_as(
            "UPDATE company_industries SET name = $3, is_active = $4, updated_at = NOW() \
             WHERE tenant_id = $1 AND id = $2 RETURNING id, name, is_active",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(request.name.trim())
        .bind(request.is_active)
        .fetch_optional(&mut *tx)
        .await?;
        let row = row.ok_or_else(|| AppError::NotFound("Company industry".to_string()))?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "company_industries",
            Some(id),
            Some(serde_json::json!({ "name": before.name, "is_active": before.is_active })),
            Some(serde_json::json!({ "name": row.name, "is_active": row.is_active })),
        )
        .await?;
        tx.commit().await?;
        Ok(row.into())
    }

    /// Delete an industry. 404 if not in this tenant.
    // SPEC-15.90: 404 unknown
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn delete_company_industry(
        &self,
        tenant_id: TenantId,
        id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let before: Option<CompanyIndustryRow> = sqlx::query_as(
            "SELECT id, name, is_active FROM company_industries \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let before = before.ok_or_else(|| AppError::NotFound("Company industry".to_string()))?;
        sqlx::query("DELETE FROM company_industries WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Delete,
            "company_industries",
            Some(id),
            Some(serde_json::json!({ "name": before.name, "is_active": before.is_active })),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Refuse a parent that is the company itself or one of its descendants,
    /// either of which would close a loop in the parent chain.
    ///
    /// Closes a parent-cycle TOCTOU race: runs on the caller's own update
    /// transaction, not a transaction of its own, and locks both the
    /// company and its proposed parent `FOR UPDATE` (ascending id order, to
    /// avoid a deadlock between two concurrent callers locking the same two
    /// rows in opposite order) before walking the ancestry. A concurrent
    /// `update_company` on either row blocks on that lock until this
    /// transaction commits or rolls back, so the check can no longer pass
    /// against a sibling update's not-yet-committed state.
    // SPEC-15.25: parent must not be self or a descendant
    async fn assert_no_parent_cycle(
        &self,
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        company_id: Uuid,
        parent_company_id: Option<Uuid>,
    ) -> AppResult<()> {
        let Some(parent_id) = parent_company_id else {
            return Ok(());
        };
        let cycle_error = || {
            AppError::validation_field(
                "parent_company_id",
                "a company cannot be its own parent or sit under one of its sub-companies",
            )
        };
        if parent_id == company_id {
            return Err(cycle_error());
        }
        let (first, second) = if company_id < parent_id {
            (company_id, parent_id)
        } else {
            (parent_id, company_id)
        };
        sqlx::query("SELECT id FROM companies WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
            .bind(tenant_id)
            .bind(first)
            .fetch_optional(&mut *tx)
            .await?;
        sqlx::query("SELECT id FROM companies WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
            .bind(tenant_id)
            .bind(second)
            .fetch_optional(&mut *tx)
            .await?;
        // Walk up from the proposed parent; reaching this company means the
        // proposed parent is one of its descendants. UNION (not UNION ALL)
        // stops the walk on any pre-existing loop.
        let is_descendant: bool = sqlx::query_scalar(
            "WITH RECURSIVE ancestors(id) AS ( \
                 SELECT id FROM companies WHERE tenant_id = $1 AND id = $2 \
                 UNION \
                 SELECT c.parent_company_id FROM companies c \
                 JOIN ancestors a ON c.id = a.id \
                 WHERE c.tenant_id = $1 AND c.parent_company_id IS NOT NULL \
             ) SELECT EXISTS (SELECT 1 FROM ancestors WHERE id = $3)",
        )
        .bind(tenant_id)
        .bind(parent_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;
        if is_descendant {
            return Err(cycle_error());
        }
        Ok(())
    }

    /// Get contacts for a company
    // SPEC-15.69: any link counts, once each
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_company_contacts(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<Contact>, u64)> {
        // A contact belongs to this company through ANY of its links,
        // not only the primary one that `contacts.company_id` mirrors. The
        // EXISTS counts each contact once however many links it holds.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM contacts c \
             WHERE c.tenant_id = $1 AND EXISTS ( \
                 SELECT 1 FROM contact_companies cc \
                 WHERE cc.tenant_id = c.tenant_id AND cc.contact_id = c.id \
                   AND cc.company_id = $2)",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;

        let rows = sqlx::query_as::<_, ContactRow>(
            r#"
            SELECT c.id, c.tenant_id, c.company_id, COALESCE(co.name, c.company_name) AS company_name,
                   c.first_name, c.last_name, c.email,
                   c.phone, c.mobile, c.fax, c.title, c.department, c.contact_type,
                   c.is_portal_user, c.portal_user_id, c.preferred_contact_method,
                   c.timezone, c.locale, c.custom_fields, c.tags, c.notes, c.avatar_url,
                   c.status, c.created_at, c.updated_at
            FROM contacts c
            LEFT JOIN companies co
                ON co.id = c.company_id AND co.tenant_id = c.tenant_id
            WHERE c.tenant_id = $1 AND EXISTS (
                SELECT 1 FROM contact_companies cc
                WHERE cc.tenant_id = c.tenant_id AND cc.contact_id = c.id
                  AND cc.company_id = $2
            )
            ORDER BY c.contact_type, c.last_name
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(pagination.limit() as i64)
        .bind(pagination.offset() as i64)
        .fetch_all(&mut *tx)
        .await?;
        // Batched hydration, one query per child table for the page.
        let contacts = self.hydrate_contacts(&mut tx, tenant_id, rows).await?;

        Ok((contacts, total as u64))
    }

    /// Update contact
    // SPEC-15.70, SPEC-15.77: partial update; audit in one transaction
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn update_contact(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        request: &UpdateContactRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Contact> {
        let existing = self.get_contact(tenant_id, contact_id).await?;

        // Mutation + audit row in one transaction: snapshot before and
        // after, write the audit entry on the same tx.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let before: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM contacts c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_optional(&mut *tx)
        .await?;
        // A synced contact's edited fields stop following the
        // source. Captured before the write, locked after it, same transaction.
        let sync_before = crate::modules::contact_sync::locks::EditSnapshot::capture_if_linked(
            &mut tx, tenant_id, contact_id,
        )
        .await?;

        // Reject moving the contact to a foreign tenant's company. Same
        // shape as the create-time validate_fk path above.
        self.validate_fk_opt(tenant_id, "companies", request.company_id)
            .await?;
        // Same check for every company named in the link list, before
        // any row is written.
        if let Some(links) = request.companies.as_deref() {
            self.validate_company_links(tenant_id, links).await?;
        }

        // Build the dynamic UPDATE the same way update_site does, so
        // every field in UpdateContactRequest round-trips instead of
        // being silently dropped. The previous implementation only
        // handled first_name / last_name / email and 200-OK'd writes to
        // title, department, phone, mobile, etc.; same family of bug as
        // F4 was for sites.
        let mut updates = vec!["updated_at = NOW()".to_string()];
        let mut param_idx = 3;

        // The FK and the freeform name are mutually exclusive.
        // Setting company_id makes the CRM name authoritative, so clear the
        // stored freeform name in the same statement (no bind needed, it is a
        // literal NULL). Otherwise, an explicit company_name is persisted
        // (empty string normalizes to NULL via `stored_company_name` below).
        // SPEC-15.71: company_id clears the freeform name
        let stored_company_name: Option<Option<&str>> = if request.company_id.is_some() {
            None
        } else {
            request
                .company_name
                .as_deref()
                .map(|s| if s.is_empty() { None } else { Some(s) })
        };

        if request.company_id.is_some() {
            updates.push(format!("company_id = ${param_idx}"));
            param_idx += 1;
            updates.push("company_name = NULL".to_string());
        } else if stored_company_name.is_some() {
            updates.push(format!("company_name = ${param_idx}"));
            param_idx += 1;
        }
        if request.first_name.is_some() {
            updates.push(format!("first_name = ${param_idx}"));
            param_idx += 1;
        }
        if request.last_name.is_some() {
            updates.push(format!("last_name = ${param_idx}"));
            param_idx += 1;
        }
        if request.email.is_some() {
            updates.push(format!("email = ${param_idx}"));
            param_idx += 1;
        }
        if request.phone.is_some() {
            updates.push(format!("phone = ${param_idx}"));
            param_idx += 1;
        }
        if request.mobile.is_some() {
            updates.push(format!("mobile = ${param_idx}"));
            param_idx += 1;
        }
        if request.fax.is_some() {
            updates.push(format!("fax = ${param_idx}"));
            param_idx += 1;
        }
        if request.title.is_some() {
            updates.push(format!("title = ${param_idx}"));
            param_idx += 1;
        }
        if request.department.is_some() {
            updates.push(format!("department = ${param_idx}"));
            param_idx += 1;
        }
        if request.contact_type.is_some() {
            updates.push(format!("contact_type = ${param_idx}"));
            param_idx += 1;
        }
        if request.preferred_contact_method.is_some() {
            updates.push(format!("preferred_contact_method = ${param_idx}"));
            param_idx += 1;
        }
        if request.timezone.is_some() {
            updates.push(format!("timezone = ${param_idx}"));
            param_idx += 1;
        }
        if request.custom_fields.is_some() {
            updates.push(format!("custom_fields = ${param_idx}"));
            param_idx += 1;
        }
        if request.tags.is_some() {
            updates.push(format!("tags = ${param_idx}"));
            param_idx += 1;
        }
        if request.notes.is_some() {
            updates.push(format!("notes = ${param_idx}"));
            param_idx += 1;
        }
        if request.status.is_some() {
            updates.push(format!("status = ${param_idx}"));
            param_idx += 1;
        }
        // Persist the portal-access flag for any explicit value so a
        // grant (`true`) or revoke (`false`) round-trips. The setup-token mint
        // + email is gated on the false -> true transition below; flipping the
        // column here keeps a re-grant idempotent and a revoke effective.
        if request.is_portal_user.is_some() {
            updates.push(format!("is_portal_user = ${param_idx}"));
            // param_idx += 1; // last bound field
        }

        let query = format!(
            "UPDATE contacts SET {} WHERE tenant_id = $1 AND id = $2",
            updates.join(", ")
        );
        let mut q = sqlx::query(&query).bind(tenant_id).bind(contact_id);

        if let Some(cid) = request.company_id {
            q = q.bind(cid);
        } else if let Some(name) = stored_company_name {
            // Bind the normalized freeform name ($param after the
            // omitted company_id). `None` here means the caller passed an
            // empty string to clear it.
            q = q.bind(name);
        }
        if let Some(ref first_name) = request.first_name {
            q = q.bind(first_name);
        }
        if let Some(ref last_name) = request.last_name {
            q = q.bind(last_name);
        }
        if let Some(ref email) = request.email {
            q = q.bind(email);
        }
        if let Some(ref phone) = request.phone {
            q = q.bind(phone.clone());
        }
        if let Some(ref mobile) = request.mobile {
            q = q.bind(mobile.clone());
        }
        if let Some(ref fax) = request.fax {
            q = q.bind(fax.clone());
        }
        if let Some(ref title) = request.title {
            q = q.bind(title);
        }
        if let Some(ref department) = request.department {
            q = q.bind(department);
        }
        if let Some(ct) = request.contact_type {
            q = q.bind(ct.as_str());
        }
        if let Some(method) = request.preferred_contact_method {
            // PreferredContactMethod has no as_str(); spell the mapping
            // here to match the table's CHECK constraint ('email',
            // 'phone', 'mobile').
            let s = match method {
                crate::modules::contacts::PreferredContactMethod::Email => "email",
                crate::modules::contacts::PreferredContactMethod::Phone => "phone",
                crate::modules::contacts::PreferredContactMethod::Mobile => "mobile",
            };
            q = q.bind(s);
        }
        if let Some(ref timezone) = request.timezone {
            q = q.bind(timezone);
        }
        if let Some(ref custom_fields) = request.custom_fields {
            q = q.bind(custom_fields);
        }
        if let Some(ref tags) = request.tags {
            q = q.bind(tags);
        }
        if let Some(ref notes) = request.notes {
            q = q.bind(notes);
        }
        if let Some(status) = request.status {
            q = q.bind(status.as_str());
        }
        if let Some(is_portal_user) = request.is_portal_user {
            q = q.bind(is_portal_user);
        }

        q.execute(&mut *tx).await?;

        // Rewrite the child collections, then recompute the mirrors
        // from them in this same transaction.
        //
        // An explicit list is authoritative. With no list, a request that
        // touches any scalar phone field rebuilds the list from the resulting
        // scalars, and a request that sets `company_id` makes that company the
        // contact's only link: both preserve the pre-mirror semantics the
        // current SPA relies on. A request that touches neither leaves the
        // child rows exactly as they are.
        // Each scalar is doubly optional now, so "touched" (an
        // explicit value or an explicit `null` to clear) must win over the
        // existing row, and only an absent field falls back to it - a clear
        // must not be re-read as "unchanged" the way a single-level `Option`
        // made it look.
        // SPEC-15.72: an explicit null clears, an absent scalar keeps
        let phones = match request.phones.as_deref() {
            Some(entries) => Some(resolve_phone_list(entries)?),
            None if request.phone.is_some()
                || request.mobile.is_some()
                || request.fax.is_some() =>
            {
                Some(phones_from_scalars(
                    request
                        .phone
                        .as_ref()
                        .map(|o| o.as_deref())
                        .unwrap_or(existing.phone.as_deref()),
                    request
                        .mobile
                        .as_ref()
                        .map(|o| o.as_deref())
                        .unwrap_or(existing.mobile.as_deref()),
                    request
                        .fax
                        .as_ref()
                        .map(|o| o.as_deref())
                        .unwrap_or(existing.fax.as_deref()),
                ))
            }
            None => None,
        };
        // SPEC-15.73: list, company_id or neither
        let links = match request.companies.as_deref() {
            Some(entries) => Some(resolve_company_list(entries)),
            None => request.company_id.map(|company_id| {
                vec![ResolvedLink {
                    company_id,
                    title: request.title.clone().or_else(|| existing.title.clone()),
                    is_primary: true,
                }]
            }),
        };
        if let Some(ref phones) = phones {
            self.write_contact_phones(&mut tx, tenant_id, contact_id, phones)
                .await?;
        }
        if let Some(ref links) = links {
            self.write_contact_companies(&mut tx, tenant_id, contact_id, links)
                .await?;
        } else {
            // With no list in the request the recompute below derives
            // `company_id` from links this edit never touched, so a contact
            // written outside the CRUD path (email intake, portal-admin
            // provisioning, the dev seeder, a direct INSERT) lost its company on
            // the first edit of any field. Adopt the mirror as the primary link
            // first, so the recompute reads a link table that agrees with it.
            // Only reachable when there are no links at all, so an explicit
            // empty list still unlinks the contact.
            ensure_primary_company_link(&mut tx, tenant_id.get(), contact_id).await?;
        }
        // Unconditional: the mirrors are derived state, so re-deriving them is
        // idempotent when nothing changed and self-healing when it did.
        self.recompute_contact_mirrors(&mut tx, tenant_id, contact_id)
            .await?;

        // SPEC-15.74: scoped roles follow the contact's company
        // A company-scoped portal role assignment must be dropped
        // when the contact's company changes, or the contact keeps a role
        // (and the capabilities it grants) scoped to a Company they no
        // longer belong to. `contact_role_assignments` only ever validated
        // scope AT WRITE time (`grant_portal_access`,
        // `replace_portal_role_assignments`); nothing re-checked it here.
        // Tenant-wide roles (`portal_roles.company_id IS NULL`) are
        // unaffected. Unconditional and cheap: a no-op when the company did
        // not change or the contact holds no company-scoped role.
        sqlx::query(
            "DELETE FROM contact_role_assignments cra \
             USING portal_roles pr, contacts c \
             WHERE cra.role_id = pr.id \
               AND c.tenant_id = cra.tenant_id AND c.id = cra.contact_id \
               AND cra.tenant_id = $1 AND cra.contact_id = $2 \
               AND pr.company_id IS NOT NULL \
               AND pr.company_id IS DISTINCT FROM c.company_id",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .execute(&mut *tx)
        .await?;

        // A false -> true transition mints a single-use setup token
        // and (after commit) emails the contact a `/portal/set-password` link.
        // The prior `is_portal_user` is read off the `before` snapshot taken at
        // the top of this tx, so re-saving an already-portal contact does not
        // mint a second token or resend the email.
        let was_portal_user = before
            .as_ref()
            .and_then(|v| v.get("is_portal_user"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // SPEC-15.75: only a false-to-true flip mints a token
        let setup_token = if request.is_portal_user == Some(true) && !was_portal_user {
            Some(
                self.insert_setup_token(&mut tx, tenant_id, contact_id)
                    .await?,
            )
        } else {
            None
        };

        // Clearing the flag must end portal access the way `revoke_portal_access`
        // does, or the contact keeps roles, a live session and an unredeemed
        // setup link.
        // SPEC-15.75: a true-to-false flip revokes roles, tokens and sessions
        if request.is_portal_user == Some(false) {
            sqlx::query(
                "DELETE FROM contact_role_assignments WHERE tenant_id = $1 AND contact_id = $2",
            )
            .bind(tenant_id)
            .bind(contact_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM portal_setup_tokens \
                 WHERE tenant_id = $1 AND contact_id = $2 AND used_at IS NULL",
            )
            .bind(tenant_id)
            .bind(contact_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE contact_sessions SET revoked_at = NOW() \
                 WHERE tenant_id = $1 AND contact_id = $2 AND revoked_at IS NULL",
            )
            .bind(tenant_id)
            .bind(contact_id)
            .execute(&mut *tx)
            .await?;
        }

        // SPEC-15.76: edited fields stop following the sync source
        if let Some(sync_before) = sync_before {
            crate::modules::contact_sync::locks::lock_edited_fields(
                &mut tx,
                tenant_id,
                contact_id,
                &sync_before,
                ctx,
            )
            .await?;
        }

        let after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM contacts c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_optional(&mut *tx)
        .await?;

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "contacts",
            Some(contact_id),
            before,
            after,
        )
        .await?;
        tx.commit().await?;

        let contact = self.get_contact(tenant_id, contact_id).await?;
        // Email the setup link only after the grant transaction committed.
        if let Some(token) = setup_token {
            self.send_setup_email(&contact, &token).await;
        }
        Ok(contact)
    }

    /// Delete contact
    // SPEC-15.78: 404 unknown; delete and audit in one transaction
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn delete_contact(
        &self,
        tenant_id: TenantId,
        contact_id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        // Mutation + audit row in one transaction. DELETE: snapshot
        // before, old = before, after = None.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let before: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(c) FROM contacts c WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(contact_id)
        .fetch_optional(&mut *tx)
        .await?;

        if before.is_none() {
            return Err(AppError::NotFound("Contact".to_string()));
        }

        // Detach every saved card on the provider side BEFORE the
        // `DELETE FROM contacts` below, so `contact_payment_methods
        // .contact_id ON DELETE CASCADE` never removes a local row while the
        // card stays attached to the provider Customer. A detach failure
        // returns the error here, leaving the transaction unwound and the
        // contact (and its payment method rows) in place.
        // SPEC-15.79: detach failure or missing service aborts the delete
        match &self.payment_methods {
            Some(payment_methods) => {
                payment_methods
                    .detach_all_for_contact(&mut tx, tenant_id, contact_id)
                    .await?;
            }
            None => {
                let has_payment_methods: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM contact_payment_methods \
                      WHERE tenant_id = $1 AND contact_id = $2)",
                )
                .bind(tenant_id)
                .bind(contact_id)
                .fetch_one(&mut *tx)
                .await?;
                if has_payment_methods {
                    return Err(AppError::Configuration(
                        "This contact has a saved payment method, but the contact service was \
                         not configured to detach it on delete."
                            .to_string(),
                    ));
                }
            }
        }

        sqlx::query("DELETE FROM contacts WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(contact_id)
            .execute(&mut *tx)
            .await?;

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Delete,
            "contacts",
            Some(contact_id),
            before,
            None,
        )
        .await?;
        tx.commit().await?;

        Ok(())
    }

    // ========================================================================
    // SITES
    // ========================================================================

    /// Create a new site
    // SPEC-15.81: company must exist; defaults; audited
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn create_site(
        &self,
        tenant_id: TenantId,
        request: &CreateSiteRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Site> {
        self.get_company(tenant_id, request.company_id).await?;

        let site_id = Uuid::new_v4();
        let address = request.address.clone().unwrap_or_default();
        let timezone = request
            .timezone
            .clone()
            .unwrap_or_else(|| "UTC".to_string());

        // Mutation + audit row in one transaction so a rollback drops
        // both. CREATE: old = None, after captured by the new row id.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // If this is marked as primary, unmark other sites
        // SPEC-15.82: one primary site per company
        if request.is_primary {
            sqlx::query(
                "UPDATE sites SET is_primary = FALSE WHERE tenant_id = $1 AND company_id = $2",
            )
            .bind(tenant_id)
            .bind(request.company_id)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO sites (
                id, tenant_id, company_id, name,
                address_line1, address_line2, city, state, postal_code, country,
                phone, is_primary, timezone, notes, latitude, longitude
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
            )
            "#,
        )
        .bind(site_id)
        .bind(tenant_id)
        .bind(request.company_id)
        .bind(&request.name)
        .bind(&address.line1)
        .bind(&address.line2)
        .bind(&address.city)
        .bind(&address.state)
        .bind(&address.postal_code)
        .bind(&address.country)
        .bind(&request.phone)
        .bind(request.is_primary)
        .bind(&timezone)
        .bind(&request.notes)
        .bind(request.latitude)
        .bind(request.longitude)
        .execute(&mut *tx)
        .await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(s) FROM sites s WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(site_id)
                .fetch_optional(&mut *tx)
                .await?;

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Create,
            "sites",
            Some(site_id),
            None,
            after,
        )
        .await?;
        tx.commit().await?;

        self.get_site(tenant_id, site_id).await
    }

    /// Update a site. Audit F4: previously the route handler called
    /// `get_site` and silently returned the unchanged record.
    // SPEC-15.83: 404 unknown; partial update; audited
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn update_site(
        &self,
        tenant_id: TenantId,
        site_id: Uuid,
        request: &UpdateSiteRequest,
        ctx: &AuditCtx,
    ) -> AppResult<Site> {
        // Verify site exists; also gives us the current company_id for
        // the is_primary unmark below.
        let current = self.get_site(tenant_id, site_id).await?;

        // Mutation + audit row in one transaction: snapshot before and
        // after, write the audit entry on the same tx.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(s) FROM sites s WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(site_id)
                .fetch_optional(&mut *tx)
                .await?;

        // If this is being marked primary, demote the other sites under
        // the same company first (mirrors create_site).
        // SPEC-15.82: demote the other sites first
        if matches!(request.is_primary, Some(true)) {
            sqlx::query(
                "UPDATE sites SET is_primary = FALSE \
                 WHERE tenant_id = $1 AND company_id = $2 AND id <> $3",
            )
            .bind(tenant_id)
            .bind(current.company_id)
            .bind(site_id)
            .execute(&mut *tx)
            .await?;
        }

        // Build the dynamic UPDATE.
        let mut updates = vec!["updated_at = NOW()".to_string()];
        let mut param_idx = 3;

        if request.name.is_some() {
            updates.push(format!("name = ${param_idx}"));
            param_idx += 1;
        }
        if request.address.is_some() {
            updates.push(format!("address_line1 = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("address_line2 = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("city = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("state = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("postal_code = ${param_idx}"));
            param_idx += 1;
            updates.push(format!("country = ${param_idx}"));
            param_idx += 1;
        }
        if request.phone.is_some() {
            updates.push(format!("phone = ${param_idx}"));
            param_idx += 1;
        }
        if request.is_primary.is_some() {
            updates.push(format!("is_primary = ${param_idx}"));
            param_idx += 1;
        }
        if request.timezone.is_some() {
            updates.push(format!("timezone = ${param_idx}"));
            param_idx += 1;
        }
        if request.notes.is_some() {
            updates.push(format!("notes = ${param_idx}"));
            param_idx += 1;
        }
        if request.latitude.is_some() {
            updates.push(format!("latitude = ${param_idx}"));
            param_idx += 1;
        }
        if request.longitude.is_some() {
            updates.push(format!("longitude = ${param_idx}"));
            // param_idx += 1;
        }

        // No-op update (only `updated_at = NOW()`); just bump the row's
        // updated_at without rewriting columns.
        let query = format!(
            "UPDATE sites SET {} WHERE tenant_id = $1 AND id = $2",
            updates.join(", ")
        );

        let mut q = sqlx::query(&query).bind(tenant_id).bind(site_id);

        if let Some(ref name) = request.name {
            q = q.bind(name);
        }
        if let Some(ref addr) = request.address {
            q = q
                .bind(&addr.line1)
                .bind(&addr.line2)
                .bind(&addr.city)
                .bind(&addr.state)
                .bind(&addr.postal_code)
                .bind(&addr.country);
        }
        if let Some(ref phone) = request.phone {
            q = q.bind(phone.clone());
        }
        if let Some(is_primary) = request.is_primary {
            q = q.bind(is_primary);
        }
        if let Some(ref timezone) = request.timezone {
            q = q.bind(timezone);
        }
        if let Some(ref notes) = request.notes {
            q = q.bind(notes);
        }
        if let Some(latitude) = request.latitude {
            q = q.bind(latitude);
        }
        if let Some(longitude) = request.longitude {
            q = q.bind(longitude);
        }

        q.execute(&mut *tx).await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(s) FROM sites s WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(site_id)
                .fetch_optional(&mut *tx)
                .await?;

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "sites",
            Some(site_id),
            before,
            after,
        )
        .await?;
        tx.commit().await?;

        self.get_site(tenant_id, site_id).await
    }

    /// Get site by ID
    // SPEC-15.84: 404 outside the tenant
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_site(&self, tenant_id: TenantId, site_id: Uuid) -> AppResult<Site> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row = sqlx::query_as::<_, SiteRow>(
            r#"
            SELECT id, tenant_id, company_id, name,
                   address_line1, address_line2, city, state, postal_code, country,
                   phone, is_primary, timezone, notes, latitude, longitude,
                   created_at, updated_at
            FROM sites
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(site_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Site".to_string()))?;

        Ok(row.into())
    }

    /// Get sites for a company
    // SPEC-15.85: primary first, then name
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_company_sites(
        &self,
        tenant_id: TenantId,
        company_id: Uuid,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<Site>, u64)> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sites WHERE tenant_id = $1 AND company_id = $2",
        )
        .bind(tenant_id)
        .bind(company_id)
        .fetch_one(&mut *tx)
        .await?;

        let rows = sqlx::query_as::<_, SiteRow>(
            r#"
            SELECT id, tenant_id, company_id, name,
                   address_line1, address_line2, city, state, postal_code, country,
                   phone, is_primary, timezone, notes, latitude, longitude,
                   created_at, updated_at
            FROM sites
            WHERE tenant_id = $1 AND company_id = $2
            ORDER BY is_primary DESC, name
            LIMIT $3 OFFSET $4
            "#,
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(pagination.limit() as i64)
        .bind(pagination.offset() as i64)
        .fetch_all(&mut *tx)
        .await?;

        Ok((rows.into_iter().map(Into::into).collect(), total as u64))
    }

    /// Delete site
    // SPEC-15.86: audited delete; unknown id must be 404
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn delete_site(
        &self,
        tenant_id: TenantId,
        site_id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        // Mutation + audit row in one transaction. DELETE: snapshot
        // before, old = before, after = None.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(s) FROM sites s WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(site_id)
                .fetch_optional(&mut *tx)
                .await?;

        // An id that names no row used to answer 200 and write a bogus
        // delete audit row. Refuse before the DELETE + audit runs.
        if before.is_none() {
            return Err(AppError::NotFound("Site".to_string()));
        }

        sqlx::query("DELETE FROM sites WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(site_id)
            .execute(&mut *tx)
            .await?;

        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Delete,
            "sites",
            Some(site_id),
            before,
            None,
        )
        .await?;
        tx.commit().await?;

        Ok(())
    }
}

// ============================================================================
// DATABASE ROW TYPES
// ============================================================================

/// Company-industry lookup row.
#[derive(sqlx::FromRow)]
struct CompanyIndustryRow {
    id: Uuid,
    name: String,
    is_active: bool,
}

impl From<CompanyIndustryRow> for CompanyIndustryResponse {
    fn from(r: CompanyIndustryRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            is_active: r.is_active,
        }
    }
}

#[derive(sqlx::FromRow)]
struct CompanyRow {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    parent_company_id: Option<Uuid>,
    company_type: String,
    status: String,
    industry: Option<String>,
    website: Option<String>,
    phone: Option<String>,
    fax: Option<String>,
    address_line1: Option<String>,
    address_line2: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    billing_address_line1: Option<String>,
    billing_address_line2: Option<String>,
    billing_city: Option<String>,
    billing_state: Option<String>,
    billing_postal_code: Option<String>,
    billing_country: Option<String>,
    tax_id: Option<String>,
    account_number: Option<String>,
    default_billing_contact_id: Option<Uuid>,
    default_technical_contact_id: Option<Uuid>,
    account_manager_id: Option<Uuid>,
    sla_id: Option<Uuid>,
    default_contract_id: Option<Uuid>,
    payment_terms: Option<String>,
    tax_exempt: bool,
    custom_fields: serde_json::Value,
    tags: Vec<String>,
    notes: Option<String>,
    logo_url: Option<String>,
    portal_enabled: bool,
    // Expose the assigned Portal ID + legacy slug so
    // the Portal Access card can render "Portal ID: X" + a copy-link
    // affordance without hitting a fresh grant mutation to see them.
    // Both are `Option` - they land only after a grant is issued.
    portal_id: Option<i64>,
    portal_slug: Option<String>,
    // Per-Company branding overrides. `serde_json::Value` on
    // the row so sqlx picks up whatever the JSONB column carries, then
    // deserialized into the typed `CompanyBranding` shape below. An
    // empty JSONB object (the migration default) deserializes cleanly
    // to `CompanyBranding::default()` via `serde(default)` on every
    // field.
    branding: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<CompanyRow> for Company {
    fn from(row: CompanyRow) -> Self {
        // An unparseable stored enum used to map to
        // the enum default with no trace, so corrupt data showed up as
        // a legitimate "prospect"/"active" value. A From impl cannot
        // propagate, so keep the default fallback and WARN with the
        // company id + stored value.
        let company_type = {
            let parsed = CompanyType::from_str(&row.company_type);
            if parsed.is_none() {
                tracing::warn!(
                    company_id = %row.id,
                    stored = %row.company_type,
                    "companies.company_type is not one of the known values; reading as default"
                );
            }
            parsed.unwrap_or_default()
        };
        let status = {
            let parsed = CompanyStatus::from_str(&row.status);
            if parsed.is_none() {
                tracing::warn!(
                    company_id = %row.id,
                    stored = %row.status,
                    "companies.status is not one of the known values; reading as default"
                );
            }
            parsed.unwrap_or_default()
        };
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            name: row.name,
            parent_company_id: row.parent_company_id,
            company_type,
            status,
            industry: row.industry,
            website: row.website,
            phone: row.phone,
            fax: row.fax,
            address: Address {
                line1: row.address_line1,
                line2: row.address_line2,
                city: row.city,
                state: row.state,
                postal_code: row.postal_code,
                country: row.country,
            },
            billing_address: Address {
                line1: row.billing_address_line1,
                line2: row.billing_address_line2,
                city: row.billing_city,
                state: row.billing_state,
                postal_code: row.billing_postal_code,
                country: row.billing_country,
            },
            tax_id: row.tax_id,
            account_number: row.account_number,
            default_billing_contact_id: row.default_billing_contact_id,
            default_technical_contact_id: row.default_technical_contact_id,
            account_manager_id: row.account_manager_id,
            sla_id: row.sla_id,
            default_contract_id: row.default_contract_id,
            payment_terms: row.payment_terms,
            tax_exempt: row.tax_exempt,
            custom_fields: row.custom_fields,
            tags: row.tags,
            notes: row.notes,
            logo_url: row.logo_url,
            portal_enabled: row.portal_enabled,
            portal_id: row.portal_id,
            portal_slug: row.portal_slug,
            // Branding column on a fresh Company row is `{}`
            // (migration default); older code paths that hand in a
            // legacy row without the column will fail sqlx-decode
            // before we get here, so unwrap_or_default matches the
            // "empty JSONB" case only.
            branding: {
                let raw = row.branding;
                match serde_json::from_value(raw.clone()) {
                    Ok(v) => v,
                    Err(e) => {
                        // A malformed stored branding
                        // object used to render as the empty default
                        // with no trace. Keep the fallback (a From impl
                        // cannot propagate), WARN with the company id
                        // and the decode error so a drift is findable.
                        tracing::warn!(
                            company_id = %row.id,
                            error = %e,
                            "companies.branding failed to decode as CompanyBranding; reading as default"
                        );
                        Default::default()
                    }
                }
            },
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// Rollup row returned by `enrich_companies`. The four count columns
/// are non-null because the subqueries always return a number (COUNT
/// over an empty set is 0).
#[derive(sqlx::FromRow)]
struct CompanyRollupRow {
    company_id: Uuid,
    account_manager_name: Option<String>,
    contact_count: i64,
    site_count: i64,
    open_ticket_count: i64,
}

#[derive(sqlx::FromRow)]
#[allow(dead_code)] // FromRow mirrors the contacts column set; not every column is exposed on Contact yet.
struct ContactRow {
    id: Uuid,
    tenant_id: Uuid,
    // Nullable; None for a freeform or company-less contact.
    company_id: Option<Uuid>,
    // Resolved via COALESCE(co.name, c.company_name) in
    // the read queries, so it carries the joined CRM name when company_id is
    // set and the stored freeform value otherwise.
    company_name: Option<String>,
    first_name: String,
    last_name: String,
    email: Option<String>,
    phone: Option<String>,
    mobile: Option<String>,
    fax: Option<String>,
    title: Option<String>,
    department: Option<String>,
    contact_type: String,
    is_portal_user: bool,
    portal_user_id: Option<Uuid>,
    preferred_contact_method: String,
    timezone: String,
    locale: String,
    custom_fields: serde_json::Value,
    tags: Vec<String>,
    notes: Option<String>,
    avatar_url: Option<String>,
    status: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<ContactRow> for Contact {
    fn from(row: ContactRow) -> Self {
        // Unparseable `contact_type` / `status` /
        // `preferred_contact_method` used to map to the enum default
        // with no trace. Keep the fallback (a From impl cannot
        // propagate), WARN with the contact id + stored value.
        let contact_type = {
            let parsed = ContactType::from_str(&row.contact_type);
            if parsed.is_none() {
                tracing::warn!(
                    contact_id = %row.id,
                    stored = %row.contact_type,
                    "contacts.contact_type is not one of the known values; reading as default"
                );
            }
            parsed.unwrap_or_default()
        };
        let status = {
            let parsed = ContactStatus::from_str(&row.status);
            if parsed.is_none() {
                tracing::warn!(
                    contact_id = %row.id,
                    stored = %row.status,
                    "contacts.status is not one of the known values; reading as default"
                );
            }
            parsed.unwrap_or_default()
        };
        let preferred_contact_method = match row.preferred_contact_method.as_str() {
            "email" => PreferredContactMethod::Email,
            "phone" => PreferredContactMethod::Phone,
            "mobile" => PreferredContactMethod::Mobile,
            other => {
                tracing::warn!(
                    contact_id = %row.id,
                    stored = %other,
                    "contacts.preferred_contact_method is not one of the known values; reading as Email"
                );
                PreferredContactMethod::Email
            }
        };
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            company_id: row.company_id,
            company_name: row.company_name,
            first_name: row.first_name,
            last_name: row.last_name,
            email: row.email,
            phone: row.phone,
            mobile: row.mobile,
            fax: row.fax,
            title: row.title,
            department: row.department,
            contact_type,
            is_portal_user: row.is_portal_user,
            portal_user_id: row.portal_user_id,
            preferred_contact_method,
            timezone: row.timezone,
            locale: row.locale,
            custom_fields: row.custom_fields,
            tags: row.tags,
            notes: row.notes,
            avatar_url: row.avatar_url,
            status,
            // Filled by `hydrate_contacts` in one batched query per
            // child table; a bare row conversion leaves them empty.
            phones: Vec::new(),
            companies: Vec::new(),
            imported_from: None,
            portal_role_names: Vec::new(),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ============================================================================
// Request -> child-row resolution
// ============================================================================

/// A phone entry resolved from a request, ready to write to `contact_phones`.
struct ResolvedPhone {
    phone_type: PhoneType,
    number: String,
    extension: Option<String>,
    is_primary: bool,
    sort_order: i32,
}

/// A company link resolved from a request, ready to write to
/// `contact_companies`.
struct ResolvedLink {
    company_id: Uuid,
    title: Option<String>,
    is_primary: bool,
}

/// Resolve an explicit `phones` list. The array order IS the sort order. A list
/// with no entry flagged primary promotes the first entry rather than erroring;
/// two flagged entries were already rejected as a 422 at the request layer.
///
/// `number` is `Option<String>` because it carries the shared `de_phone_opt`
/// normalization (a blank number deserializes to `None`); the request-layer
/// `required` rule rejects `None`, and this is the fail-loud backstop for a
/// caller that reaches the service without validating.
// SPEC-15.48: list order is sort order; first promoted if none primary
fn resolve_phone_list(entries: &[ContactPhoneInput]) -> AppResult<Vec<ResolvedPhone>> {
    let mut resolved = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let number = entry.number.clone().ok_or_else(|| {
            AppError::validation_field(
                format!("phones[{index}].number"),
                "a phone number is required",
            )
        })?;
        resolved.push(ResolvedPhone {
            phone_type: entry.phone_type,
            number,
            extension: entry.extension.clone(),
            is_primary: entry.is_primary,
            sort_order: index as i32,
        });
    }
    if !resolved.is_empty() && !resolved.iter().any(|p| p.is_primary) {
        resolved[0].is_primary = true;
    }
    Ok(resolved)
}

/// Materialize the child rows implied by the legacy scalar fields, so a
/// pre-mirror request still ends up with a populated `contact_phones`.
///
/// Only the `phone` scalar becomes the primary entry. That is deliberate: if a
/// contact carries a mobile but no `phone`, promoting the mobile would make the
/// mirror rule write that number back into `contacts.phone`, changing what an
/// unchanged request stores today. The migration backfill uses the same rule.
// SPEC-15.47: only phone becomes primary
fn phones_from_scalars(
    phone: Option<&str>,
    mobile: Option<&str>,
    fax: Option<&str>,
) -> Vec<ResolvedPhone> {
    let mut resolved = Vec::new();
    if let Some(number) = phone.filter(|s| !s.is_empty()) {
        resolved.push(ResolvedPhone {
            phone_type: PhoneType::Work,
            number: number.to_string(),
            extension: None,
            is_primary: true,
            sort_order: 0,
        });
    }
    if let Some(number) = mobile.filter(|s| !s.is_empty()) {
        resolved.push(ResolvedPhone {
            phone_type: PhoneType::Mobile,
            number: number.to_string(),
            extension: None,
            is_primary: false,
            sort_order: 1,
        });
    }
    if let Some(number) = fax.filter(|s| !s.is_empty()) {
        resolved.push(ResolvedPhone {
            phone_type: PhoneType::Fax,
            number: number.to_string(),
            extension: None,
            is_primary: false,
            sort_order: 2,
        });
    }
    resolved
}

/// Resolve an explicit `companies` list, preserving the caller's flags as-is.
/// Which link ends up primary when none is flagged is decided by
/// [`ContactService::write_contact_companies`], because it depends on which
/// links already existed. Duplicate ids and two primaries are 422s at the
/// request layer.
// SPEC-15.49: caller flags preserved for write_contact_companies
fn resolve_company_list(entries: &[ContactCompanyLinkInput]) -> Vec<ResolvedLink> {
    entries
        .iter()
        .map(|e| ResolvedLink {
            company_id: e.company_id,
            title: e.title.clone(),
            is_primary: e.is_primary,
        })
        .collect()
}

// ============================================================================
// The mirror and its child table cannot disagree
// ============================================================================

/// Give a `contacts.company_id` written outside the CRUD path its matching
/// primary `contact_companies` row.
///
/// The mirror design made `company_id` a MIRROR of the primary link and
/// [`ContactService::recompute_contact_mirrors`] re-derives it from
/// `contact_companies` on every edit, so a contact holding a `company_id` with
/// no link loses that company on the first edit of any field, silently. Three
/// writers outside this module insert `contacts.company_id` on its own (email
/// intake, tenant portal-admin provisioning, the dev seeder), and migration 108
/// backfilled the link table once, so every such row written since is in that
/// state. This is the one write that repairs it, and the one those writers
/// call, so a fourth cannot get it wrong in a fourth way.
///
/// Idempotent and information-preserving: it fires only when the contact has a
/// `company_id` and NO links at all, so it can never contradict an authoritative
/// list written by [`ContactService::write_contact_companies`] (including the
/// empty list that legitimately unlinks a contact). `title` is copied from the
/// contact the way migration 108's backfill copied it.
// SPEC-15.80: repairs a mirror with no link row
pub(crate) async fn ensure_primary_company_link(
    conn: &mut sqlx::PgConnection,
    tenant_id: Uuid,
    contact_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO contact_companies
            (tenant_id, contact_id, company_id, title, is_primary, sort_order)
        SELECT c.tenant_id, c.id, c.company_id, c.title, TRUE, 0
        FROM contacts c
        WHERE c.tenant_id = $1
          AND c.id = $2
          AND c.company_id IS NOT NULL
          AND NOT EXISTS (
              SELECT 1 FROM contact_companies l WHERE l.contact_id = c.id
          )
        ON CONFLICT (contact_id, company_id) DO NOTHING
        "#,
    )
    .bind(tenant_id)
    .bind(contact_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct ContactPhoneRow {
    id: Uuid,
    contact_id: Uuid,
    phone_type: String,
    number: String,
    extension: Option<String>,
    is_primary: bool,
    sort_order: i32,
}

#[derive(sqlx::FromRow)]
struct ContactCompanyLinkRow {
    contact_id: Uuid,
    company_id: Uuid,
    company_name: Option<String>,
    title: Option<String>,
    is_primary: bool,
}

#[derive(sqlx::FromRow)]
struct SiteRow {
    id: Uuid,
    tenant_id: Uuid,
    company_id: Uuid,
    name: String,
    address_line1: Option<String>,
    address_line2: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    phone: Option<String>,
    is_primary: bool,
    timezone: String,
    notes: Option<String>,
    latitude: Option<rust_decimal::Decimal>,
    longitude: Option<rust_decimal::Decimal>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<SiteRow> for Site {
    fn from(row: SiteRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            company_id: row.company_id,
            name: row.name,
            address: Address {
                line1: row.address_line1,
                line2: row.address_line2,
                city: row.city,
                state: row.state,
                postal_code: row.postal_code,
                country: row.country,
            },
            phone: row.phone,
            is_primary: row.is_primary,
            timezone: row.timezone,
            notes: row.notes,
            // SPEC-15.84: coordinates returned as numbers
            //
            // The old `.parse().unwrap_or(0.0)`
            // turned an unparseable coordinate into (0, 0), a real
            // point in the Gulf of Guinea. The source is a stored
            // Decimal, so an unparseable value is a type-system
            // violation (Decimal::to_string is total); WARN with the
            // site id and the raw text, keep the 0.0 fallback until
            // the response type carries Option<Decimal> directly.
            latitude: row.latitude.map(|d| {
                let raw = d.to_string();
                raw.parse().unwrap_or_else(|e| {
                    tracing::warn!(site_id = %row.id, raw = %raw, error = %e, "sites.latitude did not parse as f64; using 0.0");
                    0.0
                })
            }),
            longitude: row.longitude.map(|d| {
                let raw = d.to_string();
                raw.parse().unwrap_or_else(|e| {
                    tracing::warn!(site_id = %row.id, raw = %raw, error = %e, "sites.longitude did not parse as f64; using 0.0");
                    0.0
                })
            }),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use validator::Validate;

    // These live in the server crate, not `mokosh-types`, because `cargo test
    // --lib` (the pre-push and check.yml gate) only builds the root package's
    // lib target. The `mokosh-types` test target does not compile today, which
    // is tracked separately; mirroring the mirror-column rules here means they are
    // actually enforced on every run.

    fn contact_req(body: serde_json::Value) -> CreateContactRequest {
        // Email is required on create, so the helper mints a
        // unique fixture when the caller does not supply one.
        let mut full = serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "email": format!("{}@example.com", uuid::Uuid::new_v4()),
        });
        if let serde_json::Value::Object(extra) = body {
            for (k, v) in extra {
                full[k] = v;
            }
        }
        serde_json::from_value(full).expect("contact request deserializes")
    }

    #[test]
    fn phone_type_round_trips_through_serde_and_the_db_strings() {
        for (variant, wire) in [
            (PhoneType::Mobile, "mobile"),
            (PhoneType::Work, "work"),
            (PhoneType::Home, "home"),
            (PhoneType::Fax, "fax"),
            (PhoneType::Other, "other"),
        ] {
            let json = serde_json::to_string(&variant).expect("serializes");
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<PhoneType>(&json).expect("deserializes"),
                variant
            );
            // Same strings back the `contact_phones.phone_type` CHECK.
            assert_eq!(variant.as_str(), wire);
            assert_eq!(PhoneType::from_str(wire), Some(variant));
        }
        assert_eq!(PhoneType::from_str("pager"), None);
        assert_eq!(PhoneType::default(), PhoneType::Other);
    }

    #[test]
    fn phone_list_uses_array_order_and_promotes_the_first_entry() {
        let req = contact_req(serde_json::json!({
            "phones": [
                { "phone_type": "work", "number": "+1 (415) 555-1234" },
                { "phone_type": "mobile", "number": "+14155559999" },
            ],
        }));
        assert!(req.validate().is_ok());
        let resolved =
            resolve_phone_list(req.phones.as_deref().expect("phones")).expect("resolves");
        assert_eq!(resolved.len(), 2);
        // de_phone_opt normalization reaches the child row, not just the scalar.
        assert_eq!(resolved[0].number, "+14155551234");
        assert!(resolved[0].is_primary, "first entry is promoted");
        assert_eq!(resolved[0].sort_order, 0);
        assert!(!resolved[1].is_primary);
        assert_eq!(resolved[1].sort_order, 1);
    }

    #[test]
    fn explicit_primary_phone_is_respected() {
        let req = contact_req(serde_json::json!({
            "phones": [
                { "phone_type": "work", "number": "+14155551234" },
                { "phone_type": "mobile", "number": "+14155559999", "is_primary": true },
            ],
        }));
        let resolved =
            resolve_phone_list(req.phones.as_deref().expect("phones")).expect("resolves");
        assert!(!resolved[0].is_primary);
        assert!(resolved[1].is_primary);
    }

    #[test]
    fn two_primary_entries_are_rejected_before_the_service() {
        let phones = contact_req(serde_json::json!({
            "phones": [
                { "phone_type": "work", "number": "+14155551234", "is_primary": true },
                { "phone_type": "home", "number": "+14155555678", "is_primary": true },
            ],
        }));
        assert!(phones.validate().is_err());

        let companies = contact_req(serde_json::json!({
            "companies": [
                { "company_id": "11111111-1111-1111-1111-111111111111", "is_primary": true },
                { "company_id": "22222222-2222-2222-2222-222222222222", "is_primary": true },
            ],
        }));
        assert!(companies.validate().is_err());
    }

    #[test]
    fn invalid_phone_entry_is_a_422_naming_the_entry() {
        let req = contact_req(serde_json::json!({
            "phones": [
                { "phone_type": "work", "number": "+14155551234" },
                { "phone_type": "home", "number": "not-a-phone" },
            ],
        }));
        let err: AppError = req.validate().expect_err("invalid entry rejected").into();
        assert_eq!(err.status_code(), 422);
        let AppError::Validation { ref errors, .. } = err else {
            panic!("expected a validation error, got {err:?}");
        };
        assert!(
            errors.iter().any(|f| f.field == "phones[1].number"),
            "the 422 must name the failing entry, got {errors:?}"
        );
    }

    #[test]
    fn a_phone_entry_with_no_number_fails_loud_in_the_service_too() {
        // The request layer rejects this first; the service must not silently
        // substitute an empty number if it is ever reached directly.
        let entries: Vec<ContactPhoneInput> =
            serde_json::from_value(serde_json::json!([{ "phone_type": "work", "number": null }]))
                .expect("entries deserialize");
        let err = resolve_phone_list(&entries)
            .err()
            .expect("a missing number is an error");
        assert_eq!(err.status_code(), 422);
    }

    #[test]
    fn companies_list_with_a_freeform_name_is_rejected() {
        let req = contact_req(serde_json::json!({
            "company_name": "Acme Plumbing",
            "companies": [{ "company_id": "11111111-1111-1111-1111-111111111111" }],
        }));
        assert!(req.validate().is_err());
    }

    #[test]
    fn duplicate_company_links_are_rejected_before_the_unique_constraint() {
        let req = contact_req(serde_json::json!({
            "companies": [
                { "company_id": "11111111-1111-1111-1111-111111111111" },
                { "company_id": "11111111-1111-1111-1111-111111111111" },
            ],
        }));
        assert!(req.validate().is_err());
    }

    #[test]
    fn company_list_resolution_preserves_the_callers_flags() {
        // Which link becomes primary when none is flagged depends on which
        // links already exist, so `write_contact_companies` decides it; the
        // resolver must not pre-empt that (integration coverage:
        // `a_list_with_no_primary_promotes_the_first_entry` and
        // `removing_links_repromotes_and_recomputes`).
        let req = contact_req(serde_json::json!({
            "companies": [
                { "company_id": "11111111-1111-1111-1111-111111111111" },
                { "company_id": "22222222-2222-2222-2222-222222222222", "is_primary": true },
            ],
        }));
        let resolved = resolve_company_list(req.companies.as_deref().expect("companies"));
        assert!(!resolved[0].is_primary);
        assert!(resolved[1].is_primary);

        let unflagged = contact_req(serde_json::json!({
            "companies": [{ "company_id": "11111111-1111-1111-1111-111111111111" }],
        }));
        let resolved = resolve_company_list(unflagged.companies.as_deref().expect("companies"));
        assert!(!resolved[0].is_primary);
    }

    #[test]
    fn scalars_materialize_child_rows_without_changing_the_mirror() {
        // Only `phone` is primary: promoting a lone mobile would make the
        // mirror rule write it back into `contacts.phone`, which a pre-mirror
        // request never did.
        let resolved = phones_from_scalars(Some("+14155551234"), Some("+14155559999"), None);
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].phone_type, PhoneType::Work);
        assert!(resolved[0].is_primary);
        assert_eq!(resolved[1].phone_type, PhoneType::Mobile);
        assert!(!resolved[1].is_primary);

        let mobile_only = phones_from_scalars(None, Some("+14155559999"), None);
        assert_eq!(mobile_only.len(), 1);
        assert!(
            !mobile_only[0].is_primary,
            "a mobile-only contact keeps contacts.phone NULL"
        );

        assert!(phones_from_scalars(None, None, None).is_empty());
    }
}

/// No fifth writer can put a mirror column on a `contacts` row and
/// leave the child table it mirrors empty.
#[cfg(test)]
mod mirror_writers {
    /// Every `INSERT INTO contacts` in `src/` that names a mirror column writes
    /// the child rows that column is derived from.
    ///
    /// `contacts.company_id` / `phone` / `mobile` / `fax` are maintained mirrors
    /// of `contact_companies` and `contact_phones`, and every contact
    /// update re-derives them from those tables. A writer that sets a mirror
    /// alone therefore does not write a slightly incomplete row: it writes a row
    /// whose company or phone number disappears on the first edit of any field,
    /// with no error and nothing in the audit log saying a link was removed.
    ///
    /// Three writers outside `modules/contacts` had it that way for the whole
    /// life of the mirror, which is what this scan exists to stop happening a
    /// fourth time. The rule cannot be a type: these are raw `sqlx::query`
    /// statements the compiler has no opinion about, so the source is what gets
    /// read - the way `repo_hygiene` and `billing::routes::finance_gate` do,
    /// under `cargo test --lib`, with no script, recipe or CI step to add.
    ///
    /// Scoped to INSERTs. An UPDATE that writes a mirror column has the same
    /// problem and a different shape (a partial `COALESCE` update rather than a
    /// whole row), and `ContactPortalService::update_self` is in that state
    /// today.
    #[test]
    fn every_contacts_insert_writes_the_child_rows_its_mirrors_derive_from() {
        // Assembled so the needle is not its own hit. Prose in this file still
        // names the statement, so a backticked mention is skipped below.
        let needle = format!("INSERT INTO {}", "contacts");
        // The company link and the phone list have one writer each. Either name
        // in the window counts: `write_contact_companies` is the CRUD path's
        // authoritative rewrite, `ensure_primary_company_link` is the one write
        // every other path uses.
        const COMPANY_WRITERS: &[&str] =
            &["write_contact_companies", "ensure_primary_company_link"];
        const PHONE_WRITERS: &[&str] = &["write_contact_phones"];
        // Enough to cover the statement, its binds and the child write that
        // follows it. Every current site fits in well under half of this.
        const WINDOW: usize = 3000;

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
                    // A backticked mention is prose (this module's own doc
                    // comment and assertion message), never a statement, and
                    // counting one would soften the tripwire below.
                    if text[..offset].ends_with('`') {
                        continue;
                    }
                    seen += 1;
                    let rest = &text[offset..];
                    let window = &rest[..rest.len().min(WINDOW)];
                    // The column list: everything up to the VALUES / SELECT that
                    // feeds it. A statement with no column list names no column
                    // this scan can clear, so it lands on every rule at once.
                    let columns = window
                        .find("VALUES")
                        .into_iter()
                        .chain(window.find("SELECT"))
                        .min()
                        .map(|end| &window[..end])
                        .unwrap_or(window);
                    let where_ =
                        format!("{}: {}", path.display(), &columns[..columns.len().min(60)]);
                    if columns.contains("company_id")
                        && !COMPANY_WRITERS.iter().any(|w| window.contains(w))
                    {
                        offenders.push(format!("{where_} sets company_id with no link write"));
                    }
                    if (columns.contains("phone")
                        || columns.contains("mobile")
                        || columns.contains("fax"))
                        && !PHONE_WRITERS.iter().any(|w| window.contains(w))
                    {
                        offenders.push(format!("{where_} sets a phone mirror with no phone write"));
                    }
                }
            }
        }

        assert!(
            seen >= 3,
            "the scan found only {seen} `INSERT INTO contacts` statements, so it \
             has stopped matching this repository's shape and is no longer \
             proving anything"
        );
        assert!(
            offenders.is_empty(),
            "these writers set a mirror column without the child rows it is \
             derived from, so the value disappears on the contact's first edit: \
             {offenders:#?}. Call `ensure_primary_company_link` (or \
             `write_contact_companies` / `write_contact_phones`) in the same \
             transaction as the INSERT."
        );
    }
}

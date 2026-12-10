//! Quotes service (PMS-672).
//!
//! Every method takes `tenant_id` explicitly and opens its transaction
//! with [`Database::begin_with_tenant`], so RLS scopes the statements.
//! This repo has no middleware-level tenant scoping (see
//! `docs/dev-docs/codebase-state.md` cross-cutting issue #8), so the
//! discipline is deliberate rather than incidental.

use chrono::{NaiveDate, Utc};
use rust_decimal::Decimal;
use uuid::Uuid;

use crate::db::Database;
use crate::modules::audit::{audit_write, AuditAction, AuditCtx};
use crate::modules::auth::TenantId;
use crate::modules::notifications::NotificationsService;
use crate::utils::error::{AppError, AppResult};
use crate::utils::pagination::PaginationParams;

use super::models::*;

/// Quote operations: the sales document, its line items, and the
/// server-side totals derived from them.
#[derive(Clone)]
pub struct QuotesService {
    db: Database,
    /// Dispatcher used both to mail the client their sign-off link and to
    /// fan out the staff-side notification when the client decides.
    /// Optional for the same reason the other services treat their
    /// dispatcher as optional: `None` for the plain `new()` constructor
    /// so non-production callers and unit tests stay compilable, and the
    /// sender surfaces that unavailability through
    /// `resolve_quote_email_option` rather than silently skipping.
    notifications: Option<NotificationsService>,
    /// Base origin of the client portal, used to build the sign-off link
    /// in the outbound mail.
    portal_origin: String,
}

impl QuotesService {
    pub fn new(db: Database) -> Self {
        Self {
            db,
            notifications: None,
            portal_origin: String::new(),
        }
    }

    /// Full constructor used by `create_api_router`: adds the notifications
    /// dispatcher (used both for the client sign-off mail via `quote.sent`
    /// per PMS-1378, and for the staff-side decision notification) and the
    /// portal origin those links are built from.
    pub fn with_delivery(
        db: Database,
        notifications: NotificationsService,
        portal_origin: String,
    ) -> Self {
        Self {
            db,
            notifications: Some(notifications),
            portal_origin,
        }
    }

    // SPEC-13.1363
    /// Allocate the next gapless, per-tenant quote number inside the
    /// caller's transaction.
    ///
    /// Atomically bumps `quote_sequences.last_number`; the row lock
    /// serialises concurrent creates so numbers stay dense and unique,
    /// and living in the caller's `tx` means a rollback restores the
    /// sequence too. Mirrors `BillingService::next_invoice_number`.
    async fn next_quote_number(
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
    ) -> AppResult<String> {
        let seq_row: Option<(i32, Option<String>)> = sqlx::query_as(
            r#"
            UPDATE quote_sequences
            SET last_number = last_number + 1
            WHERE tenant_id = $1
            RETURNING last_number, prefix
            "#,
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (next_number, prefix) = match seq_row {
            Some(v) => v,
            None => {
                // First quote for this tenant: seed the sequence row.
                sqlx::query("INSERT INTO quote_sequences (tenant_id, last_number) VALUES ($1, 1)")
                    .bind(tenant_id)
                    .execute(&mut *tx)
                    .await?;
                (1, Some("QUO-".to_string()))
            }
        };
        Ok(format!(
            "{}{:06}",
            prefix.unwrap_or_else(|| "QUO-".to_string()),
            next_number
        ))
    }

    // SPEC-13.1361
    /// Validate that `company_id` names a company in the caller's tenant.
    ///
    /// The FK on `quotes.company_id` alone is not enough: foreign-key
    /// checks bypass RLS, so a caller passing another tenant's company id
    /// would otherwise get a row that silently links across tenants.
    /// Same guard, same reason, as
    /// `BillingService::assert_payment_term_in_tenant` (PMS-333).
    async fn assert_company_in_tenant(
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        company_id: Uuid,
    ) -> AppResult<()> {
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM companies WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(company_id)
                .fetch_optional(&mut *tx)
                .await?;
        exists
            .map(|_| ())
            .ok_or_else(|| AppError::BadRequest(format!("Unknown company {company_id}")))
    }

    /// Resolve company ids to display names so responses never carry a
    /// bare UUID. Mirrors `BillingService::company_name_map`.
    async fn company_name_map(
        &self,
        tenant_id: TenantId,
        ids: &[Uuid],
    ) -> AppResult<std::collections::HashMap<Uuid, String>> {
        if ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM companies WHERE tenant_id = $1 AND id = ANY($2)")
                .bind(tenant_id)
                .bind(ids)
                .fetch_all(&mut *tx)
                .await?;
        Ok(rows.into_iter().collect())
    }

    // SPEC-13.1358
    async fn enrich_quotes(
        &self,
        tenant_id: TenantId,
        quotes: &mut [QuoteResponse],
    ) -> AppResult<()> {
        let ids: Vec<Uuid> = quotes.iter().map(|q| q.company_id).collect();
        let names = self.company_name_map(tenant_id, &ids).await?;
        for q in quotes.iter_mut() {
            q.company_name = names.get(&q.company_id).cloned();
        }
        Ok(())
    }

    // SPEC-13.1366
    /// Recompute `subtotal` / `total` from the quote's line rows and
    /// write them back.
    ///
    /// The single place totals are derived. Every mutating path funnels
    /// through here rather than trusting a caller-supplied figure, so a
    /// quote's stored total always equals the sum of its lines plus tax.
    /// PMS-1038: settle which rate a quote derives its tax from. A given
    /// amount (`amount_given`) clears the rate so `recompute_totals` keeps
    /// the amount; a named rate is validated in the tenant and set; with
    /// neither, `default_when_unset` (create) takes the tenant's default and
    /// an update leaves the quote as it is.
    async fn settle_tax_rate(
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        quote_id: Uuid,
        requested_rate: Option<Uuid>,
        amount_given: bool,
        default_when_unset: bool,
    ) -> AppResult<()> {
        use crate::modules::billing::BillingService;
        let rate: Option<(Uuid, Decimal)> = if amount_given {
            None
        } else if let Some(id) = requested_rate {
            Some(BillingService::assert_tax_rate_in_tenant(tx, tenant_id, id).await?)
        } else if default_when_unset {
            BillingService::default_tax_rate(tx, tenant_id).await?
        } else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE quotes SET tax_rate_id = $3, tax_rate = $4 WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(quote_id)
        .bind(rate.map(|(id, _)| id))
        .bind(rate.map(|(_, pct)| pct))
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    // SPEC-13.1365, SPEC-13.1366
    async fn recompute_totals(
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        quote_id: Uuid,
    ) -> AppResult<()> {
        // COALESCE so a quote with no lines settles at 0 rather than NULL.
        let subtotal: Decimal = sqlx::query_scalar(
            "SELECT COALESCE(SUM(total), 0) FROM quote_lines WHERE quote_id = $1",
        )
        .bind(quote_id)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            r#"
            UPDATE quotes
            SET subtotal   = $3,
                -- PMS-1038: a quote with a rate re-derives its tax on every
                -- line change; one with none keeps the amount it was given.
                tax_amount = CASE
                    WHEN tax_rate IS NOT NULL THEN ROUND(
                        (SELECT COALESCE(SUM(total) FILTER (WHERE is_taxable), 0)
                         FROM quote_lines WHERE quote_id = $2) * tax_rate / 100, 2)
                    ELSE tax_amount END
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(quote_id)
        .bind(subtotal)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE quotes SET total = subtotal + tax_amount WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(quote_id)
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    /// Load a quote's status, or 404. Used by the mutating paths to
    /// enforce the freeze rules before doing any work.
    ///
    /// PMS-1661 F4: `SELECT ... FOR UPDATE` on the quote row, because
    /// every caller is a mutation path (update_quote, send_quote,
    /// decide_quote, add_line, update_line, delete_line) and the read
    /// drives a status-transition check. Without the lock, two
    /// concurrent send_quote calls could both see `draft` and both
    /// mail the client, and two concurrent accept/decline calls could
    /// both pass the single-decision guard. `convert_quote` and
    /// `apply_decision` already lock the row; this closes the gap for
    /// the rest.
    async fn status_of(
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        quote_id: Uuid,
    ) -> AppResult<QuoteStatus> {
        let raw: Option<String> = sqlx::query_scalar(
            "SELECT status FROM quotes WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(quote_id)
        .fetch_optional(&mut *tx)
        .await?;
        let raw = raw.ok_or_else(|| AppError::NotFound("Quote".to_string()))?;
        // PMS-1661 F2: an unknown stored status used to map to Draft
        // silently, and Draft is editable + settable, so a corrupt
        // status read as editable (SPEC-13.17 wants a loud error).
        // `status_of` is reached before every content check, so a fail
        // here propagates cleanly up the flow.
        QuoteStatus::from_str(&raw).ok_or_else(|| {
            tracing::warn!(
                quote_id = %quote_id,
                stored = %raw,
                "quotes.status is not one of the known values; refusing the operation"
            );
            AppError::Internal(format!(
                "quote {quote_id} has an unknown stored status {raw}"
            ))
        })
    }

    // SPEC-13.1368
    /// Reject a content mutation when the quote is past the point where
    /// its figures may change.
    fn assert_content_editable(status: QuoteStatus) -> AppResult<()> {
        if !status.allows_content_edit() {
            return Err(AppError::Conflict(format!(
                "Quote in status '{}' cannot be edited",
                status.as_str()
            )));
        }
        Ok(())
    }

    // SPEC-13.1353, SPEC-13.1352
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn list_quotes(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        filter: &QuoteFilter,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<QuoteResponse>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i64;

        // Parallel WHERE clauses so the data and count queries each get
        // correctly numbered placeholders: data has $1 tenant + $2 limit +
        // $3 offset so filters start at $4; count has $1 tenant only so
        // filters start at $2. Mirrors `list_invoices`.
        let mut data_conds = vec!["tenant_id = $1".to_string()];
        let mut count_conds = vec!["tenant_id = $1".to_string()];
        let mut data_idx = 4;
        let mut count_idx = 2;
        if filter.company_id.is_some() {
            data_conds.push(format!("company_id = ${data_idx}"));
            count_conds.push(format!("company_id = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.status.is_some() {
            data_conds.push(format!("status = ${data_idx}"));
            count_conds.push(format!("status = ${count_idx}"));
            data_idx += 1;
            count_idx += 1;
        }
        if filter.q.is_some() {
            data_conds.push(format!(
                "(title ILIKE ${data_idx} OR quote_number ILIKE ${data_idx})"
            ));
            count_conds.push(format!(
                "(title ILIKE ${count_idx} OR quote_number ILIKE ${count_idx})"
            ));
        }

        let data_where = data_conds.join(" AND ");
        let count_where = count_conds.join(" AND ");
        // Bare column: `order_by` appends the direction itself.
        let order_by = pagination.order_by("created_at", mokosh_types::sort::QUOTES)?;
        let query = format!(
            r#"
            SELECT {QUOTE_COLUMNS}
            FROM quotes
            WHERE {data_where}
            ORDER BY {order_by}
            LIMIT $2 OFFSET $3
            "#
        );
        let count_query = format!("SELECT COUNT(*) FROM quotes WHERE {count_where}");

        let mut q = sqlx::query_as::<_, QuoteRow>(&query)
            .bind(tenant_id)
            .bind(limit)
            .bind(offset);
        let mut cq = sqlx::query_scalar::<_, i64>(&count_query).bind(tenant_id);
        if let Some(cid) = filter.company_id {
            q = q.bind(cid);
            cq = cq.bind(cid);
        }
        if let Some(ref status) = filter.status {
            q = q.bind(status);
            cq = cq.bind(status);
        }
        if let Some(ref s) = filter.q {
            // Escape SQL-LIKE wildcards so a user typing `%` or `_` matches
            // the literal character. Postgres ILIKE defaults its escape
            // character to `\` when `ESCAPE` is omitted, so prefix each
            // wildcard with a single backslash; the backslash itself is
            // doubled first so a user-typed `\` does not vanish.
            let escaped = s
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let pattern = format!("%{escaped}%");
            q = q.bind(pattern.clone());
            cq = cq.bind(pattern);
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows = q.fetch_all(&mut *tx).await?;
        let total = cq.fetch_one(&mut *tx).await?;
        drop(tx);
        let mut resp: Vec<QuoteResponse> = rows
            .into_iter()
            .map(|r| r.into_response(today))
            .collect::<AppResult<_>>()?;
        self.enrich_quotes(tenant_id, &mut resp).await?;
        Ok((resp, total as u64))
    }

    // SPEC-13.1355, SPEC-13.1357, SPEC-13.1352
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    /// `today` is the caller's day (PMS-1027, `CallerContext::today`), the
    /// date read-time expiry compares `valid_until` against.
    pub async fn get_quote(
        &self,
        tenant_id: TenantId,
        quote_id: Uuid,
        today: NaiveDate,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let row = sqlx::query_as::<_, QuoteRow>(&format!(
            "SELECT {QUOTE_COLUMNS} FROM quotes WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(tenant_id)
        .bind(quote_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Quote".to_string()))?;

        let line_rows = sqlx::query_as::<_, QuoteLineRow>(
            r#"
            SELECT id, line_type, description, quantity, unit_price, total, sort_order,
                   is_taxable
            FROM quote_lines
            WHERE quote_id = $1
            ORDER BY sort_order, created_at
            "#,
        )
        .bind(quote_id)
        .fetch_all(&mut *tx)
        .await?;
        drop(tx);

        let mut resp = row.into_response(today)?;
        resp.lines = Some(
            line_rows
                .into_iter()
                .map(QuoteLineResponse::try_from)
                .collect::<AppResult<Vec<_>>>()?,
        );
        self.enrich_quotes(tenant_id, std::slice::from_mut(&mut resp))
            .await?;
        Ok(resp)
    }

    /// Create a quote and its lines in one transaction.
    ///
    /// Allocates the human-readable quote number from the per-tenant
    /// sequence, then derives `subtotal` from the supplied lines and
    /// `total` as `subtotal + tax_amount`. The request carries no total
    /// field at all, so there is nothing to ignore.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn create_quote(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        requested_by_id: Uuid,
        request: &CreateQuoteRequest,
        ctx: &AuditCtx,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // SPEC-13.1361
        Self::assert_company_in_tenant(&mut tx, tenant_id, request.company_id).await?;
        // PMS-1000: a draft quote carries its recipient from the moment it
        // exists, the way an invoice does. An explicit contact is checked
        // against this company rather than merely against the tenant, because
        // "a contact somewhere in this tenant" is not a person this customer
        // would expect to receive their quote; naming none inherits the
        // company's billing contact.
        // SPEC-13.1362
        let billing_contact_id = crate::modules::contacts::billing_contact::resolve(
            &mut tx,
            tenant_id,
            request.company_id,
            request.billing_contact_id,
        )
        .await?;

        // SPEC-13.1363
        let quote_number = Self::next_quote_number(&mut tx, tenant_id).await?;

        let subtotal: Decimal = request
            .lines
            .iter()
            .map(|l| l.quantity * l.unit_price)
            .sum();
        let tax = request.tax_amount.unwrap_or(Decimal::ZERO);
        let total = subtotal + tax;

        // SPEC-13.1364, SPEC-13.1365
        let quote_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO quotes (
                id, tenant_id, quote_number, company_id, billing_contact_id,
                title, summary, description, status, valid_until,
                subtotal, tax_amount, total, currency, requested_by_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'draft', $9, $10, $11, $12, $13, $14)
            "#,
        )
        .bind(quote_id)
        .bind(tenant_id)
        .bind(&quote_number)
        .bind(request.company_id)
        .bind(billing_contact_id)
        .bind(&request.title)
        .bind(&request.summary)
        .bind(&request.description)
        .bind(request.valid_until)
        .bind(subtotal)
        .bind(tax)
        .bind(total)
        .bind(request.currency.as_deref().unwrap_or("USD"))
        .bind(requested_by_id)
        .execute(&mut *tx)
        .await?;

        for line in &request.lines {
            Self::insert_line(&mut tx, quote_id, line).await?;
        }
        // PMS-1038: a given amount is kept with no rate; else the named rate,
        // else the tenant's default, and the tax is derived from it.
        Self::settle_tax_rate(
            &mut tx,
            tenant_id,
            quote_id,
            request.tax_rate_id,
            request.tax_amount.is_some(),
            true,
        )
        .await?;
        Self::recompute_totals(&mut tx, tenant_id, quote_id).await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Create,
            "quotes",
            Some(quote_id),
            None,
            after,
        )
        .await?;

        tx.commit().await?;
        self.get_quote(tenant_id, quote_id, today).await
    }

    async fn insert_line(
        tx: &mut sqlx::PgConnection,
        quote_id: Uuid,
        line: &QuoteLineRequest,
    ) -> AppResult<Uuid> {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO quote_lines (
                id, quote_id, line_type, description, quantity, unit_price, total, sort_order,
                is_taxable
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(id)
        .bind(quote_id)
        .bind(line.line_type.as_str())
        .bind(&line.description)
        .bind(line.quantity)
        .bind(line.unit_price)
        .bind(line.quantity * line.unit_price)
        .bind(line.sort_order)
        .bind(line.is_taxable)
        .execute(&mut *tx)
        .await?;
        Ok(id)
    }

    // SPEC-13.1372
    /// Update header fields, and optionally replace the whole line set.
    ///
    /// Rejects any write to a frozen quote, and any CONTENT change once
    /// the quote has left `draft` / `rejected`; a status-only transition
    /// is still allowed so the internal workflow can advance.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn update_quote(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        request: &UpdateQuoteRequest,
        ctx: &AuditCtx,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let current = Self::status_of(&mut tx, tenant_id, quote_id).await?;

        // SPEC-13.1367
        if current.is_frozen() {
            return Err(AppError::Conflict(format!(
                "Quote in status '{}' cannot be edited",
                current.as_str()
            )));
        }

        // SPEC-13.1368
        let changes_content = request.billing_contact_id.is_some()
            || request.title.is_some()
            || request.summary.is_some()
            || request.description.is_some()
            || request.valid_until.is_some()
            || request.currency.is_some()
            || request.tax_amount.is_some()
            || request.tax_rate_id.is_some()
            || request.lines.is_some();
        if changes_content {
            Self::assert_content_editable(current)?;
        }

        if let Some(next) = request.status {
            // SPEC-13.1369
            if !next.is_staff_settable() {
                return Err(AppError::Conflict(format!(
                    "Status '{}' is not settable here; it is written by the send, portal, or convert route",
                    next.as_str()
                )));
            }
            // PMS-1624: one authority at a time. A quote under a staff
            // approval chain is approved by that chain, so "Mark approved"
            // is refused while a decision is outstanding; otherwise the two
            // race and whichever landed second would be silently ignored.
            //
            // Only `approved`. A manual `rejected` is the same answer a veto
            // gives, so it creates no conflicting claim, and refusing it
            // would strand a quote whose named approver has gone on leave.
            // SPEC-13.1370
            if next == QuoteStatus::Approved
                && super::approval_sync::has_pending_staff_approval(
                    &mut tx,
                    tenant_id.get(),
                    quote_id,
                )
                .await?
            {
                return Err(AppError::Conflict(
                    "This quote is waiting on an approval; approve it from the approvals queue, \
                     or cancel the approval to decide it here"
                        .to_string(),
                ));
            }
        }

        // PMS-1000: the same rule the create path applies. Validating against
        // the tenant alone let a quote be addressed to a contact of some other
        // customer, which is a disclosure rather than a typo.
        // SPEC-13.1371
        if let Some(contact_id) = request.billing_contact_id {
            let company_id: Uuid = sqlx::query_scalar(
                "SELECT company_id FROM quotes WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(quote_id)
            .fetch_one(&mut *tx)
            .await?;
            crate::modules::contacts::billing_contact::assert_for_company(
                &mut tx, tenant_id, company_id, contact_id,
            )
            .await?;
        }

        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;

        // COALESCE keeps every omitted field at its current value, so the
        // handler does not have to read-modify-write the whole row.
        sqlx::query(
            r#"
            UPDATE quotes
            SET billing_contact_id = COALESCE($3, billing_contact_id),
                title              = COALESCE($4, title),
                summary            = COALESCE($5, summary),
                description        = COALESCE($6, description),
                valid_until        = COALESCE($7, valid_until),
                currency           = COALESCE($8, currency),
                tax_amount         = COALESCE($9, tax_amount),
                status             = COALESCE($10, status)
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(quote_id)
        .bind(request.billing_contact_id)
        .bind(&request.title)
        .bind(&request.summary)
        .bind(&request.description)
        .bind(request.valid_until)
        .bind(request.currency.as_deref())
        .bind(request.tax_amount)
        .bind(request.status.map(|s| s.as_str()))
        .execute(&mut *tx)
        .await?;

        // Replace the line set wholesale when supplied, then recompute so
        // the header totals match the new lines.
        if let Some(lines) = &request.lines {
            sqlx::query("DELETE FROM quote_lines WHERE quote_id = $1")
                .bind(quote_id)
                .execute(&mut *tx)
                .await?;
            for line in lines {
                Self::insert_line(&mut tx, quote_id, line).await?;
            }
        }
        // PMS-1038: a given amount clears the rate; a named rate sets it.
        Self::settle_tax_rate(
            &mut tx,
            tenant_id,
            quote_id,
            request.tax_rate_id,
            request.tax_amount.is_some(),
            false,
        )
        .await?;
        // Always recompute: `tax_amount` alone changes `total` even when
        // the lines are untouched.
        Self::recompute_totals(&mut tx, tenant_id, quote_id).await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "quotes",
            Some(quote_id),
            before,
            after,
        )
        .await?;

        tx.commit().await?;
        self.get_quote(tenant_id, quote_id, today).await
    }

    // SPEC-13.1373
    /// Cancel a quote.
    ///
    /// Modelled as a `cancelled` transition rather than a row delete: a
    /// quote that was sent to a customer is a commercial record, and the
    /// approvals rows referencing it (`target='quote'`) would be orphaned
    /// by a hard delete. `quotes` has no `deleted_at`, so the lifecycle
    /// status is the soft-delete.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn cancel_quote(
        &self,
        tenant_id: TenantId,
        quote_id: Uuid,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let current = Self::status_of(&mut tx, tenant_id, quote_id).await?;
        // SPEC-13.1367
        if current.is_frozen() {
            return Err(AppError::Conflict(format!(
                "Quote in status '{}' cannot be cancelled",
                current.as_str()
            )));
        }

        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;

        sqlx::query("UPDATE quotes SET status = 'cancelled' WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(quote_id)
            .execute(&mut *tx)
            .await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Delete,
            "quotes",
            Some(quote_id),
            before,
            after,
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    // ========================================================================
    // PMS-673: issue to the client, and the client's sign-off.
    // ========================================================================

    // SPEC-13.1382
    /// Send an approved quote to the client.
    ///
    /// Allowed only from `approved`: internal sign-off is the gate, and it
    /// runs on the existing polymorphic approvals surface
    /// (`/quotes/{id}/approvals`), which this method deliberately does not
    /// touch. Moves the quote to `sent`, stamps `sent_at`, and records how
    /// it was delivered (PMS-1462).
    ///
    /// PMS-1462: send takes a delivery choice.
    ///
    /// `email` (the omitted default) resolves the recipient and refuses with
    /// a 409 when the company has no billing contact or the contact has no
    /// address. The mail is sent INSIDE the transaction, before commit, so
    /// a relay refusal rolls the transition back and the quote stays
    /// `approved` rather than becoming a `sent` nobody received. A failure
    /// is recorded as a `quote.send_failed` audit row in a NEW transaction
    /// after this one rolls back.
    ///
    /// `postal` / `other` attest to a delivery already performed: no
    /// recipient resolution, no mail, no `emailed_to`. `other` requires a
    /// non-blank note.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn send_quote(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        delivery: Option<crate::modules::billing::models::DeliveryRequest>,
        ctx: &AuditCtx,
    ) -> AppResult<QuoteResponse> {
        use crate::modules::billing::models::DeliveryMethod;
        // Resolve the delivery choice; omitted means email.
        // SPEC-13.1377
        let (method, note) = match &delivery {
            Some(d) => {
                let note = d
                    .note
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                (d.method, note)
            }
            None => (DeliveryMethod::Email, None),
        };
        if method == DeliveryMethod::Other && note.is_none() {
            return Err(AppError::validation_field(
                "delivery.note",
                "a note describing the delivery is required when `method` is `other`",
            ));
        }

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let current = Self::status_of(&mut tx, tenant_id, quote_id).await?;
        // SPEC-13.1376
        if current != QuoteStatus::Approved {
            return Err(AppError::Conflict(format!(
                "Quote in status '{}' cannot be sent; it must be internally approved first",
                current.as_str()
            )));
        }

        let (company_id, requested): (Uuid, Option<Uuid>) = sqlx::query_as(
            "SELECT company_id, billing_contact_id FROM quotes \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(quote_id)
        .fetch_one(&mut *tx)
        .await?;

        // PMS-1462: for `email`, resolve the recipient AND require an
        // address, the shape `resolve_invoice_recipient` has had since
        // PMS-992. The pre-PMS-1462 path left `email`-less contacts
        // reaching `sent` with nobody mailed, which is the gap the new
        // sentence shape closes.
        // SPEC-13.1378
        let recipient_id = if method == DeliveryMethod::Email {
            let Some(recipient_id) = crate::modules::contacts::billing_contact::resolve(
                &mut tx, tenant_id, company_id, requested,
            )
            .await?
            else {
                let company: String = sqlx::query_scalar(
                    "SELECT name FROM companies WHERE tenant_id = $1 AND id = $2",
                )
                .bind(tenant_id)
                .bind(company_id)
                .fetch_one(&mut *tx)
                .await?;
                return Err(AppError::Conflict(format!(
                    "This quote has nobody to send to: {company} has no billing contact. \
                     Set one on the company, or name a billing contact on the quote, then send it."
                )));
            };
            // Ensure the resolved contact has an email address.
            let email: Option<Option<String>> =
                sqlx::query_scalar("SELECT email FROM contacts WHERE tenant_id = $1 AND id = $2")
                    .bind(tenant_id)
                    .bind(recipient_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            match email {
                Some(Some(e)) if !e.trim().is_empty() => Some((recipient_id, e.trim().to_string())),
                _ => {
                    let company: String = sqlx::query_scalar(
                        "SELECT name FROM companies WHERE tenant_id = $1 AND id = $2",
                    )
                    .bind(tenant_id)
                    .bind(company_id)
                    .fetch_one(&mut *tx)
                    .await?;
                    return Err(AppError::Conflict(format!(
                        "This quote has nobody to send to: {company}'s billing contact has no \
                         email address. Add one, choose another billing contact, or choose \
                         postal mail or other delivery."
                    )));
                }
            }
        } else {
            None
        };

        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;

        // The resolved recipient is persisted. If `postal` / `other`,
        // billing_contact_id stays whatever it was.
        // SPEC-13.1379
        if let Some((contact_id, _)) = &recipient_id {
            sqlx::query(
                "UPDATE quotes SET status = 'sent', sent_at = NOW(), billing_contact_id = $3, \
                 delivery_method = $4, delivery_note = NULL, \
                 delivered_by_id = COALESCE(delivered_by_id, $5) \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(quote_id)
            .bind(contact_id)
            .bind(method.as_str())
            .bind(ctx.user_id)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "UPDATE quotes SET status = 'sent', sent_at = NOW(), \
                 delivery_method = $3, delivery_note = $4, \
                 delivered_by_id = COALESCE(delivered_by_id, $5) \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(quote_id)
            .bind(method.as_str())
            .bind(note.as_deref())
            .bind(ctx.user_id)
            .execute(&mut *tx)
            .await?;
        }

        // PMS-1462: on `email`, send BEFORE commit so a relay refusal rolls
        // the transition back.
        let quote_for_mail = if method == DeliveryMethod::Email {
            // Read the quote with the write visible to this transaction.
            Some(Self::load_quote_in_tx(&mut tx, tenant_id, quote_id, today).await?)
        } else {
            None
        };
        // SPEC-13.1380, SPEC-13.1381
        if let (Some((_, address)), Some(quote)) = (&recipient_id, &quote_for_mail) {
            if let Err(mail_err) = self.mail_quote_to_client(tenant_id, quote, address).await {
                let number = quote.quote_number.clone().unwrap_or_default();
                let addr = address.clone();
                let err_s = mail_err.to_string();
                drop(tx);
                tracing::warn!(
                    quote_id = %quote_id,
                    quote_number = %number,
                    address = %addr,
                    error = %err_s,
                    "quote email: send refused, quote stays approved"
                );
                if let Err(audit_err) = self
                    .record_quote_send_failed(tenant_id, quote_id, &number, &addr, &err_s, ctx)
                    .await
                {
                    tracing::error!(
                        quote_id = %quote_id,
                        error = %audit_err,
                        "could not persist quote.send_failed audit row"
                    );
                }
                return Err(mail_err);
            }
            // Record the delivery address and timestamp, the shape invoices
            // have had since PMS-992.
            sqlx::query(
                "UPDATE quotes SET emailed_at = NOW(), emailed_to = $3 \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(quote_id)
            .bind(address.as_str())
            .execute(&mut *tx)
            .await?;
        }

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "quotes",
            Some(quote_id),
            before.clone(),
            after.clone(),
        )
        .await?;
        // PMS-1462: a named event beside the whole-row diff, so an operator
        // can filter the history by "the delivery happened" without
        // diffing two JSON blobs.
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "quotes",
            Some(quote_id),
            None,
            Some(serde_json::json!({
                "event": "quote.sent",
                "method": method.as_str(),
                "note": note,
                "emailed_to": recipient_id.as_ref().map(|(_, e)| e.clone()),
            })),
        )
        .await?;
        tx.commit().await?;

        self.get_quote(tenant_id, quote_id, today).await
    }

    /// PMS-1462: load the quote inside the open transaction, so the writes
    /// above are visible to the renderer / mailer.
    async fn load_quote_in_tx(
        tx: &mut crate::db::TenantTransaction<'_>,
        tenant_id: TenantId,
        quote_id: Uuid,
        today: NaiveDate,
    ) -> AppResult<QuoteResponse> {
        let row = sqlx::query_as::<_, QuoteRow>(&format!(
            "SELECT {QUOTE_COLUMNS} FROM quotes WHERE tenant_id = $1 AND id = $2"
        ))
        .bind(tenant_id)
        .bind(quote_id)
        .fetch_one(&mut **tx)
        .await?;
        row.into_response(today)
    }

    // SPEC-13.1383
    /// PMS-1462: `GET /quotes/{id}/delivery-options`. Mirrors
    /// `BillingService::invoice_delivery_options`.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id, quote_id = %quote_id))]
    pub async fn quote_delivery_options(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
    ) -> AppResult<crate::modules::billing::models::DeliveryOptionsResponse> {
        use crate::modules::billing::models::{DeliveryOptionResponse, DeliveryOptionsResponse};
        let quote = self.get_quote(tenant_id, quote_id, today).await?;
        if quote.status != QuoteStatus::Approved {
            let reason = format!(
                "Quote in status '{}' cannot be sent; it must be internally approved first",
                quote.status.as_str()
            );
            return Ok(DeliveryOptionsResponse {
                methods: vec![
                    DeliveryOptionResponse {
                        method: "email".to_string(),
                        available: false,
                        recipient: None,
                        reason: Some(reason.clone()),
                    },
                    DeliveryOptionResponse {
                        method: "postal".to_string(),
                        available: false,
                        recipient: None,
                        reason: Some(reason.clone()),
                    },
                    DeliveryOptionResponse {
                        method: "other".to_string(),
                        available: false,
                        recipient: None,
                        reason: Some(reason),
                    },
                ],
            });
        }
        let email_option = self.resolve_quote_email_option(tenant_id, &quote).await?;
        Ok(DeliveryOptionsResponse {
            methods: vec![
                email_option,
                DeliveryOptionResponse {
                    method: "postal".to_string(),
                    available: true,
                    recipient: None,
                    reason: None,
                },
                DeliveryOptionResponse {
                    method: "other".to_string(),
                    available: true,
                    recipient: None,
                    reason: None,
                },
            ],
        })
    }

    // SPEC-13.1383
    async fn resolve_quote_email_option(
        &self,
        tenant_id: TenantId,
        quote: &QuoteResponse,
    ) -> AppResult<crate::modules::billing::models::DeliveryOptionResponse> {
        use crate::modules::billing::models::DeliveryOptionResponse;
        // PMS-1378: the dispatcher is the gate now; without it the service
        // cannot route quote mail at all.
        if self.notifications.is_none() {
            return Ok(DeliveryOptionResponse {
                method: "email".to_string(),
                available: false,
                recipient: None,
                reason: Some("Email is not configured on this server".to_string()),
            });
        }
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let company_contact: Option<Uuid> = sqlx::query_scalar(
            "SELECT default_billing_contact_id FROM companies \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(quote.company_id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        let Some(contact_id) = quote.billing_contact_id.or(company_contact) else {
            return Ok(DeliveryOptionResponse {
                method: "email".to_string(),
                available: false,
                recipient: None,
                reason: Some("No billing contact is set".to_string()),
            });
        };
        let email: Option<Option<String>> =
            sqlx::query_scalar("SELECT email FROM contacts WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(contact_id)
                .fetch_optional(&mut *tx)
                .await?;
        match email {
            None => Ok(DeliveryOptionResponse {
                method: "email".to_string(),
                available: false,
                recipient: None,
                reason: Some("Billing contact no longer exists".to_string()),
            }),
            Some(e) => match e {
                Some(addr) if !addr.trim().is_empty() => Ok(DeliveryOptionResponse {
                    method: "email".to_string(),
                    available: true,
                    recipient: Some(addr.trim().to_string()),
                    reason: None,
                }),
                _ => Ok(DeliveryOptionResponse {
                    method: "email".to_string(),
                    available: false,
                    recipient: None,
                    reason: Some("Billing contact is missing email address".to_string()),
                }),
            },
        }
    }

    // SPEC-13.1381
    /// PMS-1462: record a failed quote email attempt in a NEW transaction,
    /// so the audit row survives the rollback of the one that just rolled
    /// the send back.
    async fn record_quote_send_failed(
        &self,
        tenant_id: TenantId,
        quote_id: Uuid,
        quote_number: &str,
        address: &str,
        reason: &str,
        ctx: &AuditCtx,
    ) -> AppResult<()> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "quotes",
            Some(quote_id),
            None,
            Some(serde_json::json!({
                "event": "quote.send_failed",
                "quote_number": quote_number,
                "method": "email",
                "address": address,
                "reason": reason,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // SPEC-13.1380, SPEC-13.1381
    /// PMS-1462: no longer swallowed, no longer best-effort. Returns the
    /// mail error so the caller can roll the transition back and record a
    /// `quote.send_failed` audit row. The surrounding transaction stays
    /// open until the caller returns here.
    ///
    /// PMS-1378: routes through `NotificationsService::dispatch` with the
    /// `quote.sent` event type so the SPA preview button at
    /// `POST /notifications/preview` renders what the recipient will
    /// actually read, rather than taking the previous direct
    /// `mailer.send_quote_ready` path that bypassed the dispatcher.
    async fn mail_quote_to_client(
        &self,
        tenant_id: TenantId,
        quote: &QuoteResponse,
        email: &str,
    ) -> AppResult<()> {
        let Some(notifications) = self.notifications.as_ref() else {
            return Err(AppError::external_service(
                "mail",
                "this service cannot send email, so the quote cannot be emailed; choose postal mail or other delivery",
            ));
        };

        // MAPPS-779: the company's portal handle names the link's login.
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let portal_id: Option<i64> = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT portal_id FROM companies WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(quote.company_id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        drop(tx);

        let Some(link) = crate::modules::contact_portal::links::portal_login_link(
            &self.portal_origin,
            portal_id,
            Some(&format!("/quotes/{}", quote.id)),
        ) else {
            // Not sent rather than sent without a link: a quote email asks
            // the customer to accept or decline, and one with nowhere to do
            // it is a mail the customer can only answer by replying to it.
            return Err(AppError::external_service(
                "mail",
                "no portal origin is configured, so the quote cannot be emailed; choose postal mail or other delivery",
            ));
        };
        let number = quote.quote_number.as_deref().unwrap_or("(unnumbered)");
        let valid_until = quote.valid_until.map(|d| d.to_string()).unwrap_or_default();

        // PMS-761: the client is being asked to approve spend, so the message
        // says who is asking. Not sending anonymously is still the rule, but
        // now the caller gets the failure instead of a swallowed log line.
        let org = crate::modules::tenants::OrgIdentity::load(&self.db, tenant_id)
            .await
            .map_err(|e| {
                AppError::external_service(
                    "mail",
                    format!(
                        "the organisation's identity could not be read, so the quote was not sent: {e}"
                    ),
                )
            })?;
        let contact_line = org.contact_line("Questions about this quote?", None);

        let context = serde_json::json!({
            "recipient_email": email,
            "salutation": crate::utils::email::salutation(""),
            "quote_number": number,
            "title": quote.title,
            "total": quote.total.to_string(),
            "valid_until": valid_until,
            "portal_link": link,
            "sender_org_name": org.name(),
            "sender_contact_line": contact_line,
        });

        notifications
            .dispatch(tenant_id, "quote.sent", &context)
            .await
            .map(|_| ())
            .map_err(|e| {
                AppError::external_service(
                    "mail",
                    format!(
                        "Could not email the quote to {email}: {e}. The quote has not been sent."
                    ),
                )
            })
    }

    // SPEC-13.1354, SPEC-13.1352
    /// List the quotes a portal contact's company may see.
    ///
    /// Scoped by BOTH the contact's tenant and their company, and further
    /// restricted to the statuses that have actually been issued. A
    /// `draft`, `submitted`, `approved`, or `rejected` quote is internal
    /// working state and must never reach a customer; `cancelled` is
    /// withdrawn and equally not theirs to see.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn list_quotes_for_company(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        company_id: Uuid,
        pagination: &PaginationParams,
    ) -> AppResult<(Vec<QuoteResponse>, u64)> {
        let offset = pagination.offset() as i64;
        let limit = pagination.limit() as i64;
        let order_by = pagination.order_by("created_at", mokosh_types::sort::QUOTES)?;

        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let rows = sqlx::query_as::<_, QuoteRow>(&format!(
            r#"
            SELECT {QUOTE_COLUMNS}
            FROM quotes
            WHERE tenant_id = $1 AND company_id = $4 AND status = ANY($5)
            ORDER BY {order_by}
            LIMIT $2 OFFSET $3
            "#
        ))
        .bind(tenant_id)
        .bind(limit)
        .bind(offset)
        .bind(company_id)
        .bind(CLIENT_VISIBLE_STATUSES)
        .fetch_all(&mut *tx)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM quotes WHERE tenant_id = $1 AND company_id = $2 AND status = ANY($3)",
        )
        .bind(tenant_id)
        .bind(company_id)
        .bind(CLIENT_VISIBLE_STATUSES)
        .fetch_one(&mut *tx)
        .await?;
        drop(tx);

        let mut resp: Vec<QuoteResponse> = rows
            .into_iter()
            .map(|r| r.into_response(today))
            .collect::<AppResult<_>>()?;
        self.enrich_quotes(tenant_id, &mut resp).await?;
        Ok((resp, total as u64))
    }

    // SPEC-13.1356
    /// Fetch one quote for a portal contact.
    ///
    /// Returns 404 rather than 403 when the quote belongs to another
    /// company or has not been issued, so the portal never confirms the
    /// existence of a quote the caller may not see. Mirrors the portal
    /// invoice route's posture.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn get_quote_for_company(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        company_id: Uuid,
        quote_id: Uuid,
    ) -> AppResult<QuoteResponse> {
        let quote = self.get_quote(tenant_id, quote_id, today).await?;
        if quote.company_id != company_id || !quote.status.is_client_visible() {
            return Err(AppError::NotFound("Quote".to_string()));
        }
        Ok(quote)
    }

    // SPEC-13.1387
    /// Record the client's accept / decline decision.
    ///
    /// Valid only from `sent`: an already-decided quote 409s, so a
    /// double-click or a stale browser tab cannot flip a decision, and an
    /// expired quote cannot be accepted at all.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn decide_quote(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        decision: &ClientDecision,
        ctx: &AuditCtx,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // Company scope first, and as a 404: a contact must not be able to
        // learn that another company's quote exists by watching the error
        // change from 404 to 409.
        let row: Option<(Uuid, String, Option<NaiveDate>)> = sqlx::query_as(
            "SELECT company_id, status, valid_until FROM quotes WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(quote_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (row_company, raw_status, valid_until) =
            row.ok_or_else(|| AppError::NotFound("Quote".to_string()))?;
        // SPEC-13.1385
        // Fail loud on an unknown stored status; an editable Draft
        // default silently reached a decision path here.
        let stored = QuoteStatus::from_str(&raw_status).ok_or_else(|| {
            tracing::warn!(
                quote_id = %quote_id,
                stored = %raw_status,
                "quotes.status is not one of the known values on decide_quote"
            );
            AppError::Internal(format!(
                "quote {quote_id} has an unknown stored status {raw_status}"
            ))
        })?;
        if row_company != decision.company_id || !stored.is_client_visible() {
            return Err(AppError::NotFound("Quote".to_string()));
        }

        // Read-time expiry: a quote past `valid_until` is treated as
        // expired without a sweeper having to have run.
        // PMS-1027: `today` is the customer's day, not UTC's.
        // SPEC-13.1386
        let effective = effective_status(stored, valid_until, today);
        if effective != QuoteStatus::Sent {
            return Err(AppError::Conflict(format!(
                "Quote in status '{}' can no longer be decided",
                effective.as_str()
            )));
        }

        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;

        let next = if decision.accept {
            QuoteStatus::Accepted
        } else {
            QuoteStatus::Declined
        };
        sqlx::query(
            r#"
            UPDATE quotes
            SET status = $3, decided_at = NOW(),
                decided_by_contact_id = $4, decision_notes = $5
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(quote_id)
        .bind(next.as_str())
        .bind(decision.contact_id)
        .bind(decision.notes.as_deref())
        .execute(&mut *tx)
        .await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "quotes",
            Some(quote_id),
            before,
            after,
        )
        .await?;
        tx.commit().await?;

        let quote = self.get_quote(tenant_id, quote_id, today).await?;
        self.notify_owner_of_decision(tenant_id, &quote, next).await;
        Ok(quote)
    }

    // SPEC-13.1388
    /// Best-effort "your client decided" fanout to the quote's owner.
    /// Errors are logged, never surfaced: the decision is committed and
    /// must not be undone by a notification failure.
    async fn notify_owner_of_decision(
        &self,
        tenant_id: TenantId,
        quote: &QuoteResponse,
        outcome: QuoteStatus,
    ) {
        let Some(notifications) = self.notifications.as_ref() else {
            return;
        };
        let event_type = match outcome {
            QuoteStatus::Accepted => "quote.accepted",
            _ => "quote.declined",
        };
        let context = serde_json::json!({
            "quote_id": quote.id,
            "quote_number": quote.quote_number,
            "title": quote.title,
            "total": quote.total.to_string(),
            "company_id": quote.company_id,
            "company_name": quote.company_name,
            "decision_notes": quote.decision_notes,
            "recipient_user_id": quote.requested_by_id,
            // Per-entity deep-link metadata (migration 121).
            "entity_type": "quote",
            "entity_id": quote.id.to_string(),
        });
        if let Err(e) = notifications
            .dispatch(tenant_id, event_type, &context)
            .await
        {
            tracing::warn!(error = %e, quote_id = %quote.id, "quote decision notification failed");
        }
    }

    // ========================================================================
    // PMS-674: convert an accepted quote into a Project.
    // ========================================================================

    // SPEC-13.1389, SPEC-13.1391
    /// Turn an accepted quote into a Project, in one transaction.
    ///
    /// This is the "upon approval, it becomes a project" step: the quote
    /// supplies the client, the name, the scope, and the budget, and the
    /// request supplies only what a quote cannot know (who runs it, when,
    /// and how it bills).
    ///
    /// **Idempotent.** The quote row is taken with `SELECT ... FOR UPDATE`
    /// before anything is read off it, so a second concurrent request
    /// blocks until the first commits and then observes `converted` and
    /// returns the existing link instead of building a second project.
    /// The row lock, not the `UNIQUE (converted_project_id)` constraint,
    /// is what makes this safe: that constraint stops two quotes pointing
    /// at one project, which is a different failure. It remains as a
    /// backstop.
    ///
    /// **Atomic.** The project insert and the quote's transition to
    /// `converted` share one transaction, so a failure on either leaves
    /// the quote exactly as it was rather than marked converted with no
    /// project behind it.
    ///
    /// Returns the updated quote rather than the project: every other
    /// route in this module returns a `QuoteResponse`, and the response
    /// carries `converted_project_id`, so a caller that wants the project
    /// has the id to fetch it.
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn convert_quote(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        request: &ConvertQuoteRequest,
        ctx: &AuditCtx,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;

        // Serialise concurrent conversions of the same quote. Everything
        // below reads from this locked row.
        // SPEC-13.1390
        let row = sqlx::query_as::<_, QuoteForConversion>(
            r#"
            SELECT status, converted_project_id, company_id, title, description, total
            FROM quotes
            WHERE tenant_id = $1 AND id = $2
            FOR UPDATE
            "#,
        )
        .bind(tenant_id)
        .bind(quote_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("Quote".to_string()))?;
        // PMS-1661 F2: fail loud on an unknown stored status.
        let status = QuoteStatus::from_str(&row.status).ok_or_else(|| {
            tracing::warn!(
                quote_id = %quote_id,
                stored = %row.status,
                "quotes.status is not one of the known values on convert"
            );
            AppError::Internal(format!(
                "quote {quote_id} has an unknown stored status {}",
                row.status
            ))
        })?;

        // Already converted: return the existing link rather than 409ing.
        // A double-clicked Convert button is not an error, and the caller
        // gets the same `converted_project_id` either way.
        // SPEC-13.1390
        if status == QuoteStatus::Converted && row.converted_project_id.is_some() {
            drop(tx);
            return self.get_quote(tenant_id, quote_id, today).await;
        }

        if status != QuoteStatus::Accepted {
            return Err(AppError::Conflict(format!(
                "Quote in status '{}' cannot be converted; the client must accept it first",
                status.as_str()
            )));
        }

        let project_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO projects (
                id, tenant_id, name, description, company_id,
                project_type, project_type_id, status, project_manager_id,
                start_date, target_end_date, budget_hours, budget_amount,
                billing_method, is_billable
            ) VALUES (
                $1, $2, $3, $4, $5,
                'client',
                -- Same lookup resolution `create_project` does (PMS-322);
                -- NULL when the tenant has no matching type row.
                (SELECT id FROM project_types WHERE tenant_id = $2 AND name = 'client'),
                'planning', $6, $7, $8, $9, $10, $11, TRUE
            )
            "#,
        )
        .bind(project_id)
        .bind(tenant_id)
        .bind(&row.title)
        .bind(&row.description)
        .bind(row.company_id)
        .bind(request.project_manager_id)
        .bind(request.start_date)
        .bind(request.target_end_date)
        .bind(request.budget_hours)
        .bind(row.total)
        .bind(request.billing_method.as_deref().unwrap_or("fixed_price"))
        .execute(&mut *tx)
        .await?;

        let before: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;

        sqlx::query(
            r#"
            UPDATE quotes
            SET status = 'converted', converted_project_id = $3
            WHERE tenant_id = $1 AND id = $2
            "#,
        )
        .bind(tenant_id)
        .bind(quote_id)
        .bind(project_id)
        .execute(&mut *tx)
        .await?;

        let after: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT to_jsonb(t) FROM quotes t WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(quote_id)
                .fetch_optional(&mut *tx)
                .await?;

        // Two audit rows: the project came into existence, and the quote
        // changed state. Reading either entity's history alone should show
        // what happened to it.
        let project_after: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(t) FROM projects t WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Create,
            "projects",
            Some(project_id),
            None,
            project_after,
        )
        .await?;
        audit_write(
            &mut *tx,
            tenant_id,
            ctx,
            AuditAction::Update,
            "quotes",
            Some(quote_id),
            before,
            after,
        )
        .await?;

        tx.commit().await?;
        self.get_quote(tenant_id, quote_id, today).await
    }

    // SPEC-13.1374, SPEC-13.1368
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn add_line(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        line: &QuoteLineRequest,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let current = Self::status_of(&mut tx, tenant_id, quote_id).await?;
        Self::assert_content_editable(current)?;

        Self::insert_line(&mut tx, quote_id, line).await?;
        Self::recompute_totals(&mut tx, tenant_id, quote_id).await?;
        tx.commit().await?;
        self.get_quote(tenant_id, quote_id, today).await
    }

    // SPEC-13.1374, SPEC-13.1368, SPEC-13.1375
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn update_line(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        line_id: Uuid,
        line: &QuoteLineRequest,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let current = Self::status_of(&mut tx, tenant_id, quote_id).await?;
        Self::assert_content_editable(current)?;

        // Scoped by quote_id as well as line id: the parent lookup above
        // is what proves tenancy, so a line from another quote must not be
        // reachable through this path.
        //
        // PMS-1661 F1: `is_taxable` from the request used to be ignored
        // here, so `PUT /quotes/{id}/lines/{line_id}` could not change
        // taxability even though `add_line` and the bulk update can.
        // Writing it closes the gap and keeps the three write paths in
        // step; SPEC-13.1375 says the stored value drives tax derivation.
        let affected = sqlx::query(
            r#"
            UPDATE quote_lines
            SET line_type = $3, description = $4, quantity = $5,
                unit_price = $6, total = $5 * $6, sort_order = $7,
                is_taxable = $8
            WHERE id = $1 AND quote_id = $2
            "#,
        )
        .bind(line_id)
        .bind(quote_id)
        .bind(line.line_type.as_str())
        .bind(&line.description)
        .bind(line.quantity)
        .bind(line.unit_price)
        .bind(line.sort_order)
        .bind(line.is_taxable)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if affected == 0 {
            return Err(AppError::NotFound("Quote line".to_string()));
        }

        Self::recompute_totals(&mut tx, tenant_id, quote_id).await?;
        tx.commit().await?;
        self.get_quote(tenant_id, quote_id, today).await
    }

    // SPEC-13.1374, SPEC-13.1368
    #[tracing::instrument(skip_all, fields(tenant_id = %tenant_id))]
    pub async fn delete_line(
        &self,
        tenant_id: TenantId,
        today: NaiveDate,
        quote_id: Uuid,
        line_id: Uuid,
    ) -> AppResult<QuoteResponse> {
        let mut tx = self.db.begin_with_tenant(tenant_id).await?;
        let current = Self::status_of(&mut tx, tenant_id, quote_id).await?;
        Self::assert_content_editable(current)?;

        let affected = sqlx::query("DELETE FROM quote_lines WHERE id = $1 AND quote_id = $2")
            .bind(line_id)
            .bind(quote_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if affected == 0 {
            return Err(AppError::NotFound("Quote line".to_string()));
        }

        Self::recompute_totals(&mut tx, tenant_id, quote_id).await?;
        tx.commit().await?;
        self.get_quote(tenant_id, quote_id, today).await
    }
}

// SPEC-13.1354
/// Statuses a portal contact may see, as the bind for `status = ANY($n)`.
/// Kept in step with [`QuoteStatus::is_client_visible`]; the unit tests
/// assert the two agree so a new status cannot be added to one and
/// forgotten in the other.
const CLIENT_VISIBLE_STATUSES: &[&str] = &["sent", "accepted", "declined", "expired", "converted"];

// SPEC-13.1357
/// Derive the status a reader should see, applying expiry at read time.
///
/// A `sent` quote whose `valid_until` has passed reads as `expired`
/// without any sweeper having run. Doing it here rather than in a
/// scheduled job means there is no window in which an expired quote is
/// still acceptable, and no background machinery to operate; the cost is
/// that the stored status stays `sent` until something writes the row.
/// Only `sent` is reinterpreted: a quote already accepted or converted
/// does not expire retroactively just because its validity date passed.
fn effective_status(
    stored: QuoteStatus,
    valid_until: Option<NaiveDate>,
    today: NaiveDate,
) -> QuoteStatus {
    match (stored, valid_until) {
        (QuoteStatus::Sent, Some(until)) if until < today => QuoteStatus::Expired,
        _ => stored,
    }
}

/// Shared column list so the list and detail reads cannot drift apart.
const QUOTE_COLUMNS: &str = r#"id, tenant_id, quote_number, company_id, billing_contact_id,
       title, summary, description, status, valid_until,
       subtotal, tax_amount, total, currency, requested_by_id,
       sent_at, decided_at, decided_by_contact_id, decision_notes,
       converted_project_id, created_at, updated_at, tax_rate_id, tax_rate,
       delivery_method, delivery_note, delivered_by_id, emailed_to, emailed_at"#;

/// The fields `convert_quote` reads off the `FOR UPDATE`-locked quote
/// row. A named struct rather than a tuple so the field meanings survive
/// the trip to the INSERT below.
#[derive(sqlx::FromRow)]
struct QuoteForConversion {
    status: String,
    converted_project_id: Option<Uuid>,
    company_id: Uuid,
    title: String,
    description: Option<String>,
    total: Decimal,
}

#[derive(sqlx::FromRow)]
struct QuoteLineRow {
    id: Uuid,
    line_type: String,
    description: String,
    quantity: Decimal,
    unit_price: Decimal,
    total: Decimal,
    sort_order: Option<i32>,
    is_taxable: bool,
}

impl TryFrom<QuoteLineRow> for QuoteLineResponse {
    type Error = AppError;

    fn try_from(r: QuoteLineRow) -> AppResult<Self> {
        // An unknown stored line_type is corruption; surface it, never mask as Service.
        let line_type = QuoteLineType::from_str(&r.line_type).ok_or_else(|| {
            tracing::warn!(
                line_id = %r.id,
                stored = %r.line_type,
                "quote_lines.line_type is not one of the known values; refusing the read"
            );
            AppError::Internal(format!(
                "quote line {} has an unknown stored line_type {}",
                r.id, r.line_type
            ))
        })?;
        Ok(Self {
            id: r.id,
            line_type,
            description: r.description,
            quantity: r.quantity,
            unit_price: r.unit_price,
            total: r.total,
            sort_order: r.sort_order.unwrap_or(0),
            is_taxable: r.is_taxable,
        })
    }
}

#[derive(sqlx::FromRow)]
struct QuoteRow {
    id: Uuid,
    tenant_id: Uuid,
    quote_number: Option<String>,
    company_id: Uuid,
    billing_contact_id: Option<Uuid>,
    title: String,
    summary: Option<String>,
    description: Option<String>,
    status: String,
    valid_until: Option<chrono::NaiveDate>,
    subtotal: Decimal,
    tax_amount: Decimal,
    tax_rate_id: Option<Uuid>,
    tax_rate: Option<Decimal>,
    total: Decimal,
    currency: Option<String>,
    requested_by_id: Option<Uuid>,
    sent_at: Option<chrono::DateTime<Utc>>,
    decided_at: Option<chrono::DateTime<Utc>>,
    decided_by_contact_id: Option<Uuid>,
    decision_notes: Option<String>,
    converted_project_id: Option<Uuid>,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
    /// PMS-1462: delivery record. NULL on sent rows the backfill could
    /// not place.
    delivery_method: Option<String>,
    delivery_note: Option<String>,
    delivered_by_id: Option<Uuid>,
    emailed_to: Option<String>,
    emailed_at: Option<chrono::DateTime<Utc>>,
}

impl QuoteRow {
    /// `today` is the caller's day (PMS-1027): read-time expiry has to compare
    /// `valid_until` with the day it is where the reader is, so this is not a
    /// `From` impl, which could only ask the UTC clock.
    fn into_response(self, today: NaiveDate) -> AppResult<QuoteResponse> {
        let r = self;
        let stored = QuoteStatus::from_str(&r.status).ok_or_else(|| {
            tracing::warn!(
                quote_id = %r.id,
                stored = %r.status,
                "quotes.status is not one of the known values on row-to-response; refusing the read"
            );
            AppError::Internal(format!(
                "quote {} has an unknown stored status {}",
                r.id, r.status
            ))
        })?;
        Ok(QuoteResponse {
            id: r.id,
            tenant_id: r.tenant_id,
            quote_number: r.quote_number,
            company_id: r.company_id,
            company_name: None,
            billing_contact_id: r.billing_contact_id,
            title: r.title,
            summary: r.summary,
            description: r.description,
            // Read-time expiry (PMS-673): a `sent` quote past its
            // `valid_until` reports as `expired` even though the stored
            // column still says `sent`. See `effective_status`.
            // SPEC-13.1357
            // SPEC-13.1357
            status: effective_status(stored, r.valid_until, today),
            valid_until: r.valid_until,
            subtotal: r.subtotal,
            tax_amount: r.tax_amount,
            tax_rate_id: r.tax_rate_id,
            tax_rate: r.tax_rate,
            total: r.total,
            currency: r.currency,
            requested_by_id: r.requested_by_id,
            sent_at: r.sent_at,
            decided_at: r.decided_at,
            decided_by_contact_id: r.decided_by_contact_id,
            decision_notes: r.decision_notes,
            converted_project_id: r.converted_project_id,
            created_at: r.created_at,
            updated_at: r.updated_at,
            lines: None,
            delivery_method: r.delivery_method,
            delivery_note: r.delivery_note,
            delivered_by_id: r.delivered_by_id,
            delivered_by_name: None,
            emailed_to: r.emailed_to,
            emailed_at: r.emailed_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every status, so the set-membership tests below cannot silently
    /// miss a variant added later.
    const ALL_STATUSES: [QuoteStatus; 10] = [
        QuoteStatus::Draft,
        QuoteStatus::Submitted,
        QuoteStatus::Approved,
        QuoteStatus::Rejected,
        QuoteStatus::Sent,
        QuoteStatus::Accepted,
        QuoteStatus::Declined,
        QuoteStatus::Expired,
        QuoteStatus::Converted,
        QuoteStatus::Cancelled,
    ];

    /// PMS-1573: which route accepts each status, exhaustively.
    ///
    /// PMS-1624 added a second writer for the internal three that is not a
    /// route: a decision on a staff-addressed approval moves `submitted` /
    /// `approved` / `rejected` through `quotes::approval_sync`. This table
    /// stays about what `PUT /quotes/{id}` accepts, which is what
    /// `is_staff_settable` answers and what the agreement test below pins,
    /// so `StaffUpdate` means "this route takes it" and not "only this
    /// route writes it".
    ///
    /// The ticket behind this reported that a quote can never reach
    /// `approved`, on the evidence that no statement in `src/` writes the
    /// literal string. None does: `update_quote` writes
    /// `status = COALESCE($10, status)` from the request, gated by
    /// [`QuoteStatus::is_staff_settable`], and the SPA calls it from "Submit
    /// for Approval" and "Mark approved". `suites::quotes` already drives
    /// draft to submitted to approved to rejected over HTTP.
    ///
    /// So the gap was never a missing writer, it was that nothing said where
    /// the writers are. This match is that statement, and it is exhaustive by
    /// construction: a status added later does not compile until somebody
    /// records who can put a quote into it. That is the question the ticket
    /// asked, answered once instead of by grep.
    #[derive(Debug, PartialEq, Eq)]
    enum Writer {
        /// `PUT /quotes/{id}`, filtered by `is_staff_settable`.
        StaffUpdate,
        /// The PMS-673 send route.
        SendRoute,
        /// The client, through the portal.
        Portal,
        /// Derived from `valid_until`; nothing writes it on request.
        Derived,
        /// The PMS-674 conversion.
        ConvertRoute,
    }

    fn writer_of(status: QuoteStatus) -> Writer {
        match status {
            QuoteStatus::Draft
            | QuoteStatus::Submitted
            | QuoteStatus::Approved
            | QuoteStatus::Rejected
            | QuoteStatus::Cancelled => Writer::StaffUpdate,
            QuoteStatus::Sent => Writer::SendRoute,
            QuoteStatus::Accepted | QuoteStatus::Declined => Writer::Portal,
            QuoteStatus::Expired => Writer::Derived,
            QuoteStatus::Converted => Writer::ConvertRoute,
        }
    }

    /// `is_staff_settable` and the table above cannot disagree about which
    /// statuses the update route accepts.
    ///
    /// Two statements of one fact, which is the shape that drifts. The
    /// predicate is what the route enforces; the table is what a reader is
    /// told, and a reader who is told the wrong thing files PMS-1573.
    #[test]
    fn the_writer_table_agrees_with_the_route_predicate() {
        for status in ALL_STATUSES {
            assert_eq!(
                status.is_staff_settable(),
                writer_of(status) == Writer::StaffUpdate,
                "{} is settable={} and its writer is {:?}",
                status.as_str(),
                status.is_staff_settable(),
                writer_of(status)
            );
        }
    }

    /// Every status a precondition in this module requires is one something
    /// can actually write.
    ///
    /// This is PMS-1573's stated goal. `send_quote` and
    /// `quote_delivery_options` refuse anything but `Approved`, and
    /// `convert_quote` anything but `Accepted`. A rule that waits for a
    /// status nothing writes is a feature that cannot be used, and it fails
    /// silently: the quote just never advances and the refusal names a state
    /// the operator has no way to reach.
    #[test]
    fn every_status_a_rule_requires_has_a_writer() {
        for (required, rule) in [
            (QuoteStatus::Approved, "send_quote / quote_delivery_options"),
            (QuoteStatus::Accepted, "convert_quote"),
        ] {
            assert_ne!(
                writer_of(required),
                Writer::Derived,
                "{rule} waits for '{}', which nothing can be asked to write",
                required.as_str()
            );
        }
    }

    #[test]
    fn frozen_covers_issued_and_terminal_states() {
        // Everything from `sent` onwards is a decision or a record, not a
        // draft, so no staff write may touch it.
        for s in [
            QuoteStatus::Sent,
            QuoteStatus::Accepted,
            QuoteStatus::Declined,
            QuoteStatus::Expired,
            QuoteStatus::Converted,
            QuoteStatus::Cancelled,
        ] {
            assert!(s.is_frozen(), "{} should be frozen", s.as_str());
        }
        for s in [
            QuoteStatus::Draft,
            QuoteStatus::Submitted,
            QuoteStatus::Approved,
            QuoteStatus::Rejected,
        ] {
            assert!(!s.is_frozen(), "{} should not be frozen", s.as_str());
        }
    }

    #[test]
    fn content_edits_confined_to_draft_and_rejected() {
        // `submitted` / `approved` are not frozen (the workflow still has
        // to advance them) but their figures must not move underneath an
        // approver.
        assert!(QuoteStatus::Draft.allows_content_edit());
        assert!(QuoteStatus::Rejected.allows_content_edit());
        assert!(!QuoteStatus::Submitted.allows_content_edit());
        assert!(!QuoteStatus::Approved.allows_content_edit());
        assert!(!QuoteStatus::Sent.allows_content_edit());
    }

    #[test]
    fn staff_cannot_set_client_or_route_owned_statuses() {
        // Guards against forging a client's acceptance through a plain
        // header update.
        for s in [
            QuoteStatus::Sent,
            QuoteStatus::Accepted,
            QuoteStatus::Declined,
            QuoteStatus::Expired,
            QuoteStatus::Converted,
        ] {
            assert!(
                !s.is_staff_settable(),
                "{} must not be settable",
                s.as_str()
            );
        }
        for s in [
            QuoteStatus::Draft,
            QuoteStatus::Submitted,
            QuoteStatus::Approved,
            QuoteStatus::Rejected,
            QuoteStatus::Cancelled,
        ] {
            assert!(s.is_staff_settable(), "{} should be settable", s.as_str());
        }
    }

    #[test]
    fn client_visible_set_matches_the_sql_bind_list() {
        // `CLIENT_VISIBLE_STATUSES` is what the portal list query binds,
        // and `is_client_visible` is what the detail + decide paths check.
        // If the two ever disagree, a quote would be listable but not
        // openable (or worse). Pin them to each other.
        for s in ALL_STATUSES {
            assert_eq!(
                s.is_client_visible(),
                CLIENT_VISIBLE_STATUSES.contains(&s.as_str()),
                "{} disagrees between the predicate and the SQL bind list",
                s.as_str()
            );
        }
    }

    #[test]
    fn internal_states_are_never_client_visible() {
        // The customer must not learn that a quote was drafted, submitted,
        // internally rejected, or withdrawn.
        for s in [
            QuoteStatus::Draft,
            QuoteStatus::Submitted,
            QuoteStatus::Approved,
            QuoteStatus::Rejected,
            QuoteStatus::Cancelled,
        ] {
            assert!(!s.is_client_visible(), "{} must stay internal", s.as_str());
        }
    }

    #[test]
    fn expiry_is_applied_at_read_time_to_sent_quotes_only() {
        let today = NaiveDate::from_ymd_opt(2026, 7, 21).unwrap();
        let yesterday = NaiveDate::from_ymd_opt(2026, 7, 20).unwrap();
        let tomorrow = NaiveDate::from_ymd_opt(2026, 7, 22).unwrap();

        // A sent quote past its date reads as expired.
        assert_eq!(
            effective_status(QuoteStatus::Sent, Some(yesterday), today),
            QuoteStatus::Expired
        );
        // On the last valid day it is still live: `valid_until` is
        // inclusive, so a customer accepting on the deadline succeeds.
        assert_eq!(
            effective_status(QuoteStatus::Sent, Some(today), today),
            QuoteStatus::Sent
        );
        assert_eq!(
            effective_status(QuoteStatus::Sent, Some(tomorrow), today),
            QuoteStatus::Sent
        );
        // No expiry date means it never expires.
        assert_eq!(
            effective_status(QuoteStatus::Sent, None, today),
            QuoteStatus::Sent
        );
        // A decided quote does not expire retroactively just because the
        // validity date has since passed.
        for s in [
            QuoteStatus::Accepted,
            QuoteStatus::Declined,
            QuoteStatus::Converted,
            QuoteStatus::Draft,
        ] {
            assert_eq!(effective_status(s, Some(yesterday), today), s);
        }
    }

    #[test]
    fn status_round_trips_through_str() {
        for s in [
            QuoteStatus::Draft,
            QuoteStatus::Submitted,
            QuoteStatus::Approved,
            QuoteStatus::Rejected,
            QuoteStatus::Sent,
            QuoteStatus::Accepted,
            QuoteStatus::Declined,
            QuoteStatus::Expired,
            QuoteStatus::Converted,
            QuoteStatus::Cancelled,
        ] {
            assert_eq!(QuoteStatus::from_str(s.as_str()), Some(s));
        }
        assert_eq!(QuoteStatus::from_str("nonsense"), None);
    }

    #[test]
    fn line_type_round_trips_through_str() {
        for t in [
            QuoteLineType::Service,
            QuoteLineType::Product,
            QuoteLineType::Labour,
            QuoteLineType::Expense,
            QuoteLineType::Adjustment,
            QuoteLineType::Discount,
        ] {
            assert_eq!(QuoteLineType::from_str(t.as_str()), Some(t));
        }
        assert_eq!(QuoteLineType::from_str("nonsense"), None);
    }

    #[test]
    fn unknown_line_type_fails_the_read() {
        let row = |line_type: &str| QuoteLineRow {
            id: Uuid::nil(),
            line_type: line_type.to_string(),
            description: "d".into(),
            quantity: Decimal::ONE,
            unit_price: Decimal::ONE,
            total: Decimal::ONE,
            sort_order: None,
            is_taxable: true,
        };
        assert!(QuoteLineResponse::try_from(row("service")).is_ok());
        let err = QuoteLineResponse::try_from(row("nonsense")).unwrap_err();
        // The client message carries the bare value, not a Debug-quoted one.
        assert!(err.to_string().ends_with("line_type nonsense"));
    }

    #[test]
    fn unknown_status_fails_the_read_with_the_bare_value() {
        let now = Utc::now();
        let row = QuoteRow {
            id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            quote_number: None,
            company_id: Uuid::nil(),
            billing_contact_id: None,
            title: "t".into(),
            summary: None,
            description: None,
            status: "nonsense".into(),
            valid_until: None,
            subtotal: Decimal::ZERO,
            tax_amount: Decimal::ZERO,
            tax_rate_id: None,
            tax_rate: None,
            total: Decimal::ZERO,
            currency: None,
            requested_by_id: None,
            sent_at: None,
            decided_at: None,
            decided_by_contact_id: None,
            decision_notes: None,
            converted_project_id: None,
            created_at: now,
            updated_at: now,
            delivery_method: None,
            delivery_note: None,
            delivered_by_id: None,
            emailed_to: None,
            emailed_at: None,
        };
        let err = row.into_response(now.date_naive()).unwrap_err();
        assert!(matches!(err, AppError::Internal(_)));
        assert!(err.to_string().ends_with("unknown stored status nonsense"));
    }
}

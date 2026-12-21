//! Billing HTTP routes. Endpoints land incrementally across an earlier change.
//!
//! parity record 2026-09-22: `/payment-gateways/webhook-deliveries` has no
//! SPA caller. It is an operator observability surface (recent Stripe /
//! PayPal webhook attempts and their outcomes) that the admin reaches
//! through the API; the delivery-log screen is deferred. Every other route
//! in this file is consumed.

use std::sync::Arc;

use crate::utils::json::Json;
use axum::{
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::{delete, get, put},
    Router,
};
use uuid::Uuid;
use validator::Validate;

use super::models::*;
use super::provider;
use super::service::BillingService;
use crate::db::Database;
use crate::modules::auth::{
    rate_limit, CallerContext, CallerScopes, RequireBilling, RequireCallerContext, RequireFinance,
    TenantScoped,
};
use crate::modules::contact_portal::capabilities as caps;
use crate::modules::settings::SettingsService;
use crate::utils::error::{rate_limited_response, AppError, AppResult};
use crate::utils::money::money;
use crate::utils::pagination::{PaginatedResponse, PaginationParams};

/// narrow the delivery list to one provider, and cap it.
#[derive(Debug, Default, serde::Deserialize)]
pub struct WebhookDeliveryQuery {
    pub provider: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Clone)]
pub struct BillingRouterState {
    pub service: Arc<BillingService>,
    /// abuse-resistance bound on `POST /invoices/{id}/pay`. Not
    /// financial correctness (the webhook idempotency covers that);
    /// bounds runaway mint loops so a bot hammering `/pay` hits 429 before
    /// it hits the payment provider hundreds of times.
    pub pay_limiter: Arc<rate_limit::PayInvoiceRateLimiter>,
    /// `PUBLIC_API_BASE_URL`, the origin a THIRD PARTY reaches this
    /// deployment at, used to tell an admin where their provider should send
    /// webhooks. Held here rather than on `BillingService` because it
    /// describes this deployment's HTTP surface, which is this layer's
    /// business and not billing's.
    pub public_api_base: Option<String>,
}

/// Build the billing router. URLs are absolute (`/invoices`, etc.) so
/// the call site `merge`s rather than `nest`s.
// SPEC-13.1, SPEC-13.2
pub fn billing_routes(service: BillingService, public_api_base: Option<String>) -> Router {
    let state = BillingRouterState {
        service: Arc::new(service),
        public_api_base,
        // SPEC-13.82
        // 20 mints per minute per caller (staff `users.id` or
        // portal `contacts.id`) and 10 per minute per invoice, mirroring
        // the AuthRateLimiter quotas the auth endpoints already use.
        pay_limiter: rate_limit::PayInvoiceRateLimiter::new(20, 10),
    };
    Router::new()
        .route("/invoices", get(list_invoices).post(create_invoice))
        .route("/invoices/summary", get(invoices_summary))
        .route(
            "/invoices/from-time-entries",
            axum::routing::post(create_invoice_from_time_entries),
        )
        .route(
            "/invoices/{invoice_id}",
            get(get_invoice).put(update_invoice),
        )
        // the bad-debt record. POST rather than a status on PUT
        // because a sent invoice is frozen to `update_invoice` and this is
        // a decision with its own reason and audit row, not an edit.
        .route(
            "/invoices/{invoice_id}/write-off",
            axum::routing::post(write_off_invoice),
        )
        // voiding, which had no endpoint at all. POST for the same
        // reason the write-off is one, and because an earlier change closed the status
        // field on PUT that a client used to void a draft through.
        .route(
            "/invoices/{invoice_id}/void",
            axum::routing::post(void_invoice),
        )
        // amend, which is how a SENT invoice is corrected. POST and
        // not PUT because it creates a document rather than changing one: the
        // answer is a new draft, and the invoice named in the path is untouched
        // until that draft is sent.
        .route(
            "/invoices/{invoice_id}/amend",
            axum::routing::post(amend_invoice),
        )
        // the invoice as a client receives it. Rendered
        // from the issuer snapshot frozen when it was sent, so a later rebrand
        // cannot change a document somebody already holds. Contact plane gates
        // on `invoices:download_pdf`; staff plane keeps the standard
        // RequireBilling + RequireFinance gates.
        .route(
            "/invoices/{invoice_id}/pdf",
            axum::routing::get(get_invoice_pdf),
        )
        // the Send dialog asks per-document which methods are
        // available (and why not, when `email` is not). Staff-only, same
        // auth and finance gating as `GET /invoices/{id}`; a contact never
        // sends an invoice.
        .route(
            "/invoices/{invoice_id}/delivery-options",
            axum::routing::get(invoice_delivery_options),
        )
        // dual-plane "Pay Now" surface. The service
        // method (`create_invoice_checkout_session`) has been in
        // place since the Stripe adapter landed but the retired
        // `/portal/*` tree was the only mount site; this restores
        // the route on the dual-plane billing router. Contact plane
        // gates on `invoices:pay` (Billing-Contact role by default);
        // staff plane keeps the RequireBilling + RequireFinance
        // inline check the sibling handlers use.
        .route(
            "/invoices/{invoice_id}/pay",
            axum::routing::post(pay_invoice),
        )
        // (mokosh-invoices P1a): a read the SPA fires on
        // invoice-detail mount to decide whether the Pay Now button
        // should render, and if so with what label. Fired alongside
        // the invoice-detail fetch so the button state is decided
        // before the caller ever clicks it: a click that always
        // 400s because no gateway is configured is a worse UX than
        // a greyed button with a tooltip explaining why. Contact
        // plane gates on `invoices:read` (NOT `invoices:pay`) so a
        // Support Contact sees the same coherent empty state a
        // Billing Contact would.
        .route(
            "/invoices/{invoice_id}/payments",
            get(list_invoice_payments),
        )
        .route(
            "/invoices/{invoice_id}/payment-readiness",
            axum::routing::get(get_invoice_payment_readiness),
        )
        // the product catalog. A price list, not an inventory
        // system, and not a second home for labour pricing (`/rate-cards`).
        .route("/products", get(list_products).post(create_product))
        .route(
            "/products/{product_id}",
            get(get_product).put(update_product).delete(delete_product),
        )
        // a company's account over a period. GET, because it reads
        // and stores nothing: the statement is derived from the invoices,
        // payments, refunds and credit notes it summarises.
        .route("/statements", get(get_statement))
        // the same read model as a document. Rendered from CURRENT
        // branding, because an earlier change made a statement reproducible rather than
        // immutable and there is no statement row for a snapshot to hang off.
        .route("/statements/pdf", get(get_statement_pdf))
        // the correction path for an issued invoice. No PUT and no
        // DELETE: a credit note is issued or voided, never edited, for the
        // reason the invoice it corrects is not.
        .route(
            "/credit-notes",
            get(list_credit_notes).post(create_credit_note),
        )
        .route("/credit-notes/{credit_note_id}", get(get_credit_note))
        // the credit note as it was issued. Stored at creation, like
        // the invoice document, because a credit note is never edited.
        .route(
            "/credit-notes/{credit_note_id}/pdf",
            get(get_credit_note_pdf),
        )
        .route(
            "/credit-notes/{credit_note_id}/void",
            axum::routing::post(void_credit_note),
        )
        .route("/payments", get(list_payments).post(create_payment))
        .route("/payments/{payment_id}", delete(delete_payment))
        .route(
            "/payment-gateways",
            get(list_payment_gateways).put(upsert_payment_gateway),
        )
        // a static segment, declared before the `{provider}` route
        // below so it can never be read as a provider named
        // "webhook-endpoints".
        .route(
            "/payment-gateways/webhook-endpoints",
            get(list_gateway_webhook_endpoints),
        )
        // static too, and declared above `{provider}` for the same
        // reason.
        .route(
            "/payment-gateways/webhook-deliveries",
            get(list_gateway_webhook_deliveries),
        )
        .route(
            "/payment-gateways/{provider}",
            delete(delete_payment_gateway),
        )
        // a POST because it calls the provider, and the admin is
        // asking for that call to happen; nothing here is written.
        .route(
            "/payment-gateways/{provider}/check",
            axum::routing::post(check_payment_gateway),
        )
        .route("/tax-rates", get(list_tax_rates).post(create_tax_rate))
        .route(
            "/tax-rates/{id}",
            put(update_tax_rate).delete(delete_tax_rate),
        )
        .route("/tax-rates/lookup", get(lookup_tax_rate))
        .route(
            "/payment-terms",
            get(list_payment_terms).post(create_payment_term),
        )
        .route(
            "/payment-terms/{id}",
            put(update_payment_term).delete(delete_payment_term),
        )
        .with_state(state)
}

// SPEC-13.56
async fn list_payment_terms(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<PaymentTermResponse>>> {
    scopes.require("invoices:read")?;
    pagination.reject_unsupported_sort()?;
    let (terms, total) = state
        .service
        .list_payment_terms(user.tenant(), &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        terms,
        &pagination,
        total,
    )))
}

// SPEC-13.57
async fn create_payment_term(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<UpsertPaymentTermRequest>,
) -> AppResult<Json<PaymentTermResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let t = state
        .service
        .create_payment_term(user.tenant(), &request, &ctx)
        .await?;
    Ok(Json(t))
}

// SPEC-13.58
async fn update_payment_term(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(id): Path<Uuid>,
    Json(request): Json<UpsertPaymentTermRequest>,
) -> AppResult<Json<PaymentTermResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let t = state
        .service
        .update_payment_term(user.tenant(), id, &request, &ctx)
        .await?;
    Ok(Json(t))
}

// SPEC-13.59
async fn delete_payment_term(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(id): Path<Uuid>,
) -> AppResult<()> {
    scopes.require("invoices:write")?;
    state
        .service
        .delete_payment_term(user.tenant(), id, &ctx)
        .await?;
    Ok(())
}

// SPEC-13.51
async fn list_tax_rates(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<TaxRateResponse>>> {
    scopes.require("invoices:read")?;
    pagination.reject_unsupported_sort()?;
    let (rates, total) = state
        .service
        .list_tax_rates(user.tenant(), &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        rates,
        &pagination,
        total,
    )))
}

// SPEC-13.52
async fn create_tax_rate(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<UpsertTaxRateRequest>,
) -> AppResult<Json<TaxRateResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let r = state
        .service
        .create_tax_rate(user.tenant(), &request, &ctx)
        .await?;
    Ok(Json(r))
}

// SPEC-13.53
async fn update_tax_rate(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(id): Path<Uuid>,
    Json(request): Json<UpsertTaxRateRequest>,
) -> AppResult<Json<TaxRateResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let r = state
        .service
        .update_tax_rate(user.tenant(), id, &request, &ctx)
        .await?;
    Ok(Json(r))
}

// SPEC-13.54
async fn delete_tax_rate(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(id): Path<Uuid>,
) -> AppResult<()> {
    scopes.require("invoices:write")?;
    state
        .service
        .delete_tax_rate(user.tenant(), id, &ctx)
        .await?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct LookupQuery {
    name: String,
}

// SPEC-13.55
async fn lookup_tax_rate(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(q): Query<LookupQuery>,
) -> AppResult<Json<TaxRateResponse>> {
    scopes.require("invoices:read")?;
    let r = state
        .service
        .lookup_tax_rate(user.tenant(), &q.name)
        .await?;
    Ok(Json(r))
}

/// where each provider should deliver this tenant's webhooks.
///
/// Answered for every provider that has a receiver, configured or not,
/// because an admin needs the URL BEFORE the first save: creating the endpoint
/// in the provider's dashboard is what produces the signing secret the form
/// then requires. Without this, setting a gateway up for the first time meant
/// digging the tenant's UUID out of developer tools, which is the gap this
/// closes.
///
/// The tenant is the CALLER's, never a value off the request.
// SPEC-13.69
async fn list_gateway_webhook_endpoints(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
) -> AppResult<Json<Vec<GatewayWebhookEndpoint>>> {
    scopes.require("invoices:read")?;
    let tenant_id = user.tenant().get();
    let endpoints = provider::SUPPORTED
        .iter()
        .map(|id| GatewayWebhookEndpoint {
            provider: (*id).to_string(),
            url: provider::webhook_url(state.public_api_base.as_deref(), id, tenant_id),
        })
        .collect();
    Ok(Json(endpoints))
}

/// what each provider has actually delivered to this tenant.
///
/// The empty answer is the useful one. "PayPal has never called this endpoint"
/// is the single most informative sentence available when a payment did not
/// record, and it is the one this application could not say: a refused
/// delivery left no trace, so an MSP's only recourse was their provider's own
/// dashboard.
// SPEC-13.70
async fn list_gateway_webhook_deliveries(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(q): Query<WebhookDeliveryQuery>,
) -> AppResult<Json<Vec<WebhookDeliveryResponse>>> {
    scopes.require("invoices:read")?;
    // A provider this build cannot serve has no receiver mounted, so it can
    // have delivered nothing; naming one is a request for an empty list rather
    // than an error.
    let provider = q
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    // Bounded rather than paginated: this is a recent-activity list, and the
    // question it answers ("did they call, and what did we do") is answered by
    // the newest handful. Retention is deliberately not decided here.
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let deliveries = state
        .service
        .list_webhook_deliveries(user.tenant(), provider, limit)
        .await?;
    Ok(Json(deliveries))
}

// SPEC-13.60
async fn list_payment_gateways(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<PaymentGatewayConfigResponse>>> {
    scopes.require("invoices:read")?;
    pagination.reject_unsupported_sort()?;
    let (gateways, total) = state
        .service
        .list_payment_gateways(user.tenant(), &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        gateways,
        &pagination,
        total,
    )))
}

// SPEC-13.62, SPEC-13.64
async fn upsert_payment_gateway(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<UpsertPaymentGatewayConfigRequest>,
) -> AppResult<Json<PaymentGatewayConfigResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let g = state
        .service
        .upsert_payment_gateway(user.tenant(), &request, &ctx)
        .await?;
    Ok(Json(g))
}

/// check a stored gateway's credentials against the provider.
///
/// An admin filling this form in has no way to tell a right configuration from
/// a wrong one: the credentials are write-only, and the first thing to
/// exercise them is a customer's payment. A wrong PayPal webhook id in
/// particular survives the save, the readiness check and the checkout, and
/// shows up only as a payment that never reaches the invoice.
// SPEC-13.67
async fn check_payment_gateway(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Path(provider): Path<String>,
) -> AppResult<Json<Vec<GatewayCheckResponse>>> {
    scopes.require("invoices:write")?;
    let provider = GatewayProvider::from_str(&provider).ok_or_else(|| {
        crate::utils::error::AppError::BadRequest(format!("Unknown provider {provider}"))
    })?;
    let checks = state
        .service
        .check_payment_gateway(user.tenant(), provider.as_str())
        .await?;
    Ok(Json(checks))
}

// SPEC-13.66
async fn delete_payment_gateway(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(provider): Path<String>,
) -> AppResult<()> {
    scopes.require("invoices:write")?;
    let provider = GatewayProvider::from_str(&provider).ok_or_else(|| {
        crate::utils::error::AppError::BadRequest(format!("Unknown provider {provider}"))
    })?;
    state
        .service
        .delete_payment_gateway(user.tenant(), provider, &ctx)
        .await?;
    Ok(())
}

// SPEC-13.88
async fn list_payments(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(filter): Query<PaymentFilter>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<PaymentResponse>>> {
    scopes.require("invoices:read")?;
    filter.validate()?;
    let (payments, total) = state
        .service
        .list_payments(user.tenant(), &filter, &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        payments,
        &pagination,
        total,
    )))
}

// SPEC-13.89
async fn create_payment(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<CreatePaymentRequest>,
) -> AppResult<Json<PaymentResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let p = state
        .service
        .create_payment(user.tenant(), &request, &ctx)
        .await?;
    Ok(Json(p))
}

// SPEC-13.92
async fn delete_payment(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(payment_id): Path<Uuid>,
) -> AppResult<()> {
    scopes.require("invoices:write")?;
    state
        .service
        .delete_payment(user.tenant(), payment_id, &ctx)
        .await?;
    Ok(())
}

// SPEC-13.96, SPEC-13.98
async fn update_invoice(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(invoice_id): Path<Uuid>,
    Json(request): Json<UpdateInvoiceRequest>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let inv = state
        .service
        .update_invoice(user.tenant(), invoice_id, &request, &ctx)
        .await?;
    Ok(Json(inv))
}

/// see [`BillingService::invoice_delivery_options`].
// SPEC-13.115
async fn invoice_delivery_options(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Path(invoice_id): Path<Uuid>,
) -> AppResult<Json<DeliveryOptionsResponse>> {
    scopes.require("invoices:read")?;
    let options = state
        .service
        .invoice_delivery_options(user.tenant(), invoice_id)
        .await?;
    Ok(Json(options))
}

// SPEC-13.18
async fn create_invoice(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: crate::modules::auth::CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<CreateInvoiceRequest>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let inv = state
        .service
        .create_invoice(user.tenant(), &request, &ctx)
        .await?;
    Ok(Json(inv))
}

/// core: generate an invoice from a company's billable time
/// entries. Lower-risk than overloading `POST /invoices` (whose body is
/// a fully-specified line set): this is a distinct, additive route with
/// its own DTO, so existing invoice-create callers are untouched.
// SPEC-13.27
async fn create_invoice_from_time_entries(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<CreateInvoiceFromTimeEntriesRequest>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let inv = state
        .service
        .create_invoice_from_time_entries(user.tenant(), &user.timezone, &request, &ctx)
        .await?;
    Ok(Json(inv))
}

// SPEC-13.4, SPEC-13.6, SPEC-13.12
async fn get_invoice(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Path(invoice_id): Path<Uuid>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:read")?;
    // mokosh-contact-login prompt 008: staff branch preserves the
    // pre-sweep RequireBilling+RequireFinance gate via
    // `assert_staff_billing_finance`; contact branch requires
    // invoices:read + Company scope check, 404ing a foreign row.
    let tenant = caller.tenant();
    match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
        }
        CallerContext::Contact(_) => {
            caller.require_capability(caps::INVOICES_READ, &db).await?;
        }
    }
    let inv = state.service.get_invoice(tenant, invoice_id).await?;
    if let CallerContext::Contact(session) = &caller {
        if inv.company_id != session.company_id {
            return Err(AppError::NotFound("Invoice".to_string()));
        }
    }
    Ok(Json(inv))
}

/// `GET /invoices/summary?status=sent&overdue=true&company_id=...` -
/// server-side aggregate so the dashboard "open invoices" widget stops
/// paging the full `/invoices` list to compute a count + total. Returns
/// `{ count, total }` using the same filter shape and gating as
/// `list_invoices`.
// SPEC-13.5, SPEC-13.8, SPEC-13.9
async fn invoices_summary(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Query(mut filter): Query<InvoiceFilter>,
) -> AppResult<Json<InvoiceSummaryResponse>> {
    scopes.require("invoices:read")?;
    filter.validate()?;
    let tenant = caller.tenant();
    match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
        }
        CallerContext::Contact(session) => {
            caller.require_capability(caps::INVOICES_READ, &db).await?;
            filter.company_id = Some(session.company_id);
            filter.exclude_draft = true;
        }
    }
    let summary = state.service.summarize_invoices(tenant, &filter).await?;
    Ok(Json(summary))
}

// SPEC-13.5, SPEC-13.7, SPEC-13.8
async fn list_invoices(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: crate::modules::auth::CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Query(mut filter): Query<InvoiceFilter>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<InvoiceResponse>>> {
    scopes.require("invoices:read")?;
    filter.validate()?;
    let tenant = caller.tenant();
    match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
        }
        CallerContext::Contact(session) => {
            caller.require_capability(caps::INVOICES_READ, &db).await?;
            filter.company_id = Some(session.company_id);
            // (mokosh-invoices P1e): the portal must never
            // see a draft. Server-side so the count meta agrees with
            // the rows (a client-side skip leaves `total` inflated
            // and pagination misleading).
            filter.exclude_draft = true;
        }
    }
    let (invoices, total) = state
        .service
        .list_invoices(tenant, &filter, &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        invoices,
        &pagination,
        total,
    )))
}

/// mokosh-contact-login prompt 008: reproduce the RequireBilling +
/// RequireFinance behaviour inline for a handler that now takes
/// `RequireCallerContext` instead of the two dedicated extractors, so
/// the staff branch still 404s a tenant with billing disabled and
/// 403s a non-finance role. Kept as a small helper because five of the
/// swept invoice handlers need it verbatim.
///
/// the module half was missing here, so five invoice handlers
/// served a tenant that had switched billing off. The order below is the
/// order stacking `RequireBilling` ahead of `RequireFinance` produced and
/// is deliberate: MODULE first, then ROLE, so a disabled module answers
/// 404 for every staff role rather than 403 for some and stays
/// indistinguishable from a route that is not mounted.
///
/// Scope: the STAFF plane only. Whether a contact session should also see
/// 404 when the MSP disables billing is a separate product question - the
/// contact branch gates on the `caps::INVOICES_*` capabilities
/// and is deliberately not decided here.
// SPEC-13.3
async fn assert_staff_billing_finance(
    auth: &crate::modules::auth::AuthState,
    settings: &SettingsService,
) -> AppResult<()> {
    let user = auth.user.as_ref().ok_or(AppError::Unauthorized)?;
    // Module gate, matching `RequireModuleEnabled`: 404, not 403.
    if !settings.is_module_enabled(user.tenant(), "billing").await? {
        return Err(AppError::NotFound("Billing module".to_string()));
    }
    let role = user.role.as_str();
    if !matches!(role, "super_admin" | "admin" | "finance") {
        return Err(AppError::Forbidden("Insufficient permissions".to_string()));
    }
    Ok(())
}

// ============================================================================
// credit notes
// ============================================================================

// SPEC-13.124
async fn list_credit_notes(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(filter): Query<CreditNoteFilter>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<CreditNoteResponse>>> {
    scopes.require("invoices:read")?;
    pagination.reject_unsupported_sort()?;
    filter.validate()?;
    let (notes, total) = state
        .service
        .list_credit_notes(user.tenant(), &filter, &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        notes,
        &pagination,
        total,
    )))
}

// SPEC-13.124
async fn get_credit_note(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Path(credit_note_id): Path<Uuid>,
) -> AppResult<Json<CreditNoteResponse>> {
    scopes.require("invoices:read")?;
    let note = state
        .service
        .get_credit_note(user.tenant(), credit_note_id)
        .await?;
    Ok(Json(note))
}

/// Finance-gated, like every other write that moves money: raising a credit
/// note reduces what a client owes.
/// write an invoice off. Finance only, like every other write to
/// an issued document. 409 names the status when the invoice is not one that
/// can be written off; the reason is required.
// SPEC-13.116
async fn write_off_invoice(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(invoice_id): Path<Uuid>,
    Json(request): Json<WriteOffInvoiceRequest>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let invoice = state
        .service
        .write_off_invoice(user.tenant(), invoice_id, user.id, &request, &ctx)
        .await?;
    Ok(Json(invoice))
}

/// void an invoice nobody was ever sent. Finance only, like every
/// other write that decides what a client owes. 409 names the status when the
/// invoice is past `pending`, because from there the correction is a credit
/// note; the reason is optional.
// SPEC-13.117
async fn void_invoice(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(invoice_id): Path<Uuid>,
    Json(request): Json<VoidInvoiceRequest>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let invoice = state
        .service
        .void_invoice(user.tenant(), invoice_id, user.id, &request, &ctx)
        .await?;
    Ok(Json(invoice))
}

/// replace a sent invoice with a linked draft. Both gates, like every
/// other handler in this file: the module gate first, then finance.
// SPEC-13.118
async fn amend_invoice(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(invoice_id): Path<Uuid>,
) -> AppResult<Json<InvoiceResponse>> {
    scopes.require("invoices:write")?;
    let amendment = state
        .service
        .amend_invoice(user.tenant(), invoice_id, &user.timezone, &ctx)
        .await?;
    Ok(Json(amendment))
}

// SPEC-13.119
async fn create_credit_note(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<CreateCreditNoteRequest>,
) -> AppResult<Json<CreditNoteResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let note = state
        .service
        .create_credit_note(user.tenant(), &user.timezone, &request, &ctx)
        .await?;
    Ok(Json(note))
}

/// POST rather than DELETE: the row is not removed and the document still
/// exists. It stops counting against the invoice, and that is a state change.
// SPEC-13.123
async fn void_credit_note(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(credit_note_id): Path<Uuid>,
) -> AppResult<Json<CreditNoteResponse>> {
    scopes.require("invoices:write")?;
    let note = state
        .service
        .void_credit_note(user.tenant(), credit_note_id, &ctx)
        .await?;
    Ok(Json(note))
}

// ============================================================================
// statements
// ============================================================================

/// `GET /statements?company_id=&period_start=&period_end=`.
///
/// Not paginated, and deliberately so: a statement that dropped rows past a
/// page boundary would not reconcile, which is the one thing a statement has to
/// do. A caller who wants less asks for a shorter period.
// SPEC-13.126
async fn get_statement(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(query): Query<StatementQuery>,
) -> AppResult<Json<StatementResponse>> {
    scopes.require("invoices:read")?;
    query.validate()?;
    let statement = state.service.build_statement(user.tenant(), &query).await?;
    Ok(Json(statement))
}

/// `?template=` on the invoice PDF, for trying a layout on the MSP's
/// own data before committing the tenant to it.
#[derive(serde::Deserialize)]
struct TemplatePreview {
    template: Option<String>,
}

impl TemplatePreview {
    /// The template to preview in, or an error naming why there is none.
    ///
    /// Refused on a frozen invoice, and not quietly ignored there: that path
    /// serves the bytes that were sent, so honouring an override
    /// would hand back a document that is not the one the customer holds, and
    /// dropping it silently would answer a different question from the one
    /// asked. An unknown key is refused for the same reason the branding
    /// validator refuses one: falling back to Classic would show a layout
    /// nobody asked for and call it the answer. And it is a staff affordance:
    /// An earlier change opened this route to the contact plane, where the reader is the
    /// customer rather than the MSP choosing a layout, so a contact passing it
    /// is told so rather than quietly served a document nobody picked.
    fn resolve(self, frozen: bool, staff: bool) -> AppResult<Option<crate::pdf::Template>> {
        let Some(key) = self.template else {
            return Ok(None);
        };
        let template = crate::pdf::Template::from_key(key.trim()).ok_or_else(|| {
            AppError::BadRequest(format!(
                "`template` must be one of {}",
                crate::pdf::Template::KEYS.join(", ")
            ))
        })?;
        if !staff {
            return Err(AppError::BadRequest(
                "`template` is not accepted here: this document is the one issued for you"
                    .to_string(),
            ));
        }
        if frozen {
            return Err(AppError::BadRequest(
                "This invoice has been issued, so its document is the one that was sent and cannot be re-rendered in another template".to_string(),
            ));
        }
        Ok(Some(template))
    }
}

/// dual-plane `GET /invoices/{id}/pdf`.
///
/// Contact plane gates on `invoices:download_pdf` plus a Company-scope check
/// that 404s a foreign invoice; staff plane keeps the finance inline check.
/// After the gate passes the handler renders (or serves the stored bytes) via
/// the shared an earlier change issuer path.
// SPEC-13.4, SPEC-13.6, SPEC-13.135
async fn get_invoice_pdf(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Path(invoice_id): Path<Uuid>,
    Query(preview): Query<TemplatePreview>,
) -> AppResult<Response> {
    scopes.require("invoices:read")?;
    let tenant = caller.tenant();
    match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
        }
        CallerContext::Contact(_) => {
            caller
                .require_capability(caps::INVOICES_DOWNLOAD_PDF, &db)
                .await?;
        }
    }
    let invoice = state.service.get_invoice(tenant, invoice_id).await?;
    if let CallerContext::Contact(session) = &caller {
        if invoice.company_id != session.company_id {
            return Err(AppError::NotFound("Invoice".to_string()));
        }
    }
    // a delegated invoice has no Mokosh document, and must not
    // be given one.
    //
    // It is `sent` and therefore frozen, and deliberately has
    // no stored bytes: the document the customer holds is the provider's
    // and Mokosh never rendered one. Without this the live-render fallback
    // below fires and answers a Mokosh-branded PDF carrying Mokosh's
    // number for an invoice Xero issued, numbered and delivered. Two
    // documents for one invoice, and an admin who forwards the wrong one
    // has sent their customer a second invoice.
    //
    // A refusal naming where the document is, rather than a redirect into
    // the provider, which Mokosh cannot authenticate this caller for.
    if let Some(provider) = invoice.external_provider.as_deref() {
        return Err(AppError::Conflict(format!(
            "This invoice was issued by {provider}, so its document is {provider}'s. Open it there{}.",
            invoice
                .external_number
                .as_deref()
                .map(|n| format!(" as {n}"))
                .unwrap_or_default()
        )));
    }
    let preview = preview.resolve(
        invoice.status.is_frozen(),
        matches!(caller, CallerContext::Staff(_)),
    )?;
    // the bytes that were sent, when there are any. A live render is
    // the fallback for a draft, which has not been sent and has nothing to
    // preserve, and for an invoice sent before an earlier change, which is how those
    // documents always rendered.
    //
    // only a FROZEN invoice reads the store. The send writes the
    // document before it emails, and a refused email rolls the transition
    // back but not the bytes (storage is not transactional), so a draft can
    // have a stale render sitting at its key. Serving it would show an
    // operator a document that no longer matches what they are editing.
    let stored = if invoice.status.is_frozen() {
        crate::modules::billing::documents::read_issued(tenant.get(), invoice_id).await
    } else {
        None
    };
    let bytes = match stored {
        Some(stored) => stored,
        None => {
            let mut issuer = state.service.invoice_issuer(tenant, invoice_id).await?;
            // the override, applied to the resolved issuer so the
            // preview differs from the tenant's stored choice in exactly one
            // thing. With no parameter this is the tenant's own template, which
            // is what makes a draft preview the bytes the send will store.
            if let Some(template) = preview {
                issuer.template = template;
            }
            let bill_to = state
                .service
                .bill_to(tenant, invoice.company_id, invoice.billing_contact_id)
                .await?;
            let logo = crate::modules::billing::issuer::logo_bytes(tenant.get(), &issuer).await;
            crate::pdf::render(
                crate::modules::billing::documents::invoice(&invoice, &issuer, &bill_to, logo),
                invoice.invoice_date,
            )
            .await?
        }
    };
    Ok(pdf_response(
        bytes,
        &format!("{}.pdf", invoice.invoice_number),
    ))
}

/// mint a hosted checkout session for an invoice
/// balance. Contact plane gates on `invoices:pay` plus a Company-scope
/// check that 404s a foreign invoice (enumeration-resistant, matches
/// the sibling `get_invoice` + `get_invoice_pdf` pattern); staff plane
/// keeps the billing/finance inline gate. The 400s from the service
/// (invoice in a non-payable status, zero balance, no active gateway)
/// pass through unchanged.
// SPEC-13.4, SPEC-13.6, SPEC-13.78, SPEC-13.81, SPEC-13.82
async fn pay_invoice(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Path(invoice_id): Path<Uuid>,
    Json(request): Json<PayInvoiceRequest>,
) -> Result<Response, AppError> {
    scopes.require("invoices:write")?;
    request.validate()?;
    let tenant = caller.tenant();
    // the amount override, when present, needs the `invoices:pay_partial`
    // cap on top of the `invoices:pay` gate above; staff billing/finance
    // bypasses both. Range validation (below the floor / above balance_due)
    // stays in the service so a staff caller and a contact caller are
    // refused on the same numbers.
    let partial = request.amount.is_some();
    match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
        }
        CallerContext::Contact(_) => {
            caller.require_capability(caps::INVOICES_PAY, &db).await?;
            if partial {
                caller
                    .require_capability(caps::INVOICES_PAY_PARTIAL, &db)
                    .await?;
            }
        }
    }
    // bound how many mints one caller (or one invoice) can trigger
    // per minute. Consulted AFTER the auth + capability + module gates so a
    // rate-limit hit means the caller was actually allowed to try - a caller
    // whose grants would 403 anyway spends nothing from the pay budget.
    // Consulted BEFORE the company-scope check and the mint so a foreign
    // invoice grinder cannot exhaust their bucket enumerating ids.
    let caller_id = caller_id_for_rate_limit(&caller);
    if let Err(retry_after) = state.pay_limiter.check(caller_id, invoice_id) {
        return Ok(rate_limited_response(
            retry_after,
            "Too many payment attempts. Please wait a moment before trying again.",
        ));
    }
    if let CallerContext::Contact(session) = &caller {
        let inv = state.service.get_invoice(tenant, invoice_id).await?;
        if inv.company_id != session.company_id {
            return Err(AppError::NotFound("Invoice".to_string()));
        }
    }
    let session = state
        .service
        .create_invoice_checkout_session(
            tenant,
            invoice_id,
            &request.success_url,
            &request.cancel_url,
            // the provider the customer picked. Absent from a client
            // that predates the choice, which still works wherever one gateway
            // is active.
            request.provider.as_deref(),
            // the chosen partial amount. `None` is the earlier
            // full-balance mint; a `Some` value has already been gated on
            // `invoices:pay_partial` above and is range-checked in the service.
            request.amount,
        )
        .await?;
    Ok(Json(PayInvoiceResponse {
        checkout_url: session.url,
    })
    .into_response())
}

/// caller id for the pay-mint bucket. A contact uses their
/// `contacts.id`; a staff caller uses their `users.id`. `Uuid::nil()` is the
/// fallback when a staff bearer somehow arrives without a `user` (an
/// unauthenticated path could not reach this handler, so the fallback is
/// defensive rather than reachable); an all-nil caller still shares the
/// per-invoice bucket, so the second half of the pair still bounds abuse.
fn caller_id_for_rate_limit(caller: &CallerContext) -> Uuid {
    match caller {
        CallerContext::Staff(auth) => auth.user.as_ref().map(|u| u.id).unwrap_or_else(Uuid::nil),
        CallerContext::Contact(session) => session.id,
    }
}

/// (mokosh-invoices P1a): the SPA fires this once on invoice-
/// detail mount to decide whether to render the Pay Now button + with
/// what label. A click that always 400s because no gateway is
/// configured is a worse UX than a greyed button with a tooltip
/// explaining why, so surface the state up front.
///
/// Contact plane gates on `invoices:read` (NOT `invoices:pay`) - a
/// Support Contact seeing the invoice should see the same coherent
/// empty state a Billing Contact would, even though the button
/// itself is hidden on the Support view (SPA-side `use_capability`).
/// Staff plane keeps `assert_staff_billing_finance` for parity with
/// every other billing read (an earlier change in-source guard).
/// what the Pay button says for one provider.
///
/// The admin's override wins when set; otherwise a provider-derived default,
/// so a tenant that never touches the field still gets coherent copy.
/// Empty-after-trim counts as no override, or a whitespace-only value would
/// ship a blank button.
///
/// Extracted because an earlier change made the readiness response carry a list AND a
/// single legacy label: two places computing the same string is how the button
/// a customer sees comes to disagree with the button the list describes.
// SPEC-13.75
fn payment_button_label(provider: &str, override_label: Option<&str>) -> String {
    override_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| match provider {
            "stripe" => "Pay with card".to_string(),
            "paypal" => "Pay with PayPal".to_string(),
            other => format!("Pay with {other}"),
        })
}

// SPEC-13.4, SPEC-13.6, SPEC-13.76
async fn get_invoice_payment_readiness(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Path(invoice_id): Path<Uuid>,
) -> AppResult<Json<InvoicePaymentReadinessResponse>> {
    scopes.require("invoices:read")?;
    let tenant = caller.tenant();
    match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
        }
        CallerContext::Contact(_) => {
            caller.require_capability(caps::INVOICES_READ, &db).await?;
        }
    }
    let invoice = state.service.get_invoice(tenant, invoice_id).await?;
    if let CallerContext::Contact(session) = &caller {
        if invoice.company_id != session.company_id {
            return Err(AppError::NotFound("Invoice".to_string()));
        }
    }
    let active = state.service.active_provider_display(tenant).await?;
    let gateway_ready = !active.is_empty();
    // every payable option, each carrying the label the client
    // prints, so a client renders one button per provider without knowing any
    // provider by name.
    let providers: Vec<PaymentProviderOption> = active
        .iter()
        .map(|(id, override_label)| PaymentProviderOption {
            provider: id.clone(),
            label: payment_button_label(id, override_label.as_deref()),
        })
        .collect();
    // The first option, kept so a client that predates an earlier change still renders
    // one working button rather than none.
    let button_label = active
        .first()
        .map(|(id, override_label)| payment_button_label(id, override_label.as_deref()));
    // Pending is excluded so this matches the set
    // create_invoice_checkout_session and record_gateway_payment/create_payment
    // will actually accept a payment against.
    let invoice_payable = matches!(
        invoice.status,
        InvoiceStatus::Sent | InvoiceStatus::PartiallyPaid
    ) && invoice.balance_due > rust_decimal::Decimal::ZERO;
    let currency = invoice.currency.as_deref().unwrap_or("USD");
    let balance_due_display = money(invoice.balance_due, Some(currency));
    // partial-payment gating for the amount input. Requires the
    // gateway is ready, the invoice is payable AND the caller holds
    // `invoices:pay_partial` (or is staff, which `has_capability` returns
    // `true` for). The floor is read from the tenant's most restrictive
    // active gateway config, so a client picking any provider still sees a
    // value the pay endpoint will accept.
    let partial_payment_allowed = gateway_ready
        && invoice_payable
        && caller
            .has_capability(caps::INVOICES_PAY_PARTIAL, &db)
            .await?;
    let min_partial_amount_display = if partial_payment_allowed {
        let floor = state
            .service
            .min_partial_amount_across_active(tenant)
            .await?;
        Some(money(floor, Some(currency)))
    } else {
        None
    };
    Ok(Json(InvoicePaymentReadinessResponse {
        gateway_ready,
        button_label,
        providers,
        invoice_payable,
        balance_due_display,
        partial_payment_allowed,
        min_partial_amount_display,
    }))
}

/// `GET /credit-notes/{id}/pdf`.
///
/// Always the stored bytes in practice: a credit note is issued at creation, so
/// unlike an invoice there is no draft state and no document without one. The
/// live render covers a credit note created before an earlier change and nothing else.
// SPEC-13.125
async fn get_credit_note_pdf(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Path(credit_note_id): Path<Uuid>,
) -> AppResult<Response> {
    scopes.require("invoices:read")?;
    let tenant = user.tenant();
    let note = state
        .service
        .get_credit_note(tenant, credit_note_id)
        .await?;
    let bytes = match crate::modules::billing::documents::read_issued(tenant.get(), credit_note_id)
        .await
    {
        Some(stored) => stored,
        None => {
            let issuer = state.service.tenant_issuer(tenant).await?;
            let credit_to = state
                .service
                .credit_to(tenant, note.company_id, note.invoice_id)
                .await?;
            let logo =
                crate::modules::billing::issuer::live_logo_bytes(tenant.get(), &issuer).await;
            crate::pdf::render(
                crate::modules::billing::documents::credit_note(&note, &issuer, &credit_to, logo),
                note.issue_date,
            )
            .await?
        }
    };
    Ok(pdf_response(
        bytes,
        &format!("{}.pdf", note.credit_note_number),
    ))
}

/// `GET /statements/pdf`, taking the same query as `GET /statements`.
///
/// Finance-gated like everything else in this file. An earlier change gated this one and
/// left the JSON route beside it ungated, because re-permissioning six existing
/// endpoints did not belong in a branding change; an earlier change closed that gap, so
/// the two answer a given role identically again.
// SPEC-13.126, SPEC-13.129
async fn get_statement_pdf(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(query): Query<StatementQuery>,
) -> AppResult<Response> {
    scopes.require("invoices:read")?;
    query.validate()?;
    let tenant = user.tenant();
    let statement = state.service.build_statement(tenant, &query).await?;
    // Current branding, deliberately: see the module header of
    // `billing::documents` for why a statement is not snapshotted.
    let issuer = state.service.tenant_issuer(tenant).await?;
    let account = state
        .service
        .statement_account(tenant, statement.company_id)
        .await?;
    let logo = crate::modules::billing::issuer::live_logo_bytes(tenant.get(), &issuer).await;
    // a statement stores nothing, so there is no issue
    // date to reuse; it is generated the moment this request is answered.
    let bytes = crate::pdf::render(
        crate::modules::billing::documents::statement(&statement, &issuer, &account, logo),
        chrono::Utc::now().date_naive(),
    )
    .await?;
    Ok(pdf_response(
        bytes,
        &format!(
            "statement-{}-{}.pdf",
            statement.period_start, statement.period_end
        ),
    ))
}

/// One place that says what a PDF response looks like, so the two routes above
/// cannot drift. `attachment`, because a browser handed a PDF with no
/// disposition renders it in place under an API URL.
fn pdf_response(bytes: Vec<u8>, filename: &str) -> Response {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/pdf".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                crate::utils::content_disposition::content_disposition(filename),
            ),
        ],
        bytes,
    )
        .into_response()
}

// ============================================================================
// product catalog
// ============================================================================

// SPEC-13.130
async fn list_products(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Query(filter): Query<ProductFilter>,
    Query(pagination): Query<PaginationParams>,
) -> AppResult<Json<PaginatedResponse<ProductResponse>>> {
    scopes.require("invoices:read")?;
    pagination.reject_unsupported_sort()?;
    filter.validate()?;
    let (products, total) = state
        .service
        .list_products(user.tenant(), &filter, &pagination)
        .await?;
    Ok(Json(PaginatedResponse::from_params(
        products,
        &pagination,
        total,
    )))
}

// SPEC-13.130
async fn get_product(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    Path(product_id): Path<Uuid>,
) -> AppResult<Json<ProductResponse>> {
    scopes.require("invoices:read")?;
    Ok(Json(
        state.service.get_product(user.tenant(), product_id).await?,
    ))
}

// SPEC-13.130
async fn create_product(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Json(request): Json<UpsertProductRequest>,
) -> AppResult<Json<ProductResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    Ok(Json(
        state
            .service
            .create_product(user.tenant(), &request, &ctx)
            .await?,
    ))
}

// SPEC-13.130
async fn update_product(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(product_id): Path<Uuid>,
    Json(request): Json<UpsertProductRequest>,
) -> AppResult<Json<ProductResponse>> {
    scopes.require("invoices:write")?;
    request.validate()?;
    Ok(Json(
        state
            .service
            .update_product(user.tenant(), product_id, &request, &ctx)
            .await?,
    ))
}

/// Deleting is for a product nothing has sold. One that has is refused with a
/// 409 naming the alternative, because retiring a sold product is
/// `is_active = false`: the documents that sold it still name it.
// SPEC-13.131
async fn delete_product(
    State(state): State<BillingRouterState>,
    RequireBilling { user, .. }: RequireBilling,
    _finance: RequireFinance,
    scopes: CallerScopes,
    ctx: crate::modules::audit::AuditCtx,
    Path(product_id): Path<Uuid>,
) -> AppResult<()> {
    scopes.require("invoices:write")?;
    state
        .service
        .delete_product(user.tenant(), product_id, &ctx)
        .await?;
    Ok(())
}

/// the payments and refunds behind an invoice, dual-plane.
/// The staff branch carries the billing module gate and the finance
/// role inline (`assert_staff_billing_finance`, listed in
/// `INLINE_STAFF_GATE`); the contact branch requires `invoices:read`
/// and folds the session's Company into the invoice lookup, so a
/// foreign invoice is the unknown-id 404 and its payments never
/// surface. Both arms answer the customer-safe subset: no agent
/// notes, no gateway ids, no provider payloads.
// SPEC-13.4, SPEC-13.6, SPEC-13.93
async fn list_invoice_payments(
    State(state): State<BillingRouterState>,
    RequireCallerContext(caller): RequireCallerContext,
    scopes: CallerScopes,
    axum::extract::Extension(db): axum::extract::Extension<Database>,
    axum::extract::Extension(settings): axum::extract::Extension<Arc<SettingsService>>,
    Path(invoice_id): Path<Uuid>,
) -> AppResult<Json<InvoiceLedgerResponse>> {
    scopes.require("invoices:read")?;
    let tenant = caller.tenant();
    let company_scope = match &caller {
        CallerContext::Staff(auth) => {
            assert_staff_billing_finance(auth, &settings).await?;
            None
        }
        CallerContext::Contact(session) => {
            caller.require_capability(caps::INVOICES_READ, &db).await?;
            Some(session.company_id)
        }
    };
    Ok(Json(
        state
            .service
            .invoice_ledger(tenant, invoice_id, company_scope)
            .await?,
    ))
}

#[cfg(test)]
mod finance_gate {
    /// Every handler in this file that takes the module gate takes the role
    /// gate too.
    ///
    /// The gap this closes was not one mistake, it was the same mistake three
    /// times: An earlier change added `list_credit_notes` and `get_credit_note`, an earlier change
    /// added `get_statement`, and an earlier change added `list_products` and
    /// `get_product`, each with `RequireBilling` alone. `lookup_tax_rate` had
    /// been that way since an earlier change. The effect was that a technician refused
    /// `GET /invoices` was served `GET /statements`, which carries the same
    /// invoice totals plus the whole payment history, which is the shape of
    /// defect an earlier change exists to have closed.
    ///
    /// Review had already let it through three times, so the rule is enforced
    /// rather than remembered. It reads this file's own source, the way
    /// `storage::tests::there_is_one_default_root` does, so a new route is
    /// caught by `cargo test --lib` with no script, recipe or CI step to add.
    ///
    /// [`UNGATED`] is the deliberate-exception list and is EMPTY. Adding to it
    /// means writing down why a financial read is open to every role, which is
    /// the conversation this guard exists to force.
    const UNGATED: &[&str] = &[];

    #[test]
    fn every_billing_handler_also_takes_the_finance_gate() {
        const SRC: &str = include_str!("routes.rs");

        let mut missing: Vec<&str> = Vec::new();
        let mut seen = 0usize;
        for chunk in SRC.split("async fn ").skip(1) {
            let Some((name, rest)) = chunk.split_once('(') else {
                continue;
            };
            // The argument list, which ends at the return arrow.
            let Some((args, _)) = rest.split_once(") ->") else {
                continue;
            };
            if !args.contains("RequireBilling") {
                continue;
            }
            seen += 1;
            if !args.contains("RequireFinance") && !UNGATED.contains(&name) {
                missing.push(name);
            }
        }

        assert!(
            seen > 20,
            "the scan found only {seen} gated handlers, so it has stopped \
             matching this file's shape and is no longer proving anything"
        );
        assert!(
            missing.is_empty(),
            "these handlers read financial data behind the module gate alone: \
             {missing:?}. Add `_finance: RequireFinance`, or add the name to \
             UNGATED with a comment saying why every role may read it."
        );
    }

    /// The dual-plane handlers whose staff branch carries the gate in the
    /// body rather than in the argument list (an earlier change added the
    /// seventh). They take
    /// `RequireCallerContext` because they serve the contact plane too, and
    /// stacking `RequireBilling` on top would resolve the caller twice.
    ///
    /// The list is exhaustive on purpose: adding an eighth is a deliberate
    /// act, because the inline form is the one that already lost the module
    /// gate once and the compiler cannot see the omission.
    const INLINE_STAFF_GATE: &[&str] = &[
        "get_invoice",
        // the aggregate `/invoices/summary` the dashboard Open
        // Invoices tile reads. Dual-plane like `list_invoices` below (staff
        // gets any status, a contact is scoped to their own company), so it
        // takes the same inline staff gate rather than `RequireBilling` /
        // `RequireFinance` as extractors. Position follows source order
        // (right after `get_invoice`) so the equality check reads cleanly.
        "invoices_summary",
        "list_invoices",
        "get_invoice_pdf",
        "pay_invoice",
        "get_invoice_payment_readiness",
        // the invoice ledger, the seventh dual-plane read.
        "list_invoice_payments",
    ];

    /// And every handler carries the MODULE gate, one way or the other
    ///.
    ///
    /// [`every_billing_handler_also_takes_the_finance_gate`] filters on
    /// `RequireBilling` before it asserts anything, so a handler carrying
    /// NEITHER gate was skipped rather than flagged, and the `seen > 20`
    /// tripwire stayed healthy on the other thirty. That is exactly how five
    /// invoice handlers came to serve a tenant with billing switched off: the
    /// dual-plane conversion replaced their extractors with an inline helper
    /// that reproduced only the role half.
    ///
    /// So this pass asserts the complement: every `async fn` in the file
    /// either takes `RequireBilling` in its argument list or calls
    /// `assert_staff_billing_finance` in its body, and the second set is
    /// exactly [`INLINE_STAFF_GATE`].
    #[test]
    fn every_billing_handler_carries_the_module_gate() {
        const SRC: &str = include_str!("routes.rs");
        // Stop at this module: it quotes `async fn ` as a literal, and unlike
        // the sibling scan this one has no `RequireBilling` filter to drop the
        // match for it.
        let handlers = SRC
            .split_once("mod finance_gate {")
            .map(|(before, _)| before)
            .expect("the guard module's own header is in this file");

        let mut ungated: Vec<&str> = Vec::new();
        let mut inline: Vec<&str> = Vec::new();
        for chunk in handlers.split("async fn ").skip(1) {
            let Some((name, rest)) = chunk.split_once('(') else {
                continue;
            };
            let Some((args, body)) = rest.split_once(") ->") else {
                continue;
            };
            // The helper itself is the gate, not a handler behind it.
            if name == "assert_staff_billing_finance" {
                continue;
            }
            if args.contains("RequireBilling") {
                continue;
            }
            if body.contains("assert_staff_billing_finance(") {
                inline.push(name);
            } else {
                ungated.push(name);
            }
        }

        assert!(
            ungated.is_empty(),
            "these handlers take no module gate at all, so a tenant with \
             billing disabled still reaches them: {ungated:?}. Add the \
             `RequireBilling` extractor, or call \
             `assert_staff_billing_finance` on the staff branch and add the \
             name to INLINE_STAFF_GATE."
        );
        assert_eq!(
            inline, INLINE_STAFF_GATE,
            "the set of handlers gating inline has changed. The inline form is \
             the one that lost the module gate in an earlier change, so a new member is \
             a decision to record here, not a drive-by."
        );
    }

    /// And the exception list stays empty until somebody argues otherwise.
    ///
    /// Two candidates were considered and gated in an earlier change. `products` is a
    /// price list, and the case for opening it is a technician quoting work -
    /// but `/quotes` is itself finance-gated, so that technician
    /// cannot build the quote either and the exception would buy nothing.
    /// `tax-rates/lookup` returns a rate by name from the same table whose CRUD
    /// routes beside it are gated, so leaving it open would have been an
    /// oversight rather than a decision.
    #[test]
    fn the_exception_list_is_empty() {
        assert!(
            UNGATED.is_empty(),
            "an exception was added without this test being revisited: {UNGATED:?}"
        );
    }
}

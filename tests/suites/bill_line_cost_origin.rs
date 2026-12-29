//! What a vendor bill was for: a bill line can name the asset or the ticket
//! that incurred it, and naming neither stays ordinary.
//!
//! The association is the part no external ledger can supply, which is why it
//! lives here at all (`docs/dev-docs/accounting-scope.md`): a ledger holds the
//! amount and the account, and only Mokosh knows which of its own records
//! caused the spend.
//!
//! Four claims, each with a failure mode worth catching:
//!
//! * A line naming neither reference is valid. A `NOT NULL` on either column
//!   would make the common case (an electricity bill) impossible, and that
//!   mistake would pass every other test in the subsystem.
//! * An id that is not there answers 404 naming which kind of thing was
//!   missing, rather than the 500 a bare `23503` produces.
//! * Deleting the asset clears the reference and keeps the bill. `CASCADE`
//!   would delete a financial record along with a retired machine, and
//!   `RESTRICT` would make retiring the machine depend on how its purchase was
//!   filed. Both are plausible readings of "link the two", and both are wrong.
//! * Deleting the vendor clears an asset's `license_vendor_id` the same way,
//!   for the same reason.

use crate::common;

use mokosh_test::mokosh_test;
use sqlx::PgPool;
use uuid::Uuid;

use chrono::NaiveDate;

use mokosh_server::modules::audit::AuditCtx;
use mokosh_server::modules::auth::TenantId;
use mokosh_server::modules::expenses::service::{
    BillLineInput, CreateBillRequest, ExpensesService, UpsertVendorRequest,
};
use mokosh_server::utils::error::AppError;
use mokosh_server::Database;

fn ctx() -> AuditCtx {
    AuditCtx::system(common::DEFAULT_TENANT_ID)
}

fn tenant() -> TenantId {
    TenantId::from_trusted(common::DEFAULT_TENANT_ID)
}

async fn seed_asset_type(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO asset_types (id, tenant_id, name, is_active) VALUES ($1, $2, $3, TRUE)",
    )
    .bind(id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind("Laptop")
    .execute(pool)
    .await
    .expect("seed asset type");
    id
}

async fn seed_asset(pool: &PgPool, company: Uuid, asset_type: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO assets (id, tenant_id, name, asset_type_id, company_id, status) \
         VALUES ($1, $2, $3, $4, $5, 'active')",
    )
    .bind(id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind("Replacement laptop")
    .bind(asset_type)
    .bind(company)
    .execute(pool)
    .await
    .expect("seed asset");
    id
}

fn bill_with(line: BillLineInput) -> CreateBillRequest {
    CreateBillRequest {
        vendor_id: Uuid::nil(),
        bill_number: Some("SUPPLIER-1".to_string()),
        issue_date: NaiveDate::from_ymd_opt(2026, 12, 23).unwrap(),
        due_date: None,
        currency: "USD".to_string(),
        notes: None,
        lines: vec![line],
    }
}

fn line_for(asset_id: Option<Uuid>, ticket_id: Option<Uuid>) -> BillLineInput {
    BillLineInput {
        category_id: None,
        asset_id,
        ticket_id,
        description: "One laptop".to_string(),
        quantity_hundredths: 100,
        unit_price_minor: 120_000,
        tax_minor: 0,
        position: 0,
    }
}

async fn vendor(svc: &ExpensesService, name: &str) -> Uuid {
    svc.create_vendor(
        tenant(),
        &UpsertVendorRequest {
            name: name.to_string(),
            account_number: None,
            default_currency: Some("USD".to_string()),
            notes: None,
        },
        &ctx(),
    )
    .await
    .expect("create vendor")
    .id
}

/// Most bill lines name nothing: an electricity bill is incurred by the
/// business, not by one machine or one ticket.
#[mokosh_test]
async fn a_line_naming_neither_an_asset_nor_a_ticket_is_valid(pool: PgPool) {
    let _ = common::seed_admin(&pool).await;
    let svc = ExpensesService::new(Database::from_pool(pool.clone()));
    let vendor_id = vendor(&svc, "Utility Co").await;

    let mut request = bill_with(line_for(None, None));
    request.vendor_id = vendor_id;
    let created = svc
        .create_bill(tenant(), &request, &ctx())
        .await
        .expect("a line naming neither reference is ordinary");

    assert_eq!(created.lines.len(), 1);
    assert_eq!(created.lines[0].asset_id, None);
    assert_eq!(created.lines[0].ticket_id, None);
}

/// An asset id the tenant does not hold is a fact about the request.
#[mokosh_test]
async fn an_unknown_asset_is_not_found(pool: PgPool) {
    let _ = common::seed_admin(&pool).await;
    let svc = ExpensesService::new(Database::from_pool(pool.clone()));
    let vendor_id = vendor(&svc, "Hardware Supplier").await;

    let mut request = bill_with(line_for(Some(Uuid::new_v4()), None));
    request.vendor_id = vendor_id;
    let result = svc.create_bill(tenant(), &request, &ctx()).await;

    match result {
        Err(AppError::NotFound(what)) => assert_eq!(what, "Asset"),
        other => panic!("expected NotFound(\"Asset\"), got {other:?}"),
    }
}

/// Same for a ticket, and the constraint name is what tells the two apart.
#[mokosh_test]
async fn an_unknown_ticket_is_not_found(pool: PgPool) {
    let _ = common::seed_admin(&pool).await;
    let svc = ExpensesService::new(Database::from_pool(pool.clone()));
    let vendor_id = vendor(&svc, "Parts Supplier").await;

    let mut request = bill_with(line_for(None, Some(Uuid::new_v4())));
    request.vendor_id = vendor_id;
    let result = svc.create_bill(tenant(), &request, &ctx()).await;

    match result {
        Err(AppError::NotFound(what)) => assert_eq!(what, "Ticket"),
        other => panic!("expected NotFound(\"Ticket\"), got {other:?}"),
    }
}

/// Retiring a machine must not take the record of what it cost.
#[mokosh_test]
async fn deleting_the_asset_clears_the_line_and_keeps_the_bill(pool: PgPool) {
    let _ = common::seed_admin(&pool).await;
    let svc = ExpensesService::new(Database::from_pool(pool.clone()));
    let company = common::seed_company(&pool).await;
    let asset_type = seed_asset_type(&pool).await;
    let asset = seed_asset(&pool, company, asset_type).await;
    let vendor_id = vendor(&svc, "Laptop Supplier").await;

    let mut request = bill_with(line_for(Some(asset), None));
    request.vendor_id = vendor_id;
    let created = svc
        .create_bill(tenant(), &request, &ctx())
        .await
        .expect("create the bill against the asset");
    assert_eq!(created.lines[0].asset_id, Some(asset));

    sqlx::query("DELETE FROM assets WHERE tenant_id = $1 AND id = $2")
        .bind(common::DEFAULT_TENANT_ID)
        .bind(asset)
        .execute(&pool)
        .await
        .expect("delete the asset");

    let after = svc
        .get_bill(tenant(), created.bill.id)
        .await
        .expect("the bill survives its asset");
    assert_eq!(after.lines.len(), 1, "the line is still there");
    assert_eq!(
        after.lines[0].asset_id, None,
        "the reference is cleared, not cascaded"
    );
    assert_eq!(
        after.lines[0].total_minor, created.lines[0].total_minor,
        "the money is untouched"
    );
}

/// The asset's licence vendor is a reference now, and it behaves the same way
/// under deletion: the string stays, the reference clears.
#[mokosh_test]
async fn deleting_the_vendor_clears_an_assets_license_vendor_id(pool: PgPool) {
    let _ = common::seed_admin(&pool).await;
    let svc = ExpensesService::new(Database::from_pool(pool.clone()));
    let company = common::seed_company(&pool).await;
    let asset_type = seed_asset_type(&pool).await;
    let asset = seed_asset(&pool, company, asset_type).await;
    let vendor_id = vendor(&svc, "Licence Reseller").await;

    sqlx::query(
        "UPDATE assets SET license_vendor = $3, license_vendor_id = $4 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(common::DEFAULT_TENANT_ID)
    .bind(asset)
    .bind("Licence Reseller")
    .bind(vendor_id)
    .execute(&pool)
    .await
    .expect("link the asset to its licence vendor");

    svc.delete_vendor(tenant(), vendor_id, &ctx())
        .await
        .expect("a vendor with no bill deletes");

    let (string, reference): (Option<String>, Option<Uuid>) = sqlx::query_as(
        "SELECT license_vendor, license_vendor_id FROM assets WHERE tenant_id = $1 AND id = $2",
    )
    .bind(common::DEFAULT_TENANT_ID)
    .bind(asset)
    .fetch_one(&pool)
    .await
    .expect("read the asset back");

    assert_eq!(
        string.as_deref(),
        Some("Licence Reseller"),
        "the free-text name is kept: it is what a human wrote"
    );
    assert_eq!(reference, None, "the reference is cleared, not cascaded");
}

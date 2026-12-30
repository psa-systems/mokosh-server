//! The five invoice-issuer mapping upserts (`upsert_vendor_mapping`,
//! `upsert_customer_mapping`, `upsert_product_mapping`,
//! `upsert_user_mapping`, `upsert_expense_account_mapping`) answer
//! `NotFound` for a target id that exists in a sibling tenant,
//! identically to a target id that exists nowhere.
//!
//! Without the tenant-scoped INSERT ... SELECT in the service, the bare
//! FK check runs with RLS bypassed and the sibling tenant's id inserts
//! fine, turning the surface into a cross-tenant existence oracle. The
//! walk-all-five shape pins every upsert at once: four routes staying
//! right while the fifth drifted would read as "mostly fixed", and
//! nothing else in the tree reports it.

use crate::common;

use mokosh_server::db::Database;
use mokosh_server::modules::auth::TenantId;
use mokosh_server::modules::billing::invoice_issuer::InvoiceProviderKind;
use mokosh_server::modules::billing::invoice_issuer_mappings::InvoiceIssuerMappingService;
use mokosh_server::utils::error::AppError;
use mokosh_test::mokosh_test;
use sqlx::PgPool;
use uuid::Uuid;

const PROVIDER: InvoiceProviderKind = InvoiceProviderKind::Xero;
const EXTERNAL: &str = "external-id-fixture";

/// A mapping upsert that names a target in another tenant answers
/// `NotFound(entity)` with the same noun a non-existent id would get.
#[mokosh_test]
async fn a_sibling_tenant_target_is_not_found_on_every_upsert(pool: PgPool) {
    let tenant_a = TenantId::from_trusted(common::DEFAULT_TENANT_ID);
    let (tenant_b_raw, user_b_id, _email, _password) =
        common::seed_tenant_with_admin(&pool, "pms-1827-sibling").await;

    // Seed one row of each target table in tenant B, so tenant A's
    // upsert has a real sibling id to try.
    let vendor_b_id = Uuid::new_v4();
    sqlx::query("INSERT INTO vendors (id, tenant_id, name) VALUES ($1, $2, 'Vendor B')")
        .bind(vendor_b_id)
        .bind(tenant_b_raw)
        .execute(&pool)
        .await
        .expect("seed tenant-B vendor");

    let company_b_id = Uuid::new_v4();
    sqlx::query("INSERT INTO companies (id, tenant_id, name) VALUES ($1, $2, 'Company B')")
        .bind(company_b_id)
        .bind(tenant_b_raw)
        .execute(&pool)
        .await
        .expect("seed tenant-B company");

    let product_b_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, tenant_id, name, unit_price) VALUES ($1, $2, 'Product B', 1.00)",
    )
    .bind(product_b_id)
    .bind(tenant_b_raw)
    .execute(&pool)
    .await
    .expect("seed tenant-B product");

    let category_b_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO expense_categories (id, tenant_id, name) VALUES ($1, $2, 'Category B')",
    )
    .bind(category_b_id)
    .bind(tenant_b_raw)
    .execute(&pool)
    .await
    .expect("seed tenant-B expense category");

    let app_pool = common::build_app_role_pool(&pool).await;
    let db = Database::from_pools(app_pool, pool.clone());
    let service = InvoiceIssuerMappingService::new(db);

    // Each cross-tenant upsert: expect NotFound with the entity noun.
    let err = service
        .upsert_vendor_mapping(tenant_a, PROVIDER, vendor_b_id, EXTERNAL)
        .await
        .expect_err("cross-tenant vendor upsert must refuse");
    assert!(
        matches!(err, AppError::NotFound(ref what) if what == "Vendor"),
        "upsert_vendor_mapping cross-tenant must be NotFound(\"Vendor\"), got {err:?}"
    );

    let err = service
        .upsert_customer_mapping(tenant_a, PROVIDER, company_b_id, EXTERNAL)
        .await
        .expect_err("cross-tenant company upsert must refuse");
    assert!(
        matches!(err, AppError::NotFound(ref what) if what == "Company"),
        "upsert_customer_mapping cross-tenant must be NotFound(\"Company\"), got {err:?}"
    );

    let err = service
        .upsert_product_mapping(tenant_a, PROVIDER, product_b_id, EXTERNAL)
        .await
        .expect_err("cross-tenant product upsert must refuse");
    assert!(
        matches!(err, AppError::NotFound(ref what) if what == "Product"),
        "upsert_product_mapping cross-tenant must be NotFound(\"Product\"), got {err:?}"
    );

    let err = service
        .upsert_user_mapping(tenant_a, PROVIDER, user_b_id, EXTERNAL)
        .await
        .expect_err("cross-tenant user upsert must refuse");
    assert!(
        matches!(err, AppError::NotFound(ref what) if what == "User"),
        "upsert_user_mapping cross-tenant must be NotFound(\"User\"), got {err:?}"
    );

    let err = service
        .upsert_expense_account_mapping(tenant_a, PROVIDER, category_b_id, EXTERNAL)
        .await
        .expect_err("cross-tenant expense category upsert must refuse");
    assert!(
        matches!(err, AppError::NotFound(ref what) if what == "Expense category"),
        "upsert_expense_account_mapping cross-tenant must be NotFound(\"Expense category\"), got {err:?}"
    );

    // Nothing landed in any mapping table. A subtle regression (one
    // upsert inserting while the others refuse) would still trip here
    // because every id is counted separately.
    for (table, column, id) in [
        ("invoice_issuer_vendor_mappings", "vendor_id", vendor_b_id),
        (
            "invoice_issuer_company_mappings",
            "company_id",
            company_b_id,
        ),
        (
            "invoice_issuer_product_mappings",
            "product_id",
            product_b_id,
        ),
        ("invoice_issuer_user_mappings", "user_id", user_b_id),
        (
            "invoice_issuer_expense_account_mappings",
            "category_id",
            category_b_id,
        ),
    ] {
        let q = format!("SELECT COUNT(*) FROM {table} WHERE {column} = $1");
        let count: i64 = sqlx::query_scalar(&q)
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("count mapping rows");
        assert_eq!(count, 0, "no cross-tenant row must land in {table}");
    }
}

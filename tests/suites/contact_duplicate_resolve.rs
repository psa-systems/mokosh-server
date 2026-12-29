//! Pre-migrator contact dedupe: pre-existing duplicates under the same
//! (tenant, company, first, last, email) tuple must be merged into the
//! oldest row so migration 303's UNIQUE index creation succeeds.
//!
//! The test suite runs against a schema where 303 has already shipped, so
//! the UNIQUE index is dropped, duplicates are seeded, the resolver is
//! called, and the index is re-created to prove no violations remain.

use crate::common;

use mokosh_server::db::contact_duplicate_resolve::resolve_contact_duplicates;
use mokosh_test::mokosh_test;
use sqlx::PgPool;
use uuid::Uuid;

const UNIQUE_INDEX_SQL: &str = "CREATE UNIQUE INDEX contacts_unique_name_email_company \
    ON contacts (tenant_id, company_id, LOWER(first_name), LOWER(last_name), LOWER(email)) \
    WHERE email IS NOT NULL AND company_id IS NOT NULL";

async fn drop_unique_index(pool: &PgPool) {
    sqlx::query("DROP INDEX IF EXISTS contacts_unique_name_email_company")
        .execute(pool)
        .await
        .expect("drop unique index");
}

async fn create_unique_index(pool: &PgPool) {
    sqlx::query(UNIQUE_INDEX_SQL)
        .execute(pool)
        .await
        .expect("re-create unique index (duplicates must be gone)");
}

async fn insert_contact_at(
    pool: &PgPool,
    company_id: Uuid,
    first: &str,
    last: &str,
    email: &str,
    created_at_offset_seconds: i64,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO contacts (id, tenant_id, company_id, first_name, last_name, email, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, NOW() + make_interval(secs => $7))
        "#,
    )
    .bind(id)
    .bind(common::DEFAULT_TENANT_ID)
    .bind(company_id)
    .bind(first)
    .bind(last)
    .bind(email)
    .bind(created_at_offset_seconds as f64)
    .execute(pool)
    .await
    .expect("seed contact");
    id
}

#[mokosh_test]
async fn clean_database_is_a_no_op(pool: PgPool) {
    let (groups, rows) = resolve_contact_duplicates(&pool)
        .await
        .expect("resolve on clean db");
    assert_eq!(groups, 0, "no groups expected on clean db");
    assert_eq!(rows, 0, "no rows merged expected on clean db");
}

#[mokosh_test]
async fn merges_exact_match_duplicates_into_the_oldest_row(pool: PgPool) {
    drop_unique_index(&pool).await;

    let company = common::seed_company_named(&pool, "zz-dedupe Acme").await;

    let keeper = insert_contact_at(&pool, company, "Jane", "Doe", "jane@example.com", -60).await;
    let loser = insert_contact_at(&pool, company, "jane", "doe", "JANE@example.com", 60).await;

    let (groups, rows) = resolve_contact_duplicates(&pool)
        .await
        .expect("resolve exact-match duplicates");
    assert_eq!(groups, 1, "one duplicate group expected");
    assert_eq!(rows, 1, "one loser row merged expected");

    let remaining: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM contacts WHERE company_id = $1 AND LOWER(email) = 'jane@example.com'",
    )
    .bind(company)
    .fetch_all(&pool)
    .await
    .expect("read surviving rows");
    assert_eq!(remaining, vec![keeper], "oldest row survives");

    let loser_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM contacts WHERE id = $1")
        .bind(loser)
        .fetch_one(&pool)
        .await
        .expect("count loser");
    assert_eq!(loser_rows, 0, "loser row was deleted");

    create_unique_index(&pool).await;
}

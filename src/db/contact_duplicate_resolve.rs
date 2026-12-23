//! Pre-migrator self-heal for pre-existing contact duplicates that would
//! block migration 303's `contacts_unique_name_email_company` UNIQUE index.
//!
//! Migration 303 adds a partial UNIQUE index on
//! `(tenant_id, company_id, LOWER(first_name), LOWER(last_name), LOWER(email))`
//! where `email IS NOT NULL AND company_id IS NOT NULL`. PostgreSQL refuses
//! `CREATE UNIQUE INDEX` when rows already violate that key, and the migrator
//! then crashloops the whole api. This module runs before the migrator and,
//! for every duplicate group, keeps the oldest row (smallest `created_at`,
//! tie-broken by smallest `id`), reparents every FK column referencing
//! `contacts.id` (enumerated from `pg_catalog`) from the losers to the
//! keeper, then deletes the losers. All in one transaction.
//!
//! Scope is deliberately narrow: only rows that match on the five columns
//! migration 303 is about to add the UNIQUE index on, where "they are the
//! same contact" is the invariant itself. Nothing broader.
//!
//! Idempotent: a group with one row is skipped; a steady-state boot finds
//! no groups and does nothing. Delete this module and its `main.rs` call
//! once every deployed instance has booted on it.

use sqlx::PgPool;
use uuid::Uuid;

use crate::utils::error::{AppError, AppResult};

/// Pre-migrator reconciliation: merge every exact-match contact duplicate
/// group into its oldest member so migration 303's UNIQUE index creation
/// succeeds. Returns the number of (groups, loser rows merged) on success.
pub async fn resolve_contact_duplicates(pool: &PgPool) -> AppResult<(u64, u64)> {
    // The contacts table may not exist yet on a brand-new database that
    // has never run the initial schema migration. A clean boot there hits
    // migration 004 first; nothing to reconcile.
    let contacts_present: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_name = 'contacts')",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| AppError::Database(format!("probe contacts table: {e}")))?;

    if !contacts_present {
        tracing::debug!("contact duplicate resolve: contacts table not yet created, skipping");
        return Ok((0, 0));
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| AppError::Database(format!("begin tx: {e}")))?;

    // Each row is the ordered id list of one duplicate group; first id is the keeper.
    let groups: Vec<Vec<Uuid>> = sqlx::query_scalar(
        r#"
        SELECT ARRAY_AGG(id ORDER BY created_at, id)
        FROM contacts
        WHERE email IS NOT NULL AND company_id IS NOT NULL
        GROUP BY tenant_id, company_id, LOWER(first_name), LOWER(last_name), LOWER(email)
        HAVING COUNT(*) > 1
        "#,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AppError::Database(format!("find duplicate groups: {e}")))?;

    if groups.is_empty() {
        tracing::debug!("contact duplicate resolve: no pre-existing duplicates");
        tx.commit()
            .await
            .map_err(|e| AppError::Database(format!("commit no-op tx: {e}")))?;
        return Ok((0, 0));
    }

    // Single-column FK columns referencing contacts.id, across the whole schema.
    // Dynamic lookup survives new child tables added later without changes here.
    let fks: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT
            c.conrelid::regclass::text AS table_name,
            a.attname::text            AS column_name
        FROM pg_constraint c
        JOIN pg_attribute a
          ON a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey)
        WHERE c.contype = 'f'
          AND c.confrelid = 'contacts'::regclass
          AND array_length(c.conkey, 1) = 1
        "#,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| AppError::Database(format!("enumerate contact FKs: {e}")))?;

    let mut merged_groups = 0u64;
    let mut merged_rows = 0u64;

    for ids in groups {
        let (keeper_ref, losers_slice) = ids
            .split_first()
            .expect("HAVING COUNT(*) > 1 guarantees >= 2 ids");
        let keeper = *keeper_ref;
        let losers: Vec<Uuid> = losers_slice.to_vec();

        for (table, col) in &fks {
            let quoted_table = quote_identifier(table);
            let quoted_col = quote_identifier(col);
            let savepoint = format!("sp_contact_merge_{merged_groups}");

            sqlx::query(&format!("SAVEPOINT {savepoint}"))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(format!("savepoint {savepoint}: {e}")))?;

            let update = format!(
                r#"UPDATE {quoted_table} SET {quoted_col} = $1 WHERE {quoted_col} = ANY($2)"#
            );
            match sqlx::query(&update)
                .bind(keeper)
                .bind(&losers)
                .execute(&mut *tx)
                .await
            {
                Ok(_) => {
                    sqlx::query(&format!("RELEASE SAVEPOINT {savepoint}"))
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| AppError::Database(format!("release {savepoint}: {e}")))?;
                }
                Err(sqlx::Error::Database(dbe)) if dbe.code().as_deref() == Some("23505") => {
                    // Keeper already has an equivalent child row on a UNIQUE constraint.
                    // Keeper prevails; drop the loser's row for this table.
                    sqlx::query(&format!("ROLLBACK TO SAVEPOINT {savepoint}"))
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| AppError::Database(format!("rollback {savepoint}: {e}")))?;

                    let delete =
                        format!(r#"DELETE FROM {quoted_table} WHERE {quoted_col} = ANY($1)"#);
                    sqlx::query(&delete)
                        .bind(&losers)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            AppError::Database(format!(
                                "delete loser rows from {table}.{col} on UNIQUE conflict: {e}"
                            ))
                        })?;

                    sqlx::query(&format!("RELEASE SAVEPOINT {savepoint}"))
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| AppError::Database(format!("release {savepoint}: {e}")))?;

                    tracing::info!(
                        table = %table,
                        column = %col,
                        "contact duplicate resolve: keeper's rows prevailed over loser's on this UNIQUE child"
                    );
                }
                Err(e) => {
                    return Err(AppError::Database(format!(
                        "reparent {table}.{col} to keeper {keeper}: {e}"
                    )));
                }
            }
        }

        sqlx::query("DELETE FROM contacts WHERE id = ANY($1)")
            .bind(&losers)
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(format!("delete loser contacts: {e}")))?;

        tracing::info!(
            keeper = %keeper,
            losers = ?losers,
            n_losers = losers.len(),
            "contact duplicate resolve: merged loser(s) into keeper"
        );

        merged_groups += 1;
        merged_rows += losers.len() as u64;
    }

    tx.commit()
        .await
        .map_err(|e| AppError::Database(format!("commit: {e}")))?;

    tracing::info!(
        groups = merged_groups,
        rows_merged = merged_rows,
        "contact duplicate resolve: finished"
    );

    Ok((merged_groups, merged_rows))
}

/// Quote a `pg_catalog`-sourced identifier for interpolation into an SQL
/// statement, doubling any embedded `"` as PostgreSQL requires.
fn quote_identifier(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len() + 2);
    out.push('"');
    for c in ident.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

//! PMS-1254: one migrated template per migration set, cloned per test.
//!
//! This crate is what `#[mokosh_test]` expands into, and it re-exports the
//! attribute so a test binary names one dependency. The split is forced: a
//! proc-macro crate can export nothing but macros, so the runtime half has to
//! live somewhere else, and a crate rather than another `tests/common`
//! module because nine test files carry no `mod common;` and pulling the
//! whole harness into them would be dead code in each.
//!
//! `#[sqlx::test]` creates a database per test and applies every migration
//! into it. With 243 migrations that is a second or more of Postgres work per
//! test, repeated for every test in the suite to produce an identical schema.
//! `CREATE DATABASE ... TEMPLATE` copies a migrated database in roughly a
//! tenth of the time, and because nextest gives each test its own process,
//! the thing being reused has to live in Postgres rather than in memory.
//!
//! Three properties are worth stating, because each is a way this could go
//! quietly wrong.
//!
//! **The template is named after the migrations it contains.** The name is a
//! digest over the EMBEDDED migration set, the same one that fills it, so
//! editing or adding a migration produces a different template rather than
//! reusing a stale schema. A suite that silently ran against last week's
//! schema would be worse than a slow one, and PMS-1398 is what happens when
//! the name and the contents are read from two places: the name came from a
//! runtime walk of `migrations/` while the contents came from `sqlx::migrate!`,
//! which embeds at compile time, so a binary that predated a new migration
//! built the old schema under the new name and `ensure_template`, which trusts
//! a name that exists, never rebuilt it. `build.rs` is the other half of that
//! fix: `sqlx::migrate!` does not register the directory as a build dependency
//! on stable, so nothing otherwise recompiles this crate when a migration
//! lands.
//!
//! **A half-built template is never usable.** It is built under a
//! `_building` name and renamed only once every migration has applied, so a
//! process killed part-way through leaves a carcass that the next run drops,
//! not a template that looks finished.
//!
//! **Only one process builds it.** The build runs under a session-level
//! advisory lock on a fixed key, so the first test to arrive builds while the
//! rest wait, and they then clone.

use std::time::Duration;

use sqlx::migrate::{Migration, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, Executor, PgConnection, PgPool};

// SPEC-2.5
pub use mokosh_test_macros::mokosh_test;

// SPEC-2.268
/// The runtime the attribute runs a body on: current-thread with every driver
/// enabled, which is what `sqlx::rt::test_block_on` builds, so a body that
/// spawns or sleeps behaves as it did under `#[sqlx::test]`.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to start the test runtime")
}

// SPEC-2.270
/// Close the pool the body was handed, naming the test if it held on. The
/// ten-second bound and the wording are `#[sqlx::test]`'s, because a suite
/// that leaked a pool should report it the same way it did before.
pub async fn close_pool(pool: &PgPool, test_path: &str) {
    if tokio::time::timeout(Duration::from_secs(10), pool.close())
        .await
        .is_err()
    {
        eprintln!("test {test_path} held onto Pool after exiting");
    }
}

// SPEC-1.17 SPEC-2.271
/// Tidy up after a case, on a runtime of its own.
///
/// The attribute drops the test's runtime before calling this, which is what
/// actually releases the database: a body that boots the API spawns an axum
/// server, and that task holds its connection until it is dropped, so a close
/// of the pool alone leaves a backend sitting idle on the database and
/// Postgres refuses to drop a database anything is connected to. Nothing of
/// the test survives into here, so this needs its own runtime to run the drop
/// on.
pub fn finish(db: TestDatabase, passed: bool) {
    if !passed {
        // KEPT when the body panicked, which is what `#[sqlx::test]` does and
        // the only reason a failing test can be inspected afterwards.
        db.keep_for_inspection();
        return;
    }
    runtime().block_on(db.drop_database());
}

// SPEC-2.277
/// The advisory-lock key the template build serialises on. Arbitrary but
/// fixed, and namespaced to this repository so it cannot collide with a lock
/// the application takes (`pg_advisory_lock` shares one space per cluster).
const BUILD_LOCK_KEY: i64 = 0x6d6f6b6f_73685f31;

/// Serialises CREATE DATABASE FROM TEMPLATE across the cluster. Postgres
/// rejects a second clone with SQLSTATE 55006 ("source database is being
/// accessed by other users") while the first one is still running. The
/// retry-backoff loop alone is not enough: under nextest the second clone has
/// already issued its CREATE DATABASE before the first finishes, and the
/// exponential backoff exhausts its budget inside one slow clone. A
/// session-level advisory lock makes the clones happen one at a time within
/// the cluster, which is what Postgres enforces anyway; the retry loop stays
/// as defense in depth for processes that have not yet taken the lock.
const CLONE_LOCK_KEY: i64 = 0x6d6f6b6f_73685f32;

/// How long a test database may take to appear before we give up. A clone is
/// ~100ms; a template build is a second or two plus however long the caller
/// waited for the lock.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

// Half of sqlx's default pool cap. Each test body uses one or two active
// connections at a time; capping at 5 holds the per-shard peak at
// 2 x 5 = 10 test backends plus a transient admin, well under Postgres'
// default max_connections=100 and well clear of the pool-timeout window
// the Alpine CI service exhausted under load.
const TEST_POOL_MAX_CONNECTIONS: u32 = 5;

/// How long the tidy-up waits for the last backend to go before it calls a
/// still-occupied database a real leak. See [`TestDatabase::drop_database`]
/// for why it waits rather than forces.
const DROP_ATTEMPTS: u32 = 60;
const DROP_RETRY_DELAY: Duration = Duration::from_millis(50);

// A peer's clone briefly holds the template, so Postgres returns 55006 ("source
// database is being accessed by other users") under concurrent shards; wait and
// retry rather than failing the test outright.
const CLONE_RETRY_ATTEMPTS: u32 = 3;
const CLONE_RETRY_DELAY: Duration = Duration::from_millis(100);

/// A database cloned from the template, owned by one test.
pub struct TestDatabase {
    name: String,
    admin_url: String,
    pool: PgPool,
}

impl TestDatabase {
    /// The pool the test body runs against.
    pub fn pool(&self) -> PgPool {
        self.pool.clone()
    }

    // SPEC-2.272
    /// Drop the database, once nothing is on it any more.
    ///
    /// Deliberately NOT `WITH (FORCE)`, and the wait is done here rather than
    /// by `DROP DATABASE` itself for two different reasons. Forcing would
    /// terminate whatever still holds a session instead of saying so, which
    /// turns a test that leaked a connection into a test that passes quietly.
    /// And `DROP DATABASE` waits a fixed five seconds before it refuses, so
    /// letting it discover a backend that is on its way out costs five seconds
    /// per test; polling `pg_stat_activity` costs a millisecond and answers
    /// the moment the backend is gone.
    ///
    /// Something can still be there: the caller drops the test's runtime
    /// first, which closes the sockets, but Postgres reaps the backends a
    /// moment later. A database still occupied when the wait runs out is left
    /// standing with its occupants named, because that is a connection the
    /// body really did leave open and the name printed here is the thread to
    /// pull on.
    pub async fn drop_database(&self) {
        let Ok(mut admin) = PgConnection::connect(&self.admin_url).await else {
            eprintln!("could not connect to drop test database {}", self.name);
            return;
        };

        let mut holders = self.sessions_on(&mut admin).await;
        for _ in 0..DROP_ATTEMPTS {
            if holders.is_empty() {
                break;
            }
            tokio::time::sleep(DROP_RETRY_DELAY).await;
            holders = self.sessions_on(&mut admin).await;
        }
        if !holders.is_empty() {
            eprintln!(
                "test database {} still has sessions on it, so it is left in \
                 place rather than forced away: {holders:?}",
                self.name
            );
            return;
        }

        if let Err(e) = admin
            .execute(format!(r#"DROP DATABASE IF EXISTS "{}""#, self.name).as_str())
            .await
        {
            eprintln!("failed to drop test database {}: {e}", self.name);
        }
    }

    /// Who is connected, named well enough to identify the owner: the role,
    /// what it is doing and the last statement it ran.
    async fn sessions_on(&self, admin: &mut PgConnection) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT format('%s/%s/%s', usename, state, left(query, 60)) \
             FROM pg_stat_activity WHERE datname = $1",
        )
        .bind(&self.name)
        .fetch_all(&mut *admin)
        .await
        .unwrap_or_default()
    }

    /// Leave the database in place and say where it is. Called when the body
    /// panicked, so the state that failed can be inspected.
    pub fn keep_for_inspection(&self) {
        eprintln!(
            "test database kept for inspection: {} (drop it with: DROP DATABASE \"{}\")",
            self.name, self.name
        );
    }

    /// Emit a one-line pool-exhaustion diagnostic. Call from a test body
    /// that hit `sqlx::Error::PoolTimedOut` so the log carries the pool
    /// fill, admin-backend count, and nextest worker tag at the moment of
    /// the failure. Takes `&self` rather than `&PgPool` so it can also hit
    /// `pg_stat_activity` with the maintenance URL the pool was built from.
    pub async fn pool_diag(&self, context: &str) {
        let pool = &self.pool;
        let backends = count_mokosh_backends(&self.admin_url).await;
        eprintln!(
            "MOKOSH_TEST_POOL_DIAG {context} db={} size={}/{} idle={} worker={} backends_by_db={:?}",
            self.name,
            pool.size(),
            TEST_POOL_MAX_CONNECTIONS,
            pool.num_idle(),
            nextest_worker_tag(),
            backends,
        );
    }
}

// SPEC-2.279
/// Build the template if it is not there yet, and answer its name.
///
/// Called on its own by `integration.yml` and `just test-integration` before
/// the suite runs, so the migrations are applied by a step of the job rather
/// than by whichever test process happened to arrive first, and so the line
/// naming the template lands in the job log instead of inside one test case's
/// captured output. [`acquire`] calls the same thing, so a run that skips the
/// step still works; it just does the build under the lock with the rest of
/// the suite waiting.
pub async fn ensure_template_built() -> String {
    let base = database_url();
    let template = template_name();
    ensure_template(&maintenance_url(&base), &template).await;
    template
}

/// A fresh database for `test_path`, cloned from the migrated template,
/// building the template first if this is the process that gets there first.
pub async fn acquire(test_path: &str) -> TestDatabase {
    let base = database_url();
    let admin_url = maintenance_url(&base);
    let template = template_name();

    ensure_template(&admin_url, &template).await;

    // SPEC-2.273
    let name = test_database_name(test_path);
    let mut admin = PgConnection::connect(&admin_url)
        .await
        .expect("connect to the maintenance database");
    // Serialise the clone across the cluster so peer processes queue on the
    // lock instead of racing Postgres' own source-database guard.
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(CLONE_LOCK_KEY)
        .execute(&mut admin)
        .await
        .expect("take the template clone lock");
    let stmt = format!(r#"CREATE DATABASE "{name}" TEMPLATE "{template}""#);
    let mut attempt: u32 = 0;
    let clone_result = loop {
        match admin.execute(stmt.as_str()).await {
            Ok(_) => break Ok(()),
            Err(sqlx::Error::Database(e))
                if e.code().as_deref() == Some("55006") && attempt + 1 < CLONE_RETRY_ATTEMPTS =>
            {
                tokio::time::sleep(CLONE_RETRY_DELAY * (1u32 << attempt)).await;
                attempt += 1;
            }
            Err(e) => break Err(e),
        }
    };
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(CLONE_LOCK_KEY)
        .execute(&mut admin)
        .await;
    if let Err(e) = clone_result {
        panic!("clone {name} from template {template}: {e}");
    }
    // Close the admin connection synchronously before opening the test pool.
    // `drop(admin)` only schedules a background close task; under nextest with
    // 2 parallel test processes per shard the background task can race the
    // next test's maintenance connection, and the backend lingers in
    // pg_stat_activity against the maintenance DB long enough that CREATE
    // DATABASE serialization queue times grow. Closing synchronously keeps
    // peak maintenance-backend count at 1 per test process.
    admin.close().await.ok();

    let pool_name = name.clone();
    let pool = PgPoolOptions::new()
        .max_connections(TEST_POOL_MAX_CONNECTIONS)
        .acquire_timeout(CONNECT_TIMEOUT)
        // Diagnostic hook for pool-exhaustion flake investigation. Fires
        // every time sqlx opens a new backend into the test pool; the log
        // line captures (pool fill, worker id, test db). Enabled when
        // MOKOSH_TEST_POOL_DIAG=1 to keep the normal suite quiet.
        .after_connect(move |_conn, meta| {
            let db = pool_name.clone();
            Box::pin(async move {
                if pool_diag_enabled() {
                    eprintln!(
                        "MOKOSH_TEST_POOL_DIAG after_connect db={} conn_age_ms={} idle_since_ms={:?} worker={}",
                        db,
                        meta.age.as_millis(),
                        meta.idle_for.as_millis(),
                        nextest_worker_tag(),
                    );
                }
                Ok(())
            })
        })
        .connect_with(connect_options(&base, &name))
        .await
        .unwrap_or_else(|e| panic!("connect to test database {name}: {e}"));

    TestDatabase {
        name,
        admin_url,
        pool,
    }
}

/// Whether to emit the pool-exhaustion diagnostic. Opt-in via
/// `MOKOSH_TEST_POOL_DIAG=1` so the normal suite log stays quiet.
fn pool_diag_enabled() -> bool {
    matches!(
        std::env::var("MOKOSH_TEST_POOL_DIAG").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

/// A short tag identifying the nextest worker process that owns this test,
/// for correlating pool-timeout failures across shards. nextest exports
/// these env vars on each test process; outside nextest the fields fall
/// back to the pid so the log line stays interpretable.
fn nextest_worker_tag() -> String {
    let pid = std::process::id();
    let run_id = std::env::var("NEXTEST_RUN_ID").unwrap_or_default();
    let test_group = std::env::var("NEXTEST_TEST_GROUP").unwrap_or_default();
    match (run_id.is_empty(), test_group.is_empty()) {
        (true, true) => format!("pid={pid}"),
        (true, false) => format!("pid={pid},group={test_group}"),
        (false, true) => format!("pid={pid},run={run_id}"),
        (false, false) => format!("pid={pid},run={run_id},group={test_group}"),
    }
}

/// Count mokosh-test backends currently connected to Postgres, split by
/// their `datname`. Used by `TestDatabase::pool_diag` on a failure path.
async fn count_mokosh_backends(admin_url: &str) -> Vec<(String, i64)> {
    let Ok(mut conn) = PgConnection::connect(admin_url).await else {
        return Vec::new();
    };
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT datname, count(*) FROM pg_stat_activity \
         WHERE datname LIKE 'mokosh\\_t\\_%' ESCAPE '\\' \
            OR datname LIKE 'mokosh\\_tpl\\_%' ESCAPE '\\' \
            OR datname = 'postgres' \
         GROUP BY datname ORDER BY datname",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap_or_default();
    let _ = conn.close().await;
    rows
}

/// Build the template if it is not there, under an advisory lock so only one
/// process does it. Returns once a template of this exact name exists.
async fn ensure_template(admin_url: &str, template: &str) {
    let mut admin = PgConnection::connect(admin_url)
        .await
        .expect("connect to the maintenance database");

    if database_exists(&mut admin, template).await {
        // Explicit synchronous close on the hot path. The default
        // `PgConnection::drop` schedules an async close task that may not
        // run before the next step opens its own admin connection; closing
        // here holds peak maintenance-backend count to one per test process.
        admin.close().await.ok();
        return;
    }

    // Session-level, so it is held across the statements below and released when this connection closes, including if the process dies.
    // SPEC-2.277
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(BUILD_LOCK_KEY)
        .execute(&mut admin)
        .await
        .expect("take the template build lock");

    // Re-check: a peer may have built it while we waited.
    if database_exists(&mut admin, template).await {
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(BUILD_LOCK_KEY)
            .execute(&mut admin)
            .await;
        return;
    }

    // A carcass from a run that died part-way through. Nothing is connected to
    // it: this process holds the build lock, so no peer is building, and the
    // process that made it is gone. A refusal here therefore means something
    // this code does not know about is holding the name, which is worth the
    // hard failure rather than a FORCE that would paper over it.
    // SPEC-2.278
    let building = format!("{template}_building");
    admin
        .execute(format!(r#"DROP DATABASE IF EXISTS "{building}""#).as_str())
        .await
        .expect("drop a half-built template from a previous run");
    admin
        .execute(format!(r#"CREATE DATABASE "{building}""#).as_str())
        .await
        .expect("create the template database");

    let base = database_url();
    {
        let mut conn = PgConnection::connect_with(&connect_options(&base, &building))
            .await
            .expect("connect to the template being built");
        embedded_migrations()
            .run(&mut conn)
            .await
            .expect("apply migrations into the template");
        conn.close().await.ok();
    }

    // Only now does it get the name everything else clones from.
    admin
        .execute(format!(r#"ALTER DATABASE "{building}" RENAME TO "{template}""#).as_str())
        .await
        .expect("publish the template");
    // One line per run, from the one process that built it, which is what
    // proves the migrations ran once rather than once per test.
    eprintln!("mokosh-test: built template {template} from ./migrations");

    drop_stale_templates(&mut admin, template).await;

    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(BUILD_LOCK_KEY)
        .execute(&mut admin)
        .await;
    // Match the fast-path explicit close: release the maintenance backend
    // before the caller opens its own.
    admin.close().await.ok();
}

// SPEC-1.17 SPEC-2.281
/// Drop templates from older migration sets. The CI cluster is thrown away
/// after the run; a developer's is not, and one template per migration change
/// would accumulate. Only ones nobody is connected to, and never this one.
async fn drop_stale_templates(admin: &mut PgConnection, keep: &str) {
    let stale: Vec<String> = sqlx::query_scalar(
        "SELECT datname FROM pg_database d \
         WHERE datname LIKE 'mokosh_tpl_%' AND datname <> $1 \
           AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.datname = d.datname)",
    )
    .bind(keep)
    .fetch_all(&mut *admin)
    .await
    .unwrap_or_default();
    for name in stale {
        // The query already excluded anything with a session on it, so no
        // FORCE: a refusal means one arrived in between, and leaving that
        // template for the next run to collect is the right answer.
        if let Err(e) = admin
            .execute(format!(r#"DROP DATABASE IF EXISTS "{name}""#).as_str())
            .await
        {
            eprintln!("could not drop stale template {name}: {e}");
        }
    }
}

async fn database_exists(admin: &mut PgConnection, name: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
        .bind(name)
        .fetch_one(&mut *admin)
        .await
        .unwrap_or(false)
}

// SPEC-2.275
/// The migration set this binary carries. `sqlx::migrate!` embeds it at
/// COMPILE time, and this is the only place it is named, so what fills the
/// template and what names it come from one expansion (PMS-1398).
fn embedded_migrations() -> Migrator {
    sqlx::migrate!("../../migrations")
}

/// The template's name, derived from the migration set this binary carries, so
/// a template can never be named for a set it does not contain.
///
/// It was derived from a runtime walk of `migrations/` until PMS-1398, which is
/// a second source of truth: `sqlx::migrate!` embeds at compile time and does
/// not register the directory as a build dependency, so a run whose binary
/// predated a new migration computed a name for the new set and filled the
/// template with the old one. Since `ensure_template` trusts a name that
/// exists, that template was then never rebuilt. Naming from the embedded set
/// makes the two agree by construction: a stale binary computes the OLD name
/// and correctly reuses the old template, and a rebuilt one computes a new name
/// and builds. `build.rs` is the other half, and keeps the binary from being
/// stale in the first place.
fn template_name() -> String {
    format!(
        "mokosh_tpl_{}",
        template_digest(embedded_migrations().iter())
    )
}

// SPEC-2.274
/// The naming rule on its own, over whatever set it is handed, so a test can
/// hand it two sets and assert they are named differently.
///
/// `version` and `checksum` are what `_sqlx_migrations` records and what sqlx
/// re-verifies on every startup, so hashing them covers an edit to any
/// migration's bytes without hashing the SQL a second time; `description`
/// carries the rest of the file name. Each variable-length field is
/// length-prefixed so no two different sets can serialise to the same stream.
fn template_digest<'a>(migrations: impl IntoIterator<Item = &'a Migration>) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for migration in migrations {
        hasher.update(migration.version.to_le_bytes());
        hasher.update((migration.description.len() as u64).to_le_bytes());
        hasher.update(migration.description.as_bytes());
        hasher.update((migration.checksum.len() as u64).to_le_bytes());
        hasher.update(&migration.checksum);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

// SPEC-2.280
/// A database name unique to this test and this run: the test path, so a
/// kept failure says which test it belongs to, plus a random tail so two runs
/// never collide.
fn test_database_name(test_path: &str) -> String {
    // Postgres truncates an identifier at 63 bytes and says so in a NOTICE.
    // The UUID therefore goes FIRST: with the readable part in front, a long
    // test path pushed the random tail over the edge and two tests whose names
    // agreed for 63 characters would have been handed one database. The tail
    // of the path is what is kept, because that is the test's own name rather
    // than the module it sits in.
    const MAX_IDENTIFIER: usize = 63;
    let prefix = format!("mokosh_t_{}_", uuid::Uuid::new_v4().simple());
    let room = MAX_IDENTIFIER - prefix.len();

    let slug: String = test_path
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let tail: String = slug
        .chars()
        .rev()
        .take(room)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}{}", tail.trim_matches('_'))
}

/// Connection options for `name` on the same server `DATABASE_URL` points at.
fn connect_options(base: &str, name: &str) -> PgConnectOptions {
    base.parse::<PgConnectOptions>()
        .expect("DATABASE_URL is not a valid Postgres URL")
        .database(name)
}

// SPEC-2.282
/// The cluster every database here lives on.
fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for database-backed tests")
}

/// `DATABASE_URL` pointed at a database that always exists, for CREATE and
/// DROP, which cannot run inside the database they are changing.
fn maintenance_url(base: &str) -> String {
    let mut url = url::Url::parse(base).expect("DATABASE_URL is not a valid URL");
    url.set_path("/postgres");
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::{embedded_migrations, template_digest, template_name};
    use sha2::{Digest, Sha384};
    use sqlx::migrate::{Migration, MigrationType};
    use std::borrow::Cow;

    fn migration(version: i64, description: &str, sql: &str) -> Migration {
        Migration::new(
            version,
            Cow::Owned(description.to_owned()),
            MigrationType::Simple,
            Cow::Owned(sql.to_owned()),
            false,
        )
    }

    /// PMS-1398: the name is a function of the SET, so the same set is always
    /// the same template and any difference in the set is a different one.
    ///
    /// This is what makes `ensure_template`'s existence check sound. It trusts a
    /// name that exists, which is only safe while a name cannot describe two
    /// different schemas.
    #[test]
    fn the_name_is_a_function_of_the_migration_set() {
        let base = vec![
            migration(1, "initial schema", "CREATE TABLE a ();"),
            migration(2, "second", "CREATE TABLE b ();"),
        ];
        assert_eq!(
            template_digest(base.iter()),
            template_digest(base.iter()),
            "the same set must name the same template"
        );

        let mut added = base.clone();
        added.push(migration(3, "third", "CREATE TABLE c ();"));
        assert_ne!(
            template_digest(base.iter()),
            template_digest(added.iter()),
            "an added migration must name a different template, or the suite \
             runs against a schema missing it"
        );

        let edited = [
            migration(1, "initial schema", "CREATE TABLE a ();"),
            migration(2, "second", "CREATE TABLE b (id int);"),
        ];
        assert_ne!(
            template_digest(base.iter()),
            template_digest(edited.iter()),
            "an edited migration must name a different template"
        );

        let renamed = [
            migration(1, "initial schema", "CREATE TABLE a ();"),
            migration(2, "second table", "CREATE TABLE b ();"),
        ];
        assert_ne!(
            template_digest(base.iter()),
            template_digest(renamed.iter()),
            "a renamed migration must name a different template"
        );

        assert_ne!(
            template_digest(base.iter()),
            template_digest(base.iter().rev()),
            "order is part of the set: two migrations applied the other way \
             round are not the same schema"
        );
    }

    /// PMS-1398: the tripwire for the failure the naming rule alone cannot
    /// catch, which is the binary carrying a migration set that is not the
    /// tree's.
    ///
    /// The comparison is deliberately lopsided: the embedded set is read from
    /// this binary, and the directory is read from disk NOW. A stale binary
    /// therefore fails here rather than going quietly green against last week's
    /// schema, which is the whole reason PMS-1254 named the template after its
    /// contents in the first place. With `build.rs` doing its job this never
    /// fires; if it does, `cargo clean --package mokosh-test` and rebuild, and
    /// treat it as that script having stopped working.
    #[test]
    fn the_embedded_migration_set_matches_the_migrations_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("migrations");
        let mut on_disk: Vec<(i64, Vec<u8>)> = std::fs::read_dir(&dir)
            .expect("read the migrations directory")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("sql"))
            .map(|path| {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("a migration file name")
                    .to_owned();
                // sqlx's own rule: everything before the first underscore is the
                // version, and the checksum is SHA-384 over the file's bytes.
                let version: i64 = name
                    .split('_')
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("migration {name} has no integer version prefix"));
                let sql = std::fs::read(&path).expect("read a migration");
                (version, Sha384::digest(&sql).to_vec())
            })
            .collect();
        on_disk.sort_by_key(|(version, _)| *version);

        let embedded: Vec<(i64, Vec<u8>)> = embedded_migrations()
            .iter()
            .map(|m| (m.version, m.checksum.to_vec()))
            .collect();

        assert_eq!(
            embedded.len(),
            on_disk.len(),
            "this binary carries {} migrations and ./migrations holds {}: the \
             embedded set is stale, so the template would be built from it",
            embedded.len(),
            on_disk.len()
        );
        for (embedded, on_disk) in embedded.iter().zip(on_disk.iter()) {
            assert_eq!(
                embedded.0, on_disk.0,
                "migration versions diverge at {} versus {}: the embedded set \
                 is stale",
                embedded.0, on_disk.0
            );
            assert_eq!(
                embedded.1, on_disk.1,
                "migration {} differs on disk from the one embedded in this \
                 binary: the embedded set is stale",
                embedded.0
            );
        }
    }

    /// A Postgres identifier truncates silently past 63 bytes, and two
    /// templates truncating to one name would be the same defect by another
    /// route. `_building` rides on the end of it during a build, so that is
    /// what has to fit.
    #[test]
    fn the_template_name_fits_a_postgres_identifier() {
        let name = template_name();
        assert!(
            name.starts_with("mokosh_tpl_"),
            "`drop_stale_templates` selects on this prefix: {name}"
        );
        assert!(
            name.len() + "_building".len() <= 63,
            "template name {name} plus the build suffix exceeds 63 bytes"
        );
    }
}

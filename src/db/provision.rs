//! Self-provision the split DB roles at server startup.
//!
//! This supersedes the two divergent mechanisms it replaces - the dev
//! `scripts/pg-init.sh` initdb script and the prod `mokosh-bootstrap
//! provision-roles` CLI step - with a single mechanism that is identical in
//! dev and prod and driven only by environment variables.
//!
//! Before connecting the request pools and running migrations, the server
//! checks whether the `mokosh_migrator` role can already log in AND has
//! `CREATE` on schema `public` in the current database. If both hold,
//! provisioning is skipped entirely, so production may drop the privileged
//! admin credentials after the first boot. If either does not, the server
//! connects with the privileged `MOKOSH_ADMIN_DATABASE_URL` and
//! idempotently creates (or reconciles) the two roles and their
//! per-database GRANTs:
//!
//! - `mokosh_migrator` (`LOGIN BYPASSRLS`) owns the schema and runs DDL /
//!   migrations / bootstrap. It is also granted `CREATE ON DATABASE` so the
//!   migrations can self-install the (trusted) `uuid-ossp` / `pg_trgm` /
//!   `citext` / `pgcrypto` extensions (`migrations/002_tenants.sql`) - the
//!   grant the old `provision-roles` step omitted.
//! - `mokosh_app` (`LOGIN NOSUPERUSER NOBYPASSRLS`) is the request-serving
//!   role. It is granted connect/usage/DML on the current objects plus
//!   `ALTER DEFAULT PRIVILEGES FOR ROLE mokosh_migrator` so objects created by
//!   future migrations auto-grant to it. It owns nothing, so RLS bites it.
//!
//! The admin pool is closed immediately after provisioning. The role names are
//! fixed identifiers (no injection surface); the passwords are interpolated as
//! SQL string literals because the utility statements (`CREATE`/`ALTER ROLE`)
//! cannot take bind parameters, so embedded quotes are doubled.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

use crate::utils::error::{AppError, AppResult};

/// Privileged (superuser / DB-owner) connection string used once to create the
/// split roles. Optional: when it is unset and the migrator role already
/// connects, provisioning is a no-op.
const ADMIN_DATABASE_URL_VAR: &str = "MOKOSH_ADMIN_DATABASE_URL";
/// Password set on the `mokosh_migrator` role when it is created.
const MIGRATOR_PASSWORD_VAR: &str = "MOKOSH_MIGRATOR_PASSWORD";
/// Password set on the `mokosh_app` role when it is created.
const APP_PASSWORD_VAR: &str = "MOKOSH_APP_PASSWORD";
/// The connection string the request pool authenticates as `mokosh_app` with.
/// Read here, not through the config seam, for the reason every other var in
/// this file is: provisioning runs before configuration is built. Unset means
/// the request pool uses `DATABASE_URL` too (`db::pool`), so there is no second
/// credential to get wrong and the mismatch probe below is skipped.
const APP_DATABASE_URL_VAR: &str = "MOKOSH_APP_DATABASE_URL";
/// Postgres `invalid_password`. The ONLY error that means the stored password
/// and the configured one disagree; anything else is a different problem and is
/// not reported as this one.
const INVALID_PASSWORD: &str = "28P01";

// SPEC-2.155
/// Create the `mokosh_migrator` / `mokosh_app` roles if they do not yet exist.
///
/// `migrator_url` is the migrator connection string (`DATABASE_URL`). When a
/// login with it succeeds the roles already exist and this is a no-op. When it
/// fails the function connects with `MOKOSH_ADMIN_DATABASE_URL` and creates the
/// roles idempotently, then closes the admin pool. Call this once at startup,
/// before [`super::Database::new`] and migrations.
pub async fn provision_roles(migrator_url: &str) -> AppResult<()> {
    // Fast path: the migrator role can log in AND `mokosh_app` exists. Both
    // halves matter: staging on 2026-09-10 hit "role \"mokosh_app\" does not
    // exist" on migration 207's closing GRANT because the fast path had
    // returned early on migrator-can-connect alone. The migrator being there
    // does not imply the app role is - a database provisioned before the
    // role split, or one where the app role was manually dropped, leaves
    // the migrator functional while every future GRANT to mokosh_app fails.
    // Checking both here catches that state before migrations run and
    // routes it to the full provision path, which needs
    // MOKOSH_ADMIN_DATABASE_URL to recreate what is missing.
    // The messages below say what happened, not what was assumed.
    // `DATABASE_URL` is not necessarily `mokosh_migrator` - staging connected
    // as a single role of its own - so no line claims the migrator connected,
    // and the probe logs which role actually did.
    let probe = roles_probe(migrator_url).await;
    match probe {
        RolesProbe::BothExist => {
            tracing::info!(
                "mokosh_app present and per-database grants applied; skipping role provisioning"
            );
            return Ok(());
        }
        RolesProbe::MigratorConnectsAppMissing => {
            tracing::warn!(
                "DATABASE_URL connects but mokosh_app is missing or cannot log in; falling through to full provision via {ADMIN_DATABASE_URL_VAR}"
            );
        }
        RolesProbe::AppPasswordMismatch => {
            // Falls through to the provision path for its `ALTER ROLE
            // mokosh_app ... PASSWORD`, so the reconciliation is an existing
            // statement rather than a new one. Only the app half of
            // the statement list runs, because this probe answer is itself
            // proof that the credential in `DATABASE_URL` works, and rewriting
            // `mokosh_migrator`'s password from a drifted
            // MOKOSH_MIGRATOR_PASSWORD would turn a one-role incident into a
            // two-role outage on the NEXT boot.
            tracing::warn!(
                "mokosh_app exists but {APP_DATABASE_URL_VAR} cannot authenticate as it; \
                 reconciling its password from {APP_PASSWORD_VAR} via {ADMIN_DATABASE_URL_VAR}"
            );
        }
        RolesProbe::PerDatabaseGrantsMissing => {
            // Cluster-wide roles are fine (a previous deployment on this
            // cluster provisioned them); the current database is new to
            // them and none of the GRANTs / ALTER DEFAULT PRIVILEGES
            // targets `public` here have run yet. The full-provision path
            // below is entirely idempotent, so re-running it applies the
            // per-database statements without disturbing the existing
            // roles or any other database.
            tracing::warn!(
                "DATABASE_URL connects and both roles exist, but per-database grants are missing in the current database; falling through to full provision via {ADMIN_DATABASE_URL_VAR}"
            );
        }
        RolesProbe::MigratorCannotConnect => {
            // Fall through to the full provision path.
        }
    }

    let admin_url = match std::env::var(ADMIN_DATABASE_URL_VAR) {
        Ok(url) if !url.is_empty() => url,
        _ => {
            // No admin credentials to create or reconcile the roles with. Fail
            // loud now rather than let the later request-pool connect fail with
            // a bare auth error.
            return Err(AppError::Database(admin_unset_message(&probe)));
        }
    };

    let app_password = require_env(APP_PASSWORD_VAR)?;
    // Required only when the migrator's statements are going to run,
    // through the same predicate that decides whether to emit them, so the two
    // cannot drift apart. Reconciling mokosh_app's password must not fail a
    // boot over a variable it has no use for.
    let migrator_password = if needs_migrator_statements(&probe) {
        Some(require_env(MIGRATOR_PASSWORD_VAR)?)
    } else {
        None
    };

    // Say what happened, not what was assumed, on this line as much as in
    // the error messages below: the old wording claimed the migrator could
    // not connect, which is false in two of the three states that reach here.
    match probe {
        RolesProbe::AppPasswordMismatch => tracing::info!(
            "reconciling mokosh_app from {APP_PASSWORD_VAR} via {ADMIN_DATABASE_URL_VAR}; \
             mokosh_migrator is left alone"
        ),
        _ => tracing::info!("provisioning DB roles via {ADMIN_DATABASE_URL_VAR}"),
    }

    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect(&admin_url)
        .await
        .map_err(|e| {
            AppError::Database(format!(
                "failed to connect with {ADMIN_DATABASE_URL_VAR}: {e}"
            ))
        })?;

    let db_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .map_err(|e| AppError::Database(format!("failed to read current_database(): {e}")))?;

    let stmts = match provision_statements(
        &probe,
        RoleNames::FIXED,
        migrator_password.as_deref(),
        &app_password,
        &db_name,
    ) {
        Ok(stmts) => stmts,
        Err(e) => {
            // Unreachable from here: the `require_env` above already refused
            // the only combination this rejects. Handled rather than `?`d
            // because the admin pool is open by now, and the one rule about it
            // is that a privileged connection does not linger.
            pool.close().await;
            return Err(e);
        }
    };

    // SPEC-2.165
    for stmt in &stmts {
        sqlx::query(stmt).execute(&pool).await.map_err(|e| {
            AppError::Database(format!("role provisioning step failed ({e}): {stmt}"))
        })?;
    }

    // Close the privileged pool promptly: the admin URL is only needed for this
    // one-time step and must not linger as an open superuser connection.
    pool.close().await;

    match probe {
        // Say what ran. A line claiming both roles were provisioned
        // is how a reader concludes the migrator's password was rewritten and
        // goes looking for the wrong cause when the next boot fails.
        RolesProbe::AppPasswordMismatch => tracing::info!(
            database = %db_name,
            "mokosh_app reconciled (NOSUPERUSER NOBYPASSRLS); mokosh_migrator untouched"
        ),
        _ => tracing::info!(
            database = %db_name,
            "DB roles provisioned (mokosh_migrator BYPASSRLS / mokosh_app NOSUPERUSER NOBYPASSRLS)"
        ),
    }
    Ok(())
}

/// The two role names the provisioning statements target.
///
/// [`RoleNames::FIXED`] is what every boot uses, and the module header's "the
/// role names are fixed identifiers (no injection surface)" still describes
/// production. They are parameterised only so the role-reconcile regression test can
/// run the REAL statement list against throwaway roles: Postgres roles are
/// cluster-wide while a test database is not, so a test that ran
/// `ALTER ROLE mokosh_app ... PASSWORD` would change the password under every
/// other test in the suite. Both names still reach SQL through `quote_ident`
/// as an identifier and `sql_quote` as the `pg_roles` literal.
#[derive(Clone, Copy)]
pub struct RoleNames<'a> {
    migrator: &'a str,
    app: &'a str,
}

impl RoleNames<'static> {
    /// The names the server provisions.
    pub const FIXED: Self = Self {
        migrator: "mokosh_migrator",
        app: "mokosh_app",
    };
}

impl<'a> RoleNames<'a> {
    /// Throwaway names, for a test that must not touch the real roles.
    pub fn new(migrator: &'a str, app: &'a str) -> Self {
        Self { migrator, app }
    }
}

// SPEC-2.160
/// Does this probe outcome call for the migrator half of the statement list?
///
/// The one place the migrator-vs-app-only decision is made: `provision_roles` reads
/// `MOKOSH_MIGRATOR_PASSWORD` only when this says yes, and
/// [`provision_statements`] emits those statements only when it says yes. Two
/// copies of this test would be two things to keep in step.
fn needs_migrator_statements(probe: &RolesProbe) -> bool {
    !matches!(probe, RolesProbe::AppPasswordMismatch)
}

// SPEC-2.161
/// The migrator's own role and privileges.
///
/// The second statement here is the delicate one. `ALTER ROLE ... PASSWORD`
/// overwrites whatever password the role holds with the configured one, and
/// `MOKOSH_MIGRATOR_PASSWORD` is a separately settable production secret that
/// can drift from the password actually embedded in `DATABASE_URL`. Running it
/// while healing `mokosh_app` takes out the role the probe just proved was
/// working, and the boot that does it SUCCEEDS: the breakage lands on the next
/// one, which makes it an outage with no obvious cause.
fn migrator_statements(names: RoleNames<'_>, migrator_password: &str, db: &str) -> Vec<String> {
    let role = quote_ident(names.migrator);
    let role_literal = sql_quote(names.migrator);
    let pw = sql_quote(migrator_password);
    vec![
        format!(
            "DO $do$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {role_literal}) \
             THEN CREATE ROLE {role} LOGIN BYPASSRLS PASSWORD {pw}; END IF; END $do$"
        ),
        format!("ALTER ROLE {role} LOGIN BYPASSRLS PASSWORD {pw}"),
        // The migrator owns/creates schema objects.
        format!("GRANT ALL ON SCHEMA public TO {role}"),
        // CREATE on the database lets the migrator self-install the trusted
        // extensions (CREATE EXTENSION). The old provision-roles step omitted
        // this, so the migrator could not.
        format!("GRANT CREATE ON DATABASE {db} TO {role}"),
    ]
}

// SPEC-2.163
/// Future objects the migrator creates are auto-granted to the app role.
///
/// Its own slice because it is the one group that needs BOTH roles to already
/// exist: `FOR ROLE <migrator>` is 42704 without the migrator, and the grantee
/// is 42704 without the app role, so it runs after both halves above. Getting
/// that order wrong is not theoretical, it is what the first cut of the
/// migrator/app split did: with these statements still inside
/// `migrator_statements`, a first boot ran them before `CREATE ROLE
/// mokosh_app` and failed on a database that provisions cleanly today.
///
/// Skipped with the migrator half, because the statement names the migrator. A
/// deployment in the mismatch state has already provisioned once, so these are
/// in place; and since the schema-grant rule a migration grants each new table to
/// `mokosh_app` in the same file, so skipping them strands nothing.
fn default_privilege_statements(names: RoleNames<'_>) -> Vec<String> {
    let role = quote_ident(names.migrator);
    let app = quote_ident(names.app);
    vec![
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {role} IN SCHEMA public \
             GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app}"
        ),
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {role} IN SCHEMA public \
             GRANT USAGE, SELECT ON SEQUENCES TO {app}"
        ),
        format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {role} IN SCHEMA public \
             GRANT EXECUTE ON FUNCTIONS TO {app}"
        ),
    ]
}

// SPEC-2.162
/// Every statement that names only the app role: its role, its password, and
/// the privileges it serves requests with.
///
/// This is the whole list a `RolesProbe::AppPasswordMismatch` boot runs.
fn app_statements(names: RoleNames<'_>, app_password: &str, db: &str) -> Vec<String> {
    let app = quote_ident(names.app);
    let app_literal = sql_quote(names.app);
    let pw = sql_quote(app_password);
    vec![
        format!(
            "DO $do$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = {app_literal}) \
             THEN CREATE ROLE {app} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {pw}; END IF; END $do$"
        ),
        format!("ALTER ROLE {app} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {pw}"),
        format!("GRANT CONNECT ON DATABASE {db} TO {app}"),
        format!("GRANT USAGE ON SCHEMA public TO {app}"),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {app}"),
        format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {app}"),
        format!("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {app}"),
    ]
}

/// The statements one provisioning pass runs, chosen by the probe outcome.
///
/// `CREATE ROLE` is not idempotent, so each role is guarded by a `DO` block;
/// the `ALTER ROLE` afterwards reconciles the password and attributes on an
/// existing one. `migrator_password` is `None` when the caller did not need to
/// read it; passing `None` for a probe that DOES need it is refused here rather
/// than silently dropping half the list, because a provisioning pass that
/// quietly skips the migrator on a first boot is the migrator-half defect with the
/// roles reversed.
///
/// `pub` for the reason `app_login_with` is: the test that matters drives real
/// Postgres roles, so it is an integration test, and an integration test links
/// the library compiled without `cfg(test)`.
pub fn provision_statements(
    probe: &RolesProbe,
    names: RoleNames<'_>,
    migrator_password: Option<&str>,
    app_password: &str,
    db_name: &str,
) -> AppResult<Vec<String>> {
    let db = quote_ident(db_name);
    let mut stmts = Vec::new();
    let with_migrator = needs_migrator_statements(probe);
    if with_migrator {
        let pw = migrator_password.ok_or_else(|| {
            AppError::Database(format!(
                "{MIGRATOR_PASSWORD_VAR} is required to provision DB roles but is unset"
            ))
        })?;
        stmts.extend(migrator_statements(names, pw, &db));
    }
    stmts.extend(app_statements(names, app_password, &db));
    if with_migrator {
        stmts.extend(default_privilege_statements(names));
    }
    Ok(stmts)
}

/// The result of the boot-time role probe: does the migrator role log in,
/// can the `mokosh_app` role log in, and are the per-database GRANTs
/// applied in the current database?
///
/// [`RolesProbe::BothExist`] is the fast path a healthy deployment takes on
/// every subsequent boot. [`RolesProbe::MigratorConnectsAppMissing`] is the
/// state staging hit on 2026-09-10, where the migrator was fine but every
/// GRANT to `mokosh_app` in a new migration failed. [`RolesProbe::PerDatabaseGrantsMissing`]
/// is the state a NEW database on an EXISTING cluster reaches: the roles
/// live cluster-wide so the pre-fix probe returned `BothExist`, but none of
/// the per-database GRANTs / ALTER DEFAULT PRIVILEGES have run against
/// this database yet, so the migrator cannot create objects in `public`
/// and the very first migration fails with `permission denied for schema
/// public`. [`RolesProbe::MigratorCannotConnect`] is the first-boot state,
/// or a deployment that has never provisioned the split roles.
///
/// `MigratorConnectsAppMissing` also fires when the `mokosh_app`
/// row exists but is `NOLOGIN`. That is what staging landed in after
/// an operator hand-created the role to unblock migration 207's GRANT: the
/// row was present so the earlier probe returned `BothExist` and the
/// fast path skipped the `ALTER ROLE ... LOGIN ... PASSWORD` at line 133,
/// leaving the app pool unable to authenticate on the very next boot step.
/// Falling through when `rolcanlogin` is false routes to the full provision
/// path, whose ALTER heals the LOGIN + password state in one pass.
#[derive(Debug, PartialEq, Eq)]
pub enum RolesProbe {
    BothExist,
    MigratorConnectsAppMissing,
    /// `mokosh_app` exists and can log in, but not with the password
    /// this deployment is configured to use.
    ///
    /// Invisible to every earlier probe, because all of them ask the MIGRATOR
    /// connection about `pg_roles` and never try to authenticate as the app
    /// role. A rotated or newly added `MOKOSH_APP_PASSWORD` therefore took the
    /// fast path, and the request pool then failed with a bare
    /// `password authentication failed for user "mokosh_app"` and the container
    /// restart-looped, which is what the production host did on 2026-09-29 at 12:45 UTC.
    AppPasswordMismatch,
    /// Cluster-wide roles are healthy, but the current database is new
    /// to them: `mokosh_migrator` does not have `CREATE` on schema
    /// `public` in this database, so the migrator cannot install
    /// extensions or run the first migration. Routes to the same full
    /// provision path as `MigratorConnectsAppMissing` because every
    /// GRANT / ALTER DEFAULT PRIVILEGES statement on that path is
    /// idempotent, so re-running heals the missing per-database state
    /// without disturbing the existing roles.
    PerDatabaseGrantsMissing,
    MigratorCannotConnect,
}

async fn roles_probe(migrator_url: &str) -> RolesProbe {
    let pool = match PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(migrator_url)
        .await
    {
        Ok(pool) => pool,
        Err(e) => {
            tracing::debug!("mokosh_migrator probe connection failed: {e}");
            return RolesProbe::MigratorCannotConnect;
        }
    };

    // Say which role DATABASE_URL actually logged in as. Staging's
    // was a single role of its own, and the boot log used to name
    // `mokosh_migrator` regardless. Best-effort: a probe that cannot read
    // `current_user` still goes on to answer the question it exists for.
    if let Ok(connected_as) = sqlx::query_scalar::<_, String>("SELECT current_user::text")
        .fetch_one(&pool)
        .await
    {
        tracing::info!(connected_as = %connected_as, "DB role probe connected with DATABASE_URL");
    }

    // pg_roles is a public view of pg_authid: readable by every logged-in
    // role without extra grants, so the migrator can answer this without
    // needing admin credentials. The predicate carries
    // `rolcanlogin = TRUE` alongside the name check so a hand-created
    // NOLOGIN mokosh_app falls through to the full provision path (whose
    // ALTER ROLE reconciles both attributes and the stored password with
    // MOKOSH_APP_PASSWORD in one pass), rather than tripping the fast
    // path and failing the app pool's auth attempt on the next boot step.
    // SPEC-2.156
    let app_can_login: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mokosh_app' AND rolcanlogin = TRUE)",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or_else(|e| {
        // If the probe query itself fails, treat it as "we cannot confirm"
        // and fall through to full provision, which will name the underlying
        // error if the admin URL is unset.
        tracing::warn!("mokosh_app existence probe failed: {e}");
        false
    });

    if !app_can_login {
        // Covers both "row missing" and "row exists but NOLOGIN". The
        // downstream branch runs the same ALTER either way, so one variant
        // covers both, but log the reason so an operator reading the boot
        // log knows which state the deployment was in.
        tracing::info!(
            "mokosh_app row missing or cannot log in; falling through to full provision via {ADMIN_DATABASE_URL_VAR}"
        );
        pool.close().await;
        return RolesProbe::MigratorConnectsAppMissing;
    }

    // `pg_roles` says the role can log in. It does NOT say it can
    // log in with OUR password, and nothing before this ever asked. So ask,
    // once, with the credential the request pool is about to use.
    match app_password_matches().await {
        AppLogin::Unconfigured | AppLogin::Ok => {}
        AppLogin::WrongPassword => {
            pool.close().await;
            return RolesProbe::AppPasswordMismatch;
        }
    }

    // Per-database check: pg_roles and rolcanlogin are cluster-wide, so
    // both survive the creation of a new database on a cluster that has
    // already served a previous deployment. The GRANTs in
    // `provision_roles` are per-database, and none of them run against
    // the new database until the full-provision path fires. Ask the
    // current database directly whether `mokosh_migrator` can create in
    // `public`: on a healthy repeat boot this is TRUE and the fast path
    // stands; on a new database it is FALSE (whoever created the
    // database owns `public`, and the migrator has no grants on it),
    // and the caller routes to the full provision path where the
    // idempotent GRANTs heal the missing state. `has_schema_privilege`
    // accepts a role name and answers for the current database; it
    // needs no extra grants, so the migrator's own connection answers.
    let migrator_can_create: bool =
        sqlx::query_scalar("SELECT has_schema_privilege('mokosh_migrator', 'public', 'CREATE')")
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!("mokosh_migrator per-database privilege probe failed: {e}");
                // Same fail-open shape as the app_can_login probe above:
                // return the "provisioning needed" state so the admin
                // URL branch surfaces the underlying error if it is
                // unset, rather than silently claiming the fast path.
                false
            });
    pool.close().await;

    if migrator_can_create {
        RolesProbe::BothExist
    } else {
        tracing::info!(
            "mokosh_migrator lacks CREATE on schema public in the current database; falling through to full provision via {ADMIN_DATABASE_URL_VAR}"
        );
        RolesProbe::PerDatabaseGrantsMissing
    }
}

/// What one authentication attempt as `mokosh_app` told us.
#[derive(Debug, PartialEq, Eq)]
pub enum AppLogin {
    /// `MOKOSH_APP_DATABASE_URL` is unset, so the request pool shares
    /// `DATABASE_URL` and there is no second credential to disagree.
    Unconfigured,
    /// It authenticated, so the stored password is the configured one.
    Ok,
    /// Postgres answered `28P01`.
    WrongPassword,
}

// SPEC-2.157
/// Try one connection with `MOKOSH_APP_DATABASE_URL`.
///
/// Deliberately narrow: ONLY `28P01` counts as a mismatch. Every other failure
/// is reported as `Ok`, which reads backwards until you consider what the
/// alternative costs. A timeout, an unreachable host, a missing database or a
/// `too many connections` would otherwise route a healthy deployment into the
/// full provision path, which demands `MOKOSH_ADMIN_DATABASE_URL` and fails the
/// boot when it is absent. That turns a transient blip into an outage, for a
/// condition this function was not asked about. The migrator connected moments
/// ago, so the host is reachable; anything that is not a wrong password is
/// somebody else's problem to report, and the app pool will report it in its own
/// words seconds later.
///
/// The password is never logged. The error is matched on its SQLSTATE rather
/// than its text for the same reason: a Postgres auth error renders the role
/// name and the message, and formatting the whole thing into a log line is how
/// a credential ends up in one.
async fn app_password_matches() -> AppLogin {
    match std::env::var(APP_DATABASE_URL_VAR) {
        Ok(url) if !url.trim().is_empty() => app_login_with(&url).await,
        _ => AppLogin::Unconfigured,
    }
}

/// The attempt itself, against an explicit URL.
///
/// Split from the env read so it can be driven against a real Postgres role
/// without a test writing to process-global environment, which this repository
/// avoids because `cargo test` shares one process across threads. The `from_env`
/// / `resolve` split in `config` and `app_secrets` is the same shape.
///
/// `pub` rather than `pub(crate)` for the reason `AppSecrets::with_provider` is
/// The test that matters here drives a REAL Postgres role, so it is
/// an integration test, and an integration test links the library compiled
/// without `cfg(test)`. The startup path does not call this directly; it goes
/// through [`app_password_matches`].
pub async fn app_login_with(url: &str) -> AppLogin {
    match PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(url)
        .await
    {
        Ok(pool) => {
            pool.close().await;
            AppLogin::Ok
        }
        Err(e) => {
            let sqlstate = match &e {
                sqlx::Error::Database(db) => db.code().map(|c| c.to_string()),
                _ => None,
            };
            if sqlstate.as_deref() == Some(INVALID_PASSWORD) {
                AppLogin::WrongPassword
            } else {
                // Named by code, not by rendering the error, so no connection
                // string or credential reaches the log through this path.
                tracing::debug!(
                    sqlstate = sqlstate.as_deref().unwrap_or("none"),
                    "mokosh_app login probe failed for a reason other than a wrong password; \
                     treating the role as usable and leaving the app pool to report it"
                );
                AppLogin::Ok
            }
        }
    }
}

// SPEC-2.158
/// The error when role provisioning is needed and
/// `MOKOSH_ADMIN_DATABASE_URL` is unset, told truthfully for each state.
///
/// Before this there was one message for both, and it said "mokosh_migrator
/// cannot connect" - true on first boot, and false in exactly the state
/// staging reached in September 2026, where `DATABASE_URL` connected fine and
/// `mokosh_app` was the thing missing (and, after the NOLOGIN probe, present but
/// `NOLOGIN`). An operator told the wrong problem fixes the wrong thing.
///
/// The `PerDatabaseGrantsMissing` branch is the new-DB-on-existing-cluster
/// state: the roles connect, but the per-database GRANTs never ran, so the
/// admin URL is needed to apply them here without disturbing anything else.
fn admin_unset_message(probe: &RolesProbe) -> String {
    match probe {
        // A wrong password is not a missing role, and telling an
        // operator to create `mokosh_app` when it already exists sends them to
        // check the one thing that is fine. This names the two variables whose
        // disagreement caused it.
        RolesProbe::AppPasswordMismatch => format!(
            "mokosh_app exists and can log in, but {APP_PASSWORD_VAR} is not the password it \
             holds, so the request pool would fail with a bare authentication error; set \
             {ADMIN_DATABASE_URL_VAR} to a privileged (superuser) connection string and the next \
             boot reconciles the role's password from {APP_PASSWORD_VAR}, or set \
             {APP_PASSWORD_VAR} to the password the role already has"
        ),
        RolesProbe::MigratorConnectsAppMissing => format!(
            "DATABASE_URL connects, but mokosh_app is missing or cannot log in, and \
             {ADMIN_DATABASE_URL_VAR} is unset; set {ADMIN_DATABASE_URL_VAR} to a privileged \
             (superuser) connection string so the server can create mokosh_app, or reconcile \
             an existing one to LOGIN with {APP_PASSWORD_VAR}. A hand-created NOLOGIN \
             mokosh_app is not enough when {APP_DATABASE_URL_VAR} logs in as it."
        ),
        RolesProbe::PerDatabaseGrantsMissing => format!(
            "DATABASE_URL connects and both roles exist, but mokosh_migrator has no CREATE on \
             schema public in the current database (a new database on a cluster that already \
             served a previous deployment), and {ADMIN_DATABASE_URL_VAR} is unset; set \
             {ADMIN_DATABASE_URL_VAR} to a privileged (superuser) connection string so the \
             server can apply the per-database GRANTs to this database. The idempotent \
             GRANT / ALTER DEFAULT PRIVILEGES statements do not disturb any other database."
        ),
        RolesProbe::BothExist | RolesProbe::MigratorCannotConnect => format!(
            "mokosh_migrator cannot connect and {ADMIN_DATABASE_URL_VAR} is unset; set \
             {ADMIN_DATABASE_URL_VAR} to a privileged (superuser) connection string so the \
             server can create the mokosh_migrator / mokosh_app roles on first boot"
        ),
    }
}

// SPEC-2.159
fn require_env(key: &str) -> AppResult<String> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(AppError::Database(format!(
            "{key} is required to provision DB roles but is unset"
        ))),
    }
}

// SPEC-2.164
/// Quote a string as a single-quoted SQL literal, doubling embedded quotes.
fn sql_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Quote an SQL identifier, doubling embedded double-quotes.
fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_quote_doubles_embedded_single_quotes() {
        assert_eq!(sql_quote("plain"), "'plain'");
        assert_eq!(sql_quote("o'brien"), "'o''brien'");
        assert_eq!(sql_quote("'; DROP ROLE --"), "'''; DROP ROLE --'");
    }

    /// The admin-unset error tells the truth for each probe state.
    /// The state where DATABASE_URL connected used to be told it had not,
    /// which is exactly the state staging reached.
    #[test]
    fn the_admin_unset_error_does_not_say_a_connection_failed_when_it_did_not() {
        let connected = admin_unset_message(&RolesProbe::MigratorConnectsAppMissing);
        assert!(!connected.contains("cannot connect"), "{connected}");
        assert!(
            connected.contains("mokosh_app is missing or cannot log in"),
            "{connected}"
        );
        assert!(connected.contains("NOLOGIN"), "names the trap: {connected}");
        assert!(connected.contains(ADMIN_DATABASE_URL_VAR), "{connected}");

        let first_boot = admin_unset_message(&RolesProbe::MigratorCannotConnect);
        assert!(
            first_boot.contains("mokosh_migrator cannot connect"),
            "{first_boot}"
        );

        // The third state. A wrong password is not a missing role,
        // and the message that says "mokosh_app is missing" sends an operator
        // to check the one thing that is fine. It has to name both variables
        // whose disagreement caused it, because fixing either one resolves it
        // and only the operator knows which is right.
        let mismatch = admin_unset_message(&RolesProbe::AppPasswordMismatch);
        assert!(
            mismatch.contains(APP_PASSWORD_VAR) && mismatch.contains(ADMIN_DATABASE_URL_VAR),
            "names both variables: {mismatch}"
        );
        assert!(
            !mismatch.contains("missing") && !mismatch.contains("cannot connect"),
            "the role is present and connectable; saying otherwise is the \
             say-what-happened mistake \
             again: {mismatch}"
        );
        for other in [
            admin_unset_message(&RolesProbe::MigratorConnectsAppMissing),
            admin_unset_message(&RolesProbe::MigratorCannotConnect),
        ] {
            assert_ne!(
                other, mismatch,
                "each probe state gets its own sentence, or the operator is told the wrong problem"
            );
        }
    }

    /// The new-DB-on-existing-cluster branch: DATABASE_URL connects, both
    /// roles exist, but the current database has never had the
    /// per-database GRANTs applied. The message names this exact state so
    /// an operator does not go hunt for a role that already exists.
    #[test]
    fn the_admin_unset_error_names_the_per_database_grants_missing_state() {
        let msg = admin_unset_message(&RolesProbe::PerDatabaseGrantsMissing);
        assert!(!msg.contains("cannot connect"), "{msg}");
        assert!(!msg.contains("mokosh_app is missing"), "{msg}");
        assert!(
            msg.contains("no CREATE on schema public"),
            "names the missing privilege: {msg}"
        );
        assert!(msg.contains("new database"), "names the situation: {msg}");
        assert!(msg.contains(ADMIN_DATABASE_URL_VAR), "{msg}");
        assert!(
            msg.contains("do not disturb any other database"),
            "reassures on blast radius: {msg}"
        );
    }

    #[test]
    fn quote_ident_doubles_embedded_double_quotes() {
        assert_eq!(quote_ident("mokosh"), "\"mokosh\"");
        assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
    }

    /// A migration that creates a table grants it to `mokosh_app`
    /// in the same file.
    ///
    /// The provisioner only reaches the app role for tables `mokosh_migrator`
    /// creates (default privileges) or that exist at a full provision. A
    /// deployment whose migrations run as another owner, which staging's do,
    /// leaves every later table invisible to the app pool: that is how
    /// contact create and list went 500 there with `permission denied for
    /// table contact_sync_links`. Migration 235 healed every table up to it;
    /// this keeps the next one from repeating it. Earlier migrations are
    /// immutable and covered by 235, so only those after it are read.
    #[test]
    fn every_new_table_is_granted_to_the_app_role() {
        const HEALED_UP_TO: u32 = 235;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut read = 0;
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("read migrations") {
            let path = entry.expect("entry").path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(number) = name.split('_').next().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            read += 1;
            if number <= HEALED_UP_TO {
                continue;
            }
            let sql = std::fs::read_to_string(&path)
                .expect("read migration")
                .to_lowercase();
            let code: String = sql
                .lines()
                .map(|l| l.split("--").next().unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n");
            // Prepend a sentinel newline so a statement at the very start
            // of the file still splits on the newline-anchored patterns
            // below (regression where a table name containing the
            // substring `_grant_` ate the naive `.split("grant")` from
            // both sides and left the real GRANT statement unmatched;
            // the fix is to split on word-bounded "\ngrant" so the
            // inner occurrence inside the identifier does not divide
            // the real statement).
            let padded = format!("\n{code}");
            for created in padded.split("\ncreate table ").skip(1) {
                let table = created
                    .trim_start()
                    .trim_start_matches("if not exists")
                    .trim_start()
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches("public.")
                    .to_string();
                // Word-bounded split: " grant " (ascii-lowercased), so
                // the "grant" INSIDE a table identifier like
                // `mokosh_grant_invitations` does not split. GRANTs
                // always have a space after "grant" in valid SQL, and
                // the padded leading newline above handles the file-
                // start case.
                let granted = padded.split("\ngrant ").skip(1).any(|g| {
                    let statement = g.split(';').next().unwrap_or_default();
                    statement.contains("to mokosh_app")
                        && (statement.contains(&format!(" {table} "))
                            || statement.contains(&format!(" {table},"))
                            || statement.contains(&format!(",{table} "))
                            || statement.contains(&format!(" {table}\n"))
                            || statement.contains("all tables in schema public"))
                });
                if !granted {
                    offenders.push(format!("{name}: {table}"));
                }
            }
        }
        assert!(
            read > HEALED_UP_TO as usize / 2,
            "only {read} migrations were read"
        );
        assert!(
            offenders.is_empty(),
            "these migrations create a table without `GRANT SELECT, INSERT, UPDATE, DELETE ON <table> TO mokosh_app;` in the same file, so a deployment whose migrations run as another owner cannot read it:\n{}",
            offenders.join("\n")
        );
    }
}

#[cfg(test)]
mod role_provisioning_tests {
    use super::*;

    const DB: &str = "mokosh";
    const MIGRATOR_PW: &str = "tkt1469-the-drifted-one";
    const APP_PW: &str = "tkt1469-the-configured-app-one";

    /// The fix. Healing `mokosh_app`'s password emits nothing that names the
    /// migrator.
    ///
    /// A substring test over the whole list rather than an index-by-index
    /// comparison, because what matters is not which statements are there but
    /// that NONE of them can reach the other role: `ALTER ROLE
    /// mokosh_migrator ... PASSWORD <env>` overwrote a working password with a
    /// drifted one, the boot that did it succeeded, and the next boot could not
    /// connect at all.
    #[test]
    fn healing_the_app_password_never_names_the_migrator() {
        let stmts = provision_statements(
            &RolesProbe::AppPasswordMismatch,
            RoleNames::FIXED,
            // Set, and wrong, which is the scenario: an operator rotated only
            // the app password and nobody noticed this one had drifted.
            Some(MIGRATOR_PW),
            APP_PW,
            DB,
        )
        .expect("the app half needs no migrator password");

        for stmt in &stmts {
            assert!(
                !stmt.contains("mokosh_migrator"),
                "reached the role the probe already proved was fine: {stmt}"
            );
            assert!(
                !stmt.contains(MIGRATOR_PW),
                "a migrator credential reached a statement: {stmt}"
            );
        }
        assert!(
            stmts.iter().any(
                |s| s.starts_with("ALTER ROLE \"mokosh_app\" LOGIN NOSUPERUSER")
                    && s.contains(APP_PW)
            ),
            "the reconciliation itself still runs: {stmts:?}"
        );
    }

    /// A first boot still provisions both roles, and in an order Postgres
    /// accepts.
    ///
    /// The ordering assertion is not decoration. The first cut of this split
    /// left the three `ALTER DEFAULT PRIVILEGES` statements in the migrator
    /// group, which put them ahead of `CREATE ROLE mokosh_app`, and
    /// `FOR ROLE ... GRANT ... TO <absent role>` is 42704: a clean first boot
    /// would have failed on a database that provisions fine today.
    #[test]
    fn a_first_boot_provisions_both_roles_with_the_app_role_before_its_default_privileges() {
        let stmts = provision_statements(
            &RolesProbe::MigratorCannotConnect,
            RoleNames::FIXED,
            Some(MIGRATOR_PW),
            APP_PW,
            DB,
        )
        .expect("a first boot has both passwords");

        assert_eq!(stmts.len(), 14, "the whole list: {stmts:?}");
        let create_app = stmts
            .iter()
            .position(|s| s.contains("CREATE ROLE \"mokosh_app\""))
            .expect("the app role is created");
        let first_default = stmts
            .iter()
            .position(|s| s.contains("ALTER DEFAULT PRIVILEGES"))
            .expect("default privileges are set");
        assert!(
            create_app < first_default,
            "the grantee has to exist first: {stmts:?}"
        );
        assert!(
            stmts
                .iter()
                .any(|s| s.contains("ALTER ROLE \"mokosh_migrator\"")),
            "the state this path exists for still gets the migrator's ALTER: {stmts:?}"
        );
    }

    /// `MOKOSH_MIGRATOR_PASSWORD` is required exactly when it is used.
    ///
    /// Both directions matter. Requiring it on the app-password path is the
    /// defect this guards against, one layer up: a deployment that has dropped
    /// the variable would fail the boot that was going to heal it. And NOT
    /// requiring it on a first boot would silently provision half the roles,
    /// which is the same defect with the roles swapped.
    #[test]
    fn the_migrator_password_is_required_exactly_when_its_statements_run() {
        assert!(
            provision_statements(
                &RolesProbe::AppPasswordMismatch,
                RoleNames::FIXED,
                None,
                APP_PW,
                DB,
            )
            .is_ok(),
            "healing the app password must not depend on the migrator's"
        );

        for probe in [
            RolesProbe::MigratorCannotConnect,
            RolesProbe::MigratorConnectsAppMissing,
            RolesProbe::BothExist,
        ] {
            let err = provision_statements(&probe, RoleNames::FIXED, None, APP_PW, DB)
                .expect_err("these need the migrator's password");
            assert!(
                format!("{err}").contains(MIGRATOR_PASSWORD_VAR),
                "the error names the variable to set: {err}"
            );
        }
    }

    /// Throwaway role names are quoted, in both the identifier and the
    /// `pg_roles` literal position.
    ///
    /// The names are parameterised for the integration test, so the quoting is
    /// what keeps that from being an injection surface.
    #[test]
    fn parameterised_role_names_are_quoted_in_both_positions() {
        let stmts = provision_statements(
            &RolesProbe::AppPasswordMismatch,
            RoleNames::new("mig\"rator", "ap'p"),
            None,
            APP_PW,
            DB,
        )
        .expect("builds");
        let guard = stmts
            .iter()
            .find(|s| s.starts_with("DO $do$"))
            .expect("the CREATE guard");
        assert!(guard.contains("rolname = 'ap''p'"), "{guard}");
        assert!(guard.contains("CREATE ROLE \"ap'p\""), "{guard}");
    }
}

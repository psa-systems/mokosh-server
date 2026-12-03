# General Task Runner
#
# The shared recipes live in psa-systems/common, vendored as the ./common
# submodule (PMS-786). After cloning this repo run `git submodule update --init`
# so the import below resolves. To pull a newer common: update the submodule and
# commit the new gitlink.
#
# `default` below must stay the FIRST recipe defined in THIS file: just picks
# the default recipe by source order and never an imported one, so any recipe
# added later goes BELOW it. The import comes first so that our own definitions,
# being later, win for the names we deliberately keep (`dev-clean`, `ensure-env`,
# `check-docker`, `build-docker`, `test`); `set allow-duplicate-recipes` is what
# makes that override legal rather than a parse error.

# SPEC-10.111
compose_file := "compose.dev.yml"

# -- psa-systems/common configuration (PMS-786) -----------------------------
# Every value here reproduces what this repo's forked `pre-commit` and
# `create-release` recipes did before they were deleted. common/README.md is the
# authority for each variable; the notes are why THIS repo's value differs from
# the default.

# Root `package.name`, which `release_crate` defaults to for the `cargo update
# --package` that syncs Cargo.lock on a release.
# SPEC-10.106
app := "mokosh-server"

# The dev compose service the checks run in. Ours is `server`, not the `app`
# default, and a wrong value fails naming the services that do exist.
# SPEC-10.107
compose_service := "server"

# common's hook rework retired the compiling steps from pre-push, so the
# variables that drove them (clippy_args, compile_step, compile_args,
# test_args) are no longer read; CI's check.yml invokes its own cargo steps.
# SPEC-10.108, SPEC-10.109, SPEC-10.110 are retired alongside those variables
# (see docs/specification.md).

# `dev_extra_volumes` is deliberately unset: it configures common's `dev-clean`,
# and this repo keeps its own (it removes four named volumes and prints a
# per-volume line). A value here would be read by nothing.

# `check-em-dash` scans the whole tree by default. The two immutable
# migrations below were landed before the em-dash ban and cannot be
# edited on main; exempt them so `just pre-push` stops failing a clean
# checkout. Every other em-dash was swept this pass. New migrations
# must not include em-dashes.
em_dash_exempt := "migrations/162_retire_super_admin_users.sql migrations/183_contacts_email_unique_per_company.sql"

# Kingfisher has no ignore-file mechanism of its own, so it does not read
# `.noseyparker-ignore.txt`; these mirror that file's own `.forgejo/workflows/`
# entry (the CI service postgres default superuser login against a
# container-scoped database that lives only for the duration of the job) and
# `justfile` entry (the DB-URL strings are Nushell variable templates that
# resolve to generated values at run time, never shipped as literals) so
# kingfisher does not flag the same already-reviewed false positives.
secrets_kingfisher_excludes := ".forgejo/workflows/ justfile"

# The local `build`, `build-docker`, `check`, `check-clippy`, `check-docker`,
# `check-fmt`, `default`, `dev-clean`, `dev-clean-all`, `ensure-env`, `fmt`
# and `test` below intentionally shadow common's; last definition wins.
# SPEC-10.53
set allow-duplicate-recipes := true

# SPEC-10.52
import 'common/common.just'

# SPEC-10.54
# List available recipes
default:
    @just --list


# -- Checks ----------------------------------------------------------------------

# Every check.yml step except its two cargo test steps: every repo guard step
# plus compile, clippy and fmt. `just pre-push` runs the unit and doc
# tests, so the two recipes together cover check.yml and neither covers it alone
# (PMS-851; per-step mapping in docs/dev-docs/local-vs-ci-checks.md).
#
# Deliberately NOT here, and why:
# - `check-docker` builds an OCI builder stage (minutes, needs a Docker builder
#   and the crates.io network), and no check.yml step builds an image either;
#   build-oci-image.yml owns that. Run it by hand before touching
#   oci-build/Dockerfile.
# - `test-integration` needs a Postgres container, which is why PMS-267 split it
#   into integration.yml. Run it by hand before touching the tests/suites/*.rs suite.
# SPEC-10.55
[doc("Run every check.yml gate except its cargo test steps: the repo guards plus compile, clippy and fmt.")]
[group: 'check']
check: check-compile check-clippy check-fmt check-migrations check-migration-immutability check-migration-versions-against-base check-guarded-content-migrations check-pool-safety check-validate-parity check-route-consumers check-mail-copy check-rate-limit-helper check-runner-labels check-oci-cache check-oci-publish-tags check-develop-model check-workspace-deps check-unused-deps check-env-example check-build-target-storage check-doc-recipes check-config-doc-paths check-config-docs check-doc-links check-claude-md

# Keep docs/configuration.md's Required / Added in facts and changelog true to
# the registry and src/config/variables.toml (PMS-1442).
# SPEC-10.59
[doc("Fail if docs/configuration.md disagrees with the registry's since/required facts (PMS-1442).")]
[group: 'check']
check-config-docs:
    nu scripts/config-docs.nu self-test
    nu scripts/config-docs.nu check

# Regenerate docs/configuration.md's Recently added changelog and its Required
# and Added in columns from the registry and src/config/variables.toml.
# SPEC-10.99
[doc("Regenerate the generated parts of docs/configuration.md (PMS-1442).")]
[group: 'docs']
config-docs:
    nu scripts/config-docs.nu generate

# The pre-upgrade checklist for a jump longer than the changelog window.
# SPEC-10.100
[doc("List every configuration change after <version> with its won't-start / feature-off level; --json for tooling (PMS-1442).")]
[group: 'docs']
config-since version *args:
    nu scripts/config-docs.nu since {{ version }} {{ args }}

# The block a release's notes carry, linking its Recently added entry. Pass
# `--ref main` for a release tagged before its entry existed.
# SPEC-10.101
[doc("Print <version>'s configuration-changes block for its release notes (PMS-1442).")]
[group: 'release']
config-release-notes version *args:
    nu scripts/config-docs.nu release-notes {{ version }} {{ args }}

# Keep every relative Markdown link pointing at a file that exists (PMS-850).
# The 2026-07-01 docs move left 72 `](../...)` targets one directory short, and
# three doc audits reported the same set because a broken link fails silently.
# SPEC-10.60
[doc("Fail if a relative Markdown link does not resolve to an existing path (PMS-850).")]
[group: 'check']
check-doc-links:
    nu scripts/check-doc-links.nu

# Keep CLAUDE.md an index over docs/ (PMS-1437): at most 20,000 bytes, no prose
# line over 400 characters, and every docs/ link and anchor it names resolves.
# SPEC-10.61
[doc("Fail if CLAUDE.md outgrows its budget or a docs/ link or anchor in it breaks (PMS-1437).")]
[group: 'check']
check-claude-md:
    nu scripts/check-claude-md.nu --self-test
    nu scripts/check-claude-md.nu

# Keep build artifacts off memory-backed storage (PMS-973). The shared
# development machines carry a large tmpfs at /tmp, and this workspace's target
# directory runs to tens of gigabytes, so a `CARGO_TARGET_DIR` pointed there
# spends memory the running application and the other developers need. Resolves
# the path cargo will actually use and fails when its filesystem is tmpfs or
# ramfs; docs/dev-docs/build-storage.md is where each host keeps its target.
# SPEC-10.62
[doc("Fail if the cargo target directory sits on a memory-backed filesystem (PMS-973).")]
[group: 'check']
check-build-target-storage:
    nu scripts/check-build-target-storage.nu

# Keep the entry-point docs' `just` commands runnable (PMS-843). Fails if one of
# the docs in `const DOCS` (scripts/check-doc-recipes.nu) names a recipe the
# justfile does not define; a new page carrying commands belongs in that list.
# SPEC-10.63
[doc("Fail if a guarded doc names a recipe the justfile lacks (scope: scripts/check-doc-recipes.nu, PMS-843).")]
[group: 'check']
check-doc-recipes:
    nu scripts/check-doc-recipes.nu

# Keep config-comment `docs/` pointers resolving (PMS-855). .env.example is
# minted into every clone's .env, so a dead pointer there reaches every
# developer. Fails if one of the three config files names a missing path.
# SPEC-10.64
[doc("Fail if .env.example, compose.dev.yml or the justfile names a docs/ path that does not exist (PMS-855).")]
[group: 'check']
check-config-doc-paths:
    nu scripts/check-config-doc-paths.nu

# Keep .env.example and compose.dev.yml in step with what the code reads
# (PMS-836). Fails if a variable the code reads has no .env.example key or no
# compose.dev.yml server line (so it cannot be set in dev at all), or if
# .env.example declares a key nothing consumes.
# SPEC-10.65
[doc("Fail if a var the code reads is missing from .env.example or compose.dev.yml (PMS-836).")]
[group: 'check']
check-env-example:
    nu scripts/check-env-example.nu

# Enforce unique migration prefixes (PMS-198). Fails if two migrations
# share a numeric prefix (sqlx keys its ledger on that prefix). Runs
# common's shared recipe (PC-79).
# SPEC-10.66: check-migration-versions is common/common.just's recipe (out of this section's covered-file scope)
[doc("Fail if two migrations share a numeric prefix (PMS-198).")]
[group: 'check']
check-migrations: check-migration-versions check-migration-versions-against-base

# PMS-1402: catch a prefix collision that only appears after the merge. The
# per-branch check-migration-versions scan passes because each branch holds
# only its own migration; two branches both picking 300_ each pass alone and
# only collide when the second one lands. DEV-612 removed the push-to-main
# re-check (which rolled the compile+test cost on every merge); this cheap
# unions the base ref's migrations with HEAD's and re-asserts prefix
# uniqueness WITHOUT the compile cost.
# SPEC-10.67
[doc("Fail if a PR's migrations would collide with origin/main after the merge (PMS-1402).")]
[group: 'check']
check-migration-versions-against-base base_ref="origin/main":
    nu scripts/check-migration-versions-against-base.nu migrations {{base_ref}}

# Keep a guarded content UPDATE from matching zero rows in silence (PMS-1117).
# A migration after prefix 209 that guards a WHERE clause on a content-column
# literal (e.g. notification_templates.subject) must also assert its own
# GET DIAGNOSTICS row count with mokosh_assert_content_rows_matched (migration
# 208), so a prior migration having already rewritten that text fails the
# migration instead of silently no-opping (this hit auth.password_reset and
# auth.welcome twice: migrations 139 and 152).
# SPEC-10.68
[doc("Fail if a migration after 209 guards content UPDATE without asserting its row count (PMS-1117).")]
[group: 'check']
check-guarded-content-migrations:
    nu scripts/check-guarded-content-migrations.nu

# Keep request-serving queries off the bare app pool (PMS-692). A `.pool()` call
# hits the NOBYPASSRLS pool and fail-closes RLS-covered rows to zero, so it is
# legitimate only on an RLS-exempt table or a pre-auth path, with an adjacent
# `// SAFETY (PMS-285` note saying which.
# SPEC-10.69
[doc("Fail if a serving `.pool()` call appears without its `// SAFETY (PMS-285` note (PMS-692).")]
[group: 'check']
check-pool-safety:
    nu scripts/check-pool-safety.nu

# Report CI runs that outlived their own job's `timeout-minutes` (PMS-906).
# NOT part of `just check`: it needs network access and a FORGEJO_TOKEN, and it
# answers a question about history rather than about the diff. A run that
# exceeds its bound and still reports success was never bounded, because
# nothing was executing it - which is the one thing PMS-829's job bounds cannot
# catch.
# SPEC-10.96
[doc("Report CI runs that outlived their job's timeout-minutes (PMS-906). Needs FORGEJO_TOKEN.")]
[group: 'ci']
ci-stalls days="3":
    nu scripts/check-ci-stalls.nu {{days}}

# Read a Forgejo Actions job's log (PMS-1426). The route needs a JOB id, which
# comes from a run, so it is two calls before the one that returns anything;
# every obvious single-call route answers 404, and believing the log was
# unreachable is what made CI triage guesswork for a while. Uses the token `fj`
# already stores, so there is nothing to set up.
#
#   just ci-log                            # the newest failing run
#   just ci-log --workflow integration.yml # that workflow's newest failure
#   just ci-log --sha <commit>             # that commit's run
#   just ci-log --list                     # recent runs, no log
# SPEC-10.97
[doc("Print a Forgejo Actions job's log (PMS-1426). --list, --workflow, --sha, --run.")]
[group: 'ci']
ci-log *args:
    nu scripts/ci-job-log.nu {{args}}

# Prove the stall report still reports (PMS-906). Fixtures, no network.
# SPEC-10.98
[doc("Self-test for `just ci-stalls`; runs on fixtures, needs no token.")]
[group: 'ci']
ci-stalls-self-test:
    nu scripts/check-ci-stalls.nu --self-test

# Keep a Create*Request and its Update*Request agreeing about every same-named
# field (PMS-867). A cap on one side and nothing on the other is two contracts
# for one column: over the max the update path 500s on a raw Postgres 22001
# where create answers 422, and under the min it stores `""` where create
# refuses it.
# SPEC-10.70
[doc("Fail if a Create*Request and its Update*Request validate a field differently (PMS-867).")]
[group: 'check']
check-validate-parity:
    nu scripts/check-create-update-validate-parity.nu

# Every mounted route needs a caller in mokosh-apps/src/ or a dated "parity
# record" comment in its routes.rs (PMS-1263). Skips loudly with no sibling
# mokosh-apps checkout (or $MOKOSH_APPS_DIR).
# SPEC-10.71
[doc("Fail if a route has no SPA caller and no dated parity record (PMS-1263).")]
[group: 'check']
check-route-consumers:
    nu scripts/check-route-consumers.nu

# Keep transactional email body copy in notification_templates, not in Rust
# (PMS-700). Fails if a `Mailer` helper re-adds a seeded template's wording.
# SPEC-10.72
[doc("Fail if a `Mailer` helper duplicates a seeded template's copy (PMS-700).")]
[group: 'check']
check-mail-copy:
    nu scripts/check-no-duplicate-mail-copy.nu

# Keep every 429 coming from the one shared builder (PMS-773). Fails if a route
# file constructs a TOO_MANY_REQUESTS response itself, or if a handler computes
# a retry delay and discards it.
# SPEC-10.73
[doc("Fail if a 429 response is built outside the shared builder (PMS-773).")]
[group: 'check']
check-rate-limit-helper:
    nu scripts/check-rate-limit-helper.nu

# Keep CI jobs on the right runner label (PMS-719). Fails if a compiling job
# requests the base label, if a workflow installs a C toolchain at run time,
# or if a runs-on carries no comment justifying its label.
# SPEC-10.74
[doc("Fail if a CI job requests the wrong runner label (PMS-719).")]
[group: 'check']
check-runner-labels:
    nu scripts/check-runner-labels.nu

# Keep the OCI build on the type=gha runner cache (PMS-720, GOV-20). Fails if a
# buildx workflow drops the docker-container driver or the runtime-env step, or
# if the retired inline / registry :buildcache backends come back.
# SPEC-10.75
[doc("Fail if the OCI build leaves the type=gha runner cache (PMS-720).")]
[group: 'check']
check-oci-cache:
    nu scripts/check-oci-build-cache.nu

# Keep `:latest` publishable from main only, and branch builds on the allow-list
# in oci-build/get-tags.nu (PMS-733). Fails if the workflow's push filter or ref
# guard drifts from that list, or if the tag resolver stops honouring it.
# SPEC-10.76
[doc("Fail if the publish tags drift from oci-build/get-tags.nu (PMS-733).")]
[group: 'check']
check-oci-publish-tags:
    nu scripts/check-oci-publish-tags.nu

# Guard the develop branch model shape across check.yml, build-oci-image.yml,
# integration.yml, cache-warm.yml, e2e.yml, publish-docs.yml,
# post-merge-guards.yml and oci-build/get-tags.nu (SPEC-10.49.13).
# SPEC-10.49.13
[doc("Fail if any workflow drifts from the develop branch model shape (SPEC-10.49).")]
[group: 'check']
check-develop-model:
    nu scripts/check-develop-model.nu --self-test
    nu scripts/check-develop-model.nu

# Keep [workspace.dependencies] describing what the workspace shares (PMS-785).
# Fails if an entry is inherited by no member, or if a member re-pins a crate
# the workspace table already pins.
# SPEC-10.77
[doc("Fail if [workspace.dependencies] and its members disagree (PMS-785).")]
[group: 'check']
check-workspace-deps:
    nu scripts/check-workspace-deps.nu

# Fail loud on a dependency declared in Cargo.toml with no call site (PMS-780).
# `pulldown-cmark` and `minijinja` sat there unused, compiled on every cold
# build. Install once: `cargo install --locked cargo-machete`.
# SPEC-10.78
[doc("Fail on a dependency declared in Cargo.toml with no call site (PMS-780).")]
[group: 'check']
check-unused-deps:
    #!/usr/bin/env nu
    if (which cargo-machete | is-empty) {
        print --stderr "cargo-machete not installed: cargo install --locked cargo-machete"
        exit 1
    }
    cargo machete

# SPEC-10.56
# Check compilation
[group: 'check']
check-compile:
    cargo check --workspace --all-targets

# Run clippy with check.yml's `-D warnings` (PMS-851). Without it a lint that
# fails the Check job passed here, which is the drift this gate exists to catch.
# SPEC-10.57
[doc("Run clippy over all targets with `-D warnings`, exactly as check.yml does.")]
[group: 'check']
check-clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# SPEC-10.58
# Check formatting
[group: 'check']
check-fmt:
    cargo fmt --all --check

# SPEC-10.387
# Format code
[group: 'format']
fmt:
    cargo fmt --all

# SPEC-10.89
# Run the unit tests (the Postgres-backed suite is `just test-integration`)
[group: 'test']
test:
    cargo test --workspace --lib --bins

# PMS-1523: `--lib --bins`, not the whole workspace. PMS-1520 made every
# `tests/suites/*.rs` a module of ONE binary, which cut the CI artifact from
# 3.05 GB to 97.8 MB and removed a kind of isolation nobody had written down:
# one binary per file was also one PROCESS per file under `cargo test`, and 19
# cases depend on that. Three classes, all genuinely per-process: a global
# tracing subscriber (11 sites, `set_global_default` succeeds once per
# process), a `#[global_allocator]` counter asserting what THE PROCESS
# allocated, and a stub bunyip OP with its per-process caches.
#
# nextest runs each case in its own process, so the suite is green there and
# that is how CI and `just test-integration` run it. This recipe therefore
# stops pretending `cargo test` can run it, rather than leaving a documented
# command that fails 19 tests for reasons unrelated to the change under test.

# Create the DB roles the migrations grant to, on the dev cluster (PMS-988).
# Migration 207 grants on `app_secrets` to `mokosh_app`, and a GRANT to a role
# that does not exist is a hard error, so the `#[mokosh_test]` template fails at
# migration 207 on a cluster where the server never booted and so never ran its
# own `provision_roles`. integration.yml runs the same file against its postgres
# service; scripts/test-db-roles.sql carries the reasoning.
# SPEC-10.90
[doc("Create the DB roles the Postgres-backed suite needs before it runs (PMS-988).")]
[group: 'test']
ensure-test-db-roles: ensure-env
    docker compose --file {{ compose_file }} up --detach --wait postgres
    docker compose --file {{ compose_file }} exec -T postgres sh -c 'psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=ON_ERROR_STOP=1' < scripts/test-db-roles.sql

# Mirrors .forgejo/workflows/integration.yml one-to-one. Unlike `just pre-commit`
# this omits `--no-deps`, so the compose `postgres` dependency starts. PMS-267.
#
# DATABASE_URL is overridden to the superuser connection for the run, because
# `#[mokosh_test]` creates a database per test. The `server` service's own
# DATABASE_URL connects as `mokosh_migrator`, which PMS-489 provisions with
# `LOGIN BYPASSRLS` and deliberately WITHOUT `CREATEDB`, so the suite fails at
# setup with `42501 permission denied to create database` once those roles
# exist. CI does not hit this because integration.yml points DATABASE_URL at
# the postgres superuser; this keeps the recipe a true mirror of it. The
# override is expanded inside the container so the credential stays in the
# compose environment rather than reaching the host shell.
#
# PMS-1254: `tests/suites/template_database.rs` runs first and builds the template the
# suite clones, so the migrations are applied by a step rather than by
# whichever test process arrives first, and the line naming the template is
# printed where it can be read rather than inside one case's captured output.
# Skipping it would still work; the suite would just build the template under
# its own lock.
# SPEC-10.91: nextest 0.9.145 must match integration.yml's pinned version (SPEC-10.16)
# Run the Postgres-backed integration suite in the dev compose `server` container.
#
# cargo-nextest run --profile ci (PMS-1177): the `ci` profile in
# `.config/nextest.toml` is what `integration.yml` runs too, so a local run
# and the CI gate mean the same thing. The dev image installs no cargo
# subcommands at build time, so the recipe installs nextest in the container
# on each run; it is a fast no-op once `/root/.cargo/bin` already has it in a
# session that reused the container's filesystem, and a normal `cargo
# install` otherwise. PMS-1251: pinned to the same version integration.yml
# downloads as a release binary, via `--version`, so a local run and CI
# exercise the same nextest release; update both in the same change.
[group: 'test']
test-integration: ensure-env ensure-test-db-roles
    docker compose --file {{ compose_file }} run --rm -e SQLX_OFFLINE=true server sh -c 'cargo install --locked --version 0.9.145 cargo-nextest && DATABASE_URL="$MOKOSH_ADMIN_DATABASE_URL" cargo nextest run --profile ci --no-capture -E '"'"'test(/^suites::template_database::/)'"'"' && DATABASE_URL="$MOKOSH_ADMIN_DATABASE_URL" cargo nextest run --profile ci'

# Mirrors .forgejo/workflows/integration-unsupported.yml (PMS-1394): the suites
# `test-integration` skips, for functionality nothing currently uses. Today that
# is `tests/suites/s3_storage.rs` alone, and it needs a MinIO, which is what
# `dev-s3` starts and what fills the blank STORAGE_S3_* keys in `.env`. Without those
# keys the suite skips loudly rather than failing, so running this recipe on a
# stack that never ran `just dev-s3` reports nothing and passes.
#
# Which suites these are is NOT decided here: `.config/nextest.toml` carries the
# split as a `default-filter` on the `ci` and `unsupported` profiles, so this
# recipe names a profile and never a suite.
# SPEC-10.92
[doc("Run the suites integration.yml skips: functionality nothing currently uses (PMS-1394).")]
[group: 'test']
test-integration-unsupported: ensure-env ensure-test-db-roles
    docker compose --file {{ compose_file }} run --rm -e SQLX_OFFLINE=true server sh -c 'cargo install --locked --version 0.9.145 cargo-nextest && DATABASE_URL="$MOKOSH_ADMIN_DATABASE_URL" cargo nextest run --profile unsupported'

# Exercise every provider seam - configuration, application-tier secrets,
# tenant-tier secrets, storage, authentication, email - against the running
# dev stack, and fail non-zero on any red row. Runs INSIDE the server
# container so `MAIL_PROVIDER`, `SECRET_BACKEND`, `STORAGE_BACKEND` and
# every SMTP_* it consults are exactly the ones a request would see. The
# email row issues an SMTP NOOP against the relay (`LogMailer` trivially
# passes), so this is safe to schedule (no test messages sent). Requires
# `just dev` (or `just dev-infisical` / `just dev-s3` for the profile-gated
# providers) to be running. PMS-1013.
#
# `/app/target/debug/mokosh-server` rather than `mokosh-server`: the dev
# image's CMD (see Dockerfile) is `cargo run --bin mokosh-server`, so
# there is no compiled `mokosh-server` on `$PATH` inside the container.
# The binary the running server built lives at that path (the named
# `mokosh-server-target` volume compose mounts on /app/target), so this
# exec runs the same binary the server is running - no second cargo
# build, no target-lock contention with the primary process.
#
# Trailing args pass through, so `--json` renders one JSON envelope for CI
# and `--text` (the default) prints the operator table.
# SPEC-10.93
[doc("Boot every provider seam and report per-capability pass/fail (PMS-1013).")]
[group: 'test']
verify-providers *args:
    docker compose --file {{ compose_file }} exec -T server /app/target/debug/mokosh-server verify-providers {{ args }}

# Verify the demo-critical path only: demo-data seeding (seed_demo) and the
# tenant import/export round-trip (data_transfer). A fast, targeted subset of
# `test-integration` for re-checking before building the demo (PMS-677). Same
# Postgres-backed setup as `test-integration`, including its superuser
# DATABASE_URL override (see the note there for why `mokosh_migrator` cannot
# run a `#[mokosh_test]` suite).
# SPEC-10.94
[doc("Run the demo-critical subset of the integration suite: seed_demo plus data_transfer (PMS-677).")]
[group: 'test']
verify-demo: ensure-env ensure-test-db-roles
    docker compose --file {{ compose_file }} run --rm -e SQLX_OFFLINE=true server sh -c 'DATABASE_URL="$MOKOSH_ADMIN_DATABASE_URL" cargo test --test seed_demo --test data_transfer -- --test-threads=4'

# Run the Playwright E2E suite against staging (or $E2E_BASE_URL). Trailing args
# pass through to `playwright test`, e.g. `just test-e2e --headed`. PMS-140.
# bun, not npm: e2e/ has a bun.lock and no package-lock.json, so `npm ci` fails
# outright, and e2e.yml installs with bun too (PMS-852). All three browsers, not
# just chromium: the `setup` project runs on Firefox and there is a `webkit`
# project, so a chromium-only install dies before the first assertion.
# SPEC-10.95
[doc("Run the Playwright E2E suite against staging or $E2E_BASE_URL; trailing args go to `playwright test` (PMS-140).")]
[group: 'test']
test-e2e *args:
    cd e2e && bun install --frozen-lockfile && bun x playwright install chromium firefox webkit && bun x playwright test {{args}}

# SPEC-10.102
# Build release binaries
[group: 'build']
build:
    cargo build --release --bins

# SPEC-10.391
# SPEC-10.79
# Build OCI image for validation (builder stage)
[group: 'check']
check-docker:
    #!/usr/bin/env nu
    let git_hash = (^git rev-parse --short=12 HEAD | str trim)
    let git_describe = (^git describe --tags --always --dirty | str trim)
    let build_date = (date now | date to-timezone utc | format date '%Y-%m-%dT%H:%M:%SZ')
    docker buildx build --target builder --build-arg $"MOKOSH_GIT_HASH=($git_hash)" --build-arg $"MOKOSH_GIT_DESCRIBE=($git_describe)" --build-arg $"MOKOSH_BUILD_DATE=($build_date)" --tag mokosh-server:check --file oci-build/Dockerfile .

# SPEC-10.390
# Create .env from the committed .env.example if missing, generating a strong
# random value for every self-owned secret so a generic password never lands in
# .env (PMS-490). Only the create path generates; an existing .env is left
# untouched, so the recipe stays idempotent as a dependency of other recipes.
# Third-party credentials (Stripe, Twilio, Slack, Infisical client) stay
# empty placeholders because they cannot be generated. Passwords that get
# interpolated into postgres:// URLs are hex (URL-safe alphanumeric); the URL
# lines are rebuilt from the same generated values so host-side tools (sqlx-cli)
# stay consistent with the container roles compose provisions from the knobs.
# SPEC-10.80
[private]
[group: 'hooks']
ensure-env:
    #!/usr/bin/env nu
    if ('.env' | path exists) { return }
    # Self-owned secrets. DB passwords are hex (URL-safe, >= 24 chars) so they
    # interpolate raw into postgres:// URLs; ENCRYPTION_KEY = 64 hex (32 bytes);
    # JWT_SECRET = 64 hex (256-bit); INFISICAL_ENCRYPTION_KEY = 32 hex (16 bytes);
    # INFISICAL_AUTH_SECRET = base64 of 32 random bytes.
    let pg_password = (^openssl rand -hex 24 | str trim)
    let migrator_password = (^openssl rand -hex 24 | str trim)
    let app_password = (^openssl rand -hex 24 | str trim)
    let jwt_secret = (^openssl rand -hex 32 | str trim)
    let encryption_key = (^openssl rand -hex 32 | str trim)
    let infisical_pg_password = (^openssl rand -hex 24 | str trim)
    let infisical_encryption_key = (^openssl rand -hex 16 | str trim)
    let infisical_auth_secret = (^openssl rand -base64 32 | str trim)
    let minio_root_password = (^openssl rand -hex 24 | str trim)
    # Scalar KEY=value replacements plus URL lines rebuilt from the same passwords.
    # PMS-1376: the three host-side URLs keep `${MOKOSH_PG_HOST_PORT}` as literal
    # text rather than resolving it here, so the generated .env writes the port
    # in one place the way the template does. A Nushell interpolated string
    # substitutes `(expr)` and passes `${...}` through untouched, and every
    # reader of these three expands it: sqlx-cli (dotenvy) for `just
    # migrate-run`, Compose when it forwards them, and the bootstrap CLI.
    let overrides = {
        MOKOSH_PG_PASSWORD: $pg_password
        MOKOSH_MIGRATOR_PASSWORD: $migrator_password
        MOKOSH_APP_PASSWORD: $app_password
        JWT_SECRET: $jwt_secret
        ENCRYPTION_KEY: $encryption_key
        INFISICAL_PG_PASSWORD: $infisical_pg_password
        INFISICAL_ENCRYPTION_KEY: $infisical_encryption_key
        INFISICAL_AUTH_SECRET: $infisical_auth_secret
        MINIO_ROOT_PASSWORD: $minio_root_password
        DATABASE_URL: $"postgres://postgres:($pg_password)@localhost:${MOKOSH_PG_HOST_PORT}/mokosh"
        MOKOSH_ADMIN_DATABASE_URL: $"postgres://postgres:($pg_password)@localhost:${MOKOSH_PG_HOST_PORT}/mokosh"
        MOKOSH_APP_DATABASE_URL: $"postgres://mokosh_app:($app_password)@localhost:${MOKOSH_PG_HOST_PORT}/mokosh"
        INFISICAL_DB_CONNECTION_URI: $"postgres://infisical:($infisical_pg_password)@infisical-postgres:5432/infisical"
    }
    let keys = ($overrides | columns)
    let rendered = (
        open .env.example --raw
        | lines
        | each {|line|
            let key = ($line | split row '=' | get 0?)
            if ($key != null) and ($key in $keys) {
                $"($key)=($overrides | get $key)"
            } else {
                $line
            }
        }
        | str join "\n"
    )
    $"($rendered)\n" | save .env
    print "ensure-env: created .env with freshly generated self-owned secrets"

# SPEC-10.388: .env replaced via .env.new
# Bring up the Traefik-routed dev stack (mokosh-server + Postgres + mailpit; no Infisical, use just dev-infisical). Routed at https://{USER}-mokosh-api.a8n.run. Trailing args go to `docker compose up` (e.g. --build --detach).
# SPEC-10.81
[doc("Start the Traefik-routed dev stack in Docker. Trailing args go to `docker compose up` (e.g. --build --detach).")]
[group: 'dev']
dev *args: ensure-env
    #!/usr/bin/env nu
    # USER is the only value this recipe stamps, and it is load-bearing: it
    # names every per-developer container, volume and network, and the Traefik
    # router host. No LAN IP is discovered any more (PMS-863). Nothing in
    # compose.dev.yml publishes a host port on one - postgres and mailpit
    # publish on loopback and the server is ingress-only via Traefik - and a
    # var written on every run that nothing reads is what makes reintroducing
    # such a publish look supported. That is the PMS-496 defect: an earlier
    # version bound dev services to the first non-loopback address, which on
    # some hosts is PUBLIC, and postgres:postgres was popped by the PG_MEM
    # botnet.
    let user_name = (^whoami | str trim)
    print $"Starting the dev stack as ($user_name), routed at https://($user_name)-mokosh-api.a8n.run"
    let updated = (
        open .env --raw
        | lines
        | where not ($it | str starts-with 'USER=')
        | append $"USER=($user_name)"
        | str join "\n"
    )
    if ('.env.new' | path exists) { rm .env.new }
    $"($updated)\n" | save .env.new
    mv .env.new .env
    docker compose --file {{ compose_file }} up {{ args }}

# SPEC-10.388
# Start only Infisical + its Postgres (opt-in; not started by `just dev`).
# SPEC-10.82
[doc("Start Infisical and its Postgres sidecar (compose profile: infisical)")]
[group: 'dev']
dev-infisical *args: ensure-env
    #!/usr/bin/env nu
    # Point the server container at Infisical by service DNS. `just dev` leaves
    # this empty so /ready reports infisical "skipped" instead of 503ing against
    # the profile-gated service (PMS-707); restart `server` to pick it up.
    let updated = (
        open .env --raw
        | lines
        | where not ($it | str starts-with 'MOKOSH_SERVER_INFISICAL_ADDRESS=')
        | append 'MOKOSH_SERVER_INFISICAL_ADDRESS=http://infisical:8080'
        | str join "\n"
    )
    if ('.env.new' | path exists) { rm .env.new }
    $"($updated)\n" | save .env.new
    mv .env.new .env
    docker compose --file {{ compose_file }} --profile infisical up {{ args }} infisical infisical-postgres

# SPEC-10.388 SPEC-10.389
# Start only MinIO (opt-in; not started by `just dev`). PMS-958.
# SPEC-10.83
[doc("Start a MinIO object store and point the blank STORAGE_S3_* keys in .env at it (compose profile: s3)")]
[group: 'dev']
dev-s3 *args: ensure-env
    #!/usr/bin/env nu
    # Fill in the STORAGE_S3_* keys that are blank so `just test-integration` runs the
    # S3 suite against this MinIO. STORAGE_BACKEND is left alone on purpose:
    # the server keeps writing to the attachments volume until an operator
    # sets it to `s3` and restarts `server`, the way `dev-infisical` only
    # points at Infisical and never flips SECRET_BACKEND.
    let lines = (open .env --raw | lines)
    def value-of [lines: list<string>, key: string] {
        $lines
        | where ($it | str starts-with $"($key)=")
        | append $"($key)="
        | first
        | str replace $"($key)=" ''
        | str trim
    }
    let root_user = (value-of $lines 'MINIO_ROOT_USER')
    let root_password = (value-of $lines 'MINIO_ROOT_PASSWORD')
    if ($root_user | is-empty) or ($root_password | is-empty) {
        error make { msg: "MINIO_ROOT_USER / MINIO_ROOT_PASSWORD are missing or blank in .env; copy both keys from .env.example and give the password a value (a .env generated before PMS-958 has neither)" }
    }
    let wanted = {
        STORAGE_S3_ENDPOINT: 'http://minio:9000'
        STORAGE_S3_BUCKET: 'mokosh'
        STORAGE_S3_REGION: 'us-east-1'
        STORAGE_S3_PATH_STYLE: 'true'
        STORAGE_S3_ACCESS_KEY_ID: $root_user
        STORAGE_S3_SECRET_ACCESS_KEY: $root_password
    }
    mut updated = $lines
    for key in ($wanted | columns) {
        if (value-of $updated $key | is-not-empty) { continue }
        $updated = (
            $updated
            | where not (($it | str starts-with $"($key)=") or ($it | str starts-with $"# ($key)="))
            | append $"($key)=($wanted | get $key)"
        )
    }
    if ('.env.new' | path exists) { rm .env.new }
    $"($updated | str join "\n")\n" | save .env.new
    mv .env.new .env
    docker compose --file {{ compose_file }} --profile s3 up {{ args }} minio

# Stop the dev stack. Volumes preserved. `--remove-orphans` cleans up any
# stray containers left over from an older multi-file layout.
# SPEC-10.84
[doc("Stop the dev stack (volumes preserved)")]
[group: 'dev']
down: ensure-env
    docker compose --file {{ compose_file }} down --remove-orphans

# Bootstrap Infisical for the dev stack (run once after `just dev`).
# SPEC-10.85
[doc("Bootstrap Infisical for the dev stack (run once after `just dev`)")]
infisical-bootstrap: ensure-env
    #!/usr/bin/env nu
    let env_file = ".env.infisical"
    let envs = if ($env_file | path exists) {
        open $env_file
        | lines
        | where $it !~ '^#'
        | where ($it | is-not-empty)
        | parse '{name}={value}'
        | transpose --header-row --as-record
    } else {
        {}
    }
    with-env $envs {
        cargo run --quiet --bin mokosh-server -- bootstrap-infisical
    }

# PMS-729: seed the client-portal login fixture set into the running dev
# database (three tenants + one portal contact each, sharing a fixed dev
# password). Idempotent. Refuses if ENVIRONMENT is not development/dev/test.
# Run once after `just dev` boots to exercise the path-based portal login
# at http://localhost:4301/portal/{portal_id}/login (portal_id from the
# seeded Company row).
# SPEC-10.86
[doc("Seed the PMS-729 client-portal fixture tenants + contacts into the running dev DB (idempotent, dev-only).")]
[group: 'dev']
dev-seed-portal: ensure-env
    docker compose --file {{ compose_file }} run --rm --no-deps -e SQLX_OFFLINE=true server sh -c 'DATABASE_URL="$MOKOSH_ADMIN_DATABASE_URL" cargo run --quiet --bin mokosh-bootstrap -- dev-seed-portal'

# SPEC-10.391
# SPEC-10.103: same build args as check-docker (SPEC-10.79), computed identically
# Build OCI image
[group: 'build']
build-docker:
    #!/usr/bin/env nu
    let git_hash = (^git rev-parse --short=12 HEAD | str trim)
    let git_describe = (^git describe --tags --always --dirty | str trim)
    let build_date = (date now | date to-timezone utc | format date '%Y-%m-%dT%H:%M:%SZ')
    docker buildx build --build-arg $"MOKOSH_GIT_HASH=($git_hash)" --build-arg $"MOKOSH_GIT_DESCRIBE=($git_describe)" --build-arg $"MOKOSH_BUILD_DATE=($build_date)" --tag mokosh-server:local --file oci-build/Dockerfile .

# SPEC-10.104
# Run database migrations against the running database
[group: 'db']
migrate-run:
    sqlx migrate run

# SPEC-10.105
# Create a new migration
[group: 'db']
migrate-create name:
    sqlx migrate add {{ name }}

# -- Cleanup ------------------------------------------------------------------

# SPEC-10.87
# Tear down this repo's dev footprint: stop the dev stack (compose.dev.yml) with its network, remove this repo's named volumes (Postgres data, Infisical Postgres data, cargo build target, uploaded attachments/logos), delete the local target/ build dir, and remove the generated .env. Scoped to this repo via the ${USER}-suffixed volume names; safe on a shared host.
[group: 'cleanup']
dev-clean: ensure-env
    #!/usr/bin/env nu
    docker compose --file {{ compose_file }} down --remove-orphans
    let suffix = $env.USER
    let vols = [
        $"dev-mokosh-postgres-data-($suffix)"
        $"dev-mokosh-infisical-postgres-data-($suffix)"
        $"dev-mokosh-server-target-($suffix)"
        # PMS-836: uploads (ticket attachments + tenant logos under ATTACHMENT_DIR).
        $"dev-mokosh-attachments-($suffix)"
    ]
    let existing = docker volume ls --quiet | lines
    for vol in $vols {
        if $vol in $existing {
            docker volume rm $vol
        }
    }
    let paths = [target]
    for p in $paths {
        if ($p | path exists) {
            rm --recursive $p
            print $"removed ($p)"
        }
    }
    if ('.env' | path exists) {
        rm .env
        print "removed .env"
    }
    print "dev-clean: done"

# SPEC-10.88
# Everything dev-clean does, plus remove the Docker images this repo builds and prune its buildx cache. Run for a from-scratch rebuild.
[group: 'cleanup']
dev-clean-all: dev-clean
    #!/usr/bin/env nu
    let images = [
        "mokosh-server:check"
        "mokosh-server:local"
    ]
    for img in $images {
        let present = (do { ^docker image inspect $img } | complete).exit_code == 0
        if $present {
            docker image rm $img
        }
    }
    docker buildx prune --force
    print "dev-clean-all: done"

# Aggregate sweep recipe set. Mirrors the documented
# aggregate/psa-sweep-YYYYMMDD workflow: branch off the default, merge each
# bundled PR's head, resolve conflicts by hand, push, open the aggregate PR.
# `aggregate_gate` is the per-repo final sanity check; the aggregate PR's own
# CI validates the full combination.
aggregate_base := "develop"
aggregate_gate := "check-fmt"

# Idempotent: switches to the branch when it already exists locally. Refuses
# to run if the working tree is dirty.
# Create or resume today's aggregate branch off origin/<aggregate_base>.
[group: 'sweep']
psa-sweep-start:
    #!/usr/bin/env nu
    if (git status --porcelain | str trim) != "" {
        print --stderr "working tree is dirty; commit or stash before starting an aggregate"
        exit 1
    }
    let base = "{{aggregate_base}}"
    let today = (date now | format date '%Y%m%d')
    let branch = $"aggregate/psa-sweep-($today)"
    git fetch origin --prune
    let exists = (do { ^git show-ref --verify --quiet $"refs/heads/($branch)" } | complete | get exit_code) == 0
    if $exists {
        git switch $branch
    } else {
        git switch -c $branch $"origin/($base)"
    }
    print $"aggregate branch ready: ($branch) \(off origin/($base)\)"

# On conflict, leaves the merge in progress so the user can resolve by hand;
# the known conflict patterns are documented in the body of the most recent
# aggregate PR (enum-add collisions are the recurring class here).
# Merge a bundled PR's head branch into the current aggregate.
[group: 'sweep']
psa-sweep-merge PR:
    #!/usr/bin/env nu
    let pr = "{{PR}}"
    let view = (do { ^fj --host dev.a8n.run pr view $pr --json } | complete)
    if $view.exit_code != 0 {
        print --stderr $"fj pr view ($pr) failed: ($view.stderr)"
        exit 1
    }
    let head = ($view.stdout | from json | get head_ref)
    git fetch origin $"($head):refs/remotes/origin/($head)"
    let branch = (git branch --show-current)
    let subject = $"Merge ($head) \(aggregate ($branch | str replace 'aggregate/psa-sweep-' ''))"
    let m = (do { ^git merge --no-ff --no-edit -m $subject $"origin/($head)" } | complete)
    if $m.exit_code != 0 {
        print --stderr $"conflict merging #($pr) \(($head)\). Resolve by hand, then run `git commit` and continue with the next PR or `just psa-sweep-finish`."
        print --stderr "Known conflict patterns are documented in the body of the most recent aggregate PR."
        exit 1
    }
    print $"merged #($pr) \(($head)\)"

# BUNDLED and SKIPPED are comma-separated PR numbers. The body goes through
# --body-file so long lines are not re-wrapped.
# Run the per-repo gate, push the aggregate branch, and open the aggregate PR.
[group: 'sweep']
psa-sweep-finish BUNDLED SKIPPED="":
    #!/usr/bin/env nu
    let branch = (git branch --show-current)
    if not ($branch | str starts-with "aggregate/psa-sweep-") {
        print --stderr $"not on an aggregate branch \(currently ($branch)\)"
        exit 1
    }
    just {{aggregate_gate}}
    let bundled = ("{{BUNDLED}}" | split row "," | each { |n| $n | str trim } | where { |n| $n != "" })
    let skipped = ("{{SKIPPED}}" | split row "," | each { |n| $n | str trim } | where { |n| $n != "" })
    if ($bundled | is-empty) {
        print --stderr "psa-sweep-finish needs at least one PR number in BUNDLED"
        exit 1
    }
    git push --set-upstream origin $branch
    let date = ($branch | str replace 'aggregate/psa-sweep-' '')
    let bundled_lines = ($bundled | each { |n| $"- #($n)" } | str join (char newline))
    let skipped_section = if ($skipped | is-empty) { "" } else {
        let lines = ($skipped | each { |n| $"- #($n)" } | str join (char newline))
        $"(char newline)(char newline)## Skipped PRs(char newline)(char newline)($lines)"
    }
    let count = ($bundled | length)
    let body = $"## Summary(char newline)(char newline)Aggregate PR bundling ($count) mokosh-server PRs so they land into {{aggregate_base}} as one merge.(char newline)(char newline)## Bundled PRs(char newline)(char newline)($bundled_lines)($skipped_section)(char newline)(char newline)## Verification(char newline)(char newline)`just {{aggregate_gate}}` passes on the aggregate. Individual PR CI already proved each piece green on its own; the aggregate's own CI validates the combination.(char newline)(char newline)🤖 Generated with [Claude Code](https://claude.com/claude-code)(char newline)"
    let body_file = (mktemp --tmpdir --suffix .md | str trim)
    $body | save --force $body_file
    let title = $"chore: mokosh-server aggregate ($date) \(($count) PRs\)"
    fj --host dev.a8n.run pr create $title --body-file $body_file
    print $"aggregate PR opened for ($branch)"

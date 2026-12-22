# Recipes

Every task in this repository runs through [`just`](https://github.com/casey/just). `just --list` prints the grouped view straight from the `justfile` and is the source of truth if it and this page ever disagree; the annotated tour below is grouped the same way.

```nu
# General
just                        # the `default` recipe: list every recipe
just install-hooks          # install the git pre-commit and pre-push hooks (once per fresh clone) -> run `just pre-commit` and `just pre-push` [from common]
just pre-commit             # fmt-only check plus check-tree-ownership, runs on every commit [from common]
just check-tree-ownership    # fail if the working tree contains any path not owned by the host user [from common]
just pre-push                # check.yml's cargo checks except doc tests (fmt/clippy/compile/unit), no scope guard, in the dev `server` container [from common]

# Dev stack
just dev [args]             # start the dev stack (args go to `docker compose up`, e.g. --build --detach)
just dev-infisical [args]   # start Infisical and its Postgres sidecar (compose profile: infisical)
just dev-s3 [args]          # start a MinIO object store and point the blank STORAGE_S3_* keys in .env at it (compose profile: s3)
just dev-seed-portal        # seed the client-portal fixture tenants + contacts into the running dev DB (idempotent, dev-only)
just down                   # stop the dev stack (volumes preserved)
just dev-clean              # stop the stack, remove this repo's volumes and target/, delete .env (keeps .env.infisical)
just dev-clean-all          # everything dev-clean does, plus remove this repo's images and prune its buildx cache
just infisical-bootstrap    # one-time: drive Infisical first-run setup and fill INFISICAL_* in .env

# Dev (local)
just dev-local [args]       # start local dev server in Docker (cargo-watch)
just dev-local-detach       # start local dev server in Docker, detached
just dev-local-stop         # stop local dev containers
just dev-logs               # tail logs from the local dev stack
just ensure-bind-sources    # create each dev_bind_sources directory host-owned, repairing an empty root-owned one

# Checks
just check                  # umbrella: every check.yml step except its cargo test steps (see below)
just check-compile          # cargo check --all-targets
just check-build            # cargo build --all-targets
just check-clippy           # cargo clippy --all-targets -- -D warnings (same as check.yml)
just check-fmt              # cargo fmt --all --check
just check-justfile         # fail if the root justfile redefines a recipe that must come from common/common.just
just check-docker           # build the OCI image's builder stage only (validation; NOT in `just check`)
just check-migrations       # fail if two migrations share a numeric prefix
just check-migration-versions # guard against sqlx migration-version collisions and width mismatches
just check-migration-versions-against-base <base_ref> # fail if a PR's migrations would collide with origin/main after the merge
just check-migration-immutability # fail if a migration already on main is modified or deleted
just check-guarded-content-migrations # fail if a migration after 209 guards a content UPDATE without asserting its row count
just check-pool-safety      # fail if a serving `.pool()` call lacks its `// SAFETY` note
just check-validate-parity  # fail if a Create*Request and its Update*Request validate a field differently
just check-route-consumers # fail if a route has no SPA caller and no dated parity record
just check-mail-copy        # fail if a `Mailer` helper duplicates a seeded template's copy
just check-rate-limit-helper # fail if a 429 response is built outside the shared builder
just check-runner-labels    # fail if a CI job requests the wrong runner label
just check-oci-cache        # fail if the OCI build leaves the type=gha runner cache
just check-oci-publish-tags # fail if the publish tags drift from oci-build/get-tags.nu
just check-workspace-deps   # fail if [workspace.dependencies] and its members disagree
just check-unused-deps      # cargo-machete: fail on a dependency with no call site
just check-env-example      # fail if a var the code reads is missing from .env.example or compose.dev.yml
just check-build-target-storage # fail if the cargo target directory sits on a memory-backed filesystem
just check-doc-recipes      # fail if a guarded doc names a recipe the justfile lacks
just check-config-doc-paths # fail if a docs/ path in .env.example, compose.dev.yml or the justfile is missing
just check-config-docs      # fail if docs/configuration.md disagrees with the registry's since/required facts
just check-doc-links        # fail if a relative Markdown link does not resolve to an existing path
just check-claude-md        # fail if CLAUDE.md passes 20,000 bytes, a prose line passes 400 chars, or a docs/ link or anchor breaks
just check-develop-model    # fail if the CI trigger shape, PR/push split, or image-publisher mode table drifts from SPEC-10.49
just check-earlier-change-phrase # fail if the 951a7436 scrub-placeholder phrase reappears outside migrations/ and docs/specification.md
just check-spelling         # cspell dictionary check, same as check.yml's check-spelling job; not in `just check` [from common]
just check-dprint           # dprint formatting check, same as check.yml's check-dprint job; not in `just check` [from common]
# check.yml's check-specification job has no local recipe: it reads the pull request's base SHA, title and labels from the `pull_request` event, which only exists in CI

# CI history (not part of `just check`: needs the network)
just ci-log [args]          # print a Forgejo Actions job's log (--list, --workflow, --sha, --run)
just ci-stalls [days]       # report CI runs that outlived their job's timeout-minutes; needs FORGEJO_TOKEN
just ci-stalls-self-test    # prove the stall report still reports, on fixtures, with no token
just job-metrics-report [runs] [job] # aggregate the last `runs` finished runs' JOB-METRICS lines into a per-run table and a per-job min/avg/p95/max summary

# Format, test, build
just fmt                    # cargo fmt --all
just test                   # cargo test --workspace --lib --bins (unit tests only)
just ensure-test-db-roles   # create the DB roles the migrations grant to, before the Postgres-backed suite
just test-integration       # Postgres-backed tests/suites/*.rs suite in the dev `server` container (mirrors CI integration.yml)
just test-integration-unsupported # the suites integration.yml skips: functionality nothing currently uses (mirrors CI integration-unsupported.yml)
just verify-demo            # the demo-critical subset of the integration suite (seed_demo + data_transfer)
just verify-providers       # boot every provider seam against the running dev stack, report pass/fail per capability
just test-e2e [args]        # Playwright E2E suite against staging or $E2E_BASE_URL (args go to `playwright test`)
just build                  # cargo build --release --bins
just build-docker           # build the production OCI image (oci-build/Dockerfile)
just build-docker-export    # export the release binary from the `binary` stage to ./dist/{{binary_name}}

# Native
just lint                   # run clippy with warnings as errors
just run [args]             # run locally with cargo, forwarding any args (e.g. `just run pr list`)
just typecheck              # type-check without producing artifacts

# Configuration docs
just config-docs            # regenerate docs/configuration.md's Recently added changelog and Required / Added in columns
just config-since <version> [--json] # every configuration change after <version>, each with its level: won't start, feature off, or unmarked (pre-upgrade checklist)

# Database
just migrate-run            # apply pending migrations against $DATABASE_URL
just migrate-create <name>  # create a new migration file

# Release
just create-release <bump>  # bump version (major|minor|hotfix), push release branch, print PR link [from common]
just config-release-notes <version> [--ref main] # the configuration-changes block for that release's notes, linking its changelog entry

# Sweep (aggregate PRs)
just psa-sweep-start         # create or resume today's aggregate/psa-sweep-YYYYMMDD branch off origin/develop
just psa-sweep-merge PR      # merge a bundled PR's head branch into the current aggregate branch
just psa-sweep-finish BUNDLED SKIPPED="" # run the per-repo gate, push the aggregate branch, and open the aggregate PR
```

`ensure-env` is the one `[private]` recipe: it generates `.env` on first run and is a dependency of the recipes that need it, so it never has to be run by hand.

`just check` plus `just pre-push` together cover every step of `.forgejo/workflows/check.yml` except its doc tests, which were moved CI-only; neither covers it alone. Recipes marked `[from common]` are imported from the `psa-systems/common` submodule rather than defined here, and are configured through the variables at the top of the justfile; `check-justfile` fails the build if one is redefined locally. [`dev-docs/local-vs-ci-checks.md`](dev-docs/local-vs-ci-checks.md) maps the workflow onto the recipes step by step and states why `check-docker`, `test-integration`, `verify-demo` and `test-e2e` stay outside the umbrella.

Release mechanics, from the version bump to the published tag, are on [`architecture.md`](architecture.md).

# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Mokosh Server: PSA (Professional Services Automation) REST API for MSPs. Rust + Axum + SQLx + PostgreSQL. Two binaries:

- `mokosh-server`: long-running HTTP API (`src/main.rs`).
- `mokosh-bootstrap`: one-shot CLI for first-run Infisical setup and OIDC client registration (`src/bin/mokosh-bootstrap.rs`).

### Branch model

Changes merge into `develop` by PR; a PR into `develop` compiles
nothing. A PR into `main` runs the full suite, so that promotion is
what gates the heavy work. No workflow triggers on a push to
`develop`. Push to `main` only publishes `mokosh-server:latest`;
`workflow_dispatch` dry-runs it. See SPEC-10.49. Post-bump: `just
install-hooks` and set `INTERNAL_NAMES_PROJECT_KEYS` in the dev shell
(PSTD-1.2.8).

## Common commands

All driven through `just` (see `justfile`). Needs `just`, Nushell `0.112.2`, Docker + Compose v2, Rust `1.100.1` (the patch `rust-toolchain.toml` pins, so rustfmt and clippy match CI), `sqlx-cli`, and `cargo-machete` for the unused-dependency gate.

```
just                       # list recipes
just check                 # every check.yml step except its cargo test steps (run before pushing)
just check-compile         # cargo check --all-targets
just check-clippy          # cargo clippy --all-targets -- -D warnings (same as check.yml)
just check-fmt             # cargo fmt --all --check
just check-migration-immutability # fail if a migration already on main is modified or deleted
just check-pool-safety     # fail if a serving `.pool()` call lacks its `// SAFETY` note
just check-validate-parity # fail if a Create*Request and its Update*Request validate a field differently
just check-workspace-deps  # [workspace.dependencies] matches what members inherit
just check-unused-deps     # cargo-machete: fail on a dependency with no call site
just check-env-example     # every var the code reads has a .env.example key and a compose.dev.yml line
just check-doc-recipes     # every `just <recipe>` in a doc listed in scripts/check-doc-recipes.nu exists in the justfile
just check-config-doc-paths # every docs/ path named in .env.example / compose.dev.yml / justfile exists
just check-config-docs     # docs/configuration.md matches the registry's since/required facts; `just config-docs` regenerates it
just check-doc-links       # every relative Markdown link resolves to a path that exists
just check-claude-md       # CLAUDE.md stays under 20,000 bytes and its docs/ links resolve
# check-specification (check.yml) has no local recipe: it reads the pull request event, CI-only
just check-spelling        # cspell dictionary check, same as check.yml's check-spelling job (from common, not in `just check`)
just check-dprint          # dprint formatting check, same as check.yml's check-dprint job (from common, not in `just check`)
just fmt                   # cargo fmt --all
just test                  # unit tests (the Postgres suite is test-integration, nextest-only)
just test-integration      # Postgres-backed tests/suites/*.rs suite (mirrors CI integration.yml)
just install-hooks         # install the git pre-commit and pre-push hooks -> run `just pre-commit` and `just pre-push` (from common)
just pre-commit            # fmt check plus check-tree-ownership only; the full suite moved to `just pre-push`
just pre-push              # check.yml's cargo steps except doc tests: fmt/clippy/compile/unit, in the dev container
just build                 # cargo build --release --bins
just migrate-run           # sqlx migrate run against $DATABASE_URL
just migrate-create <name> # new migration in migrations/
just check-docker          # validate OCI image builder stage (NOT part of `just check`)
just build-docker          # build production OCI image (oci-build/Dockerfile)
```

`just check` and `just pre-push` together cover `check.yml` except its doc tests ([details](docs/dev-docs/local-vs-ci-checks.md#how-the-two-recipes-relate)). Every `just` recipe needs the `common` submodule fetched first, because `justfile` unconditionally imports `common/common.just`; `pre-commit`, `pre-push`, `install-hooks` and `create-release` additionally run recipe bodies defined inside it.

A new `check.yml` step needs its recipe in `just check` or `just pre-push`, and its line in `docs/recipes.md`.

Single test: `cargo test -p <crate> <test_name>` (workspace), e.g. `cargo test -p mokosh-server utils::totp::tests::rfc6238_vector`.

### Dev stack

A single dev stack, `compose.dev.yml`:

```
just dev                   # stack with the API on 127.0.0.1:8080 (mokosh-server + Postgres + mailpit)
just dev-infisical         # opt-in: Infisical + its Postgres (compose profile: infisical)
just dev-s3                # opt-in: MinIO, and fills the blank STORAGE_S3_* keys in .env (compose profile: s3)
just down                  # stop the dev stack, remove orphans (volumes preserved)
just dev-clean             # stop + wipe volumes + remove .env (keeps .env.infisical)
just infisical-bootstrap   # one-time after `just dev-infisical`, fills INFISICAL_* in .env
```

The OIDC client-registration recipes went with mokosh-auth: bunyip is the sole OP and owns its client registry, so RPs register with bunyip.

`just dev` rewrites `USER` in `.env` each run, generates `.env` once per clone, and runs as project `dev-mokosh-${USER}`. Details: [dev stack notes](docs/internal.md#dev-stack-notes).

## Architecture

### Top-level layout

```
src/
  main.rs               mokosh-server entrypoint: AppConfig::from_env, build router
  lib.rs                library crate root
  api/router.rs         create_api_router: every /api/v1 nest, middleware, CORS
  app_secrets/          AppSecretProviderKind: application-tier secrets, chosen by APP_SECRET_BACKEND
  bin/mokosh-bootstrap.rs CLI: bootstrap-infisical, qa-seed/qa-teardown, normalize-company-industries
  cli/                  Operator subcommands dispatched before binding a port, the provider four included
  config/               ConfigProvider: the declared key registry and the one configuration read path
  db/                   Database wrapper around sqlx::PgPool
  infisical/            Infisical HTTP client + first-run bootstrap
  modules/<name>/       Feature modules (see "Modules" below)
  pdf/                  Document model, and the one place it becomes PDF bytes
  providers/status/     ProviderStatusReport: which provider each kind is using; itself selected by no env var
  scheduler/            The interval background jobs; `one_shot` runs once per process start
  secrets/              SecretProvider: database (default) or Infisical, chosen by SECRET_BACKEND
  storage/              File storage seam; the provider of record for STORAGE_ROOT
  utils/                error, email (Mailer trait + SmtpMailer/LogMailer), crypto, validation, pagination
  version.rs            VersionInfo (build-time git hash/describe via build.rs)
  version_check.rs      Opt-in self-hosted update check against MOKOSH_UPDATE_CHECK_URL

crates/                 Workspace members: mokosh-types, build-metadata
migrations/             SQLx migrations, embedded at compile time via sqlx::migrate!
oci-build/Dockerfile    Production multi-stage Alpine + musl
Dockerfile              Dev image (debug build, source-mounted)
compose.dev.yml         Dev stack (loopback ports only)
.forgejo/workflows/     CI (Forgejo); `publish-docs.yml` pushes docs/public/ to staging on main, production on release
docs/                   Internal docs; only docs/public/ is published to docs.example.com
  public/sarracenia.toml Storefront push config; narrowed to docs/public/**/*.md only
```

### Auth: two independent mechanisms

Two parallel paths: bunyip `at+jwt` Bearers against bunyip's JWKS, and legacy HS256 Bearers on `user_sessions`. Both run the principal gate; a caller's tenant comes from membership state, never a claim. [Full text](docs/architecture.md#auth-two-independent-mechanisms).

### The contact plane is a third, fully separate identity plane

A contact (`contacts` row) owns its credential lifecycle on `/api/v1/contact/*` and never touches `users`: rotation-family sessions, MFA on both login paths, MSP-issued resets. [Full text](docs/architecture.md#the-contact-plane-is-a-third-fully-separate-identity-plane).

### Providers

[`docs/providers.md`](docs/providers.md) is the contract for every selectable-implementation seam. Read it before adding a seam or a second implementation of one. `src/config/`, `src/secrets/` and `src/storage/` follow it; application secrets, authentication and email do not yet ([`docs/ROADMAP.md`](docs/ROADMAP.md) sequences them).

Two of its rules bind any change here: provider enablement is bootstrap configuration, never served by a provider, and a key read outside its provider is the defect the model exists to prevent.

### Routing model

`create_api_router` nests `/api/v1/*` (session), `/api/v1/public/*` (no auth, by design), `/api/v1/contact/*` (contact Bearer) and the signed Bunyip, Stripe and PayPal receivers; JSON bodies pass `sanitize_json_body`. Keep the [full list](docs/architecture.md#routing-model) in step with the `.nest(...)` calls.

### Multi-tenancy

No middleware-level tenant scoping: every service method takes a `TenantId` whose constructor is reachable only through `CurrentUser::tenant()`, so a handler that forgets the caller's tenant does not compile. `TenantId::from_trusted` is the listed escape hatch. [Full text](docs/architecture.md#multi-tenancy).

### Migrations

Embedded via `sqlx::migrate!`, run at startup. Committed migrations are immutable; guarded content UPDATEs assert row counts; a GRANTed role must exist in tests; a new table is granted to `mokosh_app`. [Full text](docs/architecture.md#migration-rules).

### Module status

Around thirty modules are mounted, the 501 placeholder mechanism is gone, and the schema is still ahead of the handler layer in places. `docs/dev-docs/codebase-state.md` is a frozen 2026-05-06 snapshot, not a status: read `src/api/router.rs` for what is mounted. [Full text](docs/architecture.md#module-status).

## Conventions specific to this repo

One line per rule, or per group of rules answering one subject, linking its full text. A new convention adds its text under `docs/invariants/` and one line here, or a subsection under the group that already covers it.

- Observable behavior is normative in `docs/specification.md`'s numbered `SPEC-` requirements, cited at each implementing site.

### Billing

- Billable time is armed at creation, not approval ([details](docs/invariants/billing.md#billable-time))
- Tax derives from the tenant rate, on invoices and quotes alike ([details](docs/invariants/billing.md#tax))
- A money total has one writer, receivables and payables alike ([details](docs/invariants/billing.md#single-writer))
- What crosses to Xero or QuickBooks, in which direction and when ([details](docs/invariants/billing.md#delegated-issuing))
- A sent invoice is replaced, and the replacement voids it ([details](docs/invariants/billing.md#amendment))
- Overdue is derived; reminders are a worker ([details](docs/invariants/billing.md#overdue))
- A write-off is not a credit ([details](docs/invariants/billing.md#write-off))
- Sending emails the invoice; `sent` means it went ([details](docs/invariants/billing.md#sending))
- `net_days` derives the default due date ([details](docs/invariants/billing.md#net-terms))
- Lines copy prices; `billing_rule` decides billing ([details](docs/invariants/billing.md#products))
- A prepaid block draws down, overage bills at its rate, and unused hours roll at the period close ([details](docs/invariants/billing.md#prepaid-blocks))
- A quote is approved by its chain, or by hand when none is open ([details](docs/invariants/billing.md#quote-approval))
- An invoice uses the tenant's currency ([details](docs/invariants/billing.md#currency))
- A billing read is gated by extractor, dual-plane routes in the body ([details](docs/invariants/billing.md#financial-read-gates))

### Documents and PDF

- An invoice freezes the MSP's identity at first send ([details](docs/invariants/documents.md#issuer))
- An issued document is kept, not reproduced ([details](docs/invariants/documents.md#issued-bytes))
- A line names the work; a document addresses the customer ([details](docs/invariants/documents.md#bill-to))
- A document names the person it was sent to ([details](docs/invariants/documents.md#recipient))
- PDFs embed Noto Sans ([details](docs/invariants/documents.md#fonts))
- A PDF embeds only the glyphs it drew ([details](docs/invariants/documents.md#subsetting))
- The document template is a tenant setting ([details](docs/invariants/documents.md#templates))

### Time and work days

- `entry_kind` splits client work from the MSP's own time ([details](docs/invariants/time.md#entry-kind))
- Timesheets are a gated module ([details](docs/invariants/time.md#timesheets-gate))
- A work day is derived from its segments ([details](docs/invariants/time.md#work-day))
- "Today" is the person's zone, never UTC ([details](docs/invariants/time.md#today))
- A tenant-level job takes the tenant's day ([details](docs/invariants/time.md#tenant-day))
- A work-day segment can be corrected ([details](docs/invariants/time.md#segment-edits))

### Identity and auth

- `ENCRYPTION_KEY` must parse as 32 bytes ([details](docs/invariants/identity-auth.md#encryption_key))
- `CORS_ORIGIN` must be a valid header value ([details](docs/invariants/identity-auth.md#cors_origin))
- `LOGIN_APPROVAL_ENABLED` gates suspicious logins ([details](docs/invariants/identity-auth.md#login-approval))
- `users` mirrors to `identities` one way ([details](docs/invariants/identity-auth.md#identity-mirror))
- A TOTP secret is sealed on both planes ([details](docs/invariants/identity-auth.md#totp-secret))
- A grant invitation mirrors into Bunyip only on accept, and cancel never orphans it ([details](docs/invariants/identity-auth.md#grant-invitations))
- A setting's category, not its route, decides whether every user or only an admin reaches it ([details](docs/invariants/identity-auth.md#settings-visibility))

### Configuration and providers

- Stored files go through one seam, `crate::storage` ([details](docs/invariants/config-providers.md#storage-seam))
- The storage provider is chosen once per process ([details](docs/invariants/config-providers.md#storage-provider))
- Config has one read path over a declared registry ([details](docs/invariants/config-providers.md#config-registry))
- A secret may be declared to its own provider, which is not a fallback ([details](docs/invariants/config-providers.md#per-secret-declaration))
- A selectable implementation is a provider ([details](docs/invariants/config-providers.md#provider-naming))
- The deployment mode supplies default providers ([details](docs/invariants/config-providers.md#deployment-mode))
- The hosted deployments declare the database secret provider ([details](docs/providers.md#what-the-hosted-deployments-actually-declare))
- SMTP when `SMTP_HOST` is set, else `LogMailer` ([details](docs/invariants/config-providers.md#email-backend))
- Untrusted outbound URLs pass `guard_outbound_url` ([details](docs/invariants/config-providers.md#outbound-urls))
- `integrations.status` has one writer ([details](docs/invariants/config-providers.md#payment-status))
- The Google OAuth client is the host's ([details](docs/invariants/config-providers.md#google-client))
- A one-time correction runs once per boot ([details](docs/invariants/config-providers.md#one-shots))
- Healing one DB role's password never rewrites the other's ([details](docs/architecture.md#migration-rules))
- A feature toggle is a registry entry, off unless a row says otherwise ([details](docs/public/feature-toggles.md))
- Every stored object puts its tenant first ([details](docs/invariants/config-providers.md#tenant-first))
- Storage settings are `STORAGE_`-prefixed ([details](docs/invariants/config-providers.md#storage-names))

### Error handling

- A lookup that found nothing is not a failed attempt ([details](docs/invariants/error-visibility.md#2-a-lookup-that-found-nothing-is-not-a-failed-attempt))
- A client-stated conflict is not a server fault ([details](docs/invariants/error-visibility.md#4-a-client-stated-conflict-is-not-a-server-fault))

### CI, release and repo hygiene

- Branches are `fix/`, `feat/`, `chore/`; no `gh` ([details](docs/invariants/ci-release.md#branches))
- A compiling CI job uses the dev runner label ([details](docs/invariants/ci-release.md#runner-labels))
- OCI builds cache through `type=gha` only ([details](docs/invariants/ci-release.md#oci-cache))
- The trigger alone picks the image tag ([details](docs/invariants/ci-release.md#publish-tags))
- Pull requests gate the merge; `cache-warm.yml` fills the shared build cache on `push: main` without re-running tests ([details](docs/invariants/ci-release.md#single-build))
- `[workspace.dependencies]` lists only inherited crates ([details](docs/invariants/ci-release.md#workspace-deps))
- `cargo machete` fails an unused dependency ([details](docs/invariants/ci-release.md#unused-deps))
- Release image caches dependencies in their own layer ([details](docs/invariants/ci-release.md#image-layers))
- A config read needs registry, `.env.example` and compose entries ([details](docs/invariants/ci-release.md#env-parity))
- A config key states `since` and `required`; the config doc is generated ([details](docs/invariants/ci-release.md#config-docs))
- Two migrations cannot share a version ([details](docs/invariants/ci-release.md#migration-versions))
- A red integration run blocks the merge ([details](docs/invariants/ci-release.md#integration-required))
- `just create-release` opens the release PR ([details](docs/invariants/ci-release.md#releases))
- A database test is `#[mokosh_test]` ([details](docs/invariants/ci-release.md#test-databases))
- The SPA repository is `mokosh-apps` ([details](docs/invariants/ci-release.md#client-repo))
- Docker resources carry the app prefix ([details](docs/invariants/ci-release.md#docker-naming))
- `docs/specification.md` is the normative requirement set; code cites it as `// SPEC-<section>.<n>` ([specification](docs/specification.md))

### Knowledge base

- A KB version records who, what kind and why ([details](docs/invariants/kb.md#versions))
- KB comments are staff-only ([details](docs/invariants/kb.md#comments))
- Templated articles render dual-plane, validated server-side ([details](docs/invariants/kb.md#template-rendering))

### Contacts and mail

- A contact's company mirror is written with its link ([details](docs/invariants/contacts.md#company-mirror))
- Ticket-note editing is a tenant policy ([details](docs/invariants/contacts.md#note-editing))
- A second mail audience is a second event ([details](docs/invariants/contacts.md#mail-audiences))
- The label selection is the import filter ([details](docs/invariants/contacts.md#sync-labels))
- A contact source's connection and its cadence live in contact sync ([details](docs/invariants/contacts.md#contact-syncs-own-home))

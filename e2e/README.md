# Mokosh E2E suite (Playwright)

End-to-end tests that run against a **deployed** mokosh-server instance (staging
by default), not a CI-built artifact. Phase 1: stand up the harness,
shake out flakiness. The CI run is **post-merge and informational**, not a merge
gate (promoting it is tracked separately).

## What it covers

| Area                                     | File                             | How                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ---------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Payment gateway credentials              | `tests/payment-gateways.spec.ts` | two tests. One, not tagged so it runs on production too, reconciles `GET /integrations` against `GET /payment-gateways`: a provider reading `connected` with no gateway row offers a Pay Now button whose click cannot be served, and the settings page cannot show it because its label is derived from the gateway list. A deployment was found in that state by reading the database by hand. The other, `@external`: lists the gateways, keeps the ones that are `is_active` and `configured`, and `POST /payment-gateways/{provider}/check` on each. Fails on a `failed` outcome naming provider, check and the provider's own detail; prints `not_checkable` without failing, because that outcome exists where a field cannot be verified remotely (Stripe's webhook signing secret) and treating it as a pass would be the lie the provider module avoids. Skips when no gateway is configured. Configures nothing, so it verifies what is deployed |
| Onboarding, admin half                   | `tests/onboarding.spec.ts`       | request context against `/api/v1/invitations`: invite a tagged plus-address on the E2E mailbox, assert `status = pending` and `mail_sent = true` on the create response, assert it is listed, then revoke it and assert it is gone. Covers the part of the manual weekly onboarding walk a machine can check; the spec header records what it cannot cover (bunyip owns self-service signup, a `POST /auth/users` user is `pending` with no password, a first password needs an emailed reset token, and there is no user DELETE so creating one would be residue)                                                                                                                                                                                                                                                                                                                                                                                               |
| Auth login / session / logout            | `tests/auth.spec.ts`             | real browser drives the SPA login form (TOTP-aware), opens the avatar menu, clicks Logout, asserts URL returns to the hub's `/login` (**quarantined - `test.fixme`**; after the un-fixme merged, post-merge CI exposed a separate failure mode where the browser projects' login deterministically stalls when run after `setup` finishes - form submit click no-op's, URL stays on the hub `/login`. Bunyip's `/logout` fix IS deployed; this is a different problem)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| OIDC token flow                          | `tests/oidc.spec.ts`             | request context with replayed OP session cookies (from `e2e/.auth/op-state.json`, written by setup): `/oauth2/authorize` -> code -> `/oauth2/token` -> `/oauth2/userinfo` -> refresh (PKCE). Asserts the full OP contract; mokosh-server's RS path is exercised indirectly by every other api test (**quarantined - `test.fixme`**; the diagnostic run #2098 proved `bunyip_op_session` is captured, persisted on the right domain, and replayed by the fixture, yet `/oauth2/authorize` still 302s to `/login` with no `state`. Root cause is bunyip's COOKIE_DOMAIN / `bunyip_op_session` scoping, not an e2e forwarding defect; un-fixme when the upstream fix ships)                                                                                                                                                                                                                                                                                    |
| Form validation (AC7)                    | `tests/form-validation.spec.ts`  | real browser drives the SPA create forms (new-ticket, new-contact): an empty submit must flag EVERY missing required field at once (per-field inline errors; company in the form-level banner) and not navigate, and correcting a field clears only its error. DOM-only, like `auth.spec.ts` (the FormGuard validation is client-side and never reaches an API). Runs in the `chromium` / `firefox` / `webkit` projects (**quarantined - `test.fixme`**; un-fixme once the target's mokosh-apps SPA includes the `FormGuard` migration AND the browser-login path is green - it shares `loginViaSpa`, currently blocked by the stall)                                                                                                                                                                                                                                                                                                                       |
| Tickets CRUD                             | `tests/tickets.spec.ts`          | request context against `/api/v1/tickets`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Contacts + tenants + cross-tenant canary | `tests/contacts.spec.ts`         | request context, tenant-scoped smoke + leak check                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Time-tracking CRUD                       | `tests/time-tracking.spec.ts`    | work types + time entries + rounding rules; enables the `time_tracking` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Projects CRUD                            | `tests/projects.spec.ts`         | project + phase + task + task-status; enables the `projects` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Billing CRUD                             | `tests/billing.spec.ts`          | tax-rate + payment full lifecycle, invoices read-only (no DELETE route); enables the `billing` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Contracts CRUD                           | `tests/contracts.spec.ts`        | contract + item + rate card + hour-balance; enables the `contracts` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Calendar CRUD                            | `tests/calendar.spec.ts`         | appointment + time-off + on-call schedule; enables the `calendar` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| SLA CRUD                                 | `tests/sla.spec.ts`              | policy + business hours + holiday calendar; SLA is not module-gated, writes are admin-only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Assets CRUD                              | `tests/assets.spec.ts`           | asset type + asset + encrypted configuration item; enables the `assets` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Knowledge-base CRUD                      | `tests/knowledge-base.spec.ts`   | category + article + version history; enables the `knowledge_base` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Notifications CRUD                       | `tests/notifications.spec.ts`    | template + channel create/list/delete; not module-gated, writes admin-only                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Settings CRUD                            | `tests/settings.spec.ts`         | tenant setting upsert/read/update/delete keyed by category+key; throwaway `e2e` category                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Audit log                                | `tests/audit.spec.ts`            | read-only; creates a company and asserts the audit log surfaces its `create` entry                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Reports read smoke                       | `tests/reports.spec.ts`          | dashboard/tickets/time/billing + CSV export return 200; enables the `reports` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| RMM CRUD                                 | `tests/rmm.spec.ts`              | connection (fake credentials) + alert rule + device mapping; enables the `rmm_integration` module first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Dispatch board                           | `tests/dispatch.spec.ts`         | aggregated board read smoke for a date range; enables the `calendar` module first, requires `from`+`to`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| UI reference-list selectors              | `tests/ui-selectors.spec.ts`     | real browser (Firefox only): Log time's work-type select, a rate card's work-type select, an appointment's technician select plus the dispatch-board name rendering, and a project task's status select are all populated; fails on any 4xx/5xx the page's own API calls see. Catches what the request-context specs above cannot: the regression that prompted this coverage was a UI bug that left these selectors empty while the underlying endpoints kept working                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| UI flows (dup prompt + shell a11y)       | `tests/ui-flows.spec.ts`         | real browser (Firefox only): mokosh-apps#1464's New Contact duplicate prompt (Cancel keeps the page, "Use existing" navigates to the existing record, and the company roster never gains a second row) and mokosh-apps#1465's AppShell accessibility hooks (first Tab lands on the "Skip to content" link targeting `main#main-content`, breadcrumbs mark the last crumb with `aria-current="page"`, and the mobile sidebar is a modal dialog named "Navigation" that Escape closes). One SPA login shared across both tests; depends on the mokosh-apps release carrying those two changes reaching staging before the full-suite CI job can pass                                                                                                                                                                                                                                                                                                          |
| API key scope gating                     | `tests/api-key-scopes.spec.ts`   | mints short-lived `psa_` keys with narrowed scopes through `POST /auth/me/api-keys` and asserts the server's `CallerScopes` check: 403 with "lacks the '<scope>' scope" for the missing scope, 200 for the session bearer and for a key that holds it. Covers `api_keys:read` / `api_keys:write` on `/auth/me/api-keys` (mokosh-server#1545, hard-asserted), `users:read` / `users:write` on `/auth/users` (mokosh-server#1597, scope-gate-tolerant), and `invoices:read` / `invoices:write` on the invoice-issuer connect routes (mokosh-server#1598, scope-gate-tolerant). Disconnect is called only with a scoped key AND only when overview reports NotConnected, so a pre-gate build cannot disconnect a live provider. Keys are revoked in `afterAll`; the global-teardown sweep mops up run-tagged residue                                                                                                                                           |

**Module gating.** Most feature modules (time_tracking, projects, billing, contracts, calendar, assets, knowledge_base, reports, rmm_integration) are tenant-gated and default to DISABLED (`is_module_enabled` treats a missing `module_config` row as `false`). Each spec for a gated module enables it up front via `PUT /api/v1/settings/modules/{module}` (admin-only, idempotent) so it runs regardless of the staging tenant's current config; see `lib/factories.ts::enableModule`. The enable persists on the E2E tenant - this is configuration, not swept residue. SLA is NOT gated; its writes are simply admin-only.

**Invoices.** Billing has no `DELETE /api/v1/invoices/{id}` route, so an invoice created by the suite would be permanent residue (the leak this suite set out to avoid). The billing spec therefore smoke-reads the invoice list only; a follow-up should add a delete/void-and-purge route and the matching invoice lifecycle.

**Project model.** The Playwright projects are defined in
[`playwright.config.ts`](playwright.config.ts) and described one by one in
[`docs/e2e.md`](../docs/e2e.md#architecture-the-project-model). That table is the
only place the projects are enumerated in prose, so a config change has a single
document to update; this README deliberately does not repeat it.

**Harness shape.** Two independent auth paths because the mokosh-apps SPA
keeps its bearer token in WASM memory (`mokosh-apps/src/hooks/fetch.rs`),
which Playwright's `storageState` cannot replay; and direct
`POST /api/v1/auth/login` does not work either (the OP advertises only
`authorization_code` + `refresh_token`, and SPA-signed-up accounts do not
exist in mokosh's local `users` table):

- **`setup` project** (`tests/global.setup.ts`) drives the SPA login in a
  real browser (TOTP-aware), then writes two artifacts: (a) the
  bunyip-issued bearer to `e2e/.auth/token.txt`, captured from the first
  outbound `Authorization: Bearer` header (any host - the SPA's first
  authenticated call lands on the bunyip hub's `/v1/auth/memberships`,
  and the same bearer authenticates mokosh's RS-verified `/api/v1/*`);
  and (b) the OP session cookies to `e2e/.auth/op-state.json`, filtered
  to the OP host and its parent domain. The `api` project consumes both:
  `lib/fixtures.ts` exports a default `test` (injects the bearer header
  for PSA-API specs like `tickets`, `contacts`) and an `oidcTest`
  (replays the OP cookies via `storageState`, no bearer header, used by
  `tests/oidc.spec.ts`). Teardown reads `token.txt` only.
- **the browser projects** (`tests/auth.spec.ts` and
  `tests/form-validation.spec.ts`, run once per engine) drive the SPA login
  form in a real browser and assert on the DOM and on URL transitions (login
  leaves `/login`, logout returns to it). DOM-only, no API probe - the SPA's
  in-memory token cannot be exfiltrated for an external request context to
  use. They depend on `preflight` and NOT on `setup`, so their own
  login/logout never invalidates the shared API token. Both capture a URL
  trail, a main-frame response log and a request log via
  `lib/page-diagnostics.ts` and fold them into the thrown error on failure.
  Both are currently `test.fixme` pending upstream fixes (see "What it covers" above).

## Diagnosing a failed browser login

fj cannot download the Playwright trace artifact, so a thrown error is the only
channel a CI log has. Two helpers make a browser failure self-diagnosing:

- `lib/page-diagnostics.ts` - `attachPageDiagnostics(page).snapshot(label)`
  renders four blocks: `currentUrl`, `urlTrail` (main-frame navigations),
  `mainFrameResponses` (every main-frame document response as `status url`,
  with the first 500 chars of the body for non-2xx), and `requests`. The
  response block is what separates "the hub 5xxed" from "the redirect was never
  followed" from "the form selector drifted" (a webkit run parked on
  `/oauth2/authorize` and the log showed only a locator timeout). Each
  cross-origin hop is its own entry, e.g. `302 .../oauth2/authorize` followed by
  `200 https://example.com/login?...&checked=1`.
- `lib/login.ts` - the credential step returns a classified outcome rather than
  throwing a raw locator timeout. When the hub's credential form never renders,
  the outcome carries the location, the last main-frame response and any error
  banner, and `loginViaSpa` backs off and retries (rate-limit backoff when the
  hub names one, otherwise 3s) before failing with that reason in the message.

## Required configuration

Set via `e2e/.env` locally (copy from `.env.example`) or Forgejo Actions secrets
in CI. Required unless noted.

**Local vs CI naming.** Locally these are the plain `E2E_*` names
below, holding one environment at a time. In CI the Forgejo Actions secrets hold
both environments at once, and `.forgejo/workflows/e2e.yml` selects per var and
exposes the result on the plain `E2E_*` names per run, so `env.ts` and the gate
scripts only ever read the plain names and stay environment-agnostic. The CI
secret names follow the **deployment's own variable names** where one exists:

| `E2E_*` var                                                                                         | CI secret(s)                                        | Deployment source                                                                                                                        |
| --------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `E2E_OIDC_CLIENT_ID`                                                                                | `MOKOSH_OIDC_CLIENT_ID` (single, shared)            | the mokosh-apps public PKCE client, seeded by `bunyip-api` with the **same id in both envs**, read by the SPA as `MOKOSH_OIDC_CLIENT_ID` |
| `E2E_OIDC_REDIRECT_URI`                                                                             | `MOKOSH_APPS_REDIRECT_URIS_STAGING` / `_PRODUCTION` | `bunyip-api` `MOKOSH_APPS_REDIRECT_URIS` (per env: `https://app.example.com/auth/callback` vs `https://app.example.net/auth/callback`)   |
| `E2E_OP_BASE_URL`                                                                                   | `OIDC_ISSUER_STAGING` / `OIDC_ISSUER_PRODUCTION`    | `mokosh-server` `OIDC_ISSUER` (the bunyip OP apex: `https://api.example.com` vs `https://api.example.net`)                               |
| everything else (`BASE_URL`, `EMAIL`, `PASSWORD`, `TENANT_ID`, `TOTP_SECRET`, `FOREIGN_COMPANY_ID`) | `E2E_STAGING_<NAME>` / `E2E_PRODUCTION_<NAME>`      | test-only; no deployment variable to match                                                                                               |

Forgejo must hold both env values at once, so per-env secrets keep a
`_STAGING`/`_PRODUCTION` suffix on the deployment base name; the shared client id
needs no suffix. Automatic runs (push, PR) always resolve to staging; production
is manual-dispatch only (see [CI](#ci)).

| Var                      | Purpose                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `E2E_BASE_URL`           | **required** - SPA host the browser projects (`setup`, `chromium`, `firefox`, `webkit`) navigate to. No default; set per environment (staging `https://app.example.com`, prod `https://app.example.net`)                                                                                                                                                                                        |
| `E2E_API_BASE_URL`       | _optional_ - API host for `/api/v1`. Defaults to prepending `api.` to `E2E_BASE_URL` (e.g. `app.example.com` -> `api.app.example.com`). Set when the deployment uses a different naming scheme                                                                                                                                                                                                  |
| `E2E_OP_BASE_URL`        | _recommended_ - OIDC OP host for `/oauth2/*` + `/.well-known/openid-configuration`. bunyip is the only OP and runs on the apex `api.<tld>`, NOT the mokosh API host, so set this explicitly (e.g. `https://api.example.com`). It falls back to `E2E_API_BASE_URL`, which points at mokosh; mokosh serves no `/oauth2/*`, so the fallback only 404s                                              |
| `E2E_EMAIL`              | dedicated E2E account login                                                                                                                                                                                                                                                                                                                                                                     |
| `E2E_PASSWORD`           | E2E account password                                                                                                                                                                                                                                                                                                                                                                            |
| `E2E_TENANT_ID`          | UUID of the dedicated E2E tenant                                                                                                                                                                                                                                                                                                                                                                |
| `E2E_OIDC_CLIENT_ID`     | public OIDC client id for the token-flow test                                                                                                                                                                                                                                                                                                                                                   |
| `E2E_OIDC_REDIRECT_URI`  | redirect_uri registered for that client (no default; must match exactly or the OP returns `invalid_redirect_uri`). Only the `code` is captured, the URL is never loaded                                                                                                                                                                                                                         |
| `E2E_TOTP_SECRET`        | base32 TOTP secret for the E2E account. Setup generates the second-factor code at runtime; same string you pasted into your authenticator when enrolling 2FA on the account                                                                                                                                                                                                                     |
| `E2E_FOREIGN_COMPANY_ID` | _optional_, and genuinely so - a company id in **another** tenant. The cross-tenant company canary always runs and is never skipped; setting this strengthens it (an existing, foreign-owned company must still 403/404). When unset, `global.setup.ts` falls back to a random, well-formed UUID the E2E tenant cannot own, so the canary then only proves a non-existent company is unreadable |
| `E2E_ENVIRONMENT`        | _optional_ - target environment name, `staging` or `production`, default `staging` (`e2e/.env.example`). CI sets it from the dispatch input; `tests/external-guard.spec.ts` reads it to assert `@external`-tagged tests never run against production ([Production-safe subset](#production-safe-subset)). Leave unset locally (treated as non-production)                                       |

## One-time staging provisioning (manual)

Done once by a human before the suite can pass against a deployment:

1. **E2E account** - a bunyip user (the OP owns identity). On staging it is
   provisioned by bunyip's `bunyip-e2e-bootstrap` as `e2e-user@a8n.run` with a
   preset password (docker repo: `just e2e-bootstrap`). Record `E2E_EMAIL` /
   `E2E_PASSWORD`. If 2FA is enabled on the account, save its base32 secret as
   `E2E_TOTP_SECRET` (the setup test computes the second factor at runtime); if
   2FA is off, the login is password-only and the secret is unused.
2. **E2E tenant** - do NOT pre-create one. On the account's first mokosh SSO
   login, `place_bunyip_user` (`src/modules/auth/middleware.rs`) JIT-creates the
   mokosh `users` row in an auto-provisioned **personal tenant** and sets its role
   to **`admin`** automatically: Mokosh floors every user to admin of
   its own instance (`effective_role_from_bunyip`), so there is NO manual
   elevation step. Admin is required by the suite (it enables tenant-gated modules
   via the admin-only `PUT /api/v1/settings/modules/{module}` route, and many
   writes are gated by `RequireAdmin` / `RequireManager` / `RequireFinance`); the
   JIT default satisfies it. After that first login, read the tenant UUID and
   record it as `E2E_TENANT_ID`:

   ```sql
   SELECT id, role, tenant_id FROM users WHERE email = '<E2E_EMAIL>';
   -- role is already 'admin'; tenant_id is the personal tenant to record
   ```

   The role lives in the mokosh `users` row (resolved per request from
   `get_user_by_id(...).role`, NOT from the bunyip token, which carries only
   `sub` + email) and is re-read on every call. A wiped or re-seeded account
   gets a NEW `sub` and therefore a NEW personal-tenant UUID, so `E2E_TENANT_ID`
   must be re-captured after any re-seed.
3. **OIDC client** - reuse the staging SPA public client (PKCE) or register a
   dedicated E2E client. Record `E2E_OIDC_CLIENT_ID` and a registered
   `E2E_OIDC_REDIRECT_URI`. If `/oauth2/authorize` redirects the E2E session to
   a login screen instead of returning a `code`, register a dedicated E2E client
   whose redirect_uri allows capture-only.
4. _(optional)_ **Foreign company** - note a company id from a different tenant
   as `E2E_FOREIGN_COMPANY_ID` to strengthen the cross-tenant leak canary. The
   canary runs either way: when unset, `global.setup.ts` uses a random,
   well-formed UUID the E2E tenant cannot own.
5. Store all of the above as Forgejo Actions secrets for
   `.forgejo/workflows/e2e.yml`. The secret names follow the table in
   [Required configuration](#required-configuration): three vars use the
   deployment's own variable names (`MOKOSH_OIDC_CLIENT_ID`, a single shared
   value; `MOKOSH_APPS_REDIRECT_URIS_STAGING` / `_PRODUCTION`;
   `OIDC_ISSUER_STAGING` / `OIDC_ISSUER_PRODUCTION`), and the test-only vars use
   `E2E_STAGING_<NAME>` / `E2E_PRODUCTION_<NAME>` (e.g. `E2E_STAGING_BASE_URL`,
   `E2E_PRODUCTION_TOTP_SECRET`). Provision the staging set first, then
   production; the shared `MOKOSH_OIDC_CLIENT_ID` is set once. The workflow
   selects per var and exposes the result on the plain `E2E_*` job env per run.

   **Secret-rotation source (record per secret).** So each value can be rotated
   later, document where it is generated/provisioned, per environment: the
   Forgejo Actions secret store entry itself; the E2E tenant + account
   (`*_EMAIL` / `*_PASSWORD` / `*_TENANT_ID`, from steps 1-2 above); the OIDC
   client registration (`*_OIDC_CLIENT_ID` / `*_OIDC_REDIRECT_URI`, step 3); and
   the TOTP enrollment (`*_TOTP_SECRET`, step 2). Keep this here or in the team's
   secret-management runbook so a rotation has a documented source for every
   value.

## Test-data policy

Every record a test creates carries an embedded tag `e2e-<epochMs>-<runId>-<n>`
in its name and lives only in the E2E tenant. `global.teardown.ts`:

- deletes the top-level named records created by **this** run - across
  tickets, projects, contracts, assets/asset-types, appointments, on-call
  schedules, SLA policies/business-hours/holiday-calendars, KB
  articles/categories, work types, rounding rules, task statuses, rate cards,
  tax rates, contacts, companies, and personal API keys - sweeping children before parents (the
  company is referenced by almost everything, so it goes last). The sweep list
  lives in `global.teardown.ts`; add a row when a new named resource is
  covered. Gated-module sweeps no-op when the module is disabled (their list
  route 404s); and
- sweeps any `e2e-`-tagged residue older than **24h** left by earlier failed runs.

Records without a run-suffixed name (time entries, tasks, contract items,
payments, invoices, time-off, configuration items) are not name-matchable;
specs delete those inline in reverse-dependency order, and the name sweep is
only a backstop for the
top-level residue a failed run leaves behind. Sweeps for gated-module resources
no-op when the module is disabled (their list route 404s).

On failure, this run's residue is intentionally left for debugging and the next
run's sweep removes it once it ages past 24h. Teardown collects every list or
delete failure across the full sweep and throws once it is done, so a
teardown that cannot clean up fails the run instead of silently reporting
nothing to sweep.

**Demo seeding:** the server seeds a demo company + contacts + tickets into a tenant on its first authenticated visit. Those rows are NOT `e2e-`-tagged, so the teardown sweep will not remove them, and they would otherwise appear in list assertions against the shared E2E tenant. The staging/E2E deployment must set `MOKOSH_DEMO_SEED=false` to disable first-visit seeding. (The server also skips seeding any tenant that already has companies, so an E2E tenant with residual data is protected even if the flag is left on, but set it explicitly to be safe.)

Tickets are hard-deletable via `DELETE /api/v1/tickets/{id}`
(`src/modules/tickets/routes.rs`); deleting a ticket cascades
its notes/status-history. They carry run-tagged titles and are swept before
their parent companies.

## Production-safe subset

Production E2E runs must **not** touch Stripe or any other external service.
Real Stripe signups create real customers/subscriptions even on a free trial
(this is how bunyip accumulated ~400 junk accounts), and any
outbound mail/SMS or live-gateway call is genuine traffic against a third party
from the sensitive prod system. The E2E secrets were split into staging vs
production with prod opt-in; a behavioural gate sits on top of that
wiring: on production, do not run anything that requires an external service.

**Definition.** The production-safe subset is _every test that does not require
Stripe or another external service_. That is the default: a spec is prod-safe
unless it is explicitly tagged `@external`.

**Tag convention.** Any test that requires an external service - creating a real
Stripe customer/subscription, calling a live payment gateway, sending real
mail/SMS, or otherwise producing outbound third-party traffic - MUST be tagged
`@external` (Playwright test tag: `test('...', { tag: '@external' }, ...)` or
`test.describe('...', { tag: '@external' }, ...)`). The tag is the single source
of truth for "not prod-safe".

**The gate.** The production dispatch in
[`.forgejo/workflows/e2e.yml`](../.forgejo/workflows/e2e.yml) runs
`playwright test --grep-invert @external`, so the `@external` set never executes
against production. Staging, `push`, and `pull_request` runs pass no filter and
run the full suite (`@external` tests included). The gate is demonstrable:

```
cd e2e
bun x playwright test --list                       # includes @external tests
bun x playwright test --grep-invert @external --list  # @external tests dropped
```

**Mechanical enforcement.** `tests/external-guard.spec.ts` is a canary tagged
`@external`. On staging it runs and asserts `E2E_ENVIRONMENT !== 'production'`.
If the `--grep-invert @external` filter is ever removed from the production
dispatch, the canary runs against prod, sees `E2E_ENVIRONMENT=production`, and
fails the run - so the exclusion cannot silently regress.

**Current audit.** At last review, no product spec requires an external service:
`billing.spec.ts` uses `check` payments and read-only invoices (no gateway
call), `notifications.spec.ts` creates an email _template_ and an `in_app`
channel but sends nothing, and the payment-gateway config path is not exercised
by any spec. The only `@external`-tagged test today is the guard canary. The
whole product suite is therefore prod-safe; refine this list (and add the
`@external` tag) as new external-touching specs land.

**Escalation.** Running an `@external` flow against production is not routine
CI: it requires **David's explicit sign-off**, after which it is run manually by
dispatching the suite without the `--grep-invert @external` flag (or by
temporarily narrowing the grep). Do not add an automatic path that runs
`@external` tests on prod.

## Email

Out of scope this phase. No signup-token or mailbox-dependent flow is tested;
auth uses the pre-seeded account. If a future mail-dependent spec is added, it
sends real mail and is therefore an external-service flow: tag it `@external`
(see [Production-safe subset](#production-safe-subset)) so it is excluded
from production runs.

## Run locally

The suite uses **bun**, matching `.forgejo/workflows/e2e.yml`. This directory
carries a `bun.lock` and no `package-lock.json`, so `npm ci` cannot install it.

```
cp e2e/.env.example e2e/.env   # then fill in the secrets
just test-e2e                  # from the repo root
# or, from e2e/:
bun install --frozen-lockfile
bun x playwright install chromium firefox webkit
bun x playwright test
bun x playwright show-report   # after a run
```

Install all three browsers: `setup` runs on Firefox and there is a `webkit`
project, so a Chromium-only install fails before the first assertion. On a
Debian/Ubuntu box `--with-deps` can be added to pull the system libraries; in CI
it is banned (the OpenSUSE runner has no `apt-get`, and the image already
carries them).

`just test-e2e --headed` (or any `playwright test` flag) passes through.

## CI

`.forgejo/workflows/e2e.yml` runs on three triggers, all serialised through a
single concurrency group (the suite shares one E2E account and the per-email
login rate limit is 5/min, so parallel runs would collide):

| Trigger                                                 | Environment                                            | Purpose                                                                          | Pre-flight gate                                                                                                                                                                                                             | Notes                                                                                                                                                                                                                                                                 |
| ------------------------------------------------------- | ------------------------------------------------------ | -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `push` to `main`                                        | staging                                                | Post-merge validation: assert the deployed commit is actually serving on staging | `scripts/wait-for-deploy.mjs` polls `GET /api/v1/version` until staging reports the pushed commit's git hash (poll 15s, 10-min timeout). Walks back to the last build-relevant commit when the merged commit is doc/CI-only | Originally added as the deploy-sync gate                                                                                                                                                                                                                              |
| `pull_request` targeting `main` (incl. `release/*` PRs) | staging                                                | Merge gate: every PR must pass the suite against staging before merge            | `scripts/health-check.mjs` GETs `/api/v1/health` (one-shot, 30s timeout). A PR's SHA never deploys to staging so a version-SHA gate would always time out; this checks staging is up and the suite has something to talk to | Follow-up: add `e2e` to required status checks on main branch protection to make the gate enforceable                                                                                                                                                                 |
| `workflow_dispatch`                                     | `environment` input (`staging` default / `production`) | Manual ad-hoc runs                                                               | `staging`: deploy-sync gate (`wait-for-deploy.mjs`), like `push`. `production`: reachability check (`health-check.mjs`) - the dispatched SHA is unlikely to be what prod serves, so the SHA-polling gate would time out     | Production runs ONLY here. The write-heavy suite is never run against prod automatically; a human dispatches and selects it. The production run also excludes `@external` tests via `--grep-invert @external` - see [Production-safe subset](#production-safe-subset) |

**Environment secrets.** CI holds staging and production config side
by side as Forgejo Actions secrets. The job `env:` block selects per var and
exposes the result on the plain `E2E_*` names via a Forgejo expression
(`${{ inputs.environment == 'production' && secrets.<PRODUCTION> || secrets.<STAGING> }}`),
except the shared client id which is a single `secrets.MOKOSH_OIDC_CLIENT_ID`
with no switch. Secret names match the deployment's own variable names where one
exists (`MOKOSH_OIDC_CLIENT_ID`, `MOKOSH_APPS_REDIRECT_URIS_*`, `OIDC_ISSUER_*`);
test-only vars use `E2E_STAGING_*` / `E2E_PRODUCTION_*`. On `push` /
`pull_request` the `inputs` context is empty, so each expression resolves to its
staging secret; a manual dispatch lets the operator pick. See the
[Required configuration](#required-configuration) table for the full mapping and
[One-time provisioning](#one-time-staging-provisioning-manual) step 5 for
rotation sources.

Each run installs dependencies with `bun install --frozen-lockfile` and the
Chromium / Firefox / WebKit binaries with `bun x playwright install` (the runner
image pre-bakes both bun and the browsers, so this is normally a no-op), runs the
suite against the selected deployment, and uploads `playwright-report/` +
`test-results/` as artifacts on failure.

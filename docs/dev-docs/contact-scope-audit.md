# Contact-plane cross-Company scope audit

Every HTTP handler a portal contact (JWT `typ: "contact"`) can reach
must scope its response to the caller's own `session.company_id`.
Two existing regression suites already lock this promise:

- [`tests/suites/contact_scope.rs`](../../tests/suites/contact_scope.rs) - tickets
  (create / list / detail-foreign / add-note redaction), invoices
  (list scoped, detail cross-tenant 404, staff non-finance still
  403), quotes (accept flips, accept-foreign 404, without-cap 403,
  staff-accept-endpoint 403), the CRM blocks (staff-only 401 for
  contact bearers), plus a stale-JWT cap re-check.
- [`tests/suites/contact_scope_expanded.rs`](../../tests/suites/contact_scope_expanded.rs)
  - contracts, assets, projects, dashboard summary, PUT /auth/me.

The audit that produced this doc walked every handler enumerated
below and confirmed those two files cover every mutating + reading
contact-plane endpoint that returns row data. If you add a new
endpoint, extend one of these files.

## Rules

- **SCOPED**: handler force-sets `filter.company_id = session.company_id`
  on the list path, OR refuses (404 - stay enumeration-resistant) when
  the returned row's `company_id != session.company_id` on the detail
  path, OR the endpoint only ever returns the caller's own data.
- **SCOPED** says which ROWS a contact may read. Which FIELDS is a
  second question with its own answer: a dual-plane read
  handler's contact arm answers with the entity's contact projection
  (`ContactContractResponse`, `ContactAssetResponse`,
  `ContactProjectResponse`), never the staff type, because the staff
  type carries the MSP's notes, rates, budgets, purchase prices, network
  identity and assignees. A new dual-plane read of an entity with any
  such field needs a projection and a case in
  `tests/suites/contact_dto_projection.rs`.
- **N/A**: auth / session lifecycle (login, refresh, logout, set +
  reset + forgot password), the public `/host` and
  `/resolve-to-portal-id` hooks, and any endpoint that never returns
  row data.
- **UNSCOPED**: the contact branch runs a query with the caller's
  filter unchanged, OR a detail response hands out a row without
  verifying its company. If any handler ever lands here, the fix is
  the handler; do NOT paper over it with client-side filtering. Add
  a specific regression test at the same time.

## `/api/v1/contact/*` (`RequireContactAuth`)

| method path                             | handler                       | verdict                                                |
| --------------------------------------- | ----------------------------- | ------------------------------------------------------ |
| POST /auth/forgot-password              | `forgot_password`             | N/A                                                    |
| POST /auth/login                        | `login`                       | N/A                                                    |
| POST /auth/login-link                   | `request_login_link`          | N/A                                                    |
| POST /auth/login-link/redeem            | `redeem_login_link`           | N/A                                                    |
| POST /auth/logout                       | `logout`                      | N/A                                                    |
| GET /auth/me                            | `me`                          | SCOPED (own profile)                                   |
| PUT /auth/me                            | `update_me`                   | SCOPED (own profile, DB cap re-check)                  |
| PUT /auth/me/password                   | `change_password`             | SCOPED (own row, password re-verified, re-auth budget) |
| GET /auth/me/sessions                   | `list_sessions`               | SCOPED (own `contact_sessions` families)               |
| DELETE /auth/me/sessions/{id}           | `revoke_session`              | SCOPED (own family only; foreign id is a silent 204)   |
| POST /auth/me/mfa/setup                 | `mfa_setup`                   | SCOPED (own row, password re-verified)                 |
| POST /auth/me/mfa/enable                | `mfa_enable`                  | SCOPED (own row, password re-verified)                 |
| POST /auth/me/mfa/disable               | `mfa_disable`                 | SCOPED (own row, password + code re-verified)          |
| POST /auth/refresh                      | `refresh`                     | N/A                                                    |
| POST /auth/reset-password               | `reset_password`              | N/A                                                    |
| POST /auth/set-password                 | `set_password`                | N/A                                                    |
| GET /companies/self/branding            | `get_own_company_branding`    | SCOPED (`session.company_id`)                          |
| PATCH /companies/self/branding          | `update_own_company_branding` | SCOPED (`session.company_id`)                          |
| PUT /companies/self/{asset}             | `contact_upload_asset`        | SCOPED (`AssetScope::Company(session.company_id)`)     |
| DELETE /companies/self/{asset}          | `contact_delete_asset`        | SCOPED                                                 |
| GET /dashboard/summary                  | `dashboard_summary`           | SCOPED                                                 |
| GET /portal/{handle}/host               | `portal_host`                 | N/A (public host hint)                                 |
| GET /portal/{slug}/resolve-to-portal-id | `resolve_slug_to_portal_id`   | N/A                                                    |

## `/api/v1/*` dual-plane (`RequireCallerContext`)

| method path                          | handler                      | verdict                                                                                                                                                                                  |
| ------------------------------------ | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GET /approvals/pending               | `pending_for_caller`         | SCOPED (`pending_for_contact`: `approver_contact_id = session.id`, pending only)                                                                                                         |
| POST /approvals/{id}/decision        | `decide`                     | SCOPED (`decide_as_contact`: lookup keyed on `approver_contact_id`, foreign id is a 404, decided once)                                                                                   |
| GET /assets                          | `list_assets`                | SCOPED (force-set `filter.company_id`; rows are `ContactAssetResponse`)                                                                                                                  |
| GET /assets/{id}                     | `get_asset`                  | SCOPED (404 on foreign; `ContactAssetResponse`)                                                                                                                                          |
| POST /assets/{id}/report-issue       | `report_asset_issue`         | SCOPED (portal uses `asset.company_id`)                                                                                                                                                  |
| GET /contracts                       | `list_contracts`             | SCOPED (rows are `ContactContractResponse`)                                                                                                                                              |
| GET /contracts/{id}                  | `get_contract`               | SCOPED (`ContactContractResponse`)                                                                                                                                                       |
| GET /invoices                        | `list_invoices`              | SCOPED                                                                                                                                                                                   |
| GET /invoices/{id}                   | `get_invoice`                | SCOPED                                                                                                                                                                                   |
| GET /invoices/{id}/pdf               | `get_invoice_pdf`            | SCOPED (cap gate first, then Company-scope 404 on a foreign invoice, then serves the document: stored bytes when present, else a live render)                                            |
| GET /invoices/{id}/payments          | `list_invoice_payments`      | SCOPED (`invoice_ledger`: `company_id = session.company_id` folded into the invoice lookup, foreign id is the unknown-id 404; customer-safe subset)                                      |
| GET /kb/categories                   | `list_categories`            | SCOPED (`visibility <> 'internal'`; staff keep the module gate)                                                                                                                          |
| GET /kb/articles                     | `list_articles`              | SCOPED (`list_articles_for_contact`: published AND public or `client_specific` naming `session.company_id`; caller's `status`/`visibility` ignored; rows are `ContactKbArticleResponse`) |
| GET /kb/articles/{id}                | `get_article`                | SCOPED (`get_portal_article`: 404 on internal, draft, foreign `client_specific` and unknown alike; `ContactKbArticleResponse`)                                                           |
| GET /notifications                   | `list_inbox`                 | SCOPED (`list_inbox_for_contact`: `notifications.contact_id = session.id`; a staff row hangs off `user_id` and never matches)                                                            |
| POST /notifications/{id}/read        | `mark_read`                  | SCOPED (`mark_read_for_contact`: UPDATE keyed on `contact_id`, foreign id is a 404)                                                                                                      |
| GET /projects                        | `list_projects`              | SCOPED (NULL house projects implicitly excluded; rows are `ContactProjectResponse`)                                                                                                      |
| GET /projects/{id}                   | `get_project`                | SCOPED (`ContactProjectResponse`)                                                                                                                                                        |
| GET /quotes                          | `list_quotes`                | SCOPED (`list_quotes_for_company`: own company AND issued statuses only)                                                                                                                 |
| GET /quotes/{id}                     | `get_quote`                  | SCOPED (`get_quote_for_company`: 404 on foreign OR un-issued)                                                                                                                            |
| GET /quotes/{id}/pdf                 | `get_quote_pdf`              | SCOPED (same read as `get_quote`; 501 body, gates first)                                                                                                                                 |
| POST /quotes/{id}/accept             | `accept_quote`               | SCOPED                                                                                                                                                                                   |
| POST /quotes/{id}/decline            | `decline_quote`              | SCOPED                                                                                                                                                                                   |
| GET /tickets                         | `list_tickets`               | SCOPED                                                                                                                                                                                   |
| POST /tickets                        | `create_ticket`              | SCOPED (portal pins `session.company_id` + `session.id`)                                                                                                                                 |
| GET /tickets/{id}                    | `get_ticket`                 | SCOPED                                                                                                                                                                                   |
| PATCH /tickets/{id}                  | `patch_ticket`               | SCOPED + reporter-only                                                                                                                                                                   |
| GET /tickets/{id}/sla                | `get_ticket_sla`             | SCOPED (`company_id = session.company_id` folded into the read; foreign id is the unknown-id 404)                                                                                        |
| POST /tickets/{id}/approvals/request | `request_approval_on_ticket` | SCOPED                                                                                                                                                                                   |
| POST /tickets/{id}/attachments       | `portal_attach_file`         | SCOPED                                                                                                                                                                                   |
| GET /tickets/{id}/notes              | `get_ticket_notes`           | SCOPED (public notes only)                                                                                                                                                               |
| POST /tickets/{id}/notes             | `add_note`                   | SCOPED                                                                                                                                                                                   |
| POST /tickets/{id}/reopen            | `reopen_ticket`              | SCOPED                                                                                                                                                                                   |

## Suspected gaps

None. Every contact-reachable handler is scoped.

## Confirmations for the reported concern

The report that triggered this audit ("Company B sees Company A's
tickets, all client portals share the same passwords / same data") is
NOT reproduced by any of the audited endpoints. Two side notes worth
recording so the concern retires cleanly:

- **Per-contact passwords**: `contacts.portal_password_hash` is a
  per-row column. Two contacts under different Companies with
  distinct rows carry distinct hashes; there is no code path that
  writes one hash to more than one contact. If the tester observed a
  "single password" experience, the likely cause is that the browser
  reused the same session across two portal URLs, which is a
  cross-plane / cross-Company session cache issue (the cross-PLANE
  case has been fixed; a cross-Company case would be a similar
  session-carryover fix).
- **Ticket assignment**: an MSP admin who creates a ticket and pins
  its `company_id` to Company A never surfaces that ticket to a
  Company B contact - `list_tickets`, `get_ticket`, and every
  ticket-scoped mutation all refuse cross-Company access at the
  handler layer.

## Multi-Company contacts

Per `contact_portal/models.rs` and the login picker, one email can
back several contacts under different Companies. Each
`ContactSession` (and thus each JWT) is bound to exactly ONE
`contact_id` → one `company_id`. Switching Company requires a fresh
sign-in and a fresh JWT. There is no "current Company selector" in a
single contact session.

## Test coverage

The two integration-test files (listed at the top of this doc) walk
the scoped read + write paths. Together they assert:

- List endpoints refuse to widen visibility when the caller supplies
  a foreign `company_id` (the server force-sets `session.company_id`).
- Detail endpoints 404 (never 403 - would confirm existence to a
  probe) on a row belonging to a foreign Company under the SAME
  tenant AND under a foreign tenant.
- Mutation endpoints (ticket notes, quote accept/decline, ticket
  reopen, branding PATCH, asset report-issue) refuse when the
  target row is foreign.
- Staff bearer callers bypass the scope check as designed.
- A stale JWT that carries a since-revoked cap fails 403 within one
  request (the server DB-loads caps live per prompt 008).

`tests/suites/contact_ticket_sla.rs` covers the SLA read: the
four states on own tickets, the same shape for staff, a foreign ticket
indistinguishable from an unknown id, 403 without `tickets:read`.

`tests/suites/contact_approvals.rs` covers the approvals a staff
user addresses to a contact: the contact lists exactly those, decides
each once with the contact recorded, a sibling's, a staff role's and an
unknown id are 404 alike, staff cannot decide a contact's row, and a
contact without `approvals:decide` is 403.

`tests/suites/contact_notifications.rs` covers the inbox: the
dispatcher writes the contact's `in_app` row (and none for an opted-out
contact), the list shows the caller's rows and neither a sibling's nor a
staff user's, mark-read is idempotent and a foreign id is a 404, and a
contact without `notifications:read` is 403.

`tests/suites/contact_invoice_payments.rs` covers the invoice
ledger: payments and refunds newest first in the safe subset, an empty
ledger, the staff shape, a foreign invoice with payments answering the
unknown-id 404, 403 without `invoices:read`.

`tests/suites/contact_kb.rs` covers the three KB reads: the
visible slice for a contact with `kb:read`, the identical 404 for an
internal, draft, foreign or unknown article, the 403 without the
capability, the trimmed DTO, and the staff arm unchanged behind its
module gate.

New contact-plane endpoints MUST add their own test case in the
appropriate file (per entity). A new `RequireCallerContext` route
MUST add a test that exercises the `Contact(session)` branch
specifically.

## When to update this doc

- A new `/api/v1/contact/*` route lands: append a row to the table
  and add a regression test if it returns row data.
- A new `RequireCallerContext` handler lands: append a row + test.
- An existing handler's scope check is removed or weakened: STOP the
  PR, restore the check, add a test that would have caught the
  removal.

Do not rewrite this doc from scratch on each audit refresh; append
findings + adjust the affected rows so the git history reads as a
running log.

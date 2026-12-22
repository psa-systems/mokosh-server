# Providers

A **provider** is one implementation of a capability the application needs. The capability is a trait; each
implementation is a provider; the application picks between them from configuration and never knows which one it
got.

This is the same idea as Traefik's file, Docker and Kubernetes providers, or Forgejo's authentication sources. The
word is already used this way in the codebase for `PaymentProvider` and `RmmProvider`.

The rest of this page is the contract: what the kinds are, where each is configured, what wins when two providers
hold the same value, what the application does at boot, and how to move a value from one provider to another
without losing it.

## The kinds

| Kind                 | Trait               | Providers                                      | Tier                    | Refreshable                                                      |
| -------------------- | ------------------- | ---------------------------------------------- | ----------------------- | ---------------------------------------------------------------- |
| Configuration        | `ConfigProvider`    | environment, file, database, Bunyip            | bootstrap + application | application only                                                 |
| Secrets (deployment) | `AppSecretProvider` | environment, file, database, Infisical, Bunyip | application             | yes                                                              |
| Secrets (tenant)     | `SecretProvider`    | database, Infisical                            | tenant                  | yes                                                              |
| Storage              | `ObjectProvider`    | local, S3                                      | tenant                  | no                                                               |
| Authentication       | `AuthProvider`      | Bunyip OIDC, local                             | application             | yes (`AuthService::login` and `auth_middleware` both gate on it) |
| Email                | `Mailer`            | smtp, log, Bunyip relay                        | application             | yes                                                              |

Payment (`PaymentProvider`) and RMM (`RmmProvider`) are also providers, but they are chosen per tenant as an
integration rather than per deployment as infrastructure, so they do not appear in the tables below.

`src/config/`, `src/secrets/`, `src/storage/` and `src/app_secrets/` implement the kinds above. `src/app_secrets/`
is Mokosh's application-tier `AppSecretProvider`, with a `GovernedSecret` registry holding `SMTP_PASSWORD`
and, now, the host's Google OAuth client id and secret. A pair like that one joins as TWO entries rather
than one holding two values: both halves then resolve from the same provider, and the five-way classification reports
each separately, which is what makes a half-configured host a boot error naming the key that is missing. Its selection
variable is `APP_SECRET_BACKEND`, and NOT the tenant tier's `SECRET_BACKEND`: the two were split deliberately, because this tier
accepts all five providers while the tenant tier accepts only `database` and `infisical`. A tenant secret is a
per-tenant write, which a read-only file or environment provider cannot hold, so sharing one variable made two of this
tier's providers unselectable on any deployment that boots.
[ROADMAP.md](ROADMAP.md) links the phase, and the issue, for every kind.

## The three tiers

The tiers are separated by **bootstrap order**, not by how secret a value is. That is the only line that can be
drawn without arguing about each key.

**Bootstrap** is what the process needs in order to build a provider at all: `DATABASE_URL`, `ENCRYPTION_KEY`, the
Infisical address and machine identity. It cannot come from a provider, because it is what a provider is made
from. The database cannot hold the credential used to reach the database.

**Application** is everything else the deployment configures: SMTP settings, feature flags, which providers are
enabled for the other kinds. Any enabled provider may serve it.

**Tenant** is what belongs to one MSP tenant rather than to the deployment: a tenant's payment-gateway
credentials, a tenant's logo. These are addressed by a key that carries the tenant (`SecretKey`, `ObjectKey`), so
one tenant's key cannot name another tenant's value.

## The registry, and the one read path

A trait alone does not prevent the incident. Bunyip had a working Infisical client and still read secrets from the
database, because nothing forced the read through the seam. Two things do, and a kind is not finished until it has
both:

- **A declared registry.** Every key the application may read is declared, with its tier, in one place. An
  undeclared key is not a runtime miss; it does not compile, because the read takes a declared key rather than a
  string. `src/config/registry.rs` is the configuration kind's, and `scripts/check-env-example.nu` compares it
  against `.env.example` and the dev compose environment in both directions.
- **A read path that cannot be bypassed.** A read that goes around the provider fails the build. For
  configuration that is `config::guard`, which fails `cargo test --lib` on an environment read outside
  `src/config/` and the entry points it names, each with one stated reason.

An entry point is narrow, and there are only two kinds of it. A **bootstrap entry point** runs before there is an
application to configure. A **provider of record** is the one reader of its own selection variable, or of the
values a provider is constructed from: a provider cannot be built out of what it is being built to serve.

## Where each is configured

| What                                            | Configured in                                | Changed by  |
| ----------------------------------------------- | -------------------------------------------- | ----------- |
| Bootstrap values                                | environment, or a file                       | restart     |
| Which providers are enabled, and their priority | environment, or a file                       | restart     |
| Application values                              | any enabled configuration or secret provider | refresh     |
| Tenant values                                   | the tenant's own provider, through the app   | immediately |

Provider enablement is bootstrap configuration. Configuration that says where to find configuration cannot live
inside the thing it locates.

## Priority

Several providers of one kind can be enabled at once. That is not an edge case; it is how a value moves from one
provider to another without a flag day.

A value resolves to the **first enabled provider, in priority order, that holds it**. The application records
which provider that was, per key, so "where did this value come from" always has an answer.

## What happens at boot

For every declared key, the application checks which enabled providers hold it, and reports one of four things:

| Situation                                                                   | What happens                                                                                                                                                                                                                                      |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The highest-priority provider holds it                                      | Used. Recorded.                                                                                                                                                                                                                                   |
| No provider holds it, and the registry names a feature its absence disables | Warning, naming the feature that will not work                                                                                                                                                                                                    |
| No provider holds it, and the registry names no such feature                | Silent (the key is legitimately unset by design; see the module note in `src/config/registry.rs`)                                                                                                                                                 |
| More than one provider holds it                                             | Warning per duplicate, naming the purge command                                                                                                                                                                                                   |
| The highest-priority provider does not hold it, a lower one does            | **Fatal.** The process exits.                                                                                                                                                                                                                     |
| The declared provider could not be BUILT, so nothing was asked              | **Fatal.** The process exits, naming the provider. A provider that answers "no value" has been consulted; one whose construction failed has not, and reporting the second as the first is how an unreachable Bunyip becomes "the feature is off". |

The last row is the important one. It is the shape of the Bunyip production incident that this model exists to
prevent: secrets sat in the database while Infisical was configured and serving nothing, and no layer said so.
Configuring a provider and then not using it is now a startup failure, not a surprise six weeks later.

An unrecognised provider name is also fatal. An operator who typed a provider name asked for that provider, and
quietly giving them the default is the same silence in a smaller package.

## Refresh

Bootstrap values resolve once per process. Changing one means a restart.

Application values are held in a numbered **generation** carrying the resolution timestamp, the actor, and the
per-key record of which provider served it. A refresh builds a complete new generation and swaps it in atomically.

- If any required key fails to resolve, the refresh fails as a whole and the previous generation stays live. There
  is no half-applied state where the SMTP host is new and the password is old.
- One request sees exactly one generation.
- Refresh is an explicit action, not a file watcher. A watcher reads half-written files, fires twice, behaves
  differently on different mounts, and records nobody as the actor.

This is what makes testing an SMTP change tolerable: change the value, refresh, verify, without a restart.

A later change landed the atomic-swap-or-rollback contract as `config::try_refresh(RefreshRequest)` in code. The
caller names the actor (`RefreshActor::System` for a boot resolution or a scheduled refresh,
`RefreshActor::Operator(login)` for an admin-triggered one) and lists the keys that MUST resolve. A required key
that no provider holds returns `RefreshOutcome::Rejected` naming the unresolved keys and the providers that were
consulted (never a value), and the previous generation stays live: the generation-number counter is not consumed,
because it counts installed generations rather than attempts. A required key whose tier is `Bootstrap` is refused
before any I/O, because a provider is already built from it; `config::refuse_refresh_of_bootstrap(&key)` is the
per-key helper an admin endpoint calls before threading a key into a request. Per-request stability is one call:
a handler calls `config::snapshot()` once at entry and reads through the returned `Arc<Generation>` for the length
of the request, so a refresh mid-request is invisible to that handler. `config::refresh()` keeps its previous
signature and semantics: it is a thin wrapper around `try_refresh(RefreshRequest::system())` that ignores the
outcome, so every existing best-effort caller behaves unchanged. `POST /api/v1/admin/config/refresh` is the admin
caller: it takes a required-keys body, resolves each name against the registry, refuses a Bootstrap-tier key up front
through `refuse_refresh_of_bootstrap`, and calls `try_refresh` under the operator's login as `RefreshActor::Operator`.
Both HTTP and future CLI call sites route through `config::admin::AdminConfigSurface` so the data model stays single.

### Staleness report

Refresh alone is not enough. An operator can change a value in a provider and the running process keeps serving the
previous generation with nothing on screen saying so. The staleness report is the OBSERVATION half of that loop;
`try_refresh` is the ACTION half. Both sit at `/api/v1/admin/config/*` (staleness on GET, refresh on POST) through
`config::admin::AdminConfigSurface`, and the operator's job is to spot the divergent-keys list and refresh.

`config::check_staleness()` returns a `StalenessReport` that pairs the recorded generation (number, resolved-at,
actor) with a live presence probe (checked-at, one row per declared key, the provider's `list()` outcome). Each
`StalenessRow` carries the RECORDED serving provider AND the LIVE presence result as two facts: `recorded_served_by`
is what the current generation says served the key at resolution, `live_holds` is what the current provider says
today, and `state` is derived from the two. `StalenessReport::divergent_keys()` returns the subset whose state is
anything other than `Unchanged`, which is the list the admin surface names.

The report is side-effect-free beyond `Utc::now()`: it never mutates a generation, never calls `try_refresh`, and
never reads a value. Only `ConfigProvider::has`, `ConfigProvider::list`, `ConfigProvider::name` and
`Generation::served_by` are consulted. `StalenessRow`, `StalenessReport` and `EnumerationStatus` have hand-rolled
`Debug` implementations that print only names, provider names, booleans, timestamps and the recorded actor, so
capturing a report to a log line cannot leak a value. A source-scan test in `src/config/mod.rs` refuses a `value:`
or `resolved_value:` field on `StalenessRow` with a stated reason, the way `finance_gate::UNGATED` refuses an
untagged financial route.

An `EnumerationStatus::Unsupported` and an empty `EnumerationStatus::Supported(vec![])` are DIFFERENT facts and
never collapse into each other, matching the "I cannot see is not there is nothing there" rule the presence
matrix already follows. `StalenessState` carries a fourth variant, `ChangedProviderSinceResolution`, that today's
single-provider slot cannot itself produce; it is derived from the shape so a later chain-wiring change lights it up
without another API-shape change. `GET /api/v1/admin/config/staleness` is the HTTP surface: a thin wrapper over
`config::admin::AdminConfigSurface::staleness`, which returns the same `StalenessReport` a future CLI subcommand will
consume through the same method.

## Putting one value in the declared provider

`mokosh-server provider-set --secret <NAME> --from-env <VAR>` writes one application-tier secret into
the provider this deployment declares, reads it back from a freshly built provider, and compares. It is the
command for a value that has no previous home, such as the host's Google OAuth client on a deployment that has
never had one, where there is nothing to migrate from.

Three properties are the design rather than conveniences. The value arrives by the NAME of an environment
variable, because a value passed as an argument is in `ps`, in shell history and in a one-off container's argv.
There is no `--to`, because a governed secret held by a provider the deployment did not declare is `Misplaced`,
which ends boot, so a flag aiming elsewhere would be a flag for producing that state; a deployment that wants the
value somewhere else changes what it declares. And the read-back re-builds the provider instead of re-reading the
handle just written, because the database provider caches the plaintext on a successful write and reading it back
would only prove the cache agrees with itself.

A read-only declared provider (`environment`) is refused with the `{NAME}_FILE` route named, since a process
cannot set a variable for its own next boot. A restart is required before a value written this way is served: `app_secrets` resolves once per process, and
the process that wrote the row is not the one serving requests. The page below is the exception, because it runs
inside the serving process and swaps what that process holds.

### From the product, for the one value that has a page

`PUT /settings/google-contacts-client` writes the host's Google OAuth client through the declared
provider, gated to the deployment's operator, and then swaps the client the running process is using, so the
setting does not wait for a deploy. It is the same shape as the deployment-wide SMTP settings, including
the write-only secret and the live swap, and it refuses exactly where `provider-set` refuses: a declared provider
that cannot be built, or one that cannot be written, and never a fallback to another provider.

It is deliberately the only such page. A governed secret gets one when an operator has to set it repeatedly or
under time pressure; the CLI remains the path for a deployment with nobody signed in yet, which is every
deployment on its first day.

## Moving a value to a different provider

The order matters, and the tooling enforces the parts that are dangerous to get wrong. The three commands land
as subcommands of `mokosh-server`, so an external migration tool cannot re-implement the providers.

1. Enable the new provider at a higher priority. Leave the old one enabled and lower.
2. `mokosh-server provider-migrate --from <old> --to <new>`. It writes, reads back, compares, and never deletes
   from the source. A key the target already holds is reported as `skipped: target already holds this key`; a
   key the source does not hold is reported as `skipped: source does not hold this key`; a write or read-back
   failure is named with the key and the reason.
3. `mokosh-server provider-status`. Every key must be present in the new provider before going further. The
   report is a per-key, per-provider presence matrix plus the provider now serving each key; `--json` outputs
   the same shape for a supervisor to aggregate across a fleet.
4. Restart. Boot provenance now shows the new provider serving each key.
5. Disable the old provider (unset its selection or drop it from `CONFIG_PROVIDERS`). Restart. Verify the
   application works.
6. `mokosh-server provider-purge --provider <old>`. Dry-run by default; `--confirm` is required to write.

Step 6 refuses, per key, unless **both** the provider being purged is disabled **and** the key is verified
present, live, in the provider now serving it. That interlock is why "I deleted the old copies and email broke"
cannot happen. There is no `--force` flag on any of the three commands; a refused purge is named with the
reason and means the migration is not finished. See `docs/public/operations/provider-runbook.md` for the walk-through
that turns the six steps into commands.

Not every provider can purge. The environment provider cannot (a process cannot unset a variable for its own
next boot, and mounted secret files are read-only), and neither can an object store the operator owns. Where
purge is unsupported, the application reports what to delete and where (the `{NAME}_FILE` path, the object key)
and claims nothing it did not do.

## Seeing what is in use

`provider-status` renders the presence matrix: every declared key, which providers hold it, and which one is
serving it.

```
KEY                            environment  database  infisical  serving
SMTP_PASSWORD                  -            yes       yes        infisical
GOOGLE_CONTACTS_CLIENT_ID      -            -         yes        infisical
GOOGLE_CONTACTS_CLIENT_SECRET  -            -         yes        infisical
STRIPE_SECRET_KEY              -            yes       -          database   (!)
```

The `(!)` row is a value the declared provider does not hold. Presence is checked live, so it reflects the
providers now, not what they held at boot; the serving column reflects the current generation. When those two
disagree, that is the signal, which is why they are shown as two columns and never merged into one.

The same information is served as JSON for Bunyip to aggregate across the suite, and as an admin page for
self-hosted deployments where there is no Bunyip. Values are never shown, only provenance and presence.

A provider that cannot list its contents reports enumeration as `unsupported`, never as empty. "I cannot see" and
"there is nothing there" are different facts.

## Hosting profiles

One binary, two shapes, selected by `MOKOSH_DEPLOYMENT_MODE`:

- `self-hosted` (the default) starts with providers that need no external service: local storage, database
  secrets, environment configuration, local authentication. The customer image works out of the box.
- `saas` starts with the hosted platform's providers.

The profile supplies defaults only. Explicit configuration overrides it per kind, and the status report shows both
the active profile and every deviation from it.

### What the hosted deployments actually declare

`saas` is not a synonym for "the managed services". Its default for `ProviderKind::Secrets` is the DATABASE, and
`SECRET_BACKEND` and `APP_SECRET_BACKEND` are both unset on both hosted deployments, so both tiers serve their
secrets from Postgres, encrypted under `ENCRYPTION_KEY`. Neither serves them from Infisical. (Before the split one
variable selected both tiers, so the sentence was shorter and the conclusion was the same.)

Both boxes do carry the full `INFISICAL_*` set in their SOPS compose secrets, which is construction input, not
selection. The providers are therefore BUILT, surveyed at boot, and never asked for a value. An Infisical reachable
from the process and read by nothing is the shape most likely to mislead a reader, which is the whole reason this
section exists.

The consequence is not cosmetic. A governed secret present in a built provider and absent from the declared one is
`Classification::Misplaced`, which `app_secrets::enforce` makes a fatal boot. So writing an application-tier secret
into Infisical `/app` on either deployment takes it down at the next restart, with an error naming Infisical. That
nearly happened while landing the Google-client change, whose own title says the Google client is "served by the secret provider
from Infisical": it is served through the SEAM, and on these deployments the seam answers from Postgres.

Two rules follow, and both are enforceable rather than advisory:

- Read the declared provider rather than inferring it. `mokosh-server provider-status --text` names it in its first
  line and works on a box whose app is down, since it is a one-off container.
- Write through `mokosh-server provider-set` or the Settings page. Both write to the declared
  provider and refuse rather than fall back, which is what makes them safe to run without first checking.

Whether the hosted deployment SHOULD declare Infisical is open, and the earlier split makes the two halves separable: the
APPLICATION tier can move on its own with `APP_SECRET_BACKEND`, which is what `provider-migrate` already supports.
The TENANT tier is the part that is not a flag flip, because tenant secrets in Postgres include every TOTP secret
and every contact-sync refresh token, `provider-migrate` moves the application tier only, and flipping
`SECRET_BACKEND` with those unmigrated makes them unreadable. A design discussion is open for it, and a tenant-tier
migrator is the missing piece.

### A secret can be declared to its own provider

One provider serves the application tier, chosen by `APP_SECRET_BACKEND`, except for the secrets a hosting profile
declares elsewhere. The `saas` profile declares both halves of the Google OAuth client pair to Bunyip, which holds it
for the whole suite: an operator sets it once under Admin > Mokosh in Bunyip, and every hosted Mokosh
reads it from there on its next restart. Everything else on that deployment still comes from the database.

This is a per-secret DECLARATION and not a precedence chain, which is the distinction that keeps the rule above
true: every secret has exactly one provider, and no read falls back to a second when the first holds nothing. What
changed is that the deployment can say which provider that is for one secret without moving the rest, which is
necessary because Bunyip serves the one key and `SMTP_PASSWORD` has no business moving with it.

The declarations live in `SELF_HOSTED_SECRET_PROVIDERS` and `SAAS_SECRET_PROVIDERS` in `src/utils/deployment.rs`,
beside the per-kind rows, and `app_secrets::per_secret_defaults` resolves them at boot. A typo in a secret name
there refuses boot rather than silently leaving the secret on the process provider.

The Bunyip provider takes no writes. Bunyip owns the value, so `provider-set` against a secret declared to Bunyip
refuses and names it, instead of writing a copy the next boot would ignore while Bunyip held something else.

Three variables build it, and either all three are set or none: `BUNYIP_SECRETS_URL`,
`BUNYIP_SECRETS_CLIENT_ID` and `BUNYIP_SECRETS_CLIENT_SECRET`. The credential is a Bunyip machine registration with
a one-key allow-list, made with `bunyip-api machine-client register --name mokosh-host-secrets --secret-key
mokosh/google_oauth_client`, and it is presented as HTTP Basic: Bunyip's `/oauth2/token` implements
`authorization_code` and `refresh_token` only, so there is no machine bearer to obtain. Both credential halves
honour the `{NAME}_FILE` convention and should use it in production.

### What the Bunyip configuration provider serves

The configuration kind lists Bunyip, and earlier that entry could not have worked: it read
`GET /v1/config/{KEY}` with a bearer from `POST /v1/oauth2/token`, and Bunyip serves neither (its token endpoint is
root-level and mints nothing for a machine). A later change added `GET /v1/host/config/{KEY}` and the provider now reads
that with the machine credential as HTTP Basic.

It serves the facts Bunyip OWNS, not every declared key. The mapping lives in `src/config/bunyip.rs`
(`SERVED_KEYS`), and today it is one row: `ABUSE_CONTACT_EMAIL` from Bunyip's `mokosh/abuse_contact_email`, the
suite's monitored support mailbox. Asking Bunyip for every declared key, which is what the original loop did, is
over a hundred requests per build and more than Bunyip's own per-app cap allows in a minute.

The credential is a separate registration from the host-SECRETS one, with its own allow-list, because a credential
that may read a suite fact is not thereby allowed to read a secret. A 403 from this provider names
that trap, since pointing `BUNYIP_CONFIG_CLIENT_ID` at the secrets registration is the likely mistake.

A failure is classified the way the secret tier classifies one: a refused credential or a refused key stops the
build with the remedy named, while a 404 leaves that one key unheld, because the provider is working and Bunyip
simply holds no value for it.

## Authentication, and what its modes are called

Two providers, not three, and the naming is worth stating because the same deployment shape has been asked for under
three different words ("database for standalone, Bunyip for SaaS, local for development").

| Provider | What it authenticates against                                                                                                | Selected by             |
| -------- | ---------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `local`  | credentials this deployment holds: a password hash on the `users` row, verified with Argon2, plus the session rows behind it | `AUTH_PROVIDERS=local`  |
| `bunyip` | `at+jwt` bearers issued by Bunyip, verified against its JWKS                                                                 | `AUTH_PROVIDERS=bunyip` |

`local` IS the standalone database mode. There is no separate `database` provider to select and no third
development-only mode: a development deployment and a standalone customer deployment authenticate the same way, out
of the same table, which is what makes "it works on my machine" and "it works in the customer image" the same
statement. The original framing says it as well: the choice is Bunyip OIDC _or local database credentials_.

Both can be enabled at once, comma-separated, in priority order. That is how the SaaS deployment runs
(`bunyip,local`), and it is what the hosting profile defaults to there; `self-hosted` defaults to `local` alone. An
unset `AUTH_PROVIDERS` takes the profile default, so a deployment that configures nothing keeps the behaviour it
had. An unrecognised name is a boot error naming the legal set, never a fallback, and so are a duplicate and a blank
entry in the list.

Enablement is enforced at the two points that can admit a caller: the bearer path in `auth_middleware` and password
login in `AuthService::login`. A provider the operator excluded is skipped there as though its capability were not
configured, so the refusal is byte-identical to the one an invalid credential gets. That is deliberate: the response
must not disclose which providers a deployment has enabled.

### Switching is not a value migration

The six-step path above moves VALUES between providers, keyed and comparable, and `provider-migrate` exists because
a key can be written to a second provider and read back. Authentication has no such values. A local credential is a
one-way Argon2 hash that cannot be handed to an identity provider, and a Bunyip identity is not something this
deployment holds a copy of, so there is nothing for `provider-migrate` to carry and running it against the
authentication kind is not a supported operation.

What switching means here is a sequence in the SAME order and for the same reason as the value path: enable the new
provider alongside the old one, let callers arrive through it, and only then drop the old one. Moving from `local`
to `bunyip` means the people signing in need identities at the OP and the deployment needs `OIDC_ISSUER` and
`OIDC_AUDIENCE`; moving from `bunyip` to `local` means each of them needs a password set on this deployment, which
is a password-reset mail per person rather than a migration command. `provider-status` still answers which
providers are enabled and whether the profile or the operator decided that, which is the part an operator needs
while both are live.

## A note on names

The environment variable `SECRET_BACKEND` still says "backend": renaming it would break every running deployment
for a vocabulary change, unless the rename ships behind a deprecated alias the way an earlier rename took
`STORAGE_BACKEND` to `STORAGE_PROVIDER`. In code and in documentation the word is provider.

## Feature flags

Some application behaviour is gated on a plain switch rather than on the presence of a value. A **feature flag** is
a declared application-tier registry key with an explicit default, read through a typed helper (`Flag<T>` in
`src/config/flags.rs`) that itself goes through `config::get`. Reading through `Flag::read` is what makes a flag
refreshable: the value comes from the current generation, so a `config::refresh` takes effect on the next read. The
parse rule lives on the value type (`FlagValue::parse`) and a value that did not parse falls back to the flag's
default rather than failing the boot, because a flag is never security-critical enough for a fatal boot on a typo.

A flag declares a `FlagDefault<T>` beside its key: `Constant(value)` for one default in every deployment shape, or
`PerProfile { self_hosted, saas }` when the default depends on the hosting profile. `PerProfile` reads
`DeploymentMode` at read time, so a change to `MOKOSH_DEPLOYMENT_MODE` picks up on the next flag read.

The current shipping flags:

- `LOGIN_APPROVAL_ENABLED`: off by default in both profiles (the flag gates a login and stays opt-in).

Consumers call `Flag::read` at the point of use, so a value change picked up by `config::refresh` takes effect on the
next request without a server restart. `AuthService` reads `LOGIN_APPROVAL_ENABLED` inside `login` and
`check_login_approval` for exactly this reason.

## Where this is going

Sequencing and the issue for each phase are in [ROADMAP.md](ROADMAP.md).

# Self-hosted vs SaaS

Mokosh runs in two shapes, selected by `MOKOSH_DEPLOYMENT_MODE`
(`self-hosted` default, or `saas`). The difference is **who owns platform
identity**, and everything else here follows from that one fact.

|                                                 | `self-hosted`                               | `saas`                                              |
| ----------------------------------------------- | ------------------------------------------- | --------------------------------------------------- |
| Platform credential                             | a `users` row's `password_hash`, owned here | a Bunyip identity; mokosh is only a Resource Server |
| `/auth/login` password branch                   | works                                       | refused, _when SSO is mounted_ (see below)          |
| `/auth/forgot-password`, `/auth/reset-password` | work                                        | refused, same condition                             |
| Account email (reset, welcome, new-login alert) | sent                                        | not sent, same condition                            |
| Portal identity and portal email                | unchanged                                   | unchanged                                           |
| Business notifications                          | unchanged                                   | unchanged                                           |

`self-hosted` is today's behaviour byte for byte. An unset value resolves to
it, and so does an unrecognised one _for mail dispatch_: falling back to `saas`
on a typo would silently stop a self-hosted deployment's password-reset mail,
which reaches the operator as a broken product with nothing in the log.
Falling back to `self-hosted` costs a SaaS instance a redundant email at worst.
An unrecognised value logs at `warn` there; an empty value is treated as unset,
because a forwarded-but-unset compose key arrives as `""`. Provider
selection reads the same variable and refuses an unrecognised value outright -
see [Default providers](#default-providers) below.

## Default providers

The mode is also the **hosting profile**: it supplies the default provider for
each capability, and the table is data in `src/utils/deployment.rs`
(`SELF_HOSTED_PROVIDER_DEFAULTS`, `SAAS_PROVIDER_DEFAULTS`), so a third mode
later is a data addition rather than a new `match` at every selection point.
There is no second deployment-shape variable.

| provider kind  | `self-hosted` | `saas`                 |
| -------------- | ------------- | ---------------------- |
| configuration  | `environment` | `environment`          |
| secrets        | `database`    | `database`             |
| authentication | `local`       | `bunyip`, then `local` |
| email          | `log`         | `smtp`                 |
| storage        | `local`       | `local`                |

Nothing in the `self-hosted` column reaches outside the deployment, which is
what "the customer image boots and serves with no Bunyip, no Infisical and no
object store" means concretely;
`the_self_hosted_defaults_need_no_external_service` enforces it against
`EXTERNAL_SERVICE_PROVIDERS`.

Two rows differ from `self-hosted`, and both reflect what the deployed SaaS
instance actually runs today: authentication mounts bunyip alongside the legacy
local path (`create_api_router` already does this when the mode is `saas`,
until local is deprecated), and email uses `smtp` because the deployment
sets `SMTP_HOST` explicitly (in production: `mail.example.net`), so
`MailerConfig::from_env` selects `SmtpMailer` on every real boot. An audit of
the deployment's configuration moved the email row onto that confirmed value.

Secrets, storage and configuration still match `self-hosted` because the SaaS
deployment sets none of `SECRET_BACKEND`, `STORAGE_PROVIDER` and no
configuration provider selection, so all three resolve to the code default
today. Writing `infisical` or `s3` here without the deployment naming them
explicitly would boot-fail a deployment that sets neither, because
`InfisicalSecretProvider::from_env` (and `S3Provider`) refuse to build without
their variables. Moving those rows needs the deployment to set the variable
first.

**The profile supplies defaults and locks nothing.** Explicit configuration
wins for its own kind - `CONFIG_BACKEND`, `SECRET_BACKEND`, `STORAGE_PROVIDER`,
`SMTP_HOST`, `OIDC_ISSUER` - and every provider stays available at runtime in both modes, so
an operator can enable a second one during a migration.

Each kind's resolution records **who decided it**, profile or explicit
(`EnablementSource`), and `main` logs one line per kind at boot. Every kind is
logged, not only the deviations: a provider left on by a default has to be
visible rather than assumed, which is the whole point of recording the source.

### The parse behaviour is split by consequence

Two readers of one variable, with two different failure modes:

- `DeploymentMode::parse` / `from_env` - warn and fall back to `self-hosted`.
  Used where the answer only gates behaviour with a safe default, which is mail
  dispatch, for the reason argued above.
- `DeploymentMode::parse_for_providers` / `from_env_for_providers` - refuse an
  unrecognised value and name the legal ones. Used where the answer chooses a
  provider. The fallback's reasoning does not carry here: the same typo would
  silently select a different set of providers, and a boot that ends with a
  message naming the legal values is far the cheaper failure. `main` reads it
  before the database is touched, so the failure names the mode rather than
  arriving from whichever provider happened to resolve first.

`main` is also the ONLY caller of either. A capability module never holds a
`DeploymentMode`: `main` resolves the profile once and passes each module the
provider NAME it defaults to, via `DeploymentMode::default_provider_for`, so
`SecretsConfig::resolve` and `StorageProviderKind::resolve` take a `&str`. That
keeps the
`only_the_auth_service_and_the_startup_wiring_know_the_deployment_mode` guard a
plain source scan for the type name, with no exception list to maintain, and it
is the better layering regardless: `secrets` and `storage` care which provider
they got, not which deployment shape chose it.

## The condition is a conjunction

Local password auth closes when **both** are true:

1. `MOKOSH_DEPLOYMENT_MODE=saas`, and
2. the bunyip Resource-Server verifier is mounted - `OIDC_ISSUER` and
   `OIDC_AUDIENCE` are configured, so `create_api_router` received
   `Some(verifier)`.

The second half is the whole design. A `saas` deployment whose OIDC
configuration is missing or broken cannot authenticate anyone through SSO;
closing the local path behind it leaves **no way in at all**, and recovery means
editing environment variables and restarting. A misconfigured IdP made fatal
has taken staging and production down before and needed an emergency rollback
to restore service, so in that state the local path stays open and
`create_api_router` logs at `error`:

```
MOKOSH_DEPLOYMENT_MODE=saas but no Bunyip RS verifier is mounted
(OIDC_ISSUER / OIDC_AUDIENCE unset): local password login remains ENABLED
because it is the only auth path this instance has.
```

Loud, not fatal. The break-glass is narrower than it looks: a
bunyip-provisioned user has no `password_hash` at all
(`upsert_user_from_oidc` writes none) and is already refused by the credential
check in `login`, so the only accounts it admits are the bootstrap admin and
anything predating a switch to SaaS.

One predicate, `AuthService::local_password_auth_disabled`, answers this for
every site. `sends_local_account_email` is defined as its negation rather than
as its own test of the mode, so the endpoints and the mail can never disagree.
The state that would otherwise fall between them is `saas` with no verifier:
mail keyed on the mode alone would suppress the reset email there while login
stayed open, leaving a break-glass login nobody could recover a password for.

## What `saas` suppresses, and why

Three emails exist only to service a local platform password. Each is worse
than silence when that password is not the credential, because each reads as
though it has solved the recipient's problem:

- **Password reset** - a link that sets a password opening nothing.
- **Welcome / set your password** - names a step that does not exist here.
- **New-login-location alert** - about a sign-in path Bunyip owns telling the
  user about, so a mokosh alert is a duplicate at best.

Each gate sits **above its token write**, not merely above the dispatch. The
suppressed mail is the only carrier of the `{user_id}.{secret}` those sites
mint - the plaintext lives in memory for the length of the call and nothing
else ever emits it - so writing one anyway leaves a live credential-bearing row
no recipient can redeem and nothing retires before its TTL.

### Deliberately not suppressed

The **login-approval code**. It is not a notification about an
account, it is one half of a challenge-response: `login` returns
`approval_required: true` with empty tokens and `verify_login_approval` demands
the emailed code. Suppressing the send would strand the caller mid-login with
nothing able to finish it - a lockout introduced by a mail change is worse than
the redundant email it saves. In practice it rarely arises: the gate is opt-in
via `LOGIN_APPROVAL_ENABLED` and only local password logins reach it, and those
are refused outright when SSO is mounted.

The **staff invitation** is also unchanged, and does not branch by mode.
`invitations/service.rs` has sent "Sign in to accept the invitation: {app_url}"
ever since acceptance became login-driven; there is no password-setup link to
drop, and that sentence is already correct in both modes, because in `saas`
signing in at that origin _is_ the Bunyip flow.

## What `saas` refuses, and how

Three entry points return **403** with one shared message naming single
sign-on, so a customer who tries the password box, then "forgot password", then
their old reset link is told the same thing three times rather than assembling
three guesses:

- `POST /auth/login`, password branch. Refused after the user lookup and the
  status check - so the answer does not depend on whether the address exists -
  and before the Argon2 verify, so no work is spent on a credential that cannot
  be accepted. Logged at `warn`: in a deployment that federates identity, this
  is somebody presenting a password at a door that is meant to be closed.
- `POST /auth/forgot-password`. Refused **before** the user lookup, and that
  ordering is load-bearing. This endpoint answers identically for a known and an
  unknown address so it never reveals whether an account exists; refusing after
  the lookup would give a known address a 403 while an unknown one kept the
  silent `200`, turning the fix into the account oracle the endpoint is written
  to avoid.
- `POST /auth/reset-password` (redemption). No new token is minted in this state,
  but one issued before the switchover stays valid for its 24h - or 7 days for a
  welcome link - and redeeming it would set a password that signs nobody in.
  Succeeding here would be the most convincing kind of dead end, because the
  customer would have just been told their password was changed.

### Untouched by the mode

- **The portal plane.** A portal identity is a `contacts` row with its own
  credential lifecycle, federated through Bunyip in neither mode, so
  `/portal/auth/*` and portal mail behave identically in both.
- **`/auth/refresh`.** It renews a session that already exists rather than
  minting one from a password, so it is not a local-credential entry point.
- **MFA enrolment** (`/auth/me/mfa/*`). It sits behind an authenticated session,
  which a bunyip-authenticated user has. A TOTP secret enrolled in `saas` is
  only ever checked by the local `login` path, so it does nothing there; that is
  a dead end worth revisiting, but it is not reachable by an unauthenticated
  caller and falls outside this closure's scope.

## Mail transport

Independent of everything above. `ApiMailer` now exists and sends
through Bunyip's shared mailer relay instead of SMTP when an
operator sets `MAIL_PROVIDER=bunyip` explicitly. It is not a hosting-profile
default: the deployed `saas` instance already sends through plain SMTP
directly, so `SAAS_PROVIDER_DEFAULTS`'s Email row stays `smtp` and
`DeploymentMode` continues to carry no transport knowledge of its own.
Composition (what an email says) does not change either way; only the
transport does. [`self-hosted-vs-saas-mail.md`](self-hosted-vs-saas-mail.md)
documents the two-mode mail data flow in full.

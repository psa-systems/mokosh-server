# Roadmap

Durable narrative only: goals, phases, sequencing, and the reasoning behind the order. Status lives in YouTrack and
is never restated here. Each phase links to its owning issue; open the issue for what is done.

## Providers

Model: [providers.md](providers.md).

### Why

A Bunyip production deployment kept its integration secrets in the database while Infisical was configured. The
Infisical client worked. The readiness probe was green. Nothing in any layer reported that the configured provider
was serving nothing, and the discrepancy was found only when a feature broke. Migrating out of it then failed
halfway, because there was no way to ask a provider whether it actually held a given secret.

The abstraction was not what was missing; Bunyip had one. What was missing was a declared registry of keys, a read
path that could not be bypassed, a recorded answer to "which provider served this", and a purge that refuses to
delete a value that is not safely somewhere else.

Mokosh had the same exposure. `src/secrets/` and `src/storage/` were the right shape already, but configuration,
application secrets, authentication and email each reached their dependencies a different way, and every
environment read went around whatever seam existed. Phase 3 below covers the configuration half of that; phases 5
and 9 cover application secrets, authentication and email.

### Sequencing

The order is chosen so that each phase is usable on its own and no phase depends on one after it.

**1. Write it down.** Produce `providers.md` and this file. It
comes first because the vocabulary and the tier rule are what every later phase is judged against.

**2. Settle the vocabulary.** Rename `SecretStore` and
`ObjectStore` to `SecretProvider` and `ObjectProvider`. Early and cheap: every later phase either uses these names
or adds to the confusion. Bunyip carries a matching rename.

**3. The configuration seam.** Add `ConfigProvider`
(`src/config/`), the declared key registry with a tier on each key, and the build-time guard that fails on an
environment read outside the provider and its named entry points. This is the phase that actually prevents the
incident, because it is the one that makes bypassing impossible. Everything after it depends on the seam
existing. It landed with every read moved and no allowlist of exceptions, which is why the originally-planned
follow-up was folded into it rather than sequenced after it: a
follow-up whose every criterion named an artefact this phase creates could not run on its own.

**4. More configuration providers.** Add file, database and
Bunyip implementations with declared priority and several enabled at once. Multiple providers of one kind is a
requirement, not a luxury: it is the only way a value moves between providers without a flag day.

**5. Application secrets.** Add the governed-secret registry
and its providers, adopting Bunyip's boot contract rather than inventing a second one. The tenant tier in
`src/secrets/` is untouched.

**6. Deployment shape.** Extend the existing
`DeploymentMode` so a hosting profile supplies default providers. One binary, two profiles, no cargo feature.

**7. Refresh.** Make application configuration re-resolvable as
an atomic generation swap, then surface staleness and the
refresh control. Together these are what remove the edit-restart-hope loop.

**8. The operator tooling.** Add `provider-status`,
`provider-migrate` and `provider-purge` with the verified purge interlock. This is the phase that answers the
original incident end to end, and it needs the providers from phases 4 and 5 to have something to move between.

**9. The remaining kinds.** Make authentication a selectable
provider, keeping both current paths enabled for backward compatibility.
Make the email provider chosen by name instead of inferred
from whether `SMTP_HOST` is set, and add verify. Move feature
flags onto the configuration provider.

**10. Visibility.** Serve the provider status as JSON for
Bunyip and as an admin page for self-hosted deployments, from one collector.

**11. Share what proved common.** Extract the shared traits
and the status contract into a crate, deliberately last. Extracting from three working implementations is a
smaller and better-informed job than designing an abstraction for three that do not exist yet.

### Across the suite

The same model is being adopted in all three applications, and Bunyip is the reference rather than a follower: its
secrets governance (`SecretsStorage`, `GovernedSecret`, `secrets-status` / `secrets-migrate` / `secrets-purge`)
already implements most of what phases 5 and 8 add here.

- Bunyip covers the vocabulary, configuration providers, and the aggregated view of the whole suite.
- Drillmark covers providers and the registry, serving the status contract, and authentication selection once Mokosh's interface has
  shipped.

The status contract is versioned and defined once, in Bunyip. All three applications serve the same shape, so
Bunyip can show them on one page and a discrepancy is visible without anyone knowing to go looking for it.

## Specification

### Why

`docs/specification.md` was prose with no requirement ids, and nothing in the source tree cited it, so a reader
had no way to tell a described behavior from an undescribed one, or a requirement from the code that satisfies
it. The fix is a numbered, normative requirement set with a `// SPEC-<section>.<n>` comment at every implementing
site, built one module group at a time so each PR stays small enough to read in full.

### Sequencing

Each phase owns its own sections of `docs/specification.md` and its own slice of the source tree, so the phases
can land in any order without colliding on content; only this file and `CLAUDE.md`'s one-line pointer to the
specification are shared. The requirement-level rewrite of every section is delivered as one pull request, tracked by
the epic and the issues below.

1. Sections 1-2, foundation and server core.
2. Section 3, providers and secrets.
3. Section 4, utilities, PDF and wire types.
4. Section 5, identity, tenancy and audit; section 6, configuration.
5. Section 13, billing; section 14, time, mileage, expenses and opportunities.
6. Section 7, service desk.
7. Sections 8, 11 and 12, integrations, non-functional behavior and interfaces; section 15, remaining modules.
8. Section 9, data model and migrations.
9. Section 10, build, CI and deployment.
10. The whole-repository coverage check.

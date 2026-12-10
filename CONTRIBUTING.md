# Contributing to mokosh-server

## The short version

- **Branch off `develop`** and open your PR **into `develop`**. `develop` is the default / integration branch; `main` is the release branch. Both are protected, so there are no direct pushes - everything lands through a PR.
- Your PR runs a **fast check**: fmt + clippy (a `classify` step skips the heavy build on docs/config-only changes), plus a dependency scan (`cargo-audit`) and a secret scan. The **full build and test suite** runs when `develop` is promoted to `main`, not on every PR.
- **Dependency updates** arrive as Renovate PRs against `develop`.
- **Releases** are a `develop` to `main` PR: it runs the full suite as the gate, then tags the release and builds the image.

# Contributing to mokosh-server

## The short version

- **Branch off `develop`** and open your PR **into `develop`**. `develop` is the default / integration branch; `main` is the release branch. Both are protected, so there are no direct pushes - everything lands through a PR.
- Your PR into `develop` compiles nothing: it runs a dependency scan (`cargo-audit`), a secret scan, and the non-compiling guards (a `classify` step skips the heavy build on docs/config-only changes). The **full build and test suite** runs only on the PR that promotes `develop` into `main`, never on a PR into `develop`.
- **Dependency updates** arrive as Renovate PRs against `develop`.
- **Releases** are a `develop` to `main` PR: it runs the full suite as the gate, then tags the release and builds the image.

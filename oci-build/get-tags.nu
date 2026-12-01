#!/usr/bin/env nu

# Resolve the single publish tag and train for the build workflow.
#
# The publish MODE is derived from the workflow TRIGGER (not from `git
# describe`) and passed in via --mode:
# - release: an exact `v*` tag push. Publishes ONLY the immutable <version> artifact.
# - latest:  a push to `develop`. Publishes ONLY the rolling `latest`
#            artifact. Under the develop branch model (SPEC-10.49), `develop`
#            is the single owner of `:latest`; a push to `main` dry-runs and
#            never flips this tag.
# - branch:  a push to an allow-listed secondary staging branch. Publishes
#            ONLY that branch's own tag, never `latest` (PMS-733).
# - dry-run: a workflow_dispatch, or a push to `main`. The caller builds and
#            prints but mutates nothing. A main push resolves `latest` as the
#            train (same artifact it would have published before develop
#            existed) so the dry-run exercises the same path develop does.
#
# Deriving the mode from the trigger is what removes the twin-publish race
# (governance GOV-13 / claude-run CLAUDE-122). A release commit fires BOTH
# the main-push and the tag-push events; under the develop model the main
# push is a dry-run so the release and the main push never race on a tag.
# The tag-push publishes only `vX.Y.Z`; `:latest` moves only when develop is
# pushed, and `main`'s dry-run leaves the registry untouched.
#
# A dry-run still resolves to a real publish train so the caller can exercise
# any path, and it resolves the SAME train the equivalent push would:
# - --simulate-tag v9.9.9  -> resolve the `release` train (prints the exact
#                             <version> URLs a tag build would write).
# - --ref-name <allow-listed branch> -> resolve the `branch` train. A manual run
#                             from a secondary staging branch must never resolve
#                             `latest`, or `--dry-run false` would publish that
#                             branch to the latest tag (PMS-733).
# - otherwise -> resolve the `latest` train (what a push to develop, or a
#                dry-run of a main push, would write).
#
# Returns a record { mode, train, tag, describe }:
# - train: release | latest | branch (the effective publish train)
# - tag:   <version> for release (e.g. v1.2.3), the branch-derived tag for
#          branch, or `latest` for latest
# - describe: `git describe --tags --always`, kept for build-metadata /
#             diagnostics only; it no longer decides the train.
#
# When used as a module (`use get-tags.nu`) it returns the record. When run as a
# script for a workflow step, pass --json to serialize the record for capture
# (e.g. `^nu oci-build/get-tags.nu --mode latest --json | from json`).

# Secondary staging branches other than `develop` and `main` that may publish
# an image under their own branch tag. An explicit allow-list, not "any
# branch": a stray push must not fill the registry. This list is for the
# `branch` mode only; `develop` and `main` are long-lived publishing branches
# handled by the `latest` and `dry-run` modes respectively and do NOT belong
# here. scripts/check-oci-publish-tags.nu reads this const alongside the
# workflow's trigger list to enforce the invariant.
# SPEC-10.131
export const BRANCH_ALLOW_LIST = []

# The registry tag a branch publishes: the branch name with `/` replaced by `-`,
# because an OCI tag may not contain `/`.
export def branch-tag [ref_name: string] {
    $ref_name | str replace --all "/" "-"
}

export def main [
    --mode: string                  # release | latest | branch | dry-run (from the trigger)
    --ref-name: string = ""         # tag ref name for release mode (e.g. v1.2.3), branch name for branch mode
    --simulate-tag: string = ""      # dry-run only: simulate a release of this version
    --json(-j)                       # Serialize the record to JSON for shell capture
] {
    use std log
    let describe = (^git describe --tags --always | str trim)
    log info $"[get-tags] mode: ($mode) ref-name: ($ref_name) simulate-tag: ($simulate_tag) describe: ($describe)"

    # SPEC-10.129, SPEC-10.130
    # Resolve the effective publish train and its version (if any). A dry-run
    # maps onto a real train so both publish paths can be exercised without a
    # registry mutation.
    let effective = if $mode == "release" {
        { train: "release", version: $ref_name }
    } else if $mode == "latest" {
        { train: "latest", version: "" }
    } else if $mode == "branch" {
        { train: "branch", version: $ref_name }
    } else if $mode == "dry-run" {
        # SPEC-10.49.7a (PMS-1730): develop is the only long-lived publishing
        # branch now. A dry-run off develop exercises the latest train; main
        # is no longer a publishing ref here (build-oci-image.yml no longer
        # triggers on main) and a dry-run off main would fall through to the
        # branch train and fail on BRANCH_ALLOW_LIST, which is the correct
        # signal that main is not a target for a manual :latest rebuild. Any
        # other non-develop ref_name exercises the branch train (still gated
        # on BRANCH_ALLOW_LIST).
        if ($simulate_tag | is-not-empty) {
            { train: "release", version: $simulate_tag }
        } else if ($ref_name | is-not-empty) and $ref_name not-in ["develop"] {
            { train: "branch", version: $ref_name }
        } else {
            { train: "latest", version: "" }
        }
    } else {
        error make { msg: $"[get-tags] Unknown mode: '($mode)'. Expected release|latest|branch|dry-run." }
    }

    if $effective.train == "release" and ($effective.version | is-empty) {
        error make { msg: "[get-tags] release train requires a non-empty version (--ref-name for a tag build, or --simulate-tag for a dry-run)." }
    }

    # Fail loud rather than silently falling back to `latest`: a branch that is
    # not on the allow-list has no tag of its own, and publishing it as `latest`
    # is the exact failure the workflow's ref guard exists to prevent.
    if $effective.train == "branch" and ($effective.version not-in $BRANCH_ALLOW_LIST) {
        error make { msg: $"[get-tags] Branch '($effective.version)' is not on the publish allow-list ($BRANCH_ALLOW_LIST | str join ', '). Add it there before building an image from it." }
    }

    # SPEC-10.132
    let tag = if $effective.train == "release" {
        $effective.version
    } else if $effective.train == "branch" {
        (branch-tag $effective.version)
    } else {
        "latest"
    }
    log info $"[get-tags] Resolved train: ($effective.train) tag: ($tag)"

    let resolved = {
        mode: $mode
        train: $effective.train
        tag: $tag
        describe: $describe
    }

    if $json { $resolved | to json --raw } else { $resolved }
}

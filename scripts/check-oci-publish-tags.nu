#!/usr/bin/env nu

# Publish-tag guard for the OCI image build.
#
# Invariant under the develop branch model (SPEC-10.49): the two long-lived
# publishing branches are `develop` (resolves `:latest`) and `main` (dry-run,
# runs the full build but moves no registry tag). `BRANCH_ALLOW_LIST` in
# `oci-build/get-tags.nu` governs only the secondary `branch`-mode staging
# branches, NOT the long-lived two: those are matched by name in the
# workflow's mode resolver (SPEC-10.49.7a).
#
# Three places must agree on the publishing surface:
#  1. `build-oci-image.yml`'s push `branches:` filter must include both
#     `develop` and `main` plus every entry in `BRANCH_ALLOW_LIST`.
#  2. The `build-and-push` job `if:` ref guard must admit the same branches
#     plus the `refs/tags/v*` release path.
#  3. The resolver in `oci-build/get-tags.nu` must match the mode table
#     (develop -> latest, main -> dry-run, allow-listed branch -> branch).
#
# `check.yml`'s push gate must also include `develop` and `main` so no
# publishing commit ships without the check suite (SPEC-10.49.3).

use ../oci-build/get-tags.nu
use ../oci-build/get-tags.nu BRANCH_ALLOW_LIST

const WORKFLOW = ".forgejo/workflows/build-oci-image.yml"
const JOB = "build-and-push"
const CHECK_WORKFLOW = ".forgejo/workflows/check.yml"

# The guard expression that admits every publishing ref. The exact byte
# sequence is part of the contract, so an edit that drops or reorders a
# clause fails this check.
const PUBLISH_GUARD = "github.ref == 'refs/heads/develop' || github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/tags/v')"

def check-workflow [] {
    let workflow = (open $WORKFLOW)
    let allowed = ($BRANCH_ALLOW_LIST | sort)
    mut errors = []

    let trigger_branches = ($workflow | get on.push.branches)
    let expected_branches = (["develop" "main"] ++ $allowed)
    if ($trigger_branches | sort) != ($expected_branches | sort) {
        $errors = ($errors | append $"($WORKFLOW): push trigger builds ($trigger_branches | str join ', '); expected ($expected_branches | str join ', ')")
    }

    let guard = ($workflow | get jobs | get $JOB | get if | default "")
    if $guard != "" and not ($guard | str starts-with $PUBLISH_GUARD) {
        $errors = ($errors | append $"($WORKFLOW): the publishing ref guard must start verbatim with `($PUBLISH_GUARD)`, found `($guard)`")
    }
    let guard_branches = (
        $guard
        | parse --regex "refs/heads/(?<branch>[^']+)"
        | get branch
        | where {|b| $b not-in ["develop" "main"] }
        | sort
    )
    if $guard_branches != $allowed {
        $errors = ($errors | append $"($WORKFLOW): the ($JOB) ref guard admits non-long-lived branches ($guard_branches | str join ', '); the allow-list says ($allowed | str join ', ')")
    }

    $errors
}

# Every commit that can publish an image has had the check suite run against
# it. Containment, not equality: check.yml running on an extra branch costs
# a CI minute; a publishing branch missing from it ships unchecked.
# SPEC-10.49.3 and SPEC-10.49.4: develop and main are both on the push and
# pull_request triggers.
def check-gate [] {
    let on = (open $CHECK_WORKFLOW | get on)
    let push_branches = (($on | get --optional push.branches) | default [])
    let pr_branches = (($on | get --optional pull_request.branches) | default [])
    mut errors = []

    for branch in ["develop" "main"] {
        if $branch not-in $push_branches {
            $errors = ($errors | append $"($CHECK_WORKFLOW): push trigger must include `($branch)`, found ($push_branches | str join ', ')")
        }
        if $branch not-in $pr_branches {
            $errors = ($errors | append $"($CHECK_WORKFLOW): pull_request trigger must include `($branch)`, found ($pr_branches | str join ', ')")
        }
    }
    let missing = ($BRANCH_ALLOW_LIST | where {|b| $b not-in $push_branches })
    if ($missing | is-not-empty) {
        $errors = ($errors | append $"($CHECK_WORKFLOW): allow-listed branches ($missing | str join ', ') are missing from the push trigger")
    }

    $errors
}

# Every publish decision the workflow can reach, asserted on the resolver.
def check-resolver [] {
    let base_cases = [
        [what, args, tag];
        ["a version tag push publishes the version only" { mode: "release", ref_name: "v1.2.3" } "v1.2.3"]
        ["a push to develop publishes latest only" { mode: "latest", ref_name: "develop" } "latest"]
        ["a push to main dry-runs the latest train and moves nothing" { mode: "dry-run", ref_name: "main" } "latest"]
        ["a manual run off develop resolves the latest train" { mode: "dry-run", ref_name: "develop" } "latest"]
        ["a manual run off main resolves the latest train" { mode: "dry-run", ref_name: "main" } "latest"]
        ["a manual run with simulate_tag resolves the release train" { mode: "dry-run", ref_name: "main", simulate_tag: "v9.9.9" } "v9.9.9"]
    ]
    let cases = if ($BRANCH_ALLOW_LIST | is-empty) {
        $base_cases
    } else {
        let branch = ($BRANCH_ALLOW_LIST | first)
        $base_cases ++ [
            [what, args, tag];
            ["an allow-listed branch push publishes its branch tag only" { mode: "branch", ref_name: $branch } $branch]
            ["a manual run off an allow-listed branch resolves that branch, never latest" { mode: "dry-run", ref_name: $branch } $branch]
        ]
    }

    mut errors = []
    for case in $cases {
        let simulate = ($case.args.simulate_tag? | default "")
        let got = (try {
            (get-tags --mode $case.args.mode --ref-name $case.args.ref_name --simulate-tag $simulate).tag
        } catch {|e|
            $"<error: ($e.msg)>"
        })
        if $got != $case.tag {
            $errors = ($errors | append $"get-tags ($case.args | to nuon): expected tag `($case.tag)` \(($case.what)\), got `($got)`")
        }
    }

    # A branch outside the allow-list and not one of the long-lived pair must
    # fail loud under `mode: branch`, not fall back to latest.
    let stray = (try {
        (get-tags --mode "branch" --ref-name "feat/not-allow-listed").tag
    } catch {
        null
    })
    if $stray != null {
        $errors = ($errors | append $"get-tags: a branch outside the allow-list resolved tag `($stray)` instead of failing")
    }

    # `/` is illegal in an OCI tag, so a namespaced branch flattens to `-`.
    let flattened = (get-tags branch-tag "feat/PMS-733-example")
    if $flattened != "feat-PMS-733-example" {
        $errors = ($errors | append $"get-tags branch-tag: expected `feat-PMS-733-example`, got `($flattened)`")
    }

    $errors
}

def main [] {
    let errors = ((check-workflow) ++ (check-gate) ++ (check-resolver))

    if ($errors | is-empty) {
        let allowed = if ($BRANCH_ALLOW_LIST | is-empty) {
            "no secondary branch allow-listed"
        } else {
            $"branch tags for ($BRANCH_ALLOW_LIST | str join ', ')"
        }
        print $"OCI publish tags OK: :latest from develop, :dry-run from main, ($allowed)"
    } else {
        print --stderr "ERROR: OCI publish-tag rule violated (SPEC-10.49)."
        print --stderr "`:latest` publishes from develop only, `main` dry-runs, and a secondary branch publishes only if oci-build/get-tags.nu allow-lists it."
        print --stderr "Every publishing branch must also run the check gate (SPEC-10.49.3), or it publishes an unchecked image."
        for e in $errors { print --stderr $"  ($e)" }
        exit 1
    }
}

#!/usr/bin/env nu

# SPEC-10.49.13: shape guard for the develop branch model across the
# workflows SPEC-10.49 constrains (check.yml, build-oci-image.yml,
# integration.yml, cache-warm.yml, e2e.yml, publish-docs.yml,
# post-merge-guards.yml) and the branch allow list in
# oci-build/get-tags.nu. Fails the recipe when a trigger set, a job split,
# the concurrency rule, or the image-publisher mode table drifts from
# SPEC-10.49, so an edit that silently retires the develop model fails in
# guards instead of at the registry.
#
# The checks are textual (pattern match against each file's bytes) because
# the workflow YAML carries comments and embedded Nushell that a pure YAML
# parse would discard, and the SPEC pins both.
#
# Run as:
#   scripts/check-develop-model.nu
#   scripts/check-develop-model.nu --self-test
#
# Exit codes:
#   0  every check passes, or self-test's negative fixture failed as expected
#   1  one or more checks fail (each one is printed to stderr first)
#   2  configuration fault

def workflow-path [name: string]: nothing -> string {
    [".forgejo" "workflows" $name] | path join
}

def line-starts-with-head [body: string, head: string]: nothing -> bool {
    let target = ("  " + $head + ":")
    $body | lines | any {|l| ($l | str trim --right) == $target }
}

def line-is-branch-entry [body: string, branch: string]: nothing -> bool {
    $body | lines | any {|l|
        let t = ($l | str trim)
        $t == ("- " + $branch) or $t == ('- "' + $branch + '"')
    }
}

# Check the Check workflow.
def run-check-yml [body: string]: nothing -> list<string> {
    mut failures = []
    let t = (extract-trigger-branches $body)

    # push: main only; a PR into develop compiles nothing, so nothing in this
    # file may fire on a push to develop.
    if "main" not-in $t.push_branches {
        $failures = ($failures | append "check.yml: push.branches must include main \(SPEC-10.49.3\)")
    }
    if "develop" in $t.push_branches {
        $failures = ($failures | append "check.yml: push.branches must NOT include develop; no workflow triggers on a push to develop \(SPEC-10.49.3\)")
    }
    for branch in [develop main] {
        if $branch not-in $t.pr_branches {
            $failures = ($failures | append $"check.yml: pull_request.branches must include `($branch)` \(SPEC-10.49.4\)")
        }
    }
    if not (line-starts-with-head $body "push") {
        $failures = ($failures | append "check.yml: `on.push` is missing \(SPEC-10.49.3\)")
    }
    if not (line-starts-with-head $body "pull_request") {
        $failures = ($failures | append "check.yml: `on.pull_request` is missing \(SPEC-10.49.4\)")
    }

    # SPEC-10.49.1 (retired): a PR into develop compiles nothing, so no
    # lint-only `check:` job may exist at all.
    if (line-starts-with-head $body "check") {
        $failures = ($failures | append "check.yml: a lint-only `check:` job must not exist; a pull request into develop compiles nothing \(SPEC-10.49.1\)")
    }
    if not (line-starts-with-head $body "check-full") {
        $failures = ($failures | append "check.yml: PR-into-main job `check-full:` is missing \(SPEC-10.49.2\)")
    }
    if not (line-starts-with-head $body "dependency-scan") {
        $failures = ($failures | append "check.yml: PR-only job `dependency-scan:` is missing \(SPEC-10.49.6\)")
    }

    if not ($body | str contains "github.event_name == 'pull_request'") {
        $failures = ($failures | append "check.yml: no `github.event_name == 'pull_request'` guard found \(SPEC-10.49.2 / SPEC-10.49.6\)")
    }

    # final shape: check-full runs on a pull_request that targets main;
    # dependency-scan runs on every pull_request event. The exact byte sequences
    # are the contract; a rewording fails here and the author must update the
    # guard.
    let main_base_guard = "github.base_ref == 'main'"
    if not ($body | str contains $main_base_guard) {
        $failures = ($failures | append "check.yml: `check-full` must gate on `github.base_ref == 'main'` so a PR into develop skips it \(SPEC-10.49.2\)")
    }
    if ($body | str contains "github.event_name == 'push' && github.ref == 'refs/heads/develop'") {
        $failures = ($failures | append "check.yml: stale `github.event_name == 'push' && github.ref == 'refs/heads/develop'` guard present; no job in this file runs on a push to develop \(SPEC-10.49.2 / SPEC-10.49.6\)")
    }

    if not ($body | str contains "cancel-in-progress: ${{ github.event_name == 'pull_request' }}") {
        $failures = ($failures | append "check.yml: concurrency must cancel-in-progress only on pull_request \(SPEC-10.49.5\)")
    }

    $failures
}

# Check build-oci-image.yml.
def run-image-build-yml [body: string]: nothing -> list<string> {
    mut failures = []

    # (inverted): main must be in push.branches; develop must NOT be.
    if not (line-is-branch-entry $body "main") {
        $failures = ($failures | append $"build-oci-image.yml: push.branches must include main \(SPEC-10.49.7\)")
    }
    if (line-is-branch-entry $body "develop") {
        $failures = ($failures | append $"build-oci-image.yml: push.branches must NOT include develop; develop is not a publishing ref \(SPEC-10.49.7, an earlier change\)")
    }
    for marker in [
        '$ref_name == "main"'
        '"latest"'
    ] {
        if not ($body | str contains $marker) {
            $failures = ($failures | append $"build-oci-image.yml: mode resolver must carry marker `($marker)` \(SPEC-10.49.7\)")
        }
    }

    $failures
}

# Parse the `on:` map into { push_branches: [...], pr_branches: [...] }. A
# branch sits under `on.push.branches` or `on.pull_request.branches`; the
# function walks lines rather than the YAML tree because the file carries
# embedded nu code and comments the YAML parser may discard.
def extract-trigger-branches [body: string]: nothing -> record {
    mut push_branches = []
    mut pr_branches = []
    mut section = ""  # "", "push", "pull_request"
    mut under_branches = false
    for l in ($body | lines) {
        let raw = $l
        let trimmed = ($l | str trim)
        let indent = (($raw | str length) - ($raw | str trim --left | str length))
        if $indent == 2 {
            if $trimmed == "push:" {
                $section = "push"
                $under_branches = false
                continue
            } else if $trimmed == "pull_request:" {
                $section = "pull_request"
                $under_branches = false
                continue
            } else if ($trimmed | str ends-with ":") {
                $section = ""
                $under_branches = false
                continue
            }
        }
        if $indent == 0 and ($trimmed | str ends-with ":") {
            # Left the `on:` map entirely.
            $section = ""
            $under_branches = false
            continue
        }
        if $section == "" { continue }
        if $indent == 4 and $trimmed == "branches:" {
            $under_branches = true
            continue
        }
        if $indent == 4 and ($trimmed | str ends-with ":") {
            $under_branches = false
            continue
        }
        if $under_branches and ($indent >= 6) and ($trimmed | str starts-with "- ") {
            let val = ($trimmed | str substring 2.. | str trim | str trim --char '"')
            if $section == "push" {
                $push_branches = ($push_branches | append $val)
            } else {
                $pr_branches = ($pr_branches | append $val)
            }
        }
    }
    { push_branches: $push_branches, pr_branches: $pr_branches }
}

# main-only push, develop + main pr (e2e.yml).
def run-main-push-both-pr-yml [name: string, body: string, spec_id: string]: nothing -> list<string> {
    mut failures = []
    let t = (extract-trigger-branches $body)
    if "main" not-in $t.push_branches {
        $failures = ($failures | append $"($name): push.branches must include main \(($spec_id)\)")
    }
    if "develop" in $t.push_branches {
        $failures = ($failures | append $"($name): push.branches must NOT include develop; no workflow triggers on a push to develop \(($spec_id)\)")
    }
    for branch in [develop main] {
        if $branch not-in $t.pr_branches {
            $failures = ($failures | append $"($name): pull_request.branches must include `($branch)` \(($spec_id)\)")
        }
    }
    $failures
}

# integration.yml under the final shape: no push trigger at all, pull_request
# on develop + main, heavy jobs gated per-job with `github.base_ref == 'main'`.
def run-integration-yml [name: string, body: string]: nothing -> list<string> {
    mut failures = []
    let t = (extract-trigger-branches $body)
    if ($t.push_branches | is-not-empty) {
        $failures = ($failures | append $"($name): push trigger must be absent; the heavy legs gate on PR into main instead \(SPEC-10.49.8\)")
    }
    for branch in [develop main] {
        if $branch not-in $t.pr_branches {
            $failures = ($failures | append $"($name): pull_request.branches must include `($branch)` \(SPEC-10.49.8\)")
        }
    }
    # The heavy legs (build, test, summary) must gate on `github.base_ref ==
    # 'main'`. Three jobs, three gates; count occurrences so a dropped gate
    # on one job surfaces here.
    let base_ref_count = ($body | split row "github.base_ref == 'main'" | length) - 1
    if $base_ref_count < 3 {
        $failures = ($failures | append $"($name): expected at least 3 `github.base_ref == 'main'` guards (build, test, summary), found ($base_ref_count) \(SPEC-10.49.8\)")
    }
    $failures
}

# main-only push (cache-warm.yml, publish-docs.yml, post-merge-guards.yml).
def run-main-only-push-yml [name: string, body: string, spec_id: string]: nothing -> list<string> {
    mut failures = []
    let t = (extract-trigger-branches $body)
    if "main" not-in $t.push_branches {
        $failures = ($failures | append $"($name): push.branches must include main \(($spec_id)\)")
    }
    if "develop" in $t.push_branches {
        $failures = ($failures | append $"($name): push.branches must NOT include develop; post-merge guards run on main only \(($spec_id), an earlier change\)")
    }
    $failures
}

# Check oci-build/get-tags.nu recognises develop by name in the mode resolver
# (an earlier change trimmed main off the publishing surface; BRANCH_ALLOW_LIST governs
# secondary staging branches only).
def run-get-tags [body: string]: nothing -> list<string> {
    mut failures = []
    if not ($body | str contains "develop") {
        $failures = ($failures | append "oci-build/get-tags.nu: the long-lived branch name `develop` must appear in the mode resolver or its documentation \(SPEC-10.49.7a\)")
    }
    $failures
}

def run []: nothing -> int {
    let targets = [
        { name: "check.yml",             path: (workflow-path "check.yml"),             kind: "check" }
        { name: "build-oci-image.yml",   path: (workflow-path "build-oci-image.yml"),   kind: "image" }
        { name: "integration.yml",       path: (workflow-path "integration.yml"),       kind: "integration" }
        { name: "cache-warm.yml",        path: (workflow-path "cache-warm.yml"),        kind: "cache-warm" }
        { name: "e2e.yml",               path: (workflow-path "e2e.yml"),               kind: "e2e" }
        { name: "publish-docs.yml",      path: (workflow-path "publish-docs.yml"),      kind: "publish-docs" }
        { name: "post-merge-guards.yml", path: (workflow-path "post-merge-guards.yml"), kind: "post-merge" }
        { name: "oci-build/get-tags.nu", path: "oci-build/get-tags.nu",                 kind: "get-tags" }
    ]

    mut failures = []

    for t in $targets {
        if not ($t.path | path exists) {
            print --stderr $"FAIL: ($t.path): expected file is missing"
            return 2
        }
        let body = (open --raw $t.path | decode utf8)
        let new = if $t.kind == "check" {
            run-check-yml $body
        } else if $t.kind == "image" {
            run-image-build-yml $body
        } else if $t.kind == "integration" {
            run-integration-yml $t.name $body
        } else if $t.kind == "cache-warm" {
            run-main-only-push-yml $t.name $body "SPEC-10.49.9"
        } else if $t.kind == "e2e" {
            run-main-push-both-pr-yml $t.name $body "SPEC-10.49.10"
        } else if $t.kind == "publish-docs" {
            run-main-only-push-yml $t.name $body "SPEC-10.49.11"
        } else if $t.kind == "post-merge" {
            run-main-only-push-yml $t.name $body "SPEC-10.49.12"
        } else {
            run-get-tags $body
        }
        $failures = ($failures | append $new)
    }

    if ($failures | is-not-empty) {
        for f in $failures {
            print --stderr $"FAIL: ($f)"
        }
        print --stderr $"check-develop-model: ($failures | length) failure\(s)"
        return 1
    }

    print $"check-develop-model: develop branch model shape is intact across ($targets | length) files"
    return 0
}

def self-test []: nothing -> int {
    let tmp = (mktemp --tmpdir --directory)
    let dir = ([$tmp ".forgejo" "workflows"] | path join)
    mkdir $dir
    mkdir ([$tmp "oci-build"] | path join)

    # Negative fixtures: deliberately broken content so the real gate must fail.
    "on:\n  pull_request:\n    branches: [main]\njobs:\n  cargo:\n    runs-on: whatever\n" | save --force ([$dir "check.yml"] | path join)
    for name in [build-oci-image.yml integration.yml cache-warm.yml e2e.yml publish-docs.yml post-merge-guards.yml] {
        "---\n" | save --force ([$dir $name] | path join)
    }
    "# empty\n" | save --force ([$tmp "oci-build" "get-tags.nu"] | path join)

    cd $tmp
    let result = (^nu ([$env.FILE_PWD "check-develop-model.nu"] | path join) | complete)
    cd -

    rm --recursive $tmp

    if $result.exit_code == 1 {
        print "check-develop-model: self-test passed (negative fixture fails as expected)"
        return 0
    }
    print --stderr $"FAIL: self-test produced exit code ($result.exit_code); the guard must fail a broken fixture"
    return 2
}

def main [--self-test] {
    let code = if $self_test { self-test } else { run }
    exit $code
}

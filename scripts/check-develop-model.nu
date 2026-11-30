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

    for branch in [develop main] {
        if not (line-is-branch-entry $body $branch) {
            $failures = ($failures | append $"check.yml: `($branch)` missing from a trigger branches list \(SPEC-10.49.3 / SPEC-10.49.4\)")
        }
    }
    if not (line-starts-with-head $body "push") {
        $failures = ($failures | append "check.yml: `on.push` is missing \(SPEC-10.49.3\)")
    }
    if not (line-starts-with-head $body "pull_request") {
        $failures = ($failures | append "check.yml: `on.pull_request` is missing \(SPEC-10.49.4\)")
    }

    if not ($body | str contains "github.event_name == 'pull_request'") {
        $failures = ($failures | append "check.yml: no `github.event_name == 'pull_request'` guard found \(SPEC-10.49.1\)")
    }
    if not ($body | str contains "github.event_name == 'push'") {
        $failures = ($failures | append "check.yml: no `github.event_name == 'push'` guard found \(SPEC-10.49.2\)")
    }
    if not (line-starts-with-head $body "check") {
        $failures = ($failures | append "check.yml: PR-minimal job `check:` is missing \(SPEC-10.49.1\)")
    }
    if not (line-starts-with-head $body "check-full") {
        $failures = ($failures | append "check.yml: push-only job `check-full:` is missing \(SPEC-10.49.2\)")
    }
    if not (line-starts-with-head $body "dependency-scan") {
        $failures = ($failures | append "check.yml: push-only job `dependency-scan:` is missing \(SPEC-10.49.6\)")
    }

    if not ($body | str contains "cancel-in-progress: ${{ github.event_name == 'pull_request' }}") {
        $failures = ($failures | append "check.yml: concurrency must cancel-in-progress only on pull_request \(SPEC-10.49.5\)")
    }

    $failures
}

# Check build-oci-image.yml.
def run-image-build-yml [body: string]: nothing -> list<string> {
    mut failures = []

    for branch in [develop main] {
        if not (line-is-branch-entry $body $branch) {
            $failures = ($failures | append $"build-oci-image.yml: push.branches must include ($branch) \(SPEC-10.49.7\)")
        }
    }
    for marker in [
        '$ref_name == "develop"'
        '"latest"'
        '$ref_name == "main"'
        '"dry-run"'
    ] {
        if not ($body | str contains $marker) {
            $failures = ($failures | append $"build-oci-image.yml: mode resolver must carry marker `($marker)` \(SPEC-10.49.7\)")
        }
    }

    $failures
}

# Check a trigger-list workflow (just verify develop + main are in triggers).
def run-trigger-yml [name: string, body: string, spec_id: string, kinds: list<string>]: nothing -> list<string> {
    mut failures = []
    for branch in [develop main] {
        if not (line-is-branch-entry $body $branch) {
            $failures = ($failures | append $"($name): `($branch)` missing from a trigger branches list \(($spec_id)\)")
        }
    }
    for kind in $kinds {
        if not (line-starts-with-head $body $kind) {
            $failures = ($failures | append $"($name): `on.($kind)` is missing \(($spec_id)\)")
        }
    }
    $failures
}

# Check oci-build/get-tags.nu recognises develop and main by name in the mode
# resolver. BRANCH_ALLOW_LIST governs only secondary staging branches, so this
# guard looks for a direct mention of the two long-lived branch names.
def run-get-tags [body: string]: nothing -> list<string> {
    mut failures = []
    for branch in [develop main] {
        if not ($body | str contains $branch) {
            $failures = ($failures | append $"oci-build/get-tags.nu: the long-lived branch name `($branch)` must appear in the mode resolver or its documentation \(SPEC-10.49.7a\)")
        }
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
            run-trigger-yml $t.name $body "SPEC-10.49.8" ["push" "pull_request"]
        } else if $t.kind == "cache-warm" {
            run-trigger-yml $t.name $body "SPEC-10.49.9" ["push"]
        } else if $t.kind == "e2e" {
            run-trigger-yml $t.name $body "SPEC-10.49.10" ["push" "pull_request"]
        } else if $t.kind == "publish-docs" {
            run-trigger-yml $t.name $body "SPEC-10.49.11" ["push"]
        } else if $t.kind == "post-merge" {
            run-trigger-yml $t.name $body "SPEC-10.49.12" ["push"]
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

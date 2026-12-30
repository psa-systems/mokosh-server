#!/usr/bin/env nu

# docs/dev-docs/README.md is the directory's maintained Contents index: every
# *.md file next to it must have a row, so a reader coming in through the
# `first thing to read` sentence finds the doc they are looking for by name
# rather than by `ls`. The convention was asserted in prose and recurred twice
# before this guard existed.
#
# The check: every `docs/dev-docs/*.md` (except README.md) must appear in
# docs/dev-docs/README.md as a `](<basename>)` Markdown link target, which is
# the shape the Contents table uses for each row's first column.

# SPEC-10.60

def main [] {
    let readme = "docs/dev-docs/README.md"
    if not ($readme | path exists) {
        print --stderr $"ERROR: ($readme) missing"
        exit 1
    }
    let readme_text = (open --raw $readme | decode utf-8)

    let docs = (
        ls docs/dev-docs/*.md
        | get name
        | each {|f| $f | path basename }
        | where {|b| $b != "README.md" }
    )

    let missing = (
        $docs
        | where {|b|
            let needle = ("](" + $b + ")")
            not ($readme_text | str contains $needle)
        }
    )

    if ($missing | is-empty) {
        print $"dev-docs index OK: ($docs | length) docs/dev-docs/*.md files all have a row in ($readme)"
    } else {
        print --stderr "ERROR: a docs/dev-docs/*.md file has no row in the README index."
        print --stderr "Add a row for it in the Contents table in docs/dev-docs/README.md."
        for b in $missing { print --stderr $"  docs/dev-docs/($b)" }
        exit 1
    }
}

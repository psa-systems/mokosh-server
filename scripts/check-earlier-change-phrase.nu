#!/usr/bin/env nu

# Guard against the scrub-placeholder text reappearing in a tracked file:
# the three words an, earlier, then change, joined by single spaces, in
# either case. `951a7436` replaced every bare `PMS-NNNN`/`MAPPS-NNNN`
# reference with that text; PSTD-1.2.5 forbids restoring the id, so the only
# legal fix is a reword, and this check is what stops the placeholder itself
# coming back once a file has been reworded. Built from its three words at
# runtime (never spelled out literally here) so this file does not trip its
# own scan.
#
# Scanned set: `git ls-files --cached --exclude-standard`, minus
# `migrations/**` (an applied migration is immutable, so a stray hit there is
# never fixed by editing it) and minus `docs/specification.md` (a
# specification document; its own remaining hits are a person's call on the
# `specification` branch, not this check's).
#
# File handling mirrors check-tracker-refs.nu: a file with a NUL byte is
# binary, counted and skipped; a file that is not valid UTF-8 is counted and
# named on stderr, never scanned; a tracked path missing from the working
# tree, or that is a directory on disk (a submodule gitlink), is counted and
# skipped.
#
# Exits 0 with a summary line when no hit is left, 1 naming every hit, 2 for
# an environment fault.
def main [] {
    let phrase = (["an" "earlier" "change"] | str join " ")

    if (which git | is-empty) {
        print --stderr "FAIL: git is not on PATH, so the tracked files cannot be listed"
        exit 2
    }
    let listed = (^git ls-files --cached --exclude-standard | complete)
    if $listed.exit_code != 0 {
        print --stderr $"FAIL: git ls-files exited ($listed.exit_code): ($listed.stderr | str trim)"
        exit 2
    }
    let tracked = ($listed.stdout | lines | where {|l| ($l | str trim) != "" })

    let scanned = ($tracked | where {|f|
        not ($f | str starts-with "migrations/") and $f != "docs/specification.md"
    })

    mut hits = []
    mut binary_count = 0
    mut missing_count = 0
    mut submodule_count = 0
    mut undecodable_count = 0
    mut checked_count = 0

    for file in $scanned {
        if not ($file | path exists) {
            $missing_count += 1
            continue
        }

        if ($file | path type) == "dir" {
            $submodule_count += 1
            continue
        }

        let bytes = (open --raw $file | into binary)
        if ($bytes | bytes index-of 0x[00]) != -1 {
            $binary_count += 1
            continue
        }

        let text = ($bytes | decode utf8)
        if ($text | into binary) != $bytes {
            $undecodable_count += 1
            print --stderr $"WARN: ($file): not valid UTF-8 text, not scanned"
            continue
        }

        $checked_count += 1

        for pair in ($text | lines | enumerate) {
            let line = $pair.item
            if ($line | str downcase | str contains $phrase) {
                $hits = ($hits | append $"($file):($pair.index + 1): contains the scrub-placeholder text")
            }
        }
    }

    if ($hits | is-not-empty) {
        for hit in $hits {
            print --stderr $hit
        }
        print --stderr $"FAIL: ($hits | length) occurrence\(s) of the scrub-placeholder text found; reword the sentence instead of reintroducing it"
        exit 1
    }

    print $"check-earlier-change-phrase: ($checked_count) files checked, ($binary_count) binary skipped, ($missing_count) missing, ($submodule_count) submodules skipped, ($undecodable_count) undecodable, no hits"
}

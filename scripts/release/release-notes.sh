#!/usr/bin/env bash
# The notes of a release draft, written from the build-environment
# records of its release run (ADR-0053 §2, ADR-0098). It prints them on
# standard output.
#
# Usage: release-notes.sh <dir>
#
# <dir> holds the run's build-env-<target>.txt records. Each record goes
# into a code fence, so it must stay inside one. The script refuses a
# record that is empty, does not end with a newline, or holds a backtick
# or a byte other than printable ASCII (AIR-029).
#
# release.yml's publish job writes the same text and applies the same
# rule inline, since it runs no project code. scripts/verify-release.sh
# requires the draft's notes to be this script's output, byte for byte,
# so a change to one text without the other fails the next rehearsal.
set -euo pipefail
export LC_ALL=C

fail() { echo "RELEASE NOTES FAIL: $1" >&2; exit 1; }
[ "$#" -eq 1 ] || { echo "usage: $0 <dir>" >&2; exit 2; }
shopt -s nullglob
records=("$1"/build-env-*.txt)
[ "${#records[@]}" -gt 0 ] || fail "no build-env-*.txt record in $1"
for f in "${records[@]}"; do
    if [ ! -s "$f" ] || [ -n "$(tail -c1 "$f")" ] || grep -q '[^ -~]' "$f" || grep -qF '`' "$f"; then
        fail "$f must be printable ASCII lines, each ending with a newline, with no backtick"
    fi
done

echo "Draft created by the release workflow. It is published only after the maintainer verifies it and signs \`SHA256SUMS\` (ADR-0054 §4)."
echo
echo "## Build environment"
echo
echo "The Linux tarballs are reproducible: \`scripts/rebuild-release.sh\` rebuilds them from the tag to the same bytes (RFC-0022). The macOS tarball is not. These are the hosted images and the toolchain that built each binary."
for f in "${records[@]}"; do
    echo
    echo '```'
    cat "$f"
    echo '```'
done

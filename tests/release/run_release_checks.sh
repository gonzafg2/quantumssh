#!/usr/bin/env bash
# Drives the two checks scripts/verify-release.sh runs on a release run's
# records (ADR-0054 §4), on the records of the published v0.4.3 release
# under tests/release/fixtures/v0.4.3, then on copies changed one way
# each:
#   - scripts/release/check-gate-records.sh, step 5: each gate's record
#     is the SHA256SUMS line of the tarball its gate runs (AIR-027);
#   - scripts/release/release-notes.sh, step 7: the notes the draft must
#     hold, with each build-environment record kept inside its code
#     fence (ADR-0098, AIR-029).
#
# Usage, from the repository root: tests/release/run_release_checks.sh
set -euo pipefail

root="$(pwd)"
gates="$root/scripts/release/check-gate-records.sh"
notes="$root/scripts/release/release-notes.sh"
fixture="$root/tests/release/fixtures/v0.4.3"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

# expect <name> <want: "pass", or the failure message> <command>...
expect() {
    local name="$1" want="$2" out status=0
    shift 2
    out="$("$@" 2>&1)" || status=$?
    if [ "$want" = pass ]; then
        if [ "$status" -eq 0 ]; then pass "$name"; else bad "$name: exit $status, '$out'"; fi
    elif [ "$status" -ne 0 ] && grep -qF -- "$want" <<<"$out"; then
        pass "$name"
    else
        bad "$name: exit $status, '$out', want a failure naming '$want'"
    fi
}

copy() { # copy <name> <fixture subdir>: a fresh copy to change
    rm -rf "${work:?}/$1"
    cp -R "$fixture/$2" "$work/$1"
    echo "$work/$1"
}

line_of() { grep -F "quantumssh-0.4.3-$1.tar.gz" "$fixture/SHA256SUMS"; }

# Step 5: the gate records.
expect gates_v0_4_3_pass pass bash "$gates" "$fixture/gates" "$fixture/SHA256SUMS" 0.4.3
d="$(copy empty_record gates)"
: >"$d/gate-digests-systemd/gate-digests.txt"
expect empty_record_fails "gate-digests-systemd recorded" bash "$gates" "$d" "$fixture/SHA256SUMS" 0.4.3
# The union of the four records is unchanged: before AIR-027 this passed.
d="$(copy wrong_target gates)"
line_of aarch64-unknown-linux-musl >"$d/gate-digests-systemd/gate-digests.txt"
expect wrong_target_fails "gate-digests-systemd recorded" bash "$gates" "$d" "$fixture/SHA256SUMS" 0.4.3
d="$(copy two_lines gates)"
line_of aarch64-apple-darwin >>"$d/gate-digests-systemd/gate-digests.txt"
expect two_lines_fail "gate-digests-systemd recorded" bash "$gates" "$d" "$fixture/SHA256SUMS" 0.4.3
d="$(copy missing_gate gates)"
rm -r "$d/gate-digests-interop-macos"
expect missing_gate_fails "not exactly the four gates'" bash "$gates" "$d" "$fixture/SHA256SUMS" 0.4.3
d="$(copy extra_record gates)"
mkdir "$d/gate-digests-extra"
line_of aarch64-apple-darwin >"$d/gate-digests-extra/gate-digests.txt"
expect extra_record_fails "not exactly the four gates'" bash "$gates" "$d" "$fixture/SHA256SUMS" 0.4.3
d="$(copy nested_record gates)"
mkdir "$d/gate-digests-systemd/deeper"
mv "$d/gate-digests-systemd/gate-digests.txt" "$d/gate-digests-systemd/deeper/"
expect nested_record_fails "not exactly the four gates'" bash "$gates" "$d" "$fixture/SHA256SUMS" 0.4.3
expect other_version_fails "no single line" bash "$gates" "$fixture/gates" "$fixture/SHA256SUMS" 0.4.2

# Step 7: the notes. The script must reproduce v0.4.3's published notes.
if bash "$notes" "$fixture/build-env" | cmp -s - "$fixture/notes.md"; then
    pass notes_v0_4_3_reproduced
else
    bad "notes_v0_4_3_reproduced: the output differs from v0.4.3's notes"
fi
record=build-env-x86_64-unknown-linux-musl.txt
d="$(copy closing_fence build-env)"
printf '```\n# Download here\n' >>"$d/$record"
expect closing_fence_fails "no backtick" bash "$notes" "$d"
d="$(copy non_ascii build-env)"
printf 'host: x86_64\303\251\n' >>"$d/$record"
expect non_ascii_fails "printable ASCII" bash "$notes" "$d"
d="$(copy carriage_return build-env)"
printf 'host: x86_64\r\n' >>"$d/$record"
expect carriage_return_fails "printable ASCII" bash "$notes" "$d"
# Without its newline, a record's last line takes the closing fence, and
# the next record would render outside any fence.
d="$(copy no_final_newline build-env)"
printf 'LLVM version: 23.1.5' >>"$d/$record"
expect no_final_newline_fails "ending with a newline" bash "$notes" "$d"
d="$(copy empty build-env)"
: >"$d/$record"
expect empty_record_fails_notes "printable ASCII lines" bash "$notes" "$d"
mkdir "$work/none"
expect no_record_fails "no build-env-*.txt record" bash "$notes" "$work/none"

[ "$failures" -eq 0 ] || { echo "$failures release check case(s) failed" >&2; exit 1; }
echo "all release check cases passed"

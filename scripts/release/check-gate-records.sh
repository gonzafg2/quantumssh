#!/usr/bin/env bash
# The gates' digest records of a release run, against SHA256SUMS
# (ADR-0055 §4, ADR-0054 §4 step 5). Each gate runs the tarball of one
# target, so its record must be that tarball's line of SHA256SUMS, byte
# for byte. Matching the union of the records would let a record name
# another gate's tarball, or be empty, unnoticed (AIR-027).
#
# Usage: check-gate-records.sh <records dir> <SHA256SUMS> <version>
#
# <records dir> is what `gh run download -p 'gate-digests-*'` writes: one
# directory per gate artifact, each holding gate-digests.txt. It must hold
# exactly the four gates' records and nothing else.
set -euo pipefail

# Each gate's artifact and the target it runs. release.yml's attest job
# holds the same list, since it runs no project code (ADR-0053 §2).
GATES='gate-digests-interop-ubuntu-24.04 x86_64-unknown-linux-musl
gate-digests-interop-ubuntu-24.04-arm aarch64-unknown-linux-musl
gate-digests-interop-macos aarch64-apple-darwin
gate-digests-systemd x86_64-unknown-linux-musl'

fail() { echo "GATE RECORDS FAIL: $1" >&2; exit 1; }
[ "$#" -eq 3 ] || { echo "usage: $0 <records dir> <SHA256SUMS> <version>" >&2; exit 2; }
records="$1" sums="$2" version="$3"
[ -d "$records" ] || fail "$records: no such directory"
[ -f "$sums" ] || fail "$sums: no such file"

want="$(while read -r gate _; do
    printf '%s\n%s\n' "$gate" "$gate/gate-digests.txt"
done <<<"$GATES" | LC_ALL=C sort)"
have="$(cd "$records" && find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort)"
[ "$have" = "$want" ] || fail "the records are not exactly the four gates':
$(diff <(echo "$want") <(echo "$have") || true)"

while read -r gate target; do
    record="$records/$gate/gate-digests.txt"
    [ -f "$record" ] && [ ! -L "$record" ] || fail "$gate: its record is not a regular file"
    tarball="quantumssh-$version-$target.tar.gz"
    line="$(awk -v f="$tarball" '$2 == f' "$sums")"
    [ -n "$line" ] && [ "$(wc -l <<<"$line")" -eq 1 ] || fail "SHA256SUMS has no single line for $tarball"
    cmp -s "$record" <(printf '%s\n' "$line") \
        || fail "$gate recorded '$(cat "$record")', not SHA256SUMS's line for $tarball"
    echo "ok: $gate ran $tarball"
done <<<"$GATES"

#!/usr/bin/env bash
# Drives scripts/release/check-binary.sh (ADR-0053 §3) with the real
# tools of the runner it runs on: readelf and Docker on Linux, otool on
# macOS. The check must fail closed when its tool cannot read the file it
# is given, here a script that answers `--version` as the binary does,
# and it must still judge a real binary: the workspace's release build,
# which links glibc on Linux and only /usr/lib on macOS.
#
# Usage, from the repository root, after `cargo build --release`:
# tests/release/run_check_binary.sh
set -euo pipefail
root="$(pwd)"
check="$root/scripts/release/check-binary.sh"
built="$root/target/release/quantumssh"
[ -x "$built" ] || { echo "no release build at $built: run cargo build --release" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

# Not an executable file format: no tool can read its headers, though it
# runs and reports a version.
script="$work/quantumssh"
printf '#!/bin/sh\necho "quantumssh 9.9.9"\n' >"$script"
chmod 0755 "$script"

# expect <name> <binary> <target> <want: "pass", or the failure message>
expect() {
    local name="$1" binary="$2" target="$3" want="$4" out status=0
    out="$(bash "$check" "$binary" "$target" 2>&1)" || status=$?
    if [ "$want" = pass ]; then
        if [ "$status" -eq 0 ]; then pass "$name"; else bad "$name: exit $status, '$out'"; fi
    elif [ "$status" -ne 0 ] && grep -qF -- "$want" <<<"$out"; then
        pass "$name"
    else
        bad "$name: exit $status, '$out', want a failure naming '$want'"
    fi
}

case "$(uname -s)" in
    Linux)
        # readelf fails on the script; before AIR-026 the check went on and
        # passed it, since it runs in Alpine.
        expect unreadable_elf_fails "$script" x86_64-unknown-linux-musl "readelf -d failed"
        expect glibc_build_fails "$built" x86_64-unknown-linux-musl "links shared libraries"
        ;;
    Darwin)
        # otool exits 0 on the script, listing no library.
        expect unreadable_mach_o_fails "$script" aarch64-apple-darwin "listed no library"
        expect release_build_passes "$built" aarch64-apple-darwin pass
        ;;
    *) echo "no check-binary cases for $(uname -s)" >&2; exit 1 ;;
esac

[ "$failures" -eq 0 ] || { echo "$failures check-binary case(s) failed" >&2; exit 1; }
echo "all check-binary cases passed"

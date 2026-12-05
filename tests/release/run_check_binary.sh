#!/usr/bin/env bash
# Drives scripts/release/check-binary.sh (ADR-0053 §3) with stand-ins for
# readelf, otool and docker on PATH, so that each tool's failure can be
# staged: the check must fail closed when a tool fails, or when otool
# reads no library. The binary is a script that prints a version.
#
# Usage, from the repository root: tests/release/run_check_binary.sh
set -euo pipefail
root="$(pwd)"
check="$root/scripts/release/check-binary.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
pass() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; failures=$((failures + 1)); }

mkdir "$work/bin" "$work/dist"
bin="$work/dist/quantumssh"
printf '#!/bin/sh\necho "quantumssh 9.9.9"\n' >"$bin"
chmod 0755 "$bin"

# Each stand-in acts as its FAKE_* variable says.
cat >"$work/bin/readelf" <<'EOF'
#!/usr/bin/env bash
case "$1:${FAKE_READELF:-static}" in
    -d:fail-d | -l:fail-l) echo "readelf: Error: not an ELF file" >&2; exit 1 ;;
    -d:dynamic) echo " 0x0000000000000001 (NEEDED) Shared library: [libc.so]" ;;
    -d:*) echo "There is no dynamic section in this file." ;;
    -l:*) echo "Elf file type is EXEC (Executable file)" ;;
esac
EOF
cat >"$work/bin/otool" <<'EOF'
#!/usr/bin/env bash
case "${FAKE_OTOOL:-system}" in
    fail) echo "otool: error" >&2; exit 1 ;;
    not-an-object) echo "$2: is not an object file" ;;
    outside) printf '%s:\n\t/opt/lib/libx.dylib (compatibility version 1.0.0)\n' "$2" ;;
    *) printf '%s:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n' "$2" ;;
esac
EOF
# docker run --rm --network none -v <dir>:/check:ro <image> /check/<name> --version
cat >"$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
dir=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -v) dir="${2%%:*}"; shift 2 ;;
        --network) shift 2 ;;
        alpine@*) shift; break ;;
        *) shift ;;
    esac
done
exe="$1"
shift
exec "$dir/${exe#/check/}" "$@"
EOF
chmod 0755 "$work/bin/readelf" "$work/bin/otool" "$work/bin/docker"

# expect <name> <target> <want: a version, or the failure message> [VAR=value]
expect() {
    local name="$1" target="$2" want="$3" out status
    shift 3
    status=0
    out="$(env PATH="$work/bin:$PATH" "$@" bash "$check" "$bin" "$target" 2>&1)" || status=$?
    if [ "$want" = 9.9.9 ]; then
        if [ "$status" -eq 0 ] && [ "$out" = 9.9.9 ]; then pass "$name"; else bad "$name: exit $status, '$out'"; fi
    elif [ "$status" -ne 0 ] && grep -qF -- "$want" <<<"$out"; then
        pass "$name"
    else
        bad "$name: exit $status, '$out', want a failure naming '$want'"
    fi
}

linux=x86_64-unknown-linux-musl
mac=aarch64-apple-darwin
expect static_linux_passes "$linux" 9.9.9
expect readelf_d_failure_fails "$linux" "readelf -d failed" FAKE_READELF=fail-d
expect readelf_l_failure_fails "$linux" "readelf -l failed" FAKE_READELF=fail-l
expect needed_library_fails "$linux" "links shared libraries" FAKE_READELF=dynamic
expect system_libraries_pass "$mac" 9.9.9
expect otool_failure_fails "$mac" "otool -L failed" FAKE_OTOOL=fail
expect no_library_listed_fails "$mac" "listed no library" FAKE_OTOOL=not-an-object
expect outside_library_fails "$mac" "outside /usr/lib" FAKE_OTOOL=outside

[ "$failures" -eq 0 ] || { echo "$failures check-binary case(s) failed" >&2; exit 1; }
echo "all check-binary cases passed"

#!/usr/bin/env bash
# Assembles a release tarball (RFC-0017 §3). quantumssh-<version>-<target>.tar.gz
# holds one directory of the same name with:
#   - the quantumssh binary;
#   - LICENSE, README.md and CHANGELOG.md;
#   - contrib/systemd/quantumssh.service, and the account-mode unit
#     contrib/systemd/quantumssh-account-mode.service (ADR-0073);
#   - config.toml, the example of docs/deployment.md §4 with its
#     /etc/quantumssh paths.
#
# Usage, from the repository root: package.sh <binary> <version> <target> <out-dir>
# It prints the tarball's path.
set -euo pipefail

[ "$#" -eq 4 ] || { echo "usage: $0 <binary> <version> <target> <out-dir>" >&2; exit 2; }
bin="$1" version="$2" target="$3" out="$4"
name="quantumssh-$version-$target"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
root="$stage/$name"
install -d "$root/contrib/systemd"
install -m 0755 "$bin" "$root/quantumssh"
install -m 0644 LICENSE README.md CHANGELOG.md "$root/"
install -m 0644 contrib/systemd/quantumssh.service \
    contrib/systemd/quantumssh-account-mode.service "$root/contrib/systemd/"

# The first TOML block of deployment.md §4 is the example configuration.
awk '/^## 4\./ { s = 1 } s && /^```toml$/ { c = 1; next } c && /^```$/ { exit } c' \
    docs/deployment.md > "$root/config.toml"
[ -s "$root/config.toml" ] || { echo "package: no TOML block in docs/deployment.md §4" >&2; exit 1; }
chmod 0644 "$root/config.toml"

mkdir -p "$out"
case "$target" in
    *-linux-*)
        # Reproducible (RFC-0022 §2): GNU tar, members sorted by name with
        # mtime SOURCE_DATE_EPOCH, owner and group 0, fixed modes, no PAX
        # times, and gzip without a name or a time.
        [[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]] \
            || { echo "package: $target needs SOURCE_DATE_EPOCH" >&2; exit 1; }
        LC_ALL=C tar -C "$stage" --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
            --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' --format=gnu \
            -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"
        ;;
    *)
        # COPYFILE_DISABLE: macOS tar would otherwise add AppleDouble (._*) entries.
        COPYFILE_DISABLE=1 tar -C "$stage" -czf "$out/$name.tar.gz" "$name"
        ;;
esac
echo "$out/$name.tar.gz"

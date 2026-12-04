#!/usr/bin/env bash
# Installs rustup with rustup-init at the version and SHA-256 that
# scripts/rebuild-release.sh pins (ADR-0079), so every container that
# installs rustup runs the same checked installer. It runs inside the
# Linux containers of scripts/fuzz-confined.sh (build) and
# scripts/capture-openssh-kex-vector.sh, which need curl and sha256sum.
# Its arguments go to rustup-init. Everything it prints goes to stderr,
# so it never adds to a caller's stdout.
#
# Usage: bash scripts/install-rustup.sh <rustup-init arguments>
set -euo pipefail
exec 1>&2

pins="$(dirname "$0")/rebuild-release.sh"
pin() { sed -n "s/^$1=\([0-9a-f.]*\)\$/\1/p" "$pins"; }
arch="$(uname -m)"
case "$arch" in
    x86_64) sum="$(pin RUSTUP_SHA256_X86_64)" ;;
    aarch64) sum="$(pin RUSTUP_SHA256_AARCH64)" ;;
    *) echo "install-rustup: no pinned rustup-init for $arch" >&2; exit 1 ;;
esac
version="$(pin RUSTUP_VERSION)"
{ [ -n "$version" ] && [ -n "$sum" ]; } || { echo "install-rustup: a pin is missing from $pins" >&2; exit 1; }

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
# Saved as rustup-init: it picks its mode from its file name (ADR-0079).
curl --proto =https --tlsv1.2 -fsS -o "$dir/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/$version/$arch-unknown-linux-gnu/rustup-init"
echo "$sum  $dir/rustup-init" | sha256sum -c -
chmod +x "$dir/rustup-init"
"$dir/rustup-init" "$@"

#!/usr/bin/env bash
# Builds one Linux release tarball reproducibly (RFC-0022 §2, ADR-0078).
# The release workflow, scripts/rebuild-release.sh and CI's reproducible
# check run it unchanged.
#
#   git archive <commit> | SOURCE_DATE_EPOCH=<commit time> \
#       bash scripts/release/build.sh <target> <out-dir>
#
# stdin is the commit's tree, as `git archive` writes it. The script:
#   1. checks that it runs on Linux on the target's architecture, with
#      GNU tar;
#   2. extracts the tree into a new directory, fails if it or any parent
#      holds a Cargo configuration, and gives Cargo and rustup empty homes;
#   3. installs the toolchain rust-toolchain.toml names, and the target;
#   4. builds with an emptied environment: the source, CARGO_HOME and
#      RUSTUP_HOME remapped to fixed prefixes, linked by the toolchain's
#      rust-lld;
#   5. packages the tarball with package.sh and prints its SHA256SUMS
#      line on stdout. Everything else goes to stderr.
set -euo pipefail

fail() { echo "BUILD FAIL: $1" >&2; exit 1; }
[ "$#" -eq 2 ] || { echo "usage: git archive <commit> | SOURCE_DATE_EPOCH=<time> $0 <target> <out-dir>" >&2; exit 2; }
target="$1"
mkdir -p "$2"
out="$(cd "$2" && pwd)"
[[ "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]] || fail "SOURCE_DATE_EPOCH must be the commit's committer time"

case "$target" in
    x86_64-unknown-linux-musl) arch=x86_64 ;;
    aarch64-unknown-linux-musl) arch=aarch64 ;;
    *) fail "no reproducible build for $target" ;;
esac
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = "$arch" ] \
    || fail "$target builds on Linux $arch, not on $(uname -s) $(uname -m)"
tar --version | head -1 | grep -q 'GNU tar' || fail "GNU tar is required"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
src="$work/src" cargo_home="$work/cargo" rustup_home="$work/rustup"
mkdir "$src" "$cargo_home" "$rustup_home"
tar -x -C "$src"

# Cargo reads a config file in the directory it runs in and in every
# parent (Cargo Book, "Configuration"); none may exist, the tree's own
# included.
d="$src"
while :; do
    for f in "$d/.cargo/config" "$d/.cargo/config.toml"; do
        [ ! -e "$f" ] || fail "$f would apply to the build"
    done
    [ "$d" != / ] || break
    d="$(dirname "$d")"
done

cd "$src"
# An empty RUSTUP_HOME, so no override or default of the machine picks
# the toolchain. rustup runs with the CARGO_HOME it is installed in;
# Cargo gets the empty one, so no config.toml or credentials apply.
rustup_env() { env -i PATH="$PATH" HOME="$HOME" RUSTUP_HOME="$rustup_home" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" "$@"; }
cargo_env() { env -i PATH="$PATH" HOME="$HOME" RUSTUP_HOME="$rustup_home" CARGO_HOME="$cargo_home" "$@"; }
rustup_env rustup toolchain install >&2
rustup_env rustup target add "$target" >&2
linker="CARGO_TARGET_$(tr 'a-z-' 'A-Z_' <<<"$target")_LINKER"
cargo_env "$linker=rust-lld" \
    RUSTFLAGS="--remap-path-prefix=$src=/quantumssh --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup" \
    cargo build --release --locked -p quantumssh --target "$target" >&2

version="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' crates/quantumssh/Cargo.toml | head -1)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "no version in crates/quantumssh/Cargo.toml"
tarball="$(bash scripts/release/package.sh "target/$target/release/quantumssh" "$version" "$target" "$out")"
(cd "$out" && sha256sum -- "$(basename "$tarball")")

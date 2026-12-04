#!/usr/bin/env bash
# Rebuilds a Linux release tarball in a container (RFC-0022 §3, ADR-0079):
#
#   scripts/rebuild-release.sh <vX.Y.Z | commit> <target> <out-dir> [<SHA256SUMS>]
#
# The commit's own scripts/release/build.sh runs in a Linux container of
# the target's platform, natively or under emulation. The source goes in
# as `git archive` on stdin, no host directory is mounted, and the
# tarball is copied out once the container exits. It prints the tarball's
# SHA256SUMS line. Given a SHA256SUMS file, it fails unless that line is
# in it.
#
# The image is the pinned one below unless QUANTUMSSH_REBUILD_IMAGE names
# another: any Debian-like image with bash, GNU tar, gzip, curl,
# ca-certificates and a C compiler (for build scripts) will do, since the
# image does not enter the bytes. The override is for third-party
# rebuilders: scripts/verify-release.sh refuses it (ADR-0080 §2).
#
# This script and its pins come from the checkout that runs it; the build
# script comes from the commit being rebuilt.
set -euo pipefail

# buildpack-deps:trixie, an OCI index covering linux/amd64 and
# linux/arm64 (checked 2026-12-02). A Docker Official Image, not built by
# this repository's workflows.
IMAGE=buildpack-deps@sha256:e7fa9e45c297f7b752fb6337df32cd744f354b3d7494195e151ece03fdb7e3e8
# rustup-init 1.29.3, by the SHA-256 static.rust-lang.org publishes for
# it (checked 2026-12-02). scripts/install-rustup.sh reads these three
# lines for the other containers that install rustup.
RUSTUP_VERSION=1.29.3
RUSTUP_SHA256_X86_64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
RUSTUP_SHA256_AARCH64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282

fail() { echo "REBUILD FAIL: $1" >&2; exit 1; }
{ [ "$#" -ge 3 ] && [ "$#" -le 4 ]; } || { echo "usage: $0 <vX.Y.Z | commit> <target> <out-dir> [<SHA256SUMS>]" >&2; exit 2; }
rev="$1" target="$2" out="$3" sums="${4:-}"
case "$target" in
    x86_64-unknown-linux-musl) platform=linux/amd64 host=x86_64-unknown-linux-gnu sum="$RUSTUP_SHA256_X86_64" ;;
    aarch64-unknown-linux-musl) platform=linux/arm64 host=aarch64-unknown-linux-gnu sum="$RUSTUP_SHA256_AARCH64" ;;
    *) fail "no reproducible build for $target" ;;
esac
command -v docker >/dev/null || fail "docker is not installed"
commit="$(git rev-parse --verify "$rev^{commit}")" || fail "$rev is not a commit"
git cat-file -e "$commit:scripts/release/build.sh" 2>/dev/null || fail "$rev has no scripts/release/build.sh"
sde="$(git log -1 --format=%ct "$commit")"
version="$(git show "$commit:crates/quantumssh/Cargo.toml" | sed -n 's/^version = "\([^"]*\)"$/\1/p' | head -1)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "no version in crates/quantumssh/Cargo.toml at $rev"
file="quantumssh-$version-$target.tar.gz"
if command -v sha256sum >/dev/null; then sha256() { sha256sum -- "$@"; }; else sha256() { shasum -a 256 -- "$@"; }; fi

image="${QUANTUMSSH_REBUILD_IMAGE:-$IMAGE}"
echo "rebuilding $target at $commit in $image" >&2

name="quantumssh-rebuild-$$-$RANDOM"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
# shellcheck disable=SC2016 # expanded inside the container
program='set -euo pipefail
cat > /tmp/source.tar
curl --proto =https --tlsv1.2 -fsS -o /tmp/rustup-init \
    "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$HOST/rustup-init"
echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c - >&2
chmod +x /tmp/rustup-init
/tmp/rustup-init -y --quiet --no-modify-path --profile minimal --default-toolchain none >&2
export PATH="$CARGO_HOME/bin:$PATH"
tar -xOf /tmp/source.tar scripts/release/build.sh > /tmp/build.sh
bash /tmp/build.sh "$TARGET" /out < /tmp/source.tar'
# stdout is the build script's SHA256SUMS line; everything else is stderr.
reported="$(git archive "$commit" | docker run -i --name "$name" --platform "$platform" \
    -e RUSTUP_HOME=/rustup -e CARGO_HOME=/cargo -e SOURCE_DATE_EPOCH="$sde" \
    -e TARGET="$target" -e HOST="$host" -e RUSTUP_VERSION="$RUSTUP_VERSION" -e RUSTUP_SHA256="$sum" \
    "$image" bash -c "$program")" || fail "the build failed in the container"
# Only the expected file comes out, and its digest is computed here: the
# container's own line is a cross-check, never what the result rests on.
mkdir -p "$out"
rm -f "$out/$file"
docker cp "$name:/out/$file" "$out/$file" >/dev/null || fail "the container wrote no $file"
{ [ -f "$out/$file" ] && [ ! -L "$out/$file" ]; } || fail "$out/$file is not a regular file"
line="$(cd "$out" && sha256 "$file")"
[ "$line" = "$reported" ] || fail "the container reported '$reported', the copied file is '$line'"
echo "$line"
if [ -n "$sums" ]; then
    grep -qxF -- "$line" "$sums" || fail "the rebuilt tarball is not in $sums"
fi

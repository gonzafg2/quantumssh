Draft created by the release workflow. It is published only after the maintainer verifies it and signs `SHA256SUMS` (ADR-0054 §4).

## Build environment

The Linux tarballs are reproducible: `scripts/rebuild-release.sh` rebuilds them from the tag to the same bytes (RFC-0022). The macOS tarball is not. These are the hosted images and the toolchain that built each binary.

```
target: aarch64-apple-darwin
ImageOS: macos26
ImageVersion: 20261130.0538.1
rustc 1.100.1 (20ddd0171 2026-11-25)
binary: rustc
commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
commit-date: 2026-11-25
host: aarch64-apple-darwin
release: 1.100.1
LLVM version: 23.1.5
```

```
target: aarch64-unknown-linux-musl
ImageOS: ubuntu24-arm64
ImageVersion: 20261129.199.1
rustc 1.100.1 (20ddd0171 2026-11-25)
binary: rustc
commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
commit-date: 2026-11-25
host: aarch64-unknown-linux-gnu
release: 1.100.1
LLVM version: 23.1.5
```

```
target: x86_64-unknown-linux-musl
ImageOS: ubuntu24
ImageVersion: 20261129.29.1
rustc 1.100.1 (20ddd0171 2026-11-25)
binary: rustc
commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
commit-date: 2026-11-25
host: x86_64-unknown-linux-gnu
release: 1.100.1
LLVM version: 23.1.5
```

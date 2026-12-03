# ADR 0079: Rebuild in a container of a pinned `buildpack-deps` image, with `rustup-init` pinned by checksum

- **Status:** Accepted
- **Date:** ACCEPTDATE (accepted with the implementing PR, [#PRNUM](https://github.com/gonzafg2/quantumssh/pull/PRNUM); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0022](../rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md) §3, "Rebuilds", and the third item of its §9 (Accepted 2026-12-02; [#331](https://github.com/gonzafg2/quantumssh/pull/331)).
  - Runs the build script of [ADR-0078](0078-build-the-linux-release-tarballs-with-one-script.md). The maintainer's rebuild ([ADR-0080](0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md)) and the pull-request check ([ADR-0081](0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md)) call it.
  - Does not use the gate image of [ADR-0059](0059-gate-image-published-to-ghcr.md) (RFC-0022, Alternative 5).
  - Keeps [ADR-0039](0039-rust-toolchain-pinned-to-exact-release.md): the image holds no Rust, and the toolchain comes from `rust-toolchain.toml`.
  - Implementation: `scripts/rebuild-release.sh` (new).

## Context

RFC-0022 §3 runs every rebuild, the maintainer's and anyone else's, in a
Linux container of the target's platform. The container fixes the host
platform, and keeps the rebuilder's own Cargo configuration and
environment out of the build. The RFC decided three things about its
image:
- the image does not enter the bytes;
- the tree pins a default image by digest, and the rebuilder may
  replace it;
- the default image is not built by this repository's workflows.

It left to this ADR the choice between "a Docker Official Image that
ships the pinned toolchain, or a base image where rustup installs it".

**What the image must hold,** for ADR-0078's script and the steps
before it:
- bash, GNU tar, gzip and coreutils;
- `curl` and CA certificates, to fetch `rustup-init`, and for rustup and
  Cargo to download over TLS;
- a C compiler and the C library's headers. Build scripts and
  proc-macros are compiled for the host and linked by `cc` (ADR-0078,
  Context).

**The image runs the build, so it is trusted to run it honestly.** It
does not enter the bytes, but a compromised image could print any
digest it likes. That is why RFC-0022 keeps it away from this
repository's workflows: the release workflow and the image that checks
it must not fall to one compromise.

**Facts that shape the choice** (checked 2026-12-02):

- **Docker Official Images are built outside this repository.** The
  docker-library FAQ ("How are images built?") lists the machines that
  build them:
  - `amd64`: Docker, Inc. and GitHub Actions;
  - `arm64v8`: Docker, Inc.
- **`rust:<version>`** names a Rust version in its tag. ADR-0039 names
  the version only in `rust-toolchain.toml`. After a toolchain bump,
  the image would carry a toolchain the build no longer uses, until the
  image is bumped too.
- **`buildpack-deps:trixie`** is the base of the `rust` image's trixie
  variant, without Rust. It holds gcc, `libc6-dev`, `curl`, `wget`, CA certificates, GNU
  tar and gzip. Compressed, it is 380 MB for amd64 and 370 MB for
  arm64. `rust:1.100.1-slim-trixie` is 329 MB and 289 MB, and
  `debian:trixie-slim` is 30 MB without a compiler.
- **rustup-init's checksum has two sources that agree.** For version
  1.29.3, `static.rust-lang.org` publishes
  `rustup/archive/1.29.3/<host>/rustup-init.sha256`. The Dockerfile of
  `rust-lang/docker-rust` pins the same values:
  - `b1c8cb14…6c55` for `x86_64-unknown-linux-gnu`;
  - `9f608c14…4282` for `aarch64-unknown-linux-gnu`.
- **rustup-init picks its mode from its file name.** Saved under
  another name, it runs as a proxy and fails ("unknown proxy name").
- **The pinned image holds what the build needs, and no Rust.** The
  digest of `buildpack-deps:trixie` checked on 2026-12-02 is Debian 13
  with:
  - gcc 14.2.0, `libc6-dev` 2.41 and bash 5.2;
  - GNU tar 1.35, gzip 1.13 and coreutils 9.7;
  - `curl` 8.14.1, `wget` and `ca-certificates`.

  `rustc`, `cargo` and `rustup` are absent.

**What a rebuild took** (2026-12-02; Mac mini M4 Pro in
high-performance mode, Docker Desktop on 2 CPUs; the image already
pulled; ADR-0078 has the digests):

| Target | Platform | Whole rebuild | Of which `cargo build` |
|---|---|---|---|
| `aarch64-unknown-linux-musl` | `linux/arm64`, native | 32 s, then 61 s | 24 s, then 24 s |
| `x86_64-unknown-linux-musl` | `linux/amd64`, emulated | 103 s, then 99 s | 88 s, then 86 s |

The second figure of each pair is ADR-0078's second run, after review.

The whole rebuild includes `rustup-init`, the toolchain, the target's
standard library and the crates, all downloaded in the container. Each
tarball was identical to the one the runner stand-in built (ADR-0078).

## Decision

We will rebuild with `scripts/rebuild-release.sh`. It runs the
commit's own `scripts/release/build.sh` (ADR-0078) in a container of
`buildpack-deps:trixie`, pinned by digest. `rustup-init` is pinned by
version and checksum. The build script then installs the toolchain the
commit's `rust-toolchain.toml` names.

### 1. Interface

```sh
scripts/rebuild-release.sh <vX.Y.Z | commit> <target> <out-dir> [<SHA256SUMS>]
```

- It runs from a checkout of this repository, with Docker.
- It prints the rebuilt tarball's `SHA256SUMS` line and writes the
  tarball to `<out-dir>`.
- Given a `SHA256SUMS` file, it fails unless that line is in it. A user
  passes the release's file, whose signature `scripts/verify-download.sh`
  checked.

### 2. The container

- **Platform.** `docker run --platform linux/amd64` for
  `x86_64-unknown-linux-musl`, and `linux/arm64` for
  `aarch64-unknown-linux-musl`. A machine of the other architecture runs
  it under emulation.
- **The source** goes in as `git archive <commit>` on stdin, so the
  local checkout's state does not matter. `SOURCE_DATE_EPOCH` is the
  commit's committer time.
- **No host directory is mounted.** The tarball is copied out with
  `docker cp` once the container exits, and the container is removed.
- **Inside**, as the container's root user:
  1. `rustup-init` for the container's host is downloaded from
     `https://static.rust-lang.org/rustup/archive/<version>/<host>/rustup-init`
     and checked with `sha256sum -c` against the pinned value;
  2. it installs rustup with `--default-toolchain none`;
  3. the commit's `scripts/release/build.sh`, read from the same
     archive, builds the tarball. It installs the toolchain and the
     target itself (ADR-0078 §4).

### 3. The default image and the pins

- **The image:** `buildpack-deps:trixie`, pinned as the digest of its
  OCI index, which covers `linux/amd64` and `linux/arm64`. A comment
  records the tag and the date it was checked, as
  `scripts/release/check-binary.sh` does for Alpine.
- **`rustup-init`:** version 1.29.3 and its two checksums.
- **Replacing the image.** `QUANTUMSSH_REBUILD_IMAGE` names another
  image. Any Debian-like image with §Context's tools will do, since the
  image does not enter the bytes. The script prints the image it uses.
  The override is for third-party rebuilders: the maintainer's step
  refuses it (ADR-0080 §2), and the pull-request check never sets it
  (ADR-0081).
- **Which copy runs.**
  - The script and its pins come from the checkout that runs it: `main`
    for the maintainer.
  - The build script comes from the commit being rebuilt.

  A newer image can therefore rebuild an older tag. A tag whose tree
  has no `build.sh` cannot be rebuilt (RFC-0022 §8).
- **Bumps.** A pull request moves the digest, or `rustup-init`'s version
  and checksums. ADR-0081's check on that pull request shows that the
  bytes did not change.

## Consequences

### Positive

- The image is not built by this repository's workflows. A compromise
  of those workflows or of this repository's tokens does not reach it.
- The toolchain comes from `rust-toolchain.toml` alone, as it does on
  the release runner. A toolchain bump needs no image bump.
- A rebuilder needs Docker and a checkout. No GitHub token is needed.

### Negative

- **The image is trusted.** A compromised image could fake the
  rebuild. That includes a compromise of Docker's build of it, and for
  `amd64`, the docker-library FAQ lists GitHub Actions among the
  builders. A compromise of GitHub's platform as a whole could
  therefore, in principle, reach both the release and the `amd64`
  image. A rebuilder who wants to rule that out names another image.
- A first rebuild pulls about 375 MB.
- Each rebuild downloads the toolchain, the target's standard library
  and every crate. They are the same inputs the release downloads
  (RFC-0022 §5).

### Neutral

- The container runs the build as its root user, and the release
  runner as its `runner` user. The user does not reach the bytes: the
  archive records owner and group 0 (ADR-0078 §8). Both have network
  access. Nothing of the host is mounted.

## Alternatives considered

### Alternative 1: `rust:<version>`, the Docker Official Image with the toolchain

It ships rustup and the toolchain, so no `rustup-init` pin is needed.
It was not chosen. Its tag names a Rust version, which ADR-0039 keeps
in `rust-toolchain.toml` alone. After a toolchain bump, it would hold a
toolchain the build no longer uses.

### Alternative 2: `debian:trixie-slim`, with the compiler installed on every run

It is 30 MB instead of 375 MB. It was not chosen. Each rebuild would
run `apt-get install` from the Debian archive, so the packages would be
whatever the archive holds that day, and a rebuild would fail once
Debian moves trixie off its main mirrors. A pinned image keeps every rebuild of a commit on
the same environment.

### Alternative 3: the gate image

RFC-0022 rejected it (Alternative 5): `gate-image.yml` builds it on
GitHub Actions, in this repository.

### Alternative 4: no container on a Linux machine of the right architecture

It would skip the image and the emulation. It was not chosen. The
rebuild would then run on whatever the rebuilder's machine holds, and
RFC-0022 §3 runs every rebuild in a container of the target's platform.
ADR-0078's script still runs anywhere that passes its checks, which is
how the release runner and ADR-0081's check use it.

### Alternative 5: mount an output directory instead of `docker cp`

It would skip a step. It was not chosen. On a Linux host, the files
would belong to the container's root user, and the container would get
a writable path of the host.

## Links

- Code or configuration that implements this decision:
  `scripts/rebuild-release.sh`.
- Related ADRs: ADR-0039, ADR-0059, ADR-0078, ADR-0080, ADR-0081.
- Related RFCs: RFC-0022 §3 and §5.
- External: the docker-library FAQ, "How are images built?",
  <https://github.com/docker-library/faq#how-are-images-built-especially-multiarch>;
  `buildpack-deps`, <https://hub.docker.com/_/buildpack-deps>; the
  `rust` image's Dockerfile,
  <https://github.com/rust-lang/docker-rust>; rustup's
  "Other installation methods",
  <https://rust-lang.github.io/rustup/installation/other.html>.

# RFC 0022: Reproducible builds of the Linux release tarballs

- **Status:** Accepted (2026-12-02). The project lead shortened the 14-day comment period on [#331](https://github.com/gonzafg2/quantumssh/pull/331), with the reason stated there (`docs/rfcs/README.md`, step 5).
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-02
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Implementation PR:** [#PRNUM](https://github.com/gonzafg2/quantumssh/pull/PRNUM); the implementing ADRs are ADR-0078 to ADR-0082, in [#332](https://github.com/gonzafg2/quantumssh/pull/332)

## Summary

From the first release after this RFC's implementation, the two Linux
release tarballs, `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`, are reproducible bit for bit.

- **The build.** The tagged tree defines it: the source, the crates and
  the toolchain the tree pins, and one script.
  - The binaries link with the linker that the Rust toolchain ships, so
    the build machine's own compiler and linker do not enter them.
  - All the build machine has to be is Linux on the target's
    architecture.
- **Where it runs.** The release workflow keeps building on GitHub's
  runners.
- **The maintainer's check.** Before signing `SHA256SUMS`, the
  maintainer rebuilds both tarballs in a container on their own machine
  and requires the same bytes. The signature then also states that a
  build outside GitHub, in another environment, matched.
- **Anyone** can run the same rebuild.
- **Pull requests.** One that makes the build depend on its environment
  fails a check.
- **macOS.** Its tarball keeps the provenance it has today.

## Motivation

**The commitment.**

- The threat model's §5.5.2 and §6.4 assign reproducible builds to
  Phase 3, behind an RFC.
- #248's acceptance lists "Release binaries rebuilt independently to
  the same bytes".
- [RFC-0001](0001-threat-model-actor-project-maintainer-compromise.md)'s
  fourth unresolved question left the form open: "bit-reproducible,
  reproducible-with-known-divergences, or SLSA-style provenance".
- [RFC-0017](0017-alpha-distribution.md) deferred "Reproducible builds
  and an independent rebuild check (Phase 3)".
- [ADR-0053](../adr/0053-release-workflow.md) §2 says "Nothing here
  claims a reproducible build", and §5 asks to "Revisit at Phase 3's
  reproducible-builds work".

**What provenance leaves open.** §6.4's "Release provenance" lists among
its non-defences "a compromise of the release workflow itself or of
GitHub Actions". An attestation records what the workflow built. It
cannot show that the bytes are what the tagged source builds to.

Every check the maintainer makes before signing `SHA256SUMS` (ADR-0054
§4) reads outputs that GitHub produced:
- the attestations;
- the gates' digest records;
- the draft's assets.

A workflow that built something other than the tagged source would pass
all of them.

**What was measured** (2026-12-02):

- The machine was a Mac mini M4 Pro in high-performance power mode,
  running Docker Desktop with 2 CPUs.
- Every build used toolchain 1.100.1 on the code of commit `c65ded1`.
  The command was `cargo build --release --locked -p quantumssh
  --target <target>`.
- Two images were used:
  - the gate image (ADR-0059): Debian forky, gcc 16.2.0, binutils
    2.47.50;
  - `rust:1.100.1`: Debian trixie, gcc 14.2.0.
- The x86_64 builds ran under emulation.

| Build | Result |
|---|---|
| aarch64, the same path twice | Identical. In these builds, neither rustc nor the linker added a timestamp or randomness. |
| aarch64, another source path and another `CARGO_HOME` | Different. 211 strings in the binary name the build's paths: the workspace's and the registry's. |
| aarch64, two paths, both with `--remap-path-prefix` of the source and `CARGO_HOME` | Identical. |
| aarch64, remapping `RUSTUP_HOME` as well | No path of the build machine left in the binary (`strings`). |
| x86_64, all three remapped, two paths | Identical. 92 and 99 seconds per build. |
| aarch64, all three remapped, linked by the image's `cc`, in each image | Different. The image's C toolchain enters the binary at the link step. |
| aarch64, the same, linked by the toolchain's `rust-lld`, in each image | Identical. The binary is static, and `quantumssh --version` runs. |
| x86_64, the same, `rust-lld`, in each image | Identical, static, and it runs. 98 seconds per build. |
| Both targets, `rust-lld`, cross-built on the macOS host (`aarch64-apple-darwin`), outside Docker | Different from the Linux builds of the same target. Most crates' hashes in the symbol names, which Cargo derives (`-C metadata`), differ; the standard library's do not. The build machine's platform is an input. |
| `scripts/release/package.sh`, the same binary, two seconds apart | Different tarballs. The members carry the time of the run. |
| The archive flags of §2, the same files, in `ubuntu:24.04` (gzip 1.12), trixie (gzip 1.13) and forky (gzip 1.14), all with GNU tar 1.35 | Identical. |

- No crate compiles C: `cc` is not in `Cargo.lock`. The C toolchain of
  the build machine enters only through the link step.
- Cargo's `trim-paths` is not available on 1.100.1. Setting it gives
  "config profile `release` is not valid".
- None of these builds ran on GitHub's runners.
- Today's release builds link with the runner's `cc`, at the runner's
  paths. GitHub updates the runner images in place (ADR-0053 §2). So
  not even the project can rebuild a published tarball today.

**What goes wrong without it.**
- §6.4's promise stays open.
- #248's acceptance item stays unmet.
- A compromised release workflow can ship Linux binaries that no one can
  tell apart from honest ones, other than by trusting GitHub.

## Guide-level explanation

**A user who wants to check a release** clones the repository and
checks out the signed tag. They then run the rebuild script for their
target. The script:
- builds the tarball in a Linux container of the target's platform;
- prints its SHA-256 in `SHA256SUMS`' format, and compares it with the
  release's `SHA256SUMS`, whose signature `scripts/verify-download.sh`
  checks.

Docker and the checkout are all the user needs.
- The container's image does not enter the bytes: two images with
  different compilers gave the same binary. The tree pins a default
  image, and the user may replace it.
- Equal digests mean the published tarball is what that tag builds to.
- A different digest is reported in an issue. In a project with one
  maintainer, a mismatch is the result that matters.

**The maintainer**, before signing `SHA256SUMS`, runs
`scripts/verify-release.sh` as today (ADR-0054 §4).
- One more step rebuilds both Linux tarballs with the same script, in
  the container. It requires each to be byte-identical to the draft's
  copy, and only then prints `ready to sign`.
- On an arm64 machine, the x86_64 build runs under emulation. Measured
  above, that is under two minutes.

**A contributor** whose change makes the build depend on its
environment gets a failing check on the PR, before any release. Such a
change could be:
- a build script that reads the clock or the host's path;
- a crate that compiles C with the build machine's compiler;
- a change in how the binary links.

**Nothing changes for anyone who only downloads.**
- Asset names, the tarball's contents, `SHA256SUMS`, its signature, the
  attestations and `scripts/verify-download.sh` stay as RFC-0017 and
  ADR-0054 define them.
- The binary behaves the same. Its bytes differ from earlier releases,
  because paths and the linker change.

## Reference-level explanation

### 1. What is reproducible

- **In scope:** the two Linux tarballs, byte for byte, and so the
  binaries inside them.
- **Out of scope:**
  - the macOS tarball (§6);
  - the SBOM (§7);
  - `SHA256SUMS` and its signature, which follow from the tarballs.

### 2. The build, defined in the tagged tree

A build is reproducible "if given the same source code, build
environment and build instructions, any party can recreate bit-by-bit
identical copies of all specified artifacts" (reproducible-builds.org).
This RFC fixes the three inputs.

- **Source.** The tagged commit's tree. It pins two outside inputs:
  - the crates, by checksum in `Cargo.lock`;
  - the toolchain, by version in `rust-toolchain.toml`, installed by
    rustup.
- **Environment.** Two properties of the build machine enter the
  bytes, and both are fixed.
  - **It runs Linux on the target's architecture.** The x86_64 tarball
    is built on an `x86_64-unknown-linux-gnu` host, and the aarch64
    tarball on an `aarch64-unknown-linux-gnu` host. The release jobs
    already work this way, since no target is cross-compiled (ADR-0053
    §2). A cross build from macOS gave other bytes (Motivation).
  - **It has GNU tar and gzip,** for the archive. Three versions of
    gzip gave the same archive.

  Nothing else from the build machine enters:
  - Both targets link with `rust-lld`, the LLD that the toolchain ships.
  - No crate compiles C, so the machine's compiler and linker do not
    reach the binary. Two images with gcc 14.2.0 and 16.2.0 gave the
    same bytes.
- **Instructions.** One script in the tree. The release workflow, the
  maintainer and anyone else run it unchanged:
  - It maps the source, `CARGO_HOME` and `RUSTUP_HOME` with
    `--remap-path-prefix` to fixed prefixes, so no host path enters the
    binary.
  - It sets the linker and the compiler flags itself, and no other
    Cargo configuration applies.
    - Cargo reads a `config.toml` in every parent of the build directory
      and in `CARGO_HOME` (Cargo Book, "Configuration").
    - A `[profile.release]` there overrides `Cargo.toml` (Cargo Book,
      "Profiles").
  - `cargo build --release --locked -p quantumssh --target <target>`,
    with the profile the release uses today.
  - `SOURCE_DATE_EPOCH` is the tagged commit's committer time, as the
    SBOM step already sets it.
  - The tarball keeps RFC-0017 §3's contents. Its metadata follows
    reproducible-builds.org's "Archive metadata":
    - members are sorted by name, with mtime `SOURCE_DATE_EPOCH`;
    - owner and group are 0, and modes are fixed;
    - the format is GNU, so there is no PAX atime or ctime;
    - gzip is run without a name or a time.
  - It prints each tarball's SHA-256 as a `SHA256SUMS` line.

### 3. Where the build runs

- **The release workflow.**
  - The two Linux build jobs stay on GitHub's runners, `ubuntu-24.04`
    and `ubuntu-24.04-arm`. They run the script in place of their
    `cargo build` line and their `package.sh` call.
  - They use no container and need no new permission.
  - The static-link check, the gates, the attestations and the draft
    stay as they are. The macOS job is unchanged.
  - GitHub updates the runner image in place (ADR-0053 §2). That image
    no longer enters the bytes, except through tar and gzip, and the PR
    check verifies that on every PR.
- **Rebuilds.** The maintainer and anyone else run the script in a
  Linux container of the target's platform: arm64 natively on an arm64
  machine, amd64 under emulation.
  - The container fixes the host platform. It also keeps the
    rebuilder's own Cargo configuration and environment out of the
    build.
  - Its image does not enter the bytes. The tree pins a default image
    by digest, and the rebuilder may replace it.
  - No GitHub token is needed.
  - **The default image is not built by this repository's workflows.**
    The gate image is (ADR-0059). A single compromise of GitHub Actions
    could then reach both the release workflow and the image that
    checks it: it could ship a tarball and also fake its rebuild.
- **The maintainer.**
  - `scripts/verify-release.sh` gains one step after its checksum and
    gate checks, and before `ready to sign`.
  - That step rebuilds both Linux tarballs in the container, and fails
    unless each is byte-identical to the draft's copy.
  - A rehearsal tag runs the same step.
  - Every release is then compared across two environments: GitHub's
    runner and the maintainer's container.
- **Pull requests.** Every PR runs a check on each Linux architecture's
  runner.
  - It runs the script once on the runner and once in the rebuild
    container, at another path, and fails if the tarballs differ.
  - It is the comparison between the release and its rebuild, made
    before any tag.
- **Anyone.** The same script, given a tag and a target, prints the
  line to compare with the release's `SHA256SUMS`.

### 4. What the signature then states

Today, `SHA256SUMS.asc` states three things (ADR-0054 §4):
- the maintainer checked the attestations and the gates;
- the maintainer recomputed the checksums;
- the tag is signed and on `main`.

After this RFC, it also states that the Linux tarballs were rebuilt from
the signed tag, outside GitHub and in another environment, and matched.
A release workflow that built anything but the tagged source cannot get
the maintainer's signature for it.

### 5. Threat-model changes

The implementing PR makes these changes; an ADR fixes their wording:

- **§5.5.2.a and §5.5.2.b, the test handles.** Reproducible builds have
  landed, for the Linux tarballs.
- **§6.4, "Reproducible builds."** It describes what is in place.
  - *Defends against:*
    - a compromised release workflow or GitHub Actions run that ships
      Linux tarballs other than the tagged source builds to. The
      maintainer's rebuild detects it before signing, and any third
      party can detect it after.
  - *Does not defend against:*
    - a maintainer who tags malicious source;
    - a compromise of the inputs every build shares: the toolchain as
      rustup distributes it, and the crates `Cargo.lock` pins. Every
      rebuild reproduces the same compromise;
    - a compromise of the release workflow together with the rebuild
      image. The default image is not built by this repository's
      workflows, so one compromise of GitHub Actions does not reach
      both;
    - a compromise of the maintainer's machine. It runs the one rebuild
      that gates the signature, and the signing key lives there
      (§3.2.6);
    - the macOS tarball.
- **§6.4, "Release provenance."** Its non-defence "a compromise of the
  release workflow itself or of GitHub Actions" points at "Reproducible
  builds" for the Linux tarballs.

### 6. The macOS tarball

- `aarch64-apple-darwin` is built on GitHub's `macos-26` runner, with
  Apple's linker and SDK.
- No container pins those, and GitHub updates the image in place
  (ADR-0053 §2).
- The tarball keeps what it has: the attested provenance (SLSA Build
  Level 2), the interop gate and the signed `SHA256SUMS`.
- The release notes and §6.4 say that it is not reproducible. On
  macOS, it is the binary that Homebrew's single-user evaluation path
  installs (`docs/deployment.md` §12).

### 7. The SBOM

The SBOM is metadata, not code that runs, and it is attested as it is
today (ADR-0054 §2). It is out of scope. This RFC does not check whether
`cargo-cyclonedx`'s output is deterministic.

### 8. Compatibility

- The project, its users and package managers see the same release
  layout, names and formats (RFC-0017 §3, ADR-0054).
- **The linker.** The Linux release binaries link with the LLD that
  the toolchain ships, instead of the runner's `cc` and GNU ld.
  - Rust already makes LLD the default linker of
    `x86_64-unknown-linux-gnu`, since 1.90.
  - The static-link check of `scripts/release/check-binary.sh` stays.
  - Both binaries measured above are static, and they run.
- **Panic messages** name source locations under the remapped prefixes,
  not the CI runner's home directory.
- **Earlier releases** stay as they are. They were not built
  reproducibly, and the rebuild script supports only tags whose tree
  contains it.
- **What changes the bytes:** a change to the source, `Cargo.lock`,
  `rust-toolchain.toml` or the script, each by PR.
- **What does not:** a runner image update, or a bump of the default
  rebuild image. The PR check verifies this.

### 9. What the implementing ADRs decide

- How the linker is set: a `.cargo/config.toml` in the tree, or the
  script.
- The script:
  - its name, fixed paths and remaps;
  - how it makes sure no other Cargo configuration or environment
    applies.
- The default rebuild image: a Docker Official Image that ships the
  pinned toolchain, or a base image where rustup installs it. It is
  pinned by digest either way.
- The changes to `scripts/release/package.sh`.
- The PR check: its job and its runners.
- The new step in `verify-release.sh`.
- The wording of the threat-model, `docs/deployment.md`,
  `docs/operations.md` and README changes.

## Drawbacks

- **The release takes longer for the maintainer.** It adds the local
  rebuild. As measured, that is under two minutes for x86_64 under
  emulation, less for aarch64, and the image pull comes on top.
- **GitHub's runners are not measured yet.** None of the builds above
  ran on them. The first run of the PR check is the first comparison
  between a runner and a container.
- **Trust concentrates in the shared inputs.** Reproducibility shows
  that two builds agree, not that the toolchain or the crates are
  honest.
- **One independent rebuild is not many.** The maintainer's machine is
  the only rebuild that gates a signature, and the same person holds the
  signing key. A second maintainer, or outside rebuilders publishing
  their results, would widen it (Future possibilities).
- **The macOS tarball stays outside.** Users of that tarball get no
  rebuild check.
- **A new kind of failure.** A dependency update that brings
  nondeterminism blocks its PR until it is fixed or pinned away. A
  crate that compiles C is one example.

## Rationale and alternatives

### Why this design

- **Bit-for-bit is reachable for the Linux targets, without
  exceptions.** The measurements found three causes of divergence, and
  each has a fix in tools the project already uses:
  - the build paths, fixed by `--remap-path-prefix`;
  - the build machine's C toolchain at the link step, fixed by
    `rust-lld`;
  - the build machine's platform, fixed by building on Linux on the
    target's architecture.
- **A hash needs no interpreting.** A form with "known divergences"
  would leave a comparison that does.
- **The independent check costs nothing new.** The maintainer's rebuild
  turns an existing step before signing into that check. It needs no new
  key, service or person.
- **The release workflow barely changes.** With `rust-lld`, GitHub's
  runners need no container to give reproducible bytes. The release
  workflow keeps its jobs and permissions.

### Alternative 1: SLSA Build Level 3 provenance instead

The build would run in a reusable workflow that its caller cannot
influence. That hardens the provenance, but it still trusts GitHub to
run the build honestly. It also lets no one outside compare bytes.
ADR-0053 deferred Level 3. It stays a future possibility, and it
complements this design rather than replacing it.

### Alternative 2: reproducible with known divergences

For example, the comparison would come after stripping paths or
sections. It was not chosen because bit-for-bit reproducibility is
reachable, as measured, and a filtered comparison is a weaker claim
that is harder to check.

### Alternative 3: link with the build machine's `cc`, and pin a build image

This works: with the same image, the builds above were identical. It
was not chosen, because the image would become an input to maintain:
- If the gate image served, its OpenSSH bumps would change the release
  bytes.
- A dedicated image would be a second image to build, pin and verify.
- Every release job would pull and verify it.

`rust-lld` removes the need for either. Recording the runner's image
version is no alternative: GitHub updates a versioned image in place
(ADR-0053 §2), and with `cc` its changes reach the bytes.

### Alternative 4: a second build on GitHub, in the release workflow or instead of the maintainer's rebuild

- Instead of the maintainer's rebuild, it adds nothing against §6.4's
  first non-defence, since both builds run on GitHub.
- Next to the maintainer's rebuild, it would catch a mismatch a few
  minutes earlier. A mismatch consumes the version either way, because
  the tag is already pushed (RFC-0017 §4).
- The PR check already makes the same comparison on every PR, and a
  rehearsal tag runs the whole flow, rebuild included, before a real
  tag.

### Alternative 5: rebuild in the gate image

It is pinned, attested and already on the maintainer's machine. It was
not chosen because this repository's `gate-image.yml` builds it on
GitHub Actions. The threat model already lists that workflow among the
non-defences of release provenance (§6.4). The check outside GitHub
would then depend on GitHub too.

### Alternative 6: rebuild natively on macOS, by cross-compiling

It would spare the maintainer Docker and the emulation. It was not
chosen because, as measured, it gives other bytes than a Linux build of
the same target.

### Alternative 7: a bootstrappable toolchain (GNU Guix)

This is Bitcoin Core's approach. It reproduces the toolchain as well,
which removes the toolchain from the shared inputs. It was not chosen
for now. It replaces the build system and the trust base, for a project
with one maintainer. It stays a future possibility.

### Alternative 8: also build macOS reproducibly

This would need a pinned Apple toolchain, on a self-hosted Mac or in a
cross-compiling container with Apple's SDK. It is not chosen: neither is
available within the project's current infrastructure, and the SDK's
licence would need its own review.

### Alternative 9: collect rebuilders' signed results now, as `guix.sigs` does

There are no other rebuilders yet, so the collection would start empty.
The script's output, in `SHA256SUMS`' format, can be signed and compared
as it is. Mismatches go to issues. A collection stays a future
possibility.

### What not doing this costs

§6.4 keeps a promise it does not meet. #248 cannot close its acceptance
item. A user has to trust GitHub for the Linux binaries' link to the
source.

## Prior art

- **reproducible-builds.org.** Its definition is quoted in §2. It also
  documents `SOURCE_DATE_EPOCH` and "Archive metadata", the tar and gzip
  flags §2 uses.
- **rustc's `--remap-path-prefix`**, in the rustc book's "Remap source
  paths". Cargo's `trim-paths` would do the same from a profile, but it
  is not stable on 1.100.1.
- **Rust 1.90** made LLD the default linker of
  `x86_64-unknown-linux-gnu` (the Rust blog, "Announcing Rust 1.90.0").
- **Arti (Tor)** builds reproducibly in Docker, with a fixed build path,
  `SOURCE_DATE_EPOCH` and a fixed target CPU. RFC-0017 named it as the
  model for this work.
- **Bitcoin Core** builds its releases with GNU Guix. Several builders
  attest to their outputs in a `guix.sigs` repository, and anyone can
  verify those attestations (`contrib/guix/README.md`).

## Unresolved questions

1. **Cross-architecture rebuilds.** It was not measured whether an
   x86_64 Linux host can rebuild the aarch64 tarball without emulation,
   or the reverse. The macOS result suggests that the host enters. The
   design does not depend on the answer.

## Future possibilities

- Independent rebuilders who publish signed results. A second
  maintainer's rebuild could become a release requirement.
- SLSA Build Level 3, as a second layer over the same build.
- A bootstrappable toolchain (Alternative 7).
- The macOS tarball, if a pinned Apple toolchain becomes practical.
- Rebuilds without emulation, if cross-architecture builds prove
  identical.

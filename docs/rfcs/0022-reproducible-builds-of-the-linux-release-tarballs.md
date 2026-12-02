# RFC 0022: Reproducible builds of the Linux release tarballs

- **Status:** Draft
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-02
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Implementation PR:** TBD

## Summary

From the first release after this RFC's implementation, the two Linux
release tarballs, `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl`, are reproducible bit for bit. The tagged
tree defines the build: the source, a container image pinned by
digest, and one script. Anyone with Docker can run that build and get
the file whose SHA-256 is in the release's `SHA256SUMS`. The release
workflow builds the tarballs that way. Before signing `SHA256SUMS`, the
maintainer rebuilds both on their own machine and requires the same
bytes, so the signature also states that a build outside GitHub
matched. A pull request that makes the build depend on its environment
fails a check. The macOS tarball keeps the provenance it has today.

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
  claims a reproducible build", and asks to "Revisit at Phase 3's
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
- Every build used toolchain 1.100.1 at commit `c65ded1`, and was
  `cargo build --release --locked -p quantumssh` for the musl target.
- The gate image (ADR-0059), Debian forky with gcc 16.2.0 and binutils
  2.47.50, built every row but one. That row used `rust:1.100.1`, which
  is Debian trixie with gcc 14.2.0.

| Build | Result |
|---|---|
| aarch64, the same path twice | Identical. In these builds, neither rustc nor the linker added a timestamp or randomness. |
| aarch64, another source path and another `CARGO_HOME` | Different. 211 strings in the binary name the build's paths: the workspace's and the registry's. |
| aarch64, two paths, both with `--remap-path-prefix` of the source and `CARGO_HOME` | Identical. |
| aarch64, remapping `RUSTUP_HOME` as well | No path of the build host left in the binary (`strings`). |
| aarch64, all three remapped, in the gate image and in `rust:1.100.1` | Different. The image is an input: the two differ in their C compiler, gcc 16.2.0 against 14.2.0. |
| x86_64 under emulation, all three remapped, two paths | Identical. 92 and 99 seconds per build. |
| `scripts/release/package.sh`, the same binary, two seconds apart | Different tarballs. The members carry the time of the run. |

- Cargo's `trim-paths` is not available on 1.100.1. Setting it gives
  "config profile `release` is not valid".
- The release builds run on GitHub's hosted runners, whose images GitHub
  updates in place (ADR-0053 §2). So not even the project can rebuild a
  published tarball today.

**What goes wrong without it.**
- §6.4's promise stays open.
- #248's acceptance item stays unmet.
- A compromised release workflow can ship Linux binaries that no one can
  tell apart from honest ones, other than by trusting GitHub.

## Guide-level explanation

**A user who wants to check a release** clones the repository and
checks out the signed tag. They then run the rebuild script for their
target. The script:
- checks the pinned image's attestation, as every gate does
  (`tests/gate-image/verify.sh`);
- builds the tarball in that image;
- prints its SHA-256, and compares it with the release's `SHA256SUMS`.

Docker, the GitHub CLI with a token and the checkout are all it takes
from the host; the token needs no scope beyond reading public
contents, as for `verify.sh` today. Equal digests
mean the published tarball is what that tag builds to, in that image.

**The maintainer**, before signing `SHA256SUMS`, runs
`scripts/verify-release.sh` as today (ADR-0054 §4).
- One more step rebuilds both Linux tarballs locally with the same
  script. It requires each to be byte-identical to the draft's copy, and
  only then prints `ready to sign`.
- On an arm64 machine, the x86_64 build runs under emulation. Measured
  above, that is about a minute and a half.

**A contributor** whose change makes the build depend on its
environment gets a failing check on the PR, before any release. Such a
change could be a build script that reads the clock or the host's path,
or a host tool whose output enters the binary.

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
This RFC fixes the three inputs, and all three come from the tagged
tree.

- **Source.** The tagged commit's tree. Two outside inputs are pinned
  from it:
  - the crates, pinned by checksum in `Cargo.lock`;
  - the toolchain, pinned by version in `rust-toolchain.toml` and
    installed by rustup.
- **Environment.** A Linux container image with these properties:
  - it covers amd64 and arm64;
  - it is pinned by digest in the tagged tree;
  - it is built from a Debian snapshot;
  - it is attested on `main` and checked with `verify.sh` before it runs.

  ADR-0059's gate image has every one of these. The interop gate already
  builds the workspace's release profile inside it on every PR, and the
  musl builds measured above ran in it. The implementing
  ADR decides whether the release uses it or a dedicated image with the
  same properties (Unresolved question 1). The measurements above show
  the image is a real input, so it cannot be left to the host.
- **Instructions.** One script in the tree. The release workflow, the
  maintainer and any user run it unchanged:
  - The build runs in the container at fixed paths. It maps the source,
    `CARGO_HOME` and `RUSTUP_HOME` with `--remap-path-prefix`, so no
    host path enters the binary.
  - `cargo build --release --locked -p quantumssh --target <target>`,
    with the profile the release uses today and no other compiler flag.
  - `SOURCE_DATE_EPOCH` is the tagged commit's committer time, as the
    SBOM step already sets it.
  - The tarball keeps RFC-0017 §3's contents. Its metadata follows
    reproducible-builds.org's "Archive metadata":
    - members are sorted by name, with mtime `SOURCE_DATE_EPOCH`;
    - owner and group are 0, and modes are fixed;
    - there is no PAX atime or ctime;
    - gzip is run without a name or a time.

### 3. Where the build runs

- **The release workflow.** The two Linux build jobs run the script in
  the verified image, instead of the runner's own toolchain. They keep
  `contents: read`, which `verify.sh` needs (ADR-0059 §4). The
  static-link check, the gates, the attestations and the draft stay as
  they are. The macOS job is unchanged.
- **The maintainer.**
  - `scripts/verify-release.sh` gains one step after its checksum and
    gate checks, and before `ready to sign`.
  - That step rebuilds both Linux tarballs with the script on the
    maintainer's machine, and fails unless each is byte-identical to the
    draft's copy.
  - A rehearsal tag runs the same step.
- **Pull requests.** A check builds the release binary twice, under
  different conditions, and fails if the two differ. The conditions
  include at least another path, another user and another time. The
  implementing ADR decides where it runs and what it varies. The interop
  gate already builds once in the image.
- **Anyone.** The same script, given a tag and a target, compares its
  result with the published `SHA256SUMS`.

### 4. What the signature then states

Today, `SHA256SUMS.asc` states three things (ADR-0054 §4):
- the maintainer checked the attestations and the gates;
- the maintainer recomputed the checksums;
- the tag is signed and on `main`.

After this RFC, it also states that the Linux tarballs were rebuilt from
the signed tag, outside GitHub, and matched. A release workflow that
built anything but the tagged source in the pinned image cannot get the
maintainer's signature for it.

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
    - a compromise of the inputs every rebuilder shares: the build image
      and `gate-image.yml`, which builds it; the toolchain as rustup
      distributes it; and the crates `Cargo.lock` pins. Every rebuilder
      reproduces the same compromise;
    - the macOS tarball;
    - a compromise of the maintainer's machine. It is the one rebuild
      that gates the signature, and the signing key lives there
      (§3.2.6).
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
- Panic messages name source locations under the remapped prefixes, not
  the CI runner's home directory.
- Earlier releases stay as they are. They were not built reproducibly,
  and the rebuild script supports only tags whose tree contains it.
- Each image bump changes the release bytes from then on. Every tag
  rebuilds with the image its own tree pins. ADR-0059's retention rule
  keeps every version a release tag pins: "No version of either package
  is deleted while any commit on `main` or any release tag pins it."

### 9. What the implementing ADRs decide

- The image, the gate image or a dedicated one, and how the release
  jobs pull and verify it.
- The script: its name, its fixed paths and its remaps.
- The changes to `scripts/release/package.sh`.
- The PR check: where it runs and what it varies.
- The new step in `verify-release.sh`.
- The wording of the threat-model, `docs/deployment.md`,
  `docs/operations.md` and README changes.

## Drawbacks

- **The release takes longer for the maintainer.** It adds the local
  rebuild: about a minute and a half per target under emulation, as
  measured. Pulling the
  image comes on top.
- **The Linux release jobs move into a container.** They pull and verify
  an image they did not need before. That cost was not measured.
- **Trust concentrates in the shared inputs.** Reproducibility shows
  that two builds agree, not that the image, the toolchain or the crates
  are honest.
- **One independent rebuild is not many.** The maintainer's machine is
  the only rebuild that gates a signature, and the same person holds the
  signing key. A second maintainer, or outside rebuilders publishing
  their results, would widen it (Future possibilities).
- **The macOS tarball stays outside.** Users of that tarball get no
  rebuild check.
- **A new kind of failure.** A dependency update that brings
  nondeterminism blocks its PR, until it is fixed or pinned away.

## Rationale and alternatives

### Why this design

- Bit-for-bit reproducibility is reachable without exceptions for the
  Linux targets. The measurements found exactly two causes of
  divergence, the paths and the environment, and both have a fix in
  existing tools.
- A form with "known divergences" would leave a comparison that needs
  interpreting. A hash does not.
- The maintainer's rebuild before signing turns an existing step into
  the independent check. It needs no new key, service or person.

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

### Alternative 3: keep the hosted runners and record their image version

GitHub updates a versioned image in place (ADR-0053 §2). A later rebuild
cannot get the same linker, and the image changes measurably change the
bytes.

### Alternative 4: a double build in CI only, no maintainer rebuild

It catches nondeterminism. But both builds run on GitHub, so it adds
nothing against §6.4's first non-defence. This RFC keeps a CI check,
on pull requests, for regressions, and adds the rebuild outside GitHub.

### Alternative 5: a bootstrappable toolchain (GNU Guix)

This is Bitcoin Core's approach. It reproduces the toolchain as well,
which removes the toolchain from the shared inputs. It was not chosen
for now. It replaces the build system and the trust base, for a project
with one maintainer. It stays a future possibility.

### Alternative 6: also build macOS reproducibly

This would need a pinned Apple toolchain, on a self-hosted Mac or in a
cross-compiling container with Apple's SDK. It is not chosen: neither is
available within the project's current infrastructure, and the SDK's
licence would need its own review.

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
- **Arti (Tor)** builds reproducibly in Docker, with a fixed build path,
  `SOURCE_DATE_EPOCH` and a fixed target CPU. RFC-0017 named it as the
  model for this work.
- **Bitcoin Core** builds its releases with GNU Guix. Several builders
  attest to their outputs in a `guix.sigs` repository, and anyone can
  verify those attestations (`contrib/guix/README.md`).

## Unresolved questions

1. **The image.** Should the release use the gate image, or a dedicated
   build image with the same properties? The gate image already exists,
   is pinned and attested, and builds the release binary on every PR,
   but it carries the gates' packages and moves with OpenSSH bumps. A
   dedicated image is smaller, but it is a second image to build, pin
   and verify. This RFC leans toward the gate image. The implementing
   ADR decides.
2. **A comparison inside the release workflow.** Should the workflow
   itself compare two builds before the draft? Or are the PR check and
   the maintainer's rebuild enough?
3. **Publishing rebuilds.** Should results from other rebuilders be
   collected, as `guix.sigs` does? This needs other rebuilders first.

## Future possibilities

- Independent rebuilders who publish signed results. A second
  maintainer's rebuild could become a release requirement.
- SLSA Build Level 3, as a second layer over the same build.
- A bootstrappable toolchain (Alternative 5).
- The macOS tarball, if a pinned Apple toolchain becomes practical.

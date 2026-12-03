# ADR 0082: The threat-model and documents text for reproducible builds

- **Status:** Accepted
- **Date:** ACCEPTDATE (accepted with the implementing PR, [#PRNUM](https://github.com/gonzafg2/quantumssh/pull/PRNUM); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0022](../rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md) §5 and §6, and the seventh item of its §9 (Accepted 2026-12-02; [#331](https://github.com/gonzafg2/quantumssh/pull/331)): "the wording of the threat-model, `docs/deployment.md`, `docs/operations.md` and README changes".
  - States what [ADR-0078](0078-build-the-linux-release-tarballs-with-one-script.md) to [ADR-0081](0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md) put in place. Narrows one statement of RFC-0022 §5 after [ADR-0079](0079-rebuild-in-a-pinned-buildpack-deps-container.md)'s finding (§Context); RFC-0022's text is not edited.
  - Sets the Status fields of [ADR-0031](0031-required-status-checks-commit-lint-and-openssh-interop.md), [ADR-0053](0053-release-workflow.md) and [ADR-0054](0054-release-artifact-integrity.md), which those ADRs supersede in part.
  - Implementation: `docs/threat-model.md`, `docs/deployment.md`, `docs/operations.md`, `README.md`, `CHANGELOG.md`, `CLAUDE.md`, `.github/workflows/release.yml` (the release notes), the Status fields above, and RFC-0022's `Implementation PR` field.

## Context

The threat model describes what is in place, so its changes land with
the implementation, not before it. This ADR fixes their text, so that
the implementing pull request applies it rather than drafts it, as
[ADR-0069](0069-threat-model-text-for-account-mode.md) did for account
mode.

**RFC-0022 §5 names three changes, to four passages:**
- §5.5.2.a's and §5.5.2.b's test handles;
- §6.4's "Reproducible builds", which then describes what is in place;
- §6.4's "Release provenance", whose non-defence "a compromise of the
  release workflow itself or of GitHub Actions" points at "Reproducible
  builds" for the Linux tarballs.

**Five more passages speak of reproducible builds in the future
tense:**
- §3.2.5's "Implication for design": "reproducible builds are on the
  Phase 3 roadmap";
- §3.2.6: "Reproducible builds (Phase 3, RFC-gated) will allow…";
- §5.3.4's "Disposition": "reproducible builds (Phase 3)";
- §7's "Single-maintainer window for §3.2.6": "reproducible builds
  (Phase 3)";
- §8.11: "reproducible builds when landed".

Left as they are, they would contradict §6.4.

**One statement of RFC-0022 §5 needs narrowing.** Its draft of §6.4's
non-defences says: "The default image is not built by this
repository's workflows, so one compromise of GitHub Actions does not
reach both". ADR-0079 chose `buildpack-deps`, a Docker Official Image.
The docker-library FAQ lists GitHub Actions among the machines that
build Docker Official Images for `amd64`. The image is out of reach of
this repository's workflows and tokens. A compromise of GitHub's
platform as a whole is not ruled out for the `amd64` image. The text
below says so. RFC-0022 §5 leaves the final wording to an ADR, so this
is that wording, not an erratum.

**RFC-0022 §6** requires the release notes and §6.4 to say that the
macOS tarball is not reproducible.

## Decision

We will apply the text below in the implementing pull request.
`<PR>` stands for that pull request's number.

### 1. Threat model, §3.2.5's "Implication for design"

"…the published binaries carry §6.4's release provenance (RFC-0017),
and reproducible builds are on the Phase 3 roadmap." becomes:

> …the published binaries carry §6.4's release provenance (RFC-0017),
> and the Linux tarballs are reproducible (§6.4, RFC-0022).

### 2. Threat model, §3.2.6

The sentence that starts "Reproducible builds (Phase 3, RFC-gated) will
allow downstream consumers…" becomes:

> Reproducible builds of the Linux tarballs (§6.4, RFC-0022) let the
> maintainer before signing, and anyone after, detect divergence
> between a signed tag and the binaries released for it, which retains
> value against the build-pipeline-compromise sub-case. They do not
> defend against a maintainer who merges malicious source on `main` and
> produces matching reproducible binaries from it.

### 3. Threat model, §5.3.4's "Disposition"

"signed releases, reproducible builds (Phase 3), and ADRs (ADR-0006)"
becomes:

> signed releases, reproducible Linux release tarballs (RFC-0022), and
> ADRs (ADR-0006)

### 4. Threat model, §5.5.2.a's test handle

"Phase 3 introduces reproducible builds, RFC-gated." becomes:

> The Linux tarballs are reproducible (§6.4, RFC-0022). That detects a
> release build that differs from the tagged source. It does not detect
> a compromised crate that `Cargo.lock` pins, which every rebuild
> reproduces.

### 5. Threat model, §5.5.2.b's test handle

"(signed commits, branch protection, release provenance, and, from
Phase 3, reproducible builds)" becomes:

> (signed commits, branch protection, release provenance, and
> reproducible builds of the Linux tarballs)

### 6. Threat model, §6.4's "Release provenance"

- The non-defence "a compromise of the release workflow itself or of
  GitHub Actions;" becomes:

  > - a compromise of the release workflow itself or of GitHub Actions.
  >   For the Linux tarballs, "Reproducible builds" below detects it;
- The paragraph "It is not a substitute for reproducible builds, which
  would let a third party rebuild an asset and compare it." becomes:

  > It is not a substitute for reproducible builds, below, which let a
  > third party rebuild a Linux tarball and compare it.

  The paragraph's last sentence, on SLSA Build Level 2, stays.

### 7. Threat model, §6.4's "Reproducible builds"

The entry is replaced by:

> - **Reproducible builds** (RFC-0022; ADR-0078 to ADR-0081). Since
>   [#`<PR>`], the two Linux tarballs of a release are reproducible
>   bit for bit from the signed tag.
>   - `scripts/release/build.sh` builds them: on GitHub's runners for
>     the release, and in a container for a rebuild. It remaps every
>     build path and links with the toolchain's `rust-lld`.
>   - Before signing `SHA256SUMS`, the maintainer rebuilds both on
>     their own machine and requires the same bytes (ADR-0080).
>   - Anyone can run the same rebuild with `scripts/rebuild-release.sh`.
>   - Every pull request compares a runner build with a container
>     rebuild (ADR-0081).
>
>   *Defends against:*
>   - a compromised release workflow or GitHub Actions run that ships
>     Linux tarballs other than the ones the tagged source builds to.
>     The maintainer's rebuild detects it before signing, and any third
>     party can detect it after.
>
>   *Does **not** defend against:*
>   - a maintainer who tags malicious source. It rebuilds to the same
>     bytes;
>   - a compromise of the inputs every build shares: the toolchain as
>     rustup distributes it, and the crates `Cargo.lock` pins. Every
>     rebuild reproduces the same compromise;
>   - a compromise of the release workflow together with the rebuild
>     image. The default image, `buildpack-deps`, is a Docker Official
>     Image. It is not built by this repository's workflows, so a
>     compromise of those workflows or of this repository's tokens does
>     not reach it. Docker builds its `amd64` variant on machines that
>     include GitHub Actions (ADR-0079), so a compromise of GitHub's
>     platform as a whole is not ruled out for that variant. A
>     rebuilder can name another image;
>   - a compromise of the maintainer's machine. It runs the one rebuild
>     that gates the signature, and the signing key lives there
>     (§3.2.6);
>   - the macOS tarball, which is not reproducible. It keeps the
>     release provenance above.

### 8. Threat model, §7 and §8.11

- §7, "Single-maintainer window for §3.2.6": "reproducible builds
  (Phase 3)" becomes "reproducible builds of the Linux tarballs
  (§6.4)".
- §8.11: "reproducible builds when landed" becomes "reproducible builds
  of the Linux tarballs".

### 9. `docs/deployment.md`, §1, "From a release"

A fourth step follows "Its provenance (recommended)":

> 4. **A rebuild (optional).** With Docker, from the checkout of step 1,
>    rebuild the tarball from its tag. The script fails unless the
>    rebuilt tarball's line is in the `SHA256SUMS` that step 1 checked:
>
>    ```sh
>    git -C quantumssh fetch --depth 1 origin tag "v$V"
>    (cd quantumssh && scripts/rebuild-release.sh "v$V" "$T" ../rebuilt ../SHA256SUMS)
>    ```
>
>    The build runs in a container of the tarball's platform, under
>    emulation on a machine of the other architecture. A different
>    digest is a finding: report it in an issue, or through
>    [`SECURITY.md`](../SECURITY.md)'s private channel if you suspect
>    a compromise. The macOS tarball cannot be rebuilt this way.

The sentence "Steps 1 and 2 are the minimum." stays.

### 10. `docs/operations.md`

A section "Release rebuild" follows "Gate image". It:
- says what RFC-0022 makes reproducible, and points at
  `docs/deployment.md` §1 for a user's rebuild of one tarball;
- shows how to check the default rebuild image: `docker buildx
  imagetools inspect` on the digest pinned in
  `scripts/rebuild-release.sh` lists `linux/amd64` and `linux/arm64`,
  and its `org.opencontainers.image.source` annotation names
  `docker-library/buildpack-deps`;
- says what to do with a different digest: keep both tarballs, compare
  them with `diffoscope`, and report it. If it may be a compromise, use
  `SECURITY.md`'s private channel.

### 11. `README.md`

The Phase 3 line becomes:

> - ✅ Reproducible builds of the Linux release tarballs, checked by the
>   maintainer's rebuild before signing — decided by
>   [RFC-0022](./docs/rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md),
>   [ADR-0078](./docs/adr/0078-build-the-linux-release-tarballs-with-one-script.md)
>   to [ADR-0082](./docs/adr/0082-documents-text-for-reproducible-builds.md),
>   implemented in [#`<PR>`]; anyone can rebuild a release with
>   `scripts/rebuild-release.sh`

### 12. The release notes, `release.yml`

- The `publish` job's line "Not a reproducible build: these are the
  hosted images and the toolchain that built each binary." becomes:

  > The Linux tarballs are reproducible: `scripts/rebuild-release.sh`
  > rebuilds them from the tag to the same bytes (RFC-0022). The macOS
  > tarball is not. These are the hosted images and the toolchain that
  > built each binary.
- The comment above the `Record the build environment` step says that
  only the macOS binary depends on the runner's image, and names
  ADR-0078.

### 13. Other documents

- **`CHANGELOG.md`**, "Unreleased", "Added": one entry for the
  reproducible Linux tarballs, the rebuild script, the maintainer's
  step and the pull-request check. "Changed": the Linux binaries link
  with `rust-lld`, and panic messages name `/quantumssh/…` paths.
- **`CLAUDE.md`'s repository map**: the `scripts/` row names
  `scripts/release/build.sh` and `scripts/rebuild-release.sh`.
- **The documented required checks**, which ADR-0031 names as its
  "Documented state":
  - `docs/infrastructure.md` §"Required status checks" says "Seven CI
    contexts", and lists `reproducible (x86_64-unknown-linux-musl)` and
    `reproducible (aarch64-unknown-linux-musl)`: each builds its
    tarball on the release's runner and in the rebuild container, and
    requires the same bytes (ADR-0081);
  - the expected output in `docs/operations.md` §"Branch protection on
    `main`" lists the seven.

  The project lead adds the two checks to branch protection before the
  implementing pull request merges (ADR-0081 §3), so the documented and
  the enforced lists agree when it does.
- **Status fields:**
  - ADR-0031: "Accepted; its list of required checks is superseded by
    [ADR-0081] §3, which adds `reproducible
    (x86_64-unknown-linux-musl)` and `reproducible
    (aarch64-unknown-linux-musl)` ([#`<PR>`]); every other bullet
    stands".
  - ADR-0053: "Accepted; for the two Linux targets, §2's `build` row
    and its sentence 'Nothing here claims a reproducible build' are
    superseded by [ADR-0078] ([#`<PR>`]); both stand for
    `aarch64-apple-darwin`".
  - ADR-0054: "Accepted; §4's maintainer verification gains a rebuild
    of the Linux tarballs, step 6, by [ADR-0080] ([#`<PR>`]); every
    other step stands".
  - ADR-0078 to ADR-0082: "Accepted", with the implementing pull
    request.
- **RFC-0022's `Implementation PR`** field: [#`<PR>`], and the
  implementing ADRs.

## Consequences

### Positive

- The threat model states what reproducibility defends against, and
  what it does not, in one place (§6.4). The other passages point
  there.
- The narrower statement on the rebuild image matches what Docker
  documents about its builders.
- A user learns the rebuild from the installation guide, as an optional
  step after the checks that are the minimum.

### Negative

- Nine threat-model passages and seven other documents change in one
  pull request, besides the Status fields, which makes it longer to
  review.
- The narrower statement admits that one adversary, a compromise of
  GitHub's platform as a whole, is not ruled out for the `amd64`
  rebuild with the default image.

### Neutral

- RFC-0022's text stays as accepted. Its §5 asked an ADR to fix the
  wording, and this is it.

## Alternatives considered

### Alternative 1: keep RFC-0022 §5's sentence on GitHub Actions as drafted

It was not chosen. For the `amd64` image, it would claim more than
Docker documents about its builders.

### Alternative 2: change only the four passages RFC-0022 §5 names

It was not chosen. The other five would still say "Phase 3" or "when
landed" next to a §6.4 that describes reproducible builds as in place.

### Alternative 3: a rebuild as a required step for users

It was not chosen. It needs Docker and minutes of build, and checking
the signature and the checksum is what ADR-0054 §6 makes the minimum.
The rebuild adds an independent check for whoever wants one.

## Links

- Code or configuration that implements this decision: the documents
  listed in Related.
- Related ADRs: ADR-0031, ADR-0053, ADR-0054, ADR-0069, ADR-0078,
  ADR-0079, ADR-0080, ADR-0081.
- Related RFCs: RFC-0022 §5, §6 and §9.
- External: the docker-library FAQ, "How are images built?",
  <https://github.com/docker-library/faq#how-are-images-built-especially-multiarch>.

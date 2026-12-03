# ADR 0080: The maintainer rebuilds both Linux tarballs, and requires the same bytes, before signing `SHA256SUMS`

- **Status:** Accepted
- **Date:** ACCEPTDATE (accepted with the implementing PR, [#PRNUM](https://github.com/gonzafg2/quantumssh/pull/PRNUM); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0022](../rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md) §3, "The maintainer", and §4, and the sixth item of its §9 (Accepted 2026-12-02; [#331](https://github.com/gonzafg2/quantumssh/pull/331)).
  - Supersedes the list of steps of [ADR-0054](0054-release-artifact-integrity.md) §4 in one point: a new step 6 runs before `ready to sign`, which becomes step 7. Every other step, and the `--publish` form, stand. ADR-0054's text is not edited; its Status field names the part this ADR supersedes.
  - Rebuilds with [ADR-0079](0079-rebuild-in-a-pinned-buildpack-deps-container.md)'s container and [ADR-0078](0078-build-the-linux-release-tarballs-with-one-script.md)'s script.
  - A failed release consumes its version, as [ADR-0053](0053-release-workflow.md) §4 decides.
  - Implementation: `scripts/verify-release.sh`.

## Context

Before signing `SHA256SUMS`, the maintainer runs
`scripts/verify-release.sh vX.Y.Z <dir>` (ADR-0054 §4). Its five checks
read outputs that GitHub produced:
- the tag and its signature;
- the draft's assets;
- their attestations;
- the recomputed checksums;
- the gates' digest records.

A release workflow that built something other than the tagged source
passes all of them (RFC-0022, Motivation).

RFC-0022 §3 adds one step that does not depend on GitHub. It rebuilds
both Linux tarballs in a container on the maintainer's machine, and
requires each to be byte-identical to the draft's copy. A rehearsal tag
runs it too. The signature then also states that a build outside GitHub
matched (§4).

The maintainer's machine is an arm64 Mac. The `aarch64` rebuild runs
natively, and the `x86_64` rebuild under emulation. On that machine,
with the image already pulled, the `aarch64` rebuild took 32 s to
61 s, and the `x86_64` rebuild 99 s to 103 s (ADR-0079, Context).

## Decision

We will add a step to `scripts/verify-release.sh`, after the gates'
digest records and before `ready to sign`. It rebuilds both Linux
tarballs with `scripts/rebuild-release.sh`, and fails unless each is
byte-identical to the draft's copy.

### 1. The step

The steps of the first form become:

1. the tag: annotated, signed by the current release key, on `main`;
2. the draft holds exactly five assets;
3. attestations;
4. `SHA256SUMS` recomputed byte for byte;
5. the gates' digest records;
6. **the Linux tarballs rebuild to the same bytes;**
7. `ready to sign`, or `rehearsal verified`, and the commands that
   follow.

Step 6 does this for `x86_64-unknown-linux-musl`, then
`aarch64-unknown-linux-musl`:
- run `scripts/rebuild-release.sh <tag's commit> <target> <scratch dir>`;
- `cmp` the rebuilt tarball with the draft's copy in `<dir>`.

Any difference fails the script, with both digests, before anything is
signed:

```text
VERIFY-RELEASE FAIL: quantumssh-X.Y.Z-<target>.tar.gz rebuilt to <digest>, the draft's is <digest>
```

The rebuilt tarballs go to the script's scratch directory, which it
removes on exit. `<dir>` keeps exactly the draft's assets.

### 2. What it rebuilds from

- **The tag's commit.** Step 1 resolved it and checked that it is on
  `origin/main`.
- **The scripts.** `rebuild-release.sh` and its pins come from the
  checkout that runs `verify-release.sh`, as the pin set does. The
  build script comes from the tag's tree (ADR-0079 §3).
- **The pinned image, always.** Step 6 fails if
  `QUANTUMSSH_REBUILD_IMAGE` is set (ADR-0079 §3). The signature states
  a rebuild in the reviewed environment, not in whatever image the
  maintainer's shell names. Step 6 prints the image it used. A digest
  that can no longer be pulled is bumped by pull request before the
  release goes on.

### 3. Rehearsals and `--publish`

- **A `rehearsal-*` tag** runs step 6 the same way. A rehearsal
  therefore exercises the whole flow before a real tag.
- **`--publish` does not rebuild again.** It already requires the
  draft's assets to be byte-identical to the files that step 6
  compared.

### 4. A mismatch

- The release stops before the signature. As for any failed release,
  the draft is deleted, and the version is consumed (ADR-0053 §4).
- The maintainer keeps both tarballs, and records the cause in an issue
  before the next tag. A cause is either non-determinism that
  ADR-0081's check missed, or a release workflow that built something
  else. If it may be the second, the report goes to
  [`SECURITY.md`](../../SECURITY.md)'s private channel instead of an
  issue.

### 5. Requirements

The script also requires `docker`, and checks for it with `gh`, `git`,
`gpg` and `jq`. On a machine of one architecture, Docker must run
containers of the other under emulation. Docker Desktop on an arm64 Mac
does.

## Consequences

### Positive

- The maintainer's signature on `SHA256SUMS` now also states that the
  Linux tarballs were rebuilt from the signed tag, outside GitHub and in
  another environment, and matched (RFC-0022 §4).
- A release workflow that built anything but the tagged source cannot
  get that signature for its Linux tarballs.

### Negative

- The release takes longer for the maintainer. The image pull comes on
  top of the first rebuild.
- The maintainer's machine runs the one rebuild that gates the
  signature, and the signing key lives there (RFC-0022, Drawbacks).
- The macOS tarball gets no rebuild (RFC-0022 §6).

### Neutral

- Step 6 runs after the five checks of ADR-0054 §4, so a release that
  fails them fails as quickly as before.

## Alternatives considered

### Alternative 1: compare `SHA256SUMS` lines instead of the files

`rebuild-release.sh` can check its line against a `SHA256SUMS` file,
and step 4 already proved that file equal to the draft's assets. It was
not chosen: `cmp` states the RFC's requirement directly, byte for byte,
and needs no second argument.

### Alternative 2: rebuild only the architecture of the maintainer's machine

It would avoid the emulation. It was not chosen. The `x86_64` tarball
is the one most Linux servers run, and the emulated rebuild takes
minutes, not hours.

### Alternative 3: a separate script, run before `verify-release.sh`

The maintainer could forget it, and `ready to sign` would print
without it. As a step of the same script, it gates the signature.

## Links

- Code or configuration that implements this decision:
  `scripts/verify-release.sh`.
- Related ADRs: ADR-0053 §4, ADR-0054 §4, ADR-0078, ADR-0079, ADR-0081.
- Related RFCs: RFC-0022 §3 and §4.

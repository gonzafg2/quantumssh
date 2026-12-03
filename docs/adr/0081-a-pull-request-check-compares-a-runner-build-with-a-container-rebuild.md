# ADR 0081: A required pull-request check builds each Linux tarball on the release's runner and in the rebuild container, and requires the same bytes

- **Status:** Accepted
- **Date:** ACCEPTDATE (accepted with the implementing PR, [#PRNUM](https://github.com/gonzafg2/quantumssh/pull/PRNUM); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0022](../rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md) §3, "Pull requests", and the fifth item of its §9 (Accepted 2026-12-02; [#331](https://github.com/gonzafg2/quantumssh/pull/331)).
  - Supersedes the list of required status checks of [ADR-0031](0031-required-status-checks-commit-lint-and-openssh-interop.md) §Decision: it adds `reproducible (x86_64-unknown-linux-musl)` and `reproducible (aarch64-unknown-linux-musl)`. ADR-0031 says that "adding or removing a required check is recorded in an ADR that supersedes this one". Its other bullets stand. ADR-0031's text is not edited; its Status field names the part this ADR supersedes.
  - Builds with [ADR-0078](0078-build-the-linux-release-tarballs-with-one-script.md)'s script, as the release workflow does, and rebuilds with [ADR-0079](0079-rebuild-in-a-pinned-buildpack-deps-container.md)'s container, as the maintainer does ([ADR-0080](0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md)).
  - Uses the release's runner labels of [ADR-0053](0053-release-workflow.md) §2, and its rules of §1: no cache, and no credentials left in the checkout.
  - Implementation: `.github/workflows/ci.yml`.

## Context

RFC-0022 §3 has every pull request run a check on each Linux
architecture's runner. The check builds the tarball on the runner and
in the rebuild container, and fails if the two differ. It is the
comparison between a release and its rebuild, made before any tag.

None of RFC-0022's builds, and none of this ADR's measurements, ran on
GitHub's runners (RFC-0022, Drawbacks). The first run of this check is
the first comparison between a runner and a container.

A pull request can make the build depend on its environment in
several ways:
- a build script that reads the clock or the machine's paths;
- a crate that compiles C with the machine's compiler;
- a change to how the binary links;
- a bump of the rebuild image or of `rustup-init`.

GitHub also updates the runner images in place (ADR-0053 §2). A check
that runs on every pull request sees an update the next time it runs.

ADR-0031 lists the required status checks, and its list changes only
through a superseding ADR. Today it lists `build (ubuntu-latest)`,
`build (macos-latest)`, `cargo deny`, `commit-lint` and
`openssh-interop`.

## Decision

We will add a job `reproducible` to `ci.yml`, with one entry per Linux
target. Each entry builds the tarball as the release does, rebuilds it
as the maintainer does, and fails unless the two tarballs are
byte-identical. Both entries become required status checks.

### 1. The job

| Entry | Runner |
|---|---|
| `reproducible (x86_64-unknown-linux-musl)` | `ubuntu-24.04` |
| `reproducible (aarch64-unknown-linux-musl)` | `ubuntu-24.04-arm` |

- **Runners.** The release's labels (ADR-0053 §2), not `ubuntu-latest`,
  so the check runs on the images that build releases.
- **Triggers.** Those of `ci.yml`: every pull request, and every push to
  `main`.
- **Permissions.** `contents: read`, as the rest of `ci.yml`.
- **The release's rules.** The checkout sets `persist-credentials:
  false`, and no cache action runs. ADR-0078's script starts Cargo from
  an empty `CARGO_HOME` anyway.

### 2. Steps

1. Check out, then read the pinned toolchain from
   `rust-toolchain.toml` and install it with the target through
   `dtolnay/rust-toolchain`, as the release's `build` job does.
2. **The runner build:**

   ```sh
   git archive HEAD | SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" \
       bash scripts/release/build.sh "$TARGET" runner
   ```

3. **The container rebuild:**
   `bash scripts/rebuild-release.sh HEAD "$TARGET" container`.
4. **The comparison.** `cmp` the two tarballs, and fail with both
   digests if they differ.
5. **On failure only,** upload both tarballs as a workflow artifact, so
   that the difference can be examined, for example with
   `diffoscope`.

On a pull request, `HEAD` is the merge commit GitHub creates. Both
builds use it and its committer time.

### 3. Required checks

The required status checks on `main` become seven:
- the five of ADR-0031;
- `reproducible (x86_64-unknown-linux-musl)`;
- `reproducible (aarch64-unknown-linux-musl)`.

The project lead adds the two to branch protection once the
implementing pull request has passed them. Until then, a check that has
never run would block every merge. The same pull request updates the
two documents that state the list, `docs/infrastructure.md` and
`docs/operations.md` (ADR-0082 §13).

## Consequences

### Positive

- A change that breaks reproducibility fails its own pull request, not
  a release.
- Every pull request exercises the release's build steps, on the
  release's runners, before any tag.
- A bump of the rebuild image or of `rustup-init` (ADR-0079 §3) shows on
  its pull request whether the bytes changed.
- An update of the runner image that changed the bytes, through tar,
  gzip or anything else, fails the next pull request.

### Negative

- Two builds per target on every pull request, docs-only ones
  included, and a pull of the rebuild image each time.
- A pull request that adds non-determinism, for example a dependency
  update that compiles C, is blocked until the cause is fixed or
  pinned away (RFC-0022, Drawbacks).
- A Docker Hub outage, or a removed image digest, blocks merges until
  it recovers or the digest is bumped.

### Neutral

- The release workflow does not run this comparison. The maintainer's
  rebuild compares each release with a build outside GitHub (RFC-0022,
  Alternative 4).

## Alternatives considered

### Alternative 1: advisory, not required

It would never block a merge. It was not chosen. A non-determinism that
merges is found at the next release, where it consumes a version
(ADR-0053 §4).

### Alternative 2: only on pull requests that touch the build

A path filter on `Cargo.lock`, `crates/`, `scripts/release/` and
`rust-toolchain.toml` would skip docs-only pull requests. It was not
chosen. GitHub's "Handling skipped but required checks" gives two
outcomes, and neither works:
- a workflow-level path filter leaves the required check pending, which
  blocks the merge;
- a job-level condition reports the check as a success, without
  running it.

With the second, a runner image update that changed the bytes would go
unseen until the next pull request that touched the build.

### Alternative 3: two runner builds at two paths, without the container

It would be faster, and it would test the remaps. It was not chosen. It
would not compare the runner with the container, which is the
comparison every release depends on.

### Alternative 4: a separate workflow

It would keep `ci.yml` shorter. It was not chosen. The check runs on
the same triggers and permissions as `ci.yml`, whose `build` jobs are
already required.

## Links

- Code or configuration that implements this decision:
  `.github/workflows/ci.yml`, and branch protection on `main`.
- Related ADRs: ADR-0031, ADR-0053 §1 and §2, ADR-0078, ADR-0079,
  ADR-0080.
- Related RFCs: RFC-0022 §3.
- External: GitHub Docs, "Troubleshooting required status checks",
  "Handling skipped but required checks",
  <https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/collaborating-on-repositories-with-code-quality-features/troubleshooting-required-status-checks>;
  `diffoscope`, <https://diffoscope.org/>.

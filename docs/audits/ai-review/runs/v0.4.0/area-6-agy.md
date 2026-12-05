Tool: agy 1.5.23; model: gemini-4-neon-xhigh; effort: xhigh (in the model ID); date: 2026-12-04T04:17:22Z to 2026-12-04T04:38:25Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 625a1b4b44ba78cbe11f5c36730576f566f980e1e24a2725b398c1913039ce05

No Critical, High, or Medium finding was identified in area 6. In particular, [`scripts/verify-download.sh`](file://~/stage1/clones/agy-area-6/scripts/verify-download.sh) and [`scripts/release/pinned-signature-check.sh`](file://~/stage1/clones/agy-area-6/scripts/release/pinned-signature-check.sh) fail closed across missing, tampered, expired, retired, and revoked signatures without allowing an actor who does not hold the release key to forge an accepted `SHA256SUMS`, and no workflow input, tag name, or artifact name reaches a shell command unquoted in [`.github/workflows/release.yml`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml) or the release scripts.

Below are the Low and Informational findings in area 6 at commit `69bdcc75db128e576638cbc278e67930a1b7dddd`.

---

1. **Static-link check fails open when `readelf` or `otool` fails or inspects a non-ELF/non-Mach-O file**
   - **Location:** [`scripts/release/check-binary.sh:27-31`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh#L27-L31) and [`scripts/release/check-binary.sh:38-39`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh#L38-L39)
   - **Claim:** The Linux `readelf -d "$bin" | grep -F '(NEEDED)' || true` and macOS `otool -L "$bin" | tail -n +2 | awk '{print $1}' | grep -v '^/usr/lib/' || true` pipelines suppress any non-zero exit from `readelf` or `otool`, and `if readelf -l "$bin" | grep -qw INTERP` suppresses failures of `readelf -l` because `set -e` is inactive in an `if` condition. As a result, a missing/failing tool or a non-ELF/non-Mach-O executable (for which `otool -L` prints one diagnostic line that `tail -n +2` strips) passes the static-link check instead of failing closed as ADR-0053 §3 requires.
   - **Reach:**
     1. A `v*` or `rehearsal-*` tag push triggers [`.github/workflows/release.yml`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml)'s `build` matrix job, which runs `bash scripts/release/check-binary.sh "$bin" "$TARGET" "$expected"` at [`.github/workflows/release.yml:151`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L151).
     2. Fault path: GitHub updates hosted runner images (`ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`) in place (ADR-0053 §2). If `readelf` or `otool` is absent or returns an error on a runner image, `needed` / `outside` evaluates to empty and the `PT_INTERP` `if` branch is skipped. On Linux, because the pinned Alpine image at [`scripts/release/check-binary.sh:18`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh#L18) ships musl libc, a dynamically linked musl binary still succeeds in the subsequent `--version` run at [`scripts/release/check-binary.sh:33-35`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh#L33-L35).
     3. Adversarial build path: if a compromised build script or runner produces an executable wrapper script (e.g., `#!/bin/sh`) instead of a static binary, `readelf` fails (swallowed) and `otool -L` outputs a single non-object line (stripped by `tail -n +2`), and `--version` executes the wrapper in Alpine or macOS and passes.
   - **Severity:** Low
   - **Confidence:** High. Directly confirmed by Bash `set -euo pipefail` pipeline and `if`-condition semantics at [`scripts/release/check-binary.sh:27-31`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh#L27-L31) and [`scripts/release/check-binary.sh:38-39`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh#L38-L39); refutable only if a prior check in `release.yml` verified ELF/Mach-O format and tool availability, which [`.github/workflows/release.yml:128-152`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L128-L152) does not.

2. **`sbom` artifact upload and shared `dist/` extraction weaken `sbom`-to-tarball isolation and allow extra `*.cdx.json` attestations**
   - **Location:** [`.github/workflows/release.yml:229-240`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L229-L240), [`.github/workflows/release.yml:405-416`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L405-L416), [`.github/workflows/release.yml:441-446`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L441-L446), and [`.github/workflows/release.yml:455-466`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L455-L466)
   - **Claim:** The `sbom` job moves `crates/quantumssh/quantumssh-$version.cdx.json` into `dist/` without verifying that it is a regular file and uploads it with a glob (`dist/quantumssh-*.cdx.json`), while `attest` and `publish` extract the `sbom` artifact directly into the same `dist/` directory that already contains the downloaded tarballs. If `cargo-cyclonedx` is compromised (ADR-0054 §2's threat model), placing a directory at that path causes `actions/upload-artifact` to package arbitrary files inside it at the artifact root, letting `sbom` overwrite files in `dist/` and mint SLSA attestations in `attest` for arbitrary extra `quantumssh-*.cdx.json` files before `publish` checks the 4-file count.
   - **Reach:**
     1. A `v*` or `rehearsal-*` tag push runs the `sbom` job, which compiles and executes `cargo-cyclonedx` (`0.5.9`, outside `cargo deny` per ADR-0054 Consequences) at [`.github/workflows/release.yml:217`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L217) and [`.github/workflows/release.yml:229-231`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L229-L231).
     2. A compromised `cargo-cyclonedx` creates `crates/quantumssh/quantumssh-$version.cdx.json` as a directory containing extra files (either extra `quantumssh-*.cdx.json` payloads or a colliding `quantumssh-*.tar.gz` filename).
     3. `mv "crates/quantumssh/quantumssh-$version.cdx.json" dist/` ([`.github/workflows/release.yml:233`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L233)) moves the directory, and `actions/upload-artifact` ([`.github/workflows/release.yml:236-240`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L236-L240)) uploads its descendants relative to the directory's lowest common ancestor.
     4. In `attest`, `Download the SBOM` ([`.github/workflows/release.yml:412-416`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L412-L416)) extracts into `dist/` after `Download the tarballs` ([`.github/workflows/release.yml:405-410`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L405-L410)). While `Every tarball is the one the gates ran` ([`.github/workflows/release.yml:425-439`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L425-L439)) rejects any overwritten `.tar.gz` before attestation, it does not check `.cdx.json` count or names, so `actions/attest-build-provenance` ([`.github/workflows/release.yml:441-446`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L441-L446)) attests every `dist/quantumssh-*.cdx.json` file with the release workflow's `id-token: write` / `attestations: write` authority before `publish` rejects the file count at [`.github/workflows/release.yml:482`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L482).
   - **Severity:** Low (impact on tarballs is bounded by `attest`'s gate-digest check, draft publication is bounded by `publish`'s 4-file count check, and user acceptance is bounded by `verify-release.sh` and `verify-download.sh`).
   - **Confidence:** Medium. The missing regular-file check, shared `dist/` extraction directory, and absent `.cdx.json` count check in `attest` are confirmed directly in [`.github/workflows/release.yml`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml); confirming or refuting whether `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` flattens a single glob-matched directory to its contents requires inspecting or testing that external action's `findFilesToUpload` implementation.

3. **Gate-digest verification does not bind gate records to their gate names or targets, and `verify-release.sh` omits per-file line-count and depth checks**
   - **Location:** [`scripts/verify-release.sh:183-190`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L183-L190) and [`.github/workflows/release.yml:430-439`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L430-L439)
   - **Claim:** [`scripts/verify-release.sh:183-190`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L183-L190) recursively counts any four files named `gate-digests.txt` under `gate-digests-*` and compares only their deduplicated union (`sort -u`) against the three `.tar.gz` lines of `SHA256SUMS`, without checking directory depth, the four expected gate artifact names, one line per file, or which gate recorded which target. [`.github/workflows/release.yml:430-439`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L430-L439) enforces depth 1 and one line per file, but likewise does not verify that each gate artifact (`gate-digests-interop-ubuntu-24.04`, `gate-digests-interop-ubuntu-24.04-arm`, `gate-digests-interop-macos`, `gate-digests-systemd`) tested its assigned target.
   - **Reach:**
     1. On every release run, `attest` executes [`.github/workflows/release.yml:425-440`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L425-L440), and before signing `SHA256SUMS` the maintainer runs `scripts/verify-release.sh vX.Y.Z <dir>` step 5 ([`scripts/verify-release.sh:176-191`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L176-L191)).
     2. In `verify-release.sh`, if one gate (for example `systemd`) produces an empty `gate-digests.txt` while the remaining three gates record the three tarballs — or if one artifact contains nested `gate-digests.txt` files — `find ... | wc -l` is still `4` and `cat | LC_ALL=C sort -u` still equals `$keys/sum-lines`, so step 5 passes.
     3. In both `release.yml` and `verify-release.sh`, if a workflow misconfiguration or fault causes `systemd` to record a non-`x86_64` tarball (or causes `interop-x86_64` to duplicate `aarch64` while `systemd` records `x86_64`), all four single-line files match `built.txt` and their union still contains all three tarballs, so both checks pass even though a gate did not exercise its intended target.
   - **Severity:** Low (bounded by `release.yml:430-436` enforcing one line per top-level gate artifact during honest workflow runs, and for Linux tarballs by `verify-release.sh` step 6's independent container rebuild).
   - **Confidence:** High. Directly confirmed by reading [`scripts/verify-release.sh:183-190`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L183-L190) and [`.github/workflows/release.yml:430-439`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L430-L439).

4. **Draft release notes embed `build-env-*.txt` raw inside Markdown code fences and are not checked by `verify-release.sh`**
   - **Location:** [`.github/workflows/release.yml:503-511`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L503-L511) and [`scripts/verify-release.sh:82-94`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L82-L94), [`scripts/verify-release.sh:138-161`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L138-L161)
   - **Claim:** The `publish` job concatenates each `build-env/build-env-*.txt` artifact verbatim inside triple-backtick fences in `notes.md` without rejecting fence-closing sequences (```` ``` ````), and `scripts/verify-release.sh` neither inspects nor displays the draft release's `body` before printing `gh release edit $tag -R $REPO --draft=false`.
   - **Reach:**
     1. A `build` runner (or a compromised `publish` job in a compromised GitHub Actions run, which RFC-0022 explicitly models for Linux tarballs) writes Markdown containing a closing ```` ``` ```` fence into `build-env-$TARGET.txt` ([`.github/workflows/release.yml:161-184`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L161-L184)) or directly into `notes.md` ([`.github/workflows/release.yml:503-511`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L503-L511)), while leaving all release assets honest so every check in `verify-release.sh` (including step 6's Linux rebuild) passes.
     2. The maintainer runs `scripts/verify-release.sh vX.Y.Z <dir>`, signs and uploads `SHA256SUMS.asc`, runs `scripts/verify-release.sh --publish vX.Y.Z <dir>`, and runs the printed `gh release edit` command ([`scripts/verify-release.sh:159`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L159)). If the maintainer does not manually inspect the entire draft body beforehand, attacker-controlled Markdown (e.g., forged download/verification instructions) is published on the official GitHub release page.
   - **Severity:** Informational (hardening; does not alter any signed artifact or `SHA256SUMS` verification).
   - **Confidence:** High. Directly confirmed in [`.github/workflows/release.yml:503-511`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml#L503-L511) and [`scripts/verify-release.sh:82-94, 138-161`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh#L82-L94).

---

## Files read

- [`.gitattributes`](file://~/stage1/clones/agy-area-6/.gitattributes)
- [`.github/workflows/ci.yml`](file://~/stage1/clones/agy-area-6/.github/workflows/ci.yml)
- [`.github/workflows/interop.yml`](file://~/stage1/clones/agy-area-6/.github/workflows/interop.yml)
- [`.github/workflows/release.yml`](file://~/stage1/clones/agy-area-6/.github/workflows/release.yml)
- [`AGENTS.md`](file://~/stage1/clones/agy-area-6/AGENTS.md) (loaded via workspace rules)
- [`CLAUDE.md`](file://~/stage1/clones/agy-area-6/CLAUDE.md)
- [`Cargo.toml`](file://~/stage1/clones/agy-area-6/Cargo.toml)
- [`SECURITY.md`](file://~/stage1/clones/agy-area-6/SECURITY.md)
- [`crates/quantumssh/Cargo.toml`](file://~/stage1/clones/agy-area-6/crates/quantumssh/Cargo.toml)
- [`docs/adr/0053-release-workflow.md`](file://~/stage1/clones/agy-area-6/docs/adr/0053-release-workflow.md)
- [`docs/adr/0054-release-artifact-integrity.md`](file://~/stage1/clones/agy-area-6/docs/adr/0054-release-artifact-integrity.md)
- [`docs/adr/0055-interop-gate-on-published-artifacts.md`](file://~/stage1/clones/agy-area-6/docs/adr/0055-interop-gate-on-published-artifacts.md)
- [`docs/adr/0057-release-signing-with-the-project-pgp-key.md`](file://~/stage1/clones/agy-area-6/docs/adr/0057-release-signing-with-the-project-pgp-key.md)
- [`docs/adr/0078-build-the-linux-release-tarballs-with-one-script.md`](file://~/stage1/clones/agy-area-6/docs/adr/0078-build-the-linux-release-tarballs-with-one-script.md)
- [`docs/adr/0079-rebuild-in-a-pinned-buildpack-deps-container.md`](file://~/stage1/clones/agy-area-6/docs/adr/0079-rebuild-in-a-pinned-buildpack-deps-container.md)
- [`docs/adr/0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md`](file://~/stage1/clones/agy-area-6/docs/adr/0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md)
- [`docs/adr/0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md`](file://~/stage1/clones/agy-area-6/docs/adr/0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md)
- [`docs/adr/0082-documents-text-for-reproducible-builds.md`](file://~/stage1/clones/agy-area-6/docs/adr/0082-documents-text-for-reproducible-builds.md)
- [`docs/adr/README.md`](file://~/stage1/clones/agy-area-6/docs/adr/README.md)
- [`docs/deployment.md`](file://~/stage1/clones/agy-area-6/docs/deployment.md)
- [`docs/infrastructure.md`](file://~/stage1/clones/agy-area-6/docs/infrastructure.md)
- [`docs/operations.md`](file://~/stage1/clones/agy-area-6/docs/operations.md)
- [`docs/rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md`](file://~/stage1/clones/agy-area-6/docs/rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md)
- [`docs/rfcs/README.md`](file://~/stage1/clones/agy-area-6/docs/rfcs/README.md)
- [`docs/threat-model.md`](file://~/stage1/clones/agy-area-6/docs/threat-model.md)
- [`keys/release-keys.txt`](file://~/stage1/clones/agy-area-6/keys/release-keys.txt)
- [`keys/security.asc`](file://~/stage1/clones/agy-area-6/keys/security.asc)
- [`rust-toolchain.toml`](file://~/stage1/clones/agy-area-6/rust-toolchain.toml)
- [`scripts/rebuild-release.sh`](file://~/stage1/clones/agy-area-6/scripts/rebuild-release.sh)
- [`scripts/release/build.sh`](file://~/stage1/clones/agy-area-6/scripts/release/build.sh)
- [`scripts/release/check-binary.sh`](file://~/stage1/clones/agy-area-6/scripts/release/check-binary.sh)
- [`scripts/release/package.sh`](file://~/stage1/clones/agy-area-6/scripts/release/package.sh)
- [`scripts/release/pinned-signature-check.sh`](file://~/stage1/clones/agy-area-6/scripts/release/pinned-signature-check.sh)
- [`scripts/verify-download.sh`](file://~/stage1/clones/agy-area-6/scripts/verify-download.sh)
- [`scripts/verify-release.sh`](file://~/stage1/clones/agy-area-6/scripts/verify-release.sh)
- [`tests/gate-image/verify.sh`](file://~/stage1/clones/agy-area-6/tests/gate-image/verify.sh)
- [`tests/release/run_verify_download.sh`](file://~/stage1/clones/agy-area-6/tests/release/run_verify_download.sh)
- [`tests/systemd/run_in_docker.sh`](file://~/stage1/clones/agy-area-6/tests/systemd/run_in_docker.sh)

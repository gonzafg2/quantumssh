Tool: opencode opencode v2.4.4; model: opencode-go/deepseek-v4-pro; effort: model default; date: 2026-12-04T06:52:25Z to 2026-12-04T07:06:28Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 625a1b4b44ba78cbe11f5c36730576f566f980e1e24a2725b398c1913039ce05

I've completed a thorough review of area 6 (release integrity). I traced all three questions through the code: who can produce an accepted `SHA256SUMS`, whether any tag/artifact/input reaches a shell unquoted, and whether `verify-release.sh` compares what it claims before printing `ready to sign`. The verification chain (tag signature → attestation → checksum → gate digests → reproducible rebuild) is implemented as the ADRs describe, and the `SHA256SUMS` signature check is pinned to the full key fingerprint with fail-closed handling of revoked/expired/bad signatures. All variable interpolations of tag names, versions, targets and artifact names are quoted.

One finding.

## Finding 1

- **Location:** `.github/workflows/release.yml:62` (the `precheck` job's tag-verification step, lines 45–62)
- **Claim:** The `precheck` job reads the verification key (`keys/security.asc`) and the pin set (`keys/release-keys.txt`) from `origin/main` — as ADR-0053 §2 requires — but runs the verification *script* `scripts/release/pinned-signature-check.sh` from the checked-out tag's own tree (`bash scripts/release/pinned-signature-check.sh …`). The script is itself a verification input, and the ADR's stated rule is that these come "from `origin/main`, never from the tag's own tree." A tag pointing at a commit whose copy of the script differs from main's (an altered copy, or an older/weaker revision) would run that copy for the very check that is supposed to gate it.
- **Reach:** An actor able to push a tag (e.g., a leaked write credential that the tag ruleset does not fully contain) to any ancestor-of-`main` commit whose `scripts/release/pinned-signature-check.sh` differs from `origin/main`'s would cause the tripwire to evaluate the tag's signature with the tag's own script. If that script is weakened (for example, one that always exits 0, or an older revision missing the revoked/retired handling), the precheck would pass an unsigned or wrongly-signed tag, and the workflow would proceed to build, gate, attest and draft it.
- **Severity:** Informational. The precheck is explicitly a "tripwire, not the guarantee" (ADR-0053 §Consequences); the actual guarantee is the maintainer's `scripts/verify-release.sh`, which pulls the pin set and key from `origin/main` and runs the signature check from the maintainer's `main` checkout, and publishing is a manual step that re-runs that check (`--publish`). The deviation only has an effect if a weakened script already exists in `main`'s history, which is the maintainer-compromise scenario that §6.4 explicitly does not defend against.
- **Confidence:** High that the code runs the tag's-tree copy of the script (the `actions/checkout` step in `precheck` checks out the triggering tag, and line 62 invokes the relative path from that checkout). What would confirm it is a tag on an ancestor commit whose script differs from `main`'s, showing the precheck consults the wrong copy; impact would be refuted by noting `verify-release.sh` still fails such a tag.

---

The other two questions check out cleanly against the code:

- **"Can anyone but the release key's holder produce an accepted `SHA256SUMS`?"** No. `verify-download.sh` runs `gpg --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS` and hands the status to `pinned-signature-check.sh`, which requires exactly one `VALIDSIG` whose full fingerprint is in `keys/release-keys.txt` (`current` passes only absent `EXPKEYSIG`/`EXPSIG`; `revoked`/`BADSIG`/`KEYREVOKED`/`REVKEYSIG` always fail; a retired key additionally requires GitHub's immutable-release timestamp within its window and `gh release verify-asset` for both files). `VALIDSIG` is emitted only after cryptographic verification, so a forged signature cannot pass.
- **"Can a tag name / artifact name / workflow input reach a shell unquoted?"** No. Every interpolation of `$GITHUB_REF_NAME`/`$TAG`/`$REF_NAME`/`$TARGET`/`$expected`/`$version` I found is double-quoted or confined to a `case` pattern, and the tag is regex-bounded (`vX.Y.Z` / `rehearsal-*`). Git ref names cannot carry the characters (newline, `:` , `*`, `?`) that would enable workflow-command or refspec injection.
- **"Does `verify-release.sh` compare what it claims before `ready to sign`?"** Yes. Each of the six steps (tag annotated+signed+on-main; exactly five assets; per-file `gh attestation verify` with signer-workflow/source-ref/commit pins; recomputed `SHA256SUMS` byte-identical; gate digest records equal the tarball lines; both Linux tarballs rebuilt in the pinned container and `cmp`-equal to the draft) is implemented and ordered so the sign step is only reached after all comparisons pass.

## Files read

- `docs/threat-model.md`
- `CLAUDE.md`
- `SECURITY.md`
- `.github/workflows/release.yml`
- `scripts/release/build.sh`
- `scripts/release/check-binary.sh`
- `scripts/release/package.sh`
- `scripts/release/pinned-signature-check.sh`
- `scripts/rebuild-release.sh`
- `scripts/verify-release.sh`
- `scripts/verify-download.sh`
- `keys/release-keys.txt`
- `keys/security.asc`
- `docs/adr/0053-release-workflow.md`
- `docs/adr/0054-release-artifact-integrity.md`
- `docs/adr/0057-release-signing-with-the-project-pgp-key.md`
- `docs/adr/0079-rebuild-in-a-pinned-buildpack-deps-container.md`
- `docs/adr/0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md`

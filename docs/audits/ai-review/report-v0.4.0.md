# Stage 1 of the Phase 3 audit: the AI-assisted review of `v0.4.0`

This is not an independent audit. The maintainer chose the tools, ran
them, and decided which findings held.

A Claude model, `claude-fable-5-2`, proposed a verdict for each finding,
in two passes and a comparison of the two
([ADR-0089](../../adr/0089-a-claude-model-proposes-the-stage-1-verdicts.md)).
The maintainer decided every finding. The proposals are published
unedited in [`triage/v0.4.0/`](triage/v0.4.0/).

- **The commit reviewed:** `v0.4.0`,
  `69bdcc75db128e576638cbc278e67930a1b7dddd`
  ([ADR-0084](../../adr/0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) §1).
- **The plan:** [RFC-0023](../../rfcs/0023-the-phase-3-security-audit.md)
  §2. How the runs were set up is
  [ADR-0083](../../adr/0083-run-the-ai-assisted-review-through-three-cli-tools-read-only.md).
- **The scope and the prompt:** [`scope.md`](../scope.md) and
  [`prompt.md`](prompt.md), published in
  [#338](https://github.com/gonzafg2/quantumssh/pull/338) before the
  first run.
  - The prompt each run received is the template with the area's number,
    then a `---` line, then the scope (ADR-0083 §4).
  - Rebuilt from #338's commit, `7370bd3`, it gives the SHA-256 that
    each run's header line records.
- **The severity:** the maintainer's, on ADR-0084 §3's scale. Each
  GitHub advisory carries GitHub's own label, which follows its CVSS
  vector and can differ.
- **Stage 2,** the independent audit, reviews `v0.4.3`
  ([ADR-0096](../../adr/0096-freeze-v0.4.3-for-the-independent-audit.md)).
  It has every fix below except those marked unreleased.

## Summary

The eighteen runs reported 31 findings. They make 30 rows below:
- four findings repeat a defect that another run also reported, so they
  share its row;
- two findings hold more than one defect. Their three further defects
  get rows of their own.

| Verdict | Severity | Rows |
|---|---|---|
| holds | High | 1 |
| holds | Medium | 2 |
| holds | Low | 11 |
| holds | Informational | 14 |
| does not hold | none | 2 |
| residual | none | 0 |

- **Five rows have a GitHub security advisory.** All five were fixed in
  `0.4.2` and published with it on 2026-12-05. None has a CVE.
- **Fixed in a release:**
  - 14 rows in `0.4.2`;
  - one in `0.4.3`.
- **Fixed after `0.4.3`, not yet released:** 12 rows, one Low and
  eleven Informational. Each fix landed in an ordinary pull request that
  names its `AIR-` ID (ADR-0084 §5).
- **Closed with no code change:** AIR-006, Informational. The bound of
  [#371](https://github.com/gonzafg2/quantumssh/pull/371) in `0.4.3`
  stands.
- [#376](https://github.com/gonzafg2/quantumssh/issues/376) tracked
  these 13 rows, the twelve above and AIR-006, and was closed on
  2026-12-06.
- **`v0.4.1` was tagged on 2026-12-04 but not released.** Its release
  run failed, so the version is consumed (RFC-0017 §4). Its fixes
  shipped in `0.4.2`.

## The runs

Each run reviewed one area of the scope, in a fresh clone of the commit,
without building or running anything (ADR-0083). The links go to each
run's final answer, under ADR-0083 §5's header line. The answers are
unedited, except for one path in `agy`'s, described in the notes below.

| Area | Run | Tool and version | Model | Effort | Date (UTC) | Commit | Prompt SHA-256 | Findings |
|---|---|---|---|---|---|---|---|---|
| 1 | [codex](runs/v0.4.0/area-1-codex.md) | codex-cli 0.173.0 | `gpt-6.1-sol` | xhigh | 2026-12-04 01:59:30Z to 02:16:06Z | `69bdcc7` | `4bbfa798a4cbd61316b0d64d70ab589b3e0bb7c205d830510204710baa17e133` | 1 |
| 1 | [agy](runs/v0.4.0/area-1-agy.md) | agy 1.5.23 | `gemini-4-neon-xhigh` | xhigh (in the model ID) | 2026-12-04 02:49:14Z to 03:04:28Z | `69bdcc7` | `4bbfa798a4cbd61316b0d64d70ab589b3e0bb7c205d830510204710baa17e133` | 3 |
| 1 | [opencode](runs/v0.4.0/area-1-opencode.md) | opencode 2.4.4 | `opencode-go/deepseek-v4-pro` | model default | 2026-12-04 01:59:33Z to 02:09:22Z | `69bdcc7` | `4bbfa798a4cbd61316b0d64d70ab589b3e0bb7c205d830510204710baa17e133` | 0 |
| 2 | [codex](runs/v0.4.0/area-2-codex.md) | codex-cli 0.173.0 | `gpt-6.1-sol` | xhigh | 2026-12-04 02:16:08Z to 02:19:50Z | `69bdcc7` | `48a25fd0192a3cb0e9e06e8236a1845fc36200d1368469d5b775669b44b6b83b` | 1 |
| 2 | [agy](runs/v0.4.0/area-2-agy.md) | agy 1.5.23 | `gemini-4-neon-xhigh` | xhigh (in the model ID) | 2026-12-04 03:07:32Z to 03:22:29Z | `69bdcc7` | `48a25fd0192a3cb0e9e06e8236a1845fc36200d1368469d5b775669b44b6b83b` | 3 |
| 2 | [opencode](runs/v0.4.0/area-2-opencode.md) | opencode 2.4.4 | `opencode-go/deepseek-v4-pro` | model default | 2026-12-04 02:09:24Z to 02:18:22Z | `69bdcc7` | `48a25fd0192a3cb0e9e06e8236a1845fc36200d1368469d5b775669b44b6b83b` | 0 |
| 3 | [codex](runs/v0.4.0/area-3-codex.md) | codex-cli 0.173.0 | `gpt-6.1-sol` | xhigh | 2026-12-04 02:19:52Z to 02:25:23Z | `69bdcc7` | `ed7f83d5168b08b2951fe8fd0c6bbb050a2ba89a883e732cdfccbe09e279a1f8` | 0 |
| 3 | [agy](runs/v0.4.0/area-3-agy.md) | agy 1.5.23 | `gemini-4-neon-xhigh` | xhigh (in the model ID) | 2026-12-04 03:22:31Z to 03:42:21Z | `69bdcc7` | `ed7f83d5168b08b2951fe8fd0c6bbb050a2ba89a883e732cdfccbe09e279a1f8` | 5 |
| 3 | [opencode](runs/v0.4.0/area-3-opencode.md) | opencode 2.4.4 | `opencode-go/deepseek-v4-pro` | model default | 2026-12-04 02:18:23Z to 02:30:06Z | `69bdcc7` | `ed7f83d5168b08b2951fe8fd0c6bbb050a2ba89a883e732cdfccbe09e279a1f8` | 0 |
| 4 | [codex](runs/v0.4.0/area-4-codex.md) | codex-cli 0.173.0 | `gpt-6.1-sol` | xhigh | 2026-12-04 02:25:25Z to 02:29:42Z | `69bdcc7` | `a3d594166005f6b1b5df3c7dcb0ceb3aa6fc0f39cef2f4679fa8d5a8a13a0ada` | 1 |
| 4 | [agy](runs/v0.4.0/area-4-agy.md) | agy 1.5.23 | `gemini-4-neon-xhigh` | xhigh (in the model ID) | 2026-12-04 03:42:23Z to 04:00:49Z | `69bdcc7` | `a3d594166005f6b1b5df3c7dcb0ceb3aa6fc0f39cef2f4679fa8d5a8a13a0ada` | 5 |
| 4 | [opencode](runs/v0.4.0/area-4-opencode.md) | opencode 2.4.4 | `opencode-go/deepseek-v4-pro` | model default | 2026-12-04 02:30:07Z to 02:39:03Z | `69bdcc7` | `a3d594166005f6b1b5df3c7dcb0ceb3aa6fc0f39cef2f4679fa8d5a8a13a0ada` | 1 |
| 5 | [codex](runs/v0.4.0/area-5-codex.md) | codex-cli 0.173.0 | `gpt-6.1-sol` | xhigh | 2026-12-04 02:29:43Z to 02:34:50Z | `69bdcc7` | `53483b34e1ae0c4b5a7a91d27546141ecf9b39ff2dce37207628119f313f8e77` | 1 |
| 5 | [agy](runs/v0.4.0/area-5-agy.md) | agy 1.5.23 | `gemini-4-neon-xhigh` | xhigh (in the model ID) | 2026-12-04 04:00:50Z to 04:17:21Z | `69bdcc7` | `53483b34e1ae0c4b5a7a91d27546141ecf9b39ff2dce37207628119f313f8e77` | 5 |
| 5 | [opencode](runs/v0.4.0/area-5-opencode.md) | opencode 2.4.4 | `opencode-go/deepseek-v4-pro` | model default | 2026-12-04 02:39:05Z to 02:47:06Z | `69bdcc7` | `53483b34e1ae0c4b5a7a91d27546141ecf9b39ff2dce37207628119f313f8e77` | 0 |
| 6 | [codex](runs/v0.4.0/area-6-codex.md) | codex-cli 0.173.0 | `gpt-6.1-sol` | xhigh | 2026-12-04 02:34:52Z to 02:41:06Z | `69bdcc7` | `625a1b4b44ba78cbe11f5c36730576f566f980e1e24a2725b398c1913039ce05` | 0 |
| 6 | [agy](runs/v0.4.0/area-6-agy.md) | agy 1.5.23 | `gemini-4-neon-xhigh` | xhigh (in the model ID) | 2026-12-04 04:17:22Z to 04:38:25Z | `69bdcc7` | `625a1b4b44ba78cbe11f5c36730576f566f980e1e24a2725b398c1913039ce05` | 4 |
| 6 | [opencode](runs/v0.4.0/area-6-opencode.md) | opencode 2.4.4 | `opencode-go/deepseek-v4-pro` | model default | 2026-12-04 06:52:25Z to 07:06:28Z | `69bdcc7` | `625a1b4b44ba78cbe11f5c36730576f566f980e1e24a2725b398c1913039ce05` | 1 |

Notes on the runs:
- **A first set of runs was discarded.** It started on 2026-12-04 at
  about 01:45Z and loaded the maintainer's own tool configuration. It
  was stopped, and the eighteen runs above were run from the start in
  isolated environments (ADR-0083 §3). Its outputs are not part of the
  results and are not published.
- **`agy`'s area 2 ran twice.** Its first run ended with no output: in
  an isolated home, `agy` could not ask for a command's permission. It
  was run again in a new session with ADR-0083 §3's
  `toolPermission` setting. The table shows the second run.
- **OpenCode's area 6 ran twice.** Its first run stopped at once on the
  plan's five-hour limit. It was run again from the beginning, in a new
  session, after the limit reset (ADR-0083 §6). The table shows the
  second run.
- **Only the final answers are published** (ADR-0083 §5). OpenCode's
  event streams and the tools' logs stay off the repository.
- **`agy`'s answers link to the clones they read,** as `file://`
  links. The directory that held the clones named the maintainer's
  local account, so in the six `agy` answers that directory is written
  `~`, and nothing else is changed:
  - each link reads `file://~/stage1/clones/agy-area-<N>/<path>`;
  - that is 436 replacements, all of the same string;
  - putting that string back gives each answer as `agy` wrote it, byte
    for byte.

  The links do not resolve here. The text beside each link gives the
  path and the line.
- **The three triage documents** have a first line that reads "Not for
  publication." They carried it while the advisories were under
  embargo (ADR-0084 §5). They are published unedited.

## The findings

Locations are at `v0.4.0`. Each run is named by its tool and area,
with the tool's own rating. The table below this one shows where the
tools and the triage passes rated differently.

| ID | Area and location | Summary | Reported by | Severity | Verdict | Fix or evidence |
|---|---|---|---|---|---|---|
| AIR-001 | 1, `crates/quantumssh-core/src/channel.rs:365` | The server started no re-key before the channel opened or after its own `CHANNEL_CLOSE`. In those two states ADR-0026's limits did not apply, and the 32-bit sequence number could wrap. | agy 1 (Medium), agy 4 (Medium) | Low | holds | [#371](https://github.com/gonzafg2/quantumssh/pull/371), `0.4.3` |
| AIR-002 | 1, `crates/quantumssh-core/src/host_key.rs:456` | Loading the host key copied the key file's base64 body into a buffer freed without erasure. | codex 1 (Medium), agy 1 (Low) | Medium | holds | [GHSA-6gmr-4jrh-6h4x](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-6gmr-4jrh-6h4x); [#365](https://github.com/gonzafg2/quantumssh/pull/365), `0.4.2` |
| AIR-003 | 1, `crates/quantumssh-core/src/host_key.rs:124` | The PEM body grew by reallocation before it was wrapped for erasure. A long key comment left a freed copy that held the seeds. | agy 1 (Low) | Low | holds | [#365](https://github.com/gonzafg2/quantumssh/pull/365), `0.4.2`, under AIR-002's advisory |
| AIR-004 | 1, `crates/quantumssh-core/src/host_key.rs:468` | `base64_decode` dropped its partly filled output unerased when decoding failed. | agy 1 (Low) | Informational | holds | [#365](https://github.com/gonzafg2/quantumssh/pull/365), `0.4.2` |
| AIR-005 | 1, `crates/quantumssh-core/src/wire.rs:39` | The identification string carried the exact release version. | agy 1 (Low) | Low | holds | [#363](https://github.com/gonzafg2/quantumssh/pull/363), `0.4.2` |
| AIR-006 | 1, `crates/quantumssh-core/src/transport.rs:1061` | No re-key completion deadline is armed when `server.handshake_timeout` is so large that the deadline overflows `Instant`. A peer can then stall a server-started re-key. | agy 1 (Medium) | Informational | holds | Bounded by [#371](https://github.com/gonzafg2/quantumssh/pull/371) in `0.4.3`: a stalled re-key is disconnected before the sequence number runs out. The deadline itself: closed with no code change. Armed, a deadline that far ahead would not fire either, so arming one changes nothing; #371 is what bounds the stall ([#376](https://github.com/gonzafg2/quantumssh/issues/376)) |
| AIR-007 | 2, `crates/quantumssh-core/src/auth.rs:271` | In account mode, an unlisted user name scanned no keys, so the authentication time told it from a listed one. | codex 2 (Medium) | Low | holds | [GHSA-32rg-pjcm-j7qh](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-32rg-pjcm-j7qh); [#355](https://github.com/gonzafg2/quantumssh/pull/355), `0.4.2` |
| AIR-008 | 2, `crates/quantumssh-core/src/auth.rs:341` | In account mode, the account record read at authentication refused UID 0 but not the service account's UID. | agy 2 (Low) | Low | holds | [#360](https://github.com/gonzafg2/quantumssh/pull/360), `0.4.2` |
| AIR-009 | 2, `crates/quantumssh-core/src/cert.rs:331` | A certificate's options and extensions are not checked for lexical order, duplicates or empty names. No outcome changes today. | agy 2 (Informational) | Informational | holds | [#387](https://github.com/gonzafg2/quantumssh/pull/387), unreleased |
| AIR-010 | 2, `crates/quantumssh-core/src/auth.rs:729` | `auth_signed_data` grows its buffer after writing the session identifier, so a copy can be freed unerased. The session identifier is not a secret. | agy 2 (Informational) | Informational | holds | [#379](https://github.com/gonzafg2/quantumssh/pull/379), unreleased |
| AIR-011 | 3, `crates/quantumssh-core/src/launcher/runtime.rs:360` | The account-mode launcher reaped with a blocking wait. A session that traced its own leader could stall the launcher for every account. In service-account mode, the same trace kept a server thread spinning. | agy 3 (High) | High | holds | [GHSA-8g6w-4fj5-qj6j](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-8g6w-4fj5-qj6j); [#354](https://github.com/gonzafg2/quantumssh/pull/354), `0.4.2` |
| AIR-012 | 3, `crates/quantumssh/src/account_mode.rs:30` | The account-mode network server keeps the launcher's kernel session keyring; only the session helpers join a new one. | agy 3 (Low) | Low | holds | [#391](https://github.com/gonzafg2/quantumssh/pull/391), unreleased, under [RFC-0024](../../rfcs/0024-the-network-server-joins-a-session-keyring-of-its-own.md) and [ADR-0094](../../adr/0094-the-account-mode-network-server-joins-a-session-keyring-of-its-own.md) |
| AIR-013 | 3, `crates/quantumssh-core/src/launcher/runtime.rs:380` | `kill_group` signals the process group before the leader. A kill that arrives before the helper's `setsid` can leave a descendant running. | agy 3 (Low) | Informational | holds | [#381](https://github.com/gonzafg2/quantumssh/pull/381), unreleased |
| AIR-014 | 3, `crates/quantumssh-core/src/launcher/runtime.rs:59` | The launcher keeps its copy of the listening socket, which ADR-0066 §2 says it closes. | agy 3 (Informational) | Informational | holds | [#381](https://github.com/gonzafg2/quantumssh/pull/381), unreleased |
| AIR-015 | 3, `crates/quantumssh/src/account_mode.rs:191` | The network server reads each account's key file with no check of its own; only the launcher's check as root covers it, unlike what ADR-0066 §2 says. | agy 3 (Informational) | Informational | holds | [#381](https://github.com/gonzafg2/quantumssh/pull/381), unreleased |
| AIR-016 | 4, `crates/quantumssh-core/src/channel.rs:1077` | Empty `CHANNEL_DATA` before `exec` grew a buffer without bound, and without spending window. | codex 4 (Medium), agy 4 (Medium) | Medium | holds | [GHSA-g3xr-95v7-r65g](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-g3xr-95v7-r65g); [#359](https://github.com/gonzafg2/quantumssh/pull/359), `0.4.2` |
| AIR-017 | 4, `crates/quantumssh-core/src/exec.rs:1008` | `spawn_remote` disarmed its end guard before its last fallible steps, so a started account-mode session was not ended when one failed. | agy 4 (Low) | Low | holds | [#361](https://github.com/gonzafg2/quantumssh/pull/361), `0.4.2` |
| AIR-018 | 4, `crates/quantumssh-core/src/channel.rs:409` | A flooding peer could outlast the re-key completion deadline, which sits behind the read in a biased select. | agy 4 (Medium) | none | does not hold | Measured on 2026-12-04, in process over macOS loopback, with a 1 s deadline and the server's KEXINIT never answered: under 470,667 flooding packets the server disconnected after 1.0002 s. It sends nothing in that window, so no party gains. Not run on Linux or over a real link |
| AIR-019 | 4, `crates/quantumssh-core/src/exec.rs:170` | After the server's `CHANNEL_CLOSE`, the PTY master stays open and channel requests and window adjusts are still answered. | agy 4 (Informational) | Informational | holds | [#382](https://github.com/gonzafg2/quantumssh/pull/382), unreleased |
| AIR-020 | 4, `crates/quantumssh-core/src/sftp.rs:1475` | The test `expand_path_handles_tilde_forms` would fail on `~//x`. | opencode 4 (Informational) | none | does not hold | `Path` equality compares components, so `<cwd>//x` equals `<cwd>/x`; the test passes in `cargo test --workspace` on every pull request |
| AIR-021 | 5, `crates/quantumssh/src/config.rs:352` | StrictModes checked each ancestor directory for group and world write, never for its owner. | agy 5 (Medium) | Low | holds | [#364](https://github.com/gonzafg2/quantumssh/pull/364) (ADR-0092), `0.4.2` |
| AIR-022 | 5, `crates/quantumssh-core/src/admission.rs:100` | The accept-rate token bucket truncated its refill to whole milliseconds and credited the same time twice. | codex 5 (Low), agy 5 (Low) | Low | holds | [#362](https://github.com/gonzafg2/quantumssh/pull/362), `0.4.2` |
| AIR-023 | 5, `crates/quantumssh/src/config.rs:370` | StrictModes and `keygen` checked only the canonical path, so the directory holding a symbolic link in the configured path went unchecked. | agy 5 (Low) | Low | holds | [#364](https://github.com/gonzafg2/quantumssh/pull/364) (ADR-0092), `0.4.2` |
| AIR-024 | 5, `crates/quantumssh/src/keygen.rs:141` | `keygen` printed the private key's mode but did not refuse one wider than `0600`. On a filesystem that keeps no modes, the new key could be readable by another local user. | agy 5 (Low) | Low | holds | [GHSA-wwrr-q5pc-9pg6](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-wwrr-q5pc-9pg6); [#356](https://github.com/gonzafg2/quantumssh/pull/356) (ADR-0091), `0.4.2` |
| AIR-025 | 5, `crates/quantumssh/src/notify.rs:30` | A `server.drain_timeout` of hundreds of thousands of years overflows the systemd notification and can panic at shutdown. | agy 5 (Informational) | Informational | holds | [#379](https://github.com/gonzafg2/quantumssh/pull/379), unreleased |
| AIR-026 | 6, `scripts/release/check-binary.sh:27` | The static-link check passes when `readelf` or `otool` fails, though it is documented as failing closed. | agy 6 (Low) | Informational | holds | [#384](https://github.com/gonzafg2/quantumssh/pull/384), unreleased |
| AIR-027 | 6, `scripts/verify-release.sh:184` | The gate-digest checks compare the union of the records, not which gate recorded which tarball. | agy 6 (Low) | Informational | holds | [#389](https://github.com/gonzafg2/quantumssh/pull/389), unreleased |
| AIR-028 | 6, `.github/workflows/release.yml:59` | The precheck job takes the key and the pin set from `origin/main`, but runs the signature-check script from the tag's tree. | opencode 6 (Informational) | Informational | holds | [#389](https://github.com/gonzafg2/quantumssh/pull/389), unreleased |
| AIR-029 | 6, `.github/workflows/release.yml:503` | The draft's release notes embed the build-environment files raw inside code fences, and `verify-release.sh` never reads the release body. | agy 6 (Informational) | Informational | holds | [#389](https://github.com/gonzafg2/quantumssh/pull/389), unreleased |
| AIR-030 | 6, `.github/workflows/release.yml:233` | The SBOM job's output was not held to one regular file before attest and publish extracted it beside the tarballs. | agy 6 (Low) | Informational | holds | Not reproduced. [#353](https://github.com/gonzafg2/quantumssh/pull/353), `0.4.2` |

### Where the ratings differ

ADR-0084 §3 keeps the maintainer's rating and shows where the tools
rated differently. This table also shows the two triage passes
(ADR-0089). Rows where all of them agree are left out.

| ID | Maintainer | Tools | Pass 1 | Pass 2 |
|---|---|---|---|---|
| AIR-001 | holds, Low | agy: Medium, twice | holds, Medium (A1-01); holds, Low (A4-02) | holds, Low (R1-02, R4-02) |
| AIR-002 | holds, Medium | codex: Medium; agy: Low | holds, Low (A1-02) | holds, Medium (R1-01) |
| AIR-003 | holds, Low | agy: Low, within a wider finding | no group of its own | holds, Low (R1-04) |
| AIR-004 | holds, Informational | agy: Low, within a wider finding | no group of its own | holds, Informational (R1-05) |
| AIR-006 | holds, Informational | agy: Medium, within a wider finding | holds, Informational (A1-04) | no group of its own |
| AIR-007 | holds, Low | codex: Medium | holds, Low (A2-01) | holds, Low (R2-01) |
| AIR-008 | holds, Low | agy: Low | holds, Low (A2-02) | holds, Informational (R2-02) |
| AIR-011 | holds, High | agy: High | holds, Medium (A3-01) | holds, High (R3-01) |
| AIR-013 | holds, Informational | agy: Low | holds, Informational (A3-03) | holds, Informational (R3-03) |
| AIR-018 | does not hold | agy: Medium | holds, Informational (A4-04) | holds, Low (R4-03) |
| AIR-020 | does not hold | opencode: Informational | does not hold (A4-06) | does not hold (R4-06) |
| AIR-021 | holds, Low | agy: Medium | holds, Low (A5-01) | holds, Medium (R5-01) |
| AIR-024 | holds, Low | agy: Low | holds, Low (A5-04) | residual, Low (R5-05) |
| AIR-026 | holds, Informational | agy: Low | holds, Informational (A6-01) | holds, Informational (R6-01) |
| AIR-027 | holds, Informational | agy: Low | holds, Informational (A6-02) | holds, Informational (R6-02) |
| AIR-029 | holds, Informational | agy: Informational | holds, Informational (A6-04) | residual, Informational (R6-04) |
| AIR-030 | holds, Informational | agy: Low | needs reproduction (A6-05) | needs reproduction (R6-05) |

- **AIR-001.** The threat model does not claim ADR-0026's re-keying
  limits; ADR-0026 does. A mitigation that only an ADR claims does not
  reach Medium on ADR-0084 §3's scale.
- **AIR-002.** It weakens the key-material erasure that threat model
  §4.3 claims, so Medium. A Linux reproduction found 25 runs of the
  base64 body in freed memory before the fix and none after.
- **AIR-011.** One account's session stops every other account from
  starting a session. In the reproduction, in the gate image with two
  accounts, the second account's login timed out at 10 s while the
  first held the launcher, and took 137 ms once the tracer was killed.
- **AIR-018.** The verdict rests on the measurement in the findings
  table.
- **AIR-030.** The fix was made without first reproducing the
  overwrite or the extra attestation that agy described.

## Defects found while fixing the findings

The reviews of three fixes found three more defects. No run reported
them, so they have no `AIR-` ID.

- **The same growth as AIR-016 after a command on a PTY,** about 5 MiB
  per 8 million empty packets. Fixed in the same pull request,
  [#359](https://github.com/gonzafg2/quantumssh/pull/359), and covered
  by GHSA-g3xr-95v7-r65g.
- **AIR-002's loader read a FIFO or a changing file into a growing
  buffer.** It now reads only a regular file, into a buffer that never
  grows
  ([ADR-0093](../../adr/0093-read-the-host-key-only-from-a-regular-file-into-a-buffer-that-never-grows.md)).
  Fixed in [#365](https://github.com/gonzafg2/quantumssh/pull/365) and
  covered by GHSA-6gmr-4jrh-6h4x.
- **On macOS, a volume that ignores ownership passed AIR-024's checks.**
  `stat` there reports an owner the system does not enforce. `keygen`
  and StrictModes now refuse such a volume
  ([ADR-0095](../../adr/0095-refuse-a-trusted-file-or-private-key-on-a-macos-volume-that-ignores-ownership.md)).
  Low, without an advisory. Fixed in
  [#370](https://github.com/gonzafg2/quantumssh/pull/370), `0.4.3`.

## Areas with no finding that held

None. Every area has at least one finding that holds.

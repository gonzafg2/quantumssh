# CLAUDE.md — guidance for Claude Code and automated reviewers

This file is read by Claude Code (and the `claude-code-action` CI reviewer)
when working in this repository. It encodes how QuantumSSH wants changes
reviewed and made. It is **project guidance**, public and Apache-2.0 like
the rest of the repo, and is also useful onboarding for human contributors.

Authoritative documents this file points at rather than duplicates:
[`README.md`](README.md) (vision), [`MANIFIESTO.es.md`](MANIFIESTO.es.md)
(why, in Spanish), [`docs/threat-model.md`](docs/threat-model.md)
(defensive posture), [`docs/adr/`](docs/adr/) and [`docs/rfcs/`](docs/rfcs/)
(decisions and process).

## What this is

QuantumSSH is a memory-safe, post-quantum-first SSH server written in Rust.
It is built greenfield on existing cryptographic primitive crates — it does
**not** depend on `russh` ([RFC-0003](docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md)).

**Status: alpha.** `0.1.0`, the first public release, closed Phase 2
([issue #109](https://github.com/gonzafg2/quantumssh/issues/109)): PTY
sessions, SFTP, the TOML configuration file, systemd and user certificates
on top of the Phase-1 path below. `0.2.0` adds prebuilt binaries with
provenance, `quantumssh keygen` and the Homebrew tap
`gonzafg2/homebrew-quantumssh` (RFC-0017, RFC-0018; Phase 3,
[issue #248](https://github.com/gonzafg2/quantumssh/issues/248)). `0.3.0`
adds account mode on Linux (RFC-0019, RFC-0020, RFC-0021; #43, #299).
`0.4.0` makes the Linux release tarballs reproducible (RFC-0022, #333).
`0.4.2` is a security release: it fixes the confirmed findings of stage 1
of the Phase 3 audit (RFC-0023), five of them with an advisory; `v0.4.1`
was tagged but not released (RFC-0017 §4). `0.4.3` fixes two more Low
defects: re-keying in every channel state (#371) and a macOS volume that
ignores ownership (ADR-0095, #370). `0.4.4` fixes the last findings of
stage 1, one Low and eleven Informational, among them a session keyring
of its own for the account-mode network server (ADR-0094, #391).
On `main`, not released yet: composite `ssh-mldsa44-ed25519` user keys,
bare and certified, beside `ssh-ed25519` for a window (RFC-0025,
ADR-0100 to ADR-0104).
Continuous
fuzzing of every pre-authentication parser landed in #272
([ADR-0060](docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)). Phase 0 (foundation: manifesto, governance, threat
model, ADR/RFC catalog, supporting infrastructure) is complete. Phase 1
(the walking-skeleton server, [issue #9](https://github.com/gonzafg2/quantumssh/issues/9))
has **landed**: milestones M1–M6 are merged. The `quantumssh-core` library
and the `quantumssh` binary implement the full greenfield path end to end —
version exchange → `mlkem768x25519-sha256` hybrid KEX → AEAD transport →
publickey Ed25519 authentication → one `session` channel running one
`exec` → clean close, with mid-session re-keying (1 GiB / 1 h, [ADR-0026](docs/adr/0026-phase-1-rekeying-policy.md))
— and interoperate with a stock OpenSSH 10.x client
(the `interop` CI gate, [ADR-0020](docs/adr/0020-phase-1-ci-openssh-interop-gate.md),
grown into the conformance suite of [ADR-0062](docs/adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md)).
It is **not** hardened for production: it has had no security audit.
Per-user privilege separation is account mode, on Linux
([RFC-0019](docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md),
[RFC-0020](docs/rfcs/0020-privilege-separation-root-launcher-and-session-helper.md),
[#43](https://github.com/gonzafg2/quantumssh/issues/43)): a root
launcher, the network server as the service account, and each session
as its listed account. Service-account mode keeps threat model §8.12's
posture.

The Phase-1 ADRs (0016–0024, 0026) are **Accepted** — flipped from `Proposed`
in the [#86](https://github.com/gonzafg2/quantumssh/issues/86) governance sweep
once their implementing milestones merged.

## The five commitments, as review criteria

Every change is measured against the five MANIFIESTO commitments. Stated as
hard review rules:

1. **Memory-safe by construction.** *Reject* any first-party `unsafe`. The
   workspace is `unsafe_code = "forbid"` ([ADR-0018](docs/adr/0018-phase-1-unsafe-code-forbid-workspace.md));
   there is no `#[allow]` escape. Dependencies may contain `unsafe`; that is
   the primitive layer. [`README.md`, "What vouches for the primitives"](README.md#what-vouches-for-the-primitives) states what is known of its audits.
2. **Post-quantum by default, not by opt-in.** *Reject* any non-hybrid or
   classical-only key exchange in the default profile. `mlkem768x25519-sha256`
   is the only KEX offered ([ADR-0021](docs/adr/0021-phase-1-negotiation-profile.md)).
   Failure of either hybrid half must abort, never silently fall back.
3. **Zero legacy.** *Reject* SSH-1, RSA, DSA, ECDSA-NIST, CBC modes,
   `diffie-hellman-group1/14-sha1`, `ssh-rsa`, password authentication, and
   compression. None of these may be compiled in, not merely configured off.
   That list is the permanent floor, not the whole definition: anything NIST
   or IETF **disallows** is also legacy
   ([RFC-0009](docs/rfcs/0009-zero-legacy-moving-frontier.md)). A
   deprecated-but-not-yet-disallowed primitive is **not** legacy — deprecation
   only starts a managed migration ([RFC-0007](docs/rfcs/0007-cryptographic-primitive-migration-procedure.md));
   do not reject a PR that keeps such a primitive in use during its migration
   window.
4. **Small surface, sharp edges.** *Reject* features beyond the current
   phase's scope unless they are opt-in behind an explicit flag. *Reject* any
   new dependency that is not justified in the PR and does not pass
   `cargo deny`.
5. **Permanently open.** *Reject* anything that narrows the Apache-2.0
   posture (source-available terms, relicensing, an enterprise fork).

## Hard security rules

The threat model ([`docs/threat-model.md`](docs/threat-model.md)) is the
authoritative reference; the operative rules a reviewer applies:

- **The pre-authentication path is the highest-trust surface** (§4.1). No
  `unsafe`, no allocation sized by an attacker-controlled length without an
  explicit bound, and it must be fuzzable. Parser changes get extra scrutiny.
  A PR that adds or changes a parser of peer-supplied bytes before
  authentication adds or updates its fuzz target and seeds in `fuzz/` in the
  same PR ([ADR-0060](docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md) §9).
- **What a stock OpenSSH client can reach has a conformance case.** A PR
  that adds or changes a behaviour a stock client tool reaches, a refusal
  included, adds or updates its case in `tests/interop/cases.sh` and its
  line in `tests/interop/CASES.md` in the same PR. A PR that removes a case
  changes the document that stated the behaviour
  ([ADR-0062](docs/adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md) §8).
- **Fail closed.** A peer that does not offer the hybrid PQ KEX, or does not
  negotiate strict-kex, is rejected (`SSH_DISCONNECT_KEY_EXCHANGE_FAILED`).
  No downgrade path may exist.
- **Strict-kex is required** (Terrapin / CVE-2023-48795 defence), AEAD-only
  ciphers, no exercised MAC path in the default profile — the MAC name-list
  is nominal and never used under AEAD ([ADR-0021](docs/adr/0021-phase-1-negotiation-profile.md)).
- **Public-key authentication only.** The server **reads** `authorized_keys`;
  it never writes it.
- **Key material is zeroized after use, never logged, never in error or panic
  output** (§4.3). The rule binds first-party code; §4.3 states what erasure
  cannot reach inside primitive crates.
- **The transport is a type-state machine** ([RFC-0003](docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md)):
  an `Expect<Stage>` exposes only the messages valid in that stage. Do not
  loosen this to "accept and branch" — that is the Terrapin bug class.
- **Audit log fields are mandated** ([ADR-0024](docs/adr/0024-phase-1-log-event-schema.md)):
  `authenticated_identity` and `executing_uid` are separate first-class
  fields on every `exec.*` event; `command` is a structured field, never
  interpolated into a message string.

## RFC vs ADR vs plain PR

- **RFC** ([`docs/rfcs/`](docs/rfcs/)) — a shape-determining decision: a
  protocol extension, a change to default cryptographic algorithms, a new
  public API, a dependency that materially expands the trust base, or anything
  that contradicts or refines a `README.md` / `MANIFIESTO.es.md` commitment.
- **ADR** ([`docs/adr/`](docs/adr/)) — records a decision taken, often
  implementing an accepted RFC, or a smaller locked-in operational choice.
  One decision per file. Accepted ADRs are immutable except Status and errata
  ([ADR-0015](docs/adr/0015-permit-annotated-errata-in-adrs.md)).
- **Plain PR or issue** — bug fixes, refactors with no behaviour change,
  docs, tests. When unsure which lane a change belongs in, open an issue and
  ask.
- **Plan** ([`docs/plans/`](docs/plans/)) — a mutable, **non-authoritative**
  design note: a milestone plan, or a scoping note for future work
  ([ADR-0027](docs/adr/0027-docs-plans-governance-category.md)). The code,
  ADRs, and RFCs are authoritative, never the plan. Every plan carries a
  dated `Governance status` banner pointing at the ADRs/RFCs (or tracking
  issue) that hold its decisions, and **a plan is never the sole record of
  a locked-in decision** (that always goes to an ADR/RFC).

## Contribution conventions

- **Conventional Commits** for messages (`feat`, `fix`, `docs`, `chore`,
  `ci`, `refactor`, …) with a scope where it helps.
- **DCO sign-off** on every commit: `git commit -s`.
- **Signed commits are required.** `main` enforces verified signatures via
  branch protection; sign with `git commit -S`. A commit that lands unsigned
  (e.g. from a GitHub App) must be re-signed before it can merge.
- **Never push to `main`.** Open a pull request from a branch.
- **Spanish and English are both first-class** in issues, PRs, and docs.
- The workflow reviewers (`opencode`, `Claude Code Review`) only trigger for human-authored PRs (`OWNER`/`MEMBER`/`COLLABORATOR`); Dependabot PRs get no workflow review, only CI and manual review. opencode's automatic run is off unless the repository variable `OPENCODE_AUTO_REVIEW` is `true`; `/oc` runs it on demand ([ADR-0045](docs/adr/0045-opencode-automatic-review-behind-a-repository-variable.md)). Codex reviews through the Codex cloud GitHub App (`chatgpt-codex-connector`, [ADR-0037](docs/adr/0037-codex-reviews-via-chatgpt-github-app.md)) on every push or on `@codex review`, guided by the `## Code Review Rules` section of `AGENTS.md`. The App has no author gate, so it may review Dependabot and fork PRs too.

## Repo map

| Path | What |
|---|---|
| [`README.md`](README.md), [`MANIFIESTO.es.md`](MANIFIESTO.es.md) | Vision (EN) and manifesto (ES) |
| [`docs/threat-model.md`](docs/threat-model.md) | Defensive posture — authoritative |
| [`docs/adr/`](docs/adr/) | Architecture Decision Records + their README |
| [`docs/rfcs/`](docs/rfcs/) | RFCs + the lightweight RFC process |
| [`docs/plans/`](docs/plans/) | Mutable, non-authoritative milestone design notes ([ADR-0027](docs/adr/0027-docs-plans-governance-category.md)) |
| [`docs/audits/`](docs/audits/) | The Phase 3 security audit ([RFC-0023](docs/rfcs/0023-the-phase-3-security-audit.md)): `scope.md`, which both stages work from, and `ai-review/prompt.md`, stage 1's prompt (ADR-0083, ADR-0084); stage 1's report, `ai-review/report-v0.4.0.md`, with its eighteen raw runs in `ai-review/runs/v0.4.0/` and the Claude triage proposals in `ai-review/triage/v0.4.0/` (ADR-0084 §5, ADR-0089); stage 2's report once published |
| [`docs/infrastructure.md`](docs/infrastructure.md), [`docs/operations.md`](docs/operations.md) | Ops topology and verification recipes |
| `deny.toml`, `clippy.toml`, `rust-toolchain.toml`, `Cargo.toml` | Tooling and workspace config |
| `crates/quantumssh-core/` | The library — modules `wire`, `kex`, `cipher`, `composite` (the `ssh-mldsa44-ed25519` signature), `host_key`, `transport` (type-state machine), `auth`, `cert`, `channel`, `exec`, `launcher` (the account-mode launcher protocol, ADR-0063), `pty`, `server`, `session_helper` (account mode's identity change, ADR-0065), `sftp` |
| `crates/quantumssh/` | The thin binary entrypoint over the library (two crates, flat — [ADR-0017](docs/adr/0017-phase-1-workspace-topology-two-crates-flat.md)) |
| `fuzz/` | The cargo-fuzz targets, one per pre-authentication parser plus SFTP field parsing, terminal modes, the channel layer's inbound messages and the account-mode launcher's requests (ADR-0063 §6), and `sftp_handlers`, the SFTP request handlers, which runs only in a confined container of the gate image through `scripts/fuzz-confined.sh` ([ADR-0076](docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md)), with their seeds and fixtures: a package with its own workspace and lockfile, outside the root workspace ([ADR-0060](docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)) |
| `tests/interop/` | The OpenSSH conformance suite (ADR-0020, ADR-0062): `run_openssh_client.sh`, the driver; `cases.sh`, one function per case; `CASES.md`, the catalogue the run enforces |
| `scripts/` | Maintenance scripts, such as `extract-acvp-mlkem768.py`, which regenerates the ML-KEM-768 ACVP vectors in `crates/quantumssh-core/tests/vectors/`; `scripts/release/` holds the release workflow's reproducible Linux build, `build.sh` (ADR-0078), and its static-link check, packaging and pinned signature check, and the maintainer's checks of a release run's gate records and of the draft's notes (ADR-0098); `rebuild-release.sh` rebuilds a Linux release tarball in a pinned container (ADR-0079); `verify-download.sh` is the user's check of a release's `SHA256SUMS` signature, and `verify-release.sh` the maintainer's check of a draft before signing it, which rebuilds the Linux tarballs (ADR-0054, ADR-0080); `fuzz-prepare.sh`, `fuzz-run.sh`, `align-fuzz-lock.py` and `fuzz-seeds.py` build, run, align and seed the fuzz targets (ADR-0060) |
| `contrib/systemd/`, [`docs/deployment.md`](docs/deployment.md) | The reference systemd unit ([ADR-0043](docs/adr/0043-systemd-notify-service-and-reference-unit.md)), the account-mode unit ([ADR-0067](docs/adr/0067-account-mode-systemd-unit.md)), and the operator guide |
| `tests/release/` | `run_verify_download.sh` — `verify-download.sh` and the pinned signature check through each pin-set role, with keys generated per run; `run_check_binary.sh` — the static-link check with the runner's own `readelf` or `otool`, on a file they cannot read and on the release build; `run_release_checks.sh` — the gate-record and notes checks on `v0.4.3`'s records in `fixtures/` and on altered copies |
| `tests/privsep/` | `run_session_helper.sh` — account mode's session helper as root in a disposable container of the gate image (ADR-0065 §6), started by `run_in_docker.sh` |
| `tests/systemd/` | `run_reference_unit.sh` — the reference unit, then the account-mode unit, under a real systemd, in a disposable container (ADR-0043, ADR-0067 §5) |
| `tests/gate-image/` | The `Dockerfile` of the image the interop and systemd gates run in, and of its Debian sources image, both built and published by `gate-image.yml`; `verify.sh`, which every gate runs on the host to check the pinned digest's attestation before the image runs ([ADR-0059](docs/adr/0059-gate-image-published-to-ghcr.md)) |
| `.github/workflows/` | CI: `ci`, `audit`, `deny`, `interop` (OpenSSH gate), `release` (tag-triggered, [ADR-0053](docs/adr/0053-release-workflow.md)), `gate-image` (builds the gates' image; publishes and attests it from `main` only, [ADR-0059](docs/adr/0059-gate-image-published-to-ghcr.md)), `scorecard` (the OpenSSF Scorecard of `main`, published, [ADR-0086](docs/adr/0086-run-openssf-scorecard-on-main-and-publish-its-results.md)), and the two workflow reviewers (`claude-code-review`, `opencode`); Codex runs as a GitHub App, not a workflow ([ADR-0037](docs/adr/0037-codex-reviews-via-chatgpt-github-app.md)) |
| [`.github/REVIEW-FORMAT.md`](.github/REVIEW-FORMAT.md) | Report contract the two workflow reviewers follow |

## Key commands

The toolchain is pinned in `rust-toolchain.toml` (stable channel, MSRV 1.92,
edition 2024). The validation loop, run on every PR:

```sh
cargo fmt --all                                              # format
cargo clippy --workspace --all-targets -- -D warnings        # lint, warnings = errors
cargo deny check                                             # licences, advisories, sources
cargo test --workspace                                       # unit + integration
cargo build --workspace --release                            # the connectable binary
```

The `interop` CI job additionally drives a real OpenSSH 10.x client through
every case of `tests/interop/CASES.md` against the release binary
([ADR-0020](docs/adr/0020-phase-1-ci-openssh-interop-gate.md),
[ADR-0062](docs/adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md));
reproduce it locally with `bash tests/interop/run_openssh_client.sh`, with an
OpenSSH 10.6 or later client on `PATH`. `build (ubuntu-latest)`
also builds every fuzz target and replays its seeds and regressions; reproduce
it with `bash scripts/fuzz-prepare.sh`, then `cargo fuzz run --sanitizer none
<target> fuzz/seeds/<target> -- -runs=0` (ADR-0060). It also runs the
stack-residue tests, and the stack-depth tests, by name in the dev and the
release profile, then the transport ciphers' again with the software AES
backend. Those tests exist only on Linux; reproduce them with
`cargo test -p quantumssh-core --lib -- stack_probe stack_residue`, with and
without `--release`, then
`cargo test --release -p quantumssh-core --lib cipher::tests::stack_residue`
with `RUSTFLAGS='--cfg aes_backend="soft"'` set
([ADR-0061](docs/adr/0061-wipe-the-stack-below-the-transport-ciphers.md),
[ADR-0075](docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md)).
(The CI workspace-state guards that self-disabled during Phase 0 —
[ADR-0011](docs/adr/0011-ci-guards-workspace-state.md) — are now active,
since the workspace has members.)

## What not to do

- Do not add `unsafe` anywhere in first-party code.
- Do not introduce legacy crypto, or a second KEX, into the default profile.
- Do not add a dependency without justifying it in the PR and passing
  `cargo deny`.
- Do not write mock, stub, or placeholder code — everything committed must be
  functional. No "not implemented yet" left in a merged path.
- Do not reference files or paths that do not exist yet as if they do; mark
  planned work (Phase 2+) as TBD, as the forward-looking ADRs do.
- Do not edit an accepted ADR in place except its Status field or annotated
  errata ([ADR-0015](docs/adr/0015-permit-annotated-errata-in-adrs.md)); to
  change a decision, write a superseding ADR.
- Do not loosen the type-state transport machine to accept-and-branch.

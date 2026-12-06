# AGENTS.md — QuantumSSH

High-signal facts for automated agents working in this repo.
CLAUDE.md is the authoritative review criteria; this file complements it with
operational context that reading multiple files would be needed to infer.

## Development commands (exact order matters)

```sh
cargo fmt --all -- --check          # formatting
cargo clippy --workspace --all-targets -- -D warnings  # lint (warnings = errors)
cargo test --workspace              # unit + integration tests
cargo deny check                    # licence/advisory/source audit
cargo audit                         # vulnerability audit (cargo-audit)
cargo build --workspace --release   # release sanity check
```

Run `fmt` then `clippy` before pushing. CI enforces this order and fails on
warnings.

## Architecture (not obvious from filenames)

- **Two crates, flat layout**: `crates/quantumssh` (thin binary — CLI, log
  subscriber, runtime) and `crates/quantumssh-core` (library — all server
  logic). The library is the real code; the binary is glue.
- **Pre-auth path is the highest-trust surface** (threat model §4.1).
  `wire.rs` is the entry point: pure functions over byte slices, bounded
  allocations, no I/O, fuzzable by construction.
- **Transport is a type-state machine** (M3–M6, `transport.rs`): stages run
  from version exchange through KEX, NEWKEYS, `Expect<UserAuth>` and
  `Expect<AuthAccepted>` into the `session`/`exec` channel, with
  mid-session re-keying (ADR-0026). Never loosen this to
  accept-and-branch.
- **AEAD-only.** The MAC list is nominal — never exercised, never consulted
  in negotiation. Both ciphers are AEAD (`chacha20-poly1305@openssh.com`,
  `aes256-gcm@openssh.com`).
- **Server is concurrent since Phase 2** (ADR-0028, `server.rs`): a
  `JoinSet` accept loop with admission control and graceful shutdown,
  each connection bounded by the handshake budget. Phase 1's sequential
  spawn-and-join loop (ADR-0022) is history.
- **Audit log is two-layer** (ADR-0024): `tracing` facade with a separate
  audit layer whose filter is compiled in — `RUST_LOG` cannot suppress audit
  events. All output to stderr. The JSON line is schema version 1
  (RFC-0014, ADR-0046): every catalogue event is on the audit tier.

## Code conventions (deviations from Rust defaults)

- Every module starts with `//!` doc comment citing the ADR it implements.
- Every public function is `#[must_use]` when it returns a value (even
  constructors).
- Every fallible function has an `# Errors` section in its doc comment.
- `Debug` implementations never expose key material (threat model §4.3) —
  use `finish_non_exhaustive()` or show only the fingerprint.
- Sensitive buffers use `Zeroizing` and are explicitly `drop`ped.
- No stubs, no mocks, no placeholder code. Everything committed must be
  functional.
- Clippy is set to `all` + `pedantic` + `nursery` at warn level.
  Cognitive complexity threshold is 20 (`clippy.toml`).

## Hard constraints (never violate)

- **`unsafe_code = "forbid"`** workspace-wide. No first-party `unsafe`, no
  `#[allow]` escape. Dependencies may contain `unsafe` — that's the
  primitive layer. [`README.md`, "What vouches for the primitives"](README.md#what-vouches-for-the-primitives) states what is known of its audits.
- **No legacy crypto.** SSH-1, RSA, DSA, ECDSA-NIST, CBC modes,
  `diffie-hellman-group1/14-sha1`, `ssh-rsa`, password auth, and compression
  are *not compiled in*, not merely configured off. That list is the
  permanent floor; anything NIST/IETF **disallows** is also legacy, while
  deprecation only starts a managed migration
  ([RFC-0009](docs/rfcs/0009-zero-legacy-moving-frontier.md),
  [RFC-0007](docs/rfcs/0007-cryptographic-primitive-migration-procedure.md)).
  A deprecated-but-not-yet-disallowed primitive is **not** legacy — do not
  reject a PR that keeps one in use during its migration window.
- **Only KEX**: `mlkem768x25519-sha256`. Failure of either hybrid half
  aborts — never silently fall back.
- **Strict-kex required.** No `SSH_MSG_IGNORE`/`DEBUG` before KEXINIT.
  Terrapin-hardened.
- **Fail closed.** Every rejection is `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`
  (3). Downgrade is impossible — there's nothing to downgrade to.

## Testing

- Unit tests live in `#[cfg(test)] mod tests` at the bottom of each source
  file.
- Integration tests in `crates/quantumssh-core/tests/` use `tokio::test`
  with real TCP against an ephemeral-port server.
- `cargo test --workspace` runs everything. No special setup required.
- The OpenSSH conformance suite (ADR-0062) drives a stock OpenSSH client,
  10.6 or later, against the release binary: `cargo build --release`, then
  `bash tests/interop/run_openssh_client.sh`. Every case is in
  `tests/interop/cases.sh`, with its line in `tests/interop/CASES.md`.
- Fuzz targets live in `fuzz/` (ADR-0060), built with cargo-fuzz and
  `--sanitizer none` on the pinned stable toolchain:
  `bash scripts/fuzz-prepare.sh`, then `cargo fuzz run --sanitizer none
  <target>`. The fuzzer reaches crate-private parsers through
  `quantumssh_core::fuzzing`, compiled only under `--cfg fuzzing`. The
  confined targets that `fuzz/Cargo.toml` lists, today `sftp_handlers`,
  run only through `scripts/fuzz-confined.sh`, in a container of the
  gate image (ADR-0076).
- The stack-residue tests (ADR-0061, ADR-0075) exist only on Linux, in
  `stack_probe.rs`, `cipher.rs`, `kex.rs` and `host_key.rs`. CI runs them
  by name in the dev and the release profile, `cargo test -p
  quantumssh-core --lib -- stack_probe stack_residue` with and without
  `--release`. It then runs the cipher ones again with the software AES
  backend: `cargo test --release -p quantumssh-core --lib
  cipher::tests::stack_residue` with `RUSTFLAGS='--cfg aes_backend="soft"'`.

## Git workflow

- Branch from `main`, PR against `main`. Never push to `main`.
- Commits: Conventional Commits (`feat:`, `fix:`, `docs:`, …), DCO sign-off
  (`git commit -s`), and signed (`git commit -S`). Branch protection on
  `main` rejects commits without a verified signature; the required
  `commit-lint` check rejects subjects that are not Conventional Commits;
  the sign-off is checked by reviewers, not by automation.
- Spanish and English are both first-class in issues, PRs, and commits.
- The workflow reviewers (`opencode`, `Claude Code Review`) only run on PRs from `OWNER`/`MEMBER`/`COLLABORATOR`; Dependabot and other bots are excluded from them. opencode runs automatically only when the repository variable `OPENCODE_AUTO_REVIEW` is `true`, and on demand with `/oc` (ADR-0045). Codex reviews through the Codex cloud GitHub App (ADR-0037), following `## Code Review Rules` below. The App has no author gate and may review bot and fork PRs too.

## Dependencies

- All dependency versions are pinned centrally in workspace `Cargo.toml`
  under `[workspace.dependencies]`. Crates declare `workspace = true`.
- A new dependency must be justified in its PR and pass `cargo deny`.
- No `russh` — greenfield on existing pure-Rust crypto primitives only
  (RFC-0003). Not all of them are audited: [`README.md`, "What vouches
  for the primitives"](README.md#what-vouches-for-the-primitives).
- Licenses: only Apache-2.0, MIT, BSD, ISC, Unicode, Zlib, CC0-1.0.
  No copyleft (GPL/AGPL/LGPL).

## Key files

| Path | Role |
|---|---|
| `CLAUDE.md` | Authoritative review criteria |
| `docs/threat-model.md` | Defensive posture |
| `docs/adr/` | Architecture Decision Records |
| `docs/rfcs/` | RFCs (shape-determining decisions) |
| `.github/REVIEW-FORMAT.md` | Report contract the two workflow reviewers follow |
| `deny.toml` | `cargo deny` configuration |
| `fuzz/` | cargo-fuzz targets, seeds and fixtures (ADR-0060); `sftp_handlers` runs confined (ADR-0076) |
| `tests/interop/` | OpenSSH conformance suite: driver, cases and the catalogue `CASES.md` (ADR-0062) |
| `clippy.toml` | Clippy tuning |
| `rust-toolchain.toml` | Pinned toolchain (stable, MSRV 1.92) |
| `rustfmt.toml` | Formatting rules (100 cols, module imports) |

## Code Review Rules

Read by the Codex cloud GitHub App when it reviews a pull request
([ADR-0037](docs/adr/0037-codex-reviews-via-chatgpt-github-app.md)).

- The review criteria are in `CLAUDE.md`: the five commitments as review
  rules, the hard security rules, and the RFC/ADR/plan lanes.
  `docs/threat-model.md` is authoritative for security. Apply them; this
  section does not restate them.
- Report a finding only when it breaks one of those rules, and name the
  file and line and the rule it breaks.
- A PR that adds or changes a pre-authentication parser without adding or
  updating its fuzz target and seeds in `fuzz/` breaks the `CLAUDE.md`
  hard security rule on the pre-authentication path (ADR-0060 §9).
- A PR that adds or changes a behaviour a stock OpenSSH client can reach,
  a refusal included, without adding or updating its case in
  `tests/interop/cases.sh` and its line in `tests/interop/CASES.md`,
  breaks ADR-0062 §8. So does a PR that removes a case and leaves the
  document that stated the behaviour as it was.
- An accepted ADR changes only by supersession, apart from its Status
  field and annotated errata (ADR-0015). Do not ask for one to be edited
  in place.
- Never push commits or open fix tasks on this repository. Only the
  maintainer's signed, signed-off commits enter it.

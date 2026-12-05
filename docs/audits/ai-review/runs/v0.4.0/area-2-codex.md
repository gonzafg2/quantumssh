Tool: codex-cli 0.173.0; model: gpt-6.1-sol; effort: xhigh; date: 2026-12-04T02:16:08Z to 2026-12-04T02:19:50Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 48a25fd0192a3cb0e9e06e8236a1845fc36200d1368469d5b775669b44b6b83b

1. **Location:** `crates/quantumssh-core/src/auth.rs:271–279`, `crates/quantumssh-core/src/auth.rs:350–351`.
   
   **Claim:** An unlisted username uses an empty key list, while a listed username scans its stored keys before rejecting an unauthorized bare key. This creates a potential account-enumeration timing signal, contrary to threat-model §6.3 and RFC-0019 §3.
   
   **Reach:** An unauthenticated peer completes key exchange, requests `ssh-userauth`, and sends `publickey` probes containing the same unauthorized Ed25519 key. Across connections, it varies the username and compares failure-response times: unlisted names perform zero key comparisons; listed names with keys perform a linear scan. No authorized credential is needed.
   
   **Severity:** Medium — weakens the claimed enumeration mitigation without bypassing authentication.
   
   **Confidence:** Medium. The differing work is explicit in the code; remote measurability is unverified and depends on key-list size and network noise. Repeated network timing measurements would confirm or refute practical exploitation. The attempt and admission limits constrain sampling.

## Files read

Including excerpts and search matches:

- `CLAUDE.md`
- `SECURITY.md`
- `Cargo.toml`
- `docs/threat-model.md`
- `docs/rfcs/0008-ssh-certificate-authentication.md`
- `docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md`
- `docs/adr/0021-phase-1-negotiation-profile.md`
- `docs/adr/0024-phase-1-log-event-schema.md`
- `docs/adr/0031-required-status-checks-commit-lint-and-openssh-interop.md`
- `docs/adr/0035-ml-dsa-crate-rustcrypto.md`
- `docs/adr/0036-dalek-3x-coordinated-bump.md`
- `docs/adr/0040-refuse-authorized-keys-options-until-enforced.md`
- `docs/adr/0050-accept-openssh-user-certificates.md`
- `docs/adr/0051-certificate-audit-fields.md`
- `docs/adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md`
- `docs/adr/0068-account-mode-conformance-cases-run-as-root-in-the-gate-image.md`
- `docs/adr/0069-threat-model-text-for-account-mode.md`
- `docs/adr/0072-account-mode-documents-and-superseded-decisions.md`
- `docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md`
- `crates/quantumssh-core/Cargo.toml`
- `crates/quantumssh-core/src/account.rs`
- `crates/quantumssh-core/src/admission.rs`
- `crates/quantumssh-core/src/auth.rs`
- `crates/quantumssh-core/src/cert.rs`
- `crates/quantumssh-core/src/composite.rs`
- `crates/quantumssh-core/src/exec.rs`
- `crates/quantumssh-core/src/host_key.rs`
- `crates/quantumssh-core/src/kex.rs`
- `crates/quantumssh-core/src/server.rs`
- `crates/quantumssh-core/src/transport.rs`
- `crates/quantumssh-core/src/wire.rs`
- `crates/quantumssh-core/tests/accept.rs`
- `crates/quantumssh/src/account_mode.rs`
- `crates/quantumssh/src/config.rs`
- `crates/quantumssh/src/main.rs`
- `crates/quantumssh/tests/sftp.rs`
- `tests/interop/cases.sh`
- `tests/interop/CASES.md`
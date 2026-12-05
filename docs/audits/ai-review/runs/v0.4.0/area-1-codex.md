Tool: codex-cli 0.173.0; model: gpt-6.1-sol; effort: xhigh; date: 2026-12-04T01:59:30Z to 2026-12-04T02:16:06Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 4bbfa798a4cbd61316b0d64d70ab589b3e0bb7c205d830510204710baa17e133

1. **Location:** `crates/quantumssh-core/src/host_key.rs:456–460`

   **Claim:** `base64_decode` copies the private-key Base64 text into an ordinary `Vec<u8>` named `trimmed`, which is freed without zeroization. This leaves recoverable copies of both host-key seeds in freed heap memory, violating `CLAUDE.md`’s key-erasure rule and threat-model §4.3; the surrounding `Zeroizing` buffers and stack wipe do not erase this allocation.

   **Reach:** Normal startup calls `main.rs`’s `run` → `load_host_key` → `HostKey::from_openssh_pem` → `base64_decode`. Even a valid key creates and discards this copy before the server starts accepting connections. A subsequent memory-disclosure defect could expose the residual seeds; exploitation requires that separate memory-read capability.

   **Severity:** Medium — weakens the claimed key-erasure mitigation without independently crossing a trust boundary.

   **Confidence:** High. The allocation and absence of zeroization are explicit in the source. Inspecting the freed allocation after loading a known key would confirm actual retention under the release allocator; no code was run.

## Files read

Files inspected in full or in part, including targeted searches:

```text
CLAUDE.md
SECURITY.md
docs/threat-model.md
Cargo.toml
crates/quantumssh-core/Cargo.toml
crates/quantumssh-core/src/wire.rs
crates/quantumssh-core/src/kex.rs
crates/quantumssh-core/src/transport.rs
crates/quantumssh-core/src/cipher.rs
crates/quantumssh-core/src/host_key.rs
crates/quantumssh-core/src/composite.rs
crates/quantumssh-core/src/server.rs
crates/quantumssh-core/src/channel.rs
crates/quantumssh-core/src/lib.rs
crates/quantumssh/src/main.rs
crates/quantumssh/src/keygen.rs
crates/quantumssh/src/account_mode.rs
docs/adr/0021-phase-1-negotiation-profile.md
docs/adr/0026-phase-1-rekeying-policy.md
docs/adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md
docs/adr/0061-wipe-the-stack-below-the-transport-ciphers.md
docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md
docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md
docs/rfcs/0012-composite-host-key-cutover.md
```
Tool: codex-cli 0.173.0; model: gpt-6.1-sol; effort: xhigh; date: 2026-12-04T02:25:25Z to 2026-12-04T02:29:42Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: a3d594166005f6b1b5df3c7dcb0ceb3aa6fc0f39cef2f4679fa8d5a8a13a0ada

1. **Location:** `crates/quantumssh-core/src/channel.rs:1077–1082`

   **Claim:** Empty `CHANNEL_DATA` packets consume no inbound window credit but each appends a `Vec` entry to `pre_exec_stdin`. Before a child starts, this queue never drains, allowing unbounded memory growth in the shared server process despite ADR-0023’s per-channel memory bound and threat model §2.8’s resource discipline.

   **Reach:** A peer completes key exchange, authenticates, and opens a `session` channel. It sends repeated `CHANNEL_DATA` packets addressed to channel 0 with a zero-length string, without requesting `exec`, `shell`, or `subsystem`. The parser accepts them, `take_inbound` subtracts zero, and the deque grows with every packet. The authenticated session has no timeout, and rekeying preserves the deque.

   **Severity:** Medium — bypasses the claimed resource bound; exploitation requires authentication.

   **Confidence:** High. The parser, accounting, enqueue operation, and child-dependent drain establish the defect statically. A bounded protocol replay measuring queue length or resident memory would confirm runtime growth; none was run.

## Files read

- `CLAUDE.md`
- `SECURITY.md`
- `docs/threat-model.md`
- `crates/quantumssh-core/src/channel.rs`
- `crates/quantumssh-core/src/exec.rs`
- `crates/quantumssh-core/src/pty.rs`
- `crates/quantumssh-core/src/sftp.rs`
- `crates/quantumssh-core/src/server.rs`
- `crates/quantumssh-core/src/transport.rs`
- `crates/quantumssh-core/src/wire.rs`
- `crates/quantumssh-core/src/session_helper.rs`
- `crates/quantumssh/src/main.rs`
- `contrib/systemd/quantumssh-account-mode.service`
- `docs/adr/0023-phase-1-channel-layer-scope.md`
- `docs/adr/0024-phase-1-log-event-schema.md`
- `docs/adr/0038-phase-2-interactive-pty-sessions.md`
- `docs/adr/0041-sftp-v3-server-in-a-re-exec-helper.md`
- `docs/adr/0042-exec-finished-channel-byte-counts.md`
- `docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md`
- `docs/adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md`
- `docs/rfcs/0013-sftp-subsystem.md`
- `docs/rfcs/0014-audit-log-schema-v1.md`
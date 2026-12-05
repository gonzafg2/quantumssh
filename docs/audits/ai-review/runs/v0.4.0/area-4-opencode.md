Tool: opencode opencode v2.4.4; model: opencode-go/deepseek-v4-pro; effort: model default; date: 2026-12-04T02:30:07Z to 2026-12-04T02:39:03Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: a3d594166005f6b1b5df3c7dcb0ceb3aa6fc0f39cef2f4679fa8d5a8a13a0ada

I've completed a thorough review of area 4. Here are my findings.

## Summary of analysis against the four questions

1. **Window/packet arithmetic and buffering** (`channel.rs`): `take_inbound` uses `checked_sub`, `add_out_window` uses `checked_add` capped at `u32::MAX`, `send_size` caps at `min(out_window, out_max_pkt, MAX_PACKET)`. Inbound buffering is bounded by `INITIAL_WINDOW` (2 MiB) in every state (pre-exec `VecDeque`, running `pending_stdin`), and deferred re-key messages are capped at `MAX_DEFERRED` (64). No overflow or unbounded buffering found.
2. **SFTP paths** (`sftp.rs`): the helper passes paths to the OS unconfined, deliberately — threat model §5.4.5 and ADR-0077 state there is no `ChrootDirectory` counterpart and the account's own permissions are the only confinement. Not a defect.
3. **Terminal modes / exec** (`channel.rs`): `exec`/`shell` gated on `Idle`; `pty-req` gated on `pty_permitted && Idle && pty.is_none() && (helper||launcher) && valid_term`; `env` is refused; `subsystem` gated on `sftp`/`Idle`/no-PTY/helper. Modes and TERM are bounded (`TERM_BOUND`=64, `MODES_BOUND`=1024) and parsed safely. `pty_permitted` is correctly derived in `auth.rs` (bare key `true`, cert `permit_pty`).
4. **Audit fields**: both `emit_started` and `emit_finished` carry `authenticated_identity` and `executing_uid` as separate structured fields and `command` as a structured field (`command = %command`), with the message a literal `"exec.started"`/`"exec.finished"`.

No Critical/High/Medium/Low security finding in area 4.

## Findings

1. **Location:** `crates/quantumssh-core/src/sftp.rs:1475`
   **Claim:** The inline test `expand_path_handles_tilde_forms` asserts `server.expand(b"~//x") == cwd.join("x")`, but `expand` (sftp.rs:581-588) returns `cwd` concatenated with `"/" + rest`, i.e. `cwd//x` for `~//x`, while `cwd.join("x")` is `cwd/x`. On Unix `PathBuf` equality is byte-wise, so the two are unequal and the assertion would fail. The `expand` implementation itself is intentional and correct (matching OpenSSH's `"%s/%s"` concatenation, per the comment), so this is a test defect, not a shipped-code defect.
   **Reach:** Fault only — reached by `cargo test` during build/CI, not from the network. The function only feeds the `expand-path@openssh.com` NAME reply (an informational path echo), and the real `expand-path` handler runs the result through `realpath`, which collapses the double slash.
   **Severity:** Informational (no security impact).
   **Confidence:** Medium — the Rust slice/`PathBuf` semantics are unambiguous, but I could not run the test (running is prohibited). `cargo test -p quantumssh-core sftp::tests::expand_path_handles_tilde_forms` would confirm or refute.

## Files read

- `docs/threat-model.md`
- `CLAUDE.md`
- `SECURITY.md`
- `crates/quantumssh-core/src/channel.rs`
- `crates/quantumssh-core/src/exec.rs`
- `crates/quantumssh-core/src/pty.rs`
- `crates/quantumssh-core/src/sftp.rs`
- `crates/quantumssh-core/src/wire.rs` (to verify `Reader::string` bounds)
- `crates/quantumssh-core/src/auth.rs` (partial — `pty_permitted` derivation)
- `crates/quantumssh-core/src/server.rs` (partial — post-auth "un-timed" channel phase)

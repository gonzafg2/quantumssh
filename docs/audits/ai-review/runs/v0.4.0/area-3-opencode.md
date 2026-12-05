Tool: opencode opencode v2.4.4; model: opencode-go/deepseek-v4-pro; effort: model default; date: 2026-12-04T02:18:23Z to 2026-12-04T02:30:06Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: ed7f83d5168b08b2951fe8fd0c6bbb050a2ba89a883e732cdfccbe09e279a1f8

I've completed a thorough review of area 3 against its questions, the threat-model sections it answers to (§2.5, §4.2, §4.5, §8.12), and the governing RFCs/ADRs (RFC-0019/0020/0021, ADR-0063–0074). Here is my result.

## No finding in area 3.

The account-mode privilege boundary is implemented as its decisions specify, and each review question checks out against the code:

**Who can reach the launcher / unlisted accounts.** The launcher's only input is the `SOCK_SEQPACKET` socket pair whose far end is the network server's stdin (`runtime.rs:start_server`). The root parser (`launcher/mod.rs:parse_request`) is bounded (record ≤ 36 KiB, account ≤ 256 bytes, command ≤ 35 000, TERM ≤ 64 with `valid_term`, modes ≤ 1024 via `pty::Modes::parse`), and `Launcher::start` refuses any name not in the startup list (`runtime.rs:259`, `NotListed`) before resolving it. A malformed record kills the server and fails closed (`runtime.rs:179-185`).

**Identity change.** The helper runs `set_thread_groups` → `set_thread_res_gid` → `set_thread_res_uid`, then `dropped()` (`session_helper.rs:274-301`) reads back UID/GID/groups, requires empty permitted/effective/inheritable capability sets, and proves the saved IDs are non-root by the failed `setresuid(0)`/`setresgid(0)` probes. The `(uid_t)-1` "leave unchanged" sentinel is rejected in both the account parser (`account.rs:id`) and the helper argument parser (`session_helper.rs:id`).

**No privileged fd/env/keyring reaches the session.** The helper's fds are only the pipes or the PTY slave; every launcher fd (socketpair, listener, pipe ends, PTY) is `CLOEXEC`. The environment is `env_clear()` then the RFC-0020 §5 set (`HOME`/`USER`/`LOGNAME`/`SHELL`/`PATH`, plus `TERM` and launcher `LANG`/`LC_*`), so `$NOTIFY_SOCKET` and the server's environment never cross. Each session joins a fresh session keyring after the drop, with the ADR-0074 §2 fail-closed probe (`session_helper.rs:own_session_keyring`).

**Server acting for an unauthenticated identity.** The launcher deliberately does not verify authentication — RFC-0020 §3 and threat-model §4.2/§7 state this residual (a compromised server reaches every listed account, never UID 0, never an unlisted account). This is the documented design, not a defect, and the code matches it: UID 0 and the service UID are refused at startup (`account_mode.rs:check_as_root`) and re-checked per session (`runtime.rs:263`).

**The unit.** `quantumssh-account-mode.service` has `Type=notify`, `NotifyAccess=main`, no `User=`, no `NoNewPrivileges=`, `KillMode=mixed`, and `--require-account-mode`, matching RFC-0020 §8 and ADR-0067; `$NOTIFY_SOCKET` is absent from the server's and sessions' environments, so only the launcher (main process) can notify systemd.

I note two behaviors that are deliberately stricter than a stock system but are explicitly documented and fail closed, so I do not report them: the `/etc/group` "names the account" rule matching any field (ADR-0071 §3, which can make an account unreachable on an unrelated malformed group line), and the launcher's acceptance of the authenticated server's `start` requests (the RFC-0020 residual).

## Files read

- `docs/threat-model.md`
- `CLAUDE.md`
- `SECURITY.md`
- `crates/quantumssh-core/src/launcher/mod.rs`
- `crates/quantumssh-core/src/launcher/client.rs`
- `crates/quantumssh-core/src/launcher/runtime.rs`
- `crates/quantumssh-core/src/session_helper.rs`
- `crates/quantumssh-core/src/account.rs`
- `crates/quantumssh/src/account_mode.rs`
- `contrib/systemd/quantumssh-account-mode.service`
- `docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md`
- `docs/rfcs/0020-privilege-separation-root-launcher-and-session-helper.md`
- `docs/adr/0063-launcher-protocol-seqpacket-socket-pair-ssh-wire-encoding.md`
- `docs/adr/0064-sessions-in-the-launcher-identifiers-pty-allocation-ending-and-reaping.md`
- `docs/adr/0065-session-helper-identity-change-checks-and-environment.md`
- `docs/adr/0066-account-mode-start-readiness-and-stop.md`
- `docs/adr/0067-account-mode-systemd-unit.md`
- `docs/adr/0070-account-sections-grammar-and-startup-errors.md`
- `docs/adr/0071-passwd-and-group-parser-bounds-and-malformed-lines.md`
- `docs/adr/0074-each-account-mode-session-joins-its-own-session-keyring.md`
- `crates/quantumssh/src/main.rs`
- `crates/quantumssh/src/config.rs`
- `crates/quantumssh/src/notify.rs`
- `crates/quantumssh-core/src/pty.rs`
- `crates/quantumssh-core/src/wire.rs` (partial — `Reader`)
- `crates/quantumssh-core/src/exec.rs` (partial — `wait_exit`, `kill_group`)
- `crates/quantumssh-core/src/auth.rs` (partial — `AccountMode`, `AccountKeys`, `load_account`, `read_account`)
- `crates/quantumssh-core/src/lib.rs` (module declarations)

Tool: agy 1.5.23; model: gemini-4-neon-xhigh; effort: xhigh (in the model ID); date: 2026-12-04T03:42:23Z to 2026-12-04T04:00:49Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: a3d594166005f6b1b5df3c7dcb0ceb3aa6fc0f39cef2f4679fa8d5a8a13a0ada

# QuantumSSH Security Review — Area 4 (The Session Layer)

Reviewed at commit `69bdcc75db128e576638cbc278e67930a1b7dddd` (`v0.4.0`).

---

### 1. Unbounded memory allocation via zero-length `SSH_MSG_CHANNEL_DATA` packets in `ChannelState::Idle`

- **Location:** [`crates/quantumssh-core/src/channel.rs:1077-1082`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1077-L1082) (field [`pre_exec_stdin`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L193); drained at [`crates/quantumssh-core/src/channel.rs:536-538`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L536-L538))
- **Claim:** In `ChannelState::Idle`, `Driver::on_channel_data` pushes every received `SSH_MSG_CHANNEL_DATA` payload into `self.pre_exec_stdin: VecDeque<Vec<u8>>` without skipping zero-length chunks or bounding the queue length, so zero-length packets consume zero inbound window credit while growing server heap memory without bound. Even for 1-byte chunks, storing each packet as a separate `Vec<u8>` instead of coalescing lets a single 2 MiB window allocate ~48 MiB of `VecDeque` entries plus 2,097,152 individual heap blocks, breaking ADR-0023's per-channel memory bound.
- **Reach:**
  1. A remote peer connects to the TCP listener (`server.rs`), completes the hybrid KEX, and authenticates via `ssh-userauth`.
  2. [`run_connection`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/server.rs#L514-L517) clears the handshake timeout and enters [`channel::drive`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L337) (un-timed).
  3. The peer sends `SSH_MSG_CHANNEL_OPEN` for `"session"`, transitioning `d.state` to `ChannelState::Idle` with `in_window = INITIAL_WINDOW` (2 MiB), and sends no `exec`, `shell`, or `subsystem` request.
  4. The peer repeatedly sends `SSH_MSG_CHANNEL_DATA` packets targeting channel `0` with a 0-byte `data` string (9-byte payload).
  5. [`parse_channel_data`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1454-L1459) accepts the 0-byte string; [`take_inbound`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1492-L1496) computes `in_window.checked_sub(0)` and leaves `self.in_window` unchanged.
  6. Line 1082 executes `self.pre_exec_stdin.push_back(data.to_vec())`, appending a 24-byte `Vec<u8>` header (on 64-bit) to `VecDeque` per packet. Within a single 1 GiB re-key window (~1.19 × 10⁸ empty packets), `pre_exec_stdin` grows to capacity 2²⁷ (3.0 GiB, peaking at 4.5 GiB during doubling reallocation), and completing re-keys allows unbounded growth until OOM terminates the shared `quantumssh` server process—ending service for every user (and in account mode causing the root launcher at [`launcher/runtime.rs:141,190`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/launcher/runtime.rs#L141) to call `launcher.end_all()` and kill every other account's active sessions).
- **Severity:** Medium
- **Confidence:** high — directly observable in [`channel.rs:1077-1082`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1077-L1082) and [`take_inbound`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1492-L1496). A unit or integration test sending empty `SSH_MSG_CHANNEL_DATA` packets in `Idle` and observing `pre_exec_stdin.len()` grow while `in_window` stays equal to `INITIAL_WINDOW` confirms it.

---

### 2. Server-initiated re-keying is disabled in `ChannelState::BeforeOpen` and `ChannelState::ServerClosed`, allowing ADR-0026 bypass and ChaCha20-Poly1305 nonce reuse on `u32` sequence-number wrap

- **Location:** [`crates/quantumssh-core/src/channel.rs:365-372`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L365-L372) and [`crates/quantumssh-core/src/channel.rs:396-403`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L396-L403)
- **Claim:** `channel::drive` only calls `session.begin_rekey()` and arms `session.rekey_wake_at()` in `Running`, `Idle`, and `Draining`, leaving server-initiated re-keying completely disabled in the un-timed `BeforeOpen` and `ServerClosed` states. An authenticated peer staying in either state can bypass the 1 GiB / 1 hour / 2³¹-packet re-key limits of ADR-0026 indefinitely and wrap `seq_rx` and `seq_tx` (`u32::wrapping_add(1)`) back to `0` under the same session keys, causing direct `(key, nonce)` and Poly1305 one-time-key reuse under `chacha20-poly1305@openssh.com` (and tripping `debug_assert_eq!` in debug builds under `aes256-gcm@openssh.com`).
- **Reach:**
  1. A peer completes KEX (negotiating `chacha20-poly1305@openssh.com`, the first-preference cipher) and authenticates, entering [`channel::drive`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L337) in `ChannelState::BeforeOpen` with no timeout.
  2. Either (a) before opening a session channel (`BeforeOpen`), or (b) after a command finishes and [`send_terminal`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L584-L610) moves `d.state` to `ChannelState::ServerClosed` while the peer withholds its own `SSH_MSG_CHANNEL_CLOSE`, the peer repeatedly sends `SSH_MSG_GLOBAL_REQUEST` with `want_reply = true` (or rejected `SSH_MSG_CHANNEL_OPEN` / `SSH_MSG_IGNORE` frames; in `ServerClosed`, also `SSH_MSG_CHANNEL_REQUEST` with `want_reply = true`).
  3. [`handle_inbound`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L717-L738) replies with `SSH_MSG_REQUEST_FAILURE` (`[82]`) via `session.write_packet(...)`, advancing `seq_rx` ([`transport.rs:962`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/transport.rs#L962)) and `seq_tx` ([`transport.rs:1641`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/transport.rs#L1641)) while `d.state` remains `BeforeOpen` or `ServerClosed`.
  4. On every loop turn, lines 365–372 skip `session.begin_rekey()` and lines 396–403 set `rekey_wake = None`.
  5. After 2³² packets, `seq_rx` and `seq_tx` wrap modulo 2³² without re-keying; [`ChaCha20Poly1305Openssh`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/cipher.rs#L315-L378) derives the 64-bit nonce solely from `u64::from(seqnr)`, reusing the header keystream, main keystream, and Poly1305 key from earlier packets (in `ServerClosed`, encrypting known-plaintext `SSH_MSG_REQUEST_FAILURE` frames under the same nonces used for earlier session stdout). Under `aes256-gcm@openssh.com`, `Aes256GcmOpenssh::seal`/`open` ([`cipher.rs:433,468`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/cipher.rs#L433)) compare the 64-bit `invocation` delta against `u64::from(seqnr)` and panic in debug builds at 2³².
- **Severity:** Medium
- **Confidence:** high — directly established by [`channel.rs:365-372, 396-403`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L365-L403), [`transport.rs:210-216, 962, 1641`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/transport.rs#L210-L216), and [`cipher.rs:315-378`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/cipher.rs#L315-L378). An integration test with small `RekeyThresholds` sending `SSH_MSG_GLOBAL_REQUEST` in `BeforeOpen` or `ServerClosed` confirms that `begin_rekey()` never triggers.

---

### 3. `biased;` `tokio::select!` and uncapped inline frames in `pass_to_channel` can starve `rekey_deadline` during a server-initiated re-key

- **Location:** [`crates/quantumssh-core/src/channel.rs:287-311`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L287-L311) and [`crates/quantumssh-core/src/channel.rs:409-461`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L409-L461)
- **Claim:** During a server-initiated re-key (`RekeyPhase::SentKexInit`), `Driver::pass_to_channel` processes `SSH_MSG_CHANNEL_DATA`, `SSH_MSG_CHANNEL_WINDOW_ADJUST`, and `SSH_MSG_CHANNEL_EOF` inline with no packet-count cap, while `channel::drive` checks `rekey_deadline` only as the fourth arm of a `biased;` `tokio::select!` beneath `session.read_packet()` (recreating the `Sleep` future on every loop turn). A peer that continuously streams zero-effect inline frames can prevent `rekey_deadline` from being polled when ready, weakening ADR-0026's completion deadline and keeping `seq_rx` advancing while `rekey_due()` is suppressed.
- **Reach:**
  1. An authenticated peer opens a `"session"` channel and triggers a server-initiated re-key (crossing the byte, time, or packet threshold in `Idle`, `Running`, or `Draining`), so `session.begin_rekey()` moves the transport to `RekeyPhase::SentKexInit` and sets `rekey_deadline` (`now + handshake_timeout`).
  2. Instead of answering with `SSH_MSG_KEXINIT`, the peer continuously streams `SSH_MSG_CHANNEL_WINDOW_ADJUST` (`add = 0`), `SSH_MSG_CHANNEL_EOF`, or empty `SSH_MSG_CHANNEL_DATA` packets fast enough to keep the TCP receive buffer non-empty.
  3. On each iteration of `drive()`, `session.rekey_active()` is `true`, so lines 351–384 perform no deadline check and enter [`tokio::select! { biased; ... }`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L409-L461).
  4. Arm 1 (`pkt = session.read_packet()`) runs first, returns `Poll::Ready` immediately while data is queued, routes through `step_rekey` → `RekeyStep::PassToChannel` → [`pass_to_channel`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L297-L301) → `handle_inbound` → `Ok(())` (bypassing `MAX_DEFERRED`), and drops the freshly created `sleep_until_opt(rekey_deadline)` future without ever polling arm 4.
  5. When `read_packet()` eventually exhausts Tokio's per-poll cooperative scheduling budget (128 ops), arm 1 returns `Poll::Pending` with 0 remaining coop budget; subsequent Tokio leaf futures (`out_rx`, `consumed_rx`, and a freshly constructed `Sleep`) also yield `Poll::Pending` on the exhausted budget, and on the next scheduler turn the fresh budget is again consumed by arm 1 first because of `biased;`. (Even without coop starvation, if an operator sets a very large `handshake_timeout`, `pass_to_channel` places no packet cap on inline frames while `rekey_due()` is disabled.)
- **Severity:** Medium
- **Confidence:** medium — the missing loop-header `Instant::now() >= deadline` check, the `biased;` arm order, and the uncapped inline branch in `pass_to_channel` are directly visible in `channel.rs`; confirming indefinite starvation of `rekey_deadline` specifically depends on `tokio` 1.51's `Sleep::poll` consulting the cooperative budget before resolving a freshly constructed past-deadline timer, which an integration test streaming `SSH_MSG_CHANNEL_WINDOW_ADJUST(0)` past `completion_deadline` during a server-initiated re-key would confirm or refute.

---

### 4. `exec::spawn_remote` disarms `EndGuard` before fallible descriptor registration, leaving a started account-mode session running on fault until connection close

- **Location:** [`crates/quantumssh-core/src/exec.rs:1008-1053`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L1008-L1053)
- **Claim:** After the root launcher returns `Reply::Started`, `exec::spawn_remote` disarms `Started::guard` (`EndGuard`) before running the fallible `ioctl_fionbio`, `AsyncFd::with_interest`, and `pipe::{Sender,Receiver}::from_owned_fd` calls. If any of those calls fails, `spawn_remote` returns `Err` without sending `Request::End` to the launcher, leaving the newly started remote session running and occupying a launcher `max_sessions` slot until the peer disconnects or shutdown drops `ChildScope`.
- **Reach:**
  1. In account mode, an authenticated peer starts an `exec`, `shell`, or `sftp` session via `Driver::start` → `remote_start` → [`exec::spawn_remote`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L988).
  2. The root launcher spawns the session helper as the target account and replies `Reply::Started { session: id, uid }` with its master or stdio file descriptors (`launcher/runtime.rs:235-245`).
  3. At [`exec.rs:1009-1010`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L1009-L1010), `spawn_remote` pushes `id` into `scope.remote` and calls `guard.disarm()`.
  4. A local kernel/epoll/descriptor registration fault causes `?` to return `Err` at line 1019, 1025, 1038, 1039, or 1040 (unlike the `_ =>` arm at line 1050, which explicitly calls `client.end(id)`). Because `guard` was already disarmed, `EndGuard::drop` sends nothing to the launcher.
  5. [`Driver::start`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1044-L1050) records `exit_status = Some(127)`, sends `exit-status 127`, `CHANNEL_EOF`, and `CHANNEL_CLOSE`, and enters `ServerClosed`. If the peer holds the connection open without sending `CHANNEL_CLOSE`, `ChildScope::drop` does not run until disconnect or shutdown, so the remote session continues executing as the target account despite the reported spawn failure.
- **Severity:** Low
- **Confidence:** high — directly visible in [`exec.rs:1008-1053`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L1008-L1053) and [`channel.rs:1044-1050`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1044-L1050). A unit test injecting a descriptor that fails `from_owned_fd` or `AsyncFd::with_interest` confirms no `Request::End` is sent until `ChildScope` is dropped.

---

### 5. `ChildIo.master` stays open and channel replies/window adjusts remain active in `ChannelState::ServerClosed`

- **Location:** [`crates/quantumssh-core/src/channel.rs:359`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L359), [`crates/quantumssh-core/src/channel.rs:805-844`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L805-L844), [`crates/quantumssh-core/src/channel.rs:950-982`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L950-L982), and [`crates/quantumssh-core/src/exec.rs:170`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L170) ([`ChildIo::discard_output`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L202-L207))
- **Claim:** When a PTY session leader exits normally, `pump_pty` drops its `Arc` clone of the master fd, but `Driver::child` retains `ChildIo.master` until `Driver` drops on client close, delaying the PTY master close and hang-up promised by ADR-0038 §7. In addition, `on_channel_request`, `on_window_change`, and `replenish_window` do not suppress channel traffic in `ChannelState::ServerClosed`, allowing `tcsetwinsize` (`SIGWINCH`) on the still-open master and emitting `SSH_MSG_CHANNEL_SUCCESS`, `SSH_MSG_CHANNEL_FAILURE`, or `SSH_MSG_CHANNEL_WINDOW_ADJUST` after `SSH_MSG_CHANNEL_CLOSE` (against RFC 4254 §5.3 and ADR-0023's half-close discard rule).
- **Reach:**
  1. An authenticated peer opens a `"session"` channel, requests a PTY (`pty-req`), and starts a shell or `exec` command that leaves a background process holding the PTY slave open before the session leader exits.
  2. When the leader exits, `Reaper` signals `on_exit`, [`pump_pty`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs#L749-L756) drains the master and returns (dropping one `Arc`), and [`send_terminal`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L584-L610) sends `exit-status`/`exit-signal`, `CHANNEL_EOF`, and `CHANNEL_CLOSE`, transitioning `d.state` to `ChannelState::ServerClosed`.
  3. Because `ChildIo::discard_output` (which clears `master`) is only called on early client close ([`channel.rs:1166`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L1166)) and `d.child` is never cleared on normal exit, the master fd remains open as long as the peer withholds `SSH_MSG_CHANNEL_CLOSE`, so surviving slave holders do not receive `SIGHUP`.
  4. While in `ServerClosed`, sending `SSH_MSG_CHANNEL_REQUEST("window-change", want_reply=true)` hits [`channel.rs:978`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L978) (`child.resize(size)`), delivering `SIGWINCH` and replying `SSH_MSG_CHANNEL_SUCCESS`; any other `SSH_MSG_CHANNEL_REQUEST` with `want_reply = true` replies `SSH_MSG_CHANNEL_FAILURE`; and if `consumed_rx` still held >= 1 MiB of uncollected stdin acks when [`ready_to_close`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L576-L578) fired, [`replenish_window`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs#L558-L573) emits `SSH_MSG_CHANNEL_WINDOW_ADJUST` after `SSH_MSG_CHANNEL_CLOSE`.
- **Severity:** Informational
- **Confidence:** high — directly verified by inspecting all uses of `ChildIo.master`, `Driver.child`, `on_channel_request`, `on_window_change`, and `replenish_window`. An integration test that spawns a PTY session leaving a slave-holding child, lets the leader exit, withholds client `CHANNEL_CLOSE`, and sends `window-change` (`want_reply = true`) confirms both the open master and the post-`CLOSE` `SSH_MSG_CHANNEL_SUCCESS` reply.

---

## Files read

- [`Cargo.toml`](file://~/stage1/clones/agy-area-4/Cargo.toml)
- [`CLAUDE.md`](file://~/stage1/clones/agy-area-4/CLAUDE.md)
- [`SECURITY.md`](file://~/stage1/clones/agy-area-4/SECURITY.md)
- [`crates/quantumssh-core/Cargo.toml`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/Cargo.toml)
- [`crates/quantumssh-core/src/auth.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/auth.rs) (lines 1–800)
- [`crates/quantumssh-core/src/cert.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/cert.rs)
- [`crates/quantumssh-core/src/channel.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/channel.rs)
- [`crates/quantumssh-core/src/cipher.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/cipher.rs) (lines 1–550)
- [`crates/quantumssh-core/src/exec.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/exec.rs)
- [`crates/quantumssh-core/src/launcher/client.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/launcher/client.rs)
- [`crates/quantumssh-core/src/launcher/mod.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/launcher/mod.rs)
- [`crates/quantumssh-core/src/launcher/runtime.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/launcher/runtime.rs)
- [`crates/quantumssh-core/src/lib.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/lib.rs)
- [`crates/quantumssh-core/src/pty.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/pty.rs)
- [`crates/quantumssh-core/src/server.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/server.rs)
- [`crates/quantumssh-core/src/session_helper.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/session_helper.rs)
- [`crates/quantumssh-core/src/sftp.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/sftp.rs)
- [`crates/quantumssh-core/src/transport.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/transport.rs)
- [`crates/quantumssh-core/src/wire.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh-core/src/wire.rs) (lines 1–800)
- [`crates/quantumssh/Cargo.toml`](file://~/stage1/clones/agy-area-4/crates/quantumssh/Cargo.toml)
- [`crates/quantumssh/src/account_mode.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh/src/account_mode.rs)
- [`crates/quantumssh/src/log_fields.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh/src/log_fields.rs)
- [`crates/quantumssh/src/log_json.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh/src/log_json.rs)
- [`crates/quantumssh/src/main.rs`](file://~/stage1/clones/agy-area-4/crates/quantumssh/src/main.rs)
- [`docs/adr/0023-phase-1-channel-layer-scope.md`](file://~/stage1/clones/agy-area-4/docs/adr/0023-phase-1-channel-layer-scope.md)
- [`docs/adr/0024-phase-1-log-event-schema.md`](file://~/stage1/clones/agy-area-4/docs/adr/0024-phase-1-log-event-schema.md)
- [`docs/adr/0038-phase-2-interactive-pty-sessions.md`](file://~/stage1/clones/agy-area-4/docs/adr/0038-phase-2-interactive-pty-sessions.md) (lines 1–753)
- [`docs/adr/0041-sftp-v3-server-in-a-re-exec-helper.md`](file://~/stage1/clones/agy-area-4/docs/adr/0041-sftp-v3-server-in-a-re-exec-helper.md)
- [`docs/adr/0042-exec-finished-channel-byte-counts.md`](file://~/stage1/clones/agy-area-4/docs/adr/0042-exec-finished-channel-byte-counts.md)
- [`docs/adr/0046-audit-log-schema-v1-supersessions-and-encoder.md`](file://~/stage1/clones/agy-area-4/docs/adr/0046-audit-log-schema-v1-supersessions-and-encoder.md)
- [`docs/adr/0050-accept-openssh-user-certificates.md`](file://~/stage1/clones/agy-area-4/docs/adr/0050-accept-openssh-user-certificates.md)
- [`docs/adr/0064-sessions-in-the-launcher-identifiers-pty-allocation-ending-and-reaping.md`](file://~/stage1/clones/agy-area-4/docs/adr/0064-sessions-in-the-launcher-identifiers-pty-allocation-ending-and-reaping.md)
- [`docs/adr/0065-session-helper-identity-change-checks-and-environment.md`](file://~/stage1/clones/agy-area-4/docs/adr/0065-session-helper-identity-change-checks-and-environment.md)
- [`docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md`](file://~/stage1/clones/agy-area-4/docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md)
- [`docs/adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md`](file://~/stage1/clones/agy-area-4/docs/adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md)
- [`docs/rfcs/0013-sftp-subsystem.md`](file://~/stage1/clones/agy-area-4/docs/rfcs/0013-sftp-subsystem.md)
- [`docs/rfcs/0014-audit-log-schema-v1.md`](file://~/stage1/clones/agy-area-4/docs/rfcs/0014-audit-log-schema-v1.md)
- [`docs/threat-model.md`](file://~/stage1/clones/agy-area-4/docs/threat-model.md)

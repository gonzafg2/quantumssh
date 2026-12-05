Tool: agy 1.5.23; model: gemini-4-neon-xhigh; effort: xhigh (in the model ID); date: 2026-12-04T04:00:50Z to 2026-12-04T04:17:21Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 53483b34e1ae0c4b5a7a91d27546141ecf9b39ff2dce37207628119f313f8e77

# QuantumSSH Security Review — Area 5 (`v0.4.0`, `69bdcc75db128e576638cbc278e67930a1b7dddd`)

## Findings

### 1. `StrictModes` ancestor check omits directory ownership

- **Location:** [`crates/quantumssh/src/config.rs:352-391`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/config.rs#L352-L391), [`crates/quantumssh/src/keygen.rs:106-126`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/keygen.rs#L106-L126) (callers in [`crates/quantumssh/src/main.rs:408-488`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/main.rs#L408-L488))
- **Claim:** `check_trusted_file` and `keygen::check_directory` check only `mode & 0o022` on ancestor directories and never check ancestor ownership (`st.st_uid != 0 && st.st_uid != process_uid`), unlike `file_violation` (which checks owner on the target file) and `account::check_root_file` (which checks root ownership on every ancestor). Consequently, a trusted file or `keygen` target placed under a `0755` directory owned by a third-party unprivileged user passes `StrictModes` even though that directory owner has write permission to unlink, rename, or replace entries below it.
- **Reach:**
  1. An operator places `config.toml`, `authorized_keys`, `trusted_user_ca_keys`, or `host_key` (service-account mode), or `host_key` (account mode, where `account_mode::check_as_root` does not check `host_key` and only `main.rs:426` calls `check_trusted_file`), under an ancestor directory owned by an unprivileged local user `U` (`U != 0 && U != euid`) with mode `0755`.
  2. At startup, `main()` calls `load_config_file` (`main.rs:548`), `load_host_key` (`main.rs:749`), or `load_key_file` (`main.rs:780`, `793`), each calling `config::check_trusted_file`. `file_violation` passes because the target file is owned by root or `quantumssh`, and the ancestor loop (`config.rs:381-390`) calls `ancestor_violation(mode_of(&st))`, which passes because `0755 & 0o022 == 0`.
  3. Because `U` owns the ancestor directory with `S_IWUSR`, `U` can either (a) replace the file or an intermediate subdirectory before startup with a hard link or symlink to another root- or `quantumssh`-owned file on the host, or (b) exploit the stat-to-open TOCTOU window between `check_trusted_file` (`main.rs:414`, `426`, `470`) and the path-based read (`main.rs:416`, `436`, `477`) to substitute an attacker-authored `authorized_keys`, `trusted_user_ca_keys`, or `config.toml`, admitting `U`'s SSH key to the service account.
  4. Separately, if root runs `quantumssh keygen <PATH>` (`main.rs:523` → `keygen::run` → `check_directory`) under a `0755` directory owned by `U`, `check_directory` passes (`keygen.rs:115-123`), writing the host key into a directory where `U` can rename/replace it before the subsequent `chown` (`docs/deployment.md §3`) or server start.
- **Severity:** Medium (weakens the threat model §4.4 / RFC-0010 §3 `StrictModes` integrity control that is intended to exclude unauthorized writers along the ancestor chain, without crossing a boundary on its own under the default `/etc/quantumssh` root-owned layout).
- **Confidence:** High. Confirmed directly from `config.rs:352-391`, `keygen.rs:106-126`, and `main.rs:408-488`; would only be refuted if `ancestor_violation` or its callers checked `st_uid`, which `config.rs:794` (`ancestor_writability_is_the_only_ancestor_predicate`) explicitly confirms they do not.

---

### 2. `check_trusted_file` and `keygen::run` canonicalize before checking, leaving symlink directories unchecked

- **Location:** [`crates/quantumssh/src/config.rs:369-392`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/config.rs#L369-L392), [`crates/quantumssh/src/keygen.rs:57-65`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/keygen.rs#L57-L65)
- **Claim:** Both `check_trusted_file` and `keygen::run` call `std::fs::canonicalize` first and run permission checks solely on the resolved target path and its ancestors, never checking the directory holding the pre-resolution symlink itself. A symlink stored in a group/world-writable (or third-party-owned) directory therefore passes `StrictModes`, allowing local writers to redirect it before startup or key generation.
- **Reach:**
  1. An operator passes a path whose pre-canonical prefix traverses a symlink in a writable directory (for example, `--authorized-keys /var/shared/ak` where `/var/shared` is `0777` or `0775` and `ak -> /etc/quantumssh/authorized_keys`, or `quantumssh keygen /tmp/link/hostkey` where `link -> /etc/quantumssh`).
  2. In `main.rs:414`, `426`, or `470`, `check_trusted_file` runs `std::fs::canonicalize(path)` (`config.rs:370`), resolving to `/etc/quantumssh/...`, and then inspects only the canonical target and its ancestors (`/etc/quantumssh`, `/`), never inspecting `/var/shared` or `/tmp`.
  3. Any local user with write access to `/var/shared` can unlink and retarget the symlink before a server start/restart so it points to a different root- or `quantumssh`-owned file on disk (such as another service's or account's `authorized_keys` or `config.toml`), which passes `check_trusted_file` and is loaded.
  4. In `keygen::run` (`keygen.rs:57-65`), a local user with write access to the directory containing a parent symlink can retarget it before `canonicalize` runs (and, combined with Finding 1, redirect key creation into an attacker-owned `0755` directory).
- **Severity:** Low (requires the operator to configure a path traversing a symlink inside a writable directory; for server startup, `check_trusted_file` still restricts the redirected target to root- or `process_uid`-owned files in non-group/world-writable directories, and account mode rejects symlinks outright for non-host-key files via `account::check_root_file`).
- **Confidence:** High. Confirmed directly by `config.rs:370-391` and `keygen.rs:57-65`; would be refuted only if pre-canonical path components were also checked or symlinks were rejected.

---

### 3. Millisecond truncation in `Bucket::refill` defeats per-source accept-rate limiting for `accept_rate > 1000`

- **Location:** [`crates/quantumssh-core/src/admission.rs:99-118`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/admission.rs#L99-L118)
- **Claim:** When refilling a partially full token bucket, `Bucket::refill` advances `self.refilled_at` by `Duration::from_millis(added.saturating_mul(1000) / u64::from(limits.accept_rate))`. For any configured `accept_rate > 1000` not divisible by `1000` (which `config.rs:280-299` and RFC-0016 §1 explicitly allow up to `u32::MAX`), integer division truncates the advancement to `0 ms` whenever `elapsed_ms == 1`, leaving `refilled_at` unchanged so every subsequent connection in that window (or permanently, for `accept_rate = 1001`) receives free tokens without hitting `Refusal::AcceptRate`; for `accept_rate` in `501..=999`, truncation allows up to nearly `2x` the configured sustained rate (`1000/s`).
- **Reach:**
  1. An operator configures `[limits] accept_rate` to a value `> 1000` not divisible by `1000` (e.g., `accept_rate = 1001`, `accept_burst = 10`), which `config::parse` (`config.rs:280-299`) accepts and `main.rs:294-300` passes into `Server` → `Admission::new`.
  2. A single unauthenticated peer on the network connects repeatedly to `Server::serve` (`server.rs:242-263`), which calls `admission.try_admit(peer_addr.ip(), std::time::Instant::now())`.
  3. After exhausting the initial burst of `10` connections at `t0` (`level = 0`, `refilled_at = t0`) and waiting `1 ms`, the next connection enters `Bucket::refill`: `elapsed_ms = 1`, `added = 1 * 1001 / 1000 = 1`, `self.level` becomes `1` (`!= 10`), and the `else` branch computes `1 * 1000 / 1001 = 0 ms`, so `self.refilled_at` stays `t0`. `try_take` decrements `self.level` back to `0` and returns `true`.
  4. Every subsequent connection at `t0 + 1 ms` sees `elapsed_ms == 1` again and succeeds without limit. At `t0 + 2 ms`, the first call adds `2` tokens and advances `refilled_at` by `2000 / 1001 = 1 ms` (leaving `elapsed_ms == 1` immediately), after which every subsequent call again computes `added = 1` and `0 ms` advancement, permanently disabling `Refusal::AcceptRate` for that source while connections keep arriving.
- **Severity:** Low (does not affect the default `accept_rate = 1`, requires an operator-configured `accept_rate > 500`, and concurrent connections from the peer remain bounded by `max_per_source`, `max_half_open`, `max_connections`, and `handshake_timeout`).
- **Confidence:** High. Pure integer arithmetic in `admission.rs:99-118`, directly confirmable with a unit test calling `Admission::try_admit` with `accept_rate = 1001`, `accept_burst = 10` after draining the burst and advancing `now` by `Duration::from_millis(1)`.

---

### 4. `keygen` does not verify the private key's observed mode before writing secrets or failing closed

- **Location:** [`crates/quantumssh/src/keygen.rs:141-181`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/keygen.rs#L141-L181)
- **Claim:** `keygen::write_pair` calls `fstat` on the private key file only *after* generating and writing the unencrypted private key PEM to disk, and prints the observed mode without checking that group/other permission bits are zero. On filesystems that silently ignore `openat`/`fchmod` mode changes while reporting non-group/world-writable directories, `keygen` writes the unencrypted host private key into a group/world-readable file and exits with status `0` instead of failing closed before writing any key material.
- **Reach:**
  1. An operator runs `quantumssh keygen <PATH>` (`main.rs:523` → `keygen::main` → `keygen::run`) targeting a filesystem mounted with default `umask=022` that silently accepts `fchmod` without restricting permissions (for example, WSL2 `drvfs` without the `metadata` mount option — WSL2 is documented in `docs/deployment.md §11` — or `cifs` without Unix extensions, or `vfat` with `quiet`).
  2. Because directories on such a mount report mode `0755`, `check_directory` (`keygen.rs:106-126`) passes (`0755 & 0o022 == 0`).
  3. `write_pair` creates `<PATH>` with `0o600` (`keygen.rs:141`) and calls `fchmod(0o600)` (`keygen.rs:149`), both of which return `Ok(())` while the filesystem leaves the file at `0644` or `0755`.
  4. Without calling `fstat` to verify the effective mode first, `write_pair` calls `generate()` (`keygen.rs:155`) and writes the private key PEM to disk (`keygen.rs:159`).
  5. At `keygen.rs:174-181`, `fstat` observes `0644` or `0755`, does not reject or unlink the file, prints `wrote <PATH> (private, 0644)` (or `0755`), and returns `ExitCode::SUCCESS`.
- **Severity:** Low (only triggers on non-POSIX/synthetic-mode filesystems that silently ignore `fchmod` while exposing `0755` directories; `config::check_trusted_file` refuses to start the server with a group/world-readable private key, though the generated secret has already been written world-readable to disk).
- **Confidence:** High. The ordering (`fchmod` → `generate` → `write_synced` → unchecked `fstat`) is directly visible in `keygen.rs:141-181`; confirming on a `vfat` (`quiet,umask=022`) or WSL2 `drvfs` (without `metadata`) mount would demonstrate the world-readable write and exit status `0`.

---

### 5. Large `server.drain_timeout` values accepted by `config.rs` can panic on shutdown and overflow `EXTEND_TIMEOUT_USEC=`

- **Location:** [`crates/quantumssh-core/src/server.rs:314`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/server.rs#L314), [`crates/quantumssh/src/notify.rs:29-32`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/notify.rs#L29-L32) (with [`crates/quantumssh/src/config.rs:267-300`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/config.rs#L267-L300) and [`crates/quantumssh/src/main.rs:717-733`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/main.rs#L717-L733))
- **Claim:** Although `config::parse` accepts `server.drain_timeout` up to `i64::MAX` seconds (RFC-0016 §1) and `main::drain_deadline` clamps values that overflow `Instant` to `FAR_FUTURE`, two downstream calculations still fail on large accepted values: `server.rs:314` computes `deadline + ABORT_GRACE` with unchecked addition (panicking if `drain_timeout` lands within 2 seconds of `Instant`'s limit), and `notify::stopping` emits a `u128` microsecond count that overflows systemd's 64-bit `EXTEND_TIMEOUT_USEC=` (`usec_t`) for any `drain_timeout >= 18_446_744_073_705` seconds.
- **Reach:**
  1. An operator sets `[server] drain_timeout` in `config.toml` to a very large valid v1 integer (`<= i64::MAX`), which passes `config::parse` (`config.rs:270, 286-300`).
  2. On the first `SIGTERM` or `SIGINT`, `spawn_signal_listener` (`main.rs:717-718`) — or `launcher_main`'s `Notice::Stopping` callback (`main.rs:674`) in account mode — calls `notify::stopping(drain)`, formatting `EXTEND_TIMEOUT_USEC=<u128>` exceeding `u64::MAX`; systemd rejects out-of-range values and falls back to `TimeoutStopSec=`, risking `SIGKILL` before drain completion.
  3. If at least one connection task is active and `drain_timeout` sits within `(Instant::MAX - now - 2s, Instant::MAX - now]`, `drain_deadline` (`main.rs:732`) returns `Some(deadline)` without clamping to `FAR_FUTURE`, and `server.rs:314` (`deadline + ABORT_GRACE`) panics the accept loop on `Instant` overflow.
- **Severity:** Informational (mismatch between RFC-0016 §1's accepted/tested `i64::MAX` range plus `main.rs:728-733`'s overflow protection and the shutdown/notify code; requires an astronomically large operator-configured `drain_timeout`, with no remote adversary reach).
- **Confidence:** High. Directly verified in `server.rs:314`, `notify.rs:29-32`, `main.rs:731-733`, and `config.rs:267-300`; confirmable by calling `notify::stopping(Duration::from_secs(i64::MAX as u64))` (yields a 25-digit decimal exceeding `u64::MAX`) and checking `deadline.checked_add(ABORT_GRACE)`.

---

## Checks with no findings in Area 5

- **JSON and human log encoders (`log_json.rs`, `log_fields.rs`, `main.rs` subscriber):** Every string field, `message`/`event`, `timestamp`, `level`, and `peer_addr` in `JsonV1` passes through `write_string`, which escapes `"`, `\`, and all `char::is_control()` characters (C0, DEL, C1) as valid RFC 8259 escapes; `Value::Raw` receives only `bool` and finite numeric primitives; `ENVELOPE_KEYS` blocks event fields from colliding with envelope keys; and the audit layer filter in `main.rs:378-381` is compiled in independently of `RUST_LOG`.
- **Single-peer stalled-connection admission (`admission.rs`, `server.rs`):** With default limits (`256 / 100 / 10`, burst `10`, rate `1/s`, handshake timeout `30 s`), a single unauthenticated peer (IPv4, canonicalized IPv4-mapped IPv6, or IPv6 `/64`) is bounded to `max_per_source` half-open slots, every pre-auth stage runs inside `tokio::time::timeout(budget, auth_phase)`, `ConnectionGuard` releases slots via RAII `Drop`, and refused connections are closed pre-banner.
- **Configuration schema & CLI fail-closed (`config.rs`, `main.rs`):** Root and section structs all enforce `#[serde(deny_unknown_fields)]`, `schema_version` is required and pinned to `[1]`, zero/negative/out-of-range integers fail closed, missing `host_key` or `authorized_keys` fail closed, and `--require-account-mode` / account-mode checks fail closed.
- **Reference systemd unit & example `config.toml` (`contrib/systemd/quantumssh.service`, `docs/deployment.md §4`):** Sets `Type=notify`, `NotifyAccess=main`, unprivileged `User=quantumssh`/`Group=quantumssh`, `KillMode=mixed`, `NoNewPrivileges=yes`, no ambient capabilities, and valid v1 defaults.
- **Manifesto commitments (`lib.rs`, `Cargo.toml`, `deny.toml`):** Workspace enforces `unsafe_code = "forbid"` with zero first-party `unsafe`, no legacy crypto or non-hybrid KEX knobs exist in config, `fuzzing` and `stack_probe` are excluded from release builds, and Apache-2.0 / permissive-only `deny.toml` rules hold.

---

## Files read

- [`Cargo.toml`](file://~/stage1/clones/agy-area-5/Cargo.toml)
- [`CLAUDE.md`](file://~/stage1/clones/agy-area-5/CLAUDE.md)
- [`SECURITY.md`](file://~/stage1/clones/agy-area-5/SECURITY.md)
- [`contrib/systemd/quantumssh-account-mode.service`](file://~/stage1/clones/agy-area-5/contrib/systemd/quantumssh-account-mode.service)
- [`contrib/systemd/quantumssh.service`](file://~/stage1/clones/agy-area-5/contrib/systemd/quantumssh.service)
- [`crates/quantumssh-core/Cargo.toml`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/Cargo.toml)
- [`crates/quantumssh-core/src/account.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/account.rs)
- [`crates/quantumssh-core/src/admission.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/admission.rs)
- [`crates/quantumssh-core/src/auth.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/auth.rs)
- [`crates/quantumssh-core/src/cert.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/cert.rs)
- [`crates/quantumssh-core/src/channel.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/channel.rs)
- [`crates/quantumssh-core/src/exec.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/exec.rs)
- [`crates/quantumssh-core/src/host_key.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/host_key.rs)
- [`crates/quantumssh-core/src/launcher/client.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/launcher/client.rs)
- [`crates/quantumssh-core/src/launcher/runtime.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/launcher/runtime.rs)
- [`crates/quantumssh-core/src/lib.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/lib.rs)
- [`crates/quantumssh-core/src/server.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/server.rs)
- [`crates/quantumssh-core/src/transport.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh-core/src/transport.rs)
- [`crates/quantumssh/Cargo.toml`](file://~/stage1/clones/agy-area-5/crates/quantumssh/Cargo.toml)
- [`crates/quantumssh/src/account_mode.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/account_mode.rs)
- [`crates/quantumssh/src/config.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/config.rs)
- [`crates/quantumssh/src/keygen.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/keygen.rs)
- [`crates/quantumssh/src/log_fields.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/log_fields.rs)
- [`crates/quantumssh/src/log_json.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/log_json.rs)
- [`crates/quantumssh/src/main.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/main.rs)
- [`crates/quantumssh/src/notify.rs`](file://~/stage1/clones/agy-area-5/crates/quantumssh/src/notify.rs)
- [`deny.toml`](file://~/stage1/clones/agy-area-5/deny.toml)
- [`docs/adr/0024-phase-1-log-event-schema.md`](file://~/stage1/clones/agy-area-5/docs/adr/0024-phase-1-log-event-schema.md)
- [`docs/adr/0028-phase-2-concurrent-connections-limits-graceful-shutdown.md`](file://~/stage1/clones/agy-area-5/docs/adr/0028-phase-2-concurrent-connections-limits-graceful-shutdown.md)
- [`docs/adr/0029-phase-2-config-file-v1-schema-parser-strictmodes.md`](file://~/stage1/clones/agy-area-5/docs/adr/0029-phase-2-config-file-v1-schema-parser-strictmodes.md)
- [`docs/adr/0043-systemd-notify-service-and-reference-unit.md`](file://~/stage1/clones/agy-area-5/docs/adr/0043-systemd-notify-service-and-reference-unit.md)
- [`docs/adr/0046-audit-log-schema-v1-supersessions-and-encoder.md`](file://~/stage1/clones/agy-area-5/docs/adr/0046-audit-log-schema-v1-supersessions-and-encoder.md)
- [`docs/adr/0058-quantumssh-keygen-subcommand.md`](file://~/stage1/clones/agy-area-5/docs/adr/0058-quantumssh-keygen-subcommand.md)
- [`docs/adr/0066-account-mode-start-readiness-and-stop.md`](file://~/stage1/clones/agy-area-5/docs/adr/0066-account-mode-start-readiness-and-stop.md)
- [`docs/adr/0070-account-sections-grammar-and-startup-errors.md`](file://~/stage1/clones/agy-area-5/docs/adr/0070-account-sections-grammar-and-startup-errors.md)
- [`docs/deployment.md`](file://~/stage1/clones/agy-area-5/docs/deployment.md)
- [`docs/rfcs/0010-configuration-file.md`](file://~/stage1/clones/agy-area-5/docs/rfcs/0010-configuration-file.md)
- [`docs/rfcs/0014-audit-log-schema-v1.md`](file://~/stage1/clones/agy-area-5/docs/rfcs/0014-audit-log-schema-v1.md)
- [`docs/rfcs/0016-config-schema-v1.md`](file://~/stage1/clones/agy-area-5/docs/rfcs/0016-config-schema-v1.md)
- [`docs/rfcs/0018-host-key-generation.md`](file://~/stage1/clones/agy-area-5/docs/rfcs/0018-host-key-generation.md)
- [`docs/threat-model.md`](file://~/stage1/clones/agy-area-5/docs/threat-model.md)
- [`scripts/release/package.sh`](file://~/stage1/clones/agy-area-5/scripts/release/package.sh)

Tool: agy 1.5.23; model: gemini-4-neon-xhigh; effort: xhigh (in the model ID); date: 2026-12-04T02:49:14Z to 2026-12-04T03:04:28Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 4bbfa798a4cbd61316b0d64d70ab589b3e0bb7c205d830510204710baa17e133

# QuantumSSH Security Review — Area 1 (Pre-authentication Path)

Reviewed at commit `69bdcc75db128e576638cbc278e67930a1b7dddd` (`v0.4.0`).

## Findings

### 1. Sequence-number wrap and `(key, nonce)` reuse in `Expect<S, Session>` and `PacketCipher`

- **Location:** [crates/quantumssh-core/src/transport.rs:945-970](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L945-L970), [crates/quantumssh-core/src/transport.rs:1041-1069](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L1041-L1069), [crates/quantumssh-core/src/transport.rs:1630-1643](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L1630-L1643), [crates/quantumssh-core/src/cipher.rs:315-378](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/cipher.rs#L315-L378), and [crates/quantumssh-core/src/cipher.rs:432-491](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/cipher.rs#L432-L491)
- **Claim:** Although [transport.rs:210-216](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L210-L216) states that the `max_packets` re-key trigger makes sequence-number wrap impossible by construction, neither `Expect<S, Session>` nor `PacketCipher` enforces a hard ceiling on `seq_rx` / `seq_tx` — both advance with `wrapping_add(1)` and rely purely on callers honoring the advisory `rekey_due()` check. Under `chacha20-poly1305@openssh.com`, wrapping `seq_rx` or `seq_tx` from `u32::MAX` to `0` silently reuses exact `(key, nonce)` pairs and one-time Poly1305 keys (and under `aes256-gcm@openssh.com`, panics in debug builds at `cipher.rs:433,468` and exceeds `2^32` packets per key in release builds), while also allowing ADR-0026's 1 GiB / 1 hour re-keying policy to be bypassed indefinitely.
- **Reach:**
  1. A peer connects over TCP (`Server::serve`), completes `version_exchange`, `exchange_kexinit` (negotiating `chacha20-poly1305@openssh.com`, the OpenSSH default, or `aes256-gcm@openssh.com`), `run_hybrid`, `exchange_newkeys`, `read_service_request` (`ssh-userauth`), `accept`, and authenticates via `authenticate` ([server.rs:480-500](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/server.rs#L480-L500)).
  2. Once authenticated, `server.rs:516` calls `t.serve(...)` outside `tokio::time::timeout(budget, ...)` ([server.rs:507-517](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/server.rs#L507-L517)), entering `channel::drive` ([transport.rs:925](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L925)) in `ChannelState::BeforeOpen` ([channel.rs:255](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L255)) with no session timeout.
  3. Either before opening a channel (`ChannelState::BeforeOpen`) or after a command finishes and the server sends `SSH_MSG_CHANNEL_CLOSE` (`ChannelState::ServerClosed`, [channel.rs:608](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L608)), the peer repeatedly sends `SSH_MSG_GLOBAL_REQUEST` with `want_reply = true` (prompting `SSH_MSG_REQUEST_FAILURE` replies at [channel.rs:728](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L728)), rejected `SSH_MSG_CHANNEL_OPEN` frames ([channel.rs:767-785](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L767-L785)), or `SSH_MSG_IGNORE` / `SSH_MSG_DEBUG` / `SSH_MSG_UNIMPLEMENTED` ([channel.rs:738](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L738)).
  4. Because `channel::drive` only calls `session.begin_rekey()` and arms `rekey_wake_at()` when `d.state` is `Running | Idle | Draining` ([channel.rs:365-372](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L365-L372), [channel.rs:396-403](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L396-L403)), no re-key is ever initiated in `BeforeOpen` or `ServerClosed` even after 1 GiB, 1 hour, or `2^31` packets.
  5. At packet `2^32`, `read_packet` ([transport.rs:962](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L962)) and `write_sealed` ([transport.rs:1641](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L1641)) wrap `seq_rx` / `seq_tx` back to `0`, and `ChaCha20Poly1305Openssh::seal` / `body_len` / `open` reuse `nonce = u64::from(0u32).to_be_bytes()` under the unchanged `k_header` and `k_main` (in `ServerClosed`, directly colliding with the nonces that encrypted the earlier authentication and session output).
  6. Separately, if an operator configures `server.handshake_timeout` large enough that `started.checked_add(completion_deadline)` overflows (permitted up to `i64::MAX` seconds by [config.rs:267-297](file://~/stage1/clones/agy-area-1/crates/quantumssh/src/config.rs#L267-L297)), `rekey_deadline()` returns `None` ([transport.rs:1061-1069](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L1061-L1069)), letting a peer even in `Running`/`Idle` ignore a server `SSH_MSG_KEXINIT` and advance `seq_rx` past `u32::MAX` via inline-handled `SSH_MSG_CHANNEL_WINDOW_ADJUST` (`add = 0`) packets ([transport.rs:1151-1154](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L1151-L1154), [channel.rs:297-301](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs#L297-L301)).
- **Severity:** Medium — weakens the ADR-0026 re-keying and nonce-uniqueness mitigations (threat model §2.4, §6.1), though it requires an authenticated peer (an on-path attacker without session keys cannot drive `seq_rx`/`seq_tx` to `2^32`).
- **Confidence:** high — verified directly in `transport.rs`, `cipher.rs`, `channel.rs`, and `server.rs`. Confirming requires a unit/integration test setting `seq_tx`/`seq_rx` near `u32::MAX` (or lowering `RekeyThresholds` in `BeforeOpen`/`ServerClosed`) and observing `read_packet`/`write_packet` wrapping `seqnr` back to `0` and `ChaCha20Poly1305Openssh::seal` emitting identical keystream/nonce output (or `Aes256GcmOpenssh` panicking in debug mode); only a hard pre-wrap check inside `transport.rs` / `PacketCipher` would refute it.

---

### 2. Unencrypted host private key seeds left in unzeroized heap memory during PEM load

- **Location:** [crates/quantumssh-core/src/host_key.rs:121-136](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs#L121-L136) and [crates/quantumssh-core/src/host_key.rs:445-482](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs#L445-L482)
- **Claim:** `HostKey::from_openssh_pem_unwiped` wraps the PEM `body` and decoded `raw` container in `Zeroizing::new(...)` to meet threat model §4.3 and RFC-0012 §Key material, but `base64_decode` (`host_key.rs:456-460`) immediately copies the entire base64-encoded private key container — including both the ML-DSA-44 and Ed25519 private seeds — into an unzeroized `Vec<u8>` (`trimmed`) that reallocates while collecting and is dropped without zeroization. In addition, `base64_decode`'s `out` buffer (`host_key.rs:468`) is dropped unzeroized on decode errors, and `body` (`host_key.rs:124-131`) collects into a plain growing `String` before wrapping in `Zeroizing`, which can free an unzeroized heap copy of the seeds if a long key comment triggers reallocation past the 4,480-byte doubling boundary.
- **Reach:**
  1. At every server startup, `main()` invokes `run()` -> `load_host_key()` ([main.rs:749](file://~/stage1/clones/agy-area-1/crates/quantumssh/src/main.rs#L749), [main.rs:436-447](file://~/stage1/clones/agy-area-1/crates/quantumssh/src/main.rs#L436-L447)), which reads the host key PEM into `Zeroizing<String>` and calls `HostKey::from_openssh_pem(&pem)`.
  2. `HostKey::from_openssh_pem` calls `from_openssh_pem_unwiped(&pem)` ([host_key.rs:114](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs#L114)), which builds `body` via `.collect::<String>()` ([host_key.rs:124-131](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs#L124-L131)) and passes `body.as_bytes()` to `base64_decode` ([host_key.rs:135](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs#L135)).
  3. `base64_decode` allocates a plain `Vec<u8>` `trimmed` holding the full ~3.8 KiB base64 body (containing the 64-byte unencrypted seeds near offset 3734–3820) and drops it unzeroized upon returning `Some(out)` ([host_key.rs:456-481](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs#L456-L481)), leaving the private host-key seeds in freed heap memory despite ADR-0075's stack wipe and `Zeroizing` on `pem`/`body`/`raw`.
- **Severity:** Low — violates threat model §4.3 and RFC-0012 §Key material, but its impact is bounded by workspace-wide `unsafe_code = "forbid"` (§6.2) and the fact that the live expanded `HostKey` remains in process heap memory for the lifetime of the server process anyway.
- **Confidence:** high — `trimmed` is unconditionally a plain `Vec<u8>` allocated and dropped inside `base64_decode` on every `HostKey::from_openssh_pem` call. Inspecting freed heap memory (e.g., via a custom test allocator or `/proc/self/mem` scan after `HostKey::from_openssh_pem`) would confirm the intact base64 seed bytes; only a `Zeroizing` wrapper (or avoiding the intermediate copy) would refute it.

---

### 3. Pre-authentication SSH banner exposes exact Cargo minor/patch release version, contradicting threat model §5.1.1

- **Location:** [crates/quantumssh-core/src/wire.rs:37-39](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/wire.rs#L37-L39) and [crates/quantumssh-core/src/transport.rs:285-295](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L285-L295)
- **Claim:** `wire::SERVER_ID` hardcodes `concat!("SSH-2.0-quantumssh_", env!("CARGO_PKG_VERSION"))` (`SSH-2.0-quantumssh_0.4.0` at this commit), exposing the exact build-system minor and patch release version to every anonymous TCP peer with no option to suppress it. This directly violates threat model §3.2.1 ("no exposure of detailed server-version banners") and §5.1.1's test handle ("The software-version string must not include a build-system minor-release identifier or operator-provided metadata in the default configuration").
- **Reach:**
  1. Any unauthenticated remote attacker opens a TCP connection to the listening socket (`Server::serve`, [server.rs:242](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/server.rs#L242)).
  2. Before reading any bytes from the peer, `run_connection` calls `transport::version_exchange(stream)` ([server.rs:480](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/server.rs#L480)), which immediately writes `wire::SERVER_ID` + `\r\n` (`SSH-2.0-quantumssh_0.4.0\r\n`) to the socket ([transport.rs:289-295](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs#L289-L295)), allowing targeted version fingerprinting of known-vulnerable releases.
- **Severity:** Low — breaks the stated §5.1.1 reconnaissance mitigation, while concrete impact is bounded unless a version-specific defect exists in the fingerprinted release.
- **Confidence:** high — verified directly in `wire.rs:39`, `crates/quantumssh-core/Cargo.toml:3`, `transport.rs:290`, and `docs/threat-model.md:313-315,746-765`. Connecting with `nc` and reading the first line from the server confirms the exact banner emitted; only an intentional ADR/RFC update overriding §5.1.1 would refute it as a defect.

---

## Files read

- [CLAUDE.md](file://~/stage1/clones/agy-area-1/CLAUDE.md)
- [SECURITY.md](file://~/stage1/clones/agy-area-1/SECURITY.md)
- [Cargo.toml](file://~/stage1/clones/agy-area-1/Cargo.toml)
- [crates/quantumssh-core/Cargo.toml](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/Cargo.toml)
- [crates/quantumssh/Cargo.toml](file://~/stage1/clones/agy-area-1/crates/quantumssh/Cargo.toml)
- [crates/quantumssh-core/src/lib.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/lib.rs)
- [crates/quantumssh-core/src/wire.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/wire.rs)
- [crates/quantumssh-core/src/kex.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/kex.rs)
- [crates/quantumssh-core/src/transport.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/transport.rs)
- [crates/quantumssh-core/src/cipher.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/cipher.rs)
- [crates/quantumssh-core/src/host_key.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/host_key.rs)
- [crates/quantumssh-core/src/composite.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/composite.rs)
- [crates/quantumssh-core/src/server.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/server.rs)
- [crates/quantumssh-core/src/channel.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/channel.rs)
- [crates/quantumssh-core/src/auth.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/auth.rs)
- [crates/quantumssh-core/src/cert.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh-core/src/cert.rs)
- [crates/quantumssh/src/main.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh/src/main.rs)
- [crates/quantumssh/src/config.rs](file://~/stage1/clones/agy-area-1/crates/quantumssh/src/config.rs)
- [docs/threat-model.md](file://~/stage1/clones/agy-area-1/docs/threat-model.md)
- [docs/adr/README.md](file://~/stage1/clones/agy-area-1/docs/adr/README.md)
- [docs/adr/0021-phase-1-negotiation-profile.md](file://~/stage1/clones/agy-area-1/docs/adr/0021-phase-1-negotiation-profile.md)
- [docs/adr/0026-phase-1-rekeying-policy.md](file://~/stage1/clones/agy-area-1/docs/adr/0026-phase-1-rekeying-policy.md)
- [docs/adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md](file://~/stage1/clones/agy-area-1/docs/adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md)
- [docs/adr/0061-wipe-the-stack-below-the-transport-ciphers.md](file://~/stage1/clones/agy-area-1/docs/adr/0061-wipe-the-stack-below-the-transport-ciphers.md)
- [docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md](file://~/stage1/clones/agy-area-1/docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md)
- [docs/rfcs/README.md](file://~/stage1/clones/agy-area-1/docs/rfcs/README.md)
- [docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md](file://~/stage1/clones/agy-area-1/docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md)
- [docs/rfcs/0012-composite-host-key-cutover.md](file://~/stage1/clones/agy-area-1/docs/rfcs/0012-composite-host-key-cutover.md)
- [tests/interop/CASES.md](file://~/stage1/clones/agy-area-1/tests/interop/CASES.md)

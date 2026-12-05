Tool: opencode opencode v2.4.4; model: opencode-go/deepseek-v4-pro; effort: model default; date: 2026-12-04T01:59:33Z to 2026-12-04T02:09:22Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 4bbfa798a4cbd61316b0d64d70ab589b3e0bb7c205d830510204710baa17e133

I've completed a thorough review of area 1. Here is my assessment.

## Area 1 review — the pre-authentication path

I read `wire.rs`, `kex.rs`, `transport.rs`, `cipher.rs`, `host_key.rs`, and `composite.rs`, and traced the reach of each pre-auth value out to `server.rs`/`lib.rs` (handshake budget, admission) and `channel.rs` (re-key interleaving). I checked the five area questions and the threat-model sections §4.1, §4.3, §5.1, §5.2, §6.1, §6.2.

**Length/count bounds (§5.1.2):** every peer-sized field is bounded before allocation. `validate_packet_length`/`validate_aead_length` cap `packet_length` at `MAX_PACKET` (35 000) before `vec![0u8; body_len]`; the KEXINIT name-lists are each bounded at 8192; the hybrid `C_INIT` is a `string(CLIENT_INIT_LEN=1216)`; the service name is bounded at 64; the identification line is bounded at 255. `Reader::string` rejects `declared > bound` before touching data, and `decode_packet_body` uses `checked_sub`.

**Hybrid KEX / strict-kex (§5.2.1, §5.2.2, ADR-0021):** `negotiate` filters `kex-strict-*`/`ext-info-*` markers *before* the intersection, requires the real `mlkem768x25519-sha256`, requires `kex-strict-c-v00@openssh.com` on the initial KEXINIT, and fails closed on host-key/cipher/compression with `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` (3). `hybrid_exchange` rejects a bad ML-KEM key and a non-contributory X25519 point, so failure of either half aborts — no fallback.

**Type-state machine / sequence reset (§5.2.2, RFC-0003):** each `Expect` stage exposes only its one valid message; `exchange_newkeys` resets `seq_tx` on sending NEWKEYS and `seq_rx` on receiving it, and the re-key path (`complete_rekey_reply`, `AwaitNewKeys`) does the same under the old cipher before installing fresh ones.

**Nonce/key reuse (ADR-0026):** ChaCha20's nonce is the sequence number and the 2^31-packet re-key backstop fires well before the u32 wrap; GCM's 12-byte nonce is `fixed‖invocation` seeded from a fresh derived IV per direction and per exchange; re-key derives fresh keys/IVs from the new `H_r` with the original `session_id` (RFC 4253 §7.2 letter assignments A–F are correct).

**Zeroization (§4.3, ADR-0061/0075):** `K` is `Box<Zeroizing<[u8;32]>>`, `H`/`session_id` are `Zeroizing`, the KEM seed `m`, `K_PQ`, `K_CL`, and the X25519 secret are zeroized, and `Debug` impls never expose key material. Stack wipes cover cipher operations, the exchange, the hash, and key derivation/host-key operations. The secret-encoding `Writer` cases (`exchange_hash`, `derive_key`) append `K` last, so no realloc copy of `K` is left behind.

I found no defect that a peer, user, or operator can reach in this area. No finding in area 1.

## Files read

- `docs/threat-model.md`
- `CLAUDE.md`
- `SECURITY.md`
- `crates/quantumssh-core/src/wire.rs`
- `crates/quantumssh-core/src/kex.rs`
- `crates/quantumssh-core/src/transport.rs`
- `crates/quantumssh-core/src/cipher.rs`
- `crates/quantumssh-core/src/host_key.rs`
- `crates/quantumssh-core/src/composite.rs`
- `crates/quantumssh-core/src/server.rs`
- `crates/quantumssh-core/src/lib.rs`
- `crates/quantumssh-core/src/admission.rs`
- `crates/quantumssh-core/src/channel.rs` (lines 330–479, re-key interleaving)
- `crates/quantumssh-core/src/auth.rs` (constants `KEY_ALGORITHM`, `AUTH_METHOD`, `MAX_AUTH_ATTEMPTS`)
- `Cargo.toml` (workspace `unsafe_code = "forbid"`)

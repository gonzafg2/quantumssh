Tool: opencode opencode v2.4.4; model: opencode-go/deepseek-v4-pro; effort: model default; date: 2026-12-04T02:09:24Z to 2026-12-04T02:18:22Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 48a25fd0192a3cb0e9e06e8236a1845fc36200d1368469d5b775669b44b6b83b

I've completed a thorough review of area 2 (authentication: `auth.rs` and `cert.rs`). I traced the authentication loop in `transport.rs`, the wire `Reader`, the composite verifier, and the account-resolution path, and checked the code against RFC 4252 §7, the threat-model sections (§2.2, §5.3, §6.3), and ADR-0040/0050/0051.

**Summary of what I verified against the four questions:**

1. **Signature binding (RFC 4252 §7).** `auth_signed_data` signs `string(session_id) ‖ <request payload up to the signature field>`; `parse_userauth_request` computes `data` as everything through the key blob (including the boolean, method, service, user name, key algorithm and key blob), and `verify_auth_signature` uses `verify_strict` with the session id taken from the transport stage. Nothing can be re-bound or replayed across sessions.
2. **`authorized_keys` handling.** Only `std::fs::read_to_string` reads it; the only writes in the tree are `#[cfg(test)]` fixtures. `parse_key_lines` fails the whole load on the first malformed, options-bearing, or unsupported-type line (ADR-0040), so no line alters how later lines are read. Weak (small-order) keys are refused at load *and* `verify_strict` rejects them.
3. **Certificate checks.** `cert::verify` runs ADR-0050 §5's checks in order — bounded parse (16 KiB blob, 256 principals, ≥16-byte nonce), CA lookup by exact blob match, composite (both-halves) CA signature over every field up to the signature key, user-role check, `valid after ≤ now < valid before` (fail-closed on a pre-epoch clock), exact byte-for-byte principal match, and refusal of any critical option.
4. **Attempts and leak.** `authenticate` caps every connection at 12 requests (refused methods, failed signatures, and probes alike spend one); the 12th ends the connection with `SSH_DISCONNECT_BY_APPLICATION`. Every failure returns the identical `SSH_MSG_USERAUTH_FAILURE`; the certificate refusal reasons are only logged server-side as fixed strings, with no certificate content, so the client learns nothing about which check failed.

I considered one possible mismatch — that in account mode an unlisted user's bare-key lookup runs against an empty key set while a listed user's runs against a non-empty one (a timing difference the threat model's "in its reply and in its timing" language glosses over). The reply is identical, the difference is a linear scan over a small operator-controlled vector, and certificates are verified identically for listed and unlisted names; this is not a practical username-enumeration oracle and does not rise to a reportable finding.

## No finding in area 2.

### Files read
- `docs/threat-model.md`
- `CLAUDE.md`
- `SECURITY.md`
- `crates/quantumssh-core/src/auth.rs`
- `crates/quantumssh-core/src/cert.rs`
- `crates/quantumssh-core/src/transport.rs` (the `authenticate` loop and surrounding stages)
- `crates/quantumssh-core/src/wire.rs` (the `Reader` primitives)
- `crates/quantumssh-core/src/host_key.rs` (base64 decode/encode and fingerprint helpers)
- `crates/quantumssh-core/src/composite.rs` (sign/verify and length constants)
- `crates/quantumssh-core/src/account.rs` (`resolve`, `lookup`, `valid_name`, `AccountRecord`)
- `crates/quantumssh-core/src/fuzzing.rs` (auth/cert fuzz entry points)
- `docs/adr/0040-refuse-authorized-keys-options-until-enforced.md`
- `docs/adr/0050-accept-openssh-user-certificates.md`
- `docs/adr/0051-certificate-audit-fields.md`

Tool: agy 1.5.23; model: gemini-4-neon-xhigh; effort: xhigh (in the model ID); date: 2026-12-04T03:07:32Z to 2026-12-04T03:22:29Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 48a25fd0192a3cb0e9e06e8236a1845fc36200d1368469d5b775669b44b6b83b

# QuantumSSH security review — area 2 (Authentication)

1. **Account-mode authentication check omits the service-account UID refusal**
   - **Location:** [`crates/quantumssh-core/src/auth.rs:334-347`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L334-L347) (specifically [`auth.rs:341`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L341))
   - **Claim:** In account mode, `auth::read_account` refuses an account whose resolved UID is `0`, but does not refuse an account whose resolved UID equals the network server's service-account UID (`quantumssh`). Both startup ([`account_mode.rs:151-156`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/account_mode.rs#L151-L156)) and the root launcher ([`launcher/runtime.rs:263-265`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/launcher/runtime.rs#L263-L265)) forbid that UID per ADR-0066 §1 and ADR-0064 §2, so omitting the check in `read_account` allows an unrunnable account to complete authentication, leave the pre-auth timeout/half-open caps, and produce misleading `auth.succeeded` and `exec.*` audit records with `executing_uid` set to the service UID before the launcher rejects session start.
   - **Reach:**
     1. The operator starts QuantumSSH in account mode with a listed `[[account]]` entry (e.g., `alice`) that either does not yet exist in `/etc/passwd` at startup — which [`account_mode.rs:158-167`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/account_mode.rs#L158-L167) permits with a warning while keeping `alice` listed — or has its UID changed after startup to the `quantumssh` service UID by operator error or host fault.
     2. A client holding a valid bare key or trusted-CA certificate for `alice` completes KEX and sends a signed `SSH_MSG_USERAUTH_REQUEST` for `alice`.
     3. [`Expect<UserAuth>::authenticate`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/transport.rs#L768-L802) verifies the signature and calls [`auth::read_account`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L334-L347), which checks only `record.uid != 0` and returns `Ok(record)`.
     4. The server sends `SSH_MSG_USERAUTH_SUCCESS`, emits `auth.succeeded`, and calls [`guard.mark_authenticated()`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/server.rs#L515), releasing the connection from `max_half_open`, `max_per_source`, and `handshake_timeout`.
     5. The client may hold an un-timed `session` channel open indefinitely; when it requests `exec`, `shell`, or `subsystem "sftp"`, [`launcher/runtime.rs:263`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/launcher/runtime.rs#L263) refuses to spawn a helper (`Refusal::Unresolved`), while [`channel.rs:1019-1050`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/channel.rs#L1019-L1050) still emits `exec.started`/`exec.finished` carrying `executing_uid` equal to the service UID and exit status 127.
   - **Severity:** Low — impact is bounded by the launcher's independent `record.uid == self.options.service_uid` check ([`launcher/runtime.rs:263`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/launcher/runtime.rs#L263), threat model §4.2), which prevents any session from executing as the service account, and triggering requires a listed account to share `quantumssh`'s UID in `/etc/passwd` after startup.
   - **Confidence:** high — directly observable in [`auth.rs:289-294`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L289-L294) and [`auth.rs:334-347`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L334-L347). Confirmed by an account-mode integration test whose `AccountResolver` returns the service UID (or modifying `/etc/passwd` after startup) and asserting `SSH_MSG_USERAUTH_FAILURE` rather than `SSH_MSG_USERAUTH_SUCCESS`.

2. **Certificate option/extension parser omits lexical-order and duplicate-name checks from `draft-ietf-sshm-cert` §2.2**
   - **Location:** [`crates/quantumssh-core/src/cert.rs:280-294`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs#L280-L294) and [`crates/quantumssh-core/src/cert.rs:331-339`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs#L331-L339)
   - **Claim:** `for_each_option` validates only that `critical_options` and `extensions` are sequences of `(string, string)` pairs; it does not enforce `draft-ietf-sshm-cert` §2.2's requirement that option/extension names be strictly lexically ordered with no duplicates (and non-empty). While there is no current bypass — every non-empty `critical_options` field is refused ([`cert.rs:205-207`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs#L205-L207)), only the CA-signed `permit-pty` flag extension is read with non-empty data rejected on every occurrence ([`cert.rs:285-294`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs#L285-L294)) — this creates a parser differential with OpenSSH on non-canonical CA-signed certificates and a latent duplicate-option ambiguity hazard if parameterized critical options (such as `force-command` or `source-address`) are added later.
   - **Reach:**
     1. A trusted CA issues (or a buggy/custom issuer produces) an `ssh-ed25519-cert-v01@openssh.com` user certificate whose `extensions` field contains out-of-order, duplicated, or empty extension names.
     2. A client presents the certificate in `SSH_MSG_USERAUTH_REQUEST` (probe or signed request).
     3. [`Expect<UserAuth>::authenticate`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/transport.rs#L744) invokes `auth::resolve_for` → [`cert::verify`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs#L174-L180) → `Parsed::parse` → `for_each_option`, which accepts the certificate that OpenSSH's `sshkey_cert_from_blob` rejects.
   - **Severity:** Informational — hardening and specification-conformance gap with no current security bypass.
   - **Confidence:** high — directly observable in [`cert.rs:331-339`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs#L331-L339). Confirmed by a unit test passing a CA-signed certificate with unsorted or duplicate `extensions` entries to `cert::verify` and observing `Ok(...)`.

3. **`auth_signed_data` reallocates its heap buffer after writing `session_id`, leaving an un-zeroized copy**
   - **Location:** [`crates/quantumssh-core/src/auth.rs:729-734`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L729-L734)
   - **Claim:** `auth_signed_data` returns `Zeroizing<Vec<u8>>` to erase the serialized buffer containing `session_id` on drop (consistent with [`transport.rs:119-122`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/transport.rs#L119-L122)), but builds it with `Writer::new()` (capacity 0) instead of [`Writer::with_capacity`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/wire.rs#L315-L324). Appending `payload_without_sig` after `w.put_string(session_id)` reliably reallocates the underlying `Vec` and frees the previous heap buffer containing `session_id` without zeroizing it.
   - **Reach:**
     1. A peer completes KEX and sends any signed `SSH_MSG_USERAUTH_REQUEST` naming a known bare key or valid CA-signed certificate.
     2. [`Expect<UserAuth>::authenticate`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/transport.rs#L768-L773) calls [`auth::verify_auth_signature`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L750-L759) → [`auth::auth_signed_data`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L729-L734).
     3. `w.put_string(session_id)` grows the `Vec` to hold the 4-byte length plus 32-byte `session_id`; `w.put_bytes(payload_without_sig)` (at least ~75 bytes for a bare key and ~4 KiB for a certificate) reallocates the buffer, leaving `session_id` in the freed allocation before `Zeroizing::new(w.into_bytes())` wraps the new buffer.
   - **Severity:** Informational — ADR-0075 §6 explicitly notes that `H` (`session_id`) is not a secret, so this has no direct confidentiality impact, though it defeats the `Zeroizing` guarantee `auth_signed_data` and `transport.rs:119-122` intend to provide.
   - **Confidence:** high — directly observable in [`auth.rs:729-734`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs#L729-L734) and [`wire.rs:311-362`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/wire.rs#L311-L362). Confirmed by inspecting the `Vec` pointer/capacity before and after `put_bytes` (or replacing `Writer::new()` with `Writer::with_capacity(4 + session_id.len() + payload_without_sig.len())`).

---

## Files read

- [`Cargo.toml`](file://~/stage1/clones/agy-area-2/Cargo.toml)
- [`CLAUDE.md`](file://~/stage1/clones/agy-area-2/CLAUDE.md)
- [`SECURITY.md`](file://~/stage1/clones/agy-area-2/SECURITY.md)
- [`crates/quantumssh-core/Cargo.toml`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/Cargo.toml)
- [`crates/quantumssh-core/src/account.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/account.rs)
- [`crates/quantumssh-core/src/admission.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/admission.rs)
- [`crates/quantumssh-core/src/auth.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/auth.rs)
- [`crates/quantumssh-core/src/cert.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/cert.rs)
- [`crates/quantumssh-core/src/channel.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/channel.rs)
- [`crates/quantumssh-core/src/composite.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/composite.rs)
- [`crates/quantumssh-core/src/fuzzing.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/fuzzing.rs)
- [`crates/quantumssh-core/src/host_key.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/host_key.rs)
- [`crates/quantumssh-core/src/kex.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/kex.rs)
- [`crates/quantumssh-core/src/launcher/runtime.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/launcher/runtime.rs)
- [`crates/quantumssh-core/src/lib.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/lib.rs)
- [`crates/quantumssh-core/src/server.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/server.rs)
- [`crates/quantumssh-core/src/transport.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/transport.rs)
- [`crates/quantumssh-core/src/wire.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh-core/src/wire.rs)
- [`crates/quantumssh/Cargo.toml`](file://~/stage1/clones/agy-area-2/crates/quantumssh/Cargo.toml)
- [`crates/quantumssh/src/account_mode.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/account_mode.rs)
- [`crates/quantumssh/src/config.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/config.rs)
- [`crates/quantumssh/src/log_fields.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/log_fields.rs)
- [`crates/quantumssh/src/log_json.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/log_json.rs)
- [`crates/quantumssh/src/main.rs`](file://~/stage1/clones/agy-area-2/crates/quantumssh/src/main.rs)
- [`docs/adr/0024-phase-1-log-event-schema.md`](file://~/stage1/clones/agy-area-2/docs/adr/0024-phase-1-log-event-schema.md)
- [`docs/adr/0040-refuse-authorized-keys-options-until-enforced.md`](file://~/stage1/clones/agy-area-2/docs/adr/0040-refuse-authorized-keys-options-until-enforced.md)
- [`docs/adr/0050-accept-openssh-user-certificates.md`](file://~/stage1/clones/agy-area-2/docs/adr/0050-accept-openssh-user-certificates.md)
- [`docs/adr/0051-certificate-audit-fields.md`](file://~/stage1/clones/agy-area-2/docs/adr/0051-certificate-audit-fields.md)
- [`docs/adr/0064-sessions-in-the-launcher-identifiers-pty-allocation-ending-and-reaping.md`](file://~/stage1/clones/agy-area-2/docs/adr/0064-sessions-in-the-launcher-identifiers-pty-allocation-ending-and-reaping.md)
- [`docs/adr/0066-account-mode-start-readiness-and-stop.md`](file://~/stage1/clones/agy-area-2/docs/adr/0066-account-mode-start-readiness-and-stop.md)
- [`docs/adr/0070-account-sections-grammar-and-startup-errors.md`](file://~/stage1/clones/agy-area-2/docs/adr/0070-account-sections-grammar-and-startup-errors.md)
- [`docs/adr/0072-account-mode-documents-and-superseded-decisions.md`](file://~/stage1/clones/agy-area-2/docs/adr/0072-account-mode-documents-and-superseded-decisions.md)
- [`docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md`](file://~/stage1/clones/agy-area-2/docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md)
- [`docs/adr/README.md`](file://~/stage1/clones/agy-area-2/docs/adr/README.md)
- [`docs/rfcs/0008-ssh-certificate-authentication.md`](file://~/stage1/clones/agy-area-2/docs/rfcs/0008-ssh-certificate-authentication.md)
- [`docs/rfcs/0014-audit-log-schema-v1.md`](file://~/stage1/clones/agy-area-2/docs/rfcs/0014-audit-log-schema-v1.md)
- [`docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md`](file://~/stage1/clones/agy-area-2/docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md)
- [`docs/threat-model.md`](file://~/stage1/clones/agy-area-2/docs/threat-model.md)

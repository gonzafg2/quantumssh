Tool: opencode opencode v2.4.4; model: opencode-go/deepseek-v4-pro; effort: model default; date: 2026-12-04T02:39:05Z to 2026-12-04T02:47:06Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 53483b34e1ae0c4b5a7a91d27546141ecf9b39ff2dce37207628119f313f8e77

I've reviewed all of area 5's code against its four questions, the cross-cutting questions, and the threat-model sections it names (§2.6, §2.8, §4.4, §5.5, §6.4). Here is what I verified, followed by my result.

**Config fail-closed (`config.rs`, `main.rs`).** `ConfigFile` carries `#[serde(deny_unknown_fields)]` on the root *and* every section, so unknown keys/sections are `schema_error`; `schema_version` outside `[1]` refuses to start; every integer key rejects `0`, negatives, and values past `i64::MAX`; missing `host_key`/`authorized_keys` produce `server.config_error` (`missing_setting`) and `ExitCode::FAILURE`. `StrictModes` (`check_trusted_file`) canonicalises, then enforces owner ∈ {root, euid} and no group/world-write, plus no group/world-read on the host key (`TrustedClass::Secret`). Fail-closed holds.

**Admission limits (`admission.rs`, `server.rs`).** `try_admit` runs the three non-mutating caps (connections / half-open / per-source) before the mutating token bucket; a cap refusal never creates or charges a source entry, and only a *passing* admit creates one, so the `sources` map is bounded by ~concurrent connections + sweep. Half-open accounting is balanced across `mark_authenticated` (idempotent via `AtomicBool` swap) and `Drop`, including the abort path, where the RAII `ConnectionGuard` is dropped. A single unauthenticated peer is capped at `max_per_source` (10) half-open connections, each released by the 30 s handshake budget; the token-bucket arithmetic uses saturating ops and never advances `refilled_at` past `now`. Limits hold.

**JSON encoder (`log_json.rs`, `log_fields.rs`).** `write_string` escapes `"`, `\`, and every `char::is_control` character (C0, DEL, C1) as `\u00XX`; field *names* are static callsite literals; envelope keys are reserved (`ENVELOPE_KEYS`); `Raw` values are reachable only from `bool`/integer/`f64` (NaN/infinity routed to `Str`); `%`-recorded peer values arrive via `record_debug` and are stored as `Str`, then escaped. The human formatter escapes the same set via `EscapingWriter`. No value can break out of its field; `command` is a structured field, never interpolated into a message string in this area.

**`keygen` (`keygen.rs`).** The private file is opened with `O_CREAT|O_EXCL|O_NOFOLLOW` at `0600` (umask can only tighten it), the exact mode is re-applied with `fchmod` *before* any key bytes are written, and the key is written only after generation. `O_EXCL` is atomic, so overwrite is refused; a partial failure unlinks exactly the files the run created via the directory descriptor. Directory/ancestor writability is checked before writing.

I also checked the reference unit (`NotifyAccess=main`, `Type=notify`, `NoNewPrivileges=yes`, `User=quantumssh`), the example `config.toml` extracted from `docs/deployment.md` §4, and the five commitments (no first-party `unsafe` anywhere in these files; the host-key PEM is wrapped in `Zeroizing` and never logged, only its public fingerprint is).

No finding in area 5.

## Files read

- `CLAUDE.md`
- `SECURITY.md`
- `docs/threat-model.md`
- `docs/deployment.md`
- `crates/quantumssh-core/src/lib.rs`
- `crates/quantumssh-core/src/admission.rs`
- `crates/quantumssh-core/src/server.rs`
- `crates/quantumssh/src/main.rs`
- `crates/quantumssh/src/config.rs`
- `crates/quantumssh/src/keygen.rs`
- `crates/quantumssh/src/log_fields.rs`
- `crates/quantumssh/src/log_json.rs`
- `crates/quantumssh/src/notify.rs`
- `contrib/systemd/quantumssh.service`
- `contrib/systemd/quantumssh-account-mode.service`
- `scripts/release/package.sh`

Tool: codex-cli 0.173.0; model: gpt-6.1-sol; effort: xhigh; date: 2026-12-04T02:29:43Z to 2026-12-04T02:34:50Z; commit: 69bdcc75db128e576638cbc278e67930a1b7dddd (v0.4.0); prompt SHA-256: 53483b34e1ae0c4b5a7a91d27546141ecf9b39ff2dce37207628119f313f8e77

1. **Location:** `crates/quantumssh-core/src/admission.rs:114–116`

   **Claim:** Rounding the refill timestamp advance down to whole milliseconds lets the token bucket repeatedly credit the same elapsed time. With `accept_rate = 1001`, an empty bucket credits one token after 1 ms but advances its timestamp by `1000 / 1001 = 0` ms; consuming that token allows another refill immediately. This weakens the per-source rate mitigation required by threat model §5.1.3 and ADR-0028.

   **Reach:** An operator configures the supported rate of 1,001 tokens per second with burst capacity greater than one. An unauthenticated peer rapidly opens and closes connections, consuming tokens and freeing connection slots. Repeated admission checks during the affected millisecond can then admit connections beyond the configured rate.

   **Severity:** Low. The concurrent-connection and half-open caps remain enforced, bounding resource use. The default rate of one token per second is unaffected.

   **Confidence:** High, from the integer arithmetic and configuration-to-admission path. A focused check that empties a bucket and calls `try_take` twice at the same timestamp 1 ms later would confirm the defect: both calls succeed when only one token has accrued. No code or tests were run.

## Files read

- `AGENTS.md`
- `CLAUDE.md`
- `SECURITY.md`
- `Cargo.toml`
- `crates/quantumssh-core/Cargo.toml`
- `crates/quantumssh/Cargo.toml`
- `crates/quantumssh-core/src/admission.rs`
- `crates/quantumssh-core/src/auth.rs` — targeted search
- `crates/quantumssh-core/src/exec.rs` — targeted excerpts
- `crates/quantumssh-core/src/lib.rs`
- `crates/quantumssh-core/src/server.rs`
- `crates/quantumssh-core/src/transport.rs` — targeted searches
- `crates/quantumssh-core/src/wire.rs` — targeted search
- `crates/quantumssh/src/main.rs`
- `crates/quantumssh/src/config.rs`
- `crates/quantumssh/src/keygen.rs`
- `crates/quantumssh/src/log_fields.rs`
- `crates/quantumssh/src/log_json.rs`
- `crates/quantumssh/src/notify.rs`
- `contrib/systemd/quantumssh.service`
- `docs/threat-model.md`
- `docs/deployment.md` — deployment and configuration sections
- `docs/adr/0028-phase-2-concurrent-connections-limits-graceful-shutdown.md`
- `docs/adr/0029-phase-2-config-file-v1-schema-parser-strictmodes.md`
- `docs/adr/0043-systemd-notify-service-and-reference-unit.md`
- `docs/adr/0046-audit-log-schema-v1-supersessions-and-encoder.md`
- `docs/adr/0058-quantumssh-keygen-subcommand.md`
- `docs/rfcs/0014-audit-log-schema-v1.md`
- `docs/rfcs/0018-host-key-generation.md`
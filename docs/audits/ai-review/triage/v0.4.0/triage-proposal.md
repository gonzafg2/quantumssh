Proposed triage of stage 1 (RFC-0023). Proposals by Claude (claude-fable-5-2) for the maintainer, who decides every finding (ADR-0084). Not for publication.

# Proposed triage of stage 1

## What this document is

The three tools (agy, codex, opencode) each reviewed the six areas of `docs/audits/scope.md` at tag `v0.4.0`, commit `69bdcc75db128e576638cbc278e67930a1b7dddd`. Their findings were grouped into 29 groups, and three triage agents proposed a verdict, a severity and a confidence for each group, reading only the extracted copy of that tag. A fourth pass, the skeptic, then tried to overturn every proposed dismissal. This document records the result.

The verdicts used:

- **holds**: the claim is true of the code at the tag.
- **does_not_hold**: lines of the code, quoted in the section, make the claim false.
- **needs_reproduction**: reading the code cannot settle the claim; the section says what would.
- **residual**: the threat model already names it as an accepted limit. No group is proposed as residual.

Severities follow the scale of ADR-0084 §3, as `scope.md` restates it.

## Outcome

| Verdict after the challenge | Groups |
|---|---|
| holds | 27 |
| does_not_hold | 1 |
| needs_reproduction | 1 |
| residual | 0 |
| Total | 29 |

Of the 27 groups that hold, 3 are proposed Medium, 11 Low and 13 Informational. None is proposed Critical or High.

**The challenge.** Only A4-06 was proposed as does_not_hold, so it is the only group challenged. The dismissal stood; its section gives the reason.

**Transcription check.** While writing, the scribe re-read the primary quoted lines of all 29 groups, and most secondary ones, in the frozen tree. The quoted text and line numbers match. This was a check of the quotes, not a second verdict. Statements about code outside the tree (the standard library other than `path.rs`, tokio, the kernel, systemd, OpenSSH, the GitHub actions) were not re-checked and are marked as such in each section.

**Points that need the maintainer's decision first:**

- A1-01 and A4-02 are the same defect, reported by agy in two areas, with two proposed severities (Medium and Low). Both proposals turn on the same question: whether ADR-0026's re-keying limits count as a mitigation the threat model claims.
- A3-01 was rated High by the tool and is proposed Medium. Its kernel-side behaviour was not run; the section gives a reproduction for the privsep container.
- A4-01 is the only Medium that two tools reported independently, and the proposal agrees with high confidence.
- A6-05 can only be settled by a workflow run in a scratch repository.
- Several severities depend on how the threat model's text is read (A1-03, A2-01, A5-01, A5-04, A6-04). Each section states the alternative.

## Summary

| Id | Title | Tools | Proposed verdict | Proposed severity | Confidence |
|---|---|---|---|---|---|
| A1-01 | No server-initiated re-key before a channel opens or after the server's `CHANNEL_CLOSE`; sequence numbers wrap with no ceiling | agy | holds | Medium | high |
| A1-02 | `base64_decode` copies the host key's private container into a plain `Vec` that is freed without erasure | codex, agy | holds | Low | high |
| A1-03 | Identification string carries the exact release version (major.minor.patch) | agy | holds | Low | medium |
| A1-04 | Re-key completion deadline is absent when the handshake timeout overflows `Instant`, so a peer can stall a server-initiated re-key | agy | holds | Informational | medium |
| A2-01 | Account mode: an unlisted user name skips the key-list scan that a listed name runs | codex | holds | Low | medium |
| A2-02 | Account mode: the record read at authentication refuses UID 0 but not the service account's UID | agy | holds | Low | high |
| A2-03 | Certificate options and extensions are not checked for lexical order, duplicates or empty names | agy | holds | Informational | medium |
| A2-04 | `auth_signed_data` grows its buffer after writing the session identifier, so a copy can be freed unerased | agy | holds | Informational | medium |
| A3-01 | Launcher reaps with a blocking wait on its only thread; a session leader held as a zombie by a ptracer freezes it for every account | agy | holds | Medium | medium |
| A3-02 | The network server keeps the launcher's kernel session keyring; only session helpers join a fresh one | agy | holds | Low | high |
| A3-03 | Launcher's `kill_group` signals the group before the leader, leaving a window before the helper's `setsid` | agy | holds | Informational | high |
| A3-04 | The launcher never closes its copy of the listening socket (ADR-0066 §2 step 4) | agy | holds | Informational | high |
| A3-05 | The network server loads account key files with no file check of its own (ADR-0066 §2 step 4) | agy | holds | Informational | high |
| A4-01 | Zero-length `CHANNEL_DATA` before `exec` grows `pre_exec_stdin` without bound and without spending window | codex, agy | holds | Medium | high |
| A4-02 | The server never initiates a re-key in `BeforeOpen` or `ServerClosed`, so ADR-0026's limits and the nonce backstop do not apply there | agy | holds | Low | high |
| A4-03 | `spawn_remote` disarms the `EndGuard` before its fallible steps, so a started account-mode session is not ended when one fails | agy | holds | Low | high |
| A4-04 | The re-key completion deadline is the fourth arm of a `biased` select behind the read, and inline frames during the re-key are uncounted | agy | holds | Informational | medium |
| A4-05 | After the server's `CHANNEL_CLOSE` the PTY master stays open and requests and window adjusts are still answered | agy | holds | Informational | high |
| A4-06 | Test `expand_path_handles_tilde_forms` is claimed to fail on `~//x` | opencode | does_not_hold | none | high |
| A5-01 | StrictModes checks ancestor directories for group/world-writability only, never for ownership | agy | holds | Low | high |
| A5-02 | Token-bucket refill truncates its timestamp advance to whole milliseconds and credits the same time twice | codex, agy | holds | Low | high |
| A5-03 | StrictModes and keygen check only the canonical path, so the directory holding a symlink in the configured path is never checked | agy | holds | Low | high |
| A5-04 | keygen prints the private key's observed mode but never refuses when it is wider than 0600 | agy | holds | Low | medium |
| A5-05 | A very large `drain_timeout` overflows `EXTEND_TIMEOUT_USEC=` and can panic the accept loop at shutdown | agy | holds | Informational | high |
| A6-01 | `check-binary.sh` passes when `readelf` or `otool` fails, although it is documented as fail closed | agy | holds | Informational | high |
| A6-02 | The gate-digest checks compare the union of the records, not which gate recorded which tarball | agy | holds | Informational | high |
| A6-03 | precheck takes the key and pin set from `origin/main` but runs `pinned-signature-check.sh` from the tag's tree | opencode | holds | Informational | high |
| A6-04 | The draft's notes embed build-env files raw inside code fences, and `verify-release.sh` never reads the release body | agy | holds | Informational | high |
| A6-05 | The sbom job's output is not held to one regular file and is extracted into the tarballs' `dist/`; attest does not count `*.cdx.json` | agy | needs_reproduction | none | medium |

No verdict carries the "(challenged)" mark: the one challenged dismissal, A4-06, stood.

---

# Area 1. The pre-authentication path

## A1-01. No server-initiated re-key before a channel opens or after the server's `CHANNEL_CLOSE`; sequence numbers wrap with no ceiling

- **Reported by:** agy, area 1, item 1 (claim and reach steps 1-5), rated Medium.
- **Proposed verdict:** holds. **Proposed severity:** Medium. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/channel.rs:365`
  - `crates/quantumssh-core/src/channel.rs:396`
  - `crates/quantumssh-core/src/transport.rs:962`
  - `crates/quantumssh-core/src/transport.rs:1641`
  - `crates/quantumssh-core/src/transport.rs:212`
  - `crates/quantumssh-core/src/cipher.rs:316`
  - `crates/quantumssh-core/src/cipher.rs:433`

**Claim.** Neither the transport nor the cipher stops a sequence number from wrapping: both counters advance with `wrapping_add(1)` and depend on the channel driver starting a re-key. The driver starts one only in the `Running`, `Idle` and `Draining` channel states. An authenticated peer that opens no channel (`BeforeOpen`), or withholds its `CHANNEL_CLOSE` after the server's (`ServerClosed`), can keep exchanging packets without the 1 GiB, 1 hour or 2^31-packet trigger ever firing. After 2^32 packets under `chacha20-poly1305@openssh.com` the nonce repeats under the same keys; under `aes256-gcm@openssh.com` a debug build panics and a release build passes ADR-0026's limits.

**Evidence.** The only place a re-key is started is gated on the channel state, `crates/quantumssh-core/src/channel.rs:365-372`:

```rust
if session.rekey_due()
    && matches!(d.state, ChannelState::Running | ChannelState::Idle | ChannelState::Draining)
{ session.begin_rekey().await?; }
```

The interval timer is gated the same way, `channel.rs:396-403` (`session.rekey_wake_at()` only in those three states, else `None`). `begin_rekey` has no other caller.

Both excluded states accept unlimited traffic and make the server send:

- `channel.rs:728` `session.write_packet(&[SSH_MSG_REQUEST_FAILURE]).await?;` for every `GLOBAL_REQUEST` with `want_reply`, in any state;
- `channel.rs:767-785`: a `CHANNEL_OPEN` that is not the first `session` gets an `OPEN_FAILURE` and the state does not change;
- `channel.rs:738` `SSH_MSG_IGNORE | SSH_MSG_UNIMPLEMENTED | SSH_MSG_DEBUG => Ok(()),`;
- `channel.rs:1071-1073`: in `ServerClosed`, `CHANNEL_DATA` returns `Ok` before the window check.

The channel phase has no timer: `crates/quantumssh-core/src/server.rs:515-516` `guard.mark_authenticated(); t.serve(host_key, rekey, children).await`.

No ceiling exists below the driver: `transport.rs:962` `self.seq_rx = self.seq_rx.wrapping_add(1);`, `transport.rs:1641` `self.seq_tx = self.seq_tx.wrapping_add(1);`, and the ChaCha nonce is the counter, `cipher.rs:316` `let nonce = u64::from(seqnr).to_be_bytes();`. The counters reset only at NEWKEYS (`transport.rs:477`, `484`, `1191`, `1289`). For GCM, `cipher.rs:433-437` is a `debug_assert_eq!` only; its nonce uses a 64-bit invocation counter (`cipher.rs:453`), so a release build does not repeat a GCM nonce, it only exceeds the re-key limits.

Three statements in the tree are therefore false in these two states:

- `transport.rs:212-215`: "the packet trigger makes that impossible by construction";
- `channel.rs:735-737`: "still counted by the transport's byte and packet re-key triggers, so they cannot stall the nonce schedule";
- ADR-0026: "so a quiet connection still re-keys on schedule".

opencode's area-1 output repeats the second claim ("the 2^31-packet re-key backstop fires well before the u32 wrap").

Limits on reach, from the code: the peer must authenticate first. A re-key the client starts is honoured in every state (`channel.rs:421-423`), so a client that re-keys itself is unaffected. Forcing the wrap takes 2^32 packets, about 120 to 160 GB at the minimum packet sizes, and the repeated nonces protect the connection of the peer that forced it. A stock `ssh -N` connection opens no channel, so it stays in `BeforeOpen` and never gets the one-hour re-key.

**Severity reasoning.** Medium, because an authenticated peer reaches it directly and it weakens ADR-0026's bound and the AEAD's nonce uniqueness without crossing a boundary. The threat model's own text does not name re-keying (ADR-0026 ties it to §2.4); if the maintainer holds the scale to that text, Low.

**How to confirm.** In `crates/quantumssh-core/tests/accept.rs`, copy `packet_threshold_triggers_server_rekey` (line 1256, `max_packets: 40`): after `authenticate_full`, open no channel, send 100 `SSH_MSG_GLOBAL_REQUEST` with `want_reply = true` and read the replies. ADR-0026 expects an `SSH_MSG_KEXINIT` from the server once 40 packets pass; if the finding holds, the client reads 100 `SSH_MSG_REQUEST_FAILURE` and no KEXINIT. Repeat after an exec has finished, with the client withholding `CHANNEL_CLOSE`. With a stock client: hold `ssh -N -o ServerAliveInterval=30` for over an hour against the release binary and check that no `rekey.completed` with `initiator: server` is logged, where `ssh host 'sleep 4000'` logs one.

**Same defect as A4-02.** See "Locations shared across areas".

## A1-02. `base64_decode` copies the host key's private container into a plain `Vec` that is freed without erasure

- **Reported by:** codex, area 1, item 1, rated Medium; agy, area 1, item 2, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/host_key.rs:456`
  - `crates/quantumssh-core/src/host_key.rs:135`
  - `crates/quantumssh-core/src/host_key.rs:468`
  - `crates/quantumssh-core/src/host_key.rs:124`
  - `crates/quantumssh/src/main.rs:447`

**Claim.** Loading the host key decodes the PEM body with `base64_decode`, which first copies the whole base64 text, both private seeds included, into an ordinary `Vec<u8>` named `trimmed` and drops it without zeroizing. The surrounding `Zeroizing` buffers and the stack wipe do not reach that allocation, so the seeds stay in freed heap memory after every start. agy adds two smaller cases: the decode buffer `out` is dropped unerased on a decode error, and the PEM `body` is collected into a growing `String` before it is wrapped in `Zeroizing`, so an earlier, smaller buffer can be freed unerased.

**Evidence.** `crates/quantumssh-core/src/host_key.rs:456-460`:

```rust
let trimmed: Vec<u8> = input
    .iter()
    .copied()
    .filter(|c| !c.is_ascii_whitespace())
    .collect();
```

`trimmed` holds the whole input and nothing erases it before the function returns at line 481. The input is the private container: `host_key.rs:135` `let raw = Zeroizing::new(base64_decode(body.as_bytes()).ok_or(HostKeyError::BadContainer)?);`, where `body` is the PEM body that lines 122-131 wrap in `Zeroizing` with the comment "the base64 body encodes the private-seed container; erase it on drop". So the code erases one copy of the body and leaves a second. It runs at every start: `crates/quantumssh/src/main.rs:447` `match HostKey::from_openssh_pem(&pem)`. The wipe at `host_key.rs:115` (`zeroize::zeroize_stack::<LOAD_WIPE_BYTES>()`) clears stack, not heap.

This is not the residual that threat model §4.3 names. §4.3 excludes "the short-lived copies a primitive crate or the compiler leaves on the stack"; `trimmed` is a first-party heap value, and §4.3 says "The erasure reaches the values that hold a key for as long as it is in use, which are erased when dropped".

agy's smaller cases:

- `host_key.rs:468-479`: `out` is a plain `Vec` until the caller wraps it, and `value(c)?` (line 472) or `_ => return None` (line 477) drops it with a partial decode. That needs a malformed key file, which stops the start.
- `host_key.rs:124-131`: `collect::<String>()` grows by reallocation before `Zeroizing::new` sees the final buffer. Whether a freed earlier buffer holds the seeds depends on line length, comment length and the allocator, so reading does not settle that part (agy's 4,480-byte figure fits 70-character lines).

**Severity reasoning.** Low. Reading the freed block needs a memory-disclosure defect, which the absence of first-party `unsafe` (threat model §6.2) stands in front of, and the expanded key stays in live memory for the server's lifetime (`HostKey { signing: Box<SigningKey> }`, `host_key.rs:87-91`). codex rated it Medium on the scale's wording "weakens a mitigation the threat model claims", which also fits; the choice is the maintainer's.

**How to confirm.** Add a test-only global allocator that records each block's bytes at dealloc, call `HostKey::from_openssh_pem` on a generated key, and assert that no freed block contains a 40-character run of the PEM body taken from the lines that carry the seeds; the test fails at v0.4.0. Without code: start the release binary on Linux with a throwaway host key, take `gcore <pid>`, and `grep -c -F '<one 70-character body line from the last third of the key file>' core.<pid>`. The PEM and `body` are erased, so a match is the unerased copy; no match does not refute it, because the allocator may have reused the block.

## A1-03. Identification string carries the exact release version (major.minor.patch)

- **Reported by:** agy, area 1, item 3, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/wire.rs:39`
  - `crates/quantumssh-core/src/transport.rs:289`
  - `docs/threat-model.md:315`
  - `docs/threat-model.md:760`

**Claim.** The server's identification string is built from the Cargo package version, so every anonymous TCP peer reads `SSH-2.0-quantumssh_0.4.0` before sending anything, and no setting changes it. agy reads this as contrary to threat model §3.2.1 ("no exposure of detailed server-version banners") and to §5.1.1's test handle ("must not include a build-system minor-release identifier").

**Evidence.** `crates/quantumssh-core/src/wire.rs:39`:

```rust
pub const SERVER_ID: &str = concat!("SSH-2.0-quantumssh_", env!("CARGO_PKG_VERSION"));
```

with `crates/quantumssh-core/Cargo.toml:3` `version = "0.4.0"`. `crates/quantumssh-core/src/transport.rs:289-295` writes it before reading the peer's line:

```rust
our_id_line.extend_from_slice(wire::SERVER_ID.as_bytes());
our_id_line.extend_from_slice(b"\r\n");
stream.write_all(&our_id_line)
```

`SERVER_ID` is a constant; its only other uses are the exchange hash (`transport.rs:416`, `1255`), and `crates/quantumssh/src/config.rs` has no key for it.

The threat model states the opposite as a default: `docs/threat-model.md:313-315` "Defaults must close these vectors without operator action: no password authentication, no exposure of detailed server-version banners", and `docs/threat-model.md:760-764` "The software-version string must not include a build-system minor-release identifier or operator-provided metadata in the default configuration." The value comes from the build system and includes the minor and patch numbers. The triage found no ADR or RFC in the tree that decides the banner's content otherwise.

The reading of "build-system minor-release identifier" is the open point: if the maintainer meant distribution or build metadata beyond the release version, the code complies and the threat model's wording is what needs the change (Informational).

**Severity reasoning.** Low: the version only helps a peer pick an exploit for a defect that must exist in that release, which §6.2's controls stand in front of; §6 lists no banner mitigation, so the scale's Medium wording does not apply.

**How to confirm.** Run the release binary and read the first line it sends: `nc 127.0.0.1 <port> </dev/null | head -1` prints `SSH-2.0-quantumssh_0.4.0`. `ssh -v` shows the same as "remote software version quantumssh_0.4.0".

## A1-04. Re-key completion deadline is absent when the handshake timeout overflows `Instant`, so a peer can stall a server-initiated re-key

- **Reported by:** agy, area 1, item 1 (reach step 6), rated Medium.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/transport.rs:1061`
  - `crates/quantumssh-core/src/channel.rs:456`
  - `crates/quantumssh-core/src/channel.rs:297`
  - `crates/quantumssh/src/config.rs:267`
  - `crates/quantumssh/src/main.rs:837`

**Claim.** The re-key completion deadline is the operator's `server.handshake_timeout`, which the configuration accepts up to 2^63 - 1 seconds. When adding it to the re-key's start instant overflows, `rekey_deadline()` returns `None` and no deadline is armed. A peer in a running session can then ignore the server's KEXINIT indefinitely and keep sending packets that are handled inline, such as `CHANNEL_WINDOW_ADJUST` with add = 0, until its receive sequence number wraps.

**Evidence.** `crates/quantumssh-core/src/transport.rs:1061-1069`:

```rust
pub(crate) fn rekey_deadline(&self) -> Option<Instant> {
    if !self.rekey_active() { return None; }
    let rekey = &self.stage.rekey;
    rekey.started.checked_add(rekey.thresholds.completion_deadline)
}
```

The timer arm is skipped on `None`, `crates/quantumssh-core/src/channel.rs:456` `() = sleep_until_opt(rekey_deadline), if rekey_deadline.is_some() => {`. The deadline is the handshake timeout: `transport.rs:232` `completion_deadline: handshake_budget,` from `crates/quantumssh/src/main.rs:837` `rekey: RekeyThresholds::bsi_defaults(resolved.handshake_timeout),`, and `crates/quantumssh/src/config.rs:267` and `293` accept values up to `i64::MAX.unsigned_abs()`.

While the server waits for the peer's KEXINIT, inbound packets are not counted: `transport.rs:1151-1154` returns `RekeyStep::PassToChannel`, and `channel.rs:297-301` handles `SSH_MSG_CHANNEL_DATA | SSH_MSG_CHANNEL_WINDOW_ADJUST | SSH_MSG_CHANNEL_EOF` inline (only other messages count toward `MAX_DEFERRED`). A `WINDOW_ADJUST` of 0 passes `channel.rs:1109-1112`. `seq_rx` then advances with `wrapping_add(1)` (`transport.rs:962`).

So the claim is true as written, under a narrow condition. The overflow needs a timeout within the machine's uptime of 2^63 - 1 seconds, and the same value is the pre-authentication budget (`crates/quantumssh-core/src/server.rs:507`), so that operator has already removed the handshake deadline. The code comment at `transport.rs:1057-1060` states the choice ("a deadline that far out never fires anyway"). While stalled the server sends nothing, so only the peer's own sending direction can repeat a nonce. With the default 30 s the 2^31 packets left before the wrap would need about 7 x 10^7 packets per second.

**Severity reasoning.** Informational. It needs an operator-set value inside the operator's own authority (threat model §4.4) and exposes nothing beyond the stalling peer's connection. A hard ceiling on the sequence numbers, as for A1-01, would close it too.

**How to confirm.** In `crates/quantumssh-core/tests/accept.rs`, start the server with `RekeyThresholds { max_packets: 40, completion_deadline: Duration::MAX, .. }`, run an exec that outputs enough to cross 40 packets, and when the server's KEXINIT arrives answer only with `CHANNEL_WINDOW_ADJUST` (add = 0) packets. If the finding holds, the server accepts them without limit and never disconnects with `rekey-timeout`; with `completion_deadline: Duration::from_secs(5)` it disconnects after 5 s.

---

# Area 2. Authentication

## A2-01. Account mode: an unlisted user name skips the key-list scan that a listed name runs

- **Reported by:** codex, area 2, item 1, rated Medium. opencode looked at the same difference and decided it was not a reportable finding (see "Not mapped").
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/auth.rs:271`
  - `crates/quantumssh-core/src/auth.rs:350`
  - `crates/quantumssh-core/src/auth.rs:260`
  - `docs/threat-model.md:1495`

**Claim.** In account mode a request for an unlisted user name is resolved against an empty key list, while a listed name's stored keys are scanned before an unauthorized bare key is refused. The two paths do different amounts of work, which could give an unauthenticated peer a timing signal that tells listed names from unlisted ones, contrary to threat model §6.3 and RFC-0019 §3.

**Evidence.** `crates/quantumssh-core/src/auth.rs:271-280`:

```rust
static NO_KEYS: AuthorizedKeys = AuthorizedKeys { keys: Vec::new() };
let listed = accounts.by_name.get(user);
let candidate = resolve(key_algorithm, key_blob, user, listed.unwrap_or(&NO_KEYS), trusted_cas)?;
listed.is_some().then_some(candidate)
```

and `auth.rs:350-351`:

```rust
keys.iter().find(|k| k.blob == key_blob)
```

For a bare key (`auth.rs:538` `let ak = authorized_keys.lookup(key_blob)?;`) an unlisted name makes zero comparisons and a listed name with N keys makes up to N, plus a hash-map hit instead of a miss. Both paths then take the same failure branch. Certificates do equal work for both: `cert::verify` runs at `auth.rs:554` and the result is discarded at line 280. A listed account with no key (`AuthorizedKeys::none()`) is indistinguishable from an unlisted name.

So the work is not equal by construction, and three statements say it is:

- the comment at `auth.rs:260-263`: "An unlisted name does the same work as a listed one, against an empty key set ... Its reply and its timing therefore do not tell it apart";
- `docs/threat-model.md:1495-1496`: "An unlisted name fails as a wrong key does, in its reply and in its timing, so the list is not an enumeration oracle";
- RFC-0019 §3: "no lookup that a listed name would not also make".

What reading does not settle is whether the difference can be observed. Each comparison is a slice equality on a 51-byte blob that stops at the first differing byte, with no cryptography and no I/O, so the signal is a few nanoseconds per stored key. The user name is fixed per connection (`crates/quantumssh-core/src/transport.rs:702`), each connection has 12 requests, and admission limits bound the sampling.

**Severity reasoning.** Low on that basis. If a measurement separates the two names at the key counts operators use, the scale's Medium applies (a claimed mitigation weakened, reachable before authentication); if it never does, this is a mismatch between the documents and the code (Informational).

**How to confirm.** Start account mode with one listed account whose key file holds N keys, for N = 1, 10, 1,000 and 100,000. From a host on the same LAN, interleave connections for the listed name and for an unlisted one, send 11 unsigned `publickey` probes per connection with an Ed25519 key that is in no file, and record the time from each request to its `SSH_MSG_USERAUTH_FAILURE`. Compare the two distributions over at least 10^5 samples per name. A microbenchmark of `resolve_account` for both names at each N gives the upper bound of the signal.

## A2-02. Account mode: the record read at authentication refuses UID 0 but not the service account's UID

- **Reported by:** agy, area 2, item 1, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/auth.rs:341`
  - `crates/quantumssh-core/src/launcher/runtime.rs:263`
  - `crates/quantumssh/src/account_mode.rs:151`
  - `crates/quantumssh-core/src/channel.rs:1007`

**Claim.** `auth::read_account` refuses an account whose UID is 0 but accepts one whose UID equals the network server's service account, which both the startup check and the launcher refuse. Such an account completes authentication, gets `SSH_MSG_USERAUTH_SUCCESS` and an `auth.succeeded` record, leaves the half-open limits, and then has every session start refused by the launcher, with `exec.started` and `exec.finished` records that carry the service UID as `executing_uid` and exit status 127.

**Evidence.** `crates/quantumssh-core/src/auth.rs:340-342`:

```rust
match tokio::task::spawn_blocking(move || resolve(&user)).await {
    Ok(Ok(record)) if record.uid != 0 => Ok(record),
    Ok(Ok(_)) => Err("uid_0"),
```

`AccountMode` (`auth.rs:289-294`) holds only `keys` and `resolve`, so this function has no service UID to compare with. The other two checks do compare: `crates/quantumssh-core/src/launcher/runtime.rs:263` `if record.uid == 0 || record.uid == self.options.service_uid {` returning `Refusal::Unresolved`, and `crates/quantumssh/src/account_mode.rs:151` `Ok(record) if record.uid == service.uid => {` returning a startup error.

The state can arise after startup: `account_mode.rs:158-167` keeps a listed account that does not resolve at startup (a warning, then `accounts.insert(entry.name.clone())`), and the record is read again per connection. Either way it takes a root write to `/etc/passwd` that gives a listed account the service account's UID.

Effect, from the code: `crates/quantumssh-core/src/transport.rs:780-801` sends the success payload and emits `auth.succeeded`; `crates/quantumssh-core/src/server.rs:515` `guard.mark_authenticated();`; on the launcher's refusal `channel.rs:1007-1019` keeps the UID read at authentication ("A refusal keeps the UID read at authentication") and emits `exec.started` with it, and `channel.rs:1046` sets `EXIT_SPAWN_FAILED`. No session runs.

RFC-0019 §4 lists only "its UID may have become 0" for this read, so the code matches that text; the gap is against the rule the launcher and the startup check apply (ADR-0064 §2, ADR-0066 §1).

**Severity reasoning.** Low: the launcher's own check, which threat model §4.2 names ("its UID is neither 0 nor the network server's"), bounds the impact to an authentication that can start nothing and to audit records for it.

**How to confirm.** In the root container of `tests/privsep`, start account mode with a listed account `late` that `/etc/passwd` does not have, then run `useradd -o -u "$(id -u quantumssh)" late` and connect with its key: `ssh late@host true` authenticates (`auth.succeeded` is logged) and exits 127, with `exec.started` carrying the service UID. In-process: an `AccountResolver` fixture (`auth.rs:285`) that returns the service account's UID makes `authenticate` send `SSH_MSG_USERAUTH_SUCCESS` where the fix would send `SSH_MSG_USERAUTH_FAILURE`.

## A2-03. Certificate options and extensions are not checked for lexical order, duplicates or empty names

- **Reported by:** agy, area 2, item 2, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/cert.rs:331`
  - `crates/quantumssh-core/src/cert.rs:281`
  - `crates/quantumssh-core/src/cert.rs:285`

**Claim.** `for_each_option` checks only that the critical-options and extensions fields are sequences of (name, data) string pairs. It does not enforce draft-ietf-sshm-cert §2.2's rules that names are lexically ordered, appear once and are not empty. agy states there is no bypass today, because any critical option refuses the certificate and only `permit-pty` is read, but that the parser accepts certificates OpenSSH would reject and that duplicates would become ambiguous once a parameterized option is enforced.

**Evidence.** `crates/quantumssh-core/src/cert.rs:331-339`:

```rust
fn for_each_option(field: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Option<()> {
    let mut r = Reader::new(field);
    while r.remaining() > 0 {
        let name = r.string(field.len()).ok()?;
        let data = r.string(field.len()).ok()?;
        f(name, data);
    }
    Some(())
}
```

No comparison with the previous name, no duplicate check and no length check on `name`.

It changes no outcome at v0.4.0: `cert.rs:281` sets `has_critical_options` for any pair and `cert.rs:205-207` refuses the certificate; `cert.rs:285-290` reads only `permit-pty`, where a repeat sets the same flag and non-empty data on any occurrence refuses the certificate (`cert.rs:289`, `292-294`). Both fields are inside the CA-signed range (`cert.rs:273` `let signed = &blob[..blob.len() - r.remaining()];`, checked at `cert.rs:188`), so a peer cannot reorder or repeat them without the CA's key.

The code does what ADR-0050 §5 check 1 decided ("Its options and extensions parse as name and data string pairs"). Two parts of the claim cannot be checked in the frozen tree: the draft's exact wording, and that OpenSSH's `sshkey_cert_from_blob` rejects such certificates. The triage agent's recollection is that OpenSSH validates only the pair structure there, which would remove the differential; that needs checking against the OpenSSH source.

**Severity reasoning.** Informational, hardening with no current effect.

**How to confirm.** In the tests of `crates/quantumssh-core/src/cert.rs`, build a certificate signed by the test CA whose extensions field holds `permit-pty` followed by `a-first`, and another with `permit-pty` twice: `verify` returns `Ok` for both. To settle the differential, write the same certificates to files and run `ssh-keygen -L -f <cert>` and a login against an OpenSSH 10.6 sshd that trusts the CA.

## A2-04. `auth_signed_data` grows its buffer after writing the session identifier, so a copy can be freed unerased

- **Reported by:** agy, area 2, item 3, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/auth.rs:729`
  - `crates/quantumssh-core/src/wire.rs:310`
  - `crates/quantumssh-core/src/transport.rs:767`

**Claim.** `auth_signed_data` returns `Zeroizing<Vec<u8>>` so that the buffer holding `session_id` is erased on drop, but it builds the buffer with `Writer::new()`, which starts with no capacity. Appending the request payload after the session identifier reallocates the `Vec` and frees the earlier block, which holds the session identifier, without erasing it. agy notes the session identifier is not a secret, so there is no confidentiality impact.

**Evidence.** `crates/quantumssh-core/src/auth.rs:729-734`:

```rust
pub fn auth_signed_data(session_id: &[u8; 32], payload_without_sig: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut w = Writer::new();
    w.put_string(session_id);
    w.put_bytes(payload_without_sig);
    Zeroizing::new(w.into_bytes())
}
```

`crates/quantumssh-core/src/wire.rs:310-312` `pub const fn new() -> Self { Self { buf: Vec::new() } }`. After `put_string` the `Vec` holds 36 bytes; `put_bytes` then needs 36 + n bytes, more than its capacity, so the `Vec` grows, and when the allocator moves the block the old one, holding the length and the session identifier, is freed as it is. `Zeroizing` wraps only the final buffer. Whether the block moves is the allocator's choice, so "reliably" is not settled by reading. The path runs on every signed request whose key resolves (`crates/quantumssh-core/src/transport.rs:767-768`).

The tree itself names the pattern: `wire.rs:314-317` says of `with_capacity` "An encoder of secret material sizes it so the buffer never moves: a reallocation would leave an unerased copy behind (threat model §4.3)", and `transport.rs:119-121` gives `H` "the same erase-on-drop handling as the secret itself".

On impact: the session identifier is the exchange hash, which both ends hold and which derives no key without the shared secret `K`. The triage found no use of it alone that harms the session.

**Severity reasoning.** Informational: the code's own erasure intent is not met for this buffer, with no security impact identified.

**How to confirm.** With a test-only allocator that records each block's bytes at dealloc, call `auth_signed_data(&[0xAA; 32], &[0u8; 80])` and look for a freed block that contains 32 bytes of 0xAA. Or check the fix directly: with `Writer::with_capacity(4 + session_id.len() + payload_without_sig.len())` the buffer's pointer is the same before and after `put_bytes`.

---

# Area 3. The account-mode privilege boundary

## A3-01. Launcher reaps with a blocking wait on its only thread; a session leader held as a zombie by a ptracer freezes it for every account

- **Reported by:** agy, area 3, item 1, rated High.
- **Proposed verdict:** holds. **Proposed severity:** Medium. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/launcher/runtime.rs:360`
  - `crates/quantumssh-core/src/launcher/runtime.rs:370-375`
  - `crates/quantumssh-core/src/launcher/runtime.rs:90`
  - `crates/quantumssh-core/src/launcher/runtime.rs:144-146`
  - `crates/quantumssh-core/src/exec.rs:513-518`
  - `crates/quantumssh-core/src/session_helper.rs:228-241`
  - `crates/quantumssh-core/src/launcher/client.rs:168`
  - `contrib/systemd/quantumssh-account-mode.service:32-33`

**Claim.** `leader_exited` and `end_all` call the blocking `std::process::Child::wait` on the root launcher's single thread, on the assumption that a leader whose pidfd is readable, or that was just sent SIGKILL, can be reaped at once. If another process of the same account has ptrace-attached the leader and does not reap it, the leader stays a zombie the launcher cannot reap, so the wait blocks. While it blocks no account can start or end a session, and after a server exit the launcher never leaves `end_all`, so the unit neither stops cleanly nor restarts.

**Evidence.** Confirmed by reading:

- The launcher has one thread (`launcher/runtime.rs:90` `tokio::runtime::Builder::new_current_thread()`).
- A leader's exit is watched without reaping through a pidfd (`exec.rs:513-517`: `pidfd_open(...)`, then `fd.readable().await.is_ok()` returns).
- The loop then runs `launcher.leader_exited(id, ...)` (`runtime.rs:144-146`), which reaps synchronously: `runtime.rs:360` `let exit = session.leader.wait().map_or(Exit::Code(127), exit_of);`.
- `end_all` does the same, one session after another: `runtime.rs:371-374` `for (_, mut session) in self.sessions.drain() { kill_group(session.pid); let _ = session.leader.wait(); }`.
- `leader` is a `std::process::Child` (`runtime.rs:80`), and in the pinned toolchain (1.100.1) its `wait` is a blocking, EINTR-retrying `waitpid` (`library/std/src/sys/process/unix/unix.rs:1045`: `cvt_r(|| unsafe { libc::waitpid(self.pid, &mut status, 0) })?;`), so SIGTERM cannot bring control back to the loop either (`runtime.rs:142`).
- Nothing checks first that the zombie is the launcher's to reap; the server-side reaper uses the non-blocking `try_wait()` instead (`exec.rs:466`).
- The leader becomes the account's shell by `execve` (`session_helper.rs:229-234`, `Command::new(&args.program)...exec()`) with no `PR_SET_DUMPABLE`, seccomp filter or `no_new_privs` (no such call exists in `crates/`), so the account's own processes can ptrace it where Yama allows: scope 0, or scope 1 after the leader calls `PR_SET_PTRACER`. SFTP-only sessions run in the helper itself and cannot run code.

Not shown by the repository, and not run: the kernel side. The triage takes it from Linux's wait and ptrace semantics (`kernel/exit.c`, `wait_consider_task`: "A zombie ptracee is only visible to its ptracer"), while a pidfd polls readable as soon as the thread group is empty. On that basis `waitpid` in the launcher sleeps until the tracer reaps, detaches or dies.

Effects while it sleeps, from the code:

- No `start` is answered and the server's `Client::start` waits with no timeout (`launcher/client.rs:168` `rx.await.unwrap_or(Err(StartError::Failed))`), so sessions of every account hang after authentication. No `end` or `exited` is handled.
- In `end_all`, a tracer outside the killed group (after `setsid`, or in a second session) keeps the launcher from exiting, so after an unexpected server exit `Restart=on-failure` (`contrib/systemd/quantumssh-account-mode.service:33`) has nothing to act on. This pairs with A4-01, which lets an authenticated peer make the server exit.

No ADR, RFC or threat-model section mentions a ptraced leader, so it is not an accepted residual.

Aside, not in the tool's finding and unverified: in service-account mode `Reaper::run` re-arms `wait_exit` after a `try_wait` that returns `None` (`exec.rs:430-436`), which with the same zombie would spin that connection's reap task.

**Severity reasoning.** One authenticated account with a shell stops session starts for every account, which weakens §2.8 and §3.2.2 ("the authenticated user's authority on the host and nothing more") but gives no access to another account or to root. The scale's "stop the server for every user" clause for High is written for a peer who has not authenticated, hence Medium. The maintainer may rate it High if a session freezing the root launcher counts as crossing the boundary.

**How to confirm.** In the privsep container of the gate image (Linux, `kernel.yama.ptrace_scope` 0 or 1), start account mode with two listed accounts A and B. As A, run an `exec` over SSH whose command `exec`s a small program that forks; the parent calls `prctl(PR_SET_PTRACER, child)`; the child calls `setsid()`, then `ptrace(PTRACE_SEIZE, parent, 0, 0)`, and sleeps without waiting; the parent then calls `_exit(0)`. Check:

1. `strace -p <launcher pid>` or `/proc/<launcher pid>/syscall` shows it inside `wait4`;
2. `ssh B@host true` authenticates and then hangs;
3. `kill -TERM <launcher pid>` is not forwarded to the server.

Killing the tracer releases the launcher. For `end_all`: with the tracer alive, `kill -9` the network server and observe that the launcher never exits. The same test passing confirms a fix, for example reaping with `try_wait` and waiting again, as `exec.rs:464-475` does.

## A3-02. The network server keeps the launcher's kernel session keyring; only session helpers join a fresh one

- **Reported by:** agy, area 3, item 3, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/launcher/runtime.rs:449-479`
  - `crates/quantumssh/src/account_mode.rs:30-36`
  - `crates/quantumssh-core/src/session_helper.rs:218`
  - `docs/threat-model.md:633-635`

**Claim.** The network server never joins a session keyring of its own, so it possesses whatever session keyring the root launcher was started with. Under the shipped unit that keyring is systemd's private, empty one; started outside it (by hand as root, another init, or `KeyringMode=inherit`), a compromised server would possess the invoking session's keyring and the keys linked into it.

**Evidence.** The server is spawned at `launcher/runtime.rs:456-464` (`Command::new(SELF_EXE)` ... `.uid(options.service_uid).gid(options.service_gid).env_clear().stdin(Stdio::from(theirs)).process_group(0)`), and its first steps are `crates/quantumssh/src/account_mode.rs:30-36`: `set_no_new_privs(true)`, `check_unprivileged()?`, `receive_listener(...)`. Neither joins a keyring. The only keyring call in the tree is the session helper's (`session_helper.rs:218` `if !own_session_keyring()`); a search of `crates/` and `contrib/` finds `keyutils`/`keyctl` in no other source file.

A session keyring is kept across fork, execve and a UID change (session-keyring(7); kernel behaviour, not run), and ADR-0074's own Context says the same: "Who inherits it. Every process of the unit does: the launcher, the network server, and every session" (`docs/adr/0074-...md:19-20`). ADR-0074 then fixed it for sessions only.

Threat model §4.2 lists what the server holds as "the service account's UID, no supplementary groups, no capabilities, and `no_new_privs`" (`docs/threat-model.md:633-635`) with no mention of the keyring, and §7's keyring residual covers sessions under a seccomp filter, not the server, so this is not an accepted residual.

Impact: under the shipped unit, systemd's default `KeyringMode=private` gives the unit a fresh keyring that the launcher never fills, so there is nothing to read. Started from a root login session, the server would possess that session's keyring and, through it, what is linked there.

**Severity reasoning.** It needs a compromised network server first (§4.2, §7) and a start outside the unit, hence Low.

**How to confirm.** On a Linux host or privileged container where keyrings work: as root run `keyctl session - sh`, then `keyctl add user probe s3cret @s`, note the keyring ID from `keyctl show @s`, and start account mode from that shell. Read the network server's session keyring ID, either with a temporary log line in `server_preflight` that calls `keyctl_get_keyring_id(KEY_SPEC_SESSION_KEYRING, false)`, or with `gdb -p <server pid>` calling `keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0)`: it equals the shell's. `strace -f -e trace=keyctl` on the launcher shows the join only in session helpers. Repeat under the shipped unit to confirm the keyring there is the unit's empty private one.

## A3-03. Launcher's `kill_group` signals the group before the leader, leaving a window before the helper's `setsid`

- **Reported by:** agy, area 3, item 2, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/launcher/runtime.rs:380-383`
  - `crates/quantumssh-core/src/launcher/runtime.rs:286-287`
  - `crates/quantumssh-core/src/session_helper.rs:196`
  - `crates/quantumssh-core/src/exec.rs:314-320`
  - `crates/quantumssh-core/src/exec.rs:495-498`

**Claim.** `kill_group` sends SIGKILL to the process group and then to the leader. The helper is not spawned in its own group; it creates one with `setsid` as its first step. A kill that arrives before `setsid` misses the group (ESRCH), and if the helper then runs `setsid`, the identity change, the shell and a fork before the second call, a descendant survives.

**Evidence.** `launcher/runtime.rs:380-383`: `fn kill_group(pid: Pid) { let _ = rustix::process::kill_process_group(pid, Signal::KILL); let _ = rustix::process::kill_process(pid, Signal::KILL); }`. The helper is spawned with no `process_group(0)` (`runtime.rs:286-287`: `let mut command = Command::new(SELF_EXE); command.arg(HELPER_ARG).args(args.to_args()).env_clear();`) and makes its own group itself (`session_helper.rs:196` `rustix::process::setsid()`). Until then no group has the leader's PID, so only the second call reaches it.

`ChildScope::drop` handles the same window in the other order and says why (`exec.rs:314-320`: "By PID, then by group: a child not yet leading its own group (ADR-0038 §6, the PTY helper before `setsid`) is reached by the first, the rest of its group by the second", then `kill_process(pid, ...)` and `kill_process_group(pid, ...)`). So the ordering difference and the window exist as claimed.

The window is the gap between two consecutive system calls in the launcher, in which the helper would have to complete `setsid`, the identity change, `execve` of the shell and a `fork`; it needs the launcher to be preempted exactly there. What survives is a process of the session's own account, which that account can already leave behind with `setsid` or `nohup` (ADR-0038 §7, "What 'no orphan' covers"), so no boundary is crossed and the threat model claims nothing here.

ADR-0064 §4 words the order as "to the process group and to the leader", so the code matches its ADR. The same group-then-leader order is in `exec.rs:495-498`, which service-account mode uses for the PTY helper that also calls `setsid` itself.

**Severity reasoning.** Informational, a hardening item.

**How to confirm.** By comparing the two functions. To force the interleaving in the privsep container: attach `strace -f` to the launcher with a delay injected on entry to the helper's `setsid` (about 1 s) and on exit from the launcher's first `kill` (about 3 s); run `ssh A@host 'sleep 300 & wait'` and close the channel at once so `end` arrives while the helper waits. The first `kill(-pid)` returns ESRCH, the helper then runs `setsid`, the shell and the fork, the second `kill(pid)` takes only the leader, and `pgrep -u A sleep` still finds the child. With the order reversed, as in `exec.rs:319-320`, nothing is left.

## A3-04. The launcher never closes its copy of the listening socket (ADR-0066 §2 step 4)

- **Reported by:** agy, area 3, item 4, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/launcher/runtime.rs:59-61`
  - `crates/quantumssh-core/src/launcher/runtime.rs:112-127`
  - `crates/quantumssh-core/src/launcher/runtime.rs:467-472`
  - `docs/adr/0066-account-mode-start-readiness-and-stop.md:114-115`

**Claim.** ADR-0066 §2 step 4 says the launcher sends `listener` and then closes its copy. The code sends a duplicate and keeps the `TcpListener` in the launcher's options for the life of the process.

**Evidence.** ADR-0066 §2 step 4 (`docs/adr/0066-...md:114-115`): "Send `listener` with the listening socket, then close the launcher's copy." Code: `start_server(options: &Options)` only borrows the options and passes a duplicate over SCM_RIGHTS (`launcher/runtime.rs:470` `&mut ancillary(&[options.listener.as_fd()]).buffer(),`); `serve` then moves `options`, listener included, into the launcher (`runtime.rs:122-123` `let mut launcher = Launcher { options,`), which lives until `serve` returns. `listener` appears nowhere else in the file (lines 61, 448 and 470), so nothing drops it.

Effects: the root process holds a descriptor of the listening socket for its whole life, though it never accepts on it, and the port stays bound and completes TCP handshakes into the backlog after the server has exited and until the launcher does, which is longer when `end_all` blocks (A3-01). It does not reach sessions as far as std opens sockets close-on-exec (std behaviour, not checked in this repository).

**Severity reasoning.** No boundary effect found: Informational, a mismatch between ADR-0066 and the code.

**How to confirm.** Start account mode and run `ls -l /proc/<launcher pid>/fd` (or `ss -ltnp`) after READY=1: the listening TCP socket is open in the launcher as well as in the server. Then `kill -9 <server pid>` while a session is held as in A3-01: `nc <host> <port>` still completes the TCP handshake.

## A3-05. The network server loads account key files with no file check of its own (ADR-0066 §2 step 4)

- **Reported by:** agy, area 3, item 5, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh/src/account_mode.rs:191-212`
  - `crates/quantumssh/src/account_mode.rs:119-123`
  - `crates/quantumssh/src/main.rs:463-478`
  - `crates/quantumssh-core/src/auth.rs:209-211`
  - `docs/adr/0066-account-mode-start-readiness-and-stop.md:137-138`

**Claim.** ADR-0066 §2 says the server reads its configuration and keys "with the same checks as today" and that the launcher's checks do not replace them. For each account's `authorized_keys` the server runs no permission or canonical-path check; only the launcher's check as root covers those files.

**Evidence.** ADR-0066 §2 (`docs/adr/0066-...md:137-138`): "It reads its configuration and keys as the service account, with the same checks as today. The launcher's checks do not replace them." The server does repeat a check on the configuration file, the host key and the CA file through `config::check_trusted_file` (`crates/quantumssh/src/main.rs:414`, `:426`, `:470`). For account key files it does not: `crates/quantumssh/src/account_mode.rs:194-196` `Some(path) => AuthorizedKeys::load_account(Path::new(path))`, and `load_account` only reads and parses (`crates/quantumssh-core/src/auth.rs:209-211` `Self::parse_account(&read_key_file(path)?)`).

The only check on those files is the launcher's, as root, at startup (`account_mode.rs:119-123`: `if let Some(keys) = &entry.authorized_keys { root_file(Path::new(keys))?; }`). That check requires root ownership, no group or world write, and a canonical path whose every ancestor is root-owned and not group- or world-writable (`crates/quantumssh-core/src/account.rs:78-121`), so between it and the server's read only root can change what the path names. The triage found no way for the service account or a session to exploit the missing repeat.

**Severity reasoning.** No security impact: Informational, a mismatch between ADR-0066 and the code.

**How to confirm.** Unit test: call `account_mode::credentials()` with an entry whose `authorized_keys` is a group-writable or symlinked temporary file. It loads with no `insecure_permissions` error, where `load_key_file` (`main.rs:463-478`) refuses the same file. Then either add the check in the server or correct ADR-0066 §2 step 4 through an erratum or a superseding ADR.

---

# Area 4. The session layer

## A4-01. Zero-length `CHANNEL_DATA` before `exec` grows `pre_exec_stdin` without bound and without spending window

- **Reported by:** codex, area 4, item 1, rated Medium; agy, area 4, item 1, rated Medium.
- **Proposed verdict:** holds. **Proposed severity:** Medium. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/channel.rs:1077-1082`
  - `crates/quantumssh-core/src/channel.rs:193`
  - `crates/quantumssh-core/src/channel.rs:530-538`
  - `crates/quantumssh-core/src/channel.rs:1454-1459`
  - `crates/quantumssh-core/src/channel.rs:1492-1496`
  - `crates/quantumssh-core/src/server.rs:513-516`

**Claim.** In `Idle`, every `SSH_MSG_CHANNEL_DATA` is pushed onto `pre_exec_stdin` as its own `Vec`. An empty data string spends no inbound window, and the queue has no length bound and drains only once a child exists, so an authenticated peer that opens a session and never requests `exec`, `shell` or `subsystem` can grow the shared server process's memory without limit. agy adds that one-byte packets, within the window, allocate about two million `Vec`s per connection.

**Evidence.** `channel.rs:1077-1082`:

```rust
let Some(in_window) = take_inbound(self.in_window, data.len()) else { ... };
self.in_window = in_window;
if self.state == ChannelState::Idle {
    self.pre_exec_stdin.push_back(data.to_vec());
```

- `take_inbound` only subtracts the length (`channel.rs:1492-1496`, `in_window.checked_sub(len)`), so a zero-length string costs nothing, and the parser accepts one (`channel.rs:1454-1459`, `r.string(MAX_PACKET as usize)`, no minimum).
- `pre_exec_stdin` is a `VecDeque<Vec<u8>>` whose only stated bound is the window (`channel.rs:191-193`: "bounded by the window"), and it drains only when a child exists (`channel.rs:531-533` `if self.child.is_none() { return; }`).
- The channel phase has no timeout (`server.rs:513-516`: "the channel layer un-timed", `t.serve(host_key, rekey, children).await`), and `Idle` is one of the states where re-keying goes on (`channel.rs:365-369`), so the queue survives re-keys.
- Each empty packet adds a 24-byte `Vec` header on a 64-bit target for about 36 bytes on the wire.

agy's second point follows from the same line: in `Idle` each packet keeps its own `Vec`, while the `Running` branch appends to one buffer (`channel.rs:1086-1089`), so one-byte packets turn the 2 MiB window into about 2,097,152 `Vec`s, bounded but roughly 50 MiB of headers plus allocator overhead per connection.

Both contradict ADR-0023 ("per-channel buffered memory is bounded by the initial window", `docs/adr/0023-...md:67`) and the module header (`channel.rs:15-16`, "never buffers inbound beyond its own"). The process serves every connection, and in account mode its death makes the launcher end every session (`launcher/runtime.rs:141`, `:190`).

Reach: an authenticated peer on one connection with a custom client; a stock client sends no empty data packet.

opencode's area-4 summary states the opposite ("Inbound buffering is bounded by `INITIAL_WINDOW` (2 MiB) in every state (pre-exec `VecDeque`, ...)"), which these lines refute.

**Severity reasoning.** Medium: it defeats the per-connection resource discipline that §2.8 relies on; it is not High under the scale because the peer must authenticate.

**How to confirm.** Channel-layer test: after `CHANNEL_OPEN` and its confirmation, and before any `exec`, send N `SSH_MSG_CHANNEL_DATA` for channel 0 with an empty string. Assert the connection stays open, `in_window` is still `INITIAL_WINDOW`, and `pre_exec_stdin.len() == N`; or, against the release binary, send about 10^7 of them and watch the server's RSS grow. Then send 2,097,152 one-byte packets and measure RSS. A fix passes when the queue is bounded, for example by ignoring empty data and appending to one buffer in `Idle`.

## A4-02. The server never initiates a re-key in `BeforeOpen` or `ServerClosed`, so ADR-0026's limits and the nonce backstop do not apply there

- **Reported by:** agy, area 4, item 2, rated Medium.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/channel.rs:365-372`
  - `crates/quantumssh-core/src/channel.rs:396-403`
  - `crates/quantumssh-core/src/channel.rs:717-731`
  - `crates/quantumssh-core/src/transport.rs:210-216`
  - `crates/quantumssh-core/src/transport.rs:962`
  - `crates/quantumssh-core/src/transport.rs:1641`
  - `crates/quantumssh-core/src/cipher.rs:316`

**Claim.** `drive` starts a re-key and arms the interval timer only in `Running`, `Idle` and `Draining`. In the un-timed `BeforeOpen` and `ServerClosed` states an authenticated peer can exchange unlimited packets under one key set (global requests with `want_reply`, refused channel opens, `IGNORE`), past 1 GiB, one hour and 2^31 packets, and wrap the 32-bit sequence numbers, which repeats a key and nonce under `chacha20-poly1305@openssh.com`.

**Evidence.** `channel.rs:365-372`: `if session.rekey_due() && matches!(d.state, ChannelState::Running | ChannelState::Idle | ChannelState::Draining) { session.begin_rekey().await?; }`. The interval timer is armed for the same three states only (`channel.rs:396-403`, `else { None }`). ADR-0026 states no exception ("The Phase 1 server initiates a re-key when ... either of the following is reached").

Both other states have no timeout and accept traffic that moves both counters:

- a global request with `want_reply` is answered every time (`channel.rs:727-729` `session.write_packet(&[SSH_MSG_REQUEST_FAILURE]).await?;`);
- a refused `CHANNEL_OPEN` is answered (`channel.rs:767-785`);
- `IGNORE` and `DEBUG` are accepted (`channel.rs:738`);
- in `ServerClosed` channel requests are still answered (`channel.rs:842`).

The sequence numbers wrap silently (`transport.rs:962` `self.seq_rx = self.seq_rx.wrapping_add(1);`, `transport.rs:1641` `self.seq_tx = self.seq_tx.wrapping_add(1);`), and the ChaCha20-Poly1305 nonce is the sequence number alone (`cipher.rs:316` `let nonce = u64::from(seqnr).to_be_bytes();`). So the comment at `transport.rs:210-216` ("the packet trigger makes that impossible by construction") is false in these two states: after 2^32 packets in one direction under one key, the server seals and opens with a repeated key and nonce. AES-GCM differs: its nonce carries a 64-bit invocation counter (`cipher.rs:425-429`), and the `debug_assert_eq!` at `cipher.rs:433` and `:468` is not in release builds. A client-initiated re-key still works in every state (`channel.rs:421-423`).

Reach: only the authenticated peer of that connection, with a custom client that sends about 2^32 requests and never re-keys; a stock OpenSSH client re-keys on its own limits. That peer already holds the session keys, and what the server sends in these states is fixed replies with random padding (`cipher.rs:274-275`), so the triage found no exposure of another party's data. The time limit is reachable with a stock client: `ssh -N` authenticates and opens no channel, so the connection stays in `BeforeOpen` past one hour with no re-key.

**Severity reasoning.** Low: a real gap in ADR-0026 and a "no" to the scope's area-1 question on key and nonce reuse, bounded by needing the session's own authenticated endpoint to drive it. The threat model does not name re-keying as a mitigation; the maintainer may rate it Medium if the nonce invariant counts as one.

**How to confirm.** Integration test with small `RekeyThresholds` (for example `max_packets: 100`, `max_bytes` of a few KiB, `max_interval` of 1 s): authenticate, then before any `CHANNEL_OPEN` send 1,000 `SSH_MSG_GLOBAL_REQUEST` with `want_reply = true`. Assert that 1,000 `REQUEST_FAILURE` arrive and no `SSH_MSG_KEXINIT` (20) from the server, where the same traffic after a `CHANNEL_OPEN` does produce one. Repeat after a finished `exec` while withholding the client's `CHANNEL_CLOSE`. With a stock client: `ssh -N -o ServerAliveInterval=1` against a server with a short `max_interval` leaves no `rekey.completed` record.

**Same defect as A1-01.** See "Locations shared across areas".

## A4-03. `spawn_remote` disarms the `EndGuard` before its fallible steps, so a started account-mode session is not ended when one fails

- **Reported by:** agy, area 4, item 4, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/exec.rs:1008-1053`
  - `crates/quantumssh-core/src/exec.rs:304-311`
  - `crates/quantumssh-core/src/launcher/client.rs:66-79`
  - `crates/quantumssh-core/src/channel.rs:1044-1050`

**Claim.** After the launcher answers `started`, `spawn_remote` records the session in the scope and disarms the guard, then runs `ioctl_fionbio`, `AsyncFd::with_interest` and `pipe::{Sender,Receiver}::from_owned_fd` with `?`. If one fails, no `end` is sent: the session keeps running as the account until the connection closes, while the channel reports a failed spawn (127).

**Evidence.** `exec.rs:1008-1010`: `// The scope's guard ends it from here on.` `lock(&scope.remote).push(id);` `guard.disarm();`. After that, five fallible calls return with `?` and send nothing:

- `exec.rs:1019` `rustix::io::ioctl_fionbio(&master, true)?;`
- `exec.rs:1022-1025` `AsyncFd::with_interest(master, Interest::READABLE | Interest::WRITABLE)?`
- `exec.rs:1038-1040` `pipe::Sender::from_owned_fd(stdin)?`, `pipe::Receiver::from_owned_fd(stdout)?`, `pipe::Receiver::from_owned_fd(stderr)?`

Only the descriptor-count arm ends the session (`exec.rs:1049-1052` `client.end(id); return Err(io::Error::other("unexpected descriptors"));`). On those returns the guard no longer sends (`launcher/client.rs:68-70` `self.session = None;`), the identifier stays in `scope.remote`, and `end` goes out only when the scope drops at the end of the connection (`exec.rs:306-311`).

`Driver::start` treats the error as a spawn that failed (`channel.rs:1044-1049`, `self.exit_status = Some(EXIT_SPAWN_FAILED);`), so the client gets status 127 and `exec.finished` is written with 127 when the channel closes, although the launcher did start the command as the account. It runs on, its stdio ends closed, until the connection closes, which a peer can delay by withholding `CHANNEL_CLOSE`.

The trigger is a local fault on a descriptor the launcher just passed (an fcntl, fstat or epoll registration failure); the triage sees no way for a peer to cause one at will.

**Severity reasoning.** Low: the audit pair misreports a command that ran (§2.7, records "must reflect what actually happened"), bounded by the scope's guard at connection close and by the command being the authenticated account's own.

**How to confirm.** Test with a stub launcher on a socket pair, as `launcher/client.rs`'s tests do: answer `start` with a `started` that carries three descriptors that are not FIFOs (for example `/dev/null`), so `pipe::Sender::from_owned_fd` fails with "not a pipe". Assert `spawn_remote` returns `Err` and that no `end` record reaches the stub until the `ChildScope` is dropped. A fix passes when `end` is sent on every error return, for example by disarming only after the last fallible step.

## A4-04. The re-key completion deadline is the fourth arm of a `biased` select behind the read, and inline frames during the re-key are uncounted

- **Reported by:** agy, area 4, item 3, rated Medium.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh-core/src/channel.rs:409-461`
  - `crates/quantumssh-core/src/channel.rs:287-311`
  - `crates/quantumssh-core/src/transport.rs:1151-1154`
  - `crates/quantumssh-core/src/transport.rs:1041-1042`

**Claim.** While the server waits for the peer's KEXINIT, `CHANNEL_DATA`, `WINDOW_ADJUST` and `EOF` are handled inline with no count, and the deadline is polled only when `session.read_packet()` is not ready. A peer that keeps a frame available at every poll (for example `WINDOW_ADJUST` with 0) can keep the deadline from firing, so the re-key never completes or times out and `rekey_due()` stays suppressed.

**Evidence.** The deadline is enforced in one place, as the fourth arm of a biased select whose first arm is the read: `channel.rs:409-411` `tokio::select! { biased; pkt = session.read_packet() => {` and `channel.rs:456-458` `() = sleep_until_opt(rekey_deadline), if rekey_deadline.is_some() => { return Err(session.rekey_timeout().await); }`. The top of the loop has no check of it (`channel.rs:346-384`).

While the server waits for the peer's KEXINIT, other packets go back to the channel layer (`transport.rs:1151-1153`: `(phase @ RekeyPhase::SentKexInit { .. }, _) => { self.stage.rekey.phase = phase; Ok(RekeyStep::PassToChannel) }`), where three types are handled inline with no count (`channel.rs:297-301`: `Some(SSH_MSG_CHANNEL_DATA | SSH_MSG_CHANNEL_WINDOW_ADJUST | SSH_MSG_CHANNEL_EOF)` then `self.handle_inbound(session, &payload).await`); only the rest count against `MAX_DEFERRED` (`channel.rs:303-308`). A `WINDOW_ADJUST` of 0 and a repeated `EOF` cost the peer nothing (`channel.rs:1109-1112`, `:1134`).

The locked tokio (1.51.6, read from the local registry copy, outside the reviewed tree) documents the effect of `biased`: a later branch "will be ignored due to the stream being constantly ready" (`src/macros/select.rs`, "Fairness"). Its `select!` also returns `Pending` without polling any branch once the task budget is spent (`select.rs:660-662`), and `Sleep` checks the budget before the timer (`src/time/sleep.rs`, `poll_elapsed`), so forced yields give the deadline no turn either. So for as long as a whole frame is available at each poll, `rekey-timeout` never fires, and `rekey_due()` is false while a re-key is pending (`transport.rs:1041-1042`).

Not shown by reading: that a remote peer can keep a frame available at every poll for long. It is plausible on a fast link, since the server makes two reads per small packet (`transport.rs:947-957`), but it was not run.

Impact: the server sends nothing in this window (`channel.rs:351-354`, `:389-390`), so only the peer's own direction keeps running on the old keys, and an authenticated peer can hold a connection open in any case. The triage found no effect on another party.

**Severity reasoning.** Informational: ADR-0026's completion deadline is not guaranteed against a flooding peer.

**How to confirm.** Integration test over `tokio::io::duplex` or loopback with `RekeyThresholds` whose `max_bytes` is small and `completion_deadline` is 1 s: open a session, cross the byte threshold so the server sends KEXINIT, never answer it, and from a separate task keep writing sealed `CHANNEL_WINDOW_ADJUST` packets with `add = 0` as fast as the stream takes them for 10 s. If the server sends DISCONNECT with code 3 and logs `kex.failed` with `rekey-timeout` within about 1 s, the finding does not reproduce; if the connection is still open after 10 s, it does. Checking the deadline at the top of the loop, or putting its arm first, makes the test pass either way.

## A4-05. After the server's `CHANNEL_CLOSE` the PTY master stays open and requests and window adjusts are still answered

- **Reported by:** agy, area 4, item 5, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/exec.rs:170`
  - `crates/quantumssh-core/src/exec.rs:202-207`
  - `crates/quantumssh-core/src/channel.rs:1037`
  - `crates/quantumssh-core/src/channel.rs:805-844`
  - `crates/quantumssh-core/src/channel.rs:950-982`
  - `crates/quantumssh-core/src/channel.rs:359`
  - `crates/quantumssh-core/src/channel.rs:558-573`

**Claim.** When a PTY session's leader exits normally, the driver keeps its copy of the master until the client's `CHANNEL_CLOSE`, which delays the close and hang-up ADR-0038 §7 describes. In `ServerClosed`, channel requests are still processed and answered (a `window-change` resizes the open master) and a `WINDOW_ADJUST` can still be sent, after the server's own `CHANNEL_CLOSE`.

**Evidence.** Three parts, each confirmed by reading.

(a) `ChildIo.master` is released only in `discard_output` (`exec.rs:202-207`, `self.master = None;`), which the driver calls only when the client closes first (`channel.rs:1164-1167`). On a normal exit the pump returns and drops its clone (`exec.rs:749-755`), but the driver's `ChildIo` is assigned once (`channel.rs:1037` `self.child = Some(child);`) and never cleared, so the second `Arc` lives until `drive` returns: when the client's `CHANNEL_CLOSE` arrives in `ServerClosed` (`channel.rs:1153-1156`) or the connection ends. ADR-0038 §7 has the close first: "reads what the master already holds ... and then closes the master ... Then come `exit-status` or `exit-signal`, `EOF` and `CLOSE`" (`docs/adr/0038-...md:490-494`), and processes that still hold the slave get the hang-up then.

(b) `on_channel_request` has no `ServerClosed` guard (`channel.rs:824-843`), so `window-change` reaches `child.resize(size)` on the open master (`channel.rs:978` `(None, Some(child)) if self.on_pty => child.resize(size).is_ok(),`) and is answered with `CHANNEL_SUCCESS`, and every other request with `CHANNEL_FAILURE` (`channel.rs:842`, `:857-866`). Only `CHANNEL_DATA` is dropped in that state (`channel.rs:1071-1073`), where ADR-0023 says such frames are "accepted and silently discarded" (`docs/adr/0023-...md:68`).

(c) `replenish_window` runs in every state (`channel.rs:359`, `:565-571`), and credits are still collected after the close (`channel.rs:391`, `:446-451`), so a `WINDOW_ADJUST` can follow the server's `CHANNEL_CLOSE` when 1 MiB or more of acknowledgements were still queued.

All three touch only the peer's own session: its own terminal's leftover processes and messages on its own closing channel. The open-ended `ServerClosed` state is also what A4-02 relies on.

**Severity reasoning.** Informational: a mismatch with ADR-0038 §7, ADR-0023 and RFC 4254 §5.3.

**How to confirm.** PTY session test: request a PTY and run `sh -c 'sleep 300 & exit 0'`, so a background process keeps the slave open while the leader exits. After the server's exit status, EOF and CLOSE, withhold the client's `CHANNEL_CLOSE`. Check:

1. `ls -l /proc/<server pid>/fd` still lists the `/dev/ptmx` master and `sleep` has received no hang-up;
2. a `window-change` with `want_reply = true` is answered with `SSH_MSG_CHANNEL_SUCCESS` (99) after the server's `SSH_MSG_CHANNEL_CLOSE` (97).

## A4-06. Test `expand_path_handles_tilde_forms` is claimed to fail on `~//x`

- **Reported by:** opencode, area 4, item 1, rated Informational (the tool gave its own confidence as Medium, because it could not run the test).
- **Proposed verdict:** does_not_hold. **Proposed severity:** none. **Confidence:** high.
- **Challenged:** yes. The dismissal stands.
- **Locations:**
  - `crates/quantumssh-core/src/sftp.rs:1475`
  - `crates/quantumssh-core/src/sftp.rs:577-592`

**Claim.** `expand` returns the working directory, a `/`, and the rest, so `~//x` gives `<cwd>//x`, while the test compares it with `cwd.join("x")`, which is `<cwd>/x`. The tool says `PathBuf` equality is byte-wise on Unix, so the assertion would fail; it calls this a test defect with no security impact.

**Evidence.** The claim rests on "On Unix `PathBuf` equality is byte-wise". It is not. The toolchain the tag pins (`rust-toolchain.toml`, `channel = "1.100.1"`) compares components, `library/std/src/path.rs:2246-2251`:

```rust
impl PartialEq for PathBuf {
    #[inline]
    fn eq(&self, other: &PathBuf) -> bool {
        self.components() == other.components()
    }
}
```

and `components()` drops repeated separators (`path.rs:3216-3217`: "Repeated separators are ignored, so `a/b` and `a//b` both have `a` and `b` as components"). So the value `expand` builds for `~//x` (`sftp.rs:585-588`: `let mut joined = self.cwd.as_os_str().as_bytes().to_vec(); joined.push(b'/'); joined.extend_from_slice(rest);`) is equal to `cwd.join("x")` under the `assert_eq!` at `sftp.rs:1475`, and the test passes.

Those std lines are outside the reviewed tree; they are the standard library of the pinned toolchain. The repository itself relies on the same rule elsewhere: `crates/quantumssh-core/src/account.rs:82-83` compares `as_os_str()` with the comment "Byte for byte: `Path` equality skips `.` components".

The tool's reading of `expand` itself is right, and it reports no defect in shipped code. One note from the triage that is not a defect: because of this equality rule the assertion cannot tell `<cwd>//x` from `<cwd>/x`, so it does not pin the concatenation that the comment at `sftp.rs:582-584` describes; comparing `as_os_str()` would.

**How to confirm.** Run `cargo test -p quantumssh-core --lib sftp::tests::expand_path_handles_tilde_forms` at v0.4.0: it passes, as it does in `cargo test --workspace` on every PR. Or evaluate `PathBuf::from("/a//x") == PathBuf::from("/a/x")`, which is `true`.

**The challenge's reason.** The skeptic tried to show that the assertion can fail after all, and could not. What was tried:

1. *That the comparison is not component-wise at the pinned toolchain.* Both sides of the `assert_eq!` are `std::path::PathBuf`: `sftp.rs:23` imports it, `expand` returns `io::Result<PathBuf>` (`sftp.rs:577`) and `cwd.join("x")` returns a `PathBuf`. In the locally installed 1.100.1 toolchain, `library/std/src/path.rs:2246-2251` reads exactly as quoted above. `Components::eq` (`path.rs:1027-1050`) has a fast path that can only return `true`, on byte-equal buffers, and otherwise compares the two component iterators back to front. `<cwd>//x` and `<cwd>/x` yield the same components, so the comparison is `true`.
2. *That the test's directory could make the two sides differ.* `temp_dir()` (`sftp.rs:1070-1077`) returns `fs::canonicalize(dir)`, an absolute path with no trailing separator and no `.` component, on both sides of the comparison.
3. *That the test does not run.* It is an ordinary `#[test]` inside the `#[cfg(test)]` module that starts at `sftp.rs:1063`; the file has no `#[ignore]`.
4. *That shipped code mishandles the same input.* The value `expand` returns for `~//x` goes only to `realpath` (`sftp.rs:565`), which skips empty components (`sftp.rs:815-816`, `b"" | b"." => continue`), so the reply names `<cwd>/x`. No defect found there.

One correction to the triage's closing note: the assertion does catch the regression the comment at `sftp.rs:582-584` names. If `expand` used `join`, `~//x` would give `/x`, because an absolute suffix replaces the base, and `/x` is not equal to `cwd.join("x")`, so the test would fail. What the assertion cannot tell apart is `<cwd>//x` from `<cwd>/x`, and those name the same file.

Limits of the challenge: the test was not run, because the triage is read-only, and the std lines are outside the reviewed tree. Running the command under "How to confirm" settles it in seconds.

---

# Area 5. The rest of the server

## A5-01. StrictModes checks ancestor directories for group/world-writability only, never for ownership

- **Reported by:** agy, area 5, item 1, rated Medium.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh/src/config.rs:352`
  - `crates/quantumssh/src/config.rs:381`
  - `crates/quantumssh/src/keygen.rs:115`
  - `crates/quantumssh/src/keygen.rs:121`
  - `crates/quantumssh/src/main.rs:414`
  - `crates/quantumssh/src/main.rs:426`
  - `crates/quantumssh/src/main.rs:470`

**Claim.** `check_trusted_file` and keygen's `check_directory` apply only a mode test (0o022) to each ancestor directory and never read the ancestor's owner. A trusted file, or a keygen target, below a 0755 directory owned by a local user who is neither root nor the process UID therefore passes, although that user can rename or replace entries below the directory, before startup or in the stat-to-open window.

**Evidence.** The predicate takes only the mode: `crates/quantumssh/src/config.rs:352-353` `pub fn ancestor_violation(mode: u32) -> Option<String> { (mode & WRITE_OTHERS != 0).then(|| {`. The walk never reads `st_uid`: `config.rs:381-383` `for dir in canon.ancestors().skip(1) { let st = stat_or_unavailable(dir)?; if let Some(violation) = ancestor_violation(mode_of(&st)) {`. The test at `config.rs:794` is named `ancestor_writability_is_the_only_ancestor_predicate`. keygen reuses it: `crates/quantumssh/src/keygen.rs:115` and `:121` `if let Some(violation) = ancestor_violation(mode_of(&st))`.

Contrast with account mode's check, which does test the owner: `crates/quantumssh-core/src/account.rs:104-106` `for dir in path.ancestors().skip(1) { let st = stat(dir)?; if st.st_uid != 0 {`.

A directory's owner can replace its entries whatever the mode, and the reads after the check are path-based (`main.rs:416` `config::load(&canon)`, `:436` `std::fs::read_to_string(&canon)`, `:477` `load(&canon)`). `config.rs:367-368` itself calls the check "Stat-based and best-effort against the residual stat-to-open race", a race such an owner can win.

In account mode the host key gets only this check: `account_mode.rs:115-129` runs `check_root_file` on the config, CA file, key files, passwd, group and the executable, not on the host key (`main.rs:749`, which reaches the check at `:426`).

From OpenSSH's source, not this repository: `safe_path()` also refuses a parent directory not owned by root or the user, so the code is weaker than the prior art it cites.

**Severity reasoning.** Proposed Low, not the tool's Medium. It needs an operator layout with an ancestor owned by an untrusted local user; the documented layout is root-owned (`docs/deployment.md` §3), and threat model §4.4 puts "the configuration file's filesystem permissions exclude unauthorised writers" on the operator's side. The threat model does not itself claim StrictModes for service-account mode (only §6.3's account-mode rule, which `check_root_file` enforces). If the maintainer counts RFC-0010's "OpenSSH-StrictModes posture (mode, ownership, and the parent-directory chain)" as a claimed mitigation for §2.6, Medium fits.

**How to confirm.** As root in a disposable Linux container: `useradd u1; install -d -o u1 -g u1 -m 0755 /srv/u1; install -o root -g root -m 0644 <file with one valid ssh-ed25519 line> /srv/u1/authorized_keys`, then start the server with a valid host key and `--authorized-keys /srv/u1/authorized_keys`. With an ownership rule the start fails with `server.config_error` class `insecure_permissions`; at v0.4.0 it starts. As a test: run as root, chown a 0755 temporary directory to another UID, put a root-owned 0644 file in it, and assert `check_trusted_file(&file, TrustedClass::Input)` is an error; at v0.4.0 it returns `Ok`.

## A5-02. Token-bucket refill truncates its timestamp advance to whole milliseconds and credits the same time twice

- **Reported by:** codex, area 5, item 1, rated Low; agy, area 5, item 3, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh-core/src/admission.rs:100`
  - `crates/quantumssh-core/src/admission.rs:114`
  - `crates/quantumssh/src/config.rs:217`
  - `crates/quantumssh/src/config.rs:280`
  - `crates/quantumssh-core/src/server.rs:263`

**Claim.** `Bucket::refill` advances `refilled_at` by floor(added * 1000 / accept_rate) milliseconds. For an `accept_rate` above 1000 that is not a multiple of 1000 the advance is 0 ms when 1 ms has elapsed, so every call in that millisecond gets a new token and the per-source rate limit stops refusing. For rates below 1000 that do not divide 1000 the same truncation refills faster than configured. The default rate of 1 is exact.

**Evidence.** `crates/quantumssh-core/src/admission.rs:100-102` `let elapsed_ms = u64::try_from(now.duration_since(self.refilled_at).as_millis()).unwrap_or(u64::MAX); let added = elapsed_ms.saturating_mul(u64::from(limits.accept_rate)) / 1000;` and `:114-116` `self.refilled_at += std::time::Duration::from_millis(added.saturating_mul(1000) / u64::from(limits.accept_rate));`.

With `accept_rate = 1001` and `elapsed_ms = 1`: added = 1001 / 1000 = 1 and the advance is 1000 / 1001 = 0 ms. The level goes from 0 to 1 (not the burst when `accept_burst >= 2`, so the `self.refilled_at = now` branch at `:108-110` is not taken), `try_take` (`:120-126`) takes it, and the next call in the same millisecond computes `elapsed_ms = 1` again. agy's step at 2 ms also checks out: added = 2, advance = 2000 / 1001 = 1 ms, which leaves `elapsed_ms = 1`. Below 1000 the loss is under 1 ms per refill: at 501/s the advance is 1000 / 501 = 1 ms per token, so the bucket refills at about 1000/s.

The configuration accepts these rates: `crates/quantumssh/src/config.rs:217` `pub accept_rate: Option<u32>`, and `:286-299` refuses only 0 and values above `i64::MAX`; it reaches admission through `main.rs:298` and `server.rs:263` `admission.try_admit(peer_addr.ip(), std::time::Instant::now())`. `accept_burst = 1` is immune (the level reaches the burst, so the clock resets).

opencode's no-finding text says the bucket "uses saturating ops and never advances refilled_at past now", which is true and does not address the truncation.

**Severity reasoning.** The three caps at `admission.rs:206-216` run first and are unaffected, so concurrent and half-open connections stay bounded; threat model §5.1.3 names those caps and the handshake deadline next to the rate limit, hence Low.

**How to confirm.** Add to `admission.rs`'s tests: limits with `max_connections`, `max_half_open` and `max_per_source` = 1000, `accept_rate = 1001`, `accept_burst = 10`; admit ten times from `v4(1)` at `t0`, keeping the guards; assert the eleventh at `t0` is `Err(Refusal::AcceptRate)`; let `t1 = t0 + Duration::from_millis(1)`; admit once at `t1` (one token accrued); then assert a second `try_admit` at `t1` is `Err(Refusal::AcceptRate)`. At v0.4.0 that last assertion fails, and a loop of further calls at `t1` keeps being admitted.

## A5-03. StrictModes and keygen check only the canonical path, so the directory holding a symlink in the configured path is never checked

- **Reported by:** agy, area 5, item 2, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh/src/config.rs:370`
  - `crates/quantumssh/src/config.rs:381`
  - `crates/quantumssh/src/keygen.rs:57`
  - `crates/quantumssh/src/keygen.rs:118`
  - `crates/quantumssh/src/main.rs:414`
  - `crates/quantumssh/src/main.rs:426`
  - `crates/quantumssh/src/main.rs:470`

**Claim.** `check_trusted_file` and `keygen::run` canonicalise first and run every predicate on the resolved path and its ancestors. A symlink in the path as configured may sit in a group/world-writable or third-party-owned directory without failing the check, so a local writer of that directory can retarget it before a start or a keygen run to any file or directory that passes the predicates.

**Evidence.** `crates/quantumssh/src/config.rs:370` `let canon = std::fs::canonicalize(path)`, `:374` `let st = stat_or_unavailable(&canon)?;`, `:381` `for dir in canon.ancestors().skip(1) {`: every stat is on the canonical path, and no component of `path` as given is inspected. keygen: `crates/quantumssh/src/keygen.rs:57` `let parent = std::fs::canonicalize(&parent)`, `:65` `check_directory(&dir, &parent)?`, `:118` `for ancestor in canonical.ancestors().skip(1) {`.

This is deliberate (`config.rs:361-363` "canonicalise first — a lexical walk over a symlink's ancestors would check the wrong directories"), and the canonical path is the one read (`main.rs:416`, `:436`, `:477`), so a retarget after the check changes nothing.

What is left is the claim: whoever can write the directory holding the symlink picks, before the next start, which predicate-passing file is loaded. That is not limited to root-owned files: `config.rs:336` `if owner != 0 && owner != process_uid {` accepts the process UID, and in service-account mode every session runs as that UID (threat model §8.12) with a home at `/var/lib/quantumssh` (`docs/deployment.md:129`), so an authenticated user who can write the symlink's directory can point `authorized_keys` or the config at a file of their own. The existing test `e2e_symlink_is_checked_against_the_target_chain` (`config.rs:861-879`) covers only the opposite case.

From OpenSSH's source, not this repository: `safe_path()` also works on the realpath, so this matches the prior art.

**Severity reasoning.** Low: it needs an operator-chosen path through a symlink in a directory others can write, the target must still pass the predicates, and §4.4 trusts the operator's permissions.

**How to confirm.** Mirror the existing test: under a 0700 root create `clean` (0700) holding a 0600 file and `dirty` (0770) holding a symlink to it; `check_trusted_file(&dirty.join("authorized_keys"), TrustedClass::Input)` returns `Ok(canonical path)` at v0.4.0 with no error naming `dirty`. For keygen: in a 0777 directory create `link` pointing to a 0700 directory with clean ancestors, run `quantumssh keygen <0777 dir>/link/hostkey`; it succeeds and never inspects the 0777 directory.

## A5-04. keygen prints the private key's observed mode but never refuses when it is wider than 0600

- **Reported by:** agy, area 5, item 4, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Low. **Confidence:** medium.
- **Locations:**
  - `crates/quantumssh/src/keygen.rs:141`
  - `crates/quantumssh/src/keygen.rs:149`
  - `crates/quantumssh/src/keygen.rs:155`
  - `crates/quantumssh/src/keygen.rs:159`
  - `crates/quantumssh/src/keygen.rs:174`

**Claim.** `write_pair` creates the private file with 0600, calls `fchmod(0600)`, generates and writes the key, and only then fstats the file to print its mode. It never compares the observed mode with 0600. On a filesystem that accepts the open and the fchmod without applying the mode, keygen writes the private key into a group/world-readable file, prints that mode and exits 0.

**Evidence.** Order in `crates/quantumssh/src/keygen.rs`:

- `:141` `let mut private_file = create(dir, private, private_mode, created)?;`
- `:149` `rustix::fs::fchmod(file, mode).map_err(...)` (only a returned error fails)
- `:155` `let key = generate()`
- `:159` `write_synced(&mut private_file, private, key.private_pem.as_bytes())?;`
- `:174` `let private_observed = observed(&private_file, private)?;`
- `:176-181` formats `wrote {} (private, {private_observed:04o})` into the success report, and `main` returns `ExitCode::SUCCESS` (`:24-27`).

Nothing tests `private_observed & 0o077`, before or after the write. The server would refuse such a key (`config.rs:341` `if class == TrustedClass::Secret && mode & READ_OTHERS != 0`), and `keygen.rs:103-105` states "A key the server would refuse to read is refused now", but that rule is applied to directories only. RFC-0018 §3 says the printed modes "are the ones fstat reports, not the requested ones", so reporting was the design; refusing was not built.

The impact needs a filesystem where `openat(.., 0600)` and `fchmod(0600)` return success without applying the mode (the tool names vfat, drvfs without metadata, cifs). That behaviour is the kernel's, not this repository's: the triage believes it for vfat, where a mode it cannot represent is dropped without an error, but did not verify it.

**Severity reasoning.** Low: threat model §5.5.3 has the server refuse a world-readable host key, which bounds use of the exposed key, and §4.3 trusts that "the operator did not store the key in a location the filesystem cannot protect". The maintainer may read §4.3 as making this residual.

**How to confirm.** As root on Linux: `truncate -s 16M /root/fat.img; mkfs.vfat /root/fat.img; mkdir /mnt/fat; mount -o loop,umask=022 /root/fat.img /mnt/fat; quantumssh keygen /mnt/fat/hostkey; echo $?; stat -c %a /mnt/fat/hostkey`. The finding is confirmed if keygen prints `(private, 0755)` (or another mode with group/other bits) and exits 0 with the key on disk. By reading alone: `keygen.rs:174-181` holds no comparison of `private_observed`.

## A5-05. A very large `drain_timeout` overflows `EXTEND_TIMEOUT_USEC=` and can panic the accept loop at shutdown

- **Reported by:** agy, area 5, item 5, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `crates/quantumssh/src/notify.rs:30`
  - `crates/quantumssh-core/src/server.rs:314`
  - `crates/quantumssh/src/main.rs:731`
  - `crates/quantumssh/src/config.rs:270`

**Claim.** The parser accepts `server.drain_timeout` up to `i64::MAX` seconds. `notify::stopping` prints the drain plus 5 s in microseconds as a `u128`, which exceeds a 64-bit microsecond count from 18,446,744,073,705 s up. Separately, `server.rs` adds `ABORT_GRACE` to the drain deadline with unchecked addition, which panics when the deadline is within 2 s of what `Instant` holds, a case `drain_deadline`'s clamp does not cover.

**Evidence.** `crates/quantumssh/src/notify.rs:30-31` `let extend = drain.saturating_add(STOP_MARGIN).as_micros(); format!("STOPPING=1\nEXTEND_TIMEOUT_USEC={extend}")`: `as_micros()` is `u128` and is printed unbounded. `config.rs:267-270` and `:293` allow `server.drain_timeout` up to `i64::MAX.unsigned_abs()`; `i64::MAX` s is about 9.2e24 us, above `u64::MAX` (about 1.8e19), and the tool's threshold is right: (drain + 5 s) * 1e6 > 2^64 - 1 from drain = 18,446,744,073,705 s. What systemd does with such a value is outside this repository. Both callers pass the configured value: `main.rs:717` and `main.rs:674`.

`crates/quantumssh-core/src/server.rs:314` `abort_at = Some(deadline + ABORT_GRACE);` with `ABORT_GRACE` = 2 s (`:51`): `Instant + Duration` panics on overflow. `main.rs:731-733` `now.checked_add(drain).unwrap_or_else(|| now + FAR_FUTURE)` clamps only when `now + drain` itself overflows, so a drain in the last 2 s below that limit gives a deadline that passes `checked_add` and overflows at `:314` when a connection task is live. The test at `main.rs:947-953` covers only `i64::MAX`.

**Severity reasoning.** No peer input reaches either path; it takes an operator-set value of hundreds of thousands of years, so Informational.

**How to confirm.** Unit test 1: `notify::stopping(Duration::from_secs(i64::MAX.unsigned_abs()))` and assert the digits after `EXTEND_TIMEOUT_USEC=` parse as `u64`; at v0.4.0 the parse fails (25 digits). Unit test 2: with `now = Instant::now()`, search for the largest whole-second `d` where `now.checked_add(Duration::from_secs(d))` is `Some`; then `drain_deadline(now, Duration::from_secs(d)).checked_add(Duration::from_secs(2))` is `None`, which is the addition `server.rs:314` performs without a check.

---

# Area 6. Release integrity

## A6-01. `check-binary.sh` passes when `readelf` or `otool` fails, although it is documented as fail closed

- **Reported by:** agy, area 6, item 1, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `scripts/release/check-binary.sh:27`
  - `scripts/release/check-binary.sh:29`
  - `scripts/release/check-binary.sh:38`
  - `.github/workflows/release.yml:151`

**Claim.** The static-link check swallows a failing `readelf` or `otool`: `|| true` hides the pipeline's status on the NEEDED and otool lines, and the PT_INTERP test sits in an `if` condition where a failing `readelf` reads as no match. With the tool missing or erroring, or with a file that is not ELF or Mach-O, the linkage tests pass and only the `--version` run remains, which a dynamically linked musl binary or a wrapper script also passes.

**Evidence.**

- `scripts/release/check-binary.sh:27` `needed="$(readelf -d "$bin" | grep -F '(NEEDED)' || true)"`: under `set -euo pipefail` (`:14`) a failing `readelf` makes the pipeline non-zero, `|| true` discards that, `needed` is empty and `:28` passes.
- `:29` `if readelf -l "$bin" | grep -qw INTERP; then`: a failing `readelf` gives `grep` no input, the condition is false and `:30` is skipped.
- `:38` `outside="$(otool -L "$bin" | tail -n +2 | awk '{print $1}' | grep -v '^/usr/lib/' || true)"` has the same shape.

After that only `:33-35` (the Alpine run of `--version`) or `:40` remain, and Alpine ships the musl loader, so a dynamically linked musl binary runs there. The header says "It fails closed" (`:2-4`) and ADR-0053 §3 is titled "Static-link check (fail closed)"; nothing in `release.yml:128-152` checks the file format or that the tools exist.

Not verified, and not in the tool's text: with `pipefail`, `:29` is also false if `grep -q` exits on a match and `readelf` then dies of SIGPIPE, which depends on output size and timing.

**Severity reasoning.** Informational, not the tool's Low: static linking is a distribution property (RFC-0017 §2), not a mitigation the threat model claims; the fault path needs a runner image without a working `readelf` or `otool`; the wrapper-script path presupposes a compromised build, which threat model §6.4 lists as not defended. So this is a mismatch between the documented fail-closed behaviour and the code, with no security impact the triage can show.

**How to confirm.** Put a directory first on `PATH` that holds an executable `readelf` whose body is `exit 1`, then run `bash scripts/release/check-binary.sh <dynamically linked musl build of quantumssh> x86_64-unknown-linux-musl`. A fail-closed check prints `STATIC CHECK FAIL`; at v0.4.0 it goes on to the Alpine run and prints the version. Minimal proof of the shell semantics: `bash -c 'set -euo pipefail; needed="$(false | grep -F "(NEEDED)" || true)"; [ -z "$needed" ] && echo passed'` prints `passed`.

## A6-02. The gate-digest checks compare the union of the records, not which gate recorded which tarball

- **Reported by:** agy, area 6, item 3, rated Low.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `scripts/verify-release.sh:184`
  - `scripts/verify-release.sh:185`
  - `.github/workflows/release.yml:430`
  - `.github/workflows/release.yml:437`

**Claim.** `verify-release.sh` step 5 counts four files named `gate-digests.txt` anywhere under the download directory and compares the sorted, deduplicated union of their lines with `SHA256SUMS`'s tarball lines. It checks neither one line per record, nor the directory depth, nor the four artifact names. `release.yml`'s attest job does check depth and one line per record, but neither check binds a record to its gate or to the target that gate was meant to run.

**Evidence.** `scripts/verify-release.sh:184-186`:

```sh
[ "$(find "$records" -type f -name gate-digests.txt | wc -l)" -eq 4 ] || fail ...
find "$records" -type f -name gate-digests.txt -print0 | xargs -0 cat | LC_ALL=C sort -u > "$keys/gate-lines"
grep '\.tar\.gz$' "$dir/SHA256SUMS" | LC_ALL=C sort -u > "$keys/sum-lines"
```

then `cmp -s` at `:187`. An empty record next to three one-line records passes, and so do nested files.

`.github/workflows/release.yml:430-438`: `records=(gates/*/gate-digests.txt)`, `[ "${#records[@]}" -eq 4 ]`, per record `[ "$(wc -l < "$record")" -ne 1 ] || ! grep -qxFf "$record" built.txt`, then `cat "${records[@]}" | LC_ALL=C sort -u > gated.txt` and `cmp -s built.txt gated.txt`: one line per record and set equality, but if the systemd record named the aarch64 tarball both checks would still pass.

ADR-0053's job table says attest "fails unless every tarball's digest equals what each gate recorded"; the code checks set equality, which is weaker.

In an unmodified run the difference cannot show: each gate downloads an artifact named by a literal (`release.yml:251`, `:261`, `:285`, `:363`) and writes one `sha256sum` line (`interop.yml:149`, `release.yml:323`, `:373`), and `verify-release.sh` requires the run's conclusion to be success (`:177-178`), so attest's one-line rule already held. The mitigation threat model §6.4 claims, catching "an asset swapped between CI and publication", still holds: a swapped tarball's digest is in no record.

**Severity reasoning.** Informational: hardening against a later workflow regression, not the tool's Low.

**How to confirm.** Build a directory with four subdirectories, three holding a `gate-digests.txt` with one tarball line of a `SHA256SUMS` each and the fourth an empty `gate-digests.txt`; run the commands of `verify-release.sh:184-187` against it: the count is 4 and `cmp` succeeds. For the binding: give the systemd record the aarch64 tarball's line; the commands of `release.yml:428-439` and of `verify-release.sh:184-187` both still pass.

## A6-03. precheck takes the key and pin set from `origin/main` but runs `pinned-signature-check.sh` from the tag's tree

- **Reported by:** opencode, area 6, Finding 1, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `.github/workflows/release.yml:59`
  - `.github/workflows/release.yml:60`
  - `.github/workflows/release.yml:62`
  - `.github/workflows/release.yml:25`

**Claim.** The precheck job reads `keys/security.asc` and `keys/release-keys.txt` from `origin/main` but runs `scripts/release/pinned-signature-check.sh` from the checked-out tag's tree. A tag on a commit whose copy of the script is weaker than main's would have its own signature judged by that copy.

**Evidence.** The checkout at `.github/workflows/release.yml:33-37` names no `ref:`, so the working tree is the pushed tag's commit. `:59` `git show origin/main:keys/security.asc | gpg --batch --quiet --import` and `:60` `git show origin/main:keys/release-keys.txt > "$RUNNER_TEMP/release-keys.txt"` take the inputs from main, while `:62` `bash scripts/release/pinned-signature-check.sh "$RUNNER_TEMP/release-keys.txt" <<<"$status"` runs the working tree's script. The fact holds.

It adds no exposure of its own, because the workflow file that calls the script is also the tag's copy, as `:25-26` says: "A tripwire, not the guarantee: the tag's own copy of this workflow runs." Whoever controls the tagged tree's script controls the step that runs it. The check that gates the signature runs from the maintainer's checkout with `origin/main`'s keys: `scripts/verify-release.sh:101` `git archive origin/main keys | tar -x -C "$keys"` and `:111` `"$BASH" "$here/release/pinned-signature-check.sh" "$pins" <<<"$status"`.

opencode says ADR-0053 requires the script from main too; the ADR's job table says only that the check runs "against the keys/security.asc read from origin/main, never from the tag's own tree", and the comment at `release.yml:55-56` adds the pin set.

**Severity reasoning.** A gap between that comment's intent and the script's origin, with no security impact: Informational.

**How to confirm.** Read `release.yml:33-37` and `:62` at the tag. To see it run: in a fork, push to main a commit whose `scripts/release/pinned-signature-check.sh` is `exit 0`, restore the script in the next commit, and push an annotated, unsigned `v9.9.9` tag on the first commit: precheck passes. `scripts/verify-release.sh v9.9.9 <dir>` from a current main checkout still fails at step 1.

## A6-04. The draft's notes embed build-env files raw inside code fences, and `verify-release.sh` never reads the release body

- **Reported by:** agy, area 6, item 4, rated Informational.
- **Proposed verdict:** holds. **Proposed severity:** Informational. **Confidence:** high.
- **Locations:**
  - `.github/workflows/release.yml:503`
  - `scripts/verify-release.sh:85`
  - `scripts/verify-release.sh:159`

**Claim.** The publish job writes each `build-env-*.txt` verbatim between triple-backtick fences in the draft's notes, with no check for a closing fence in the content. `verify-release.sh` neither inspects nor shows the draft's body before it prints the publish command, so text a compromised build or publish job put there would be published unless the maintainer reads the draft by hand.

**Evidence.** `.github/workflows/release.yml:503-508` copies the files unfiltered:

````sh
for f in build-env/build-env-*.txt; do echo; echo '```'; cat "$f"; echo '```'; done
````

`scripts/verify-release.sh` reads only `--json isDraft` (`:85`) and `--json assets` (`:86`) of the release; a search of the script for `body` or `notes` finds nothing; `:159` prints `gh release edit $tag -R $REPO --draft=false`. Both halves of the claim hold.

The content is fixed labels, the hosted runner's ImageOS and ImageVersion, and `rustc -vV` (`release.yml:165-170`), so a closing fence needs a compromised build runner or toolchain, or a compromised publish job, which can write the notes directly. Threat model §6.4 lists "a compromise of the release workflow itself or of GitHub Actions" under what release provenance does not defend against, and the rebuild covers only the Linux tarballs. No signed artifact, `SHA256SUMS` line or attestation is affected.

**Severity reasoning.** Informational: hardening. The maintainer may class it residual under §6.4, since the precondition is that named limit; the proposal is holds because the unchecked body itself is not named there.

**How to confirm.** `grep -n -i 'body\|notes' scripts/verify-release.sh` returns nothing. In a fork, change the "Record the build environment" step to append a line of three backticks followed by a Markdown heading and a link, push a `rehearsal-*` tag, and view the draft: the injected Markdown renders outside the fence, and `scripts/verify-release.sh rehearsal-<name> <dir>` ends with `rehearsal verified` without showing the body.

## A6-05. The sbom job's output is not held to one regular file and is extracted into the tarballs' `dist/`; attest does not count `*.cdx.json`

- **Reported by:** agy, area 6, item 2, rated Low.
- **Proposed verdict:** needs_reproduction. **Proposed severity:** none (Low at most if the reproduction shows extra subjects attested). **Confidence:** medium.
- **Locations:**
  - `.github/workflows/release.yml:233`
  - `.github/workflows/release.yml:239`
  - `.github/workflows/release.yml:412`
  - `.github/workflows/release.yml:444`
  - `.github/workflows/release.yml:482`

**Claim.** The sbom job moves `quantumssh-<version>.cdx.json` into `dist/` without checking it is a regular file and uploads it by glob. attest and publish extract that artifact into the `dist/` that already holds the tarballs, and attest attests every `dist/quantumssh-*.cdx.json` without checking there is exactly one. The tool says a compromised `cargo-cyclonedx` could leave a directory at that path, whose contents `upload-artifact` would place at the artifact's root, overwriting files in `dist/` or getting extra files attested before publish refuses the file count.

**Evidence.** Confirmed by reading:

- `.github/workflows/release.yml:232-233` `mkdir dist` and `mv "crates/quantumssh/quantumssh-$version.cdx.json" dist/` with no `-f` test;
- `:239` `path: dist/quantumssh-*.cdx.json`;
- attest downloads the tarballs into `dist` (`:405-410`) and then the sbom artifact into the same `dist` (`:412-416`), as publish does (`:455-466`);
- between the downloads and the attestation the only check is on tarballs, `:428-429` `(cd dist && sha256sum quantumssh-*.tar.gz) | LC_ALL=C sort > built.txt` and `[ "$(wc -l < built.txt)" -eq 3 ]`;
- `:444-446` then attests `dist/quantumssh-*.tar.gz` and `dist/quantumssh-*.cdx.json` with no count or name check on the latter;
- the count comes only in publish, `:482` `[ "${#files[@]}" -eq 4 ] && [ "$(find . -type f | wc -l)" -eq 4 ]`.

Not settled by reading: the vector rests on how `actions/upload-artifact@cf430e0` packages a glob match that is a directory (at the artifact's root, as the tool says, or under the directory's own name), how `download-artifact@9000827` lays it out, and whether `attest-build-provenance@4d10147` descends into a directory matched by its subject glob. None of that code is in this repository, and the tool rates its own confidence Medium for the same reason.

Bounds that hold whatever the outcome: an overwritten or added tarball fails `:428-439` before anything is attested; publish refuses a wrong file count at `:482`; `verify-release.sh` requires exactly the expected assets (`:78-93`), verifies each attestation and rebuilds the Linux tarballs. The same compromised tool already chooses the bytes of the one file the job hands over, which is attested by design (ADR-0054 §2).

**How to confirm.** In a scratch repository, run a workflow whose first job creates `dist/quantumssh-0.0.0.cdx.json/` as a directory holding `extra.cdx.json` and `quantumssh-0.0.0-x86_64-unknown-linux-musl.tar.gz`, and uploads it with `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` and `path: dist/quantumssh-*.cdx.json`. A second job, with attest's permissions, downloads three dummy tarball artifacts and then that artifact into `dist` with `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333`, runs `find dist -type f`, runs the commands of `release.yml:428-439`, then `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8` with the same subject-path. It is settled by:

1. whether the directory's files land at `dist/` top level or under `dist/quantumssh-0.0.0.cdx.json/`;
2. which subjects the attest step reports.

---

# Locations shared across areas

The grouping step found two location prefixes that groups of more than one area share.

**`crates/quantumssh`:** A1-01, A1-02, A1-03, A1-04, A2-01, A2-02, A2-03, A2-04, A3-01, A3-02, A3-03, A3-04, A3-05, A4-01, A4-02, A4-03, A4-04, A4-05, A4-06, A5-02, A5-05.

**`docs/threat`:** A1-03, A2-01, A3-02.

The first list is every group that cites a file of the library crate, `crates/quantumssh-core`: all of areas 1 to 4 and two groups of area 5. Being on it says little by itself. Comparing the files and lines gives one true duplicate, a few groups that share a mechanism or an input, and many that share a file at most.

## The same defect

**A1-01 and A4-02 are one defect.** Both come from agy (area 1 item 1, area 4 item 2) and both rest on the same lines: the state gate at `channel.rs:365-372`, the timer gate at `channel.rs:396-403`, the wrapping counters at `transport.rs:962` and `transport.rs:1641`, the comment at `transport.rs:210-216`, and the ChaCha nonce at `cipher.rs:316`. Their evidence and their reproductions agree.

Their proposed severities differ: Medium for A1-01, Low for A4-02. The two proposals name the same deciding question from opposite sides. A1-01 says Medium, or Low "if the maintainer holds the scale to that text", because the threat model does not name re-keying. A4-02 says Low, or Medium "if the nonce invariant counts as" a mitigation. The maintainer should rate the defect once and record A4-02 as a duplicate of A1-01, or the reverse.

## A shared mechanism, different defects

**A1-04 and A4-04** are two ways for the same re-key completion deadline not to fire. Both rest on the single enforcement point at `channel.rs:456` and on the uncounted inline frames while the server waits for the peer's KEXINIT (`channel.rs:297-301`, `transport.rs:1151-1154`). They differ in the trigger:

- A1-04: the deadline is `None` when an operator-set `handshake_timeout` overflows `Instant` (`transport.rs:1061-1069`).
- A4-04: the deadline arm is the fourth of a `biased` select and is starved by a peer that keeps the read arm ready (`channel.rs:409-461`).

Both are proposed Informational. The fix A4-04 suggests, checking the deadline at the top of the loop or putting its arm first, does nothing for A1-04, where there is no deadline to check. A1-04's condition, in turn, does not arise at the default timeout, where A4-04 still applies.

**A1-01/A4-02 and A1-04/A4-04 share a root cause one level down:** nothing in the transport or the ciphers stops a sequence number from wrapping (`transport.rs:962`, `:1641`), so each depends on the channel driver to re-key in time. A1-04's evidence says a hard ceiling on the sequence numbers would close it as it would A1-01; by the same reasoning it would bound the consequence of A4-02 and A4-04. The driver-level gaps against ADR-0026 would remain. This last step is the scribe's inference from the four sections, not something a tool or a triage agent tested.

**A4-05 feeds A1-01/A4-02.** A4-05 describes what the server still does in `ServerClosed`; that open-ended state is one of the two states in which A1-01 and A4-02 show no re-key. They are different defects.

**A1-02 and A2-04 are the same pattern, not the same defect.** In both, a first-party heap buffer is copied or reallocated before the `Zeroizing` wrapper sees it, so an earlier block is freed unerased: `trimmed` in `host_key.rs:456-460` (the host key's seeds, Low) and the growing writer in `auth.rs:729-734` (the session identifier, Informational). `wire.rs:314-317` names the pattern. One sweep for buffers built before they are wrapped would cover both, and the two smaller cases agy lists under A1-02.

**A1-04 and A5-05 share an input, not a defect.** Both start from `config.rs:267-293` accepting a duration of up to `i64::MAX` seconds (`handshake_timeout` for A1-04, `drain_timeout` for A5-05) and end in `Instant` arithmetic that the value overflows. A tighter upper bound on those keys would close both; today each is a separate site.

## Related by effect

- **A3-01 and A4-01** combine: A4-01 lets an authenticated peer grow the server's memory until it exits, and A3-01's blocked `end_all` then keeps the launcher from exiting, so the unit does not restart. A3-04 lengthens the same window, because the launcher's copy of the listening socket keeps the port bound.
- **A3-05 and A5-01/A5-03** touch the same check from two sides. A3-05 is the absence of `check_trusted_file` on account key files (`main.rs:463-478` is its contrast case). A5-01 and A5-03, which are not on the shared list, are what `check_trusted_file` itself does not test. If A3-05 is fixed by adding that check in the server, the launcher's stricter `check_root_file` still covers what A5-01 and A5-03 leave open for those files.

## Only the same file

Every other pairing on the list is a shared file at most, with different lines and different defects. The pairings most likely to be taken for duplicates:

- A2-02 (`launcher/runtime.rs:263`, `account_mode.rs:151`) and the area-3 groups, each of which cites one or both of those files;
- A2-01 and A2-02 (`auth.rs`, account mode) and A3-05 (`auth.rs:209-211`);
- A1-03 (`wire.rs:39`, `transport.rs:289`) and A2-04 (`wire.rs:310`, `transport.rs:767`);
- A3-01 (`launcher/client.rs:168`) and A4-03 (`launcher/client.rs:66-79`);
- A3-03 (`exec.rs:314-320`, `:495-498`) and A4-03 (`exec.rs:304-311`, `:1008-1053`);
- A4-01 (`server.rs:513-516`), A5-02 (`server.rs:263`) and A5-05 (`server.rs:314`).

A2-03 (`cert.rs`) and A4-06 (`sftp.rs`) cite files that no other group cites.

## `docs/threat`

A1-03, A2-01 and A3-02 cite three different sections of `docs/threat-model.md` and are three different defects:

- A1-03: §3.2.1 and §5.1.1 (lines 315 and 760), the banner's content.
- A2-01: §6.3 (line 1495), "the list is not an enumeration oracle".
- A3-02: §4.2 (lines 633-635), what the network server holds.

What they have in common is their kind. In A1-03 and A2-01 the threat model states something the code does not do as written; in A3-02 the threat model's list leaves out something the server holds. Each can be closed in the code or in the threat model's text, and that choice is the maintainer's.

---

# Not mapped

Statements in the tools' outputs that are not findings, or that a tool chose not to report. They map to no group.

- opencode area 1 reports no finding: "I found no defect that a peer, user, or operator can reach in this area. No finding in area 1." Its summary includes "the 2^31-packet re-key backstop fires well before the u32 wrap", which A1-01 contradicts for two channel states.
- opencode area 2 reports no finding: "No finding in area 2."
- opencode area 2 considered and dismissed the subject of A2-01 without reporting it: "I considered one possible mismatch — that in account mode an unlisted user's bare-key lookup runs against an empty key set while a listed user's runs against a non-empty one ... this is not a practical username-enumeration oracle and does not rise to a reportable finding."
- codex area 3: 'No finding in area 3.' (no finding to map; agy's five area-3 findings were not seen by this run)
- opencode area 3: 'No finding in area 3.' Its per-question summary reports no defect; it does not mention the blocking reap of A3-01 or the server's keyring of A3-02.
- opencode area 3, noted and explicitly not reported: 'the `/etc/group` "names the account" rule matching any field (ADR-0071 §3, which can make an account unreachable on an unrelated malformed group line)'. Not triaged as a finding; the code matches the description (`crates/quantumssh-core/src/account.rs` `names` and `lookup`) and it fails closed on a root-owned file.
- opencode area 3, noted and explicitly not reported: 'the launcher's acceptance of the authenticated server's `start` requests (the RFC-0020 residual)'. Not a finding by the tool's own statement; threat model §4.2 ('The launcher does not check that the connection authenticated as that account') and §7 name it.
- opencode area 4 summary: 'No Critical/High/Medium/Low security finding in area 4.' and 'Inbound buffering is bounded by `INITIAL_WINDOW` (2 MiB) in every state (pre-exec `VecDeque`, running `pending_stdin`) ... No overflow or unbounded buffering found.' Not a finding, but the second statement is contradicted by A4-01 (`channel.rs:1077-1082`).
- opencode area 4 summary, questions 2 to 4 (SFTP paths unconfined by design per §5.4.5 and ADR-0077; `exec`/`pty-req`/`subsystem` gating; `exec.*` audit fields): statements of no defect, nothing to map.
- opencode-area-5: "No finding in area 5." preceded by four paragraphs of checks that passed (config fail-closed, admission limits, JSON encoder, keygen); statements of no defect, not findings. Its line that the token bucket "never advances `refilled_at` past `now`" does not address the truncation in A5-02.
- agy-area-5: section "Checks with no findings in Area 5" with five bullets (JSON and human log encoders; single-peer stalled-connection admission; configuration schema and CLI fail-closed; reference systemd unit and example config.toml; manifesto commitments); statements of no defect.
- codex-area-6: "No finding in area 6."
- agy-area-6 preamble: "No Critical, High, or Medium finding was identified in area 6 ... verify-download.sh and pinned-signature-check.sh fail closed ... no workflow input, tag name, or artifact name reaches a shell command unquoted"; a statement of no defect.
- opencode-area-6: "The other two questions check out cleanly against the code" with three bullets (only the release key's holder can produce an accepted SHA256SUMS; no tag, artifact name or input reaches a shell unquoted; verify-release.sh compares what it claims before `ready to sign`); statements of no defect.

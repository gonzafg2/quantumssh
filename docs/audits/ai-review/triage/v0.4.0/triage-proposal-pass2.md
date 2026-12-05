Proposed triage of stage 1 (RFC-0023), second pass: blind to the first, refute-first. Proposals by Claude (claude-fable-5-2) for the maintainer, who decides every finding (ADR-0084). Not for publication.

# Proposed triage of stage 1, second pass

## What this document is

The three tools (agy, codex, opencode) each reviewed the six areas of `docs/audits/scope.md` at tag `v0.4.0`, commit `69bdcc75db128e576638cbc278e67930a1b7dddd`. This second pass grouped their findings into 30 groups, R1-01 to R6-05. Its agents did not see the first pass (`triage-proposal.md`). Each took a finding as false until the code showed that it holds, and rated severity by the attacker's worst case. They read only the extracted copy of the tag.

The verdicts used:

- **holds**: the refutation attempt failed; the claim is true of the code at the tag.
- **does_not_hold**: lines quoted in the section make the claim false.
- **needs_reproduction**: reading the code cannot settle the claim; the section says what would.
- **residual**: the claim is true, and the threat model already names the condition it needs as one it does not defend.

Severities follow the scale of ADR-0084 §3, as `scope.md` restates it.

`triage-comparison.md` compares this pass with the first, group by group.

## Outcome

| Verdict | Groups |
|---|---|
| holds | 26 |
| residual | 2 |
| does_not_hold | 1 |
| needs_reproduction | 1 |
| Total | 30 |

Of the 26 groups that hold, 1 is proposed High (R3-01), 3 Medium (R1-01, R4-01, R5-01), 10 Low and 12 Informational. The two residual groups are R5-05 (Low) and R6-04 (Informational). None is proposed Critical.

**Groups that belong together:**

- R1-02 and R4-02 are one defect, which agy reported in area 1 and in area 4. Both are proposed Low.
- R1-01, R1-04 and R1-05 are the three parts of one tool finding (agy, area 1, finding 2); codex reported the first part only.
- R4-03 makes the wrap of R4-02 reachable from two more channel states.

**Quote check by the scribe.** While writing, the scribe re-read in the frozen tree the lines that each section quotes, code and documents. They match the quoted text and line numbers, with three notes:

- R6-02: of the three lines that write a gate record, `release.yml:323` (the macOS gate) uses `shasum -a 256`; `release.yml:373` and `interop.yml:149` use `sha256sum`. The line format is the same and the group's point does not change.
- R1-04: computed from the sizes at `host_key.rs:20-24`, the PEM body passes 4,480 characters from a comment of 486 bytes; the section says "about 491".
- R5-05: the sentence quoted from RFC-0018 ("the private file is never readable by anyone else, from the moment it exists") is at lines 159-160 of that file; the section cites 158-159.

Statements about code outside the tree were not re-checked: the standard library, tokio, the kernel, systemd, OpenSSH and the GitHub actions. Each section marks them. Nothing was built or run.

## Summary

| Id | Title | Tools | Verdict | Severity | Confidence |
|---|---|---|---|---|---|
| R1-01 | `base64_decode` leaves the host key's base64 body, both private seeds included, in an unerased heap buffer (`trimmed`) | codex, agy | holds | Medium | high |
| R1-02 | No re-key and no hard stop while the channel is in `BeforeOpen` or `ServerClosed`: an authenticated peer can wrap the sequence number and reuse ChaCha20-Poly1305 nonces | agy | holds | Low | high |
| R1-03 | The identification string carries the exact release version (`SSH-2.0-quantumssh_0.4.0`), with no way to shorten it | agy | holds | Low | medium |
| R1-04 | The PEM body `String` grows by reallocation before it is wrapped in `Zeroizing`; with a long key comment a freed copy holds the seeds | agy | holds | Low | medium |
| R1-05 | `base64_decode` drops its partly filled output buffer unerased when decoding fails | agy | holds | Informational | high |
| R2-01 | Account mode: an unlisted user name scans no keys while a listed one scans its key file, so the two do not do the same work before the failure | codex, opencode (considered and dismissed) | holds | Low | medium |
| R2-02 | Account mode: the authentication-time record check refuses UID 0 but not the service account's UID | agy | holds | Informational | high |
| R2-03 | Certificate options and extensions are checked as name/data pairs only: no lexical-order or duplicate-name check | agy | holds | Informational | high |
| R2-04 | `auth_signed_data` builds its buffer with `Writer::new()`, so a reallocation frees an unerased copy of the session identifier | agy | holds | Informational | high |
| R3-01 | The launcher reaps with a blocking wait after the pidfd fires, so a ptraced session leader freezes the root launcher | agy | holds | High | medium |
| R3-02 | The network server keeps the launcher's session keyring | agy | holds | Low | high |
| R3-03 | The launcher's `kill_group` signals the group before the leader, leaving a window before the helper's `setsid` | agy | holds | Informational | medium |
| R3-04 | The launcher keeps its copy of the listening socket open | agy | holds | Informational | high |
| R3-05 | The network server reads account key files without its own file check | agy | holds | Informational | high |
| R4-01 | Empty `CHANNEL_DATA` before exec grows `pre_exec_stdin` without bound | codex, agy | holds | Medium | high |
| R4-02 | The server never starts a re-key before the channel opens or after its own `CHANNEL_CLOSE` | agy | holds | Low | high |
| R4-03 | A peer that keeps the read arm ready can outlast the re-key completion deadline | agy | holds | Low | medium |
| R4-04 | `spawn_remote` disarms the end guard before descriptor registration that can fail | agy | holds | Low | high |
| R4-05 | After the server's `CHANNEL_CLOSE` the PTY master stays open and channel requests are still answered | agy | holds | Informational | high |
| R4-06 | The test `expand_path_handles_tilde_forms` is said to fail on `~//x` | opencode | does_not_hold | none | high |
| R5-01 | StrictModes never checks who owns an ancestor directory | agy | holds | Medium | medium |
| R5-02 | Token bucket over-credits when 1000/accept_rate is not a whole number of milliseconds | codex, agy | holds | Low | high |
| R5-03 | StrictModes checks only the resolved path, not the directory that holds a symlink on the given path | agy | holds | Low | medium |
| R5-04 | Very large `server.drain_timeout`: a 2-second panic window at shutdown, and `EXTEND_TIMEOUT_USEC` past 64 bits | agy | holds | Informational | high |
| R5-05 | keygen prints the private key's observed mode but does not refuse a mode wider than 0600 | agy | residual | Low | medium |
| R6-01 | `check-binary.sh` passes when `readelf` or `otool` fails | agy | holds | Informational | high |
| R6-02 | The gate-digest comparisons check the set of digests, not which gate recorded which target | agy | holds | Informational | high |
| R6-03 | precheck runs `pinned-signature-check.sh` from the tag's tree | opencode | holds | Informational | high |
| R6-04 | The draft's release notes embed `build-env-*.txt` unfiltered, and `verify-release.sh` never reads the notes | agy | residual | Informational | medium |
| R6-05 | A compromised SBOM tool overwriting files in `dist/` or getting extra `*.cdx.json` files attested | agy | needs_reproduction | none | medium |

---

# Area 1. The pre-authentication path

## R1-01. `base64_decode` leaves the host key's base64 body, both private seeds included, in an unerased heap buffer (`trimmed`)

**Claim.** Loading the host key copies the whole base64 body of the unencrypted openssh-key-v1 container, which encodes the ML-DSA-44 and Ed25519 seeds, into a plain `Vec<u8>` (`trimmed`) inside `base64_decode`. That `Vec` is freed without being zeroized on every start, although `body` and `raw` around it are `Zeroizing` and the stack below is wiped.

**Reported by.** codex, area 1, finding 1, rated Medium. agy, area 1, finding 2 (main claim: `trimmed`), rated Low.

**Locations.**

- `crates/quantumssh-core/src/host_key.rs:456`
- `crates/quantumssh-core/src/host_key.rs:135`
- `crates/quantumssh/src/main.rs:447`

**Refutation attempt.** Looked for:

1. A `Zeroizing` wrapper on `trimmed`, or a path that avoids the copy: none. `host_key.rs:456-460` collects into a bare `Vec<u8>` that drops at the function's end (482).
2. A production loader that bypasses `base64_decode`: none. `from_openssh_pem_unwiped` calls it at `host_key.rs:135`, and `main.rs:447` is the only caller of `from_openssh_pem` outside tests.
3. An allocator that zeroes on free: grep finds no `global_allocator` in `crates/`.
4. The ADR-0075 wipe: `host_key.rs:115` is `zeroize_stack`, which does not reach the heap.
5. Threat model §4.3's carve-out: it covers copies "a primitive crate or the compiler leaves on the stack", not a first-party heap `Vec`.
6. Whether the buffer really holds seeds: container offsets put the seeds at base64 chars 3732-3820 of a 3832-char body, and `trimmed` holds the whole body.

Nothing defeats the claim.

**Verdict and severity.** holds, Medium. Confidence: high.

**Worst case.** Whoever can read the network server's freed heap (a memory-disclosure bug in a dependency's unsafe code, a core dump, swap) recovers both seeds by base64-decoding the residue and can impersonate the server to its clients until the key is rotated. No peer reaches it through first-party code alone. Medium by the scale's wording: it is a hole in the erasure threat model §4.3 claims for first-party values, without a crossing on its own. The argument for Low: the expanded key stays live on the same heap for the process's life (threat model §2.3), so the residue adds exposure only for leaks confined to freed or reused memory.

**Evidence.** `crates/quantumssh-core/src/host_key.rs:456-460`:

```rust
let trimmed: Vec<u8> = input.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
```

It is a plain `Vec`, dropped unerased when `base64_decode` returns at 481. Its caller, `host_key.rs:122-124` and `135`:

```rust
// Zeroizing: the base64 body encodes the private-seed container; erase it on drop like the decoded raw below (threat model §4.3)
let body = Zeroizing::new(...)
let raw = Zeroizing::new(base64_decode(body.as_bytes()).ok_or(HostKeyError::BadContainer)?);
```

So the input and the output of the call are erased and the copy made between them is not. `host_key.rs:113-116` wipes only the stack (`zeroize::zeroize_stack::<LOAD_WIPE_BYTES>()`). Reach: `crates/quantumssh/src/main.rs:749` `load_host_key`, then `main.rs:447` `HostKey::from_openssh_pem(&pem)`, at every start. The project treats this class as a §4.3 matter itself: `host_key.rs:314-316` sizes the keygen buffers "so it never reallocates and leaves no unerased copy of the seeds behind (threat model §4.3)".

**How to confirm.** Add a test-only `#[global_allocator]` wrapper whose `dealloc` scans each block before freeing it. Load a key with known seeds through `HostKey::from_openssh_pem` and assert that no freed block contains the base64 text of the seed region (chars 3736..3816 of the PEM body). At v0.4.0 the 4096-byte block of `trimmed` contains it. Wrapping `trimmed` in `Zeroizing` (or decoding straight from `input`, skipping whitespace) makes the test pass.

## R1-02. No re-key and no hard stop while the channel is in `BeforeOpen` or `ServerClosed`: an authenticated peer can wrap the sequence number and reuse ChaCha20-Poly1305 nonces

**Claim.** Sequence numbers advance with `wrapping_add` and nothing stops at the wrap; the only protection is the server-initiated re-key, which the channel driver starts only in the `Running`, `Idle` and `Draining` states. Before a channel is opened, or after the server sent its `CHANNEL_CLOSE`, an authenticated peer can keep sending accepted packets with no re-key by bytes, time or packets, until `seq_rx`/`seq_tx` wrap and `chacha20-poly1305@openssh.com` reuses (key, nonce) pairs. Sub-claims: AES-GCM hits a `debug_assert` in debug builds; a `handshake_timeout` large enough to overflow `Instant` removes the re-key completion deadline.

**Reported by.** agy, area 1, finding 1, rated Medium.

**Locations.**

- `crates/quantumssh-core/src/channel.rs:365`
- `crates/quantumssh-core/src/channel.rs:396`
- `crates/quantumssh-core/src/transport.rs:962`
- `crates/quantumssh-core/src/transport.rs:1641`
- `crates/quantumssh-core/src/cipher.rs:316`
- `crates/quantumssh-core/src/transport.rs:1061`

**Refutation attempt.** Looked for:

1. A second place that starts a re-key or disconnects at a packet ceiling: grep for `rekey_due`/`begin_rekey`/`max_packets` finds one call site, `channel.rs:365-371`, gated on the state; `transport.rs:1403-1416` only computes a bool.
2. A check in `read_packet`/`write_sealed`: `transport.rs:962` and `1641` are bare `wrapping_add(1)`.
3. A rule that bounds what `BeforeOpen` or `ServerClosed` accept: `channel.rs:738` accepts IGNORE/DEBUG/UNIMPLEMENTED in any state, 723-729 answer any GLOBAL_REQUEST, 777-785 answer a non-session CHANNEL_OPEN and stay in `BeforeOpen`, 1071-1073 discard CHANNEL_DATA in `ServerClosed`.
4. A post-authentication timeout: `server.rs:514-517` runs `serve` un-timed.
5. Pre-authentication reach: none. The handshake is a fixed message sequence plus at most 12 auth requests under the handshake budget, so the peer must authenticate.
6. The GCM sub-claim: the nonce is a u64 invocation counter (`cipher.rs:399`, `453`), not the sequence number, and `cipher.rs:433` and `468` are `debug_assert_eq!`; `Cargo.toml` has no `[profile]` section, so the release binary has neither a panic nor a nonce reuse under GCM.
7. The `handshake_timeout` sub-claim is true (`config.rs:267` allows up to `i64::MAX` seconds, `transport.rs:1066-1068` `checked_add` then returns `None`) but needs an operator setting that also unbounds the handshake itself.

The core claim is not defeated.

**Verdict and severity.** holds, Low. Confidence: high.

**Worst case.** An authenticated user with a custom client keeps a connection in `BeforeOpen` (or lets a command finish and never answers the server's CLOSE) and sends about 2^32 minimal packets (roughly 120 GB): ADR-0026's 1 GiB / 1 h / 2^31-packet triggers never fire, and under ChaCha20-Poly1305 the nonces of that connection repeat in both directions. The only session degraded is the attacker's own; someone on the path cannot advance the counters without the keys, and a stock OpenSSH client never gets there. No other user's data and no boundary is reached, and the threat model names no re-keying mitigation (the policy is ADR-0026), which is why this is Low and not the tool's Medium.

**Evidence.** `crates/quantumssh-core/src/channel.rs:365-372`:

```rust
if session.rekey_due() && matches!(d.state, ChannelState::Running | ChannelState::Idle | ChannelState::Draining) { session.begin_rekey().await?; }
```

`channel.rs:396-403` arms the interval wake-up only in the same three states. Accepted with no bound outside them:

- `channel.rs:738` `SSH_MSG_IGNORE | SSH_MSG_UNIMPLEMENTED | SSH_MSG_DEBUG => Ok(()),`
- `channel.rs:727-729` `if want_reply { session.write_packet(&[SSH_MSG_REQUEST_FAILURE]).await?; }`

Counters: `transport.rs:962` `self.seq_rx = self.seq_rx.wrapping_add(1);`, `transport.rs:1641` `self.seq_tx = self.seq_tx.wrapping_add(1);`. Nonce: `cipher.rs:316` `let nonce = u64::from(seqnr).to_be_bytes();` (also 347 and 361).

The comment at `transport.rs:210-216` says the packet trigger "makes that impossible by construction", and `docs/adr/0026-phase-1-rekeying-policy.md:16-19` says the server initiates on threshold and "a quiet connection still re-keys on schedule", with no state exception; the code has one. Once a channel opens (state `Idle`) the next loop turn does start the overdue re-key, so no channel data is carried under an over-age key.

**How to confirm.** Integration test with injected thresholds (`RekeyThresholds { max_bytes: 1024, max_packets: 8, max_interval: 1 s, completion_deadline: 5 s }`): authenticate, open no channel, send 32 `SSH_MSG_IGNORE` and wait 2 s. ADR-0026 expects a server KEXINIT; v0.4.0 sends none and keeps the connection. Repeat after an exec whose CLOSE the client does not answer. For the wrap itself: a test-only constructor that starts a `Session` at `seq_rx = u32::MAX - 1` and feeds three IGNORE packets sealed with nonces `u32::MAX - 1`, `u32::MAX` and 0; all three are accepted.

## R1-03. The identification string carries the exact release version (`SSH-2.0-quantumssh_0.4.0`), with no way to shorten it

**Claim.** The server's identification line is built from `CARGO_PKG_VERSION`, so every anonymous TCP peer reads the exact major.minor.patch release before sending a byte. The tool says this contradicts threat model §3.2.1 ("no exposure of detailed server-version banners") and the test handle of §5.1.1.

**Reported by.** agy, area 1, finding 3, rated Low.

**Locations.**

- `crates/quantumssh-core/src/wire.rs:39`
- `crates/quantumssh-core/src/transport.rs:290`

**Refutation attempt.** Looked for:

1. A configuration key or flag that changes or shortens the line: none. `SERVER_ID` is a const and `transport.rs:290` writes it directly; grep finds no other writer.
2. A coarser version: `crates/quantumssh-core/Cargo.toml:3` is `version = "0.4.0"`, so the line is `SSH-2.0-quantumssh_0.4.0`.
3. A decision that fixes the banner's content: grep over `docs/adr` and `docs/rfcs` finds none; only the threat model speaks.
4. A reading of §5.1.1 under which the code complies: "build-system minor-release identifier" can be read as a distributor's build suffix (as in OpenSSH's "p1 Ubuntu-3ubuntu13"), and then that one sentence is met. It does not rescue §3.2.1's "no exposure of detailed server-version banners", nor §5.1.1's own mechanism ("Detailed version strings let the attacker target known-vulnerable releases"), which is exactly what a patch-level version allows.

The facts hold; the size of the mismatch depends on that reading, which is the maintainer's to settle.

**Verdict and severity.** holds, Low. Confidence: medium.

**Worst case.** Any unauthenticated peer, including an internet-wide scanner (threat model §3.2.1), learns the exact release from the first line and can pick out hosts running a release with a known defect. It gives no access by itself: the gain exists only when a version-specific vulnerability does.

**Evidence.** `crates/quantumssh-core/src/wire.rs:39`:

```rust
pub const SERVER_ID: &str = concat!("SSH-2.0-quantumssh_", env!("CARGO_PKG_VERSION"));
```

`crates/quantumssh-core/src/transport.rs:289-295` writes it, plus CRLF, before reading anything from the peer. `docs/threat-model.md:313-315`: "Defaults must close these vectors without operator action: no password authentication, no exposure of detailed server-version banners". `docs/threat-model.md:760-764`: "The software-version string must not include a build-system minor-release identifier or operator-provided metadata in the default configuration."

**How to confirm.** Start the v0.4.0 binary and read the first line of a raw TCP connection (`nc 127.0.0.1 2222 | head -1`): it prints `SSH-2.0-quantumssh_0.4.0`. Then decide what §5.1.1 allows; if the patch level is not meant to be exposed, add a conformance case that pins the line.

## R1-04. The PEM body `String` grows by reallocation before it is wrapped in `Zeroizing`; with a long key comment a freed copy holds the seeds

**Claim.** `from_openssh_pem_unwiped` builds `body` by collecting the PEM lines into a plain `String` that grows by doubling and only then wraps the result in `Zeroizing`. A reallocation that happens after the seed's characters were appended frees an unerased copy; the tool says a long key comment pushes the body past the 4,480-byte step.

**Reported by.** agy, area 1, finding 2 (sub-claim: `body` collected into a growing `String`), rated Low.

**Locations.**

- `crates/quantumssh-core/src/host_key.rs:124`

**Refutation attempt.** Looked for a reservation that would prevent growth: none. `String`'s `FromIterator<&str>` pushes line by line, so the capacity goes 70, 140, 280, 560, 1120, 2240, 4480, 8960 for 70-column lines (std behaviour, outside the tree).

Then checked whether a standard key reaches a reallocation after the seeds: it does not. A container with an empty comment is 2874 bytes, 3832 base64 chars, with the seeds at chars 3732-3820; the last growth happens at length 2240, when the buffer holds public material only, and 4480 covers the rest. So for a file written by `quantumssh keygen` (empty comment, `host_key.rs:329-330`) or by ssh-keygen with an ordinary comment, the sub-claim does not happen.

It happens when the body exceeds 4480 chars, a comment longer than about 491 bytes, or with an unusual line width whose doubling step falls between chars 3732 and 3832 (59 columns, for example). The private section's bound of 4096 bytes (`host_key.rs:24`) admits such comments. Whether the old block is freed depends on the allocator moving it. Not defeated, but conditional on the operator's key file.

**Verdict and severity.** holds, Low. Confidence: medium.

**Worst case.** As R1-01: a reader of the server's freed heap recovers the host-key seeds, here only when the operator's key file has a comment of about 500 bytes or more, or non-standard wrapping. While R1-01 is open it adds nothing, since `trimmed` always leaves the whole body behind; it matters as the copy that would survive a fix limited to `trimmed`.

**Evidence.** `crates/quantumssh-core/src/host_key.rs:124-131`:

```rust
let body = Zeroizing::new(pem.lines().map(str::trim).skip_while(|l| *l != PEM_HEADER).skip(1).take_while(|l| *l != PEM_FOOTER).collect::<String>());
```

The `Zeroizing` wrapper is applied to the finished `String`, so every earlier buffer the collect outgrew was released by the allocator unerased. Sizes: `host_key.rs:20-24` (public blob 4 + 19 + 4 + 1344; `PRIVATE_SECTION_BOUND = 4096`), `host_key.rs:36` (`PEM_LINE = 70`).

**How to confirm.** With the recording allocator of R1-01, load a key made with `ssh-keygen -t mldsa44-ed25519 -C <600 characters>`: a freed 4480-byte block contains the base64 of the seed region. Load a key from `quantumssh keygen`: no freed block of `body` does. Building `body` with `String::with_capacity(pem.len())` inside the `Zeroizing` removes the growth.

## R1-05. `base64_decode` drops its partly filled output buffer unerased when decoding fails

**Claim.** On an invalid character or an impossible final chunk, `base64_decode` returns `None` and its `out` `Vec`, which by then holds the bytes decoded so far, is dropped without zeroization; the caller's `Zeroizing` wrapper is never reached.

**Reported by.** agy, area 1, finding 2 (sub-claim: `out` on decode errors), rated Low.

**Locations.**

- `crates/quantumssh-core/src/host_key.rs:468`

**Refutation attempt.** Looked for an erase on the error path: none. `host_key.rs:472` (`value(c)?`) and `478` (`_ => return None`) return with `out` live, and `Zeroizing::new` at `host_key.rs:135` wraps only a `Some`.

Then looked at what follows such a failure for the one secret input: `from_openssh_pem_unwiped` returns `BadContainer`, `load_host_key` returns `None` (`main.rs:447-456`) and `run` returns `ExitCode::FAILURE` (`main.rs:749-751`). The process ends, so the residue has no lifetime in a serving process. It also holds seed bytes only when the bad character sits after base64 char 3732, in the last 100 characters of the file. The statement is true; no impact follows from it.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** None realistic: the unerased bytes exist only in a process that refuses to start and exits at once, and only for a key file corrupted in its last lines. An attacker would need to read that process's memory in the instant before exit, or a core dump of it.

**Evidence.** `crates/quantumssh-core/src/host_key.rs:468-481`:

```rust
let mut out = Vec::with_capacity(unpadded.len() / 4 * 3 + 3);
for chunk in unpadded.chunks(4) { ... n = (n << 6) | value(c)?; ... _ => return None, } }
Some(out)
```

`crates/quantumssh/src/main.rs:749-751`: `let Some(host_key) = load_host_key(&host_key_path, &config_file) else { return ExitCode::FAILURE; };`. The other caller, `auth.rs:452`, decodes public keys only.

**How to confirm.** Replace one character of the last base64 line of a host key file with `!` and start the server: it logs `invalid_host_key` and exits with failure. With the recording allocator of R1-01, the freed `out` block holds the decoded seeds. Making `out` `Zeroizing` inside `base64_decode` closes it together with R1-01.

---

# Area 2. Authentication

## R2-01. Account mode: an unlisted user name scans no keys while a listed one scans its key file, so the two do not do the same work before the failure

**Claim.** For a bare key that is not authorized, `resolve_account` runs the lookup against a static empty key set when the user name is not listed, and against the account's stored keys when it is. The listed name therefore costs one blob comparison per stored key and the unlisted name none: a timing difference that could tell listed names apart, against threat model §6.3 ("in its reply and in its timing") and RFC-0019 §3. opencode saw the same difference and judged it not a practical oracle.

**Reported by.** codex, area 2, finding 1, rated Medium. opencode, area 2, considered and dismissed ("I considered one possible mismatch ..."), not reported as a finding.

**Locations.**

- `crates/quantumssh-core/src/auth.rs:271`
- `crates/quantumssh-core/src/auth.rs:350`

**Refutation attempt.** Looked for:

1. Equalizing work for the unlisted name (a dummy scan, a fixed-size comparison): none. `auth.rs:271-279` passes `&NO_KEYS` with `keys: Vec::new()`, and `auth.rs:350-352` is a plain `iter().find`.
2. A different reply: none. Both names end in the same branch (`transport.rs:745-764` for a signed request, `851-875` for a probe) with the same `SSH_MSG_USERAUTH_FAILURE` and the same `auth.failed` record.
3. A larger difference elsewhere on the path that the tools missed: none found. The `HashMap` hit or miss at `auth.rs:272` differs by one string comparison, and certificates are verified identically (`auth.rs:549-555`) before `listed.is_some()` is applied.

So the code does differ in work, by a few nanoseconds per stored key (a length check and a memcmp of a 51-byte blob), and the claim is not defeated. What reading cannot settle is whether that survives the network, the synchronous `auth.failed` log write on each failure, and a budget of 12 requests per connection. For a key file of a few keys it almost certainly does not; it grows linearly with the file.

**Verdict and severity.** holds, Low. Confidence: medium.

**Worst case.** An unauthenticated peer in account mode who can resolve nanoseconds per stored key over the network learns which user names are listed, and roughly how large an account's key file is. Realistic only against an account with a very large key file (thousands of keys give microseconds) from a network-close position, sampling within the 12-request budget (threat model §5.3.1) and the admission limits. It yields account names, not access. The scale's Medium fits the letter, because §6.3 claims the timing property outright; Low reflects that those named controls bound it and that nothing shows it is measurable.

**Evidence.** `crates/quantumssh-core/src/auth.rs:271-280`:

```rust
static NO_KEYS: AuthorizedKeys = AuthorizedKeys { keys: Vec::new() };
let listed = accounts.by_name.get(user);
let candidate = resolve(key_algorithm, key_blob, user, listed.unwrap_or(&NO_KEYS), trusted_cas)?;
listed.is_some().then_some(candidate)
```

`auth.rs:537-538`: `if key_algorithm == KEY_ALGORITHM { let ak = authorized_keys.lookup(key_blob)?;`. `auth.rs:350-352`: `keys.iter().find(|k| k.blob == key_blob)`, zero iterations for the empty set and N for a listed account. The comment at `auth.rs:260-263` says an unlisted name "does the same work as a listed one, against an empty key set", which is the difference itself. `docs/threat-model.md:1495-1496`: "An unlisted name fails as a wrong key does, in its reply and in its timing, so the list is not an enumeration oracle."

**How to confirm.** Benchmark `auth::resolve_account` with an unknown ssh-ed25519 blob for a listed account holding 1, 100 and 10,000 keys against an unlisted name. Then over loopback, and over a real link, collect at least 10^5 request-to-FAILURE latencies per name (12 per connection) and test whether the two distributions separate at each key count. If they do at a realistic count, raise the severity; if not even at 10,000, it is a wording mismatch. Scanning a fixed dummy set of the same size for unlisted names removes the difference.

## R2-02. Account mode: the authentication-time record check refuses UID 0 but not the service account's UID

**Claim.** `auth::read_account` accepts any record whose UID is not 0. Startup and the launcher also refuse a listed account whose UID equals the service account's, but the read at authentication does not, so such an account (possible only if `/etc/passwd` changes after startup) authenticates, leaves the half-open accounting, and gets `auth.succeeded` and `exec.*` records carrying the service UID before the launcher refuses the session.

**Reported by.** agy, area 2, finding 1, rated Low.

**Locations.**

- `crates/quantumssh-core/src/auth.rs:341`
- `crates/quantumssh-core/src/launcher/runtime.rs:263`
- `crates/quantumssh/src/account_mode.rs:151`

**Refutation attempt.** Looked for the service-UID comparison on the authentication path: none. `auth.rs:341` is `Ok(Ok(record)) if record.uid != 0 => Ok(record)`, and `AccountMode` (`auth.rs:289-294`) does not carry the service UID.

Traced what follows: `transport.rs:780-816` sends USERAUTH_SUCCESS and emits `auth.succeeded`; `server.rs:515` marks the connection authenticated; on exec, `channel.rs:1009-1019` asks the launcher, `runtime.rs:263-265` returns `Refusal::Unresolved`, `self.uid` keeps the UID read at authentication, `exec.started` is emitted with it and the channel drains with status 127 (`channel.rs:1044-1049`). So the description is accurate.

Then looked for what bounds it, and that does limit the claim: the launcher's check stops every session as the service UID (`runtime.rs:263`), startup refuses the configuration outright (`account_mode.rs:151-156`), and the precondition is root giving a listed account the service's UID after startup. The governing text asks for no more: RFC-0019 §4 lists "its UID may have become 0" for this read (`docs/rfcs/0019-...:243`), and ADR-0064 §2 and ADR-0066 §1 place the service-UID check at startup and in the launcher. No document is contradicted.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** A user who already holds a valid key or certificate for a listed account, on a host where root later gave that account the service account's UID, gets an authenticated connection that cannot run anything, and audit records (`exec.started` and `exec.finished` with status 127) that carry the service UID. Nothing executes and no boundary is crossed. Read to the letter the scale's Low also fits (bounded by the launcher check of threat model §4.2); Informational because the code matches its decisions and the missing check is hardening.

**Evidence.** `crates/quantumssh-core/src/auth.rs:340-342`:

```rust
match tokio::task::spawn_blocking(move || resolve(&user)).await {
    Ok(Ok(record)) if record.uid != 0 => Ok(record),
    Ok(Ok(_)) => Err("uid_0"),
```

The control that bounds it, `crates/quantumssh-core/src/launcher/runtime.rs:263-265`: `if record.uid == 0 || record.uid == self.options.service_uid { return Err(Refusal::Unresolved); }`. Startup, `crates/quantumssh/src/account_mode.rs:151-156`: `Ok(record) if record.uid == service.uid => { return Err(ConfigError::AccountMode(...)) }`.

**How to confirm.** Unit test: build an `AccountMode` whose resolver returns a record with the test process's own UID and call `auth::read_account`; it returns `Ok`. End to end in the privsep container: start account mode, then edit `/etc/passwd` so a listed account has the quantumssh UID; `ssh` authenticates, the exec exits 127, and the log shows `auth.succeeded` followed by `exec.started` with `executing_uid` equal to the service UID.

## R2-03. Certificate options and extensions are checked as name/data pairs only: no lexical-order or duplicate-name check

**Claim.** `for_each_option` accepts any sequence of (name, data) string pairs in a certificate's critical-options and extensions fields. It does not require names to be ordered, unique or non-empty, which the tool says draft-ietf-sshm-cert §2.2 requires and OpenSSH enforces. The tool states there is no bypass today and calls it a parser differential and a hazard for future parameterized options.

**Reported by.** agy, area 2, finding 2, rated Informational.

**Locations.**

- `crates/quantumssh-core/src/cert.rs:331`
- `crates/quantumssh-core/src/cert.rs:280`

**Refutation attempt.** Looked for an ordering or uniqueness check in `for_each_option` and its two callers: none (`cert.rs:331-339`, `280-294`), and no test names one. Then tried to make a repeated or misplaced name change a decision at v0.4.0:

1. Critical options: the closure at `cert.rs:281` sets `has_critical_options` for any pair, the empty name included, and `cert.rs:205-207` refuses the certificate, so no ordering can hide one.
2. Extensions: only `permit-pty` is read; occurrences OR together and any occurrence with data refuses the certificate (`cert.rs:286-294`), so a duplicate cannot grant more than a single one does.
3. The fields lie inside the CA-signed region (`cert.rs:273` `signed`), so only a trusted CA can produce such a certificate.

No bypass found; the factual claim stands. Two parts could not be checked from the tree: the wording of the draft's §2.2 and what OpenSSH's parser rejects (neither is in the repository, and no network was used). The decision the code implements, ADR-0050 §5 check 1, asks only that they "parse as name and data string pairs".

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** A trusted CA, or whoever controls one, can issue a certificate with unsorted or repeated option names and the server accepts it. Nothing is gained at v0.4.0: every critical option refuses the certificate and the only extension read is a flag. It becomes a real ambiguity only if a later ADR starts honouring an option that carries data without first rejecting duplicates.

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

`cert.rs:280-281`: `let mut has_critical_options = false; for_each_option(critical_options, |_, _| has_critical_options = true)?;`. `cert.rs:205-207`: `if cert.has_critical_options { return Err(Refusal::CriticalOption); }`.

**How to confirm.** In `cert.rs`'s tests, sign a certificate whose extensions are `options(&[(b"permit-pty", b""), (b"a", b"")])` (unsorted) and one with `permit-pty` twice; `cert::verify` returns `Ok` for both. Compare with `ssh-keygen -L` and a stock sshd on the same blobs to settle the differential the tool asserts.

## R2-04. `auth_signed_data` builds its buffer with `Writer::new()`, so a reallocation frees an unerased copy of the session identifier

**Claim.** `auth_signed_data` returns `Zeroizing<Vec<u8>>` but fills a `Writer` that starts with no capacity. After `string(session_id)` the buffer is exactly 36 bytes; appending the request payload reallocates it, and the freed block keeps the session identifier unerased. The tool rates it Informational because the session identifier is not secret.

**Reported by.** agy, area 2, finding 3, rated Informational.

**Locations.**

- `crates/quantumssh-core/src/auth.rs:729`
- `crates/quantumssh-core/src/wire.rs:311`

**Refutation attempt.** Looked for a reserved capacity: none. `auth.rs:730` is `Writer::new()` (`wire.rs:311-313`, `Vec::new()`), while `wire.rs:315-324` offers `with_capacity` for exactly this reason.

Followed the growth: `put_uint32` takes the `Vec` to capacity 8, the 32-byte identifier to 36 (length 36), and `put_bytes` of a payload of at least 36 bytes requests 36 + n, so the buffer holding the identifier is reallocated; a size-class allocator moves it and frees the old block.

Looked for something that makes the residue matter: the identifier is the exchange hash H, which the peer computes and holds, and no key derives from it without K, so its disclosure gives nothing. That leaves the claim true and without impact, as the tool says.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** A reader of the server's freed heap learns a session identifier that the peer of that session already knows and that derives no key without K. No gain; the defect is that a `Zeroizing` return type promises an erasure the construction does not deliver.

**Evidence.** `crates/quantumssh-core/src/auth.rs:729-734`:

```rust
pub fn auth_signed_data(session_id: &[u8; 32], payload_without_sig: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut w = Writer::new();
    w.put_string(session_id);
    w.put_bytes(payload_without_sig);
    Zeroizing::new(w.into_bytes())
}
```

`crates/quantumssh-core/src/wire.rs:315-318`: "An encoder of secret material sizes it so the buffer never moves: a reallocation would leave an unerased copy behind (threat model §4.3)." The identifier is held as `Zeroizing` in every stage (`transport.rs:119-122`, `136`).

**How to confirm.** With the recording allocator of R1-01, call `auth::auth_signed_data` with a known session identifier and a 100-byte payload: a freed 36-byte block contains the identifier. Replacing `Writer::new()` with `Writer::with_capacity(4 + session_id.len() + payload_without_sig.len())` removes it.

---

# Area 3. The account-mode privilege boundary

## R3-01. The launcher reaps with a blocking wait after the pidfd fires, so a ptraced session leader freezes the root launcher

**Claim.** The launcher runs on one thread and, once a session leader's pidfd becomes readable (`leader_exited`) or at server exit (`end_all`), calls the blocking `Child::wait()`. The tool says a leader that another process of the same account traces with ptrace is a zombie its real parent cannot reap, so that call blocks for as long as the tracer lives: no account can start or end a session, signals are not handled, and at server exit the launcher never exits.

**Reported by.** agy, area 3, finding 1, rated High.

**Locations.**

- `crates/quantumssh-core/src/launcher/runtime.rs:90`
- `crates/quantumssh-core/src/launcher/runtime.rs:144`
- `crates/quantumssh-core/src/launcher/runtime.rs:237`
- `crates/quantumssh-core/src/launcher/runtime.rs:360`
- `crates/quantumssh-core/src/launcher/runtime.rs:370`
- `crates/quantumssh-core/src/exec.rs:513`
- `crates/quantumssh-core/src/launcher/client.rs:168`
- `contrib/systemd/quantumssh-account-mode.service:32`

**Refutation attempt.** Looked for things that would defeat it:

1. A non-blocking or timed reap in the launcher: none. `runtime.rs:360` and `:373` call `std::process::Child::wait`, which in the pinned toolchain (`rust-toolchain.toml` channel 1.100.1, std `sys/process/unix/unix.rs:1045`) is `cvt_r(|| unsafe { libc::waitpid(self.pid, &mut status, 0) })`, blocking and retried on EINTR. The server-side reaper does it differently: `exec.rs:466` uses `try_wait()` and `exec.rs:436` re-arms the wait when it returns `None`.
2. A second thread that keeps serving: none. `runtime.rs:90` builds `new_current_thread()`.
3. Something that stops a same-UID process from tracing the leader: none. `session_helper.rs:194-245` sets no dumpable or ptracer restriction and execs the account's shell at `:230-240` (exec restores dumpability); the unit has no `NoNewPrivileges`, no system-call filter (`service:27-33`). ADR-0074 itself says processes of one UID reach each other through ptrace.
4. A wait path that would not report an unreapable zombie: the fallback `has_exited` (`exec.rs:537-545`, `WNOHANG|NOWAIT`) would not, but it runs only when `pidfd_open` fails (`exec.rs:513`).
5. A timeout on the server's side: none. `client.rs:168` awaits the reply with no deadline.

None defeats the claim. The one premise the tree cannot show is the kernel's: that a pidfd polls readable for a zombie that ptrace hides from its real parent. From the agent's knowledge of Linux (`kernel/exit.c` `wait_consider_task`, `kernel/fork.c` `pidfd_poll`) it does, but it was not run.

**Verdict and severity.** holds, High. Confidence: medium.

**Worst case.** An authenticated user of any listed account that has a working shell (an exec or shell session; an SFTP session never execs and stays non-dumpable), on a kernel with yama `ptrace_scope` 0 or 1, the mainstream defaults (with 1 the leader calls `PR_SET_PTRACER` first). One connection and a few system calls: the leader forks a tracer that seizes it, detaches from the group with `setsid` and sleeps; the leader exits. The root launcher's only thread then sits in `waitpid` until the tracer dies, which can be long after the attacker disconnects. Meanwhile every exec, shell or sftp request of every account hangs after authentication, no exit status and no `end` is processed, and SIGTERM is not handled, so a stop waits for systemd's timeout and SIGKILL. If the network server exits first, `end_all` blocks the same way and the unit is never restarted.

Availability only: no access to another account or to root, and sessions already running keep their I/O. High is proposed because it meets every element of the scale's single-peer clause (few connections, not by volume, stops the service for every user) except that the peer is authenticated, and that peer is an account-mode account acting on the root side of the privilege boundary. If the maintainer reads High as needing an unauthenticated peer or gained authority, this is Medium.

**Evidence.**

- `runtime.rs:90` `match tokio::runtime::Builder::new_current_thread()`.
- `runtime.rs:237-240` `exits.spawn(async move { wait_exit(pid).await; id });`.
- `exec.rs:513-517` `if let Ok(fd) = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::NONBLOCK) && let Ok(fd) = tokio::io::unix::AsyncFd::with_interest(fd, tokio::io::Interest::READABLE) && fd.readable().await.is_ok() { return; }`.
- `runtime.rs:144-146` `Some(Ok(id)) = exits.join_next(), if !exits.is_empty() => { launcher.leader_exited(id, reading.then_some(&mut out)); }`.
- `runtime.rs:360` `let exit = session.leader.wait().map_or(Exit::Code(127), exit_of);`.
- `runtime.rs:371-374` `for (_, mut session) in self.sessions.drain() { kill_group(session.pid); let _ = session.leader.wait(); }`: `kill_group` reaches only the leader and its process group (`runtime.rs:380-383`), so a tracer outside the group survives it.
- `client.rs:164-168` `let (reply, rx) = oneshot::channel(); ... rx.await.unwrap_or(Err(StartError::Failed))`.

Path: the leader execs the account's shell and runs the user's code under the same PID; a traced leader that exits becomes a zombie visible only to its tracer; the pidfd reports the exit; `leader_exited` runs and the blocking wait never returns while the tracer lives. The select loop at `runtime.rs:140-187` (signals, socket, other exits) is on the same thread and stops with it.

**How to confirm.** In the privsep container (root, gate image, ptrace allowed), start account mode with two accounts. As account A run over ssh: `exec python3 -c` a script that forks; the parent calls `prctl(PR_SET_PTRACER, child)` and after 0.5 s `os._exit(0)`; the child calls `ptrace(PTRACE_SEIZE, parent)`, then `setsid` and sleeps 600 s. Then check: `/proc/<launcher>/stack` or strace shows the launcher in `wait4` on that PID; `ssh B@host true` authenticates and hangs; `kill -TERM <launcher>` does nothing. Kill the tracer and the launcher resumes. Refuted if the launcher keeps serving, which would mean the pidfd does not fire until the tracer detaches.

## R3-02. The network server keeps the launcher's session keyring

**Claim.** Each session helper joins a fresh session keyring, but the network server never does. When the launcher is started outside a private systemd keyring (by hand as root, another supervisor, or `KeyringMode=inherit`), the server, running as the service account, possesses whatever session keyring the launcher inherited.

**Reported by.** agy, area 3, finding 3, rated Low.

**Locations.**

- `crates/quantumssh-core/src/launcher/runtime.rs:456`
- `crates/quantumssh/src/account_mode.rs:30`
- `crates/quantumssh-core/src/session_helper.rs:218`

**Refutation attempt.** Looked for a keyring call on the server's path: a grep for keyring, keyctl and keyutils over `crates/` and `contrib/` finds them only in `session_helper.rs` and the Cargo manifests. `start_server` (`runtime.rs:456-465`) sets the argument, UID, GID, a cleared environment, stdin and the process group, and nothing else; `server_preflight` (`account_mode.rs:30-36`) sets `no_new_privs`, checks IDs, groups and capabilities, and reads the listener.

Looked for a unit setting that would matter: the unit sets no `KeyringMode=` (`service:17-33`), so systemd's default applies, which gives the unit a fresh keyring; the claim already limits itself to starts outside that.

Looked for the threat model naming it: §7's keyring entry covers sessions that keep the keyring the unit's processes share, not the server holding the keyring of whoever started the launcher by hand. Nothing defeats the claim.

**Verdict and severity.** holds, Low. Confidence: high.

**Worst case.** An attacker who already runs code in the network server (a separate remote code execution bug), on a host where the launcher was started from a root shell or by a supervisor that gives it no fresh session keyring. The server then possesses that shell's session keyring and can read the keys linked there with possessor permission, which can include the administrator's user keyring. Threat model §4.2 lists what the server holds (UID, no groups, no capabilities, `no_new_privs`) and does not list this. Under the shipped unit the keyring is the unit's own, new at each start, so nothing of the operator's is reachable: that bound, and the prior compromise it needs, make it Low.

**Evidence.** `runtime.rs:456-465`:

```rust
let mut command = Command::new(SELF_EXE);
command.arg(SERVER_ARG).args(&options.server_args).uid(options.service_uid).gid(options.service_gid).env_clear().stdin(Stdio::from(theirs)).process_group(0);
let server = command.spawn()?;
```

`account_mode.rs:30-36` `pub fn server_preflight() ... { rustix::thread::set_no_new_privs(true)...; check_unprivileged()?; ... receive_listener(stdin.as_fd()) ... }`. The only join is the helper's, `session_helper.rs:218` `if !own_session_keyring() { return HELPER_FAILED; }`. `Cargo.toml:40-43` states the crate's one use: "account mode's session helper joins a fresh session keyring". A session keyring follows a process across fork, exec and a UID change, which is the reason ADR-0074 exists for sessions.

**How to confirm.** In a privileged container: `keyctl session - sh -c 'keyctl add user probe s3cret @s; exec quantumssh --config /etc/quantumssh/config.toml'`. Then have a debugger call `keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0)` in the network server's process and compare the serial with `keyctl show @s` of the starting shell; equal serials confirm it. Under the systemd gate the same check should show the unit's keyring, not a login shell's.

## R3-03. The launcher's `kill_group` signals the group before the leader, leaving a window before the helper's `setsid`

**Claim.** `kill_group` sends SIGKILL to the process group and then to the leader. The helper is not started in its own group; it calls `setsid` itself. A kill that arrives before `setsid` finds no group, and if the helper then calls `setsid`, execs the shell and forks before the second signal, the fork survives.

**Reported by.** agy, area 3, finding 2, rated Low.

**Locations.**

- `crates/quantumssh-core/src/launcher/runtime.rs:380`
- `crates/quantumssh-core/src/session_helper.rs:196`
- `crates/quantumssh-core/src/exec.rs:319`

**Refutation attempt.** Looked for an ordering or a guard that closes the window: none. The launcher's `Command` sets no process group (`runtime.rs:286-287`, `:402-411`; the only `process_group(0)` in the file is the server's, `:464`), and the helper's first step is `setsid` (`session_helper.rs:196`). `end` can be read as soon as the `started` reply has gone (`runtime.rs:161`), so it can precede `setsid`. The comment at `runtime.rs:378-379` argues only that IDs cannot be reused.

The tool's comparison is half right: `ChildScope::drop` kills by PID then by group (`exec.rs:319-320`), but `exec.rs`'s own `kill_group` (`exec.rs:495-498`) uses the launcher's order.

What could not be found is a gain: the window is the gap between two consecutive system calls, in which the helper must finish its identity change, exec a shell and fork; and what survives is a process of the same account, which a `setsid` in the session already achieves.

**Verdict and severity.** holds, Informational. Confidence: medium.

**Worst case.** An authenticated user whose `end` reaches the launcher before the helper's `setsid`, and only if the launcher is descheduled between its two kills long enough for the helper to reach its shell and fork. A process of that same account then outlives the kill. The account gets the same result at will by leaving the process group, so no attacker gains anything: hardening.

**Evidence.** `runtime.rs:380-383` `fn kill_group(pid: Pid) { let _ = rustix::process::kill_process_group(pid, Signal::KILL); let _ = rustix::process::kill_process(pid, Signal::KILL); }`. `session_helper.rs:196` `if rustix::process::setsid().is_err()`. `exec.rs:314-320` states the other order and its reason: "By PID, then by group: a child not yet leading its own group (ADR-0038 §6, the PTY helper before `setsid`) is reached by the first, the rest of its group by the second" with `kill_process(pid, Signal::KILL); kill_process_group(pid, Signal::KILL);`.

**How to confirm.** Under a debugger, stop the launcher at `runtime.rs:382` for a pipes session whose `end` arrives at once (a client that sends exec and CHANNEL_CLOSE back to back), let the helper reach `sh -c 'sleep 300 & wait'`, then continue: the `sleep` survives. With the two lines swapped it does not.

## R3-04. The launcher keeps its copy of the listening socket open

**Claim.** ADR-0066 §2 step 4 says the launcher sends the listening socket to the server and then closes its own copy. The code sends it and keeps it for the launcher's whole life.

**Reported by.** agy, area 3, finding 4, rated Informational.

**Locations.**

- `crates/quantumssh-core/src/launcher/runtime.rs:61`
- `crates/quantumssh-core/src/launcher/runtime.rs:112`
- `crates/quantumssh-core/src/launcher/runtime.rs:122`
- `crates/quantumssh-core/src/launcher/runtime.rs:470`

**Refutation attempt.** Looked for a drop or close of `options.listener`: the field appears three times in `runtime.rs` (`:61`, `:448` in a comment, `:470`). `start_server` takes `&Options` and only borrows the descriptor for `sendmsg`; `serve` then moves `options` into `Launcher` (`runtime.rs:122-127`), which lives until `serve` returns after `end_all`. Looked for an inheritance risk: none, std's `TcpListener::bind` sets close-on-exec, so no helper inherits it. The mismatch with the ADR stands.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** Nobody gains. The port stays bound while the launcher lives, so once the server stops accepting or has exited, a connecting client completes the TCP handshake into the backlog and waits instead of being refused; with R3-01 that state can last. A mismatch between ADR-0066 and the code with no boundary crossed.

**Evidence.** `runtime.rs:112` `let (mut server, socket) = match start_server(&options) {`. `runtime.rs:467-472` `rustix::net::sendmsg(&ours, &[IoSlice::new(&encode_reply(&Reply::Listener))], &mut ancillary(&[options.listener.as_fd()]).buffer(), SendFlags::NOSIGNAL)?;` with no close after it. `runtime.rs:122-127` `let mut launcher = Launcher { options, sessions: HashMap::new(), next_id: 1, ready: false };`. ADR-0066 §2 step 4: "Send `listener` with the listening socket, then close the launcher's copy."

**How to confirm.** With account mode running, `ls -l /proc/<launcher pid>/fd` or `ss -ltnp` shows the listening socket held by the launcher as well as by the server.

## R3-05. The network server reads account key files without its own file check

**Claim.** ADR-0066 §2 says the server reads its configuration and keys with the same checks as before, and that the launcher's checks do not replace them. In account mode the server loads each account's `authorized_keys` with no permission or canonical-path check of its own; only the launcher checked those files, as root, before it started the server.

**Reported by.** agy, area 3, finding 5, rated Informational.

**Locations.**

- `crates/quantumssh/src/account_mode.rs:195`
- `crates/quantumssh/src/account_mode.rs:119`
- `crates/quantumssh/src/main.rs:470`

**Refutation attempt.** Looked for a check on the server's path to these files: `credentials` (`account_mode.rs:191-212`) calls `AuthorizedKeys::load_account(Path::new(path))`, which is `read_key_file` and a parse (`auth.rs:209-211`, `:402-404`). `check_trusted_file` is called at `main.rs:414`, `:426` and `:470` only, for the configuration, the host key and, through `load_key_file`, the service-mode `authorized_keys` and the CA file; `check_root_file` is called for the account key files only in `check_as_root` (`account_mode.rs:119-123`), which `launcher_main` runs (`main.rs:642`). So the mismatch is real.

Looked for a way to use it: the launcher's check requires a canonical path, root ownership, no group or world write, and the same of every ancestor (`account.rs:78-123`), so between its check and the server's read only root can change the file. Run by hand, the server argument gets no listener and exits (ADR-0066 §2, `account_mode.rs:79-83`).

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** No attacker: only root can alter an account key file between the launcher's check and the server's read. A mismatch between ADR-0066 §2 and the code with no security impact.

**Evidence.** `account_mode.rs:194-196` `let loaded = match &entry.authorized_keys { Some(path) => AuthorizedKeys::load_account(Path::new(path)).map_err(...)?,`. Compare `main.rs:470` `let canon = match config::check_trusted_file(Path::new(path), TrustedClass::Input) {` before `load(&canon)` at `:477`. The launcher's check: `account_mode.rs:119-123` `for entry in entries { if let Some(keys) = &entry.authorized_keys { root_file(Path::new(keys))?; } }`. ADR-0066 §2: "It reads its configuration and keys as the service account, with the same checks as today. The launcher's checks do not replace them."

**How to confirm.** Unit test: `account_mode::credentials` on a group-writable key file loads it, while `load_key_file` (`main.rs:463-488`) refuses the same file. Under the launcher the case cannot arise, because `check_as_root` has already refused it.

---

# Area 4. The session layer

## R4-01. Empty `CHANNEL_DATA` before exec grows `pre_exec_stdin` without bound

**Claim.** With the session channel open and no exec, shell or subsystem yet (`Idle`), every CHANNEL_DATA is pushed as its own `Vec` onto `pre_exec_stdin`. A zero-length one takes no window credit, so the queue grows by one entry per packet with no limit and nothing drains it. agy adds that one-byte chunks multiply the memory held inside the 2 MiB window.

**Reported by.** codex, Finding 1, rated Medium. agy, area 4, finding 1, rated Medium.

**Locations.**

- `crates/quantumssh-core/src/channel.rs:1077`
- `crates/quantumssh-core/src/channel.rs:1082`
- `crates/quantumssh-core/src/channel.rs:1492`
- `crates/quantumssh-core/src/channel.rs:1454`
- `crates/quantumssh-core/src/channel.rs:193`

**Refutation attempt.**

- Looked for a bound on the queue: `pre_exec_stdin` is touched at `channel.rs:193`, `:263`, `:537`, `:549` and `:1082` only, with no length check; it drains only once a child exists (`handoff_stdin` returns at `:531-533` without one).
- Looked for a rejection of empty data: `parse_channel_data` (`:1454-1459`) bounds the string above only, and `Reader::string` (`wire.rs:192-198`) accepts length 0.
- Looked for the window stopping it: `take_inbound(in_window, 0)` returns the window unchanged (`:1492-1496`).
- Looked for a timer on the state: the channel phase runs un-timed (`server.rs:464-466`, `:514-516`).
- Looked for the re-key stopping it: the 1 GiB trigger fires after about 119 million 9-byte payloads, the peer can complete it and go on, and during the re-key window CHANNEL_DATA is still handled inline (`:297-301`).

The states that would stop it are others: `ServerClosed` discards (`:1071-1073`) and data after EOF disconnects (`:1074-1076`). Nothing defeats the claim.

**Verdict and severity.** holds, Medium. Confidence: high.

**Worst case.** An authenticated peer: any listed account in account mode; in service-account mode the key holder, who already owns the server's UID. One connection, one channel left in `Idle`, and a stream of empty CHANNEL_DATA, 36 bytes each on the wire under chacha20-poly1305. The server's heap grows 24 bytes per packet, about 3 GiB per re-key period, with no limit, until the kernel's OOM killer ends the network server that every account shares. Every connection drops, in account mode the launcher then kills every session (`runtime.rs:189-190`), and systemd restarts the unit; the peer can repeat it. The bounded variant with one-byte chunks pins on the order of 100 MiB per connection inside the 2 MiB window. Availability only, and it costs traffic in proportion to the memory pinned, so not High. It defeats the per-connection limit that threat model §2.8 and §8.3 claim as basic resource discipline: Medium.

**Evidence.** `channel.rs:1077-1082`:

```rust
let Some(in_window) = take_inbound(self.in_window, data.len()) else { return Err(session.protocol_disconnect("inbound-window-exceeded").await); };
self.in_window = in_window;
if self.state == ChannelState::Idle {
    self.pre_exec_stdin.push_back(data.to_vec());
```

`channel.rs:1492-1496` `pub(crate) fn take_inbound(in_window: u32, len: usize) -> Option<u32> { ... in_window.checked_sub(len) }`: for `len` 0 the window does not move. `channel.rs:1455` `r.string(MAX_PACKET as usize)` sets no minimum. The field's own comment, `channel.rs:191-192`, "Inbound data that arrived before `exec` was accepted (bounded by the window)", holds for bytes but not for entries.

**How to confirm.** Channel-layer test: authenticate, open a session channel, send N CHANNEL_DATA with an empty string and no request; assert `pre_exec_stdin.len() == N` while `in_window == INITIAL_WINDOW`. Black box: a raw client that loops that packet against the release binary while the server's RSS is sampled.

## R4-02. The server never starts a re-key before the channel opens or after its own `CHANNEL_CLOSE`

**Claim.** `drive` starts a re-key and arms the interval timer only in `Running`, `Idle` and `Draining`. In `BeforeOpen` (authenticated, no channel) and `ServerClosed` (the server's CLOSE sent, the client's not yet) no byte, packet or time limit of ADR-0026 applies, and the 32-bit sequence numbers can wrap under one key, which repeats a ChaCha20-Poly1305 nonce.

**Reported by.** agy, area 4, finding 2, rated Medium.

**Locations.**

- `crates/quantumssh-core/src/channel.rs:365`
- `crates/quantumssh-core/src/channel.rs:396`
- `crates/quantumssh-core/src/transport.rs:962`
- `crates/quantumssh-core/src/transport.rs:1641`
- `crates/quantumssh-core/src/cipher.rs:316`

**Refutation attempt.**

- Looked for another caller of `begin_rekey`: `channel.rs:371` is the only one.
- Looked for a hard stop on the sequence numbers: both advance with `wrapping_add(1)` (`transport.rs:962`, `:1641`) and nothing else checks them; the comment at `transport.rs:211-215` says the packet trigger makes a wrap "impossible by construction", which the state guard contradicts.
- Looked for a limit on either state: none, the phase is un-timed; in `BeforeOpen` IGNORE, GLOBAL_REQUEST and refused CHANNEL_OPENs are accepted without end (`channel.rs:717-738`, `:777-785`), and in `ServerClosed` requests are still answered (`:842`).
- Looked for a nonce that would not repeat: ChaCha's is the sequence number (`cipher.rs:316`); AES-GCM's 64-bit counter does not repeat, and the `debug_assert` at `cipher.rs:433-437` is compiled out of release builds.

The code facts stand. What could not be found is a third party that gains: the only one who can send or draw 2^32 packets is the authenticated peer, who holds both directions' keys, and no channel data flows in either state. A client-initiated re-key still works there (`channel.rs:421-423`).

**Verdict and severity.** holds, Low. Confidence: high.

**Worst case.** The authenticated peer of that connection only. It can hold a connection with no channel, or with the channel half closed, for any time and any number of packets without a server-initiated re-key, and after 2^32 packets in a direction the ChaCha20-Poly1305 nonce repeats under the same key. It already holds those keys, so the repeat exposes nothing to it; someone on the path would need the legitimate client to send 2^32 packets without re-keying. The realistic effect is on policy: a stock `ssh -N` connection with keepalives sits in `BeforeOpen` and is never re-keyed after ADR-0026's hour. The threat model does not claim re-keying; ADR-0026 and the scope's area 1 question do. Low.

**Evidence.**

- `channel.rs:365-372` `if session.rekey_due() && matches!(d.state, ChannelState::Running | ChannelState::Idle | ChannelState::Draining) { session.begin_rekey().await?; }`.
- `channel.rs:396-403` `let rekey_wake = if matches!(d.state, ChannelState::Running | ChannelState::Idle | ChannelState::Draining) { session.rekey_wake_at() } else { None };`.
- `transport.rs:962` `self.seq_rx = self.seq_rx.wrapping_add(1);` and `:1641` `self.seq_tx = self.seq_tx.wrapping_add(1);`.
- `cipher.rs:316` `let nonce = u64::from(seqnr).to_be_bytes();`.
- `drive` starts in `BeforeOpen` (`channel.rs:255`) and `send_terminal` ends in `ServerClosed` (`channel.rs:608`).

**How to confirm.** Integration test with small `RekeyThresholds` (for example `max_packets` 100, `max_interval` 1 s): authenticate, open no channel, send 1000 `SSH_MSG_IGNORE` and wait past the interval; assert the server sends no KEXINIT. Repeat after the server's CHANNEL_CLOSE while the client withholds its own.

## R4-03. A peer that keeps the read arm ready can outlast the re-key completion deadline

**Claim.** The re-key completion deadline is checked only as the fourth arm of a `biased` `select!` whose first arm is the packet read, and the timer is built anew on every loop turn. During a server-initiated re-key, CHANNEL_DATA, WINDOW_ADJUST and EOF are handled inline with no count limit. A peer that streams such frames fast enough keeps the first arm ready, so the deadline arm is never polled while it could fire.

**Reported by.** agy, area 4, finding 3, rated Medium.

**Locations.**

- `crates/quantumssh-core/src/channel.rs:409`
- `crates/quantumssh-core/src/channel.rs:456`
- `crates/quantumssh-core/src/channel.rs:297`
- `crates/quantumssh-core/src/channel.rs:351`

**Refutation attempt.**

- Looked for a deadline check outside the select: none. The loop head (`channel.rs:351-384`) tests `rekey_due()`, not the deadline, and `rekey_timeout` has one caller (`:457`).
- Looked for a cap on inline frames: `MAX_DEFERRED` guards only the deferred branch (`:303`); the inline branch (`:297-301`) has none, and WINDOW_ADJUST with 0, repeated EOF and empty DATA are all accepted without effect on any limit.
- Looked for tokio firing the timer anyway: in the pinned tokio 1.51.6 (`Cargo.lock:750-751`) a `biased` select polls arms in order and stops at the first ready one, and its own documentation warns about a constantly ready earlier arm (`src/macros/select.rs:75-81`); when the task's budget runs out the read arm returns pending, but `Sleep` checks the budget first, `let coop = ready!(crate::task::coop::poll_proceed(cx));` (`src/time/sleep.rs:430`), so it returns pending too even past the deadline. So the deadline fires only at a poll where the socket is empty and budget remains. (tokio's source is outside the tree.)

The mechanism holds. What reading cannot settle is whether a peer sustains it: it must deliver frames at least as fast as the server reads them, which depends on the link.

**Verdict and severity.** holds, Low. Confidence: medium.

**Worst case.** The authenticated peer of that connection, on a link fast enough to keep the server's socket readable at every poll (a local network, the same datacentre). It leaves a server-initiated re-key unanswered past ADR-0026's completion deadline and stays connected under the old keys; no further trigger is evaluated while the re-key is pending, so the sequence-number wrap of R4-02 becomes reachable from `Idle` and `Running` too. It gains nothing it could not get by completing the re-key, and no other party gains. Low.

**Evidence.**

- `channel.rs:409-412` `tokio::select! { biased; pkt = session.read_packet() => { let payload = pkt?;`.
- `channel.rs:455-458` `// A started re-key must finish within the deadline (ADR-0026). () = sleep_until_opt(rekey_deadline), if rekey_deadline.is_some() => { return Err(session.rekey_timeout().await); }`.
- `channel.rs:297-301` `if matches!(payload.first().copied(), Some(SSH_MSG_CHANNEL_DATA | SSH_MSG_CHANNEL_WINDOW_ADJUST | SSH_MSG_CHANNEL_EOF)) { self.handle_inbound(session, &payload).await }`.
- `transport.rs:1151-1154`: in `SentKexInit` any message but KEXINIT returns `RekeyStep::PassToChannel`.

By contrast the interval trigger is tested at the loop head on every turn (`channel.rs:365`), so it cannot be starved.

**How to confirm.** Integration test with a short `completion_deadline` (200 ms) and a small byte threshold: reach `Idle`, cross the threshold so the server sends KEXINIT, then write WINDOW_ADJUST frames with 0 in a tight loop for 2 s over loopback or an in-memory duplex without answering. Confirmed if the connection survives until the flood stops; refuted if it ends with `rekey-timeout` at the deadline.

## R4-04. `spawn_remote` disarms the end guard before descriptor registration that can fail

**Claim.** In account mode, once the launcher answers `started`, `spawn_remote` records the session in the scope and disarms `EndGuard`, then runs calls that can fail (`ioctl_fionbio`, `AsyncFd::with_interest`, the pipe conversions). If one fails it returns an error without sending `end`: the session keeps running until the connection closes, while the channel reports a failed start.

**Reported by.** agy, area 4, finding 4, rated Low.

**Locations.**

- `crates/quantumssh-core/src/exec.rs:1009`
- `crates/quantumssh-core/src/exec.rs:1019`
- `crates/quantumssh-core/src/exec.rs:1038`
- `crates/quantumssh-core/src/exec.rs:304`
- `crates/quantumssh-core/src/channel.rs:1044`

**Refutation attempt.**

- Looked for an `end` on the error returns: the `?` at `exec.rs:1019`, `:1025`, `:1038`, `:1039` and `:1040` return directly; only the wrong-descriptor-count arm sends one (`:1050`).
- Looked for the guard still armed: `guard.disarm()` is at `:1010`, before all of them.
- Looked for another path that ends it: the reap task that would do so is spawned only at `:1055`, after the fallible calls; what remains is `ChildScope::drop` (`exec.rs:304-311`), which runs when the connection is torn down. So the session is ended, but late.
- Looked for a trigger a peer controls: these calls fail on descriptor or epoll registration faults (memory, the per-user watch limit); the descriptors are the launcher's own pipes or PTY master, and one connection adds a handful of registrations, so no way was found for a peer to make them fail on purpose.

**Verdict and severity.** holds, Low. Confidence: high.

**Worst case.** No attacker-controlled trigger found. If a registration fault occurs in account mode, the session the launcher already started runs on as the account with its stdio closed, until the connection ends; an authenticated peer can prolong that by withholding its CHANNEL_CLOSE. The client gets exit-status 127, and `exec.finished` records `exit_status` 127 for a command that did run, so that audit record is wrong on this path (threat model §2.7). Bounded by `ChildScope::drop` at connection close and by the launcher's session limit. Low.

**Evidence.**

- `exec.rs:1008-1010` `// The scope's guard ends it from here on. lock(&scope.remote).push(id); guard.disarm();`.
- `exec.rs:1019` `rustix::io::ioctl_fionbio(&master, true)?;`, `:1022-1025` `let master = Arc::new(AsyncFd::with_interest(master, Interest::READABLE | Interest::WRITABLE)?);`, `:1038-1040` `let stdin = tokio::net::unix::pipe::Sender::from_owned_fd(stdin)?; let stdout = ...from_owned_fd(stdout)?; let stderr = ...from_owned_fd(stderr)?;`.
- The arm that does clean up, `:1049-1052` `_ => { client.end(id); return Err(io::Error::other("unexpected descriptors")); }`.
- The late end: `exec.rs:307-310` `if let Some(launcher) = &self.launcher { for &session in lock(&self.remote).iter() { launcher.end(session); } }`.
- The channel's answer: `channel.rs:1044-1049` `self.exit_status = Some(EXIT_SPAWN_FAILED); ... self.state = ChannelState::Draining;`.

**How to confirm.** Unit test with a fake launcher that answers `started` with three descriptors of which the first is not a pipe (a `/dev/null` descriptor), so `pipe::Sender::from_owned_fd` fails: assert `spawn_remote` returns an error and no `end` record is sent until the `ChildScope` is dropped.

## R4-05. After the server's `CHANNEL_CLOSE` the PTY master stays open and channel requests are still answered

**Claim.** When a PTY session's leader exits normally, the pump drops its handle to the master but the driver's `ChildIo` keeps the other until the client's CHANNEL_CLOSE, so the master closes later than ADR-0038 §7 says. In `ServerClosed` the driver also still applies `window-change`, answers channel requests and can send WINDOW_ADJUST, where ADR-0023 says such messages are discarded.

**Reported by.** agy, area 4, finding 5, rated Informational.

**Locations.**

- `crates/quantumssh-core/src/exec.rs:170`
- `crates/quantumssh-core/src/exec.rs:202`
- `crates/quantumssh-core/src/channel.rs:978`
- `crates/quantumssh-core/src/channel.rs:842`
- `crates/quantumssh-core/src/channel.rs:359`
- `crates/quantumssh-core/src/channel.rs:1071`

**Refutation attempt.**

- Looked for the driver releasing the master on a normal exit: `master` is set to `None` only in `discard_output` (`exec.rs:202-207`), which has one caller, the early client close (`channel.rs:1164-1167`); `d.child` is never cleared, so the handle lives until `Driver` drops, which needs the client's CLOSE or the connection's end (`channel.rs:379-382`).
- Looked for a state guard on the request paths: only CHANNEL_DATA returns early in `ServerClosed` (`channel.rs:1071-1073`); `on_channel_request` has none (`:824-843`), `on_window_change` resizes whenever a PTY child exists (`:978`), and `replenish_window` runs on every turn outside a re-key (`:357-359`).

The facts stand. Looked for an effect beyond the peer's own account: none; the processes left on the slave, the signal they get and the one descriptor held all belong to the session's account and connection, and nothing grows.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** An authenticated peer that withholds its CHANNEL_CLOSE after its PTY session's leader exits keeps the master open, so its own leftover processes on the slave get no hang-up, can still be sent SIGWINCH, and the server sends CHANNEL_SUCCESS, CHANNEL_FAILURE or WINDOW_ADJUST after its own CLOSE, against RFC 4254 §5.3. Everything touched is the peer's own; one descriptor per connection. A mismatch between ADR-0038 §7 and ADR-0023 and the code with no security impact.

**Evidence.**

- `exec.rs:167-170` "Once both copies are gone the master is closed, which hangs up the session (ADR-0038 §7)." `master: Option<Arc<AsyncFd<OwnedFd>>>,`.
- `exec.rs:749-755`: on the leader's exit the pump drains and returns, dropping only its own clone.
- `exec.rs:202-207` `pub(crate) fn discard_output(&mut self) { ... self.master = None; }`, called only from `channel.rs:1166`.
- `channel.rs:978` `(None, Some(child)) if self.on_pty => child.resize(size).is_ok(),`.
- `channel.rs:842` `_ => self.reply(session, want_reply, false).await,`.
- `channel.rs:1071-1073` `if self.state == ChannelState::ServerClosed { return Ok(()); }` exists only in `on_channel_data`.
- ADR-0038 §7: the server "then closes the master ... Then come `exit-status` or `exit-signal`, `EOF` and `CLOSE`".

**How to confirm.** Integration test on a PTY: run `sh -c 'sleep 60 & exit 0'`, read the server's CHANNEL_CLOSE, withhold the client's, then send `window-change` with `want_reply` true. Confirmed if CHANNEL_SUCCESS comes back and the `sleep` gets no SIGHUP while the connection stays open.

## R4-06. The test `expand_path_handles_tilde_forms` is said to fail on `~//x`

**Claim.** The inline test asserts `server.expand(b"~//x") == cwd.join("x")`. `expand` returns the working directory followed by `//x`, and the tool says `PathBuf` equality on Unix is byte-wise, so the two differ and the assertion would fail. It calls this a test defect, not a defect in shipped code.

**Reported by.** opencode, Finding 1, rated Informational.

**Locations.**

- `crates/quantumssh-core/src/sftp.rs:1475`
- `crates/quantumssh-core/src/sftp.rs:581`

**Refutation attempt.** Checked the premise against the standard library of the pinned toolchain (`rust-toolchain.toml`: channel 1.100.1, with rust-src). `Path` equality compares components, not bytes, and repeated separators produce no component, so `<cwd>//x` equals `<cwd>/x`. `cwd` comes from `fs::canonicalize` (`sftp.rs:1076`), so it is absolute and both sides have the same root and components. The tree itself relies on this rule elsewhere: `account.rs:82-83` compares `as_os_str()` "Byte for byte: `Path` equality skips `.` components". This defeats the claim.

**Verdict and severity.** does_not_hold, no severity. Confidence: high.

**Worst case.** None: the claim does not hold.

**Evidence.** The assertion, `sftp.rs:1475` `assert_eq!(server.expand(b"~//x").unwrap(), cwd.join("x"));`, and what `expand` builds, `sftp.rs:585-588`:

```rust
let mut joined = self.cwd.as_os_str().as_bytes().to_vec();
joined.push(b'/');
joined.extend_from_slice(rest);
return Ok(PathBuf::from(OsString::from_vec(joined)));
```

The lines that make the claim false, std 1.100.1 `library/std/src/path.rs:3758-3762` `impl PartialEq for Path { #[inline] fn eq(&self, other: &Path) -> bool { self.components() == other.components() } }` and `path.rs:3216-3217` "Repeated separators are ignored, so `a/b` and `a//b` both have `a` and `b` as components." `PathBuf` compares through the same components. The assertion therefore passes. (The std lines are outside the tree.)

**How to confirm.** `cargo test -p quantumssh-core --lib sftp::tests::expand_path_handles_tilde_forms` passes. Or one line: `assert_eq!(PathBuf::from("/a//x"), PathBuf::from("/a").join("x"));`.

---

# Area 5. The rest of the server

## R5-01. StrictModes never checks who owns an ancestor directory

**Claim.** `check_trusted_file` and `keygen::check_directory` test each ancestor directory only for group/world-write bits, never for its owner. A trusted file (config.toml, authorized_keys, trusted_user_ca_keys, the host key) or a keygen target under a 0755 directory owned by a third unprivileged user passes StrictModes, although that owner can rename or replace the entries below it. Because the file is read by path after the stat check, that owner can substitute it.

**Reported by.** agy, item 1, rated Medium.

**Locations.**

- `crates/quantumssh/src/config.rs:352`
- `crates/quantumssh/src/config.rs:381`
- `crates/quantumssh/src/keygen.rs:115`
- `crates/quantumssh/src/main.rs:414`
- `crates/quantumssh/src/main.rs:426`
- `crates/quantumssh/src/main.rs:470`

**Refutation attempt.**

1. An owner test on ancestors in this path: none. `ancestor_violation` takes only the mode (`config.rs:352-359`) and is the only predicate the walk applies (`config.rs:381-390`, `keygen.rs:115-123`). The test `ancestor_writability_is_the_only_ancestor_predicate` (`config.rs:794`) pins that.
2. A second check elsewhere: account mode's `check_root_file` does refuse a non-root ancestor (`crates/quantumssh-core/src/account.rs:104-112`), but `check_as_root` applies it to the config, the CA file, the account key files, passwd, group and the executable (`crates/quantumssh/src/account_mode.rs:115-129`), not to the host key, and service-account mode never calls it.
3. A descriptor-based read that would close the stat-to-open window: none. The reads are by path (`main.rs:416` into `config.rs:307`, `main.rs:436`, `main.rs:477` into `crates/quantumssh-core/src/auth.rs:403`).
4. A substitution without a race is blocked: the file itself must be owned by root or the process UID (`config.rs:336`) and the key-file parser refuses any malformed line. So the practical route is the race.

None of this defeats the claim.

**Verdict and severity.** holds, Medium. Confidence: medium.

**Worst case.** The attacker is a local account that owns a directory above a trusted file in service-account mode. That layout is outside `docs/deployment.md` §3, and it is the one OpenSSH's `safe_path` refuses with "bad ownership or modes for directory". By swapping the directory entry between the stat (`config.rs:374`) and the open at a server start, the account gets its own authorized_keys or config.toml loaded. That is a login as the service account, which runs every session and can read the host key. The account cannot force the restart; `Restart=on-failure` (`contrib/systemd/quantumssh.service:24`) retries a start that the swap made fail. In account mode only the host key is exposed to this, which lets the directory owner make the server present a key of their choosing. The documented root-owned `/etc/quantumssh` layout is not affected.

**Evidence.**

- `crates/quantumssh/src/config.rs:352-353`: `pub fn ancestor_violation(mode: u32) -> Option<String> { (mode & WRITE_OTHERS != 0).then(|| {`. No uid parameter.
- `crates/quantumssh/src/config.rs:381-383`: `for dir in canon.ancestors().skip(1) { let st = stat_or_unavailable(dir)?; if let Some(violation) = ancestor_violation(mode_of(&st)) {`. `st.st_uid` is never read for a directory.
- `crates/quantumssh/src/keygen.rs:119-121` runs the same predicate for keygen.
- Contrast, `crates/quantumssh-core/src/account.rs:104-106`: `for dir in path.ancestors().skip(1) { let st = stat(dir)?; if st.st_uid != 0 {`.

The documents claim more than the code does. `docs/rfcs/0010-configuration-file.md:142-143` says "Each is the **full** OpenSSH-`StrictModes` predicate set, not a mode-bits-only subset", and lines 168-169 name `secure_filename` / `safe_path`. `config.rs:367-368` says "matching OpenSSH `secure_filename()`". OpenSSH checks the owner of every ancestor (external knowledge, not in this tree).

Severity: Medium because the check that RFC-0010 ties to threat model §4.4 ("exclude unauthorised writers") is weakened without a crossing on its own. Low is defensible if the maintainer reads §4.2 and §4.4 as leaving file-permission correctness wholly to the operator, since the threat model itself never names StrictModes.

**How to confirm.** In a disposable Linux container as root:

1. `install -d -o 1000 -m 0755 /srv/u /srv/u/q`.
2. Put a root-owned 0644 authorized_keys with one valid ssh-ed25519 line in `/srv/u/q`.
3. Start `quantumssh --host-key <valid key> --authorized-keys /srv/u/q/authorized_keys`. It starts with no `server.config_error` of class `insecure_permissions`.
4. For the race: as uid 1000, loop `renameat2(RENAME_EXCHANGE)` between `/srv/u/q` and a sibling directory that holds a uid-1000-owned authorized_keys, while restarting the server. A start that authenticates the uid-1000 key confirms it.

A fix is confirmed by a root-only test where a third-party-owned 0755 ancestor yields `insecure_permissions`.

## R5-02. Token bucket over-credits when 1000/accept_rate is not a whole number of milliseconds

**Claim.** `Bucket::refill` credits `elapsed_ms * rate / 1000` tokens, then advances `refilled_at` by `added * 1000 / rate` milliseconds, rounded down. When the advance rounds below the time the tokens represent, the same elapsed time is credited again. With accept_rate = 1001 the advance for one token is 0 ms, so the per-source rate limit stops refusing. For rates of 501 to 999 the sustained rate becomes 1000 per second.

**Reported by.** codex, item 1, rated Low. agy, item 3, rated Low.

**Locations.**

- `crates/quantumssh-core/src/admission.rs:102`
- `crates/quantumssh-core/src/admission.rs:114`
- `crates/quantumssh/src/config.rs:217`
- `crates/quantumssh/src/config.rs:280`

**Refutation attempt.**

1. A bound that keeps accept_rate at or below 1000, or to divisors of 1000: none. The field is `Option<u32>` (`config.rs:217`) and `parse` rejects only 0 and values above 2^63-1 (`config.rs:286-300`). `docs/rfcs/0016-config-schema-v1.md:103` documents "1 to 2³² − 1", and the unit test at `admission.rs:404-419` runs with `u32::MAX`.
2. A clamp that sets `refilled_at` to `now`: it exists only when the bucket is full (`admission.rs:108-110`), so it does not cover a partly full bucket with burst above 1.
3. A second rate check in the accept loop: none. `server.rs:263` calls `try_admit` once.
4. The arithmetic was worked by hand. Rate 1001, burst 10, bucket empty, 1 ms elapsed: added = 1001/1000 = 1, advance = 1000/1001 = 0, so every later call sees 1 ms elapsed again and gets a token. Rate 600: a token is credited once 2 ms have elapsed but the clock advances 1 ms, so the steady state is one token per millisecond.

The default rate of 1 is exact (advance 1000 ms). The claim stands.

**Verdict and severity.** holds, Low. Confidence: high.

**Worst case.** The attacker is an unauthenticated peer against a server whose operator set `limits.accept_rate` to a value that does not divide 1000. The effect is a few percent from about 101, up to 2x for 501 to 999, and no limit at all above 1000 unless the rate is a multiple of 1000. The peer opens and closes connections faster than the configured per-source rate. The gain is small: at those settings the operator already allows hundreds of connections per second per source, and the concurrent caps still hold (`max_per_source`, `max_half_open`, `max_connections`, `admission.rs:206-216`) with the handshake budget. Those are the other controls threat model §5.1.3 names. The default configuration is not affected.

**Evidence.**

- `crates/quantumssh-core/src/admission.rs:100-102`: `let elapsed_ms = u64::try_from(now.duration_since(self.refilled_at).as_millis()).unwrap_or(u64::MAX); let added = elapsed_ms.saturating_mul(u64::from(limits.accept_rate)) / 1000;`
- `crates/quantumssh-core/src/admission.rs:111-116`: `} else { ... self.refilled_at += std::time::Duration::from_millis( added.saturating_mul(1000) / u64::from(limits.accept_rate), ); }`. The integer division drops the fraction of a millisecond each token represents, and drops all of it when rate > 1000 and added = 1.
- `crates/quantumssh-core/src/admission.rs:120-126`: `try_take` refills, then takes one token, so each call in the affected state succeeds.
- `crates/quantumssh/src/config.rs:217`: `pub accept_rate: Option<u32>,`. No upper bound below `u32::MAX` reaches `Limits`.

**How to confirm.** Add a unit test in `admission.rs`:

1. Limits: accept_rate = 1001, accept_burst = 10, the three caps at 1000.
2. Take 10 guards at `now` and keep them.
3. At `now + Duration::from_millis(1)` call `try_admit` 100 times, keeping the guards.

At v0.4.0 all 100 succeed; a correct bucket admits one. A second case: accept_rate = 600, one call per millisecond for 1 s after draining the burst, admits about 1000, not 600.

## R5-03. StrictModes checks only the resolved path, not the directory that holds a symlink on the given path

**Claim.** `check_trusted_file` and `keygen::run` canonicalise first and apply every predicate to the resolved path and its ancestors. A symlink on the path the operator configured may sit in a group/world-writable or third-party-owned directory and still pass. Whoever can write that directory can retarget the link before a start or before key generation.

**Reported by.** agy, item 2, rated Low.

**Locations.**

- `crates/quantumssh/src/config.rs:370`
- `crates/quantumssh/src/config.rs:381`
- `crates/quantumssh/src/keygen.rs:57`

**Refutation attempt.**

1. A check of the pre-resolution components, or a refusal of non-canonical paths: none in `check_trusted_file` (`config.rs:369-392`). After line 370 only `canon` is used. Account mode has that refusal for its own files (`crates/quantumssh-core/src/account.rs:83-89`, "not a canonical path"), but the host key in account mode and every file in service-account mode go through `check_trusted_file` alone.
2. keygen: the parent is canonicalised (`keygen.rs:57`) and `O_NOFOLLOW` applies to the already resolved directory (`keygen.rs:59-62`), so it does not look at the link's directory either.
3. What does bound the claim: the redirected target must pass every predicate (owner root or the process UID, `config.rs:336`; no group/world-writable ancestor), and the read uses the canonical path the check returned (`main.rs:416`, `436`, `477`), so a retarget after the check does not redirect the read.

The claim stands, with a narrow impact.

**Verdict and severity.** holds, Low. Confidence: medium.

**Worst case.** The attacker is a local account with write access to a directory that holds a symlink on a path the operator configured. At the next start it chooses which file is loaded, but only among files owned by root or the service account under directories nobody else can write. Realistically that means another valid key file where one exists, or a start that fails on a file that does not parse. It cannot get a file of its own loaded. For keygen, combined with R5-01, root's new key can land in a directory the attacker owns, still mode 0600 and unreadable to them; the printed canonical path shows where it went.

**Evidence.**

- `crates/quantumssh/src/config.rs:370-374`: `let canon = std::fs::canonicalize(path)...; let process_uid = ...; let st = stat_or_unavailable(&canon)?;`, then `config.rs:381` `for dir in canon.ancestors().skip(1) {`. Nothing stats a component of `path`.
- `crates/quantumssh/src/keygen.rs:57-58`: `let parent = std::fs::canonicalize(&parent)`, then `check_directory(&dir, &parent)` at line 65 walks `canonical.ancestors()` (line 118).
- This is the decided design: `docs/adr/0029-phase-2-config-file-v1-schema-parser-strictmodes.md:87-92`, "Each trusted path is **canonicalised first** ... OpenSSH's `secure_filename()` likewise operates on the resolved path".
- It contradicts the wider wording of `docs/rfcs/0010-configuration-file.md:108-110`: "must sit in a path no one else can write. A config — or a path to it — an attacker can edit is a config that authenticates the attacker".

Severity: Low because the predicates on the resolved target bound the impact. Informational is defensible, since ADR-0029 chose this behaviour.

**How to confirm.**

1. `mkdir -m 0777 /tmp/shared; ln -s /etc/quantumssh/authorized_keys /tmp/shared/ak`.
2. Start with `--authorized-keys /tmp/shared/ak`. It starts with no `insecure_permissions`.
3. As another user, retarget `ak` to a second root-owned, valid key file and restart. `server.started` follows, and a key from the second file authenticates.

## R5-04. Very large `server.drain_timeout`: a 2-second panic window at shutdown, and `EXTEND_TIMEOUT_USEC` past 64 bits

**Claim.** `server.drain_timeout` is accepted up to 2^63-1 seconds, and `drain_deadline` clamps a deadline that overflows `Instant`. Two later computations do not. `deadline + ABORT_GRACE` (`server.rs:314`) is an unchecked add that panics when the deadline is within 2 s of `Instant`'s limit. `notify::stopping` prints a u128 microsecond count that exceeds systemd's 64-bit `EXTEND_TIMEOUT_USEC=` for a drain of about 1.8e13 seconds or more.

**Reported by.** agy, item 5, rated Informational.

**Locations.**

- `crates/quantumssh-core/src/server.rs:314`
- `crates/quantumssh/src/notify.rs:30`
- `crates/quantumssh/src/main.rs:732`
- `crates/quantumssh/src/config.rs:270`

**Refutation attempt.**

1. A clamp between the config and the two sites: `drain_deadline` uses `checked_add` and falls back to `FAR_FUTURE` (`main.rs:731-733`). That covers the first add only; `server.rs:314` then adds 2 s with `+`. A drain for which `now + drain` fits but `now + drain + 2 s` does not passes the clamp and panics. Hitting it needs drain_timeout within 2 s of (`i64::MAX` minus the monotonic clock at the signal), so it is not reachable on purpose.
2. A bound on the micros value: `drain.saturating_add(STOP_MARGIN).as_micros()` (`notify.rs:30`) is u128 and is formatted whole. Nothing reduces it to u64.
3. A caller other than the operator's configuration: none. `drain_timeout` comes only from the file (`main.rs:301-305`).

The claim stands; no peer or user reaches it.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** No attacker: the value comes only from the operator's configuration file. An operator who sets a drain of hundreds of thousands of years or more gets a stop timeout that systemd does not extend, so sessions are killed at `TimeoutStopSec=` although a drain was configured. In the 2-second window the accept loop panics during shutdown, when the server was stopping anyway.

**Evidence.**

- `crates/quantumssh-core/src/server.rs:314`: `abort_at = Some(deadline + ABORT_GRACE);`, with `const ABORT_GRACE: Duration = Duration::from_secs(2);` at `server.rs:51`.
- `crates/quantumssh/src/main.rs:731-733`: `fn drain_deadline(now: Instant, drain: Duration) -> Instant { now.checked_add(drain).unwrap_or_else(|| now + FAR_FUTURE) }`. Only this add is checked.
- `crates/quantumssh/src/notify.rs:29-32`: `let extend = drain.saturating_add(STOP_MARGIN).as_micros(); format!("STOPPING=1\nEXTEND_TIMEOUT_USEC={extend}")`. For 2^63-1 seconds this is about 9.2e24, above `u64::MAX` (1.8e19).
- `docs/rfcs/0016-config-schema-v1.md:96` accepts "integer seconds, 1 to 2⁶³ − 1".

That systemd ignores a value it cannot parse as 64-bit is external behaviour, not checked here.

**How to confirm.** Unit tests:

1. `notify::stopping(Duration::from_secs(i64::MAX.unsigned_abs()))` returns a number that does not parse as u64.
2. Find by bisection the largest `d` for which `Instant::now().checked_add(d)` is `Some`; then `drain_deadline(now, d) + Duration::from_secs(2)` panics.

Under systemd: set `drain_timeout = 9223372036854775807`, stop the unit with a session open, and read the journal for the rejected `EXTEND_TIMEOUT_USEC`.

## R5-05. keygen prints the private key's observed mode but does not refuse a mode wider than 0600

**Claim.** `write_pair` creates the private file with 0600, calls `fchmod(0600)`, generates and writes the key, and only then calls `fstat`, whose mode it prints without checking. On a filesystem that accepts `openat`/`fchmod` but does not apply the mode (vfat, drvfs without metadata, cifs without Unix extensions), the key is written group/world-readable and keygen exits 0.

**Reported by.** agy, item 4, rated Low.

**Locations.**

- `crates/quantumssh/src/keygen.rs:149`
- `crates/quantumssh/src/keygen.rs:155`
- `crates/quantumssh/src/keygen.rs:166`
- `crates/quantumssh/src/keygen.rs:174`

**Refutation attempt.**

1. A check of the observed mode: none. `observed` (`keygen.rs:166-173`) only maps the `fstat` result into the report string (`keygen.rs:176-181`). A failed `fchmod` is handled (`keygen.rs:149-152`); a silently ignored one is not detectable there.
2. A directory check that would stop such a filesystem first: `check_directory` (`keygen.rs:106-126`) refuses only group/world-writable directories, so a mount that reports 0755 directories passes.
3. A later control: the server refuses to load a group/world-readable host key (`config.rs:341-346`, `TrustedClass::Secret`), so the key is not served from that location. The disclosure on disk has already happened by then.
4. The decisions make the behaviour deliberate. `docs/adr/0058-quantumssh-keygen-subcommand.md:113-114`: "`fstat` both files and print the two paths with their observed modes". `docs/rfcs/0018-host-key-generation.md:171-172`: "the modes printed on success are the ones `fstat` reports, not the requested ones".

The code fact holds. The reach depends on a filesystem that cannot enforce modes, which threat model §4.3 already places on the operator.

**Verdict and severity.** residual, Low. Confidence: medium.

**Worst case.** The attacker is a local account on a host where the operator ran `quantumssh keygen` onto a mount that ignores modes and did not act on the printed mode. The account reads the host private key and, with a network position, can impersonate the server to clients. The bound: the server refuses to start with that key where it lies (threat model §5.5.3, `config.rs:341-346`), keygen prints the real mode, and §4.3 names the limit: "Trusted on the disk side. That file permissions are correct and the operator did not store the key in a location the filesystem cannot protect."

**Evidence.**

- `crates/quantumssh/src/keygen.rs:155-159`: `let key = generate()...; write_synced(&mut private_file, private, key.private_pem.as_bytes())?;` runs before `keygen.rs:174` `let private_observed = observed(&private_file, private)?;`.
- `crates/quantumssh/src/keygen.rs:176-177`: `Ok(format!("wrote {} (private, {private_observed:04o})\n...`. The value is only formatted.
- The accepted limit: `docs/threat-model.md` §4.3 (lines 643-645).
- `docs/rfcs/0018-host-key-generation.md:158-159` says "the private file is never readable by anyone else, from the moment it exists". On such a filesystem that sentence does not hold, and keygen does not say so beyond the printed mode.

Hardening: `fstat` after the `fchmod` and before `generate()`, and fail if any group/other bit is set.

**How to confirm.** As root on Linux:

1. `truncate -s 16M /tmp/v.img; mkfs.vfat /tmp/v.img; mount -o loop,umask=022 /tmp/v.img /mnt`.
2. `quantumssh keygen /mnt/hostkey; echo $?`.

Expected at v0.4.0, if vfat ignores the mode as described: `wrote /mnt/hostkey (private, 0755)` and exit status 0. That vfat or drvfs accept `fchmod` without applying it is the part reading cannot confirm.

---

# Area 6. Release integrity

## R6-01. `check-binary.sh` passes when `readelf` or `otool` fails

**Claim.** The static-link check swallows a failure of the inspection tool. `readelf -d ... | grep ... || true` and `otool -L ... | grep -v ... || true` turn a missing or failing tool, or a file that is not ELF or Mach-O, into an empty result. `if readelf -l ... | grep -qw INTERP` treats a failed readelf as "no INTERP". The check then passes instead of failing closed.

**Reported by.** agy, item 1, rated Low.

**Locations.**

- `scripts/release/check-binary.sh:27`
- `scripts/release/check-binary.sh:29`
- `scripts/release/check-binary.sh:38`
- `.github/workflows/release.yml:151`

**Refutation attempt.**

1. A guard that the tools exist or that the file is an object: none. The only precondition is `[ -f "$bin" ]` (`check-binary.sh:23`), and `release.yml:128-152` adds none.
2. Whether `set -euo pipefail` (`check-binary.sh:14`) catches it: no. `|| true` covers the whole pipeline, and a pipeline in an `if` condition is exempt from `-e`.
3. Whether the run step catches a non-static binary: no. The Linux binary runs in Alpine (`check-binary.sh:33-35`), which has the musl loader, so a dynamically linked musl binary runs there. On macOS the file is executed directly (line 40).
4. What defeats the adversarial reach: the check runs in the same `build` job as the build (`release.yml:116-152`). Whoever controls that job needs no bypass, and the maintainer's rebuild compares the Linux bytes (`scripts/verify-release.sh:197-205`).

The fail-open on a tool failure stands; the attacker path does not add to it.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** No attacker gains from this alone: a compromised build job controls the check that runs in it. The realistic case is a fault. A runner image without a working readelf or otool, together with a build that regressed to dynamic linking, would ship without the tripwire firing, against the script's own header ("It fails closed", `check-binary.sh:2-4`).

**Evidence.**

- `scripts/release/check-binary.sh:27-28`: `needed="$(readelf -d "$bin" | grep -F '(NEEDED)' || true)"` then `[ -z "$needed" ] || fail ...`. A readelf that exits 127 or 1 gives an empty `needed`.
- `scripts/release/check-binary.sh:29-31`: `if readelf -l "$bin" | grep -qw INTERP; then fail ...; fi`. Any non-zero pipeline status skips `fail`.
- `scripts/release/check-binary.sh:38-39`: `outside="$(otool -L "$bin" | tail -n +2 | awk '{print $1}' | grep -v '^/usr/lib/' || true)"`.

A related point the tool did not raise: under `pipefail`, if `grep -q` exits on its match and readelf then dies of SIGPIPE, the pipeline at line 29 is non-zero and a binary that has PT_INTERP passes. It depends on timing and on output larger than one stdio buffer; it was not tested.

**How to confirm.**

1. `mkdir /tmp/p && ln -s "$(command -v bash)" "$(command -v grep)" "$(command -v docker)" "$(command -v dirname)" "$(command -v basename)" /tmp/p/` (no readelf).
2. `PATH=/tmp/p bash scripts/release/check-binary.sh <a dynamically linked musl quantumssh> x86_64-unknown-linux-musl`.

It prints the version and exits 0. A fix is confirmed when the same command fails with STATIC CHECK FAIL.

## R6-02. The gate-digest comparisons check the set of digests, not which gate recorded which target

**Claim.** `verify-release.sh` step 5 counts four files named gate-digests.txt at any depth and compares the sorted, deduplicated union of their lines with the three tarball lines of SHA256SUMS. It does not check the four artifact names, one line per record, or that each gate recorded the target it is meant to test. The `attest` job checks depth and one line per record, but not the gate-to-target mapping either.

**Reported by.** agy, item 3, rated Low.

**Locations.**

- `scripts/verify-release.sh:184`
- `scripts/verify-release.sh:185`
- `.github/workflows/release.yml:430`
- `.github/workflows/release.yml:437`

**Refutation attempt.**

1. A per-gate binding: none in either place. `verify-release.sh:184-187` uses `find ... | wc -l` and `sort -u`. `release.yml:430-439` checks that each record is one line found in built.txt and that the union equals built.txt.
2. Whether an honest run can produce the mismatches the finding describes: no. Each gate downloads one named artifact (`release.yml:251`, `261`, `285`, `363`) and writes one line with `sha256sum ... > ../gate-digests.txt` (`release.yml:323`, `373`; `.github/workflows/interop.yml:149`). An empty or wrong record would have failed `attest` at `release.yml:433`, and `verify-release.sh` accepts only a run whose conclusion is success (lines 177-181).
3. Whether a dishonest run is constrained by a stricter check: no. A run that can write the records can write them to match any stricter check.

The description is accurate; the header's promise ("The four gate records ... name exactly those tarball digests", `verify-release.sh:15-16`) is met in the honest case. It is hardening.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** No attacker reaches more through this than without it. With an honest workflow the mapping is fixed by the workflow file. With a compromised run the records are the attacker's, and the Linux tarballs are still caught by the rebuild in step 6 (`verify-release.sh:197-205`).

**Evidence.**

- `scripts/verify-release.sh:184-185`: `[ "$(find "$records" -type f -name gate-digests.txt | wc -l)" -eq 4 ] || fail ...` then `find ... -print0 | xargs -0 cat | LC_ALL=C sort -u > "$keys/gate-lines"`.
- `scripts/verify-release.sh:186-187`: `grep '\.tar\.gz$' "$dir/SHA256SUMS" | LC_ALL=C sort -u > "$keys/sum-lines"` then `cmp -s "$keys/gate-lines" "$keys/sum-lines"`.
- `.github/workflows/release.yml:433`: `if [ "$(wc -l < "$record")" -ne 1 ] || ! grep -qxFf "$record" built.txt; then`, and line 437: `cat "${records[@]}" | LC_ALL=C sort -u > gated.txt`.

Neither names `gate-digests-systemd` or ties it to the x86_64 line.

**How to confirm.** Build a directory with three one-line gate-digests.txt files that cover the three tarball lines and a fourth, empty one. Run `verify-release.sh` lines 184-190 against it with a matching SHA256SUMS: it prints the `ok` line. A stricter check would require the four expected directory names and, per name, the expected target's line.

## R6-03. precheck runs `pinned-signature-check.sh` from the tag's tree

**Claim.** The `precheck` job takes the key and the pin set from `origin/main` but runs `scripts/release/pinned-signature-check.sh` from the checked-out tag. A tag on a commit whose copy of the script is weaker than main's would be checked by that copy.

**Reported by.** opencode, Finding 1, rated Informational.

**Locations.**

- `.github/workflows/release.yml:62`
- `.github/workflows/release.yml:59`
- `.github/workflows/release.yml:25`

**Refutation attempt.**

1. Whether the script comes from main after all: no. The checkout has no `ref:` (`release.yml:33-37`), so the working tree is the tag's commit, and line 62 runs the relative path.
2. Whether this departs from the decision: not as worded. `docs/adr/0053-release-workflow.md:59` requires the check to pass "against the `keys/security.asc` read from `origin/main`, never from the tag's own tree". It names the key, and the workflow comment adds the pin set (`release.yml:55-56`). Neither names the script.
3. Whether main's script would add a guarantee: no. The whole job is defined by the tag's own copy of the workflow (`release.yml:25-26`: "A tripwire, not the guarantee: the tag's own copy of this workflow runs"). A commit old or altered enough to carry a weaker script carries its own release.yml too.
4. The guarantee: `scripts/verify-release.sh:101-111` runs the maintainer's checkout of the script with the pin set of origin/main, before signing and again with `--publish`.

The observation is true; it adds nothing to the limit the workflow already states.

**Verdict and severity.** holds, Informational. Confidence: high.

**Worst case.** The attacker holds a write credential that gets past the tag ruleset and tags an ancestor of main whose script is weaker. The precheck then passes and the workflow builds a draft. The same attacker gets the same result from that commit's own, older release.yml, and the draft is not signed unless `verify-release.sh` passes on the maintainer's machine. No gain over the documented tripwire.

**Evidence.**

- `.github/workflows/release.yml:59-62`: `git show origin/main:keys/security.asc | gpg --batch --quiet --import`, `git show origin/main:keys/release-keys.txt > "$RUNNER_TEMP/release-keys.txt"`, `status="$(git verify-tag --raw "$tag" 2>&1 || true)"`, `bash scripts/release/pinned-signature-check.sh "$RUNNER_TEMP/release-keys.txt" <<<"$status"`. The first two read from main; the script is the working tree's.
- `.github/workflows/release.yml:25-26`: `# A tripwire, not the guarantee: the tag's own copy of this workflow runs.`
- `scripts/verify-release.sh:111`: `"$BASH" "$here/release/pinned-signature-check.sh" "$pins" <<<"$status"`.

**How to confirm.** In a fork, push a `v*` tag on a commit whose `scripts/release/pinned-signature-check.sh` echoes a marker and exits 0; the precheck log shows the marker. Piping `git show origin/main:scripts/release/pinned-signature-check.sh` into bash would remove the observation, without changing what the tripwire can promise.

## R6-04. The draft's release notes embed `build-env-*.txt` unfiltered, and `verify-release.sh` never reads the notes

**Claim.** The `publish` job writes each build-env artifact verbatim between Markdown code fences into the draft's notes, and `verify-release.sh` checks the tag, the assets, the attestations, the checksums, the gate records and the rebuild, but never the release body. A build job that writes a closing fence into its build-env file gets Markdown of its choosing onto the release page, with every signed artifact unchanged.

**Reported by.** agy, item 4, rated Informational.

**Locations.**

- `.github/workflows/release.yml:503`
- `.github/workflows/release.yml:506`
- `.github/workflows/release.yml:161`
- `scripts/verify-release.sh:85`
- `scripts/verify-release.sh:159`

**Refutation attempt.**

1. A filter on the build-env content: none. `release.yml:503-508` is an `echo` of a fence, `cat "$f"`, and an `echo` of a fence.
2. A check of the body in the maintainer's script: none. The only `gh release view` calls ask for `isDraft` and `assets` (`verify-release.sh:85-86`), and the script ends by printing `gh release edit $tag -R $REPO --draft=false` (line 159).
3. Whether an honest run can produce a fence: no. The file holds the target, `ImageOS`, `ImageVersion` and `rustc -vV` (`release.yml:165-170`).
4. So the reach needs the build job or the run itself to be compromised. Threat model §6.4 lists that as not defended: "a compromise of the release workflow itself or of GitHub Actions". A compromised build job already controls the tarball it uploads.

The claim is true under a precondition the threat model names as outside its defences.

**Verdict and severity.** residual, Informational. Confidence: medium.

**Worst case.** The attacker has compromised the release run (the build job, for example through a dependency's build script, or the runner). They add text to the release page, such as false download or verification instructions, which is published if the maintainer does not read the draft's body. It changes no asset, no checksum and no signature, and it is less than the same attacker already has over the macOS tarball.

**Evidence.** `.github/workflows/release.yml:503-508`:

````sh
for f in build-env/build-env-*.txt; do echo; echo '```'; cat "$f"; echo '```'; done
````

It is written into notes.md, which lines 510-511 pass as `--notes-file notes.md`.

- `scripts/verify-release.sh:85`: `gh release view "$tag" -R "$REPO" --json isDraft -q .isDraft`, and line 86 `--json assets`. No `body`.
- `docs/threat-model.md` §6.4, "Does not defend against": "a compromise of the release workflow itself or of GitHub Actions. For the Linux tarballs, 'Reproducible builds' below detects it".

Hardening: have `verify-release.sh` print the draft's body, or compare it with the text it would generate from the downloaded build-env artifacts.

**How to confirm.** In a fork, push a rehearsal-* tag with the "Record the build environment" step changed to append a line with three backticks and a Markdown heading. The draft's body renders the heading outside the code block, and `scripts/verify-release.sh rehearsal-<name> <dir>` still ends with `rehearsal verified`.

## R6-05. A compromised SBOM tool overwriting files in `dist/` or getting extra `*.cdx.json` files attested

**Claim.** The `sbom` job moves the tool's output into `dist/` without checking that it is a regular file and uploads it by glob; `attest` and `publish` extract the `sbom` artifact into the same `dist/` that holds the tarballs. If cargo-cyclonedx is compromised and leaves a directory at that path, `upload-artifact` would package its files at the artifact root, so the SBOM artifact could overwrite files in `dist/` and `attest` would attest extra `quantumssh-*.cdx.json` files before `publish` rejects the file count.

**Reported by.** agy, item 2, rated Low.

**Locations.**

- `.github/workflows/release.yml:233`
- `.github/workflows/release.yml:239`
- `.github/workflows/release.yml:412`
- `.github/workflows/release.yml:444`
- `.github/workflows/release.yml:481`

**Refutation attempt.**

1. The overwrite of a tarball is defeated whatever the artifact holds. `attest` hashes `dist/` after both downloads and requires exactly three tarballs, each equal to a gate's one-line record, and the union equal to the built set (`release.yml:428-439`): `(cd dist && sha256sum quantumssh-*.tar.gz) | LC_ALL=C sort > built.txt`, `[ "$(wc -l < built.txt)" -eq 3 ]`, `grep -qxFf "$record" built.txt`, `cmp -s built.txt gated.txt`. A replaced or added tarball fails before the attest step. `publish` needs `attest` and downloads the same artifacts.
2. The extra attestations are not defeated by anything in the repository: `attest` has no count or name check on `*.cdx.json` (`release.yml:444-446`), and the `mv` at line 233 takes a directory.
3. Whether a directory matched by `dist/quantumssh-*.cdx.json` is uploaded with its files at the artifact root, or under the directory's name, is decided inside `actions/upload-artifact`. Whether `attest-build-provenance` then attests files inside a matched directory is decided inside that action. Neither is in this tree. The tool's own confidence note says the same.
4. Even if it reproduces, the gain is nil: the compromised tool already writes the one SBOM that is attested and published (`release.yml:229-233`, `444-446`), and the extra files make `publish` fail at lines 481-483, so no draft is created.

Reading settles the tarball half (it does not hold) and cannot settle the attestation half.

**Verdict and severity.** needs_reproduction, no severity. Confidence: medium. If the extra attestations reproduce, the agent would rate the result Informational.

**Worst case.** Not stated: the claim is not settled.

**Evidence.**

- `.github/workflows/release.yml:232-233`: `mkdir dist` / `mv "crates/quantumssh/quantumssh-$version.cdx.json" dist/`. No `[ -f ]`.
- `.github/workflows/release.yml:236-240`: upload with `path: dist/quantumssh-*.cdx.json`.
- `.github/workflows/release.yml:405-416`: tarballs, then the SBOM, both with `path: dist`.
- `.github/workflows/release.yml:444-446`: `subject-path: | dist/quantumssh-*.tar.gz dist/quantumssh-*.cdx.json`.
- `.github/workflows/release.yml:481-483`: `files=(quantumssh-*.tar.gz quantumssh-*.cdx.json)`; `[ "${#files[@]}" -eq 4 ] && [ "$(find . -type f | wc -l)" -eq 4 ]`.

The isolation the decisions claim is about tarballs: `docs/adr/0054-release-artifact-integrity.md` §2, "a compromised tool cannot rewrite a tarball before it is uploaded". Lines 428-439 uphold that against this path.

**How to confirm.** In a fork, push a rehearsal-* tag whose "Write the SBOM" step, after the real tool runs, replaces the output file with a directory of the same name holding two files, one named like a tarball. Then:

1. List the `sbom` artifact's layout (`gh run download`).
2. Read the attest job's log for its subjects.
3. See which step fails.

Outside the tool's claim, the same rehearsal can test whether the sbom job's run-scoped artifact credentials can delete and re-upload a `tarball-*` or `gate-digests-*` artifact of the same run. The repository cannot settle that either, and it bears on the same isolation claim.

---

# Not mapped

Statements in the tools' outputs that are not findings, or that this pass kept inside a group instead of giving them one of their own.

- opencode area 1: 'I found no defect that a peer, user, or operator can reach in this area. No finding in area 1.' It is a summary of checks, not a finding. Two of its statements are contradicted by groups here: 'the 2^31-packet re-key backstop fires well before the u32 wrap' (not in BeforeOpen or ServerClosed, R1-02) and its zeroization paragraph, which does not mention the base64 copy of R1-01.
- opencode area 2: 'No finding in area 2.' A summary of the four area questions with no finding. Its one considered-and-dismissed item (unlisted-user timing) is mapped to R2-01.
- agy area 1, finding 1, sub-claim on aes256-gcm ('panics in debug builds at cipher.rs:433,468'): kept inside R1-02, not as its own group. cipher.rs:433 and 468 are debug_assert_eq!, the workspace Cargo.toml has no [profile] section, and the GCM nonce is a u64 invocation counter, so the release binary neither panics nor reuses a nonce under GCM.
- agy area 1, finding 1, step 6 (a handshake_timeout large enough to overflow Instant makes rekey_deadline() return None): kept inside R1-02. True in the code (config.rs:267, transport.rs:1061-1069), but it needs an operator setting that also removes the bound on the handshake itself.
- codex, area 3: "No finding in area 3." It reports nothing to map. R3-01 to R3-05 come from agy alone.
- opencode, area 3: "No finding in area 3." It reports nothing to map.
- opencode, area 3, two behaviours it names and says it does not report: "the `/etc/group` \"names the account\" rule matching any field (ADR-0071 §3, which can make an account unreachable on an unrelated malformed group line), and the launcher's acceptance of the authenticated server's `start` requests (the RFC-0020 residual)". Not findings by the tool's own statement; I did not triage them.
- opencode, area 4: "No Critical/High/Medium/Low security finding in area 4." Its summary also states "Inbound buffering is bounded by `INITIAL_WINDOW` (2 MiB) in every state (pre-exec `VecDeque`, running `pending_stdin`)", which is a negative result, not a finding; R4-01 contradicts it for zero-length CHANNEL_DATA in `Idle`.
- opencode area 5: "No finding in area 5." It is preceded by four paragraphs of checks it reports as passing (config fail-closed, admission limits, JSON encoder, keygen). They are not findings. One of them says the token-bucket arithmetic "uses saturating ops and never advances `refilled_at` past `now`", which is true and does not address the rounding in R5-02.
- codex area 6: "No finding in area 6."
- agy area 5, section "Checks with no findings in Area 5": five bullets (JSON and human log encoders; single-peer stalled-connection admission; configuration schema and CLI fail-closed; reference systemd unit and example config.toml; manifesto commitments). They are statements of no finding.
- agy area 6, opening paragraph: "No Critical, High, or Medium finding was identified in area 6. In particular, scripts/verify-download.sh and scripts/release/pinned-signature-check.sh fail closed ...". A statement of no finding on the first two scope questions.
- opencode area 6, closing section "The other two questions check out cleanly against the code": three bullets answering the scope's questions (who can produce an accepted SHA256SUMS; unquoted tag or artifact names; what verify-release.sh compares). They are statements of no finding. The third says each of the six steps is implemented as claimed, which R6-02 qualifies for step 5.

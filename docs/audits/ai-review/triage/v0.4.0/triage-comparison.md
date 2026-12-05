Comparison of two proposed triages of stage 1 (RFC-0023), by Claude (claude-fable-5-2), for the maintainer, who decides every finding (ADR-0084). Not for publication.

# Comparison of the two proposed triages

## What was compared

- **Pass 1** is `triage-proposal.md`: 29 groups, A1-01 to A6-05.
- **Pass 2** is `triage-proposal-pass2.md`: 30 groups, R1-01 to R6-05. Its agents did not see pass 1 and took each finding as false until the code showed otherwise.

Both passes worked from the same three tool outputs and the same extracted copy of tag `v0.4.0` (commit `69bdcc75db128e576638cbc278e67930a1b7dddd`).

Both passes are the same model, and the code was written with Claude Code. Agreement between them is therefore not independent confirmation. For every mapping where they differ, I read the lines in the frozen tree myself and quote them below; I took neither pass's quotes on trust. Mappings where they agree were not re-read, and the table marks them "not checked".

Nothing was built or run, and no network was used. Statements about the kernel, the standard library, tokio, OpenSSH and the GitHub actions are from memory and are marked where they appear.

## Result

The two passes do not disagree on any fact about the code. No group holds in one pass and fails in the other. The one dismissal (A4-06, R4-06) and the one unsettled group (A6-05, R6-05) are the same in both. The differences are:

- six severities;
- two labels, holds or residual, with the same severity in both passes;
- three sub-claims of one tool finding that only one pass made into a group.

| Agreement | Mappings |
|---|---|
| agree (same verdict, same severity) | 20 |
| verdict differs | 2 |
| severity differs (same verdict) | 6 |
| only in pass 1 | 1 |
| only in pass 2 | 2 |
| Total | 31 |

The 31 mappings cover all 29 groups of pass 1 and all 30 of pass 2.

Of the eleven differences, the code and the scale's wording support pass 1 in five and pass 2 in six. If the maintainer follows that column, the result is:

| Outcome | Mappings |
|---|---|
| holds, Medium | 3: the ptraced leader (A3-01, R3-01), the base64 copy of the host key (A1-02, R1-01), the empty `CHANNEL_DATA` (A4-01, R4-01) |
| holds, Low | 11 |
| holds, Informational | 14 |
| residual, Informational | 1: the release notes (A6-04, R6-04) |
| does_not_hold | 1 |
| needs_reproduction | 1 |

No mapping comes out High or Critical. The one High that pass 2 proposes (R3-01) is the first section below.

Five mappings rest on behaviour that neither pass ran. They are listed under "What to run before deciding" at the end.

## How the mappings and the sides were decided

- **Mapping.** Two groups map when they describe the same defect at the same code. Where one pass split a tool's finding and the other kept it whole, each part that has a group of its own in only one pass is listed as "only in pass 1" or "only in pass 2", and the table names the group that contains it in the other pass. That happens three times, all in area 1.
- **Severity.** The scale is `scope.md` lines 214-220. A finding takes the highest row whose definition it meets. I read Medium's "a mitigation the threat model claims" as something `docs/threat-model.md` itself says the software does. A claim made only in an ADR or an RFC does not reach Medium. The maintainer may read it more widely; the sections say where that changes the result.
- **Residual.** ADR-0084 is not in the frozen tree, so the only definitions available are the passes' own. Pass 1: "the threat model already names it as an accepted limit." Pass 2: the claim is true, and the threat model names the condition it needs as one it does not defend. I applied this rule:
  - residual, when every way to the impact runs through something the threat model lists as not defended (a "Does not defend against" list, §7 or §8) and the code contradicts no first-party text;
  - holds, when the code contradicts a first-party statement, even where a "Trusted on the ... side" sentence of the threat model bounds the impact. The scale's Low row describes exactly that case.

  Both passes already treat the trust sentences of §4.2 and §4.4 that way for the two StrictModes groups: they bound the impact, and the groups still hold.
- **"Code supports".** The pass whose verdict and severity the quoted lines and the scale's wording support. For an "only in" mapping it says whether the code supports giving that part a verdict of its own.

## All mappings

| # | Pass 1 | Pass 2 | Subject | Pass 1: verdict, severity | Pass 2: verdict, severity | Agreement | Code supports |
|---|---|---|---|---|---|---|---|
| 1 | A1-01 | R1-02 | No server re-key in `BeforeOpen` or `ServerClosed`; sequence numbers can wrap | holds, Medium | holds, Low | severity differs | pass 2 |
| 2 | A1-02 | R1-01 | `base64_decode` leaves the host key's base64 body unerased (`trimmed`) | holds, Low | holds, Medium | severity differs | pass 2 |
| 3 | A1-03 | R1-03 | Banner carries the exact release version | holds, Low | holds, Low | agree | not checked |
| 4 | A1-04 | none (inside R1-02 and its "Not mapped") | No re-key deadline when `handshake_timeout` overflows `Instant` | holds, Informational | no verdict | only in pass 1 | pass 1 |
| 5 | none (inside A1-02) | R1-04 | PEM body `String` grows before it is wrapped in `Zeroizing` | no verdict | holds, Low | only in pass 2 | pass 2 |
| 6 | none (inside A1-02) | R1-05 | `base64_decode` drops `out` unerased on a decode error | no verdict | holds, Informational | only in pass 2 | pass 2 |
| 7 | A2-01 | R2-01 | Unlisted user name scans no keys (timing) | holds, Low | holds, Low | agree | not checked |
| 8 | A2-02 | R2-02 | Record check at authentication refuses UID 0 but not the service UID | holds, Low | holds, Informational | severity differs | pass 2 |
| 9 | A2-03 | R2-03 | Certificate options: no order or duplicate check | holds, Informational | holds, Informational | agree | not checked |
| 10 | A2-04 | R2-04 | `auth_signed_data` reallocation frees the session identifier | holds, Informational | holds, Informational | agree | not checked |
| 11 | A3-01 | R3-01 | Blocking wait in the launcher; a ptraced leader freezes it | holds, Medium | holds, High | severity differs | pass 1 |
| 12 | A3-02 | R3-02 | Server keeps the launcher's session keyring | holds, Low | holds, Low | agree | not checked |
| 13 | A3-03 | R3-03 | `kill_group` signals the group before the leader | holds, Informational | holds, Informational | agree | not checked |
| 14 | A3-04 | R3-04 | Launcher keeps the listening socket | holds, Informational | holds, Informational | agree | not checked |
| 15 | A3-05 | R3-05 | Server reads account key files without its own check | holds, Informational | holds, Informational | agree | not checked |
| 16 | A4-01 | R4-01 | Empty `CHANNEL_DATA` grows `pre_exec_stdin` without bound | holds, Medium | holds, Medium | agree | not checked |
| 17 | A4-02 | R4-02 | The defect of mapping 1, as reported in area 4 | holds, Low | holds, Low | agree | not checked |
| 18 | A4-03 | R4-04 | `spawn_remote` disarms the end guard early | holds, Low | holds, Low | agree | not checked |
| 19 | A4-04 | R4-03 | A flooding peer outlasts the re-key completion deadline | holds, Informational | holds, Low | severity differs | pass 1 |
| 20 | A4-05 | R4-05 | PTY master open after the server's `CHANNEL_CLOSE` | holds, Informational | holds, Informational | agree | not checked |
| 21 | A4-06 | R4-06 | Test said to fail on `~//x` | does_not_hold, none | does_not_hold, none | agree | not checked |
| 22 | A5-01 | R5-01 | StrictModes never checks an ancestor's owner | holds, Low | holds, Medium | severity differs | pass 1 |
| 23 | A5-02 | R5-02 | Token bucket over-credits | holds, Low | holds, Low | agree | not checked |
| 24 | A5-03 | R5-03 | StrictModes checks the resolved path only | holds, Low | holds, Low | agree | not checked |
| 25 | A5-04 | R5-05 | keygen prints the mode and does not refuse it | holds, Low | residual, Low | verdict differs | pass 1 |
| 26 | A5-05 | R5-04 | Very large `drain_timeout` | holds, Informational | holds, Informational | agree | not checked |
| 27 | A6-01 | R6-01 | `check-binary.sh` passes when its tool fails | holds, Informational | holds, Informational | agree | not checked |
| 28 | A6-02 | R6-02 | Gate digests compared as a set | holds, Informational | holds, Informational | agree | not checked |
| 29 | A6-03 | R6-03 | precheck runs the tag's copy of the script | holds, Informational | holds, Informational | agree | not checked |
| 30 | A6-04 | R6-04 | Release notes embed the build-env files unfiltered | holds, Informational | residual, Informational | verdict differs | pass 2 |
| 31 | A6-05 | R6-05 | SBOM artifact: overwrite or extra attestations | needs_reproduction, none | needs_reproduction, none | agree | not checked |

---

# The disagreements, most severe first

The order is by the highest severity either pass proposes. Paths are relative to the frozen tree, `src-v0.4.0`.

## 1. A3-01 and R3-01: a ptraced session leader freezes the root launcher (Medium or High)

**Pass 1.** holds, Medium, confidence medium. "The scale's 'stop the server for every user' clause for High is written for a peer who has not authenticated, hence Medium. The maintainer may rate it High if a session freezing the root launcher counts as crossing the boundary."

**Pass 2.** holds, High, confidence medium. It meets every element of the single-peer clause except that the peer is authenticated, and that peer acts on the root side of the privilege boundary. It adds: "If the maintainer reads High as needing an unauthenticated peer or gained authority, this is Medium."

**The code.** Both passes describe the same lines, and the lines read as both say.

- One thread: `crates/quantumssh-core/src/launcher/runtime.rs:90` `match tokio::runtime::Builder::new_current_thread()`.
- The exit is watched through a pidfd, without reaping: `crates/quantumssh-core/src/exec.rs:513-517`, `pidfd_open(pid, ...NONBLOCK)`, then `fd.readable().await.is_ok()` returns.
- The loop then reaps on that thread, `runtime.rs:144-146` into `runtime.rs:360`:

```rust
let exit = session.leader.wait().map_or(Exit::Code(127), exit_of);
```

- At server exit, `runtime.rs:370-375`:

```rust
fn end_all(&mut self) {
    for (_, mut session) in self.sessions.drain() {
        kill_group(session.pid);
        let _ = session.leader.wait();
    }
}
```

- The server's side waits with no deadline: `crates/quantumssh-core/src/launcher/client.rs:168` `rx.await.unwrap_or(Err(StartError::Failed))`.

**The scale.** `scope.md:217`, High: "It crosses a trust boundary from an authenticated user, for example out of account mode's session into another account or into root; or a single peer who has not authenticated, with a few connections, not by volume, can stop the server for every user".

- The first clause needs a crossing into another account or into root. The blocked wait gives the user no authority there: it reads nothing and runs nothing as anyone else.
- The second clause is written for "a single peer who has not authenticated". This peer has authenticated.

Neither clause is met as written. Medium is met: `docs/threat-model.md:342-343` says "Authentication grants access to the authenticated user's authority on the host and nothing more", and stopping session starts for every other account is more than that authority, without a crossing. Both passes rate the nearest case, A4-01 and R4-01, Medium on the same ground: there an authenticated peer makes the shared server run out of memory.

**Side.** Pass 1, Medium. Pass 2's own text accepts Medium under this reading of the scale.

**For the maintainer.** Four things make this worse than A4-01, and they are the case for High:

- It is not by volume: one connection and a few system calls.
- It outlasts the connection: the launcher stays blocked for as long as the tracer lives.
- A blocked launcher handles no SIGTERM, so a stop waits for systemd's timeout and SIGKILL.
- `end_all` blocks the same way, so after the server exits the launcher never does, and the unit is not restarted.

If "crosses a trust boundary" includes a session's process stopping the root launcher for other accounts, this is High.

**Not run.** The kernel's part: that a pidfd becomes readable for a zombie which ptrace hides from its real parent. Neither pass ran it. My own recollection agrees (in `kernel/exit.c`, `wait_consider_task`: a zombie that is being traced is visible only to its tracer; a pidfd polls readable once the thread group is empty), and it is unverified too. The privsep reproduction in either section settles the verdict. Run it before fixing the severity.

## 2. A1-02 and R1-01: the base64 copy of the host key is freed unerased (Low or Medium)

**Pass 1.** holds, Low, confidence high. "Reading the freed block needs a memory-disclosure defect, which the absence of first-party `unsafe` (threat model §6.2) stands in front of, and the expanded key stays in live memory for the server's lifetime". It adds that codex's Medium "also fits; the choice is the maintainer's."

**Pass 2.** holds, Medium, confidence high. "Medium by the scale's wording: it is a hole in the erasure threat model §4.3 claims for first-party values, without a crossing on its own." It gives the live expanded key as the argument for Low.

**The code.** `crates/quantumssh-core/src/host_key.rs:456-460`:

```rust
let trimmed: Vec<u8> = input
    .iter()
    .copied()
    .filter(|c| !c.is_ascii_whitespace())
    .collect();
```

A plain `Vec`, dropped when the function returns. Its input is the PEM body, which the caller erases, `host_key.rs:122-124`:

```rust
// Zeroizing: the base64 body encodes the private-seed container;
// erase it on drop like the decoded `raw` below (threat model §4.3).
let body = Zeroizing::new(
```

The file's bytes get the same treatment one level up, `crates/quantumssh/src/main.rs:433-435`: "Zeroizing: the PEM holds the private seed; erase the buffer on drop instead of leaving it readable for the process lifetime (threat model §4.3)."

**The threat model.** `docs/threat-model.md:647-654`: "**Trusted on the memory side.** That key material is kept in memory only for as long as it is needed, and is zeroised on a best-effort basis via the `zeroize` crate after use (the guarantee is bounded by what the compiler does not reorder). The erasure reaches the values that hold a key for as long as it is in use, which are erased when dropped. It does not reach the short-lived copies a primitive crate or the compiler leaves on the stack while it works."

**Reasoning.** The threat model itself claims this erasure and names what it leaves out. `trimmed` is first-party, lives on the heap and holds both seeds, so it is not one of the copies left out, and two comments in the code put the same bytes under §4.3. That is Medium as worded: "It weakens a mitigation the threat model claims, without a full crossing on its own" (`scope.md:218`).

Pass 1's two points are true. A reader of freed heap needs a memory-disclosure bug, and the expanded key stays live (`host_key.rs:87-91`, `signing: Box<SigningKey>`). They say how much the weakening matters; they do not make the mitigation unweakened. Low is arguable from them, since §6.2's absence of first-party `unsafe` is a control the threat model names. A finding takes the highest row it meets, so Medium.

This differs from the StrictModes case (section 4) in whose job the trusted thing is. There it is the operator's file permissions. Here it is the software's own erasure.

**Side.** Pass 2, Medium.

## 3. A1-01 and R1-02: no server re-key before a channel opens or after the server's CLOSE (Medium or Low)

**Pass 1.** holds, Medium, confidence high. "Medium, because an authenticated peer reaches it directly and it weakens ADR-0026's bound and the AEAD's nonce uniqueness without crossing a boundary. The threat model's own text does not name re-keying (ADR-0026 ties it to §2.4); if the maintainer holds the scale to that text, Low." Pass 1 rates the same defect Low as A4-02 and lists the two severities as a point for the maintainer.

**Pass 2.** holds, Low, confidence high, for both R1-02 and R4-02: "the threat model names no re-keying mitigation (the policy is ADR-0026)".

**The code.** The facts are the same in both. `crates/quantumssh-core/src/channel.rs:365-372`:

```rust
if session.rekey_due()
    && matches!(
        d.state,
        ChannelState::Running | ChannelState::Idle | ChannelState::Draining
    )
{
    session.begin_rekey().await?;
}
```

`crates/quantumssh-core/src/transport.rs:962` `self.seq_rx = self.seq_rx.wrapping_add(1);`, `transport.rs:1641` the same for `seq_tx`, and `crates/quantumssh-core/src/cipher.rs:316` `let nonce = u64::from(seqnr).to_be_bytes();`.

**The threat model.** A search of `docs/threat-model.md` for "re-key", "rekey" and "nonce" finds nothing. `docs/adr/0026-phase-1-rekeying-policy.md:6` says the ADR "realises `docs/threat-model.md` §2.4/§6.1 (ephemeral-secret hygiene, forward secrecy)". The bullet it points at, `docs/threat-model.md:1408-1409`, is "**Forward secrecy.** Ephemeral KEM secrets are not persisted and are zeroised after derivation." That is about KEM secrets, not about re-keying limits.

**Reasoning.** Medium needs a mitigation the threat model claims. The re-keying limits are ADR-0026's; the threat model does not state them. The only party who can drive the counters is the authenticated peer of that one connection, who holds its keys. That leaves Low. One defect should also carry one severity: pass 2 rates both of its groups Low, and pass 1's own A4-02 is Low.

**Side.** Pass 2, Low.

**For the maintainer.** If ADR-0026's limits count as realising §6.1, this is Medium, and then A4-02 and R4-02 are Medium too. The effect on ordinary use is the same either way: a stock `ssh -N` connection sits in `BeforeOpen` and is never re-keyed after ADR-0026's hour.

## 4. A5-01 and R5-01: StrictModes never checks an ancestor's owner (Low or Medium)

**Pass 1.** holds, Low, confidence high. "The threat model does not itself claim StrictModes for service-account mode". It adds that Medium fits if the maintainer counts RFC-0010's posture as a claimed mitigation.

**Pass 2.** holds, Medium, confidence medium. "Medium because the check that RFC-0010 ties to threat model §4.4 ('exclude unauthorised writers') is weakened without a crossing on its own. Low is defensible if the maintainer reads §4.2 and §4.4 as leaving file-permission correctness wholly to the operator, since the threat model itself never names StrictModes."

**The code.** `crates/quantumssh/src/config.rs:350-353`:

```rust
/// The ancestor-directory predicate — writability only (ADR-0029). Also
/// the check `keygen` applies to the directory it writes into (ADR-0058).
pub fn ancestor_violation(mode: u32) -> Option<String> {
    (mode & WRITE_OTHERS != 0).then(|| {
```

That is the rule as RFC-0010 states it, `docs/rfcs/0010-configuration-file.md:149-151`: "(c) no ancestor directory in its path is group- or world-writable".

**The threat model.** It lists correct permissions as something it trusts, not something the server does:

- `docs/threat-model.md:579-582`: "**Trusted on the server side.** That the server's process owner is the user the operator intended. That the file system permissions on host key material, on `authorized_keys`, and on configuration files are correct."
- `docs/threat-model.md:686-689`: "**Trusted on the operator side.** ... That the configuration file's filesystem permissions exclude unauthorised writers."

The word "StrictModes" does not appear in it.

**Reasoning.** The code implements its decision, and the threat model claims no check here for service-account mode, so Medium's condition is not met. The impact needs a layout the operator chose against `docs/deployment.md` §3, on the side of a trust sentence. That is Low.

Both passes are right on two further points, which the maintainer may want fixed whatever the severity:

- RFC-0010 overstates its own rule. Line 142 says "Each is the **full** OpenSSH-`StrictModes` predicate set, not a mode-bits-only subset", and lines 168-169 name `safe_path`. Item (c) is narrower than OpenSSH's `safe_path`, which also checks owners (from memory; OpenSSH is not in this tree).
- The race in pass 2's worst case is mechanically sound: the stat is at `config.rs:374` and the read is by path afterwards (`crates/quantumssh/src/main.rs:477`). Pass 1 describes the same window.

**Side.** Pass 1, Low.

## 5. A2-02 and R2-02: the record check at authentication does not refuse the service UID (Low or Informational)

**Pass 1.** holds, Low, confidence high: "the launcher's own check, which threat model §4.2 names ..., bounds the impact to an authentication that can start nothing and to audit records for it."

**Pass 2.** holds, Informational, confidence high: "Read to the letter the scale's Low also fits (bounded by the launcher check of threat model §4.2); Informational because the code matches its decisions and the missing check is hardening."

**The code and the documents.**

- `crates/quantumssh-core/src/auth.rs:340-342`:

```rust
match tokio::task::spawn_blocking(move || resolve(&user)).await {
    Ok(Ok(record)) if record.uid != 0 => Ok(record),
    Ok(Ok(_)) => Err("uid_0"),
```

- What that read is specified to refuse, `docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md:242-244`: "The account may have left `/etc/passwd`, its UID may have become 0, or the files may now fail the account-mode file check of §8."
- Where the service-UID rule is placed, `docs/adr/0066-account-mode-start-readiness-and-stop.md:78-80`: "No listed account may have that UID, whatever its name. ADR-0064 §2 repeats the check at every session start, because `/etc/passwd` is read again then."
- What the threat model claims, `docs/threat-model.md:611-614`: "*Checked by the launcher before each session:* ... its UID is neither 0 nor the network server's (ADR-0064)."
- The launcher does it, `crates/quantumssh-core/src/launcher/runtime.rs:263-265`: `if record.uid == 0 || record.uid == self.options.service_uid { return Err(Refusal::Unresolved); }`.

**Reasoning.** The read at authentication does what RFC-0019 §4 says. The decisions and the threat model place the service-UID rule at startup and in the launcher before each session, and the launcher applies it. No document is contradicted and no claimed check is missing. A third copy of the check at authentication would be hardening, which is the Informational row. Low asks for "a defect", and pass 1 names none against a document: it says itself that "the code matches that text".

Both passes rate A3-05 and R3-05 Informational, where the server lacks its own copy of a check the launcher makes. There a document (ADR-0066 §2) is contradicted; here none is.

This is the closest call of the eleven. Pass 2 says itself that Low fits to the letter.

**Side.** Pass 2, Informational.

## 6. A4-04 and R4-03: a flooding peer outlasts the re-key completion deadline (Informational or Low)

**Pass 1.** holds, Informational, confidence medium: "ADR-0026's completion deadline is not guaranteed against a flooding peer." It notes that the server sends nothing in this window, "so only the peer's own direction keeps running on the old keys", and found no effect on another party.

**Pass 2.** holds, Low, confidence medium. The peer stays connected under the old keys, and the wrap of R4-02 becomes reachable from `Idle` and `Running`. Then: "It gains nothing it could not get by completing the re-key, and no other party gains. Low."

**The code.** While a re-key is pending the driver does no outbound work, `crates/quantumssh-core/src/channel.rs:351-360`:

```rust
if !session.rekey_active() {
    // (A) Flush child output while the client's window allows.
    d.flush_output(session).await?;
}
// (B) Hand one inbound chunk toward the child's stdin (non-blocking).
d.handoff_stdin();
if !session.rekey_active() {
    // (C) Return inbound credit once a batch has been consumed.
    d.replenish_window(session).await?;
    // (D) Initiate a re-key when a threshold is crossed (ADR-0026).
```

The three frame types handled inline (`channel.rs:297-301`) write nothing either. So during the stall the server seals no packet, and only `seq_rx` advances (`crates/quantumssh-core/src/transport.rs:962`). The deadline is the fourth arm of the biased select, `channel.rs:455-458`:

```rust
// A started re-key must finish within the deadline (ADR-0026).
() = sleep_until_opt(rekey_deadline), if rekey_deadline.is_some() => {
    return Err(session.rekey_timeout().await);
}
```

**Reasoning.** Pass 2's own worst case says nobody gains. With no gain and no claim of the threat model involved, the row is Informational: "a mismatch between the documents and the code with no security impact" (`scope.md:220`), the document being ADR-0026. Low needs an impact for a named control to bound.

It is also weaker than A4-02 and R4-02, which both passes rate Low. There the server itself seals packets while the counters run, and an ordinary `ssh -N` is affected. Here the server sends nothing, and only a peer that floods on purpose gets there.

**Side.** Pass 1, Informational.

**Not run.** Whether a remote peer can keep a frame available at every poll for long. Both passes give the same test, and neither ran it. If it does not reproduce over a real link, the finding is about loopback only.

## 7. A5-04 and R5-05: keygen prints the private key's mode and does not refuse it (holds or residual, Low in both)

**Pass 1.** holds, Low, confidence medium. "The maintainer may read §4.3 as making this residual."

**Pass 2.** residual, Low, confidence medium. "The reach depends on a filesystem that cannot enforce modes, which threat model §4.3 already places on the operator." It still proposes the hardening: `fstat` before generating, and fail on any group or other bit.

**The code and the documents.**

- `crates/quantumssh/src/keygen.rs:174-177`: `let private_observed = observed(&private_file, private)?;`, then `"wrote {} (private, {private_observed:04o})..."`. The value is only printed.
- `keygen.rs:139-140`: "The private file is never wider than 0600, from the moment it exists: the mode is set in the open itself (RFC-0018 §3)."
- `keygen.rs:103-105`, on the directory check: "A key the server would refuse to read is refused now."
- `docs/rfcs/0018-host-key-generation.md:159-160`: "**the private file is never readable by anyone else, from the moment it exists:**".
- `docs/threat-model.md:643-645`: "**Trusted on the disk side.** That file permissions are correct and the operator did not store the key in a location the filesystem cannot protect."

**Reasoning.** The facts, the severity and the fix are the same in both passes. Only the label differs.

The sentence at 643-645 is a trust sentence, of the same kind as the ones in §4.2 and §4.4 that both passes use to bound A5-01 and A5-03 while still saying those hold. And here the code falls short of first-party statements. RFC-0018 and the comment at `keygen.rs:139-140` say "never", with no condition. The comment at `keygen.rs:103-105` states the rule that would catch this, and the server's own refusal of a readable key exists (`crates/quantumssh/src/config.rs:341`), but keygen applies the rule to directories only.

A finding where the code contradicts its own documents, with an impact bounded by a control the threat model names (the server's refusal, §5.5.3, line 1324), is what the scale's Low row describes for a finding that holds. Calling this one residual would make A5-01 and A5-03 residual by the same reading.

**Side.** Pass 1, holds. The label is the maintainer's; nothing else changes with it.

**Not run.** That vfat accepts `fchmod(0600)` and leaves the mode unchanged. From memory it does (`fat_setattr` drops a mode it cannot represent, without an error), unverified. Both passes give the same loop-mount test.

## 8. R1-04: the PEM body `String` grows before it is wrapped in `Zeroizing` (only in pass 2, Low)

**Pass 1.** No group. Inside A1-02: "Whether a freed earlier buffer holds the seeds depends on line length, comment length and the allocator, so reading does not settle that part (agy's 4,480-byte figure fits 70-character lines)."

**Pass 2.** R1-04: holds, Low, confidence medium. A standard key file does not trigger it. A comment longer than "about 491 bytes", or an unusual line width, does.

**The code.** `crates/quantumssh-core/src/host_key.rs:124-131`:

```rust
let body = Zeroizing::new(
    pem.lines()
        .map(str::trim)
        .skip_while(|l| *l != PEM_HEADER)
        .skip(1)
        .take_while(|l| *l != PEM_FOOTER)
        .collect::<String>(),
);
```

The wrapper is applied to the finished `String`. The sizes are at `host_key.rs:20-24` and the line width at `host_key.rs:36`.

**Reasoning.** Arithmetic from the tree settles what pass 1 left open, for a standard file:

- With an empty comment the container is 15 + 8 + 8 + 4 + 4 + 1375 + 1460 = 2,874 bytes, which is 3,832 base64 characters. The seeds sit at characters 3,732 to 3,820.
- With 70-character lines the `String`'s capacity doubles: 70, 140, ... 2,240, 4,480, 8,960. That is the standard library's growth rule, from memory.
- The last growth before 4,480 happens at 2,240 characters, before any character of the seeds. A standard key file therefore leaves no freed copy that holds them.
- With a comment of 486 bytes or more the body passes 4,480 characters. The next growth then frees a 4,480-byte block that holds the seeds, if the allocator moves the buffer. `PRIVATE_SECTION_BOUND = 4096` admits such a comment.

So the sub-claim holds under a condition, as pass 2 says. Its threshold is 486 bytes by this arithmetic, not "about 491". I did not check its 59-column example.

It earns a group because it is the copy that survives a fix limited to `trimmed`. A test for that fix catches it only if it loads a key with such a comment.

**Side.** Pass 2: a verdict of its own, holds, Low.

## 9. A6-04 and R6-04: the release notes embed the build-env files unfiltered (holds or residual, Informational in both)

**Pass 1.** holds, Informational, confidence high. "The maintainer may class it residual under §6.4, since the precondition is that named limit; the proposal is holds because the unchecked body itself is not named there."

**Pass 2.** residual, Informational, confidence medium. The reach needs a compromised release run, which threat model §6.4 lists as not defended.

**The code and the documents.** `.github/workflows/release.yml:503-508`:

````sh
for f in build-env/build-env-*.txt; do
  echo
  echo '```'
  cat "$f"
  echo '```'
done
````

- What an honest run writes into those files, `release.yml:165-170`: `target:`, `ImageOS:`, `ImageVersion:` and `rustc -vV`.
- `scripts/verify-release.sh:85-86` asks the release only for `isDraft` and `assets`. The script's header (lines 6-22) lists the seven things it checks; the release body is not among them.
- `docs/threat-model.md:1556-1558`: "*Does **not** defend against:* a compromise of the release workflow itself or of GitHub Actions. For the Linux tarballs, 'Reproducible builds' below detects it".

**Reasoning.** An honest run cannot produce a closing fence, so every way to the impact starts from a compromised release run, and the threat model lists that under "Does not defend against". No first-party text says `verify-release.sh` reads the body, so the code contradicts nothing. That is residual under either pass's definition.

Pass 1's point is true: the body itself is not named in §6.4. It is a reason to add the hardening both passes suggest (have `verify-release.sh` print or compare the body), not a different verdict.

**Side.** Pass 2, residual. The severity is the same.

## 10. A1-04: no re-key deadline when `handshake_timeout` overflows `Instant` (only in pass 1, Informational)

**Pass 1.** A1-04: holds, Informational, confidence medium.

**Pass 2.** No group. It states the same facts in R1-02 (refutation step 7) and under "Not mapped": "True in the code (config.rs:267, transport.rs:1061-1069), but it needs an operator setting that also removes the bound on the handshake itself."

**The code.** `crates/quantumssh-core/src/transport.rs:1061-1069`:

```rust
pub(crate) fn rekey_deadline(&self) -> Option<Instant> {
    if !self.rekey_active() {
        return None;
    }
    let rekey = &self.stage.rekey;
    rekey
        .started
        .checked_add(rekey.thresholds.completion_deadline)
}
```

The arm is skipped on `None` (`crates/quantumssh-core/src/channel.rs:456`, `if rekey_deadline.is_some()`). The deadline is the handshake timeout (`crates/quantumssh/src/main.rs:837`, `RekeyThresholds::bsi_defaults(resolved.handshake_timeout)`), which the configuration accepts up to `i64::MAX` seconds (`crates/quantumssh/src/config.rs:267` and `293`).

**Reasoning.** Both passes state the same facts and the same limit: only an operator's own setting reaches it. Pass 1 gives it a verdict; pass 2 gives none. The code supports pass 1's verdict as written. A separate group is reasonable, because the mechanism differs from A1-01: it happens in a running session, by ignoring a re-key the server started, not in a state where no re-key starts. It is the same stall as section 6 without the flood.

**Side.** Pass 1: a verdict of its own, holds, Informational.

## 11. R1-05: `base64_decode` drops `out` unerased on a decode error (only in pass 2, Informational)

**Pass 1.** No group. Inside A1-02: "That needs a malformed key file, which stops the start."

**Pass 2.** R1-05: holds, Informational, confidence high.

**The code.** `crates/quantumssh-core/src/host_key.rs:468-481`:

```rust
let mut out = Vec::with_capacity(unpadded.len() / 4 * 3 + 3);
for chunk in unpadded.chunks(4) {
    let mut n: u32 = 0;
    for &c in chunk {
        n = (n << 6) | value(c)?;
    }
    match chunk.len() {
        4 => out.extend_from_slice(&n.to_be_bytes()[1..4]),
        3 => out.extend_from_slice(&(n << 6).to_be_bytes()[1..3]),
        2 => out.push((n << 12).to_be_bytes()[1]),
        _ => return None,
    }
}
Some(out)
```

Lines 472 and 478 return with `out` live. The process then ends: `crates/quantumssh/src/main.rs:447-456` returns `None`, and `main.rs:749-751` returns `ExitCode::FAILURE`.

**Reasoning.** Both passes say the same thing; pass 2 rates it. The claim is true and has no impact in a serving process. Making `out` `Zeroizing` closes it together with the fix for `trimmed`.

**Side.** Pass 2: a verdict of its own, holds, Informational.

---

# Where both agree

Twenty mappings have the same verdict and the same severity. I did not re-read their code. Notes where the two sections still differ:

- **A1-03, R1-03** (banner, Low). Both say the severity turns on how threat model §5.1.1 is read.
- **A2-01, R2-01** (timing, Low). Both say Medium fits the letter of §6.3 and that only a measurement settles it.
- **A2-03, R2-03** and **A2-04, R2-04** (Informational). They differ only in confidence: medium in pass 1, high in pass 2.
- **A3-02, R3-02** (session keyring, Low).
- **A3-03, R3-03**, **A3-04, R3-04**, **A3-05, R3-05** (Informational). A3-03 has confidence high in pass 1 and medium in pass 2.
- **A4-01, R4-01** (empty `CHANNEL_DATA`, Medium, confidence high in both). The only Medium both passes propose, and two tools reported it.
- **A4-02, R4-02** (Low). The same defect as section 3 above.
- **A4-03, R4-04** (end guard, Low) and **A4-05, R4-05** (PTY master, Informational).
- **A4-06, R4-06** (does_not_hold, confidence high in both). Both rest on the same standard-library lines.
- **A5-02, R5-02** (token bucket, Low).
- **A5-03, R5-03** (symlink, Low). The worst cases differ. Pass 1 says a session in service-account mode can point the path at a file of its own, because `crates/quantumssh/src/config.rs:336` accepts the process UID as owner (`if owner != 0 && owner != process_uid {`). Pass 2 says "It cannot get a file of its own loaded". That line supports pass 1 for a session of the service account; pass 2's sentence holds only for other local accounts. The severity does not change.
- **A5-05, R5-04** (drain timeout, Informational).
- **A6-01, R6-01**, **A6-02, R6-02**, **A6-03, R6-03** (Informational).
- **A6-05, R6-05** (needs_reproduction). If the extra attestations reproduce, pass 1 says Low at most and pass 2 says Informational. Both say the tarball half is defeated by `release.yml:428-439`.

# Slips in the quotes

Found while reading the lines. None changes a verdict.

- Pass 1, A1-02: `_ => return None` is cited at `host_key.rs:477`; it is line 478.
- Pass 1, A2-04: `Writer::new` is cited at `wire.rs:310-312`; it is lines 311-313.
- Both passes describe `release.yml:323` as `sha256sum`. That line, the macOS gate, is `shasum -a 256 "${tarballs[0]}" > ../gate-digests.txt`; line 373 uses `sha256sum`.
- Pass 2, R1-04: "about 491 bytes" is 486 bytes by the arithmetic of section 8.
- Pass 2, R5-05: the RFC-0018 sentence is cited at lines 158-159; it is at lines 159-160.

# What to run before deciding

Reading cannot settle these. Each section in the two proposals gives the steps.

1. **A3-01, R3-01.** The privsep reproduction with a ptraced leader. It decides whether the finding exists at all, and then its severity.
2. **A4-04, R4-03.** The flood past the completion deadline, over loopback and over a real link.
3. **A6-05, R6-05.** The fork rehearsal with a directory in place of the SBOM file.
4. **A2-01, R2-01.** The timing measurement at 1, 100 and 10,000 stored keys.
5. **A5-04, R5-05.** `quantumssh keygen` onto a vfat loop mount.

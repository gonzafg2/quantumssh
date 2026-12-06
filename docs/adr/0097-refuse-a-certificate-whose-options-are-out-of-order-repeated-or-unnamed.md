# ADR 0097: Refuse a certificate whose options or extensions are out of order, repeated or unnamed

- **Status:** Accepted
- **Date:** 2026-12-06 (accepted with the implementing PR [#387](https://github.com/gonzafg2/quantumssh/pull/387); drafted 2026-12-06)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0050](0050-accept-openssh-user-certificates.md) §5, check 1. Its options and extensions still parse as name and data string pairs. Within each field, the names must now also be non-empty and in strictly increasing byte order.
  - Fixes AIR-009, an Informational finding of stage 1 of the Phase-3 audit ([RFC-0023](../rfcs/0023-the-phase-3-security-audit.md)), tracked in [#376](https://github.com/gonzafg2/quantumssh/issues/376). The report is [`docs/audits/ai-review/report-v0.4.0.md`](../audits/ai-review/report-v0.4.0.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

An OpenSSH certificate carries two fields of named options, its critical
options and its extensions. [draft-ietf-sshm-cert-03](https://datatracker.ietf.org/doc/draft-ietf-sshm-cert/)
(2026-11-17), §2.2, sets one rule for both: "Key/value pairs MUST be
ordered lexically by key name and keys MUST be unique to avoid ambiguity
of interpretation."

- **What the draft leaves open.** It does not say what a verifier does
  with a certificate that breaks the rule. Its §3.1 asks the verifier to
  check "that the certificate is well-formed" and does not define the
  term. It does not say which comparison "lexically" means, and it says
  nothing about an empty name.
- **ADR-0050 §5, check 1, asks only for the pairs.** The options and
  extensions must "parse as name and data string pairs". The parser
  (`for_each_option` in `cert.rs`) reads the pairs and checks nothing
  about the names.
- **The finding.** Stage 1 found that the names are not checked for
  order, duplicates or emptiness (AIR-009). No outcome changes today:
  - every critical option already refuses the certificate (check 7);
  - an extension other than `permit-pty` is ignored (§6);
  - a repeated `permit-pty` grants what one does.
- **What OpenSSH does.** In 10.6p2, `sshd` refuses none of these.
  `cert_parse` checks that each field is a sequence of pairs
  (`sshkey.c:1957-1974`). `cert_option_list` reads each name as a C
  string, so it refuses a name holding a NUL byte, and checks neither
  order nor repetition (`auth-options.c`). This comes from reading the
  source; no `sshd` was run.
- **What issuers do.**
  - `ssh-keygen -s` sorts the options with `strcmp` before writing them
    (`ssh-keygen.c:1728`), so byte order. It does not remove
    duplicates: `-O extension:permit-pty` repeats the `permit-pty` it
    adds by default, and `-O extension:` adds an extension with an
    empty name. Both were signed with `ssh-keygen` 10.6p2
    (Verification).
  - Go's `golang.org/x/crypto/ssh` builds both fields from a map and
    sorts the names with `sort.Strings` (`marshalTuples` in
    `certs.go`), so it writes them in byte order and each once.

The ambiguity the draft warns of is not reachable today. It becomes
reachable with the first critical option the server enforces: two
`force-command` options would leave open which one runs. ADR-0050 §5
says "Each option needs its own ADR". This ADR settles the question for
every option before any of them exists.

## Decision

### 1. The rule

ADR-0050 §5, check 1, gains one condition. In the critical options and
in the extensions, taken separately:

- **No name is empty.**
- **Each name sorts after the one before it, byte by byte.** The
  comparison is the one `ssh-keygen` sorts with (`strcmp`) and the one
  Go's `sort.Strings` uses. A repeated name is not after the one before
  it, so a name that appears twice is refused too.

A certificate that breaks the rule is refused as malformed, the same
`Refusal::Malformed` as a field that does not parse. The rule is part of
parsing, so it runs before the CA is looked up and before any signature
is verified. A certificate refused for it costs no verification.

### 2. What the client sees, and the log

Nothing new on either side. The client sees `Permission denied
(publickey)`, as for every refused certificate. The server's `certificate
refused` diagnostic line gives the reason `malformed`, a value ADR-0050
already defines. No audit field and no configuration key is added.

### 3. What does not change

- The other checks of ADR-0050 §5 and their order.
- Every critical option still refuses the certificate (check 7). A
  certificate whose critical options break the rule is now refused at
  check 1 instead, with the reason `malformed` instead of
  `critical_option`.
- An extension other than `permit-pty` is still ignored once the field
  passes the rule (§6).
- A name is not checked for UTF-8 or for a NUL byte. `sshd` refuses a NUL
  byte in a name; this server ignores such an extension, and refuses
  such a critical option, as before. The finding does not cover it, and
  no outcome depends on it.

## Consequences

### Positive

- **Each option has one interpretation before any is enforced.** The ADR
  that enforces the first critical option inherits a field in which its
  name appears at most once.
- **The draft's §2.2 holds for every certificate the server accepts.**
- **The check is cheap.** It compares each name with the previous one
  while parsing, before any signature work.

### Negative

- **The server is stricter than `sshd`.** A certificate that `sshd`
  10.6p2 accepts, and this server accepted until now, is refused when its
  extensions repeat a name or leave one empty. Two `ssh-keygen -s`
  options produce one: `-O extension:permit-pty`, which repeats a
  default, and `-O extension:` with no name. Neither changes what the
  certificate grants here. An operator who signs with either gets
  `Permission denied` and a `malformed` reason in the server's log, and
  re-signs without the option. `docs/deployment.md` says so.
- **An issuer that writes names unsorted is refused.** `ssh-keygen` and
  Go's library sort. Other issuers were not checked.

### Neutral

- **Byte order is a reading of "lexically".** The draft does not define
  it. Byte order is what the reference implementation sorts by, and what
  the draft's own example shows: `permit-X11-forwarding` before
  `permit-agent-forwarding`.
- **The rule applies to both fields**, as the draft's §2.2 does, though
  only the extensions can reach an outcome today.

## Alternatives considered

### Alternative 1: close the finding with no change

Match `sshd` and ADR-0050 as written. No interoperability risk, and no
outcome changes today. Rejected: the ambiguity would wait for the ADR of
the first enforced option, and every release before it would accept a
repeated option that a later release refuses.

### Alternative 2: refuse only repeated names

The ambiguity the draft names comes from repetition, not from order.
Rejected: checking order is what makes the repetition check one
comparison per name. Every issuer checked already sorts, so order costs
nothing they do not already do.

### Alternative 3: also refuse a name that is not UTF-8 or holds a NUL byte

The draft calls a name "a UTF-8 encoded string", and `sshd` refuses a NUL
byte. Rejected for this ADR: AIR-009 does not cover it, and no outcome
depends on it. It can be its own decision.

### Alternative 4: warn and accept

Rejected: a warning protects nothing, and ADR-0050 §5 accepts a
certificate only if every check passes.

## Verification

### Tests

- **`cert::tests::options_and_extensions_are_in_byte_order_unique_and_named`.**
  - Accepts the five extensions `ssh-keygen -s` writes by default, in
    its order, with `permit-pty` granted.
  - Refuses as `Malformed`:
    - extensions out of byte order;
    - a repeated `permit-pty`;
    - an empty extension name;
    - critical options out of order;
    - an empty critical-option name.
  - With the new condition removed, it fails at the first refused
    certificate.
- **The conformance case `openssh_cert_refusals`**
  ([ADR-0062](0062-conformance-suite-driven-by-the-stock-openssh-client.md)).
  - It gains two certificates signed by `ssh-keygen -s`: one with
    `-O extension:permit-pty`, one with `-O extension:`.
  - A stock client must offer each and be denied.
  - Run locally on macOS with OpenSSH 10.6p2 on 2026-12-06:
    - with a binary built without the condition, the case failed with
      `the repeated certificate was NOT refused`;
    - with the condition, every case passed. The fifteen account-mode
      cases were skipped, since account mode needs Linux.
- **Fuzzing** ([ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)
  §9). The `user_certificate` target gains three seeds, generated by
  `scripts/fuzz-seeds.py`:
  - extensions out of order;
  - a repeated extension;
  - an unnamed extension.

## Links

- Code that implements this decision: `for_each_option` in
  `crates/quantumssh-core/src/cert.rs`.
- Tests: the unit test and the conformance case in Verification;
  `tests/interop/CASES.md`.
- Fuzzing: `scripts/fuzz-seeds.py`, `fuzz/seeds/user_certificate/`.
- Docs: `docs/deployment.md`, "User certificates".
- Related ADRs: ADR-0050, ADR-0051, ADR-0060, ADR-0062.
- Prior art: draft-ietf-sshm-cert-03 §2.2 and §3.1; OpenSSH 10.6p2
  `sshkey.c`, `auth-options.c` and `ssh-keygen.c`; `golang.org/x/crypto/ssh`
  `certs.go`.

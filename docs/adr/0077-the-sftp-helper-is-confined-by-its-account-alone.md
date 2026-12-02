# ADR 0077: The SFTP helper is confined by its account alone, in both modes

- **Status:** Accepted
- **Date:** 2026-12-02 (accepted with the PR that adds it and applies its text, [#329](https://github.com/gonzafg2/quantumssh/pull/329); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - Closes [#324](https://github.com/gonzafg2/quantumssh/issues/324), which asked whether, and how, the SFTP helper confines what a session reaches in production. It was split from [#270](https://github.com/gonzafg2/quantumssh/issues/270), whose confinement of the fuzz harness is [ADR-0076](0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md).
  - Keeps, unchanged, the [threat model](../threat-model.md)'s §2.5 ("Confinement *beyond* what the host OS provides for that user is **not** a QuantumSSH-side goal") and §8.8, and [RFC-0002](../rfcs/0002-threat-model-phase1-uid-model-and-non-goal.md)'s non-goal on `chroot`-style or namespace-style per-user confinement.
  - Does not carry out the confinement that [RFC-0013](../rfcs/0013-sftp-subsystem.md) expected in Phase 3, which [RFC-0020](../rfcs/0020-privilege-separation-root-launcher-and-session-helper.md), the Phase-3 design, already left to its future possibilities (§Context). RFC-0013's text is not edited.
  - Keeps [ADR-0041](0041-sftp-v3-server-in-a-re-exec-helper.md) §4 unchanged: the handlers pass paths to the kernel as sent.
  - Rewrites the last test-handle bullet of the threat model's §5.4.5, whose text [ADR-0069](0069-threat-model-text-for-account-mode.md) §6 wrote and ADR-0076 §8 pointed at #324, and adds one §7 entry.
  - [RFC-0020](../rfcs/0020-privilege-separation-root-launcher-and-session-helper.md) §5 and [ADR-0065](0065-session-helper-identity-change-checks-and-environment.md): an account whose shell is `nologin` can still use SFTP.
  - Implementation: `docs/threat-model.md` (§5.4.5, §7) and `docs/deployment.md` ("Account mode"). No code changes.

## Context

**What is true today.**

- The handlers pass every path argument to the kernel as sent. Only `~`
  is expanded (ADR-0041 §4).
- The helper runs as the service account in service-account mode. In
  account mode it runs as the listed account, after ADR-0065's identity
  change.
- In both modes, an SFTP session reaches every path its account can
  reach. The threat model's §5.4.5 says so, and ends: "Confinement is
  #324's."

**The project's standing posture.** Three documents already decide
against confinement beyond the account:

- Threat model §2.5 says it is not a QuantumSSH-side goal.
- §8.8 says QuantumSSH does not implement its own sandboxing, and uses
  the operating system's facilities.
- RFC-0002 puts per-user `chroot` or namespace confinement out of scope,
  and says a future RFC could revise that for specific deployment
  profiles.

**What RFC-0013 expected.** RFC-0013 (Accepted 2026-10-28) put
confinement in Phase 3, in three places:

- its operator summary: "There is no chroot in Phase 2, because it
  needs privileges the service account does not have. Per-user identity
  and confinement are Phase 3.";
- its Drawbacks: "Operators who need confinement must wait for Phase 3,
  or keep the service account's permissions narrow.";
- "Why this design": the helper is "the single-threaded point Phase 3
  needs: the privilege drop and a chroot go in the helper before it
  serves its first request." Its "Future possibilities" repeats it: the
  helper "optionally chroots".

These statements describe a later phase; RFC-0013's own decision is the
Phase-2 helper, with no chroot. The Phase-3 design is RFC-0020. It
delivered the privilege drop, per-user identity in account mode, and
listed "Confining the SFTP handlers" among its future possibilities,
not in its design. No document since has scheduled it. This ADR records
that the expectation RFC-0013 stated is not carried out; the decision
that stands is RFC-0002's non-goal.

**Where confinement would change anything.** A `shell` or `exec`
session of the same account already reaches the same paths. Confining
SFTP alone therefore matters only for an account that cannot open a
shell.

- In account mode, an account whose login shell is `nologin` gets what
  `nologin` does for `exec` and `shell`. SFTP still works for it, because
  SFTP runs the binary's own server (RFC-0020 §5).
- Such an account is SFTP-only in practice, and its sessions reach every
  path the account can.
- OpenSSH serves that case with `ChrootDirectory` and `ForceCommand
  internal-sftp`. `sshd_config(5)` requires every component of the
  chroot's path to be a root-owned directory that is not writable by
  group or others.

#324 itself was opened to carry the threat model's pointer once #270
closed, not from a request. No issue has asked for an SFTP-only jail.

**The mechanisms #324 named.** Each is checked against its source:

- **A `chroot` in the session helper**, as root, before the identity
  change.
  - Only account mode has root. Service-account mode never does, and
    account mode runs only on Linux.
  - The chroot needs the ownership checks OpenSSH makes, and a
    configuration key per account.
  - The account must be limited to SFTP: `exec` and `shell` inside a
    chroot need a populated tree.
- **`openat2(2)` with `RESOLVE_IN_ROOT`**, without privileges, since
  Linux 5.6.
  - It resolves a path as though the process had chrooted to a
    directory descriptor, absolute symlinks included.
  - Every handler would move to calls relative to that descriptor:
    open, stat, rename, symlink, readlink, remove, mkdir, rmdir and
    setstat. ADR-0041 §4 would be rewritten.
  - macOS has no counterpart in service-account mode, its only mode
    there.
- **Landlock.** The kernel documentation says it "is currently not
  possible to restrict" `stat(2)`, `chmod(2)`, `chown(2)`, `setxattr(2)`
  or `utime(2)`. `STAT`, `LSTAT` and `SETSTAT` would reach paths outside
  the allowed tree.

## Decision

We will not confine the SFTP helper beyond its account, in either mode.
The operating system's permissions on what the account can reach are the
confinement, as §2.5 and §8.8 already say.

1. **Nothing in the code changes.** ADR-0041 §4 stands: the handlers
   pass paths to the kernel as sent.
2. **Threat model §5.4.5.** The last bullet of the test handle becomes:

   > - The helper runs as the service account in service-account mode.
   >   In account mode it runs as the listed account, after ADR-0065's
   >   identity change. In both modes nothing confines it beyond that
   >   account, by design (§2.5, §8.8;
   >   [ADR-0077](/docs/adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md)):
   >   any path the account can reach is reachable, which is the access
   >   a `shell` session already has. An account whose shell is
   >   `nologin` cannot open a shell, but its SFTP sessions still reach
   >   every path the account can. QuantumSSH has no counterpart to
   >   OpenSSH's `ChrootDirectory`.
3. **Threat model §7** gains an entry after "Session keyrings under a
   filter…":

   > - **SFTP-only accounts are not jailed** (§5.4.5, ADR-0077). In
   >   account mode, an account whose shell is `nologin` cannot open a
   >   shell, but its SFTP sessions reach every path the account can
   >   read or write. The bound is the account's own permissions:
   >   file modes, groups and ACLs on what it should not reach.
4. **`docs/deployment.md`**, under "Account mode", tells the operator the
   same, next to "What a listed account exposes".
5. **Revisiting this.** A deployment profile that needs an SFTP-only
   jail is an RFC, as RFC-0002 already allows. It starts from the
   constraints in §Context. This ADR does not choose its mechanism.

## Consequences

### Positive

- No configuration key, and no new code on the path after
  authentication (commitment 4).
- §2.5, §8.8, §5.4.5 and §7 say the same thing, and §5.4.5 no longer
  points at an open issue for something that is not planned.
- An operator learns, from the deployment guide, that `nologin` does
  not limit SFTP.

### Negative

- RFC-0013 told operators that confinement would come in Phase 3. It
  does not. §5.4.5, §7 and the deployment guide now say so, and this
  ADR's Related list names RFC-0013, whose text stays as accepted.
- No SFTP-only jail. A `nologin` account in account mode reaches every
  path its account can read or write: everything world-readable on the
  host, for a typical account. A deployment that needs less must
  narrow the account's permissions, or serve those accounts with a
  server that has a chroot.

### Neutral

- ADR-0076's confinement of the fuzz harness is unrelated to this ADR,
  and stays as it is.
- A chroot of the helper, as RFC-0013 sketched it, stays possible
  behind a new RFC (§Decision, item 5).

## Alternatives considered

### Alternative 1: an opt-in `chroot` per account, in account mode

The OpenSSH model: a key in `[[account]]` names a root-owned directory,
the helper chroots into it as root before the identity change, and the
account is limited to SFTP. It was not chosen. It revises §2.5, §8.8 and
RFC-0002's non-goal, so it is an RFC. It would add a configuration key,
ownership checks and conformance cases, and no deployment has asked for
it. It stays the natural shape of that future RFC.

### Alternative 2: resolve every path beneath a root with `openat2`

It works without privileges, in both modes on Linux. It was not chosen.
Every handler would move to calls relative to a root descriptor, which
rewrites ADR-0041 §4 and adds code to the handlers that ADR-0076 just
started fuzzing. macOS would have no counterpart.

### Alternative 3: Landlock

It works without privileges. It was not chosen because it cannot
restrict `stat`, `chmod`, `chown` or `utime`, which `STAT`, `LSTAT` and
`SETSTAT` use, so it would confine the helper only in part.

### Alternative 4: leave #324 open

The threat model would keep pointing at an open, unscheduled issue, and
an operator would read it as confinement still to come. Recording the
decision costs one ADR, and an RFC can still reopen it.

## Links

- Code or configuration that implements this decision: none; the
  documents are `docs/threat-model.md` §5.4.5 and §7, and
  `docs/deployment.md`.
- Related ADRs: ADR-0041 §4, ADR-0065, ADR-0069 §6, ADR-0076.
- Related RFCs: RFC-0002, RFC-0013, RFC-0020 §5.
- Discussion or background: #324, #270.
- External: `sshd_config(5)` (`ChrootDirectory`, `ForceCommand`),
  <https://man.openbsd.org/sshd_config>; `openat2(2)`,
  <https://man7.org/linux/man-pages/man2/openat2.2.html>; the kernel's
  Landlock documentation, "Filesystem flags",
  <https://docs.kernel.org/userspace-api/landlock.html>.

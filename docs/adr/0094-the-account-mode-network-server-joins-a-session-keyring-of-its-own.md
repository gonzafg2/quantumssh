# ADR 0094: The account-mode network server joins a session keyring of its own

- **Status:** Accepted
- **Date:** 2026-12-06 (accepted with the implementing PR [#391](https://github.com/gonzafg2/quantumssh/pull/391); drafted 2026-12-06)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0024](../rfcs/0024-the-network-server-joins-a-session-keyring-of-its-own.md) (Accepted 2026-12-06), which supersedes [RFC-0021](../rfcs/0021-a-keyring-crate-for-the-session-helper.md)'s "Its use" clause.
  - Adds a step to [ADR-0066](0066-account-mode-start-readiness-and-stop.md) §2's sequence for the network server.
  - Supersedes in part [ADR-0074](0074-each-account-mode-session-joins-its-own-session-keyring.md) §3, whose bullet "Its use" names the session helper alone. ADR-0074 §2's rule applies to the new call unchanged.
  - Fixes AIR-012, a Low finding of stage 1 of the Phase-3 audit ([RFC-0023](../rfcs/0023-the-phase-3-security-audit.md)), tracked in [#376](https://github.com/gonzafg2/quantumssh/issues/376). The report is [`docs/audits/ai-review/report-v0.4.0.md`](../audits/ai-review/report-v0.4.0.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

**The account-mode network server possesses the launcher's session
keyring.** It is AIR-012, and RFC-0024's Motivation states it:

- **Why.** A session keyring is inherited across `fork` and kept across
  `execve`, and a change of UID does not replace it
  (session-keyring(7)). The launcher starts the server as the service
  account (ADR-0066 §2), and the server never replaces the keyring.
- **Which keyring.** Under the shipped account-mode unit it is the
  unit's own, which systemd allocates for the launcher and which root
  owns, because the unit has no `User=`. Started any other way, it is
  whatever session keyring the launcher was started with.
- **What follows.** Possessing a keyring grants the possessor's
  permissions on what is linked into it. What the network-facing
  process can reach therefore depends on something outside QuantumSSH.

**RFC-0024 lets the server make the call the session helper makes,**
for itself:

- **once,** after its identity is the service account and checked;
- **before it serves,** and never as root;
- **through one function in the session helper's module.**

It leaves the step, its failure handling and its tests to this ADR.

**The function exists.** `own_session_keyring`, in the session helper's
Linux module, joins a fresh anonymous keyring with
`keyctl_join_session_keyring(None)`, and applies ADR-0074 §2's rule
through `keyring_goes_on`. It returns whether the caller may go on. It
is private to that module today.

## Decision

### 1. The step

ADR-0066 §2's list of what the server does with the reserved argument
gains a step between step 2, the check of its own privileges, and
step 3, the listener:

> **2a. Join a session keyring of its own.**
> `quantumssh_core::session_helper::own_session_keyring()`, the
> function the session helper calls at ADR-0074 §1's step 5a.

- **Where it runs.** In `server_preflight`
  (`crates/quantumssh/src/account_mode.rs`), after
  `check_unprivileged` and before `receive_listener`. `main` runs
  `server_preflight` before it parses the command line, so the process
  has one thread. Every thread the server starts later inherits the new
  keyring.
- **What the keyring is.** New and empty, created as the service
  account, so it counts against that UID's key quota.
- **Who possesses it.** The server's threads. The launcher and the
  sessions never join it. Sessions run as other UIDs (ADR-0064), so
  they have no permission on it either.
- **The function becomes `pub`** in `quantumssh-core`, re-exported from
  the helper's Linux module, which keeps its code. `quantumssh-core` is
  not published (ADR-0017), so that adds no public API.

### 2. When the call fails

The function applies ADR-0074 §2's rule, unchanged. Only what follows
from it differs, because the server has no smaller unit to fail
(RFC-0024 §3):

| The join | The probe | The server |
|---|---|---|
| succeeds | not run | goes on, with its own keyring |
| `EPERM` or `ENOSYS` | `EPERM` or `ENOSYS`: `keyctl` is out of reach as a whole | goes on with the inherited keyring, which it cannot reach either |
| `EPERM` or `ENOSYS` | succeeds, or fails otherwise | exits with failure |
| fails otherwise, for example `EDQUOT` or `ENOMEM` | not run | exits with failure |

- **What it prints.** `error: cannot join a session keyring of its own
  (ADR-0094)` on stderr, which under the unit is the journal, as for a
  failed check of step 2. The function reports no `errno`: the session
  helper, its other caller, writes nothing (ADR-0074 §2).
- **What follows.** The server exits before `ready`, so the launcher
  exits with 1 (ADR-0066 §5), and `Restart=on-failure` retries the
  start. Account mode does not start where only the join is denied.

### 3. The confinement check

RFC-0024 §1's two searches, with these names:

```sh
grep -rl --include='*.rs' keyutils_raw crates
grep -rn --include='*.rs' own_session_keyring crates \
    | grep -v '^crates/quantumssh-core/src/session_helper.rs:'
```

- **The first** lists `crates/quantumssh-core/src/session_helper.rs`
  alone.
- **The second** prints one line: the call in `server_preflight`.

### 4. Tests

- **The systemd gate** (ADR-0067 §5) runs with `--privileged`, so the
  join succeeds there. Its account-mode run gains a check, 7a:
  - **The check.** Read as the service account through `setpriv`,
    `/proc/keys` lists the session keyrings that account owns. The
    start of account mode must add exactly one. The unit's keyring is
    root's, so that one is the server's.
  - **Before this ADR** the start added none, because the server kept
    the launcher's keyring. [#391](https://github.com/gonzafg2/quantumssh/pull/391) showed it: CI run
    [47674273143](https://github.com/gonzafg2/quantumssh/actions/runs/47674273143),
    on the check alone, failed at 7a with none new, and run
    [47674670705](https://github.com/gonzafg2/quantumssh/actions/runs/47674670705),
    with the step, passed it.
- **ADR-0074 §4's unit tests** cover the function both processes call:
  - the rule as a pure function, its fail-closed rows included;
  - the call, which leaves the process in a new session keyring.

  `server_preflight` gets no unit test of its own. It needs a process
  that is not root and has the launcher's socket on its stdin, which the
  systemd gate gives it.
- **The `openssh-interop` job's account cases** run where Docker's
  default seccomp profile blocks `keyctl` as a whole. There the server
  goes on with the inherited keyring, and those cases show that account
  mode still starts and serves.
- **No conformance case changes.** A client cannot observe the server's
  keyring (ADR-0062 §8).

### 5. Documents

The implementing PR also changes:

- **ADR-0066** gains a Status note: §2 gains step 2a by ADR-0094.
- **ADR-0074** gains a Status note: §3's bullet "Its use" is superseded
  in part by ADR-0094, under RFC-0024.
- **Threat model §4.2.** What the network server holds adds a session
  keyring of its own.
- **Threat model §7.** The entry on a filter that denies the join but
  not every keyring call covers the server too.
- **`docs/deployment.md`.** The keyring paragraph covers the server, and
  says that account mode does not start where only the join is denied.

## Consequences

### Positive

- **What the network server possesses no longer depends on how the
  launcher was started** (§1).
- **No new crate,** and one implementation of ADR-0074 §2's rule.
- **The step runs before any peer input,** so it adds nothing to the
  pre-authentication surface (threat model §4.1).

### Negative

- **The crate's `unsafe` now runs in the network-facing process,** once,
  before the server reads its configuration or accepts a connection.
- **Account mode stops starting where only the join is denied** (§2).
  Before, it started there and every session failed.
- **The failure message names no `errno`** (§2).

### Neutral

- **Service-account mode is unchanged.** Its server runs as the service
  account under its own unit, and makes no call.
- **Where `keyctl` is out of reach as a whole,** nothing an operator sees
  changes.

## Alternatives considered

RFC-0024 weighs the alternatives to the design. One remains at this
level.

### Alternative 1: call `keyutils-raw` from `account_mode.rs`

Rejected.

- **The crate-name search would list a second file,** against RFC-0021's
  confinement, which RFC-0024 keeps.
- **ADR-0074 §2's rule would have a second implementation.**

## Links

- [RFC-0024](../rfcs/0024-the-network-server-joins-a-session-keyring-of-its-own.md); [RFC-0021](../rfcs/0021-a-keyring-crate-for-the-session-helper.md); [ADR-0066](0066-account-mode-start-readiness-and-stop.md) §2, §5; [ADR-0074](0074-each-account-mode-session-joins-its-own-session-keyring.md) §1–§4; [ADR-0067](0067-account-mode-systemd-unit.md) §5; [#376](https://github.com/gonzafg2/quantumssh/issues/376).
- Code: `server_preflight` in `crates/quantumssh/src/account_mode.rs`; `own_session_keyring` in `crates/quantumssh-core/src/session_helper.rs`.
- Test: check 7a in `tests/systemd/run_reference_unit.sh`.
- session-keyring(7), keyrings(7), keyctl_join_session_keyring(3), systemd.exec(5) `KeyringMode=`.

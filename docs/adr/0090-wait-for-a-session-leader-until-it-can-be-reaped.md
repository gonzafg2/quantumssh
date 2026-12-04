# ADR 0090: Wait for a session leader until it can be reaped, and bound the launcher's last reaps

- **Status:** Accepted
- **Date:** 2026-12-04 (accepted with the implementing PR [#354](https://github.com/gonzafg2/quantumssh/pull/354); drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0038](0038-phase-2-interactive-pty-sessions.md) §6: the reap task waits until its child can be reaped, not only until it has exited.
  - Refines [ADR-0064](0064-sessions-in-the-launcher-identifiers-pty-allocation-ending-and-reaping.md) §5: at shutdown, the launcher's reaps share a deadline.
  - Fixes the defect of advisory [GHSA-8g6w-4fj5-qj6j](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-8g6w-4fj5-qj6j).

## Context

`wait_exit` (`crates/quantumssh-core/src/exec.rs`) resolves when the
child has exited, without reaping it. On Linux it waits for the child's
pidfd to become readable, which happens at exit.

Exiting and being reapable are not the same. While another process
ptraces the child, the child's exit goes to the tracer first. Its
parent cannot see it until the tracer reaps it, detaches or exits.
Until then, a `waitid` from the parent finds nothing, and a blocking
`wait` blocks.

A session's own account can make that tracer. A program the account
runs as the session leader can fork a child that leaves the session's
process group with `setsid` and seizes the leader with `ptrace`. Under
Yama's `ptrace_scope` 1, the leader allows the seize with
`PR_SET_PTRACER`. The leader then exits. The tracer outlives the
session, because the kill reaches only the session's process group.
`ptrace_scope` 2 and 3 forbid the seize.

The effect depends on the mode:

- **Account mode, 0.3.0 to 0.4.0.** The launcher runs on one thread.
  When `wait_exit` resolves, `leader_exited` calls the blocking
  `Child::wait`, which blocks until the tracer lets go. Meanwhile, the
  launcher serves nobody:
  - no session starts for any account;
  - `end` and `SIGTERM` are not handled;
  - the server's exit is not seen.

  This was reproduced in a container of the gate image. A second
  account's `ssh … true` timed out after 10 s, and the launcher ignored
  `SIGTERM`. It also stayed after the server was killed, until the tracer
  was killed. ADR-0064 §5's reaps at shutdown block the same way.
- **Service-account mode, 0.1.0 to 0.4.0.** The reap task's `try_wait`
  finds nothing and re-arms `wait_exit`. The pidfd is still readable, so
  the task spins. One core stays at 100 % for as long as the tracer
  lives: 500 ticks of CPU time in 5 s, at 100 ticks a second. Other
  sessions keep working.

## Decision

We will make `wait_exit` resolve only once the child can be reaped, and
bound the launcher's reaps at shutdown with one deadline.

### 1. `wait_exit` resolves once the child can be reaped

- When the pidfd becomes readable, a `waitid(EXITED | NOHANG | NOWAIT)`
  peek confirms that this process can reap the child.
- If it cannot, the existing loop takes over. That loop peeks again on
  each `SIGCHLD`, or every 20 ms if the signal cannot be registered.
  The parent gets a `SIGCHLD` once the tracer lets the child go.
- Both modes wait through `wait_exit`, so:
  - the launcher's `wait` after it returns does not block;
  - the service-account reap task does not spin.
- **A hidden leader's session stays in the launcher's table, with its
  PID reserved.** `exited` goes to the server once the leader is reaped.
  An `end` still signals only an unreaped leader, as ADR-0064 §4
  requires.

### 2. The launcher's last reaps share a deadline

ADR-0064 §5 kills every session at shutdown and reaps each one. It
changes as follows:

- **The launcher kills every session first.** It then waits for each
  leader to become reapable, until one shared deadline 1 s after the
  kills.
- **`SIGKILL` makes most leaders reapable at once.** Two kinds take
  longer:
  - a leader that a tracer hides, until the tracer lets go;
  - a leader in an uninterruptible sleep, as on a stuck NFS or FUSE
    mount, which dies only once it leaves that sleep.
- **A leader not reapable at the deadline is left unreaped.** When the
  launcher exits, init or the nearest subreaper inherits it and reaps
  it once it can.
- **Under the account-mode unit**
  ([ADR-0067](0067-account-mode-systemd-unit.md)), the service
  manager's stop then kills what is left of the unit's cgroup, the
  tracer included.

### 3. Tests

- **`exec::tests::a_traced_child_is_waited_for_until_it_can_be_reaped`.**
  A unit test, Linux only, with `python3`. A child exits while its own
  tracer holds it. `wait_exit` must not end while the tracer lives, and
  must end once the tracer is killed.
- **The conformance case `account_traced_leader`** (ADR-0062 §8). A
  session leader of `qssh-alice` exits under a tracer. Meanwhile, a
  session of `qssh-deploy` must start, and the hidden session must stay
  open. Once the tracer is killed, the session must end with the
  leader's exit status.
- **`tests/privsep/run_account_mode.sh`, steps 2 and 3.** With a leader
  hidden the same way, `SIGTERM` must still stop the launcher. No client
  can see that.
- **Shared program.** All three run the same program,
  `tests/privsep/traced_exit.py`.
- **Against the old code:**
  - without the peek, the unit test fails with "the wait ended while
    the child could not be reaped";
  - against the 0.4.0 binary, the conformance case fails with "a
    session did not start while a traced leader was unreaped".

## Consequences

### Positive

- **No account can stall the launcher by tracing its own session
  leader.** Nor can it keep the server's reap task spinning.
- **The fix has one place**, `wait_exit`, which both modes share.

### Negative

- **A launcher stop can take up to 1 s longer** when a leader is
  hidden at shutdown.
- **A leader not reapable at shutdown is not reaped by the launcher**,
  whether a tracer hides it or it is still dying. ADR-0064 §5's "it
  reaps each one" no longer holds for it. Before, the launcher waited
  for such a leader for as long as it took.
- **The unit test needs `python3` and a host that allows the seize.**
  It fails, with the `errno`, on a host whose `ptrace_scope` is 2 or 3.

### Neutral

- **A hidden leader's session keeps its place under `limits`** until the
  tracer lets go, even after its client is gone:
  - the server closes the TCP connection;
  - the connection's task waits for the session's `exited` before it
    ends, and holds its admission slot until then (ADR-0038 §6,
    ADR-0064 §1);
  - so the session counts towards `max_connections` and
    `max_per_source`, and the launcher's table stays within its bound.

  An account could already hold as many places by keeping its sessions
  open.
- **`ptrace_scope` 2 or 3 removes the case.** The fix does not depend
  on it.

## Alternatives considered

### Alternative 1: reap on a blocking thread

The launcher would stay responsive, but each hidden leader would hold a
thread. Tokio's runtime also waits for its blocking tasks when it shuts
down, so the launcher's exit would still wait for the tracer. It was
not chosen.

### Alternative 2: poll `try_wait` on a timer after the pidfd fires

It works, but it adds a third way to wake up, next to the pidfd and
`SIGCHLD`, and up to one period of latency on every hidden exit. The
`SIGCHLD` loop already covers the case. It was not chosen.

### Alternative 3: forbid the session's account from tracing its leader

It would need the leader to be non-dumpable, which `execve` resets for
an ordinary program. It would also take `gdb` and `strace` away from
the account's own processes, which are legitimate uses. It was not
chosen.

## Links

- Code that implements this decision:
  - `wait_exit` in `crates/quantumssh-core/src/exec.rs`;
  - `end_all` and `END_REAP` in
    `crates/quantumssh-core/src/launcher/runtime.rs`.
- Tests: `exec::tests::a_traced_child_is_waited_for_until_it_can_be_reaped`;
  `tests/privsep/run_account_mode.sh`; `tests/privsep/traced_exit.py`.
- Related ADRs: ADR-0038, ADR-0064, ADR-0067.

# RFC 0024: The account-mode network server joins a session keyring of its own

- **Status:** Accepted (2026-12-06). The project lead shortened the 14-day comment period on [#366](https://github.com/gonzafg2/quantumssh/pull/366), with the reason stated there (`docs/rfcs/README.md`, step 5).
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-04
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Supersedes:** [RFC-0021](0021-a-keyring-crate-for-the-session-helper.md)'s "Its use" clause only. The rest of RFC-0021 stands.
- **Implementation PR:** [#391](https://github.com/gonzafg2/quantumssh/pull/391), with the implementing ADR, ADR-0094

## Summary

[RFC-0021](0021-a-keyring-crate-for-the-session-helper.md) lets account
mode's session helper use the crate `keyutils-raw`, and its "Its use"
clause names the session helper alone. This RFC replaces that clause.
The network server may also call the same function, for the same
purpose: to give itself a kernel session keyring of its own, in place
of the one it inherited. It makes the call once, after its identity is
the service account and before it serves, never as root. The crate's
name still occurs only in the session helper's module.

The rest of RFC-0021 stands: the crate, its pin, where its code is,
what falls back and what fails, and when the exception ends. No crate
joins the tree. The step, its failure handling and its tests are the
implementing ADR's: ADR-0094, Proposed.

## Motivation

**The network server possesses the launcher's session keyring.**

- **Why.** A session keyring is inherited across `fork` and kept
  across `execve` (session-keyring(7)), and a change of UID does not
  replace it: ADR-0074's Context names the network server among the
  processes that inherit the unit's. The launcher starts the server as
  the service account (ADR-0066 §2), and the server never replaces the
  keyring. RFC-0021 gave a keyring of their own to sessions only.
- **Which keyring that is depends on how the launcher was started.**
  Under the shipped account-mode unit it is the unit's own:
  `KeyringMode=private`, systemd's default for system services
  (systemd.exec(5)). Started any other way, by hand, by another init
  system or under another `KeyringMode=`, it is whatever session
  keyring that start gave the launcher, such as that of the process
  that started it.
- **What possession gives.** Possessing a keyring grants the
  possessor's permissions on what is linked into it (RFC-0021,
  Motivation). What the server can reach therefore depends on something
  outside QuantumSSH, which neither the server nor a gate can check.

**It is what the server keeps from the launcher.** ADR-0066 §2 starts
the server with less than the launcher has: no supplementary groups, no
capabilities, saved IDs that are not 0, a cleared environment and
`no_new_privs`. The server checks its IDs, groups and capabilities
before it goes on. The session keyring is not on that list. Threat
model §4.2's list of what the server holds says nothing of it either.

**The call exists.** The session helper already makes it, under
ADR-0074 §2's rule, through one function in the session helper's
module. The server can call the same function.

**An ADR cannot make that change.** RFC-0021's "Its use" names the
session helper alone. ADR-0052 says that broadening what an RFC decides
needs a new RFC that supersedes it. This is that RFC.

**Without it,** what the network server possesses keeps depending on how
the launcher was started.

## Guide-level explanation

In account mode, the network server joins a session keyring of its own
before it serves, however the launcher was started.

- **What the keyring holds.** Nothing at first. It is new, created as
  the service account.
- **Who possesses it.** The server's own threads. The launcher and the
  sessions never join it.
- **Who else can reach it.** No session: sessions run as other UIDs
  (ADR-0064), so they have no permission on it. Root, the launcher
  included, is outside this model, as in RFC-0021.

**Where keyrings are unavailable,** the server starts as before, with no
keyring of its own and no way to reach the inherited one:

- **a kernel without keyrings;**
- **a container whose seccomp profile blocks every keyring call,** as
  Docker's default profile does.

**Where only joining a keyring is denied,** account mode does not start.
The server says why on stderr, which under the unit is the journal.
Before this RFC, account mode started there and every session failed
(ADR-0074 §2).

An operator changes nothing: no setting, no unit directive, no package.
Service-account mode is unchanged.

## Reference-level explanation

### 1. The clause this RFC replaces

RFC-0021's reference-level explanation, under "The exception to
RFC-0020 §11", reads:

> - **Its use.** Only the session helper calls it, and only the calls
>   that give the session its own keyring. The implementing ADR names
>   them. A reviewer checks the confinement by searching the workspace's
>   Rust source files for the crate's name: it must occur only in the
>   session helper's module.

This RFC replaces it with:

> - **Its use.** Two processes call it, each to give itself a session
>   keyring of its own in place of the one it inherited, and only with
>   the calls that do that:
>   - **the session helper,** for the session, as before;
>   - **the network server in account mode,** for itself, after its
>     identity is the service account and it has checked that it cannot
>     regain root, never as root.
>
>   Both call one function, in the session helper's module. The
>   implementing ADRs name the calls: ADR-0074 for the session helper,
>   ADR-0094 for the network server. The launcher never calls it.
>
>   A reviewer checks the confinement by searching the workspace's Rust
>   source files:
>   - **for the crate's name:** it must occur only in the session
>     helper's module, as before;
>   - **for that function's name:** outside the session helper's
>     module, it must occur only in the network server's start.

With the names the implementing ADRs use, the two searches read:

```sh
grep -rl --include='*.rs' keyutils_raw crates
grep -rn --include='*.rs' own_session_keyring crates \
    | grep -v '^crates/quantumssh-core/src/session_helper.rs:'
```

- **The first** must list `crates/quantumssh-core/src/session_helper.rs`
  alone. Rust source spells the crate's name `keyutils_raw`.
- **The second** must print one line: the call in `server_preflight`,
  in `crates/quantumssh/src/account_mode.rs`, the network server's
  start (ADR-0066 §2). That file also holds the launcher's checks, so
  the reviewer reads the line, not only the file's name.

### 2. Where the network server's call runs, and when

In ADR-0066 §2's sequence for the network server, between step 2, the
check of its own privileges, and step 3, the listener:

- **After step 2.** The server has then checked that its real and
  effective IDs are not 0, that it has no supplementary groups and no
  capabilities, and that it cannot set its IDs back to 0. "Never as
  root" is checked there, not assumed. The new keyring belongs to the
  service account's UID, and counts against that UID's key quota.
- **Before step 3, and so before everything that follows it.** The
  binary runs these first steps in `main`, before it parses its command
  line, reads its configuration, starts logging or starts its runtime.
  The process has one thread then.
  - **Why one thread matters.** The join changes the calling thread's
    session keyring. Every thread the server starts later inherits the
    new one, and no earlier thread exists to keep the old one.
  - **No peer input.** The call runs before the server accepts a
    connection or reads a byte from one. It adds nothing to the
    pre-authentication surface (threat model §4.1).

RFC-0021's "Where the call runs", after the identity change of ADR-0065
§2 and as the account, stands for the session helper's call, the one it
was written for. §1's clause gives the network server's call the same
rule in the server's terms: after its final identity is in place and
checked, never as root.

### 3. When the network server's call fails

The server follows RFC-0021's "What falls back, and what fails", under
ADR-0074 §2's rule, unchanged:

- **`keyctl` out of reach as a whole,** a kernel without keyrings or a
  filter on every keyring call: the server goes on with the inherited
  keyring, which it cannot reach either.
- **Any other failure,** such as a join denied while other keyring calls
  still work, or `ENOMEM`: the server exits with failure before it
  serves, as when a check of ADR-0066 §2 fails. The launcher then exits
  with 1 (ADR-0066 §5), so account mode does not start.

**Where this differs from the session helper.** A session helper that
fails the rule fails its own session, with status 127 (ADR-0074 §2),
and the server goes on serving the others. The network server has no
smaller unit to fail. Going on would mean serving with the keyring this
RFC exists to drop, so the failure stops account mode's start.

**What an operator sees change.** Where a filter or an LSM denies the
join but allows the probe, account mode used to start, and every session
then failed. It now does not start. The server's reason is on stderr,
which under the unit is the journal, and `Restart=on-failure` retries
the start, as for any start failure (ADR-0066 §5). Where keyrings work,
or `keyctl` is blocked as a whole, nothing an operator sees changes.

**Residual.** As for sessions (ADR-0074 §2), a filter could deny the
join and the probe but allow another keyring call. The server then keeps
the inherited keyring. The implementing ADR extends threat model §7's
entry on that filter to the server.

### 4. The trust base

- **No new crate.** `keyutils-raw` stays at its pin, with the same two
  dependencies, under `cargo deny`. RFC-0020 §11, with RFC-0021's
  exception, holds as it is.
- **No new code path for root.** The launcher never calls the function
  (RFC-0021, "Where the code is", which stands). The server's call runs
  after step 2's check.
- **No new third-party code in the server.** The crate's code was
  already linked into every process the binary runs as, the network
  server included. What changes is that the server now runs it: the
  join once, and the probe when the join is denied.
- **One copy of the calls and of the rule.** The server calls the
  function the session helper calls, so ADR-0074 §2's rule has one
  implementation. The function becomes visible to the binary crate;
  `quantumssh-core` is not published (ADR-0017), so that adds no public
  API.
- **No first-party `unsafe`** (ADR-0018). The `unsafe` stays in the
  crate, the audited-dependency layer.

### 5. Changes to accepted decisions

- **RFC-0021:** its "Its use" clause is superseded by §1. The rest
  stands. Its title and Summary, which name the session helper alone,
  describe the decision as it was accepted. Its text is not edited
  ([`README.md`](README.md), "After acceptance"). At this RFC's
  acceptance its Status line points here, as RFC-0012's points to
  RFC-0015.
- **ADR-0074 §3:** its bullet "Its use", which names the session helper
  alone, is superseded in part by ADR-0094.
- **ADR-0066 §2:** the network server's sequence gains the step of §2,
  through ADR-0094.
- **RFC-0020 §11:** unchanged, since no crate is added.

### 6. What the implementing ADR decides

ADR-0094 decides:

- **the step** and its place in ADR-0066 §2's sequence;
- **the failure** as the server applies ADR-0074 §2's rule, and what it
  prints;
- **the tests:**
  - a systemd-gate check (ADR-0067 §5) that the network server owns a
    session keyring of its own while the unit runs;
  - why no conformance case changes: a client cannot observe the
    server's keyring (ADR-0062 §8);
- **the documents:** threat model §4.2 and §7, `docs/deployment.md`,
  and the Status lines of ADR-0066 and ADR-0074.

## Drawbacks

- **The crate's `unsafe` now also runs in the network-facing process,**
  not only in session helpers. It runs once, before the server reads its
  configuration or accepts a connection, and takes no input from a
  peer.
- **Account mode stops starting where only the join is denied** (§3).
  That fails closed, but an operator who saw sessions fail there now
  sees the unit fail to start.
- **A function in the session helper's module serves another process.**
  The module's name no longer says who calls it. It stays there so that
  the crate-name search reads as RFC-0021 wrote it.
- **RFC-0021 no longer reads alone.** A reader of its "Its use" clause
  has to know this RFC exists.

## Rationale and alternatives

**Why this design.** It is the smallest change that makes what the
server possesses independent of how the launcher was started. It reuses
the call and the rule that sessions already run, adds no crate, and
keeps the confinement check.

- **Leave it to the unit's `KeyringMode=`,** and document that account
  mode be started only through the shipped unit. Rejected. The result
  depends on how the launcher is started, which neither the server nor a
  gate can check. RFC-0021 and ADR-0074 rejected relying on
  `KeyringMode=` for the same reason.
- **The launcher joins a fresh keyring before it spawns the server.**
  Rejected. The call would run as root, which RFC-0021 rules out: "never
  as root", and "the launcher never calls it". The keyring would also be
  root's, shared by the launcher, the server and every session helper
  until it joins its own.
- **Join through another crate,** so that `keyutils-raw` stays the
  session helper's alone. Rejected.
  - rustix, at the version in the tree, has no `keyctl`, and
    linux-keyutils has no public join (RFC-0021, Motivation).
  - `keyutils`, the high-level wrapper, adds crates on top of
    `keyutils-raw` (RFC-0021, Rationale).
  - Any other crate would be a new dependency, which would need its
    own exception to RFC-0020 §11, and so its own RFC. It would also be
    a second implementation of ADR-0074 §2's rule.
  - First-party `unsafe` is ruled out by ADR-0018.
- **Move the function to a module of its own,** neither the helper's nor
  the server's. Rejected. The crate-name search would then name another
  module, for no change in behaviour.
- **Not doing this.** What the network server possesses stays a matter
  of how the launcher was started, and threat model §4.2 stays silent on
  it.

## Prior art

- **systemd's `KeyringMode=private`,** which systemd.exec(5) recommends
  for system services so that services under one UID do not share key
  material. It works per service invocation, and only when systemd
  starts the process.
- **`pam_keyinit`** (Linux-PAM), RFC-0021's prior art: each PAM session
  joins a fresh session keyring. It covers sessions, not the daemon that
  starts them.
- **ADR-0066 §2,** where the network server already starts with less
  than the launcher has, and checks it. This RFC adds the session
  keyring to that list.

## Unresolved questions

None for this RFC. The implementing ADR settles the step, its failure
handling and its tests.

## Future possibilities

- **When RFC-0021's end condition fires** and the call moves to a crate
  already in the tree, such as rustix, the crate's name stops singling
  out the keyring calls, because that crate is used throughout. The
  search for the function's name of §1 is then the check that remains.

# Changelog

All notable changes to QuantumSSH will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The date in a version's heading is the date of its release commit on `main`,
in that commit's time zone. The tag and the publication can come a day or more
later: each version's link, at the end of this file, leads to its release page,
which dates the publication.

## [Unreleased]

### Added

- Composite post-quantum user keys: `ssh-mldsa44-ed25519`, bare in
  `authorized_keys` or an account's key file, and in an
  `ssh-mldsa44-ed25519-cert` certificate
  ([RFC-0025](docs/rfcs/0025-post-quantum-user-keys.md),
  [ADR-0100](docs/adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md),
  #429).
  - A signature is valid only when its ML-DSA-44 and its Ed25519 halves
    both verify, as the host key's are. `server-sig-algs` is
    `ssh-mldsa44-ed25519,ssh-ed25519`.
  - A request's names must agree with its key and signature, and its
    fields have exact bounds for the composite, checked before any
    cryptographic work. A certified composite key is decoded only after
    the CA signature verifies.
  - `ssh-ed25519` keys and certificates stay accepted for a window. It
    opens in the first release that includes this change and closes no
    sooner than 90 days and no later than twelve months after it
    ([ADR-0104](docs/adr/0104-the-user-key-window-opens-after-0.5.0.md)
    §2). At startup the server warns about each key file that still
    holds `ssh-ed25519` keys, with their count.
  - `docs/deployment.md` explains how to move a server's users, and why
    a client needs `IdentitiesOnly` to reach the composite key past the
    keys of its agent.
- `[auth] refuse_ed25519_user_keys`. With `true`, every `ssh-ed25519`
  user key and certificate is refused, a key file with an `ssh-ed25519`
  line stops the server at startup, and `server-sig-algs` names the
  composite alone
  ([ADR-0102](docs/adr/0102-the-auth-refuse-ed25519-user-keys-switch.md)).
- `auth.succeeded` carries `user_key_algorithm`: the user key's
  algorithm, or the certified key's for a certificate
  ([ADR-0103](docs/adr/0103-user-key-algorithm-on-auth-succeeded.md)).
  The field is additive under RFC-0014.

### Changed

- The server does not start when two different loaded keys share a
  component key, or when one key is listed in two roles among user key,
  CA key and host key. The error, `invalid_authorized_keys`, names both
  places and the component
  ([ADR-0101](docs/adr/0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md)).
  An existing deployment fails this way only if its host key is also a
  CA key or shares a half with one, or if an `ssh-ed25519` user key is
  the Ed25519 half of its host key or of a CA key.

### Fixed

- The server now holds a re-key it started to its completion deadline
  (ADR-0026) on every turn of a connection's loop. Before, the deadline
  was looked at only when no packet was waiting, so a client that kept
  sending channel data, window credit or EOF in place of its `KEXINIT`
  could keep the re-key open past it (0.1.0 to 0.4.4). Only that
  client's own connection was affected.

## [0.4.4] - 2026-12-06

It ships the fixes of the last findings of stage 1 of the Phase-3
audit ([RFC-0023](docs/rfcs/0023-the-phase-3-security-audit.md)): one
Low, AIR-012, and eleven Informational, none with an advisory. AIR-006
was closed with no code change. `v0.4.3`, which the independent audit
reviews ([ADR-0096](docs/adr/0096-freeze-v0.4.3-for-the-independent-audit.md)),
has none of them. One change can refuse a certificate that `0.4.3`
accepted: see the first entry under Changed.

### Changed

- A user certificate is now refused when the names in its critical
  options or its extensions are not in byte order, repeat, or are empty,
  as the certificate draft requires
  ([ADR-0097](docs/adr/0097-refuse-a-certificate-whose-options-are-out-of-order-repeated-or-unnamed.md)).
  `sshd` accepts such a certificate. `ssh-keygen -s` writes one when
  given `-O extension:permit-pty`, which repeats a default, or
  `-O extension:` with no name; re-sign without the option. No
  certificate this server accepted granted anything different because
  of it (AIR-009, stage 1 of the Phase-3 audit; #387).
- The release workflow now refuses a build-environment record that
  could close its code fence in the draft's notes, and
  `scripts/verify-release.sh` gains a step 7: the draft's notes must be
  exactly what the workflow writes from the run's records, before
  signing and again before publishing
  ([ADR-0098](docs/adr/0098-check-the-release-drafts-notes-and-keep-each-build-environment-record-inside-its-code-fence.md)).
  Printing `ready to sign` becomes step 8 (AIR-029, #389).

### Fixed

- The release workflow's `attest` job and step 5 of
  `scripts/verify-release.sh` now require each gate's digest record to
  be the `SHA256SUMS` line of the tarball that gate runs. They compared
  the union of the records, so a record naming another gate's tarball
  passed (AIR-027, #389).
- The release workflow's `precheck` job now runs the pinned signature
  check from `main`, as it already took the key and the pin set from
  there. It ran the tagged commit's copy of the check (AIR-028, #389).

- A very long `server.drain_timeout` broke the drain in two ways. A
  drain past 2^64 microseconds, about 584,000 years, made the systemd
  stop notice carry a number systemd cannot read. A drain deadline
  within 2 seconds of the latest instant the clock holds made the drain
  panic. The notice now sends the largest count systemd reads, and such
  a drain aborts at its deadline (AIR-025, stage 1 of the Phase-3
  audit; #379).
- The data a `publickey` signature is checked over is now built in a
  buffer allocated once at its size. Growing it freed a copy of the
  session identifier without erasing it, against the server's own
  erasure intent; the session identifier is not a secret (AIR-010,
  #379).
- In account mode, the network server now checks each account's key
  file under `StrictModes` before reading it, as it checks
  `authorized_keys` in service-account mode. Only the launcher's check
  as root covered these files (AIR-015, #381).
- In account mode, the launcher now closes its copy of the listening
  socket once it has passed it to the network server (AIR-014, #381).
- Ending a session now kills the session's first process before its
  process group. A session killed before it made its own group could
  otherwise make one and start a process in it that the kill missed
  (AIR-013, #381).
- Once the server has sent its `CHANNEL_CLOSE`, it now closes a PTY
  session's terminal at once, so a process the command left on the
  terminal is hung up without waiting for the client's close. Until the
  client's close comes, channel requests now get no reply and no window
  credit is returned, as OpenSSH's server does (AIR-019, #382).
- The release's static-link check now fails when `readelf` or `otool`
  fails, or when `otool` lists no library, as it is documented to. A
  tool that failed let the check pass (AIR-026, #384).
- In account mode, the network server now joins a kernel session
  keyring of its own before it serves, as each session already does
  ([ADR-0094](docs/adr/0094-the-account-mode-network-server-joins-a-session-keyring-of-its-own.md)).
  It kept the keyring the launcher was started with: under the shipped
  unit, the unit's own, which root owns. Where only joining a keyring
  is denied, account mode now does not start, and says why in the
  journal. Where `keyctl` is blocked as a whole, as in a default Docker
  container, nothing changes (AIR-012, #391).

## [0.4.3] - 2026-12-05

A security release. It fixes two defects, both Low on the project's
scale and without an advisory: one that stage 1 of the Phase-3 audit
([RFC-0023](docs/rfcs/0023-the-phase-3-security-audit.md)) found, and
one that the review of a `0.4.2` fix found.

### Security

- On macOS, `quantumssh keygen` and the server now refuse a file on a
  volume that ignores ownership, which `mount` lists as `noowners`, as
  external disks and disk images often are
  ([ADR-0095](docs/adr/0095-refuse-a-trusted-file-or-private-key-on-a-macos-volume-that-ignores-ownership.md)).
  On such a volume `stat` reports an owner the system does not enforce,
  so `keygen`'s read-back of the private file
  ([ADR-0091](docs/adr/0091-keygen-refuses-a-private-file-another-user-could-read.md))
  and the StrictModes check passed files there that another local user
  may be able to read or change. The server also refuses a directory on
  such a volume on a trusted file's path
  (#370).

- The server re-keyed (ADR-0026) only while a channel was open and its
  command ran, not before the channel opened or while it awaited the
  client's `CHANNEL_CLOSE` (0.1.0 to 0.4.2). An `ssh -N` connection,
  which opens no channel, kept its first keys past the hour, and in
  those two states nothing stopped the 32-bit sequence number, the
  `chacha20-poly1305@openssh.com` nonce, from wrapping and reusing
  nonces. Only the authenticated client of that connection could send
  that many packets. The server now re-keys in every state until the
  channel is closed, a sequence number never wraps, and a re-key the
  client stalls until its sequence number runs out is disconnected
  (#371).

## [0.4.2] - 2026-12-04

A security release. It fixes the defects that the AI-assisted review of
`0.4.0`, stage 1 of the Phase-3 audit
([RFC-0023](docs/rfcs/0023-the-phase-3-security-audit.md)), found and the
maintainer confirmed. Five have an advisory, and each of those entries
names the releases it affects. Another control bounds each of the
others.

`v0.4.1` was tagged but not released. Its release run failed the macOS
conformance gate: that gate lists the account-mode cases it may skip,
since account mode needs Linux, and the list did not name the new
`account_service_uid_refused`. A failed release consumes its version
(RFC-0017 §4), so these fixes ship as `0.4.2`, with that case added to
the list.

### Security

- A session's account could stall the account-mode launcher, or keep a
  server thread spinning, by tracing its own session leader
  ([GHSA-8g6w-4fj5-qj6j](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-8g6w-4fj5-qj6j),
  [ADR-0090](docs/adr/0090-wait-for-a-session-leader-until-it-can-be-reaped.md)).
  A leader that exits while another process ptraces it can be reaped
  only once the tracer lets it go, and the wait for a session's exit
  ended at the exit itself.
  - In account mode (0.3.0 to 0.4.0), the launcher then blocked in its
    reap. No session started for any account, and the launcher ignored
    `SIGTERM` and the server's exit, until the tracer let go.
  - In service-account mode (0.1.0 to 0.4.0), the session's reap task
    spun on one core for as long as the tracer lived.

  The wait now ends once the leader can be reaped. At shutdown, the
  launcher waits at most 1 s for its killed leaders, and leaves a leader
  still hidden then to init. `kernel.yama.ptrace_scope` 2 or 3 prevents
  the case on older releases.

- In account mode (0.3.0 to 0.4.0), the time the server took to refuse a
  bare key told a listed user name from an unlisted one, before
  authentication
  ([GHSA-32rg-pjcm-j7qh](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-32rg-pjcm-j7qh)).
  A listed name's key file was scanned key by key, and an unlisted
  name's was empty, so the difference grew with the number of keys in
  the file. Over loopback it was about 2 µs at 1,000 keys and 20 µs at
  10,000. A bare key is now looked up by its blob among every listed
  account's keys, and the name only among the accounts that list it. The
  refusal of a key the name does not list reads no account's file, so it
  depends neither on whether the name is listed nor on the size of its
  file.

- `quantumssh keygen` (0.2.0 to 0.4.0) could leave a new private host
  key readable by another local user on a filesystem that does not keep
  file modes or owners, such as vfat
  ([GHSA-wwrr-q5pc-9pg6](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-wwrr-q5pc-9pg6),
  [ADR-0091](docs/adr/0091-keygen-refuses-a-private-file-another-user-could-read.md)).
  It set mode `0600` and printed the mode the filesystem reported,
  `0755` on vfat mounted with `umask=022`, but did not refuse it. The
  server refuses a group- or world-readable key at start, but by then
  the key was on disk. `keygen` now reads the private file's mode and
  owner back before it draws the key. It refuses a file another user
  could read or change, by a group or other read or write bit or by an
  owner other than the user who runs it, and leaves no file.

- Loading the host key (0.1.0 to 0.4.0) left copies of its private
  container in freed memory without erasing them
  ([GHSA-6gmr-4jrh-6h4x](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-6gmr-4jrh-6h4x),
  [ADR-0093](docs/adr/0093-read-the-host-key-only-from-a-regular-file-into-a-buffer-that-never-grows.md)).
  The file was read into a string that grew as it read, and the base64
  decoder first copied its whole input, without whitespace, into an
  ordinary buffer; threat model §4.3 says key material is erased after
  use. Reading that memory needs a separate defect or access to the
  process's memory. The file is now read into an erased buffer of its
  length, which never grows, and the PEM body and the decoder's buffers
  are sized up front and erased on drop. A host key
  that is not a regular file, such as a pipe, is now refused at start,
  and so is a key file whose length changes while it is read.

- An authenticated client could make the server's memory grow without
  bound (0.1.0 to 0.4.0) by sending empty `SSH_MSG_CHANNEL_DATA` on a
  session channel
  ([GHSA-g3xr-95v7-r65g](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-g3xr-95v7-r65g)).
  An empty message spends none of the window, so nothing bounded what
  it left behind. Before `exec`, `shell` or `subsystem`, each message
  was kept as its own buffer: over loopback, 8 million messages grew the
  process by 189 MiB. After a command on a PTY, each one left a zero
  credit queued for the window, about 5 MiB per 8 million. One process
  serves every connection, so running out of memory ended every user's
  sessions. Empty messages are now dropped on arrival, data received
  before a command is appended to one buffer that holds at most the
  window's bytes, and the bytes a command accepts are counted as one
  running total rather than queued per write.

- In account mode, an account whose UID is the network server's own
  could still authenticate, though the launcher refused every session
  it asked for. The account record read after a credential verifies
  now refuses that UID as it refuses 0
  (#360).

- In account mode, a session the launcher had started went on running
  when a later local step of its start failed, while the channel
  reported a failed spawn (exit status 127). The server now ends the
  session on every error after the launcher's `started`
  (#361).

- StrictModes now checks each directory on a trusted file's path for
  its owner, root or the user that checks it, as well as its mode, and
  checks the directories of the path as given, through each symlink, as
  well as those of the resolved path
  ([ADR-0092](docs/adr/0092-strictmodes-checks-each-directory-owner-and-the-path-as-given.md),
  #364). The server
  refuses at start a file below a directory a third user owns, or
  reached through a symlink in a directory others can write, and
  `quantumssh keygen` refuses such a path. The layout under
  `/etc/quantumssh` that `docs/deployment.md` describes is unchanged.

### Fixed

- The per-source accept rate (`accept_rate`) admitted more than its
  rate when the rate does not divide 1000: at 1001 per second, every
  connection within one millisecond gained a token. Each refill now
  credits its elapsed time once
  (#362).

### Changed

- The server identifies itself as `SSH-2.0-quantumssh`, without the
  release number (threat model §3.2.1). `quantumssh --version` still
  prints it (#363).
- The release workflow takes the SBOM artifact, made by third-party
  code on a runner of its own, as one regular file before it attests
  it (#353).

## [0.4.0] - 2026-12-03

Reproducible Linux tarballs. Anyone can rebuild the two Linux tarballs
from the release's tag, in a pinned container, and get the digests that
`SHA256SUMS` lists. The maintainer rebuilds them that way before
signing it
([RFC-0022](docs/rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md)).

This release also:
- wipes the stack below the key exchange, the key derivation and the
  host key;
- fuzzes the SFTP request handlers;
- moves to `curve25519-dalek` 5.1.0, past RUSTSEC-2026-0620.

### Added

- The two Linux release tarballs are reproducible bit for bit from the
  signed tag
  ([RFC-0022](docs/rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md),
  ADR-0078 to ADR-0082, #333).
  - `scripts/release/build.sh` builds each one from `git archive` of the
    commit, with empty Cargo and rustup homes, an emptied environment,
    remapped paths and the toolchain's `rust-lld`, and archives it
    deterministically. The release workflow builds with it.
  - `scripts/rebuild-release.sh` runs the same script in a container of
    a pinned `buildpack-deps:trixie` image. Anyone can rebuild a release
    with it and compare the tarball with `SHA256SUMS`
    (`docs/deployment.md` §1, step 4).
  - `scripts/verify-release.sh` rebuilds both Linux tarballs and
    requires the draft's bytes before the maintainer signs.
  - Every PR runs `reproducible (<target>)`, which compares a build on
    the release's runner with a container rebuild. Both entries are
    required checks.

- The SFTP request handlers are fuzzed
  ([ADR-0076](docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md),
  #270).
  - The `sftp_handlers` target serves each input to the SFTP helper's
    own `serve` as one session, over a fixed tree that it rebuilds before
    each input.
  - The handlers act on the filesystem with the paths the input names,
    so the target runs only in a disposable container of the gate image:
    no network, a read-only root, no capabilities, a non-root user, and
    a tmpfs as the only place the handlers can write. It refuses to
    start anywhere else.
  - `scripts/fuzz-confined.sh` runs it, in CI and on a maintainer's
    machine. The host checks the corpus and the artifacts that come out
    of the container before it writes them.
  - ci.yml replays its seeds and regressions on every PR, and fuzz.yml
    fuzzes it with the other targets.

### Changed

- The Linux binaries link with the toolchain's `rust-lld` instead of the
  machine's C compiler, and their panic messages name source paths
  under `/quantumssh/`, `/cargo/` and `/rustup/` instead of the build
  machine's (ADR-0078).
- Documentation: the SFTP helper is confined by its account alone, in
  both modes
  ([ADR-0077](docs/adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md),
  #324). Threat model §5.4.5 and §7, and `docs/deployment.md`'s "Account
  mode", say that an account whose shell is `nologin` cannot open a
  shell but still reaches every path its account can over SFTP.
  QuantumSSH has no counterpart to OpenSSH's `ChrootDirectory`.

### Security

- `curve25519-dalek` 5.1.0, past
  [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620).
  On its AVX-512 backend, 5.0.0 could miscompute a scalar multiplication
  on an attacker-chosen point. No QuantumSSH build selects that backend:
  none sets its `cfg`, `target-cpu=native` or the AVX-512 target
  features, so 0.3.0 and earlier releases do not run the affected code.
  The update clears the advisory that `cargo deny` reports.
- The key exchange, the key derivation and the host key wipe the stack
  below each operation
  ([ADR-0075](docs/adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md)).
  Before, they left secrets there:
  - every key exchange, the shared secret and both of its halves, and
    part of the session keys;
  - every signature, ML-DSA's `K`, part of the host key's private key;
  - loading the host key, its seeds.

  What changed:
  - `zeroize::zeroize_stack` clears 128 KiB after the exchange, 32 KiB
    after the exchange hash and each derivation, 256 KiB after each
    signature, and 1 MiB after loading the key, once.
  - The shared secret and the signing key live behind a `Box`, so moving
    them copies no secret.
  - Linux tests read the stack after each operation and fail if a secret
    is left there. Other tests fail if an operation reaches deeper than
    its wipe. CI runs both, by name, in the dev and the release profile
    (#286).

## [0.3.0] - 2026-11-27

Account mode, on Linux. Each connection logs in to an account the
operator lists, and its session runs as that account. A root launcher
starts the session, and the network server never runs as root
([RFC-0019](docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md),
[RFC-0020](docs/rfcs/0020-privilege-separation-root-launcher-and-session-helper.md)).

This release also:
- turns the interop gate into a conformance suite;
- fuzzes every pre-authentication parser continuously;
- wipes the stack below the transport ciphers.

### Added

- **The account-mode systemd unit**,
  `contrib/systemd/quantumssh-account-mode.service`
  ([ADR-0067](docs/adr/0067-account-mode-systemd-unit.md)).
  - **What differs from the reference unit:** it has no `User=` and no
    `NoNewPrivileges=`, and it passes `--require-account-mode`. It is
    installed under the reference unit's name.
  - **The release tarball ships it** next to the reference unit
    ([ADR-0073](docs/adr/0073-release-tarball-ships-the-account-mode-unit.md)).
  - **The systemd gate runs it** after the reference unit. It checks the
    refusal of a configuration without accounts, the session's identity,
    the three processes' identities, the refused reload, and the drained
    stop.
  - **`docs/deployment.md` gains an "Account mode" section:** set-up,
    file ownership, when a change takes effect, what a listed account
    exposes, and session keyrings.
- **Account mode, on Linux**
  ([RFC-0019](docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md),
  [RFC-0020](docs/rfcs/0020-privilege-separation-root-launcher-and-session-helper.md);
  #43).
  - **Selecting it.** A configuration that lists `[[account]]` entries
    selects account mode (ADR-0070). Each connection's user name then
    selects a listed account, and its session runs as that account.
  - **Authentication.**
    - A bare key authorizes only the accounts whose key files list it.
    - A certificate authorizes only the account its principals name.
    - An unlisted name fails as a wrong key does.
    - Once a credential verifies, the account's record is read from
      `/etc/passwd` and `/etc/group`. UID 0, or a record that no longer
      resolves, fails the login.
  - **Processes.**
    - The binary, started as root, is a single-threaded launcher that
      never reads the network (ADR-0066).
    - The network server runs as the service account `quantumssh`, with
      no supplementary groups, no capabilities and `no_new_privs`.
    - The launcher starts each session through the session helper.
  - **Audit.** `server.started` gains `identity_mode`. `auth.succeeded`,
    `exec.started` and `exec.finished` gain `account` in account mode.
  - **Configuration.** `--require-account-mode` refuses a configuration
    that lists no account. Account-mode errors have their own
    `server.config_error` class, `account_mode`.
  - **Tests.** The conformance suite gains twelve account cases
    (ADR-0068). They run as root in the gate image on every PR, and skip
    on the macOS release leg. They check:
    - the session's identity, login shell, terminal and privileges;
    - the audit fields and the exit status;
    - the kill when the client goes away;
    - SFTP ownership and a `nologin` account;
    - the refusals.

    CI also checks, as root, that the launcher stays root, that the
    server runs without privileges, and that a stop leaves nothing
    behind.
- The session helper of account mode
  ([ADR-0065](docs/adr/0065-session-helper-identity-change-checks-and-environment.md)),
  ahead of the launcher that starts it (#43).
  - **Identity.** The binary's `--quantumssh-internal-session` mode,
    started as root, becomes the session leader and takes the PTY when
    there is one. It sets the account's groups, GID and UID.
  - **Checks.** The real and effective IDs and the groups must read back
    as set. The permitted, effective and inheritable capability sets
    must be empty. `setresuid(0, 0, 0)` and `setresgid(0, 0, 0)` must
    fail. If any check fails, the helper exits with 127.
  - **The session.** The helper then runs the account's login shell, or
    the SFTP server in-process.
  - **Tests.** A new CI step runs it as root in a disposable container
    of the gate image (`tests/privsep/`). It checks the account's
    identity, groups, capabilities and home, and `exec`, `shell` and
    `sftp`. It also checks the refusals: a caller that is not root, a
    UID of 4294967295, and an inheritable capability that the drop
    does not clear.
- The launcher protocol of account mode
  ([ADR-0063](docs/adr/0063-launcher-protocol-seqpacket-socket-pair-ssh-wire-encoding.md)),
  ahead of the launcher that uses it (#43).
  - **What it covers.** `quantumssh-core::launcher` encodes and parses
    the records between the network server and the root launcher:
    `ready`, `start` and `end`, then `listener`, `started`, `refused`
    and `exited`.
  - **Bounds.** Every field is bounded, and a record is at most 36 KiB.
  - **Fuzzing.** The launcher's parser of server records is the only
    root-process parser of bytes another process chose. It gets the
    `launcher_request` fuzz target, with seeds from
    `scripts/fuzz-seeds.py`.
- Continuous fuzzing
  ([ADR-0060](docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)),
  run by cargo-fuzz with `--sanitizer none` on the pinned stable
  toolchain.
  - **Targets.** `fuzz/` has a target for every pre-authentication
    parser: the identification line, packet framing, KEXINIT, the hybrid
    init, sealed frames, the service request, the userauth request and
    the user certificate. A stateful `handshake` target drives the
    transport through the peer's `NEWKEYS`. SFTP framing and field
    parsing, terminal modes, and the channel layer's inbound messages
    and window arithmetic (#271) have targets too.
  - **Findings.** Any allocation over 64 MiB is a finding.
  - **CI.** `build (ubuntu-latest)` builds every target and replays its
    seeds and regressions. `fuzz.yml` fuzzes on PRs that touch the code,
    and daily on `main`. A finding is encrypted to the security key
    before it leaves the runner.
  - **Not covered yet.** The SFTP request handlers wait for OS-level
    confinement (#270).
- The OpenSSH interop gate is now a conformance suite
  ([ADR-0062](docs/adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md)).
  It has 43 cases, up from 15 checks: one for every behaviour that a
  document states and a stock OpenSSH client can reach, refusals included.
  - **Catalogue.** `tests/interop/CASES.md` lists each case and the
    document it checks. The run fails if a case is missing from it, if it
    lists a case that does not exist, or if a case did not report.
  - **Refusals assert their reason.** `negative_no_hybrid` used to pass on
    any failure, a server that was down included. It now asserts the
    client's "no matching key exchange method found".
  - **Skips are declared.** A case may skip only where its line and the
    workflow both allow it. Only the macOS release leg skips: four cases,
    because its client has no OpenSSL and no zlib.
  - **Where it runs.** On every PR and on every release artifact, as the
    gate did.
- Documentation: the threat model's §5.3.5 covers password
  authentication bypass, with CVE-2026-123158 ("sshole", OpenSSH 10.6p2)
  as its exemplar. QuantumSSH compiles no password authentication, so the
  class does not apply. The README's problem statement cites the same
  case.

### Changed

- Documentation: the threat model covers account mode
  ([ADR-0069](docs/adr/0069-threat-model-text-for-account-mode.md),
  [ADR-0072](docs/adr/0072-account-mode-documents-and-superseded-decisions.md)).
  - **§2.5 and §8.12:** a session runs as its listed account in account
    mode, and §8.12 now describes service-account mode only.
  - **§4.2:** a second boundary, between the network server and the
    launcher, says what the launcher trusts, what it checks, and what a
    compromised server reaches.
  - **§6.3:** a certificate logs in only to the account its principals
    name, and a new account-binding control.
  - **§7:** two residuals: a compromised network server, and the shared
    session keyring. ADR-0074 later narrows the second, as listed under
    Security.
  - **§2.7, §3.2.1, §3.2.4 and §5.4.5** are scoped to the two modes.
  - **Status notes:** ADR-0016, 0029, 0038, 0041, 0043 and 0050 each
    gain the note that ADR-0072 §3 gives them.
  - **`README.md` and `CLAUDE.md`** stop describing §8.12 as open in
    every mode.
- The OpenSSH 10.6p1 interop gate and the systemd test, on pull requests
  and in the release workflow, run in a published gate image instead of
  installing their client from snapshot.debian.org on every run
  ([ADR-0059](docs/adr/0059-gate-image-published-to-ghcr.md)). Outages
  of that service had failed unrelated runs, the `v0.2.0` gates among
  them.
  - `gate-image.yml` builds the image natively for `amd64` and `arm64`,
    from the same pin
    ([ADR-0048](docs/adr/0048-openssh-interop-client-on-debian-forky.md)),
    and its build asserts `ssh -V`. On a pull request it only builds; on
    `main` it also publishes and attests the image.
  - It is public as `ghcr.io/gonzafg2/quantumssh-gate`, with the Debian
    source package of everything in it in
    `ghcr.io/gonzafg2/quantumssh-gate-sources`.
  - `tests/gate-image/verify.sh` checks the pinned digest's attestation
    on the runner host before any gate runs the image.
- Dependencies: `ml-kem` 0.3.4, `rustix` 1.1.6 and `aes` 0.9.4, patch
  updates, and `toml` 1.2.1, a minor update.
- The `SSH_MSG_SERVICE_REQUEST` and `SSH_MSG_USERAUTH_REQUEST` parsing
  moved out of the transport's async stage methods into pure functions,
  with no change in behaviour, so the fuzzer reaches them (ADR-0060 §3).
  The `authorized_keys` and `trusted_user_ca_keys` loaders now read the
  file, then parse its content. The channel layer's inbound messages,
  and its window arithmetic, moved out of its handlers the same way
  (#271).
- Documentation: the threat model's §4.3 states where key erasure
  stops. It reaches the values that hold a key, and not the short-lived
  copies a primitive crate or the compiler leaves on the stack. The
  transport ciphers wipe theirs, as listed under Security; the key
  exchange, the host-key signature and the key derivation are not
  covered (#286).
- Documentation, from the conformance suite:
  - `docs/deployment.md` §3 says that `ssh-keyscan` cannot fetch the host
    key, because it does not negotiate strict-kex, and how to trust the
    key from its `.pub` line instead.
  - Threat model §5.3.1 states the authentication budget: 12 requests per
    connection, the twelfth ending it with code 11.
  - ADR-0023 has an erratum: once a session is open, a forwarding channel
    gets "administratively prohibited", not "unknown channel type".

### Security

- **Account mode: each session joins its own kernel session keyring**
  ([ADR-0074](docs/adr/0074-each-account-mode-session-joins-its-own-session-keyring.md),
  [#299](https://github.com/gonzafg2/quantumssh/issues/299)).
  - **The gap it closes.** Before, every session of every listed account
    shared the unit's keyring, and so did the network server. A key that
    one session linked into `@s` was within reach of the others.
  - **How.** After the identity change, the session helper calls
    `keyctl(KEYCTL_JOIN_SESSION_KEYRING, NULL)`. Where `keyctl` is
    blocked as a whole, as under a default Docker seccomp profile, the
    session goes on, since it cannot reach any keyring either. Where only
    the join is denied, the session fails.
  - **The call** goes through the new dependency `keyutils-raw` 0.4.0,
    which brings `log` and `uninit` with it.
  - **The systemd gate checks the isolation,** and so does the
    conformance case `account_own_keyring`. A session of one account
    cannot find or read another account's key, and neither can the
    service account.
- The first `SSH_MSG_USERAUTH_REQUEST` fixes the user name for the
  connection. A later request that names another user ends the
  connection with `SSH_DISCONNECT_PROTOCOL_ERROR`, before its method is
  acted on, as OpenSSH does
  ([RFC-0019](docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md)
  §2). It holds in every mode, and it lands ahead of account mode, which
  uses the name to select an account (#43).
- The ChaCha20 cipher objects built for each packet are erased when
  dropped. Their state holds the session key words and their buffer
  holds keystream, and both were dropped as they were: the workspace
  had not enabled the `zeroize` feature of `chacha20` or of `cipher`
  (#277).
- The transport ciphers wipe the stack below each operation
  ([ADR-0061](docs/adr/0061-wipe-the-stack-below-the-transport-ciphers.md)).
  Before, every path left key material there: the default cipher left
  both session keys after a key exchange and part of them after each
  packet, and AES-GCM left its key schedule.
  - `zeroize::zeroize_stack` clears 16 KiB after `new`, `seal`, `open`
    and ChaCha20's `body_len`.
  - Both cipher states live behind a `Box`, so moving a cipher copies no
    key.
  - A Linux test reads the stack after each operation and fails if a key
    is left there. CI also runs it with the software AES backend (#277).

## [0.2.0] - 2026-11-04

The first release with prebuilt binaries. Every binary is built, tested on
its own bytes and attested by the project's release workflow, and the
maintainer signs its checksums
([RFC-0017](docs/rfcs/0017-alpha-distribution.md)).

### Added

- Prebuilt binaries for Linux `x86_64` and `aarch64` (static, musl) and
  for macOS arm64. Each release also carries a CycloneDX SBOM,
  `SHA256SUMS` and `SHA256SUMS.asc`:
  - a tag-triggered workflow of least-privileged jobs builds them
    ([ADR-0053](docs/adr/0053-release-workflow.md));
  - the OpenSSH 10.6p1 interop gate, and on `x86_64` the systemd test,
    run on the exact tarballs, on `x86_64`, `aarch64` and macOS, before
    anything is attested ([ADR-0055](docs/adr/0055-interop-gate-on-published-artifacts.md));
  - each tarball and the SBOM carry a build-provenance attestation
    (SLSA Build Level 2);
  - the maintainer signs the recomputed `SHA256SUMS` with the project
    PGP key's primary
    ([ADR-0057](docs/adr/0057-release-signing-with-the-project-pgp-key.md));
  - the release is immutable
    ([ADR-0054](docs/adr/0054-release-artifact-integrity.md)).
- `v*` tags can be created only by the repository admin, and never moved
  or deleted (two repository rulesets, ADR-0053 §4).
- `_release-key.quantumssh.org`, a DNSSEC-signed TXT record holding the
  current release-key fingerprint, checked with `delv` (ADR-0057).
- Documentation:
  - `docs/deployment.md` downloads and verifies a release;
  - it lists where each platform gets the OpenSSH 10.6 client;
  - it covers WSL2 and the Homebrew single-user evaluation path;
  - `SECURITY.md` has the release verification recipe, including the
    one after a key compromise.
- `quantumssh keygen <PATH>` writes a new `ssh-mldsa44-ed25519` host key
  and its `.pub` file, so a server host no longer needs OpenSSH 10.6 to
  create one. It refuses an existing file, a symlink, and a directory the
  server would refuse to read from. It creates the private file at `0600`
  from the start and prints the fingerprint `server.started` logs. The
  interop gate checks that `ssh-keygen` 10.6 reads the key back and that a
  server started with it serves the stock client
  ([RFC-0018](docs/rfcs/0018-host-key-generation.md),
  [ADR-0058](docs/adr/0058-quantumssh-keygen-subcommand.md)).
- `scripts/verify-download.sh vX.Y.Z` checks the signature on a
  release's `SHA256SUMS`. It imports every key the pin set
  `keys/release-keys.txt` lists, and passes a signature by the current
  release key only if no revoked, bad or expired status appears. A
  retired key passes only for a release whose immutable record GitHub
  timestamped inside the key's window, with `SHA256SUMS` and its
  signature being that release's recorded assets. A revoked key always
  fails. Every line of `SHA256SUMS` must name an asset of the version
  being checked ([ADR-0054](docs/adr/0054-release-artifact-integrity.md)
  §6–§7).
- `scripts/verify-release.sh vX.Y.Z <dir>` is the maintainer's check of a
  release draft before signing it. It checks the tag's signature against
  the pin set of `origin/main` and that the tag's commit is on `main`. It
  requires the draft to hold exactly the five expected assets, and each
  tarball and the SBOM to pass `gh attestation verify` for the tag's
  commit. `SHA256SUMS` recomputed from those files must be
  byte-identical, and it must equal the digests the four gates tested.
  `--publish` repeats the asset check with the uploaded signature, and
  requires immutable releases to be on
  ([ADR-0054](docs/adr/0054-release-artifact-integrity.md) §4).

## [0.1.0] - 2026-11-02

### Added

- User certificates: OpenSSH user certificates for Ed25519 keys
  (`ssh-ed25519-cert-v01@openssh.com`) log in when a CA listed in the
  new optional `[auth] trusted_user_ca_keys` file signed them for the
  requested user name and they are within their validity window. The
  first cut honours no critical options, so a certificate with one is
  refused, and `permit-pty` decides whether the session may allocate a
  PTY ([ADR-0050](docs/adr/0050-accept-openssh-user-certificates.md)).
  `auth.succeeded`, `exec.started` and `exec.finished` carry
  `cert_key_id`, `cert_serial`, `cert_ca_fingerprint` and
  `cert_principal` on certificate sessions only
  ([ADR-0051](docs/adr/0051-certificate-audit-fields.md)).
- systemd integration: the server sends `READY=1` once it listens and
  `STOPPING=1`, with a stop timeout that covers the drain, when a
  shutdown starts (`Type=notify`, implemented on the standard library
  without `libsystemd`). A reference unit,
  `contrib/systemd/quantumssh.service`, and an operator guide,
  `docs/deployment.md`, cover the service account, the file layout,
  port 22 and the stop semantics. CI runs the unit under a real
  systemd ([ADR-0043](docs/adr/0043-systemd-notify-service-and-reference-unit.md)).
- SFTP: `sftp` and `scp` (which uses SFTP by default) work through
  QuantumSSH's own SFTP version 3 server, a helper mode of the
  `quantumssh` binary with OpenSSH's 256 KiB packet bound and the
  `posix-rename`, `fsync`, `limits` and `expand-path` extensions. Files
  are reached as the service account, starting in its home directory,
  with no confinement until Phase 3
  ([RFC-0013](docs/rfcs/0013-sftp-subsystem.md),
  [ADR-0041](docs/adr/0041-sftp-v3-server-in-a-re-exec-helper.md)).
- `exec.finished` carries `bytes_received` and `bytes_sent`, the channel
  payload bytes moved in each direction, for every request type
  ([ADR-0042](docs/adr/0042-exec-finished-channel-byte-counts.md)).
- Interactive sessions: `pty-req`, `shell` and `window-change` on the
  session channel. The shell runs on a pseudo-terminal whose slave is
  owned by the service account with mode `0600`, as a session leader
  with the slave as its controlling terminal, through a re-exec helper
  mode of the `quantumssh` binary (no first-party `unsafe`). `shell`
  without a PTY runs on pipes
  ([ADR-0038](docs/adr/0038-phase-2-interactive-pty-sessions.md)).
- The `exec.started` and `exec.finished` audit events carry two new
  fields, `request_type` (`"exec"` or `"shell"`) and `pty` (a boolean).
  A shell session is an `exec` event whose `command` is empty
  (ADR-0038 §9).

### Changed

- **Breaking for clients and host keys:** the host key is the composite
  post-quantum `ssh-mldsa44-ed25519` (ML-DSA-44 with Ed25519; a host
  signature is valid only when both halves verify), and it is the only
  host-key algorithm offered. Clients need OpenSSH 10.6 or later, and
  older ones fail with "no matching host key type". Generate the host
  key with `ssh-keygen -t mldsa44-ed25519`; an `ssh-ed25519` host key
  stops the server with `invalid_host_key`. Clients that trusted the
  old Ed25519 host key must remove it from `known_hosts`. User keys
  stay `ssh-ed25519`, and `server-sig-algs` still names it
  ([RFC-0012](docs/rfcs/0012-composite-host-key-cutover.md),
  [ADR-0047](docs/adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md),
  with ML-DSA from `ml-dsa` 0.1.2 under
  [ADR-0035](docs/adr/0035-ml-dsa-crate-rustcrypto.md)).
- `trusted_user_ca_keys` accepts `ssh-mldsa44-ed25519` CAs only; an
  `ssh-ed25519` CA line stops the server with
  `invalid_trusted_user_ca_keys`. Certified user keys stay Ed25519
  ([ADR-0050](docs/adr/0050-accept-openssh-user-certificates.md) §4).
- The OpenSSH interop gate runs OpenSSH 10.6p1 from Debian forky, and
  checks that the composite host key is negotiated and that a client
  limited to `ssh-ed25519` is refused
  ([ADR-0048](docs/adr/0048-openssh-interop-client-on-debian-forky.md)).
- The JSON log is now the audit-log schema, version 1
  ([RFC-0014](docs/rfcs/0014-audit-log-schema-v1.md),
  [ADR-0046](docs/adr/0046-audit-log-schema-v1-supersessions-and-encoder.md)):
  one flat object per line with `schema_version`, `timestamp`, `level`,
  then `event` for a catalogue record or `message` for a diagnostic,
  `peer_addr` inside a connection, and the event's fields at the top
  level. Every catalogue event is on the audit tier, so `RUST_LOG` no
  longer removes `server.started`, `server.config_error`,
  `connection.*` or `kex.completed`. Strings escape every control
  character (C0, DEL and C1) as `\u00XX`. **Migration for existing JSON
  consumers:**
  - `fields.message` becomes `event` (or `message` for a diagnostic);
  - `span.peer_addr` becomes `peer_addr`, and there is no `target`,
    `span` or `spans`;
  - `server.config_error`'s `message` splits into `class` and `error`,
    and gains `config_file`, as does `server.started`;
  - the override log line becomes the `server.config_override` event,
    whose `key` is the TOML path (`server.listen`, …).

- A remote command killed by a signal on RFC 4254 §6.10's list (`ABRT`,
  `ALRM`, `FPE`, `HUP`, `ILL`, `INT`, `KILL`, `PIPE`, `QUIT`, `SEGV`,
  `TERM`, `USR1`, `USR2`) is now reported with `exit-signal` instead of
  `exit-status` 128 + n. OpenSSH's `ssh` does not parse `exit-signal`,
  so it now exits with 255 in that case. Other signals still report
  128 + n, and the audit `exit_status` keeps 128 + n for every signal
  ([ADR-0038](docs/adr/0038-phase-2-interactive-pty-sessions.md) §8).
- The config file is parsed with `toml` 1.1 instead of `basic-toml`,
  which RustSec marks unmaintained
  ([RUSTSEC-2026-0374](https://rustsec.org/advisories/RUSTSEC-2026-0374.html)).
  A `schema_error` now points at the offending key rather than its
  table, and its wording changes. The class does not change, and the
  message stays on one line with no excerpt of the file
  ([ADR-0044](docs/adr/0044-toml-replaces-basic-toml-config-parser.md)).

### Fixed

- A configuration integer above 2⁶³ − 1, such as
  `handshake_timeout = 9223372036854775808`, is now refused as a
  `schema_error`, like a zero. TOML caps integers at 64-bit signed, but
  the parser read a larger value into the unsigned fields. The
  `version_unsupported` message no longer calls a version below the
  supported ones "newer"
  ([RFC-0016](docs/rfcs/0016-config-schema-v1.md)).
- Audit events (`auth.*`, `exec.*`, `kex.failed`, `rekey.completed`) now
  carry the connection's `peer_addr`, as ADR-0024 states. The audit
  layer filtered out the `connection` span along with every other
  non-audit record, so those records had no source address
  ([ADR-0024](docs/adr/0024-phase-1-log-event-schema.md)).
- The authentication request that exhausts the attempt budget now
  emits `auth.failed` like every other failure, before the disconnect.
  Before, the twelfth failure, which is the one that ends the
  connection, left no audit record, only a diagnostic line that
  `RUST_LOG` could suppress
  ([ADR-0024](docs/adr/0024-phase-1-log-event-schema.md)).
- `exec` and `shell` commands, on pipes or on a PTY, now start in the
  service account's `$HOME`, as RFC-0002's execution contract states.
  Before, they inherited the directory the server was started from,
  which is `/` under systemd. They fall back to `/` when `HOME` is
  unset or not a directory
  ([RFC-0002](docs/rfcs/0002-threat-model-phase1-uid-model-and-non-goal.md)).
- An `accept()` error no longer ends the server. At the default limits
  this happened around 200 concurrent `exec` sessions under a
  1024-descriptor limit. Errors are now handled by kind:
  - A pending connection that failed (reset, aborted, or a network
    error) is skipped at once.
  - Any other error pauses accepting for one second while live
    sessions keep running. This covers running out of file descriptors
    or buffers, and a security-module denial.
  - Only a broken listening socket (`EBADF`, `ENOTSOCK`, `EINVAL`)
    still ends the server, so that a service manager can restart it.

  ([#200](https://github.com/gonzafg2/quantumssh/issues/200)).

### Security

- An `authorized_keys` line that carries options (`from=`, `command=`,
  `restrict`, …) now stops the server at startup with
  `server.config_error`. Before, the options were ignored and the key
  loaded unrestricted. No option is enforced yet: remove the line, or
  remove its options to grant the key unrestricted access on purpose
  ([ADR-0040](docs/adr/0040-refuse-authorized-keys-options-until-enforced.md),
  [#183](https://github.com/gonzafg2/quantumssh/issues/183)).
- `ctutils` 0.4.6, which `aes-gcm` and the ML-KEM stack use: before
  0.4.4, mask generation and `u128` comparisons were not constant-time
  ([RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html)).
- `tokio` 1.51.6
  ([RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386.html),
  `AsyncFd` I/O safety). The server's uses were already sound, because
  each `AsyncFd` owns its descriptor.

## [0.0.1] - 2026-07-20

### Added

- `docs/threat-model.md` — Implementation PR for [RFC-0001](docs/rfcs/0001-threat-model-actor-project-maintainer-compromise.md):
  added §3.2.6 (Project maintainer compromise, Moderate–High), split
  §5.5.2 into 5.5.2.a (upstream dependency) and 5.5.2.b (maintainer
  compromise), updated §6.4 to drop the unsupported "Signed releases"
  phrase and add per-control actor scoping, added the single-maintainer
  residual to §7, and added §8.11 (endpoint hardening OOS). Removed
  the §3.2.5 "long-lived implants in the maintainer's development
  environment" clause (now subsumed by §3.2.6). Removed the stale
  `russh` mention from §3.3 (QuantumSSH does not depend on `russh`;
  see RFC-0003).
- `docs/threat-model.md` — Implementation PR for [RFC-0002](docs/rfcs/0002-threat-model-phase1-uid-model-and-non-goal.md):
  appended **Phase-bounded reality** paragraph to §2.5 (Command
  execution authority) clarifying that per-user UID isolation is the
  Phase-3 target; in Phase 1 commands run under the service account's
  UID and the gap is documented in §8.12. Added both `authenticated_identity`
  and `executing_uid` fields to §2.7 (Audit record) so the gap is
  operationally checkable in logs. Added §8.12 (Per-user UID isolation
  until Phase 3) as a closure-conditioned temporary non-goal with a
  reference to RFC-0002 and ADR-0016. §8.11 now has its full content
  (from the RFC-0001 Implementation PR). Closes the open implementation
  items of RFC-0002.
- `docs/adr/0020-phase-1-ci-openssh-interop-gate.md` (Proposed)
  records the hard CI interop gate from RFC-0003, resolving its
  unresolved question 4 in favour of pinning. Every PR must drive a
  real OpenSSH 10.x client through connect/auth/exec/close against
  `quantumssh`, run in a Debian trixie container (OpenSSH 10.0p1-7)
  because `ubuntu-latest` ships only 9.6p1. The OpenSSH bits are
  explicitly pinned (image referenced by digest and `openssh-client`
  installed at an explicit version from a frozen source — the
  `debian:trixie-slim` tag alone is mutable and would still drift): an
  upstream wire-format change never silently reddens an unrelated PR,
  and pin bumps land as their own reviewed "OpenSSH version bump" PR.
  Enforces the
  `openssh_smoke` / `openssh_verbose_kex` / `negative_no_hybrid` HARD
  subset; defers `cargo-fuzz` to Phase 3 (lightweight `proptest` is
  the non-blocking complement). The interop job is wired up in the
  first-crate PR, at which point the ADR advances to Accepted.
- `docs/adr/0019-phase-1-ml-kem-crate-rustcrypto.md` (Proposed)
  selects `RustCrypto/ml-kem` 0.3.0 as the Phase 1 ML-KEM-768
  implementation, per RFC-0003. Chosen for being pure-Rust with no
  `unsafe` on the exposed surface (compatible with the workspace
  `unsafe_code` lint, including the planned `"forbid"` promotion in
  ADR-0018), the path `russh` 0.59 itself adopted (PR #660, so the
  stack does not diverge if RFC-0003's Option B fallback is taken),
  Apache-2.0 OR MIT, ACVP-conformant to FIPS 203 final, `zeroize`-
  capable, and MSRV-compatible (1.85 ≤ 1.92). Names `libcrux-ml-kem`
  0.0.8 as the fallback under two triggers (a formal-verification
  requirement, or OpenSSH byte-parity), with its costs pre-recorded.
  Rejects `aws-lc-rs`, `liboqs-rust`, `pqcrypto-mlkem` (all FFI/C),
  and `fips203` (stalled, single-contributor). Records the honest
  residual: no Rust ML-KEM crate has an independent professional audit
  as of mid-2026. Advances to Accepted when the first crate lands.
- `docs/adr/0018-phase-1-unsafe-code-forbid-workspace.md` (Proposed)
  records the decision to promote `unsafe_code` from `"deny"` to
  `"forbid"` in `[workspace.lints.rust]`, implementing the resolution
  RFC-0003 reached on its unresolved question 2 (promote immediately).
  `forbid` removes the `#[allow(unsafe_code)]` escape hatch that `deny`
  leaves open, so no future commit can silently reintroduce first-party
  `unsafe`. The constraint binds first-party code only; the audited
  pure-Rust primitive crates RFC-0003 relies on keep their own
  internal `unsafe`. The `Cargo.toml` flip lands with the first Phase 1
  crate (the lint has no effect on today's empty workspace), at which
  point the ADR advances to Accepted.
- `docs/adr/0017-phase-1-workspace-topology-two-crates-flat.md` (Proposed)
  records the Phase 1 workspace shape derived from
  RFC-0003: two crates in a flat `crates/` layout —
  `crates/quantumssh` (thin binary entrypoint) and
  `crates/quantumssh-core` (the server library). Rejects both the
  mono-crate option (the marginal cost over it is one extra
  `Cargo.toml`, bought back in testability and an entrypoint/logic
  edge) and premature four-to-five-crate fragmentation (matklad
  large-workspaces guidance plus `russh` reverting its own
  `russh-keys` split). The library is `publish = false` until Phase 3+;
  `Cargo.lock` appears at the first binary commit, satisfying the
  ADR-0011 `audit.yml` predicate and self-disabling the
  workspace-empty CI guards. Advances to Accepted when the first
  Phase 1 crate lands.
- `docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md` (added as
  Draft; promoted to Accepted in the same Unreleased cycle — see
  **Changed** below)
  proposes that Phase 1's SSH-2 transport, KEX, authentication, and
  channel layers be implemented greenfield on top of audited
  cryptographic primitive crates (`ml-kem`, `x25519-dalek`,
  `ed25519-dalek`, `chacha20poly1305`, `aes-gcm`, `sha2`, `hmac`),
  rather than depending on the `russh` crate. The choice is
  scored against the five MANIFIESTO commitments and against
  threat-model §3.2.6 (RFC-0001 maintainer-compromise actor). The
  `russh`-with-maximum-mitigations path is named as Option B (a
  documented fallback if a future constraint forces the trade), and a
  narrow hybrid (Option C — use `ssh-key` for `authorized_keys`
  parsing only, greenfield everything else) is named as a documented
  extension. The RFC supersedes the *"tentatively `russh`"* wording
  in `README.md` §Roadmap if accepted; the README amendment is a
  follow-up PR, not bundled here.
- `docs/adr/0016-phase-1-service-account-uid-model.md` (Proposed)
  records the operational counterpart to RFC-0002: `quantumsshd` will
  run in Phase 1 as a dedicated non-root service account
  (`quantumssh:quantumssh`), never holding `root`, never calling
  `setuid`/`setgid`/`initgroups`/`chroot`, and never integrating with
  PAM. Commands inherit the service account's UID/GID and a sanitised
  environment. The `executing_uid` audit field (RFC-0002 §2.7) is
  populated by `nix::unistd::Uid::current()`; in Phase 1 the value is
  a per-process constant, and the schema is forward-compatible with
  the Phase 3 per-user value. The ADR depends on the merge of
  RFC-0002 and advances from Proposed to Accepted when Phase 1
  implementation begins.
- `docs/rfcs/README.md` and `docs/adr/README.md` codify the project's
  one-decision-per-file convention. Each RFC addresses a single
  shape-determining decision; the implementing subsidiary decisions
  (workspace topology, dependency version pins, configuration
  parameters) are split into separate ADRs that cite the RFC, never
  packaged inside the RFC itself. ADRs in turn record a single
  decision each. The reasoning is reviewability: a reader of an RFC
  must be able to identify the decision in one sentence and the
  alternatives as a list, and a substantive objection to one half of
  a packaged RFC would otherwise block the other half from landing.
- `docs/rfcs/README.md` also documents the project's tracking
  convention: RFCs reference the Phase-level GitHub issue (e.g. `#9`
  for Phase 1) in their `Roadmap issue:` field rather than create a
  per-RFC tracking issue. The roadmap in `README.md` plus the
  Phase-level issues are the single tracking surface; discussion of a
  specific RFC happens on its pull request. RFC-0001's per-RFC
  tracking issue (`#20`) predates this convention and remains as a
  historical record; it is not retroactively replaced.
- `docs/rfcs/0000-template.md` renames its `Tracking issue:` field to
  `Roadmap issue:` with default guidance to cite the Phase-level
  issue.
- Initial project scaffolding, governance documents, contribution
  guidelines, license, and CI/CD configuration.
- Project security PGP key published at `keys/security.asc`
  (Ed25519 + Curve25519, fingerprint
  `66DB5100B0700E4AE051971F9A8DFF06AFD25B24`, expires 2028-05-09).
  The `<TBD>` placeholder in `SECURITY.md` is replaced with the
  fingerprint metadata and verified-import instructions.
- `docs/rfcs/0002-threat-model-phase1-uid-model-and-non-goal.md`
  (Draft) proposes two coupled threat-model refinements: (a) a
  Phase-bounded paragraph appended to §2.5 (Command execution
  authority) clarifying that the *"authority on the host as the
  authenticated user"* goal is the Phase 3 target, and (b) a new
  §8.12 (Out of scope) entry naming *"Per-user UID isolation until
  Phase 3"* as a temporary, closure-conditioned non-goal. The closure
  condition is a follow-up Phase 3 RFC (TBD), so the non-goal is
  auditable as temporary rather than permanent. The RFC also proposes
  adding `executing_uid` as a first-class field of the §2.7 audit
  record so the Phase-1 UID gap is operationally checkable in logs by
  the operator.

### Changed

- `docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md` advances
  from Draft to **Accepted** (2026-06-10, lazy consensus — the 14-day
  comment period closed with no substantive maintainer objection). The
  decision is now binding: Phase 1's SSH-2 transport, KEX,
  authentication, and channel layers are implemented greenfield on
  audited primitive crates; `russh` is **not** a dependency and becomes
  a reference implementation only. The RFC's four unresolved questions
  are resolved at acceptance: (1) the upstream `russh` fuzz-harness
  contribution is deferred until Phase 1 gains a second contributor;
  (2) `unsafe_code = "forbid"` is enforced workspace-wide from the
  first crate's first line; (3) the hybrid Option C is *not* promoted
  to co-equal, staying a named narrow extension; (4) CI pins a specific
  OpenSSH version for the interop gate and treats version bumps as
  their own reviewed PR. The four follow-up ADRs the RFC named
  (workspace topology, `unsafe_code = forbid`, `RustCrypto/ml-kem`
  selection, CI interop gate) are now unblocked.
- Issue [`#9`](https://github.com/gonzafg2/quantumssh/issues/9) (Phase 1
  / Hito 1) reconciled with RFC-0003: the `russh` dependency framing is
  removed, the crate layout moves to `crates/quantumssh` (binary) +
  `crates/quantumssh-core` (library), and the acceptance criteria are
  preserved unchanged per RFC-0003 §"Acceptance criteria stay as issue
  #9 defines them".
- `docs/rfcs/0001-threat-model-actor-project-maintainer-compromise.md`
  advances from Draft to **Accepted** (2026-06-10, lazy consensus —
  the 14-day comment period closed with no substantive maintainer
  objection). The five unresolved questions are resolved at
  acceptance: (1) the §5.5.2 refinement uses the a/b sub-heading
  layout as proposed; (2) §3.2 stays qualitative with no likelihood
  ratings; (3) the hardware-backed signing key is deferred to its own
  future ADR; (4) reproducible builds are committed to as a Phase 3
  direction only, with the exact form deferred to a dedicated RFC; (5)
  the §6.4 "Signed releases and" phrase will be dropped in the
  Implementation PR, with the signed-release mechanism itself deferred.
  Acceptance records the decision; the `docs/threat-model.md` edits
  will land in the (still TBD) Implementation PR.
- `docs/rfcs/0002-threat-model-phase1-uid-model-and-non-goal.md`
  advances from Draft to **Accepted** (2026-06-10, lazy consensus —
  the 14-day comment period closed with no substantive maintainer
  objection). The four unresolved questions are resolved at
  acceptance: (1) §8.12 stays Phase-anchored with no calendar date,
  the closure condition (Phase 3 privsep RFC + landing) being the
  anchor; (2) Phase 1 documents the single-user assumption rather than
  enforcing it with launch-time refusal heuristics; (3) the audit
  field is named `executing_uid`, matching the merged ADR-0016; (4)
  the `executing_uid` addition rides with this RFC and is not split
  into its own RFC. Acceptance records the decision; the
  `docs/threat-model.md` edits will land in the Implementation PR. This
  unblocks ADR-0016 (operational counterpart) to advance from
  Proposed to Accepted when Phase 1 implementation begins.
- `README.md` §"Roadmap" no longer carries per-Phase calendar
  estimates. The previous wording — *"We expect Phase 1 to take weeks.
  Phase 2, months. Phase 3, a year or more."* — was an implicit
  schedule commitment that invited scope/quality compromises whenever
  a phase's actual work outgrew the estimate. The replacement reads:
  *"Each phase ships when it is ready, not on a calendar. We do not
  estimate Phase durations: the schedule is a function of
  correctness, scrutiny, and community formation, and committing to a
  timeline would invert the priority. We are not in a hurry.
  Cryptographic infrastructure earns trust slowly."* The high-level
  ambitions in `MANIFIESTO.es.md` §"Cómo medimos el éxito" (year-one /
  year-two / year-five outcomes) are deliberately kept; they are
  ambitions, not scope estimates, and removing them would weaken the
  project's stated direction.
- `README.md` Phase 1 roadmap entry now cites the GitHub issue
  tracking it (`#9`), matching the discoverability pattern already
  applied to Phase 0 by the previous CHANGELOG entry.
- `docs/infrastructure.md` "Calendar of time-bound actions" no longer
  lists the 2026-07-10 HSTS preload submit-or-skip decision as a
  pending entry. That decision was resolved ahead of schedule on
  2026-05-11 by ADR-0014 (submission completed). A short note below
  the calendar records the resolution and points at the ADR for
  context, so a future reader auditing the project's calendar drift
  finds the explanation in the same section.
- `README.md` Phase 0 roadmap entry updated to reflect actual status:
  `Manifesto, README, governance model` marked complete; threat model
  document and the `russh` decision marked in-progress with pointers
  to the tracking issues; and a short paragraph added recognising the
  supporting infrastructure (DNS/DNSSEC, HSTS preload, project PGP,
  branch protection, CI scaffolding) and the 16-ADR catalog as Phase 0
  deliverables alongside the originally listed three. Phase 0 header
  changed from `(in progress)` to `(mostly complete)`. Phase 1+ entries
  unchanged.
- Email aliases for `quantumssh.org` are live: `security@quantumssh.org`
  and `conduct@quantumssh.org` accept and forward correctly. The
  apex and `www.quantumssh.org` redirect (HTTP 301) to the GitHub
  repository, preserving the request path. The "DNS not yet provisioned"
  caveat in `SECURITY.md` has been removed.
- New `docs/operations.md`: a verification guide that lets external
  observers check the project's DNSSEC chain, TLS posture, CAA whitelist,
  PGP fingerprint, signed-commit history, and `main` branch protection
  end-to-end without any special access. Includes a Mermaid diagram of
  the DNS trust chain.
- New `docs/infrastructure.md`: a public overview of the project's
  supporting infrastructure (DNS, TLS, email, signing, repository
  hardening, CI scaffolding), with rationale for each non-obvious
  configuration choice. Complements `docs/operations.md`, which
  describes how to verify these configurations externally. Includes a
  service-topology Mermaid diagram. `README.md` and `docs/operations.md`
  cross-link to it.
- Architecture Decision Record (ADR) system introduced under
  `docs/adr/` with `README.md` describing process, a MADR-style
  template, and ADRs 0001-0011 backfilling the Phase 0 decisions
  (DNS host, registrar, HSTS preload deferral, DMARC `p=none`, PGP
  two-year expiry, SSH-not-GPG commit signing, CAA whitelist scope,
  branch protection with zero approving reviews, virtual workspace
  in Phase 0, toolchain pinning, CI workflow gating via two narrow
  workspace-state predicates — `tomllib`/`workspace.members` for
  `ci.yml` and `deny.yml`, `Cargo.lock` presence for `audit.yml`).
  `docs/infrastructure.md` now cites these ADRs rather than inlining
  rationale, and `GOVERNANCE.md` documents the RFC-vs-ADR boundary.

### Fixed

- `docs/adr/0011-ci-guards-workspace-state.md` and the corresponding
  "CI guard implementation note" in `docs/infrastructure.md`
  incorrectly described all three CI workflows as using a single
  shared `tomllib`/`workspace.members` predicate. In reality
  `audit.yml` is gated on `Cargo.lock` presence (matching what
  `cargo-audit` actually needs), while `ci.yml` and `deny.yml` are
  gated on the `tomllib` member count. Both documents now describe
  the two-predicate split accurately. ADR-0011's title and
  alternatives section are updated accordingly.
- `docs/adr/0003-hsts-preload-deferred.md` claimed in its Positive
  consequences that the header was "preload-eligible" with no
  configuration change required at submission. That was internally
  inconsistent with the same ADR's Alternative 3 section, which
  correctly notes that the current `max-age=15552000` (six months) is
  below the one-year (31536000) preload-list floor. The Positive
  consequence and Alternative 2 wording are corrected to acknowledge
  that submission will require bumping `max-age` to at least one year
  in addition to the existing directive.
- ADR process formalised an errata mechanism for accepted ADRs.
  Previously the README stated that accepted ADRs were immutable
  except for the Status field, but in practice PR #13 made in-place
  factual corrections to ADR-0003 and ADR-0011. That tension is
  resolved by [ADR-0015](docs/adr/0015-permit-annotated-errata-in-adrs.md),
  which permits in-place edits **only** for factual errata, with an
  explicit `Post-acceptance errata` banner near the top of the
  affected ADR documenting the date, the PR or CHANGELOG entry, and
  what was corrected. Decision changes still require a new ADR that
  supersedes the old one. ADR-0003, ADR-0011, and ADR-0013 are
  retroactively annotated with their errata banners under the new
  rule.
- ADR-0011 file renamed from `0011-ci-guards-python-tomllib.md` to
  `0011-ci-guards-workspace-state.md` so the filename slug reflects
  the ADR's corrected scope (two narrow workspace-state predicates,
  not a single `tomllib` predicate). All inbound links in
  `docs/infrastructure.md`, ADR-0009, and earlier CHANGELOG entries
  are updated in the same commit.
- ADR-0011's description of when `Cargo.lock` appears at the repo
  root is refined: the original wording implied a build event in
  some environment, but the actual workflow predicate checks for the
  file in the repository checkout. The corrected wording makes the
  commit step explicit.
- DMARC-related claims in `docs/infrastructure.md`, `CHANGELOG.md`,
  and `docs/adr/0013-dmarc-tightened-to-p-reject.md` had stated
  absolutely that "Receivers reject mail" under `p=reject`. DMARC is
  a policy _request_; enforcement varies (major mailbox providers
  honour `p=reject`, some legacy mailservers ignore DMARC entirely).
  The wording is qualified to "DMARC-compliant receivers" /
  "receivers are instructed to reject" in all three locations.
- The `Records reference` table in `docs/infrastructure.md` was
  out of date with the rest of the document: it listed the DMARC TXT
  record as `p=none` while the "Authentication posture" section
  below it already described the `p=reject` policy. The table row is
  updated to `p=reject`.
- `README.md` §"The problem" and `MANIFIESTO.es.md` §"El punto de
  partida" each said that GitHub *"rolled out post-quantum SSH access
  in September 2025"* / *"habilitó SSH post-cuántico en septiembre de
  2025"*. The sentence is preceded by the claim that OpenSSH 10.0
  made ML-KEM the default, and in that order the wording invites the
  reader to infer that GitHub adopted ML-KEM. GitHub in fact enabled
  `sntrup761x25519-sha512@openssh.com` (not `mlkem768x25519-sha256`)
  on 17 September 2025, automatically selected for clients that
  support it. Both sentences are amended to name the algorithm
  explicitly. Source: GitHub Engineering blog,
  *Post-quantum security for SSH access on GitHub*, 17 Sep 2025.
- `docs/threat-model.md` §5.2.4 ("Key-derivation flaw") **Test
  handle** referenced *"Test vectors from the IETF hybrid PQ KEX
  draft"*. The current draft (`draft-ietf-sshm-mlkem-hybrid-kex`,
  version -10, 26 Feb 2026) does not in fact publish hybrid-combiner
  test vectors; its appendices are A (Other Combiners) and B (FIPS)
  only. The Test handle is rewritten to a layered substitute that
  exists today: NIST ACVP-Server vectors for the ML-KEM-768 half,
  RFC 7748 §6.1 vectors for the X25519 half, and internally-captured
  golden vectors for the hybrid combiner output and SSH exchange
  hash, generated against an OpenSSH 10.x peer with a fixed-RNG test
  profile analogous to OpenSSH's `TEST_SSH_FIXED_KEX_SEED`. The
  closure condition (an IETF appendix of canonical vectors) is named
  inline so the test handle reverts to the original wording if the
  draft adopts one. Treated as a factual correction under the
  threat-model maintenance clause; an RFC was not required because
  the change is to a Test handle subsection, not to an asset, an
  actor tier, a trust boundary, an in-scope attack vector, or a
  non-goal.

### Security

- DMARC policy tightened from `p=none` to `p=reject`. DMARC-compliant
  receivers are instructed to reject mail that fails alignment under
  `quantumssh.org` outright rather than merely reporting failures
  (`p=reject` is a policy request and enforcement varies across the
  receiver ecosystem). Recorded as
  [ADR-0013](docs/adr/0013-dmarc-tightened-to-p-reject.md), which
  supersedes ADR-0004. The intermediate `p=quarantine` step
  contemplated in ADR-0004 was skipped because the project sends no
  outbound mail under this domain (no legitimate senders to validate
  against the policy). Future outbound-mail integrations under
  `@quantumssh.org` will need to be perfectly SPF/DKIM-aligned before
  they send.
- HSTS `max-age` increased from `15552000` (6 months) to `31536000`
  (1 year). Recorded as
  [ADR-0012](docs/adr/0012-hsts-max-age-bumped-to-one-year.md), which
  partially supersedes ADR-0003.
- HSTS preload-list submission completed. The Cloudflare Redirect Rule
  was scoped to HTTPS-only traffic (via an added `ssl` clause in its
  filter), enabling "Always Use HTTPS" to perform the HTTP→HTTPS
  same-host upgrade before the rule fires; this satisfies the last
  outstanding `hstspreload.org` eligibility requirement (first-hop
  redirect must be to a secure page on the same host). The domain
  `quantumssh.org` was then submitted at `hstspreload.org` and is now
  in the `pending` queue for inclusion in the next Chromium release;
  other browsers follow on their own cadence. Recorded as
  [ADR-0014](docs/adr/0014-hsts-preload-submitted.md), which together
  with ADR-0012 fully supersedes ADR-0003. Removal from the preload
  list is by design slow (6-12 weeks per Chrome, longer elsewhere);
  the project accepts this in exchange for protecting first-time
  HTTP visitors from active downgrade attacks on initial request.

[Unreleased]: https://github.com/gonzafg2/quantumssh/compare/v0.4.4...HEAD
[0.4.4]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.4
[0.4.3]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.3
[0.4.2]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.2
[0.4.0]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.0
[0.3.0]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.3.0
[0.2.0]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.2.0
[0.1.0]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.1.0
[0.0.1]: https://github.com/gonzafg2/quantumssh/releases/tag/v0.0.1

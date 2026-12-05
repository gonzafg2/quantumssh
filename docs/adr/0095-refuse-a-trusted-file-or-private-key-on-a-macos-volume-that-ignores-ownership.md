# ADR 0095: Refuse a trusted file or a private key on a macOS volume that ignores ownership

- **Status:** Accepted
- **Date:** 2026-12-05 (accepted with the implementing PR [#370](https://github.com/gonzafg2/quantumssh/pull/370); drafted 2026-12-05)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0091](0091-keygen-refuses-a-private-file-another-user-could-read.md) §1 and §2: `keygen`'s read-back also asks whether the private file's volume ignores ownership, and refuses a file there.
  - Refines [ADR-0029](0029-phase-2-config-file-v1-schema-parser-strictmodes.md)'s StrictModes check, with the directory rule as [ADR-0092](0092-strictmodes-checks-each-directory-owner-and-the-path-as-given.md) states it: on macOS, a trusted file, or a directory on its path, on a volume that ignores ownership is refused.
  - Closes one of the limits that ADR-0091's Consequences and advisory [GHSA-wwrr-q5pc-9pg6](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-wwrr-q5pc-9pg6) list: "a macOS volume that ignores ownership". The other two, cifs mounted with `noperm` and extended ACLs, stay.
  - Holds `keygen` to [RFC-0018](../rfcs/0018-host-key-generation.md) §3, "the private file is never readable by anyone else", and the server's check to [RFC-0010](../rfcs/0010-configuration-file.md) §3's StrictModes posture.
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

ADR-0091 has `quantumssh keygen` read the private file's mode and owner
back with `fstat` and refuse a file another user could read. The server's
StrictModes check (ADR-0029, ADR-0092, ADR-0093) reads the mode and owner
of each trusted file, and of each directory on its path, with `stat`.
Both trust what the filesystem reports.

macOS can mount a volume with `MNT_IGNORE_OWNERSHIP`, which `mount`
prints as `noowners`. hdiutil(1), section "PERMISSIONS VS. OWNERS",
describes it:

- **By default**, unknown HFS+ filesystems on external devices, disk
  images included, mount with their owners ignored. `diskutil
  disableOwnership` sets it on a volume. A FAT disk image attached by a
  regular user mounted with `noowners` too (Verification); a physical
  FAT or exFAT device was not tried.
- **On an external device**, the system substitutes the caller for the
  owner of every file: each non-root user sees itself as the owner, and
  is treated as the owner. A `0600` file there is readable and writable
  by every local user.
- **On a disk image**, every non-root user sees the user who attached it
  as the owner of every file. Root sees the owner stored on the volume.
- **Modes stay enforced**, but they apply to an owner that is not the
  one stored on the volume.

The owner predicates therefore read an owner the system does not
enforce:

- `keygen` sees its own uid and a mode with no group or other bit, so
  its check passes.
  Stage 1 of the Phase-3 audit
  ([RFC-0023](../rfcs/0023-the-phase-3-security-audit.md)) ran `keygen`
  on a FAT volume on macOS: it printed `(private, 0700)` and exited 0.
- The server, run as the user who sees itself as the owner, accepts a
  host key, a configuration file, an `authorized_keys` or a
  `trusted_user_ca_keys` there, and a directory there on a trusted
  file's path. Any user the volume treats as the owner can read the key,
  or rewrite who may log in.

ADR-0091, `docs/deployment.md` §3 and the advisory list this as a limit
that neither check detects. The check can detect it: `fstatfs` and
`statfs` report the volume's flags, `MNT_IGNORE_OWNERSHIP` among them.

Linux needs nothing new. vfat reports the mode and owner its mount
options give every file, and ADR-0091's and ADR-0029's predicates refuse
those that another user could read or write (ADR-0091, Context).

## Decision

On macOS, we will refuse a trusted file, a directory on its path, or a
private file that `keygen` creates, when its volume ignores ownership.

### 1. The predicate

- **The rule.** A volume ignores ownership when its `statfs` flags carry
  `MNT_IGNORE_OWNERSHIP`, `0x00200000` in `<sys/mount.h>`.
- **One function.** `config::ignores_ownership(flags)`, pure, compiled
  on macOS only.
  - rustix does not export the constant, so `config.rs` defines it with
    a comment that cites the header.
  - The flags come from `rustix::fs::statfs` or `rustix::fs::fstatfs`,
    whose `StatFs` is `libc::statfs` on Apple targets, with `f_flags`.
    No dependency is added: `libc` stays transitive.
- **Other systems** compile neither the constant, the predicate nor the
  `statfs` calls; there, `keygen`'s reader reports `false` (§2). No other
  system the project builds for has a mount flag with this meaning.

### 2. Where it applies

- **The server's StrictModes check.**
  - `check_trusted_file` reads the canonical file's volume with
    `statfs`, after the file predicates. That covers every trusted file:
    the configuration file, the host key, `authorized_keys` and
    `trusted_user_ca_keys`.
  - `check_directories` reads each directory's volume with `statfs`,
    after `directory_violation`. That covers the canonical path's
    ancestors and the directories of the path as given (ADR-0092 §2),
    the one that holds a symlink included.
  - The class is `insecure_permissions`, as for any other failed
    predicate (ADR-0029). A `statfs` that fails is `file_unavailable`.
- **`keygen`.**
  - The reader that `keygen::run` takes (ADR-0091 §2) also returns
    whether the private file's volume ignores ownership. Production
    passes `read_back`, which calls `fstat` and, on macOS, `fstatfs` on
    the open private file. Elsewhere it returns `false`.
  - `keygen` refuses before step 7, as ADR-0091 §1 does: it removes both
    files it created and draws no key.
  - The directories above the one `keygen` writes into go through
    `check_directories` at step 3, so they get the same check. The
    directory itself is on the private file's volume, since a mount
    point on macOS must be a directory, so the read-back covers it.
- **Account mode** runs only on Linux (RFC-0019), and its file check
  (RFC-0019 §8) does not change.

### 3. The messages

Every message names the path and the reason, and no key material:

- server, a file, with class `insecure_permissions`:
  `<file>: on a volume that ignores ownership (MNT_IGNORE_OWNERSHIP), which does not enforce owners`;
- server, a directory, with class `insecure_permissions`:
  `<file>: ancestor directory <dir> is on a volume that ignores ownership (MNT_IGNORE_OWNERSHIP), which does not enforce owners`;
- `keygen`, the private file:
  `<path>: on a volume that ignores ownership (MNT_IGNORE_OWNERSHIP), which does not enforce owners: another user could read or change a key there; no key was written`;
- `keygen`, a directory above: the server's directory message, followed
  by "; the server would refuse a key there (ADR-0029)", as for its
  other directory failures.

### 4. What does not change

- The mode, owner and file-type predicates, and their order. The volume
  check runs after them, so a file that fails one of them keeps its
  message.
- Step 9 of `keygen` still prints the observed modes.
- Threat model §4.3 still trusts the operator not to store a key where
  the filesystem cannot protect it. The checks now detect one more such
  filesystem.

## Consequences

### Positive

- **On macOS, `keygen` no longer writes a private key, and the server no
  longer starts with a trusted file, on a volume that does not enforce
  owners.** The listed limit for such volumes is gone.
- **One predicate** serves the server's file check, its directory walk
  and `keygen`.
- **`keygen`'s side is tested on every platform** through the injected
  reader.

### Negative

- **A behaviour change at start on macOS.** A deployment that keeps a
  trusted file on an external volume or a disk image that ignores
  ownership, or reaches one through a directory on such a volume, now
  refuses to start with `insecure_permissions`. The Homebrew layout of
  `docs/deployment.md` §12 is on the startup disk and passes.
- **A checkout on such a volume fails the StrictModes and `keygen`
  tests,** which build their trees under `target/`. The tests already
  required a checkout whose directories pass ADR-0092's rule.
- **CI never mounts such a volume.** The unit tests cover the predicate
  and `keygen`'s refusal. That macOS reports the flag for such a volume
  is shown only by the run in Verification.
- **What stays undetected:**
  - **a file whose stored owner is `_unknown`** on a volume that honours
    owners. hdiutil(1) says such a file keeps its "floating" ownership,
    and a non-root user still sees itself as its owner. The volume's
    flags do not show it. A server run as root sees uid 99 and refuses
    the file by the owner rule. Not verified;
  - **cifs mounted with `noperm`, and extended ACLs**, as ADR-0091
    states.
- **One more system call** on macOS for each file and each directory
  that the server or `keygen` checks.

### Neutral

- The server reads the volume of the path with `statfs`, as it reads the
  mode with `stat`. Both are best-effort against a race with the read,
  as ADR-0029 accepts. `keygen` reads the open file's volume.
- **Linux and account mode do not change** (Context, §2).

## Alternatives considered

### Alternative 1: check only the host key

`authorized_keys`, the configuration file and the CA keys hold no
secret. On such a volume, though, any user it treats as the owner can
rewrite them, and so decide who may log in. Their integrity is what
StrictModes protects. It was not chosen.

### Alternative 2: check only the files, not the directories on their path

A trusted file on the startup disk, reached through a symlink in a
directory on such a volume, would pass. Any user the volume treats as
the owner could replace the symlink, which is what ADR-0092 §2 checks
the directory for. It was not chosen.

### Alternative 3: refuse by filesystem type, such as msdos or exfat

An HFS+ or APFS volume can ignore ownership too, and a volume of those
types can honour it. The flag is what the system applies. It was not
chosen.

### Alternative 4: take `libc` as a direct dependency for the constant

`libc` exports `MNT_IGNORE_OWNERSHIP`, and it is already in the lockfile
through rustix. A direct dependency must still be justified, and one
constant does not justify it: rustix's `statfs` already returns the
flags, and the header gives the value. It was not chosen.

### Alternative 5: a CI test that attaches a disk image

`hdiutil attach` needs no root, so a macOS test could mount a volume
that ignores ownership. It would mount a volume system-wide from
`cargo test`, on every developer's machine as well as in CI, and leave
it mounted if the test fails before it detaches. The injected reader
already tests `keygen`'s side. It was not chosen.

### Alternative 6: warn and go on

Every other StrictModes predicate fails closed. A warning would leave
the key where another user can read it. It was not chosen.

## Verification

### Tests

- **`config::tests::only_the_ignore_ownership_flag_refuses_a_volume`**,
  on macOS. For each of the 32 single bits, the predicate holds for
  `0x00200000` alone. It holds for all bits set, and not for all bits
  but that one, nor for none.
- **`keygen::tests::a_private_file_another_user_could_read_leaves_no_file`**
  gains a case: the reader reports mode `0600`, `keygen`'s own uid, and
  a volume that ignores ownership. `run` must fail without drawing the
  key, say no key was written, and leave no file. With the check
  disabled, this case fails because the key is drawn. It runs on every
  platform.
- **The existing StrictModes and `keygen` tests**, on macOS, now read
  the volume of their trees under `target/`, which keeps owners, and
  still pass.

### A run on a real volume, without root

On macOS 27.2.1 (arm64), as a regular user, on 2026-12-05:

- `hdiutil create` made an 8 MB `MS-DOS` image and a 16 MB `HFS+`
  image. `hdiutil attach -nobrowse` mounted them on `/Volumes/<name>`.
  `mount` listed both with `noowners`, the FAT one through `fskit`.
- **Before this ADR,** with the binary built from `main` at `d5f38c3`:
  - `keygen /Volumes/<fat>/hk` printed `(private, 0700)` and exited 0;
    on the HFS+ volume it printed `(private, 0600)` and exited 0;
  - the server started with its host key and `authorized_keys` on the
    HFS+ volume;
  - it also started with a host key on the startup disk, given as a
    symlink on the HFS+ volume.
- **With this ADR:**
  - `keygen` exited 1 on both volumes with the message of §3 and left
    no file;
  - the server refused to start with `insecure_permissions`, naming the
    host key on the volume;
  - with the host key on the startup disk, it named `authorized_keys` on
    the volume;
  - with the host key reached through the symlink, it named the
    directory `/Volumes/<hfs>`;
  - `keygen` and the server still worked with both files under
    `target/`.
- Both images were detached afterwards.

The run shows that macOS reports the flag for such a volume, and that
both checks refuse it. It does not show who else can read a file there:
that needs a second local account. hdiutil(1) says that for a disk image
other non-root users see the attaching user as the owner, and that for
an external device every user sees itself.

### What was not run

- **`diskutil disableOwnership`** on a volume, and a physical FAT or
  exFAT device. Both need root or hardware. The manual run: as root,
  `diskutil disableOwnership /Volumes/<vol>`, or insert the device; check
  `mount` for `noowners`; then, as a regular user, run `keygen` and the
  server as above.
- **A conformance case.** A stock OpenSSH client cannot reach a check
  that runs before the server listens, or one in `keygen`
  ([ADR-0062](0062-conformance-suite-driven-by-the-stock-openssh-client.md)).
- **A fuzz target change.** The check parses no bytes from a peer before
  authentication
  ([ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)
  §9).

## Links

- Code that implements this decision: `IGNORES_OWNERSHIP`,
  `MNT_IGNORE_OWNERSHIP`, `ignores_ownership`,
  `volume_ignores_ownership`, `check_trusted_file` and
  `check_directories` in `crates/quantumssh/src/config.rs`; `read_back`
  and `write_pair` in `crates/quantumssh/src/keygen.rs`.
- Tests: the two in Verification.
- Docs: `docs/deployment.md` §3.
- Related ADRs: ADR-0029, ADR-0058, ADR-0091, ADR-0092, ADR-0093.
- Prior art: hdiutil(1), "PERMISSIONS VS. OWNERS"; `<sys/mount.h>`.

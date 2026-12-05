# ADR 0091: `keygen` refuses a private file another user could read

- **Status:** Accepted; on macOS, §1 also refuses a private file on a volume that ignores ownership, and the reader of §2 also returns whether its volume does ([ADR-0095](0095-refuse-a-trusted-file-or-private-key-on-a-macos-volume-that-ignores-ownership.md))
- **Date:** 2026-12-04 (accepted with the implementing PR [#356](https://github.com/gonzafg2/quantumssh/pull/356); drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0058](0058-quantumssh-keygen-subcommand.md) §3: a check of the private file's mode and owner between steps 6 and 7, and a second function `keygen::run` takes for its tests.
  - Holds `keygen` to [RFC-0018](../rfcs/0018-host-key-generation.md) §3, "the private file is never readable by anyone else", on a filesystem that does not keep modes or owners.
  - Fixes the defect of advisory [GHSA-wwrr-q5pc-9pg6](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-wwrr-q5pc-9pg6).

## Context

`quantumssh keygen` (ADR-0058 §3) creates the private file with mode
`0600` in the `openat` itself and sets `0600` again with `fchmod`. It
then generates the key, writes it, and prints the modes `fstat`
reports. It prints the observed mode but never compares it with `0600`.

Some filesystems accept the `openat` and the `fchmod` without keeping
the mode or the owner:

- **vfat** mounted with `umask=022` gives every file `0755`. Verified on
  Linux: `keygen` printed `(private, 0755)` and exited 0. It has done
  so since it shipped in 0.2.0.
- **vfat mounted with `uid=`** gives every file that owner. When root
  runs `keygen` there, the file can read `0700` and still belong to the
  user the mount names.
- **An NFS export that squashes root** creates root's file as `nobody`.
- **drvfs without metadata and cifs** may behave like vfat; not
  verified.

In each case the private key ends up in a file that another user can
read. The server refuses a group- or world-readable key at start
(threat model §5.5.3), but by then the key is on disk.

`keygen` already refuses a directory the server would refuse (ADR-0058
§3 step 3), and its comment says "A key the server would refuse to read
is refused now". The private file had no such check. Threat model §4.3
trusts the operator not to store a key where the filesystem cannot
protect it. `keygen` can see when that trust fails, before any key byte
exists.

## Decision

We will read the private file's mode and owner back after setting its
mode, and refuse a file another user could read before drawing the key.

### 1. The check

- **When.** After step 6, which sets both modes, and before step 7,
  which draws the key.
- **The mode.** The server's mode predicates for a private key apply:
  not group- or world-writable, and not group- or world-readable.
  - `config.rs` exposes them as `secret_mode_violation`.
  - That function calls `file_violation` with owner 0, so the server's
    ownership predicate passes.
- **The owner.** The file must belong to the effective uid that runs
  `keygen`. `O_CREAT | O_EXCL` gives it that owner on any filesystem
  that keeps owners, so another owner means the filesystem mapped it.
  - This is not the server's ownership rule, which accepts root or the
    server's own uid. `keygen` does not know which uid the server will
    run as. It checks who can read the file now.
- **On a violation**, `keygen` fails as at any other step from 5 on
  (ADR-0058 §3, Failures):
  - it removes both files it created and exits non-zero;
  - the message names the mode or the owner it read back, says another
    user could read or change a key there, names a filesystem that does not keep
    modes or owners as a likely cause, and says no key was written.

### 2. Reading the file back

- `keygen::run` takes the function that reads the private file's mode
  and owner, as it takes the generator (ADR-0058 §3, Injecting the
  generator).
- Production passes `mode_and_owner`, which calls `fstat`. Only the
  `#[cfg(test)]` unit tests in `keygen.rs` pass anything else.
- The shipped binary still has no flag, environment variable or other
  hook that can change what is read back.

### 3. What does not change

- Step 9 still prints the observed modes.
- The public file is not checked: it is meant to be readable.
- RFC-0018 §3's order holds: no seed is drawn and no key byte is written
  before the check. On such a filesystem the empty private file can be
  readable from the moment it exists, but it never holds a key.

### 4. Tests

- **`keygen::tests::a_private_file_another_user_could_read_leaves_no_file`.**
  `run` gets a reader that reports mode `0755`, then one that reports
  another owner. Each run must fail without drawing the key, say no key
  was written, and leave no file. Without the check, the test fails
  because the key is drawn.
- **`config::tests::keygen_refuses_the_modes_the_server_refuses_for_a_private_key`.**
  For every mode it tries, `secret_mode_violation` gives the result
  that `file_violation` gives for a private key.
- **A vfat run, outside CI.** On Linux, as root, in a disposable
  privileged container with vfat loop mounts:
  - with `umask=022`, the code before this ADR prints
    `(private, 0755)` and exits 0; with the check, `keygen` exits 1 and
    leaves no file;
  - with `uid=1000,umask=077`, the code before this ADR writes a `0700`
    file owned by uid 1000 and exits 0; with the check, `keygen` exits 1
    and leaves no file;
  - on the container's own filesystem it still writes `0600` and
    `0644`.

## Consequences

### Positive

- **`keygen` no longer leaves a private key readable by another user**
  on a filesystem that drops modes or maps owners. It refuses before the
  key exists.
- **The path is tested in CI** through the injected reader, without a
  privileged container.

### Negative

- **CI does not run a real vfat mount.** That needs a privileged
  container with a loop device and `dosfstools`, which the gate image
  does not have. The injected reader covers `keygen`'s side; what a
  given filesystem reports is checked only by the run in §4.
- **An operator who generates a key on such a filesystem to move it
  elsewhere** must now generate it on a filesystem that keeps modes and
  owners.
- **An NFSv4 mount whose id mapping fails** shows every file as owned by
  `nobody`, so `keygen` refuses there although the NFS server still
  enforces the mode. The server would refuse a key there too, by its
  ownership rule, and the message names NFS id mapping as a likely
  cause.
- **The check sees only what the filesystem reports.** Two cases pass it
  and still leave the key readable by another user. Both apply to the
  server's own check as well, and threat model §4.3 leaves them to the
  operator:
  - **a filesystem that reports a safe mode and owner without enforcing
    them**, such as a macOS volume that ignores ownership or cifs
    mounted with `noperm`;
  - **an extended ACL**, as on macOS, NFSv4 or ZFS, which can grant read
    access that the mode does not show. A POSIX ACL on Linux cannot: the
    group bits of the mode are its mask.

### Neutral

- One more `fstat` per run.
- Threat model §4.3's trust sentence does not change. `keygen` now
  enforces it where it can see it.

## Alternatives considered

### Alternative 1: check at step 9, after the key is written

The key would already be on the disk, readable. Removing the file does
not erase its bytes from the medium. It was not chosen.

### Alternative 2: refuse any group or other bit

It would refuse modes the server accepts, such as an execute bit, with
no confidentiality reason. It was not chosen.

### Alternative 3: apply the server's ownership rule instead

It accepts a file owned by root whoever runs `keygen`, and `keygen`
cannot know the server's uid. An owner other than `keygen`'s own uid is
the signal that the filesystem mapped it. It was not chosen.

### Alternative 4: a CI case on vfat

It needs a privileged container, a loop device, and `dosfstools` in the
gate image (ADR-0059). That is a change to the gates for a Low finding,
and the injected reader already tests `keygen`'s side. It was not
chosen.

## Links

- Code that implements this decision: `write_pair` and
  `mode_and_owner` in `crates/quantumssh/src/keygen.rs`;
  `secret_mode_violation` in `crates/quantumssh/src/config.rs`.
- Tests:
  `keygen::tests::a_private_file_another_user_could_read_leaves_no_file`;
  `config::tests::keygen_refuses_the_modes_the_server_refuses_for_a_private_key`.
- Related ADRs: ADR-0029, ADR-0058, ADR-0059.

# ADR 0091: Refuse a private host-key file whose mode the filesystem does not keep

- **Status:** Proposed
- **Date:** TBD (date the ADR is accepted; drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0058](0058-quantumssh-keygen-subcommand.md) §3: a check of the private file's mode between steps 6 and 7.
  - Holds `keygen` to [RFC-0018](../rfcs/0018-host-key-generation.md) §3, "the private file is never readable by anyone else", on a filesystem that does not keep modes.
  - Fixes the defect of advisory [GHSA-wwrr-q5pc-9pg6](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-wwrr-q5pc-9pg6).

## Context

`quantumssh keygen` (ADR-0058 §3) creates the private file with mode
`0600` in the `openat` itself and sets `0600` again with `fchmod`. It
then generates the key, writes it, and prints the modes `fstat`
reports. It prints the observed mode but never compares it with `0600`.

Some filesystems accept the `openat` and the `fchmod` without keeping
the mode:

- **vfat** mounted with `umask=022` gives every file `0755`. Verified on
  Linux: `keygen` printed `(private, 0755)` and exited 0. It has done
  so since it shipped in 0.2.0.
- **drvfs without metadata and cifs** may behave the same; not verified.

The private key then sits in a file that every local user can read.
The server refuses to start with it, with `insecure_permissions`
(threat model §5.5.3), but by then the key is on disk.

`keygen` already refuses a directory the server would refuse (ADR-0058
§3 step 3), and its comment says "A key the server would refuse to read
is refused now". The private file had no such check. Threat model §4.3
trusts the operator not to store a key where the filesystem cannot
protect it. `keygen` can see when that trust fails, before any key byte
exists.

## Decision

We will check the private file's mode after setting it, and refuse
before drawing the key.

### 1. The check

- **When.** After step 6, which sets both modes, and before step 7,
  which draws the key, `keygen` `fstat`s the private file.
- **What.** It applies the server's mode predicates for a private key:
  not group- or world-writable, and not group- or world-readable.
  - `config.rs` exposes them as `secret_mode_violation`.
  - That function calls `file_violation` with owner 0, so the ownership
    predicate passes: `keygen` does not know which uid the server will
    run as.
- **On a violation**, `keygen` fails as at any other step from 5 on
  (ADR-0058 §3, Failures):
  - it removes both files it created and exits non-zero;
  - the message names the mode, says the filesystem does not keep file
    modes, and says that no key was written.

### 2. What does not change

- Step 9 still prints the observed modes.
- The public file is not checked: it is meant to be readable.
- RFC-0018 §3's order holds: no seed is drawn and no key byte is written
  before the check. On such a filesystem the empty private file can be
  readable from the moment it exists, but it never holds a key.

### 3. Tests

- **`config::tests::keygen_refuses_the_modes_the_server_refuses_for_a_private_key`.**
  For every mode it tries, `secret_mode_violation` gives the result
  that `file_violation` gives for a private key.
- **A vfat run, outside CI.** On Linux, in a disposable privileged
  container with a vfat loop mount (`umask=022`):
  - the code before this ADR prints `(private, 0755)` and exits 0;
  - with the check, `keygen` exits 1 and leaves no file;
  - on the container's own filesystem it still writes `0600` and
    `0644`.

## Consequences

### Positive

- **`keygen` no longer leaves a private key readable by others** on a
  filesystem that drops modes. It refuses before the key exists.
- **`keygen` and the server apply the same rule** to the key file.

### Negative

- **CI tests the predicate, not the vfat case.** That needs a privileged
  container with a loop device and `dosfstools`, which the gate image
  does not have. A later change that stopped calling the check would
  pass CI.
- **An operator who generates a key on such a filesystem to move it
  elsewhere** must now generate it on a filesystem that keeps modes.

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

### Alternative 3: a CI case on vfat

It needs a privileged container, a loop device, and `dosfstools` in the
gate image (ADR-0059). That is a change to the gates for a Low finding.
It was not chosen.

## Links

- Code that implements this decision: `write_pair` in
  `crates/quantumssh/src/keygen.rs`; `secret_mode_violation` in
  `crates/quantumssh/src/config.rs`.
- Tests:
  `config::tests::keygen_refuses_the_modes_the_server_refuses_for_a_private_key`.
- Related ADRs: ADR-0029, ADR-0058, ADR-0059.

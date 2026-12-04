# ADR 0093: Read the host key only from a regular file, into a buffer that never grows

- **Status:** Accepted
- **Date:** 2026-12-04 (accepted with the implementing PR [#365](https://github.com/gonzafg2/quantumssh/pull/365); drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0029](0029-phase-2-config-file-v1-schema-parser-strictmodes.md)'s StrictModes predicates: the host key, the one secret among the trusted files, must also be a regular file.
  - Holds the bytes read from the host-key file, before they reach the loader, to threat model §4.3, which has key material erased after use.
  - Extends the fix of advisory [GHSA-6gmr-4jrh-6h4x](https://github.com/gonzafg2/quantumssh/security/advisories/GHSA-6gmr-4jrh-6h4x), whose first commit erases the loader's own buffers.

## Context

The server reads the host key once at startup (ADR-0022). `load_host_key`
in `crates/quantumssh/src/main.rs` runs the StrictModes check of
ADR-0029, reads the file with `std::fs::read_to_string`, and wraps the
`String` in `Zeroizing`, so that the PEM, which encodes the private
seeds, is erased on drop.

The wrap erases only the last buffer. `read_to_string` sizes its buffer
from the file's length when it opens the file. For a regular file whose
length does not change while it is read, that buffer is the only one.
Otherwise the buffer grows as the read goes on, and each growth moves
the bytes read so far and frees the old buffer without erasing it:

- **a FIFO or a character device** reports a length of 0, so the buffer
  starts empty and grows several times;
- **a regular file whose length changes during the read** outgrows the
  buffer sized from its old length.

The freed buffers hold parts of the PEM. They stay in the process's heap
until another allocation reuses them.

ADR-0029's predicates are the file's mode, its owner and its ancestors.
None of them looks at the file's type, so a FIFO or a device node with
mode `0600` and the right owner passes the check.

## Decision

We will refuse a host key that is not a regular file, and read the host
key into one buffer, erased on drop, that the read cannot grow.

### 1. The predicate

- **Which files.** The `Secret` class of `check_trusted_file`, which is
  the host key alone.
- **The rule.** The canonical path's `stat` must report a regular file
  (`S_IFREG`). A symlink to a regular file passes, as it does today:
  the check runs on the canonical path.
- **Where.** In `check_trusted_file`, after the `stat` and before the
  mode and owner predicates.
- **On a violation**, the server refuses to start with
  `insecure_permissions`, naming the file and "not a regular file". The
  check ran and the file failed it, so ADR-0029's rule gives this class
  and not `file_unavailable`.

### 2. The read

- `read_host_key` opens the canonical path, reads the open file's
  length, and allocates a `Zeroizing<Vec<u8>>` of that length plus one
  byte.
- It fills the first part with `read_exact`, then reads into the last
  byte. Only slices of the buffer are passed to the reads, so nothing
  can grow it.
- **The length must not change.** A file shorter than its length fails
  `read_exact`. A file longer than it fills the last byte, and the read
  fails with "the file grew while it was read". Both refuse to start
  with `file_unavailable`, as any read failure does today.
- **UTF-8.** The bytes move into a `Zeroizing<String>` without a copy,
  which erases them on drop. If they are not UTF-8, they are erased,
  and the start fails with `file_unavailable`, the class
  `read_to_string`'s error had. On every other error return the buffer
  is erased on drop with its bytes.

The predicate gives a clear error before the server opens the file:
opening a FIFO would block until something writes to it. The sized read
is what holds the erasure guarantee. A file swapped for a FIFO between
the check and the open still blocks the open until something writes to
it, as before this ADR, so that race can stall the start; once the open
returns, the FIFO's length is 0, so the read takes at most one byte and
then fails. The race is accepted on the same terms as ADR-0029's other
predicates.

### 3. The other trusted files

The configuration file, `authorized_keys` and `trusted_user_ca_keys`
hold public keys and settings, not key material. A copy of them freed
unerased is not what threat model §4.3 covers, so they keep ADR-0029's
predicates and their `read_to_string`. Refusing a non-regular file there
too would change what operators can pass without a reason from this
finding. It can be decided on its own.

### 4. Tests

- **`config::tests::e2e_non_regular_secret_is_insecure_permissions`.**
  A FIFO made by `mkfifo -m 0600` in a `0700` directory is refused as a
  secret with `insecure_permissions` and "not a regular file". Without
  the predicate the check passes it, and the test fails.

## Consequences

### Positive

- **No unerased copy of the host key is left by reading the file.** The
  only buffer is erased on drop, by itself on an error return and by the
  returned `Zeroizing<String>` on success.
- **A host key that is a FIFO or a device now stops the start** with an
  error that names it, instead of a start that blocks on the open or
  reads whatever the node gives.

### Negative

- **An operator who passes the key through a pipe**, such as
  `--host-key /dev/stdin` or a shell's `<(…)`, must now write it to a
  file. The documented layout (`docs/deployment.md` §3) uses a regular
  file, and so do the reference units.
- **No test observes this read's heap.** The buffer cannot grow by
  construction: only slices of it reach the reads.

### Neutral

- A key file whose length changes while the server starts now fails the
  start, instead of loading whatever was read.

## Alternatives considered

### Alternative 1: refuse non-regular files and keep `read_to_string`

A regular file whose length changes during the read still grows the
buffer, and the guarantee would rest on how the standard library sizes
its buffer, which its documentation does not promise. It was not chosen.

### Alternative 2: apply the predicate to every trusted file

OpenSSH refuses an `authorized_keys` that is not a regular file. Here
the other trusted files hold no secret (§3), so the reason for this ADR
does not reach them, and the change would refuse setups that work
today. It was not chosen; it remains open as a decision of its own.

### Alternative 3: check the open file's type with `fstat` instead of the path's

It closes the check-to-open race for the type, but the open of a FIFO
blocks before any `fstat` can run, and the sized read already keeps a
swapped file from leaving an unerased copy (§2). ADR-0029 accepts the stat-to-open race for
its other predicates on the same terms. It was not chosen.

## Links

- Code that implements this decision: `check_trusted_file` in
  `crates/quantumssh/src/config.rs`; `read_host_key` and
  `load_host_key` in `crates/quantumssh/src/main.rs`.
- Test: `config::tests::e2e_non_regular_secret_is_insecure_permissions`.
- Related ADRs: ADR-0022, ADR-0029.

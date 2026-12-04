# ADR 0092: StrictModes checks each directory's owner, and the directories of the path as given

- **Status:** Accepted
- **Date:** 2026-12-04 (accepted with the implementing PR [#364](https://github.com/gonzafg2/quantumssh/pull/364); drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0029](0029-phase-2-config-file-v1-schema-parser-strictmodes.md)'s StrictModes check: the ancestor-directory predicate gains an owner rule, and the walk covers the directories of the path as given as well as those of the canonical path.
  - Holds the check to [RFC-0010](../rfcs/0010-configuration-file.md) §3, which adopts "the full OpenSSH-`StrictModes` predicate set" (mode, ownership, and the parent-directory chain) and asks that a trusted file "sit in a path no one else can write".
  - Carries over to `keygen`, whose step 3 ([ADR-0058](0058-quantumssh-keygen-subcommand.md) §3) applies the startup rule ([RFC-0018](../rfcs/0018-host-key-generation.md) §3).
  - Leaves account mode's rule ([RFC-0019](../rfcs/0019-identity-model-ssh-user-name-to-os-account.md) §8, [ADR-0070](0070-account-sections-grammar-and-startup-errors.md) §3) as it is. Its check calls the same predicate, with root as the only owner.

## Context

ADR-0029's StrictModes check runs at start on every trusted file: the
configuration file, the host key, `authorized_keys` and
`trusted_user_ca_keys`. It canonicalises the path and applies the file
predicates to the canonical file. Then it requires that no ancestor of
the canonical path be group- or world-writable. `keygen` applies the
same ancestor predicate to the directory it writes into and to every
directory above it (ADR-0058 §3 step 3).

Two parts of a path were not checked:

- **The owner of each directory.** The predicate read the mode only.
  A `0755` directory owned by a local user who is neither root nor the
  server's own account passed. The owner of a directory can rename and
  replace its entries whatever their own owner and mode, so that user
  decides which file lies below it.
  - The file predicate already requires root or the process UID as the
    file's owner.
  - RFC-0010 names ownership in the posture it adopts.
  - OpenSSH's `safe_path()` requires every directory on the way to be
    owned by root or by the user.
- **The directories of the path as configured.** Every predicate ran
  on the canonical path. A path that goes through a symlink reaches its
  file through the directory that holds the symlink, and that directory
  is not an ancestor of the canonical path. Whoever can write it decides
  where the symlink leads. ADR-0029 canonicalises so that a symlink's
  directories do not stand in for its target's. That reason does not
  require skipping them.

Account mode's check (RFC-0019 §8, `account::check_root_file`) has
neither gap. It requires every ancestor to be owned by root, and it
refuses a path that is not its own canonical path. Its ancestor
predicate was a second copy of the mode test, with its own owner test.

## Decision

We will check the owner of every directory on a trusted file's path,
and check the directories of the path as given as well as those of the
canonical path.

### 1. The directory predicate

- **The rule.** A directory passes when it is owned by root or by the
  effective UID of the process that checks, and is not group- or
  world-writable. That is OpenSSH's `safe_path()` rule.
- **One function.** `directory_violation(mode, owner, uid)` in
  `quantumssh-core`'s `account` module, next to account mode's check,
  returns the predicate a directory fails. Three checks call it:
  - the server's StrictModes check, with the server's effective UID;
  - `keygen`, with the effective UID that runs it, on the directory it
    writes into and every directory above it. `keygen` does not know
    which UID the server will run as (ADR-0091 §1), so it checks for
    its own;
  - account mode's `check_root_file`, with UID 0, so only root may own
    a directory, as RFC-0019 §8 requires. What it accepts does not
    change.
- **It replaces** `config::ancestor_violation`. The file predicates do
  not change.

### 2. Which directories are checked

- **The canonical path's ancestors,** as before. The file read is still
  the canonical path.
- **Every directory that resolving the path as given goes through.**
  - The path is made absolute against the working directory, without
    resolving symlinks.
  - For each prefix of it, the directory that holds that prefix is
    checked.
  - For each prefix that is a symlink, the same walk runs on its
    target, read from the symlink's own directory. A symlink reached
    through another symlink is covered too.
  - Each directory is checked with `stat`, which follows a symlink in
    its name to the directory itself.
- **The walk follows at most 40 symlinks,** Linux's limit. Past it the
  check cannot run, and the start fails with `file_unavailable`.
- **Failures** keep ADR-0029's classes. A directory that fails the
  predicate is `insecure_permissions`, and the message names the path,
  the directory and the predicate. A directory that cannot be read is
  `file_unavailable`.
- **`keygen`** runs the same walk on the parent of `<PATH>` as given,
  besides the canonical parent's ancestors.
- **The code.** `config::check_directories(given, canon, uid)` holds
  both walks. `check_trusted_file` and `keygen` call it.

### 3. The conformance suite's workdir

- A GitHub container job bind-mounts the checkout from the runner, so
  its directories belong to the runner's UID. The suite runs there as
  root, and a workdir under `target/` would fail the owner rule.
- When the suite runs as root with `INTEROP_ACCOUNT_MODE=1`, which
  states a disposable container (ADR-0068 §1), its workdir is a
  root-owned directory under `/var/lib/quantumssh-interop`. Every other
  run keeps it under `target/`.
- No case changes. A stock client cannot reach a check that runs before
  the server listens.

### 4. Tests

- **`account::tests::a_directory_passes_when_root_or_the_uid_owns_it_and_no_one_else_writes_it`.**
  The predicate, for a UID and for account mode's UID 0.
- **`config::tests::e2e_ancestor_owned_by_another_user_is_insecure_permissions`**
  and `keygen`'s **`an_ancestor_owned_by_another_user_is_refused`.** A
  `0755` directory given to UID 1000 holds a root-owned file, or the
  directory `keygen` writes into. Only root can give a directory away,
  so both return early for any other user. Without the owner rule both
  fail as root.
- **`config::tests::e2e_the_directory_holding_a_symlink_is_checked`.**
  A `0770` directory holds a symlink to a file in a clean directory. The
  symlink is given directly, and through a second symlink in another
  clean directory. Without the walk on the path as given, the check
  passes both.
- `keygen`'s **`a_parent_reached_through_a_world_writable_directory_is_refused`.**
  `<PATH>` goes through a symlink in a `0777` directory to a clean one.
- **The test trees are given as canonical paths.** They were reached
  through `crates/quantumssh/../..`, and a checkout made under
  `umask 002` would fail the walk on the path as given at `crates/`.

## Consequences

### Positive

- **The check now matches the posture RFC-0010 adopts** and OpenSSH's
  StrictModes. The start is refused for a trusted file below a
  directory another user owns, or reached through a symlink in a
  directory another user can write.
- **One predicate** serves the server's check, `keygen` and account
  mode. Their rules cannot drift apart.

### Negative

- **A behaviour change at start.** A deployment that keeps a trusted
  file below a directory owned by another user, or behind a symlink in
  a directory others can write, now refuses to start with
  `insecure_permissions`. The documented layout (`docs/deployment.md`
  §3) is root-owned and passes.
- **Homebrew.** The server and `keygen` refuse files below a prefix
  owned by a user other than the one who runs them.
  `docs/deployment.md` §12 says to run them as the prefix's owner.
- **`keygen` run as root in a directory that the server's account
  owns** is refused, although the server, running as that account,
  would accept a key there. `keygen` checks for the UID that runs it.
- **A run as root over a tree that another UID owns,** such as a
  bind-mounted checkout in a container, refuses files in that tree.
  The suite moves its workdir for that reason (§3).
- **CI does not run the two root-only tests.** Its test jobs run as a
  regular user. The predicate's unit test runs everywhere.
- **More `stat` calls at start:** an `lstat` and a `stat` for each
  component of each trusted path, and a walk for each symlink. It is a
  handful of files, once.

### Neutral

- **The check stays best-effort** against a race with the read, as
  ADR-0029 says. The read is of the canonical path, so a symlink
  retargeted after the check does not redirect it.
- **Account mode's message for a failing ancestor** changes its
  wording, to `<file>: ancestor directory <dir> is owned by uid 1000,
  not root (account mode)` or `… is group/world-writable (mode 0775)
  (account mode)`. ADR-0070 §3's examples are for files and do not
  change.
- The threat model does not state the ancestor predicate. §4.4 still
  trusts the operator's permissions.

## Alternatives considered

### Alternative 1: add the owner rule, and keep checking only the canonical path

It leaves the directory that holds a symlink unchecked. Whoever can
write that directory still decides which passing file is read. It was
not chosen.

### Alternative 2: refuse any symlink, as account mode does

RFC-0019 §8 refuses a path that is not its own canonical path.
Service-account mode has accepted symlinks since ADR-0029, for example
for a key on another volume. Refusing them would break such
deployments, and the walk on the path as given already checks the
directories that decide where a symlink leads. It was not chosen.

### Alternative 3: check the directories of the path as given, without following symlink targets

It checks the directory that holds a symlink in the path, but not one
that holds a second symlink inside the first one's target. That
directory is in neither the path as given nor the canonical path. It
was not chosen.

### Alternative 4: keep a copy of the predicate in the binary

The library cannot depend on the binary, so a predicate kept in
`config.rs` would leave account mode's copy in `quantumssh-core`. Two
copies of one rule can drift. It was not chosen.

## Links

- Code that implements this decision: `directory_violation` and
  `check_root_file` in `crates/quantumssh-core/src/account.rs`;
  `check_trusted_file`, `check_directories` and `lookup_dirs` in
  `crates/quantumssh/src/config.rs`; `check_directory` in
  `crates/quantumssh/src/keygen.rs`; the workdir in
  `tests/interop/run_openssh_client.sh`.
- Tests: the five in §4.
- Docs: `docs/deployment.md` §3 and §12.
- Related ADRs: ADR-0029, ADR-0058, ADR-0068, ADR-0070, ADR-0091.
- Prior art: OpenSSH `StrictModes` and `safe_path()`.

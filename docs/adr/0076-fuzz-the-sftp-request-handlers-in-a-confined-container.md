# ADR 0076: Fuzz the SFTP request handlers in a confined container of the gate image

- **Status:** Accepted
- **Date:** 2026-12-02 (accepted with the implementing PR, [#328](https://github.com/gonzafg2/quantumssh/pull/328); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - [#270](https://github.com/gonzafg2/quantumssh/issues/270), which this ADR closes. Its scope was settled on 2026-12-02: the fuzzing harness only. Confining the shipped helper is [#324](https://github.com/gonzafg2/quantumssh/issues/324).
  - Supersedes, for confined targets only, two rules of [ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md) §4:
    - "No target touches the filesystem or the network" (§1);
    - "Control flow depends only on the input", which `ls_date`'s use of the clock breaks for this target (§Consequences).

    Both rules keep holding for every other target. ADR-0060's §5 (findings), §7 (CI) and §8 (encryption) apply as written, with the changes this ADR's §6 and §7 list.
  - Supersedes the packages bullet of [ADR-0059](0059-gate-image-published-to-ghcr.md) §1: the gate image also installs `g++` and `python3` (§5).
  - Neither ADR's text is edited. Each one's Status field names the part this ADR supersedes, as the Status fields of ADR-0010, ADR-0020 and ADR-0021 do.
  - The [threat model](../threat-model.md) §5.4.5, whose test handle is only half met until the handlers are fuzzed. The implementing PR updates its text (§8).
  - Keeps these decisions unchanged:
    - [ADR-0041](0041-sftp-v3-server-in-a-re-exec-helper.md) §4: the handlers keep passing paths to the kernel as sent. Nothing in the shipped code changes.
    - [ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md) §3: no alternative code path under `cfg(fuzzing)`. The target calls the function the helper calls.
    - [ADR-0039](0039-rust-toolchain-pinned-to-exact-release.md): `rust-toolchain.toml` stays the only place a Rust version is named (§5).
    - [ADR-0031](0031-required-status-checks-commit-lint-and-openssh-interop.md): no new required-check name (§6).
  - Implementation, planned:
    - new files: `fuzz/fuzz_targets/sftp_handlers.rs`, `fuzz/seeds/sftp_handlers/` and `scripts/fuzz-confined.sh`;
    - changed files:
      - `crates/quantumssh-core/src/fuzzing.rs` (§2);
      - `fuzz/Cargo.toml`, `fuzz/Cargo.lock` and `fuzz/src/lib.rs` (§1, §3, §4);
      - `scripts/fuzz-seeds.py` and `scripts/fuzz-run.sh`;
      - `tests/gate-image/Dockerfile` and the image's pins, by ADR-0059 §5's two PRs (§5);
      - `.github/workflows/ci.yml` and `.github/workflows/fuzz.yml` (§6);
      - `docs/threat-model.md` §5.4.5, `docs/operations.md`, `fuzz/README.md`, and the repository maps in `CLAUDE.md` and `AGENTS.md` (§8);
      - ADR-0060's and ADR-0059's Status fields, which name the parts this ADR supersedes.

> **Post-acceptance errata** (per [ADR-0015](0015-permit-annotated-errata-in-adrs.md)):
>
> - **2026-12-02** ([PR #328](https://github.com/gonzafg2/quantumssh/pull/328), the implementing PR):
>   - **§3, item 5, `-max_len` in `tmin`.** "Every run sets libFuzzer's
>     `-max_len`" does not hold for `tmin`. libFuzzer's crash
>     minimization passes its flags on to each inner step, which then
>     fails an assertion (`MaxInputLen == 0`, in `SetMaxInputLen`). So
>     `scripts/fuzz-confined.sh` sets no `-max_len` for `tmin`, and
>     refuses an input larger than it instead. Minimizing never makes an
>     input larger, so the export's bound holds. Every other mode sets
>     `-max_len`.
>   - **§3, item 5, the minimized input's name.** `tmin` writes its
>     result as `minimized`, through `-exact_artifact_path`: a name the
>     script chooses, not one of libFuzzer's. The host accepts that one
>     name besides libFuzzer's.

## Context

ADR-0060 §4 left the SFTP request handlers without a fuzz target. The
`sftp` target covers only the framing and field parsers. The handlers
pass every path to the kernel as sent (ADR-0041 §4), so a fuzzed
`FXP_REMOVE`, `FXP_RENAME`, `FXP_SETSTAT` or `OPEN` acts on any path the
fuzzing process can reach. A scratch directory does not confine absolute
paths, `..` or symlinks. #270 asks for OS-level confinement of every
run and every replay, in CI and on a maintainer's machine, a filesystem
reset between inputs, and ADR-0060's rules for findings.

Facts that shape the design (checked on 2026-12-02):

- **The entry point exists.** `sftp::serve(input, output, cwd)`
  (`sftp.rs` L145) serves one session from a byte stream until EOF. It
  is what `serve_stdio` calls for the helper (L124). It is synchronous
  and single-threaded. It builds its handle table per call, so no
  in-memory state carries over between calls. Its buffers are bounded:
  a packet of at most 256 KiB, at most 256 handles, at most 100 names
  per `READDIR`.
- **#43 brings no confinement.** It closed with account mode, which runs
  the helper as the listed account and confines it no further. Threat
  model §5.4.5's last bullet says so. #270's third candidate does not
  apply.
- **Landlock cannot confine the handlers.** The kernel documentation
  says "It is currently not possible to restrict some file-related
  actions accessible through these syscall families: chdir(2), stat(2),
  flock(2), chmod(2), chown(2), setxattr(2), utime(2), fcntl(2),
  access(2)". `FXP_SETSTAT` and `FXP_FSETSTAT` call `chmod`, `chown` and
  `utimes`.
- **Unprivileged user namespaces are restricted on Ubuntu 24.04.** Ubuntu
  23.10 and 24.04 restrict them through AppArmor, on by default. Whether
  GitHub's `ubuntu-24.04` image turns that off was not checked. macOS has
  no such namespaces.
- **The gate image runs a binary built elsewhere, but cannot build
  one.** `libfuzzer-sys` compiles libFuzzer's C++ sources with the `cc`
  crate and links `libstdc++` dynamically (`build.rs` at 0.4.13). The
  gate image (ADR-0059, the digest the gates pin today) has
  `libstdc++6` 16.2.0 and glibc 2.43, but no C++ compiler. It has no
  Python either, and `scripts/fuzz-prepare.sh` runs
  `scripts/align-fuzz-lock.py` (ADR-0060 §2), which imports `tomllib`
  and so needs Python 3.11 or later. Apple's `/usr/bin/python3` is
  3.9.
- **A container of the gate image leaves nothing of the host writable.**
  This was measured on macOS arm64 with Docker 29.10.1, running the image
  with `--read-only`, `--network none`, `--ipc none`,
  `--user 65534:65534`, `--cap-drop ALL` and
  `--security-opt no-new-privileges`:
  - Writable as `nobody`:
    - the tmpfs mounts the run adds;
    - the character devices `null`, `zero`, `full`, `random`, `urandom`
      and `tty`;
    - `/dev/mqueue`, where `open(O_CREAT)` creates a message queue
      that outlives the file descriptor;
    - `/dev/ptmx`, whose master blocks a `read` until the run's
      timeout;
    - the `/proc` entries of every process running as `nobody`,
      `/proc/self/mem` among them.
  - `--ipc none` removes `/dev/shm`.
  - A read-only tmpfs over `/dev/pts` and another over `/dev/mqueue`
    remove the last two. `/dev/ptmx` then fails with "Read-only file
    system".
- **A prototype of this design works.** The target of §1–§4 was built
  with cargo-fuzz 0.13.2 in a `rust:1.100.1` container (Debian trixie,
  glibc 2.41). It ran in a container of the gate image with §3's flags,
  from six session seeds:
  - The replay of the seeds passed, with the seeds mounted read-only.
  - Fuzzing for 120 seconds ran 2,717,675 inputs, about 22,000 per
    second, with the reset of §4 before each one. Coverage rose from 381
    to 736 edges, and the corpus from 6 to 625 entries. There was no
    finding.
  - That prototype stayed in `/`, so relative paths missed the fixed
    tree. With §4's change of working directory, coverage rose:
    - the seeds alone reached 395 edges instead of 381;
    - 60 seconds of fuzzing reached 765 instead of 729.
  - The corpus left the container as a tar stream on standard output,
    with no writable host mount.
  - §4's check refused to run in a container with a writable root, and
    in the confined container run as root.
  - With the processes of §3, item 4, ten seconds of fuzzing and then a
    merge kept 294 of 323 corpus entries. `TMPDIR` pointed inside the
    corpus tmpfs. Without it, the merge stopped with "failed to write to
    the control file: /tmp/libFuzzerTemp.Merge21.txt".

  A binary built on a GitHub runner (glibc 2.39) has not run in the image
  yet. The implementing PR runs it in `build (ubuntu-latest)`, so a
  failure there blocks only that PR.

## Decision

We will fuzz the SFTP request handlers with a new target,
`sftp_handlers`, that runs only inside a disposable container of the
attested gate image. The container leaves nothing of the host writable,
and the target refuses to run without the confinement it relies on.
Every execution of the target goes through one script, in CI and on a
maintainer's machine.

### 1. The target

- `sftp_handlers` feeds its input to the helper's own `serve` as one
  session's client byte stream, `SSH_FXP_INIT` first. The replies are
  discarded.
- The `sftp` target stays. It runs unconfined on any OS, so its
  findings replay anywhere, and it fuzzes the parsers faster than the
  session target does.
- **Confined targets are named in one place.** `fuzz/Cargo.toml` lists
  them under `[package.metadata.quantumssh] confined`. Today the list
  is `sftp_handlers` alone. Every script and workflow that runs targets
  reads that list.
- **ADR-0060 §4's rules change for confined targets only.**
  - A confined target touches the filesystem, but only inside §3's
    container, and never the network.
  - Its control flow may depend on the clock where §Consequences says.

  Every other target keeps both rules as written.

### 2. How the target reaches the handlers

- `quantumssh_core::fuzzing` gets one entry point,
  `sftp_session(input, cwd)`, which calls `sftp::serve(input,
  io::sink(), cwd)`. That call is the whole function. ADR-0060 §3
  applies as written: `serve` is already `pub(crate)`, and nothing
  becomes `pub`.

### 3. The container

The confined runs use the image the gates already pin. The script reads
the reference from `tests/systemd/run_in_docker.sh`, as
`tests/privsep/run_in_docker.sh` does, so a pin bump has one place to
change. The image is verified with `tests/gate-image/verify.sh` on the
host before any container of it runs (ADR-0059 §4).

1. **Isolation.** Every container of the target runs with:
   - `--network none`, `--ipc none`, `--read-only`;
   - `--user 65533:65533` for its first process (item 4), `--cap-drop ALL`
     and `--security-opt no-new-privileges`;
   - read-only tmpfs mounts over `/dev/pts` and `/dev/mqueue`;
   - a `--pids-limit` cap, with room for the child process that
     libFuzzer's merge starts through `/bin/sh`;
   - a `--memory` cap at least the sum of libFuzzer's `-rss_limit_mb`
     (2048 MiB, ADR-0060 §5) and both tmpfs caps (528 MiB), with
     headroom: 3 GiB today. tmpfs pages count against the same limit, so
     a lower cap would let the kernel's OOM killer act before libFuzzer's
     own limit does.
2. **Mounts.** The target binary and the input directories are mounted
   read-only. No host path is mounted writable.
3. **Writable inside.**
   - `/scratch`, a tmpfs owned by the fuzzing user, `65534`, capped at
     16 MiB. It is the only place the handlers are meant to act on (§4).
   - In a run that grows or minimizes a corpus, a second tmpfs, capped
     at 512 MiB, for the corpus, libFuzzer's artifacts and its temporary
     files. `TMPDIR` points inside it, because the merge behind `cmin`
     writes a control file there and fails on the read-only `/tmp`.
     - The script mounts this tmpfs at a path it draws at random for each
       run, `/work-<32 hex digits>`, so the handlers cannot name it.
     - A fuzzed path comes from the mutator, which sees only coverage.
       The replies are discarded, and the kernel's path resolution is not
       instrumented, so no comparison feeds the name back.
     - The corpus therefore stays out of the state one input can leave
       for the next.
     - Item 5's bounds do not depend on the name staying unknown.
   - What §Context lists as left: the stateless character devices,
     and the `/proc` entries of the fuzzing user's processes. Item 4
     makes those libFuzzer's own.
4. **Processes.** The container's first process is `sleep infinity`,
   running as a second non-root user, `65533`, that owns nothing
   writable. Each step runs as its own `docker exec --user 65534:65534`:
   - first the replay, the fuzzing or the merge;
   - then, once that step has exited, the export.

   The export runs whatever the first step's exit status, a finding's
   included: a finding's reproducer is in the artifact directory, and
   the container's tmpfs mounts go with the container. The script
   records the first step's status, runs the export, and only then
   fails the run if that status was a failure.

   The fuzzing step starts in `/` (`docker exec -w /`) and gets the
   corpus and artifact paths as absolute arguments. Before each input,
   the target moves into `/scratch/root` (§4).
   - `/proc/self/cwd` therefore resolves into `/scratch`.
   - `/proc/self/root` resolves to `/`.
   - So no fixed `/proc` path leads into the corpus tmpfs. The one
     exception, a file libFuzzer holds open during a merge, is in
     §Consequences.

   While fuzzed requests run, the only processes of their user are
   libFuzzer's own, the merge's child included. A request therefore
   cannot open another process's `/proc` entries, such as the
   descriptors of the export's stream, which does not exist yet, or the
   first process's working directory.

   Measured on the same setup:
   - with a shell as the first process, running as the fuzzing user, a
     write to `/proc/1/fd/1` reached that shell's standard output;
   - with the first process running as `65533`, the same write fails
     with "Permission denied", and so does listing `/proc/1/fd`.
5. **Results leave as data, within fixed bounds.** Every run sets
   libFuzzer's `-max_len`, the largest input it generates or writes.
   The export writes to standard output, as a tar stream, the regular
   files directly under the corpus and artifact directories whose size
   is at most `-max_len`. Nothing else goes into it: no symlink, no
   directory below those two, no other file type, no larger file.

   **The host's checks are the boundary.** The filter inside only keeps
   the stream small. The host treats the stream as untrusted and
   enforces the bounds again before it writes anything. A tmpfs cap
   bounds the pages in use, not a file's logical size: a `SETSTAT` of
   the size, or a `WRITE` at a large offset, makes a sparse file far
   larger than the cap. The host accepts only:
   - regular members, never sparse ones;
   - members of at most `-max_len` bytes, each with one of libFuzzer's
     names;
   - a fixed maximum number of members, and of bytes read from the
     stream.

   It extracts them flat into fresh directories and keeps neither
   owner nor mode.
6. **libFuzzer's output.** libFuzzer's output and the program's stderr
   reach the host through the fuzzing step's own streams. They go to a
   file there, as ADR-0060 §8 requires.
   - The host keeps at most a fixed amount of that output, from the
     beginning and from the end, where libFuzzer prints its start and a
     finding's report. It drops the middle.
   - The bound is there because a fuzzed `WRITE` to `/dev/stderr` lands
     in that output. For the same reason the text is untrusted.
   - Whether a run found something is decided by the step's exit status
     and the artifacts, never by the text. An exit by signal with no
     artifact, such as an OOM kill, still fails the run.

### 4. Reset, fixture and the confinement check

These live in `fuzz/src/lib.rs`, the harness, not in `quantumssh-core`.

- **Before each input**, the target:
  - sets the mode of `/scratch` and of every directory below it to
    `0700`, each directory before it lists what that directory holds,
    so a fuzzed mode of `0000` on a subdirectory does not stop the
    walk;
  - empties `/scratch`;
  - writes a fixed tree under `/scratch/root`: a regular file, a
    directory holding a file, an empty directory, a symlink to the file
    and a symlink to the directory;
  - changes the process's working directory to `/scratch/root`;
  - serves the input with `/scratch/root` as `serve`'s `cwd`.

  The last two steps are what the helper does:
  - `run_server_if_requested` changes into the home directory
    (`sftp.rs` L109–116);
  - `serve_stdio` then reads the working directory and passes it to
    `serve` as `cwd` (`sftp.rs` L124–128).

  Both are needed. `cwd` resolves only `~` and relative `REALPATH`s,
  and every other handler passes a relative path to the kernel as sent
  (ADR-0041 §4), which resolves it against the process's working
  directory.

  `/scratch` is a mount point, so a fuzzed request cannot remove or
  rename it. A fuzzed `SETSTAT` can change its mode: it can take away
  the owner's permissions, or set the setgid bit, which `mkdir` would
  pass on to the tree the reset writes. That is why the reset sets the
  mode outright rather than adding bits. The reset covers `/scratch`
  only.
  The corpus is out of the handlers' reach (§3, item 3). Besides
  `/scratch`, a request can write only to the stateless character
  devices and to the `/proc` entries of libFuzzer's own processes
  (§3, item 4), which §Consequences covers.
- **Before the first input**, the target checks the confinement it
  relies on, and exits with an error unless all of these hold:
  - it runs on Linux;
  - its effective user is not root;
  - `/` is mounted read-only (`statvfs`);
  - `/scratch` is a tmpfs (`statfs`).

  This check is not the confinement. It catches the accident that
  matters: running the target on a host, for instance from ci.yml's
  replay loop or a maintainer's `cargo fuzz run`. There, `/` is
  writable or `/scratch` is missing, so the target exits before any
  request reaches the handlers.
- The checks call `rustix`, already in the graph through
  `quantumssh-core`, as a direct dependency of the fuzz package. ADR-0060
  §2 aligns its version with the root lockfile's.

### 5. Builds

- **In CI**, `scripts/fuzz-prepare.sh` builds every target on the host,
  as today. Building runs none of them.
- **On a maintainer's machine**, the script builds the target in a
  container of the same gate image, from a copy of the checkout.
  - That container has network, because it installs rustup (which
    reads `rust-toolchain.toml`) and cargo-fuzz (by
    `scripts/fuzz-prepare.sh`).
  - It never runs the target.
  - It produces a binary for the machine's Linux architecture, which is
    the architecture Docker runs natively there.

  On a Linux host, the host build works too.
- **The gate image gains `g++` and `python3`.** `g++` is the C++
  compiler libFuzzer's sources need. `python3` runs the lockfile
  alignment. This supersedes ADR-0059 §1's packages bullet. Both
  install from the same snapshot as everything else in the image. The
  change follows ADR-0059 §5: one PR changes the Dockerfile, and once
  `main` has published and attested the image, a second PR moves the
  pins.

### 6. Where the target runs

- **Every execution goes through `scripts/fuzz-confined.sh`**: the
  replay of seeds and regressions, a time-boxed run, `cmin`, `tmin`, and
  a maintainer's reproduction of a finding.
- **`ci.yml`, `build (ubuntu-latest)`.** The replay loop skips confined
  targets. A step after "Verify the gate image" replays them through the
  script. A confined target missing from the list would run in the loop
  and fail §4's check, so the required check goes red rather than
  running it on the host. No required-check name changes.
- **`fuzz.yml`.** The matrix keeps listing every target (ADR-0060 §7).
  For a confined target, the job verifies the gate image, then fuzzes and
  minimizes through the script. It keeps only `contents: read`, which is
  enough for `verify.sh` (ADR-0059 §4). Its `paths` filter adds the new
  script.
- **Findings.** `scripts/fuzz-run.sh` encrypts what comes out of the
  container as ADR-0060 §8 says. Regressions go to
  `fuzz/regressions/sftp_handlers/`, and the replay in
  `build (ubuntu-latest)` runs them.

### 7. Seeds

- `scripts/fuzz-seeds.py` writes the seeds, using only Python's standard
  library, as it writes every other target's (ADR-0060 errata of
  2026-11-06).
- Each seed is a whole session over §4's tree, `INIT` first. Together
  they reach every request type and extension that ADR-0041 implements.

### 8. Documents

- **Threat model §5.4.5.**
  - The handlers become fuzzed by this ADR's target, inside the
    confinement of §3.
  - The last bullet's "Confinement is #270's" becomes #324's.
- **`docs/operations.md`.** Its fuzzing section gets the recipe for
  reproducing a confined finding through the script.
- **`fuzz/README.md`** documents confined targets.
- **The repository maps.** The `fuzz/` row of `CLAUDE.md` and the
  fuzzing notes of `AGENTS.md` name the confined target.
- **The `fuzzing` module's comment** (`crates/quantumssh-core/src/fuzzing.rs`
  L5–7) says that no entry point touches the filesystem. It names
  `sftp_session` as the one that does, and says that only a confined
  target calls it.

## Consequences

### Positive

- The SFTP request handlers get coverage-guided fuzzing every day, and
  §5.4.5's test handle is fully met.
- No host path is writable from inside the container, in CI or on a
  maintainer's machine. A fuzzed request can reach the scratch tmpfs,
  a few stateless devices and libFuzzer's own processes. It reaches the
  corpus only if it guesses a 128-bit name. During a merge, it can also
  reach the one control file libFuzzer holds open.
- The target fails closed. Run outside the container, it stops before
  the first request.
- Each input starts from the same tree, with the corpus out of reach,
  so a reproducer replays alone, except in the `/proc` case below.
- The shipped code does not change.

### Negative

- **Docker is required** to run this target anywhere, the replay of its
  regressions included. A maintainer without Docker cannot reproduce its
  findings.
- **The gate image grows** by a C++ compiler and Python, which only the
  maintainer's build uses. It moves its pin by ADR-0059 §5's two PRs.
- **Two build environments.** CI builds on the Ubuntu runner, and a
  maintainer builds in the gate image. Both use the toolchain
  `rust-toolchain.toml` pins and the same lockfile.
- **Linux only.** The handlers are fuzzed on Linux. Their one branch for
  other systems, `is_link_unsupported`'s errno list without `EPERM`,
  which `RENAME` uses (`sftp.rs` L912), is not.
- **What a fuzzed request can still reach inside the container.**
  - The corpus tmpfs, but only if it guesses a 128-bit name.
    - It could then change corpus entries, which the next run treats as
      untrusted inputs.
    - It could leave state for a later input.
    - §3's export bounds keep anything it writes there from reaching the
      host.
  - The `/proc` entries of libFuzzer's own processes.
    - A write there persists across inputs, so a reproducer that relies
      on one would not replay alone.
    - A write to `/proc/self/mem` would corrupt the fuzzing process.
    - During a merge, libFuzzer holds its control file open while each
      input runs (`FuzzerMerge.cpp` L220–268 in `libfuzzer-sys` 0.4.13),
      so `/proc/self/fd/<n>` reaches that one file. Writing to it can
      only spoil that merge's result. That result leaves the container
      under §3's export bounds, like any other output.
    - The fuzzer cannot learn such a path from the code under test,
      since path resolution happens in the kernel. If one ever turns
      up, triage sees the path in the reproducer and rejects it as a
      false finding.
- **One branch depends on the clock.** `ls_date` picks the `READDIR`
  longname's date format from the file's mtime and the current time
  (`sftp.rs` L993). A fuzzed `SETSTAT` can set that mtime. Only the
  format of one string depends on it. ADR-0060 §4's rule "Control flow
  depends only on the input" therefore does not fully hold for this
  target, which is why this ADR supersedes it for confined targets
  (Related).

### Neutral

- The fuzz package gets one more direct dependency, `rustix`, which was
  already in its graph.
- The confined target adds one more job to the daily matrix.

## Alternatives considered

### Alternative 1: Landlock inside the target

It needs no container, and the target could restrict itself at
startup. It was not chosen because Landlock cannot restrict `chmod`,
`chown` or `utime`, which `SETSTAT` calls (§Context). It is also
Linux-only, so a maintainer's macOS machine would need a second
mechanism anyway.

### Alternative 2: user and mount namespaces (`unshare`, bubblewrap)

They would give the same filesystem view as a container, without an
image. They were not chosen because:

- Ubuntu 24.04 restricts unprivileged user namespaces by default.
- They do not exist on macOS, where Docker runs a Linux VM anyway.
- Docker gives the same namespaces, plus a read-only root, dropped
  capabilities and an image whose provenance the gates already verify.

### Alternative 3: wait for privilege separation (#43)

It was #270's third candidate. #43 closed without confining the helper
beyond its account (§Context), so there is nothing to wait for.

### Alternative 4: rewrite paths, or a fake filesystem, under `cfg(fuzzing)`

Prefixing every path with the scratch directory, or swapping `std::fs`
for an in-memory filesystem, would need no OS confinement. It was not
chosen because the handlers under test would then be a different code
path from the one that ships, which ADR-0060 §3 rules out. Path
resolution by the kernel is exactly what the handlers leave to it, and
what the fuzzing has to exercise.

### Alternative 5: a writable host mount for the corpus and the artifacts

It is simpler than §3's export stream. It was not chosen because the
fuzzed requests can reach every writable mount they can name. A
writable host directory would let them write to the host, where neither
§3's bounds nor a tmpfs cap apply.

### Alternative 6: Seatbelt (`sandbox-exec`) for native runs on macOS

It would let a maintainer run the target natively. It was not chosen
because `sandbox-exec` is deprecated. It would also be a second
confinement mechanism, with different semantics, to keep correct
beside the container.

### Alternative 7: a Rust image for the maintainer's build

A `rust:<version>` image already has a C++ compiler. It was not chosen
because it names a Rust version outside `rust-toolchain.toml`, which
ADR-0039 rules out. It would also be a second image to pin and verify.

### Alternative 8: confine the shipped helper first, then fuzz it

This would cover the threat model's other half at the same time. It was
not chosen because it changes what the shipped helper can do, which is
#324's to design, probably as an RFC. Fuzzing the handlers as they ship
does not need it.

## Links

- Issues: #270 (this ADR), #324 (confining the shipped helper), #248
  (Phase 3).
- Threat model §5.4.5; ADR-0041 §4; ADR-0059 §1, §4 and §5; ADR-0060
  §2–§9; ADR-0039.
- Landlock, current limitations:
  <https://docs.kernel.org/userspace-api/landlock.html>.
- Ubuntu's restriction of unprivileged user namespaces:
  <https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007>,
  and its default in <https://bugs.launchpad.net/bugs/2046477>.

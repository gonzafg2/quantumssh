# ADR 0078: Build the Linux release tarballs with one script, linked by `rust-lld`, from an emptied environment

- **Status:** Accepted
- **Date:** ACCEPTDATE (accepted with the implementing PR, [#PRNUM](https://github.com/gonzafg2/quantumssh/pull/PRNUM); drafted 2026-12-02)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0022](../rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md) §2 and §8, and the first, second and fourth items of its §9 (Accepted 2026-12-02; [#331](https://github.com/gonzafg2/quantumssh/pull/331)). Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - Supersedes, for the two Linux targets only, two parts of [ADR-0053](0053-release-workflow.md) §2:
    - the `build` row's "`rustup target add <t>`, then `cargo build --release --locked -p quantumssh --target <t>`";
    - "Nothing here claims a reproducible build; that is Phase-3 work."

    Both stand for `aarch64-apple-darwin`. ADR-0053's text is not edited; its Status field names the part this ADR supersedes.
  - Keeps [ADR-0053](0053-release-workflow.md) §3's static-link check, which now runs on the packaged binary (§9), and the tarball's contents of [RFC-0017](../rfcs/0017-alpha-distribution.md) §3 and [ADR-0073](0073-release-tarball-ships-the-account-mode-unit.md).
  - Keeps [ADR-0039](0039-rust-toolchain-pinned-to-exact-release.md): the script installs what `rust-toolchain.toml` names, and names no Rust version.
  - The container that rebuilds with this script is [ADR-0079](0079-rebuild-in-a-pinned-buildpack-deps-container.md). The maintainer's rebuild is [ADR-0080](0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md), the pull-request check is [ADR-0081](0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md), and the documents' text is [ADR-0082](0082-documents-text-for-reproducible-builds.md).
  - Implementation: `scripts/release/build.sh` (new), `scripts/release/package.sh` and `.github/workflows/release.yml`.

## Context

RFC-0022 fixes the three inputs of a Linux release build: the source,
the environment and the instructions. Its measurements found three
causes of divergence, each with a fix:
- the build paths, fixed by `--remap-path-prefix`;
- the build machine's C toolchain at the link step, fixed by
  `rust-lld`;
- the build machine's platform, fixed by building on Linux on the
  target's architecture.

It left to this ADR:
- where the linker is set: a `.cargo/config.toml` in the tree, or the
  script;
- the script's name, fixed paths and remaps;
- how the script makes sure that no other Cargo configuration or
  environment applies;
- the changes to `scripts/release/package.sh`.

**Facts that shape the design** (checked 2026-12-02):

- **Cargo's configuration comes from four places** (Cargo Book,
  "Configuration" and "Environment variables"):
  - a `.cargo/config.toml`, or the older `.cargo/config`, in the
    current directory and in every parent of it;
  - `$CARGO_HOME/config.toml`;
  - `CARGO_*` environment variables, and `RUSTFLAGS`;
  - `--config` on the command line.

  A `[profile.release]` or `build.rustflags` from any of them changes
  the binary.
- **The release runner sets some of them.**
  - At the pinned `dtolnay/rust-toolchain` commit `683b588`,
    `action.yml` writes `CARGO_HOME` to `$GITHUB_ENV`. It also writes
    `CARGO_INCREMENTAL=0` and `CARGO_TERM_COLOR=always` when they are
    unset (lines 59–60 and 128–140).
  - `ci.yml` sets `RUSTFLAGS: -D warnings` for every job.
  - A checkout lives under `/home/runner/work/`. Its parents include the
    runner's home directory, which holds `$CARGO_HOME`.
- **A shared `CARGO_HOME` can feed sources.** Cargo checks a crate's
  checksum against `Cargo.lock` when it downloads the `.crate` file. It
  then builds from the copy it unpacked under
  `$CARGO_HOME/registry/src`, and does not check that copy again.
- **rustup needs its own `CARGO_HOME`; Cargo does not.** With
  `CARGO_HOME` set to an empty directory, rustup 1.29.3's
  `rustup toolchain install` fails: "rustup is not installed at …".
  The `cargo` proxy runs with it.
- **Build scripts and proc-macros link with the machine's `cc`.** They
  are compiled for the host, so the machine needs a C compiler. Their
  code does not reach the binary: with `rust-lld` for the target, gcc
  14.2.0 and gcc 16.2.0 gave the same bytes (RFC-0022, Motivation).

**What this ADR's script gave** (2026-12-02):
- **The setup.**
  - The code was commit `b2170b0`, plus this ADR's `build.sh` and
    `package.sh` and ADR-0079's `rebuild-release.sh`, committed in a
    scratch clone.
  - The machine was a Mac mini M4 Pro in high-performance mode, with
    Docker Desktop 29.10.1 on 2 CPUs.
  - "Runner stand-in" is an `ubuntu:24.04` container that mimics the
    release runner: gcc 13.3.0, a user `runner`, and the toolchain
    installed with the musl target, as `dtolnay/rust-toolchain`
    installs it. It also holds a hostile Cargo configuration, in two
    variants:
    - **A**, in the x86_64 run and the first aarch64 run:
      `CARGO_TERM_COLOR`, `CARGO_INCREMENTAL`, `RUST_BACKTRACE` and
      `RUSTFLAGS=-D warnings` set, and a `~/.cargo/config.toml` with
      `build.rustflags` and a `linker`. The script's own variables
      would override those two keys even without its isolation.
    - **B**, in a second aarch64 run: a `~/.cargo/config.toml` with
      `[profile.release] codegen-units = 1`, which no variable of the
      script overrides.

| Build | Tarball | Binary |
|---|---|---|
| aarch64, the rebuild container of ADR-0079: Debian trixie, gcc 14.2.0, root | `1d376675…` | `7a70f756…` |
| aarch64, the runner stand-in, variant A | `1d376675…` | |
| aarch64, the runner stand-in, variant B | `1d376675…` | `7a70f756…` |
| aarch64, the runner stand-in, variant B, a plain `cargo build` with the same remaps and linker, which reads `~/.cargo/config.toml` | | `e2138aa7…` |
| aarch64, the runner stand-in, staging under a directory whose parent holds `.cargo/config.toml` | Refused: "`…/work/.cargo/config.toml` would apply to the build" | |
| x86_64, the rebuild container, under emulation | `b289ed6f…` | `e09a7fce…` |
| x86_64, the runner stand-in, variant A, under emulation | `b289ed6f…` | |

- The binaries are the ones RFC-0022 measured with `rust-lld` at
  `c65ded1`, built at other paths. The code did not change between the
  two commits.
- The tarballs' members are sorted by name, with owner and group 0, the
  commit's time, and modes 0755 or 0644 (`tar -tv`).
- **The runner stand-in is not a GitHub runner.** The first comparison
  on GitHub's runners is ADR-0081's check, in the implementing pull
  request. If it finds a difference, that pull request records it as an
  erratum here.

**A second run, after review** (same day, same machine), with §3's
empty `RUSTUP_HOME` and its check of the tree itself, on a new scratch
commit:
- The binaries did not change: `7a70f756…` and `e09a7fce…`. The
  rebuild container and the runner stand-in gave the same tarballs,
  `47c81ff0…` for aarch64 and `c2c03428…` for x86_64. They differ from
  the table's only by the commit's time, which each member carries.
- The stand-in also held `rustup override set 1.99.0 --path /tmp`. In a
  directory under `/tmp` that holds the tree's `rust-toolchain.toml`,
  the machine's rustup still chose 1.100.1.
- A tree holding `.cargo/config.toml` was refused before rustup ran:
  "`/tmp/tmp.…/src/.cargo/config.toml` would apply to the build".

## Decision

We will build each Linux release tarball with one script,
`scripts/release/build.sh`. It takes the commit's tree from `git
archive`, builds it in a new directory with an empty `CARGO_HOME`,
an empty `RUSTUP_HOME` and an emptied environment, links with
`rust-lld` and remaps every build path. It then archives the result deterministically. The release
workflow, the rebuild container (ADR-0079) and the pull-request check
(ADR-0081) run it unchanged.

### 1. Interface

```sh
git archive <commit> | SOURCE_DATE_EPOCH=<commit's committer time> \
    bash scripts/release/build.sh <target> <out-dir>
```

- **`<target>`** is `x86_64-unknown-linux-musl` or
  `aarch64-unknown-linux-musl`. Any other target fails.
- **stdin** is the commit's tree, as `git archive` writes it. Only
  committed files enter the build. Untracked files, local changes and
  an existing `target/` do not.
- **`SOURCE_DATE_EPOCH`** is the commit's committer time,
  `git log -1 --format=%ct <commit>`, as the SBOM step already sets it.
  The script fails unless it is set to an integer.
- **Output.** The tarball is written to `<out-dir>`. Its `SHA256SUMS`
  line is printed on stdout, and everything else goes to stderr.

### 2. Checks before building

The script fails, before it builds, unless:
- it runs on Linux on the target's architecture: `uname -s` is `Linux`
  and `uname -m` is `x86_64` or `aarch64`, matching the target;
- `tar` is GNU tar.

### 3. Isolation from the machine

- **A new directory.** The tree is extracted under `mktemp -d`. The
  script fails if the extracted tree, or any parent of it up to `/`,
  holds `.cargo/config` or `.cargo/config.toml`. A committed Cargo
  configuration would put build settings outside this script, so the
  tree may not hold one either.
- **An empty `CARGO_HOME`** for Cargo, beside the tree in the same new
  directory. No `config.toml` or credentials of the machine apply, and
  Cargo downloads and checks every crate against `Cargo.lock`.
- **An empty `RUSTUP_HOME`**, beside it. In the caller's, an installed
  toolchain is whatever files the machine holds: rustup checks a
  component when it downloads it, not afterwards. With an empty one,
  rustup downloads what `rust-toolchain.toml` names and checks each
  component against the channel manifest. The machine's `settings.toml`
  does not apply either. Its directory overrides already lose to the
  tree's `rust-toolchain.toml`, which is nearer (the rustup book,
  "Overrides").
- **An emptied environment.** Cargo and rustup run under `env -i`, with
  only these variables:
  - `PATH` and `HOME`;
  - `RUSTUP_HOME`: the empty one;
  - `CARGO_HOME`: for rustup, the one it is installed in, the caller's
    or `$HOME/.cargo`; for Cargo, the empty one;
  - for Cargo, the linker (§5) and `RUSTFLAGS` (§6), which the script
    sets.

  No `CARGO_*`, `RUSTFLAGS`, `RUSTC_WRAPPER`, `RUSTUP_TOOLCHAIN` or
  compiler variable of the caller reaches the build.

### 4. Toolchain

In the extracted tree, the script runs `rustup toolchain install`,
which installs what `rust-toolchain.toml` names into the empty
`RUSTUP_HOME`, then `rustup target add <target>`. Every build therefore
downloads the toolchain, with the same components on every machine.

### 5. Linker

The script sets `CARGO_TARGET_<TARGET>_LINKER=rust-lld`, the LLD that
the toolchain ships. The tree holds no `.cargo/config.toml`, and §3
fails the build if it ever does.
- Every setting of the build is then in the one script that the
  release, the rebuilds and the pull-request check run.
- Other Cargo commands in the tree, such as contributors' builds, CI's
  `build` jobs and `fuzz/`, keep their linker.

### 6. Paths

`RUSTFLAGS` holds three remaps, so no path of the machine enters the
binary:

| From | To |
|---|---|
| the extracted tree | `/quantumssh` |
| Cargo's empty `CARGO_HOME` | `/cargo` |
| `RUSTUP_HOME` | `/rustup` |

The target directory stays `target/` inside the tree, under the first
remap. Panic messages name source locations under these prefixes.

### 7. The build

`cargo build --release --locked -p quantumssh --target <target>`: the
command and the default release profile of today. The version comes
from `crates/quantumssh/Cargo.toml`, as `scripts/verify-release.sh`
reads it.

### 8. Packaging: `scripts/release/package.sh`

- **Linux targets.** The archive follows reproducible-builds.org,
  "Archive metadata":

  ```sh
  LC_ALL=C tar -C "$stage" --sort=name --mtime="@$SOURCE_DATE_EPOCH" \
      --owner=0 --group=0 --numeric-owner --mode='u=rwX,go=rX' --format=gnu \
      -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"
  ```

  It fails unless `SOURCE_DATE_EPOCH` is set.
- **`aarch64-apple-darwin`** keeps today's command, which macOS's tar
  runs.
- **The contents do not change:** RFC-0017 §3 and ADR-0073.

### 9. The release workflow

In `release.yml`, the two Linux entries of the `build` matrix:
- run `git archive HEAD | SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
  bash scripts/release/build.sh "$TARGET" dist` in place of the `Build`
  and `Package` steps;
- then extract the tarball and run `scripts/release/check-binary.sh` on
  the binary inside it, with the tag's version as today. The check then
  reads the shipped bytes.

Everything else stays:
- the macOS entry;
- the toolchain step, the `build-env-<target>.txt` record, the
  uploads, the gates, the attestations and the draft;
- every job's permissions.

The script installs its own toolchain (§4). On a Linux entry, the
toolchain step's copy then serves only the record's `rustc -vV`, which
names the same release, read from the same `rust-toolchain.toml`.

### 10. What changes the bytes

A change to the source, `Cargo.lock`, `rust-toolchain.toml`,
`build.sh` or `package.sh`, each by pull request. An update of the
runner image or of the rebuild image does not. ADR-0081's check
verifies both on every pull request.

## Consequences

### Positive

- One script defines the build. The release, the maintainer's rebuild
  and anyone else's run the same commands.
- The build no longer depends on what the runner, the action or a
  rebuilder's machine sets for Cargo.
- The static-link check reads the binary that ships, not a copy in
  `target/`.

### Negative

- Every build downloads every crate, since `CARGO_HOME` starts empty.
  The release workflow already ran without a cache (ADR-0053 §1).
- The machine still needs a C compiler, for build scripts and
  proc-macros, even though its version does not matter.
- The Linux binaries' bytes differ from earlier releases, because the
  paths and the linker change (RFC-0022 §8).

### Neutral

- The macOS build is unchanged (RFC-0022 §6).
- `gzip -n -9` replaces `tar -z` for the Linux tarballs: the level the
  measurements across gzip versions used (RFC-0022, Motivation), with no
  name or time in the header.

## Alternatives considered

### Alternative 1: set the linker in a `.cargo/config.toml` in the tree

It would show the linker to anyone who builds the musl targets by hand.
It was not chosen. The file applies to every Cargo command under the
tree, including `fuzz/`, and the script would still have to guarantee
that no other configuration applies. Keeping the whole build in one
script keeps one place to review.

### Alternative 2: build the checkout in place

It would skip the extraction. It was not chosen:
- on the runner, the checkout's parents include the home directory
  that holds `$CARGO_HOME`;
- on a maintainer's or a user's machine, untracked files, local
  changes and an old `target/` would enter the build.

`git archive` gives exactly the commit's tree.

### Alternative 3: keep the machine's `CARGO_HOME`, and check that it holds no `config.toml`

It would save the crate downloads. It was not chosen. A check of known
file names does not cover a credentials file or a crate source already
unpacked there, which Cargo does not check again.

### Alternative 4: Cargo's `trim-paths` instead of `--remap-path-prefix`

It is not stable on 1.100.1 (RFC-0022, Motivation). It can replace the
remaps once it is, through a new ADR.

### Alternative 5: run the static-link check inside the script

It would keep the check next to the build. It was not chosen: the check
runs the binary in a pinned Alpine container, and the rebuild container
(ADR-0079) runs no Docker of its own.

## Links

- Code or configuration that implements this decision:
  `scripts/release/build.sh`, `scripts/release/package.sh`,
  `.github/workflows/release.yml`.
- Related ADRs: ADR-0039, ADR-0053 §2 and §3, ADR-0073, ADR-0079,
  ADR-0080, ADR-0081, ADR-0082.
- Related RFCs: RFC-0017 §3, RFC-0022.
- External: the Cargo Book, "Configuration",
  <https://doc.rust-lang.org/cargo/reference/config.html>, and
  "Environment variables",
  <https://doc.rust-lang.org/cargo/reference/environment-variables.html>;
  the rustc book, "Remap source paths",
  <https://doc.rust-lang.org/rustc/remap-source-paths.html>;
  reproducible-builds.org, "Archive metadata",
  <https://reproducible-builds.org/docs/archives/>, and
  "SOURCE_DATE_EPOCH",
  <https://reproducible-builds.org/docs/source-date-epoch/>.

# Fuzz targets

QuantumSSH's cargo-fuzz targets
([ADR-0060](../docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)).
This package has its own workspace and lockfile, outside the root
workspace. It is built with `--sanitizer none` on the toolchain that
`rust-toolchain.toml` pins, and is never part of a release.

## Layout

| Path | What |
|---|---|
| `fuzz_targets/` | One target per parser of peer-supplied bytes (ADR-0060 §4) |
| `src/lib.rs` | What every target shares: the 64 MiB allocator cap (§5) and the fixtures; and `confined`, the reset and the confinement check of the confined targets (ADR-0076 §4) |
| `fixtures/` | The `authorized_keys` and `trusted_user_ca_keys` the auth targets check against |
| `seeds/<target>/` | Valid inputs every run starts from (§6) |
| `regressions/<target>/` | The minimized input of every fixed finding, committed with its fix |

`scripts/fuzz-seeds.py` writes every file under `fixtures/` and `seeds/`,
and its docstring and comments say where each one comes from. The
script is deterministic, so running it again writes the same bytes.
`corpus/`, `artifacts/` and `target/` are local and ignored.

## Running

From the repository root:

```sh
bash scripts/fuzz-prepare.sh                     # cargo-fuzz, lockfile alignment, build
cargo fuzz list
cargo fuzz run --sanitizer none <target> fuzz/seeds/<target> -- -runs=0   # replay, as CI does
cargo fuzz run --sanitizer none <target>         # fuzz until stopped
```

`build (ubuntu-latest)` runs the replay on every PR, and `fuzz.yml`
fuzzes on PRs and daily on `main`. Triage of a finding is in
[`docs/operations.md`](../docs/operations.md#fuzzing).

## Confined targets

`Cargo.toml` lists them under `[package.metadata.quantumssh] confined`;
today, `sftp_handlers` alone
([ADR-0076](../docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md)).
It serves its input to the SFTP helper's own `serve`, whose request
handlers act on the filesystem with the paths the input names. So it runs
only in a disposable container of the gate image: no network, a read-only
root, no capabilities, and `/scratch`, a tmpfs, as the tree the handlers
act on. The target refuses to start anywhere else. Every run goes
through `scripts/fuzz-confined.sh`, which needs Docker, and a GitHub
token for `tests/gate-image/verify.sh`:

```sh
export GH_TOKEN="$(gh auth token)"
bash scripts/fuzz-confined.sh build sftp_handlers     # in the gate image; on Linux, fuzz-prepare.sh also works
bash scripts/fuzz-confined.sh replay sftp_handlers fuzz/seeds/sftp_handlers
bash scripts/fuzz-confined.sh fuzz sftp_handlers fuzz/corpus/sftp_handlers \
    fuzz/artifacts/sftp_handlers output.txt fuzz/seeds/sftp_handlers -- -max_total_time=60
```

`scripts/fuzz-run.sh`, `ci.yml` and `fuzz.yml` read the list and run
confined targets through the script. The corpus and the artifacts come
out of the container as a tar stream that the host checks before it
writes anything.

## Adding a target

A PR that adds or changes a parser of peer-supplied bytes before
authentication adds or updates its target here in the same PR (§9).

1. Add a `[[bin]]` to `Cargo.toml`. `fuzz.yml` reads its matrix from
   there.
2. Add its seeds to `scripts/fuzz-seeds.py`, and run the script.
3. If the parser is crate-private, add an entry point to
   `crates/quantumssh-core/src/fuzzing.rs`. That module holds no parsing
   logic of its own.

A target reads only its input. It never touches the filesystem or the
network, and it never changes its fixed state. A confined target is the
exception for the filesystem only, inside its container (ADR-0076 §1):
it is added to the `confined` list in the same PR, or ci.yml's replay
runs it on the host, where it refuses to start, and the check fails.

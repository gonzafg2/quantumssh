# ADR 0087: Measure the test suite's coverage with cargo-llvm-cov in CI, as a signal

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Project lead
- **Related:**
  - Follows the OpenSSF Best Practices self-assessment of 2026-12-04 (project 17478), whose one unmet criterion is `test_most`. Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - Keeps the toolchain of [ADR-0039](0039-rust-toolchain-pinned-to-exact-release.md), and treats the number as [ADR-0086](0086-run-openssf-scorecard-on-main-and-publish-its-results.md) treats the Scorecard score: a signal, not a gate.

## Context

The project tests at several layers:
- `cargo test --workspace`: unit tests next to the code, integration
  tests, and known-answer tests for the cryptography;
- the conformance suite, which drives a stock OpenSSH client against the
  release binary
  ([ADR-0062](0062-conformance-suite-driven-by-the-stock-openssh-client.md));
- the privilege-separation and systemd tests, run as root in disposable
  containers
  ([ADR-0065](0065-session-helper-identity-change-checks-and-environment.md),
  [ADR-0067](0067-account-mode-systemd-unit.md));
- daily fuzzing
  ([ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)).

None of them reports which code it runs. The OpenSSF Best Practices
criterion `test_most` suggests a suite that covers most of the code. The
self-assessment marked it unmet, because nothing measured it.

**cargo-llvm-cov** measures the coverage of `cargo test` with rustc's own
source-based instrumentation (`-C instrument-coverage`).
- It needs only the `llvm-tools-preview` component of the pinned stable
  toolchain.
- On stable it reports regions, functions and lines. Branch coverage and
  doctests need a nightly compiler, according to its README.
- Version 0.9.3 (2026-12-03), Apache-2.0 OR MIT, on crates.io.

**A first measurement**, on 2026-12-04 at `ef1470a`: `cargo llvm-cov
--workspace` with cargo-llvm-cov 0.9.3 and Rust 1.100.1, in a container
of the gate image on Linux aarch64. Every test passed under the
instrumentation, the stack-residue tests included. It measured:
- lines: 85.6% (10,747 of 12,556);
- regions: 84.0%;
- functions: 85.9%.

The job's first run on `main`, at `0bb1c50` on Linux x86_64, measured
lines 85.7% (10,761 of 12,556) and functions 85.7% (1,303 of 1,520).

The lowest files are the ones the other layers exercise and `cargo test`
does not:
- `quantumssh/src/account_mode.rs`: 0% of lines;
- `quantumssh-core/src/launcher/runtime.rs`: 20%.
Both run in the privilege-separation test and the conformance suite's
account cases.

## Decision

We will measure the line, region and function coverage of
`cargo test --workspace` on every pull request and every push to `main`,
and publish it in the CI run. The number informs; it does not gate.

### 1. The job

A `coverage` job in `.github/workflows/ci.yml`, on `ubuntu-latest`:
- **Toolchain.** The pinned channel, read from `rust-toolchain.toml` as
  the `build` job reads it, with the `llvm-tools-preview` component.
- **Tool.** `cargo install --locked cargo-llvm-cov --version 0.9.3`, the
  way `release.yml` installs cargo-cyclonedx. Dependabot does not see
  this pin: it is bumped by hand, like cargo-fuzz's in
  `scripts/fuzz-prepare.sh`.
- **Run.** `cargo llvm-cov --workspace`. Its per-file table goes to the
  job summary, and an `lcov.info` file is kept as an artifact for 14
  days.
- **Permissions.** The workflow's `contents: read`, and no secrets.

### 2. A signal, not a gate

- **No threshold.** The job fails only if a test fails or the tool
  breaks, never because the percentage drops.
- **Not a required check.** `build (ubuntu-latest)` already runs the
  tests and stays the required one.
- A reviewer reads the number in the job summary. A change that adds
  code without tests shows up there.

### 3. Measured where the tests are

The number covers `cargo test --workspace` only. The conformance suite,
the privilege-separation and systemd tests and fuzzing run the release
binary or a fuzz build, outside this measurement. A low figure on the
files they exercise is expected, and this ADR names it. Measuring those
layers would need an instrumented binary in each gate. That is not
decided here.

### 4. No coverage service

The results stay in the CI run. They are not uploaded to Codecov,
Coveralls or a similar service.

## Consequences

### Positive

- A measured answer to `test_most`, renewed on every change.
- Reviewers see which new code the tests reach.
- No new secret, token or third-party service.

### Negative

- One more instrumented build of the workspace on every pull request:
  more CI minutes, though in parallel with the other jobs and not
  required.
- The number undercounts the code the other layers test. A reader who
  takes it as the whole picture underrates the account-mode and launcher
  code.
- No branch coverage, because the toolchain is pinned stable.
- The cargo-llvm-cov pin needs a manual bump.

### Neutral

- The job runs on Linux only. The macOS-only paths are not in the
  number.

## Alternatives considered

### Alternative 1: cargo-tarpaulin

It was not chosen. cargo-llvm-cov uses the compiler's own instrumentation
and needs nothing beyond a rustup component.

### Alternative 2: a minimum percentage as a required check

It was not chosen. A threshold rewards tests written for the number, and
a refactor that moves code can fail it without making the tests worse.

### Alternative 3: upload to a coverage service

A service would add pull-request comments and a badge. It was not
chosen: it is a third party with a copy of the data and a token or an
identity in CI, for a number the job summary already shows.

### Alternative 4: branch coverage on a nightly toolchain

It was not chosen. It would bring a second toolchain into CI, against
ADR-0039's single pinned stable release.

## Links

- Code or configuration that implements this decision: the `coverage`
  job in `.github/workflows/ci.yml`, and the command in
  `CONTRIBUTING.md`
  ([#349](https://github.com/gonzafg2/quantumssh/pull/349)).
- Related ADRs: ADR-0039, ADR-0060, ADR-0062, ADR-0065, ADR-0067,
  ADR-0086.
- Sources, checked on 2026-12-04:
  - cargo-llvm-cov's README and its 0.9.3 release,
    <https://github.com/taiki-e/cargo-llvm-cov>;
  - the OpenSSF Best Practices criterion `test_most`,
    <https://www.bestpractices.dev/en/criteria/0#0.test_most>.

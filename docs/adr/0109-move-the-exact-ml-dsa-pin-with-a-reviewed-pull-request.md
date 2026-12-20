# ADR 0109: Move the exact `ml-dsa` pin with a reviewed pull request, not an ADR

- **Status:** Accepted
- **Date:** 2026-12-20 (accepted with this pull request; drafted 2026-12-19)
- **Deciders:** Project lead
- **Related:**
  - Supersedes [ADR-0035](0035-ml-dsa-crate-rustcrypto.md) §1, the version rule. ADR-0035 §2 to §5 stand.
  - Its first use: Dependabot's [#425](https://github.com/gonzafg2/quantumssh/pull/425), which moves the pin from `0.1.2` to `0.1.3`. It replaced [#421](https://github.com/gonzafg2/quantumssh/pull/421), which Dependabot closed on 2026-12-20.
  - The checks a move needs: ADR-0035 §5 (the ACVP vectors), [ADR-0075](0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md) (the host key's stack-residue tests), [ADR-0020](0020-phase-1-ci-openssh-interop-gate.md) and [ADR-0062](0062-conformance-suite-driven-by-the-stock-openssh-client.md) (the OpenSSH conformance suite), [ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md) §2 (the fuzz lockfile).
  - Parallels [ADR-0022](0022-phase-1-async-runtime-tokio.md), where a new `tokio` LTS line takes an ADR and its patch releases do not.

## Context

ADR-0035 §1 pins `ml-dsa` exactly, with an `=` requirement in the
workspace `Cargo.toml`. It names the version: "the first **stable**
`ml-dsa` release (no `-rc`, `-pre` or other pre-release) that contains
RustCrypto/signatures#1386". That release is `0.1.2` (2026-10-31).
Older releases are not acceptable, because the signer is reachable
before authentication, and #1386 fixed its constant-time issues.

The rule names one release, so any later one contradicts it. `ml-dsa`
`0.1.3` came out on 2026-12-09, and Dependabot's #425 moves the pin to
it. Under ADR-0035, each such move needs an ADR that supersedes §1.

`0.1.3`'s CHANGELOG has two entries:
- **Security:** it avoids operand-dependent long multiplies on secret
  coefficients during key generation and signing on Arm Cortex-M3. It
  uses Montgomery arithmetic for the forward and inverse NTT and the
  pointwise products, and replaces wide Barrett products in rounding
  and decomposition (RustCrypto/signatures#1528).
- **Changed:** the minimum `module-lattice` is `0.2.6`.

The project releases for `x86_64-unknown-linux-musl`,
`aarch64-unknown-linux-musl` and `aarch64-apple-darwin`. Cortex-M3 is
not one of them. The changelog does not say whether the new arithmetic
runs only on that target.

What catches a release that changes behaviour already runs on every
pull request:
- the NIST ACVP ML-DSA-44 vectors of ADR-0035 §5
  (`crates/quantumssh-core/tests/acvp_mldsa44.rs`);
- the host key's stack-residue tests (ADR-0075), which `build
  (ubuntu-latest)` runs by name;
- the OpenSSH conformance suite, in which a stock client verifies the
  server's composite signature on every connection.

## Decision

We will keep `ml-dsa` pinned exactly. A later `0.1.x` release replaces
the pin through a reviewed pull request, without an ADR.

### 1. The pin

- `ml-dsa` stays an `=` requirement in the workspace `Cargo.toml`, so
  `cargo update` never moves the `ml-dsa` crate on its own.
- The pinned release is a stable `0.1.x`, no older than `0.1.2`, the
  first that contains RustCrypto/signatures#1386. ADR-0035 §1's reason
  for that floor stands.

### 2. What a move needs

A pull request that moves the pin within `0.1.x` merges when:
- it states what the release changes, from the crate's CHANGELOG, and
  which of the three release targets each change reaches, as far as
  the changelog says. In a pull request from Dependabot, a comment
  states it;
- the ACVP vectors of ADR-0035 §5 pass;
- the host key's stack-residue tests pass (ADR-0075);
- the OpenSSH conformance suite passes (ADR-0020, ADR-0062);
- the fuzz targets build and replay their seeds against it, with
  `fuzz/Cargo.lock` aligned to the root lockfile (ADR-0060 §2).

All but the first already run on every pull request. The project
lead, who authorizes each merge, checks the first.

### 3. What stays an ADR

- A release outside `0.1.x`. The crate is before `1.0`, so a new minor
  release may break its API.
- A pre-release.
- A change to ADR-0035 §2 (the features), §3 (the signing mode) or §4
  (key derivation and verification), or a change of crate.

Dependabot does not propose a release outside `0.1.x`:
`.github/dependabot.yml` ignores minor and major updates of `ml-dsa`,
as it does for `tokio` under ADR-0022.

### 4. The first move

#425 moves the pin to `0.1.3`, under §2. The same pull request
updates the comment on the pin in `Cargo.toml`, which cites ADR-0035's
rule.

## Consequences

### Positive

- A patch release of `ml-dsa`, a security fix included, reaches `main`
  through one reviewed pull request, not through an ADR each time.
- The exact pin stays: nothing moves the `ml-dsa` crate unless a pull
  request says so.

### Negative

- The review of a move is lighter than an ADR's. A change the
  changelog does not name, and the vectors, the stack-residue tests
  and the conformance suite do not catch, can pass. An ADR for each
  release would read the same changelog and rely on the same checks.
- The pin covers the `ml-dsa` crate, not its dependencies.
  `module-lattice`, which carries part of its arithmetic, is not
  pinned: `ml-dsa` and `ml-kem` require it with a caret requirement,
  as they did under ADR-0035. It moves with the lockfile, an `ml-kem`
  update included, without §2's statement. The vectors, the
  stack-residue tests and the conformance suite still run on that pull
  request.
- Dependabot no longer reports an `ml-dsa` release outside `0.1.x`. A
  RustSec advisory against the pinned release still fails `cargo deny`
  on every pull request and the weekly `cargo audit`.

### Neutral

- `.github/dependabot.yml` keeps proposing patch updates of `ml-dsa`,
  grouped with the others, and now ignores its minor and major ones
  (§3).
- A move is a dependency update. RFC-0027 does not count it as
  feature work, so it can merge during a pass and during the freeze.
- The primitive crates are outside the audit's scope
  (`docs/audits/scope.md`, "Out of scope"). How QuantumSSH calls them
  is inside it, and a move does not change that code.

## Alternatives considered

### Alternative 1: one superseding ADR for each move

Not chosen. ADR-0035's rule names one release, so every patch release
would need an ADR. `0.1.3` came out 39 days after `0.1.2`.

### Alternative 2: a caret requirement, `0.1.2`

Not chosen. `cargo update` could then move `ml-dsa` inside any pull
request that refreshes the lockfile, without anyone deciding it.

### Alternative 3: keep `0.1.2`, and have Dependabot ignore `ml-dsa`

Not chosen. The project would not hear of a release that fixes its
targets. And newer `ml-kem` releases require a newer `module-lattice`,
which `ml-dsa` shares: `ml-dsa` `0.1.2` would run on a
`module-lattice` it was not released with, while the pin stayed put.

### Alternative 4: also pin `module-lattice` exactly

Not chosen. It is not a direct dependency, so pinning it means listing
it in the workspace `Cargo.toml` only to constrain it. And `ml-kem`
shares it: each `ml-kem` release that raises its floor would wait for
a pull request that moves the second pin, while ADR-0019 lets `ml-kem`
itself move with a caret requirement.

## Links

- Decision source: Dependabot's #421 and #425, and `ml-dsa`'s CHANGELOG as of
  `0.1.3` (<https://github.com/RustCrypto/signatures/blob/master/ml-dsa/CHANGELOG.md>),
  read on 2026-12-19.
- Related ADRs: ADR-0020, ADR-0022, ADR-0035, ADR-0060, ADR-0062,
  ADR-0075.
- Related RFCs: RFC-0012, RFC-0027.

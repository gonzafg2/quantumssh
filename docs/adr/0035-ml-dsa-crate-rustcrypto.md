# ADR 0035: Use `RustCrypto/ml-dsa` for the ML-DSA-44 half of the composite host key

- **Status:** Accepted; §1, the version rule, is superseded by [ADR-0109](0109-move-the-exact-ml-dsa-pin-with-a-reviewed-pull-request.md): the pin stays exact, and a reviewed pull request moves it within `0.1.x`. §2 to §5 stand
- **Date:** 2026-11-02 (accepted with the implementing PR [#242](https://github.com/gonzafg2/quantumssh/pull/242); drafted 2026-10-11)
- **Deciders:** Project lead
- **Related:** Subsidiary ADR 1 ("the ML-DSA primitive crate") of [RFC-0012](../rfcs/0012-composite-host-key-cutover.md) §Subsidiary decisions, which implements [RFC-0006](../rfcs/0006-post-quantum-host-key-signatures.md); the dependency layer of [RFC-0007](../rfcs/0007-cryptographic-primitive-migration-procedure.md) §2 ("a crate-selection ADR paralleling ADR-0019"); parallels [ADR-0019](0019-phase-1-ml-kem-crate-rustcrypto.md) (`ml-kem`); builds on [ADR-0036](0036-dalek-3x-coordinated-bump.md) (`ed25519-dalek` 3.x, which already locks `signature` 3.0.0); constrained by [ADR-0010](0010-toolchain-pinning-resolver-3-edition-2024-msrv-1-92.md) (MSRV 1.92) and [ADR-0018](0018-phase-1-unsafe-code-forbid-workspace.md) (`unsafe_code = "forbid"`).

## Context

RFC-0012 cuts host authentication over to the composite
`ssh-mldsa44-ed25519`. The Ed25519 half is already in the tree
(`ed25519-dalek`); the ML-DSA-44 half (FIPS 204) needs a crate, and
RFC-0006 and RFC-0007 both require that choice to be its own ADR, as
ADR-0019 was for ML-KEM.

What the crate must do, fixed by RFC-0012 §Reference-level explanation:

- Derive the signing key from a 32-byte seed with
  `ML-DSA.KeyGen_internal` (FIPS 204 §6.1), because the composite stores
  seeds, not expanded keys.
- Sign with an explicit FIPS 204 context string (`ctx = Label`), and
  verify with it.
- Keep private state zeroizable (RFC-0012 §Key material).

What makes this choice stricter than ADR-0019's: **host-key signing is
reachable before authentication.** Every key exchange ends with the
server signing the exchange hash, so an unauthenticated peer can obtain
— and time — as many signatures as it opens connections. Constant-time
signing is a hard requirement, not a quality attribute.

Candidates surveyed on 2026-10-11:

| Crate | Version | Shape | Notes |
|---|---|---|---|
| `RustCrypto/ml-dsa` | 0.1.1 (2026-06-05) | Pure Rust; `unsafe_code = "forbid"` in its own manifest; `no_std` | ML-DSA-44/65/87; ACVP and Wycheproof vectors; `from_seed`, `sign_randomized` / `sign_deterministic` with `ctx`, `verify_with_context`; no independent audit |
| `libcrux-ml-dsa` | 0.0.11 (2026-10-07) | Rust with `unsafe` in SIMD paths; `0.0.x` API | Four RustSec advisories in 2026 (RUSTSEC-2026-0076, -0077, -0125, -0126), two rated high |
| `fips204` | 0.4.6 (2024-12-22) | Pure Rust | No release in almost two years |
| `aws-lc-rs` | 1.18.1 | FFI to C (AWS-LC) | `PqdsaKeyPair::sign(&self, msg, signature)` takes **no context string**, so it cannot produce the composite's `ctx = Label` signature |
| `pqcrypto-mldsa` | 0.1.2 | FFI to PQClean | Unmaintained (RUSTSEC-2026-0166, which recommends migrating to `ml-dsa`) |

`RustCrypto/ml-dsa` history matters for the version rule below:

- RUSTSEC-2025-0144, a timing side channel in `Decompose` during
  signing, was patched in `0.1.0-rc.3`. 0.1.1 is clean in RustSec.
- [RustCrypto/signatures#1386](https://github.com/RustCrypto/signatures/pull/1386),
  "ml-dsa: fix constant time issues" (`infinity_norm`,
  `coeff_from_half_byte`), merged on 2026-06-24 as `31b75402e4`. As of
  2026-10-11 it is in **no published release**; crates.io's latest is
  still 0.1.1.

## Decision

We will use **`RustCrypto/ml-dsa`** for the ML-DSA-44 half of the
composite host key.

1. **Version rule.** The pin is the first **stable** `ml-dsa` release
   (no `-rc`, `-pre` or other pre-release) that contains
   RustCrypto/signatures#1386, pinned exactly with an `=` requirement in
   the workspace `Cargo.toml`. **0.1.1 is not acceptable**: its signing
   path predates the constant-time fixes, and the signer is reachable
   before authentication (Context). That release is **0.1.2**
   (2026-10-31): its CHANGELOG lists #1386 under Security ("Fixed
   constant time issues"), and the workspace pins `ml-dsa = "=0.1.2"`.
2. **Features.** `default-features = false, features = ["zeroize",
   "rand_core"]`, following the workspace convention (ADR-0019). Each
   feature has its own reason:
   - `zeroize` is enabled for private-state erasure (RFC-0012 §Key
     material).
   - `rand_core` is enabled because it gates `sign_randomized`
     (`#[cfg(feature = "rand_core")]` in `signing.rs`).
   - `pkcs8` (a default) is off: keys come from the `openssh-key-v1`
     container, not PKCS#8.
   - `getrandom` (a default) is off: it would add a second randomness
     path inside `ml-dsa`. The RNG is passed in by the caller instead
     (item 3), so the workspace keeps one OS-randomness dependency.
   - `alloc` (a default) is off: the surface the composite uses
     (`from_seed`, `sign_randomized`, `verify_with_context`) does not
     need it, and enabled surface is kept to what is used.

   A `cargo check` of `quantumssh-core` with this feature set compiled
   against 0.1.1, and the implementation builds on it against 0.1.2.
3. **Signing mode: hedged, with `getrandom::SysRng`.** We call
   `sign_randomized` with `ctx = "COMPSIG-MLDSA44-Ed25519-SHA512"` and
   `&mut getrandom::SysRng` as the RNG.
   - `SysRng` comes from the `sys_rng` feature of the workspace's
     existing `getrandom` 0.4 dependency. It implements `rand_core`
     0.10's `TryCryptoRng` over the same OS source as the
     `getrandom::fill` calls the workspace already makes (`kex.rs`,
     `wire.rs`, `cipher.rs`). It needs no first-party adapter and adds
     no crate: `rand_core` 0.10.1 is already in `Cargo.lock`.
   - This was checked end to end against `ml-dsa` 0.1.1 and `getrandom`
     0.4.3 in a scratch crate: seed → `from_seed` → two
     `sign_randomized` calls → `verify_with_context`. Verification
     succeeds with the right `ctx`, fails with an empty `ctx`, and the
     two signatures differ.
   - **RNG failure fails closed.** `SysRng` is fallible, so
     `sign_randomized` can return an error. Host-key signing therefore
     becomes fallible: today `HostKey::sign` returns `Vec<u8>`
     (`host_key.rs:165`). An error aborts the key exchange with
     `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`, the path `kex.rs` already
     takes for `getrandom` failures (`Rejection::kex_failed("rng-failure")`).
     It never panics on this pre-auth path.

   The hedged variant is FIPS 204's default, and it is what OpenSSH 10.6
   does: its
   `ssh-mldsa-eddsa.c` fills a fresh `mldsa_rnd` with `arc4random_buf`
   for every signature. Byte-for-byte parity with OpenSSH is therefore
   neither possible nor required; verifiers accept any valid signature.
4. **Key derivation and verification.** Keys come from the stored seed
   through `from_seed` (FIPS 204 `KeyGen_internal`). Verification, used
   by the project's own tests, goes through `verify_with_context` with
   the same `ctx`.
5. **Conformance vectors run as tests**, as ADR-0019 required for
   ML-KEM. Two layers are covered:
   - **The primitive.** The implementation PR runs the NIST ACVP
     ML-DSA-44 vectors against the pinned crate:
     - `keyGen` through `from_seed`;
     - `sigGen` through `sign_internal`, in both groups: deterministic
       with a zeroed `rnd`, and hedged with each vector's `rnd`;
     - `sigVer` through `verify_internal`.

     These are FIPS 204's *internal* interfaces, and the ACVP vectors
     are defined against them. The upstream harness at `ml-dsa/v0.1.1`
     uses the same calls (`tests/sig-gen.rs`, `tests/sig-ver.rs`).
     `sign_internal` is test-only upstream (Alternative 5), so it
     appears only in tests, never in production code. Loading the
     vectors' expanded keys goes through `ExpandedSigningKey::from_expanded`,
     which upstream marks `#[deprecated]`. Its own harness wraps it in
     `#[allow(deprecated)]`, and ours does the same, in tests only. If
     upstream later gates these methods behind a feature, that feature
     is enabled for dev-dependencies only. If it removes them, the
     harness moves to the replacement API. Both are re-checked against
     the pinned release.
   - **The external interface with a context string.** The same file
     also runs ACVP's ML-DSA-44 `sigGen` (deterministic) and `sigVer`
     groups for FIPS 204's external, pure interface, through
     `sign_deterministic` and `verify_with_context`: the
     `0 ‖ len(ctx) ‖ ctx ‖ M` framing the composite signs through.
     The vectors are `crates/quantumssh-core/tests/vectors/ml-dsa-44-acvp.txt`,
     extracted by `scripts/extract-acvp-mldsa44.py`, and the test is
     `tests/acvp_mldsa44.rs`.
   - **The external framing.** What production calls is
     `sign_randomized` with `ctx = Label` and the composite `M'`. The
     LAMPS draft's composite test vectors cover it where they are
     published, and the ADR-0020 interop gate covers it end to end,
     because a stock OpenSSH client verifies the server's composite
     signature on every connection.

   Together these catch a crate upgrade that changes behaviour, in the
   primitive or in the framing, instead of letting it pass silently.

## Consequences

### Positive

- The PQ signature path is pure Rust and `forbid`-compatible, with no FFI
  toolchain, mirroring ADR-0019.
- One vendor family for both post-quantum primitives (`ml-kem`,
  `ml-dsa`). The `ml-dsa` dependencies already in `Cargo.lock`
  (`module-lattice`, `hybrid-array`, `ctutils`, `crypto-common`, and
  `signature` 3.0.0, which `ed25519-dalek` 3.0.0 brought in under
  ADR-0036) resolve to the versions already locked, so they add no
  duplicate.
- The version rule ties the pin to a concrete, verifiable fix rather
  than to a date.

### Negative

- **No independent audit.** Shared with every candidate, as ADR-0019
  recorded for ML-KEM. RFC-0012's composite contains the impact: a
  defect confined to the ML-DSA half degrades host authentication to
  Ed25519 alone, not below it.
- **`0.1.0` now waits on an upstream release.** If RustCrypto does not
  publish a release with #1386, the cut-over and with it `0.1.0` wait
  (RFC-0012 §Ordering). A git dependency is not an escape hatch:
  `deny.toml` sets `allow-git = []`.
- **One new crate in `Cargo.lock`** with 0.1.2: `ml-dsa` itself,
  licensed Apache-2.0 OR MIT, which `deny.toml` allows. `shake` and
  `sponge-cursor`, which 0.1.1 would also have added, are already
  locked through `ml-kem` 0.3.3. Two crates `ml-kem` shares move:
  `ctutils` 0.4.6 → 0.4.7 and `module-lattice` 0.2.3 → 0.2.4, and the
  ML-KEM-768 ACVP vectors still pass on them.
- **Crate-internal secret state is not erased.** This ADR records it as
  the residual RFC-0012 §Key material asks for. Two sources were
  surveyed against 0.1.1; 0.1.2 closes one:
  - **Signing temporaries.** The `zeroize` feature erases only the key
    structures. The per-signature temporaries `sign_randomized` creates
    are plain buffers in 0.1.2: `rnd` in `raw_sign_randomized`, and
    `rhopp` and the mask `y` in `try_raw_sign_mu`. They live inside the
    crate, out of the caller's reach. QuantumSSH's own state follows
    the RFC-0012 rule in full; these temporaries do not. This residual
    stands, within threat-model §4.3's best-effort erasure, until
    upstream zeroizes them.
  - **SHAKE state.** In 0.1.1 the `zeroize` feature did not reach the
    `shake` dependency, so the sponge that absorbs the seed and `rnd`
    was not erased. 0.1.2 wires `shake/zeroize` into it
    (RustCrypto/signatures#1473), which closes this residual without a
    direct `shake` dependency.
- **One feature added to an existing dependency.** The workspace's
  `getrandom` gains `sys_rng` (item 3). No new crate, since `rand_core`
  0.10.1 is already resolved.

### Neutral

- `cargo deny check` runs in the PR that adds the dependency. This ADR
  checked its inputs by hand: licences against `deny.toml`, and
  advisories against RustSec.

## Alternatives considered

### Alternative 1: `libcrux-ml-dsa`

It has partial formal-verification artefacts. It was not chosen
because of its `0.0.x` API, `unsafe` in its SIMD paths, and four RustSec
advisories in 2026, two of them in signature verification rated high.
Unlike ADR-0019's ML-KEM fallback, there is no byte-parity trigger to
reserve it for, because hedged signatures are not reproducible.

### Alternative 2: `aws-lc-rs`

Rejected. It is FFI to C, breaking the pure-Rust posture, and its
`PqdsaKeyPair::sign` takes no context string, so it cannot implement the
composite at all.

### Alternative 3: `fips204`

Pure Rust and `unsafe`-free, but with no release since 2024-12-22. It
can serve as an audit reference; it cannot be a load-bearing dependency,
for the same reason ADR-0019 gave for `fips203`.

### Alternative 4: `pqcrypto-mldsa`

Rejected. It is FFI, and RustSec declares it unmaintained.

### Alternative 5: `ExpandedSigningKey::sign_internal` with a caller-filled `rnd`

FIPS 204 `Sign_internal` with an explicit 32-byte `rnd` would mirror
`kex.rs`'s `getrandom::fill` + `encapsulate_deterministic` pattern and
need no RNG trait. It was rejected because upstream marks the method
test-only (`// TODO(RLB) Only expose based on a feature. Tests need
access, but normal code shouldn't.` in 0.1.1's `signing.rs`), so it can
disappear in exactly the release this ADR pins. It would also move the
`0 || len(ctx) || ctx || M` framing into first-party code.

### Alternative 6: a first-party `TryCryptoRng` adapter over `getrandom::fill`

It works, but it re-implements what `getrandom::SysRng` already
provides upstream, and it would make `rand_core` a direct dependency in
order to implement the trait. Rejected in favour of `sys_rng`.

### Alternative 7: pin `ml-dsa` 0.1.1 now

Rejected. It ships without the constant-time fixes, on a signing path an
unauthenticated peer can drive and time.

## Links

- Decision source: [RFC-0012](../rfcs/0012-composite-host-key-cutover.md) §Subsidiary decisions (1) and §Ordering; [RFC-0006](../rfcs/0006-post-quantum-host-key-signatures.md) §Unresolved questions ("Primitive crate").
- Upstream: [RustCrypto/signatures `ml-dsa`](https://github.com/RustCrypto/signatures/tree/master/ml-dsa); [#1386](https://github.com/RustCrypto/signatures/pull/1386) (constant-time fixes, merged 2026-06-24, unreleased as of 2026-10-11); [RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html).
- Alternatives: [RustSec `libcrux-ml-dsa`](https://rustsec.org/packages/libcrux-ml-dsa.html); [RUSTSEC-2026-0166](https://rustsec.org/advisories/RUSTSEC-2026-0166.html) (`pqcrypto-mldsa` unmaintained); [`aws-lc-rs` `PqdsaKeyPair`](https://docs.rs/aws-lc-rs/1.18.1/aws_lc_rs/signature/struct.PqdsaKeyPair.html).
- Hedged signing in OpenSSH: `ssh-mldsa-eddsa.c` at tag `V_10_6_P1` of [openssh-portable](https://github.com/openssh/openssh-portable).
- Roadmap: Phase 2 — [`#109`](https://github.com/gonzafg2/quantumssh/issues/109).
- Implementation: [#242](https://github.com/gonzafg2/quantumssh/pull/242), which adds the dependency, pins `=0.1.2`, and flips this ADR to `Accepted`.

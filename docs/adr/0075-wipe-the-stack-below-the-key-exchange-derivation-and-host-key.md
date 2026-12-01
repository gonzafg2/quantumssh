# ADR 0075: Wipe the stack below the key exchange, the key derivation and the host-key operations

- **Status:** Proposed
- **Date:** — (set on acceptance; drafted 2026-12-01)
- **Deciders:** Project lead
- **Related:**
  - [#286](https://github.com/gonzafg2/quantumssh/issues/286), which tracks the measurement this ADR acts on. The measurement and the harness are on branch `measure/stack-residue-286`, and its results are in #286.
  - Extends to three more places the mechanism of [ADR-0061](0061-wipe-the-stack-below-the-transport-ciphers.md), whose §6 left them out until they were measured.
  - [Threat model](../threat-model.md) §4.3, which names #286 for what is not measured. The implementing PR updates that text.
  - Keeps these decisions unchanged:
    - [ADR-0018](0018-phase-1-unsafe-code-forbid-workspace.md): no first-party `unsafe`. `zeroize::zeroize_stack` is a safe function.
    - [ADR-0021](0021-phase-1-negotiation-profile.md) and [ADR-0047](0047-host-key-algorithm-ssh-mldsa44-ed25519.md): the key exchange and the host-key algorithm do not change.

## Context

ADR-0061 wipes the stack below the transport ciphers. Three more places
handle key material, and #286 measured what they leave on the stack.

**The method is ADR-0061's.**

- **The probe:** the probe of `cipher.rs`'s `stack_residue` tests, with
  its planted-value control.
- **The frames:** each operation runs under the same padding and caller
  frame.
- **No pollution:** the stack is cleared before each step, and every
  reference value is computed on another thread.
- **What counts:** a chunk counts when 16 contiguous bytes of a value are
  on the stack, raw or with each 32-bit word byte-swapped, which is how
  SHA-2's message schedule holds its input.
- **Where:** `rust:1.100.1` containers on arm64 natively, and on x86_64
  under emulation, in the dev and the release profile.

**What the current code leaves (chunks found / chunks in the value):**

| Step | Value | arm64 dev | arm64 release | x86_64 dev | x86_64 release |
|---|---|---|---|---|---|
| exchange | `K` | 2/2 | 2/2 | 2/2 | 2/2 |
| exchange | `K_PQ` | 2/2 | 2/2 | 2/2 | 2/2 |
| exchange | `K_CL` | 1/2 | 2/2 | 1/2 | 1/2 |
| exchange | the X25519 secret | 2/2 | 0 | 2/2 | 0 |
| exchange hash | `K` | 0 | 2/2 | 0 | 2/2 |
| derive | a derived key | 4/4 | 2/4 | 4/4 | 2/4 |
| load | both seeds | 4/4 | 4/4 | 4/4 | 4/4 |
| load | ML-DSA's `K` | 2/2 | 2/2 | 2/2 | 2/2 |
| sign | ML-DSA's `K` | 2/2 | 2/2 | 2/2 | 2/2 |
| sign | Ed25519's hash prefix | 2/2 | 0 | 2/2 | 0 |

The ML-KEM seed `m` left nothing in any configuration.

**What the numbers mean:**

- **The host key is the one long-lived secret, and every key exchange
  signs with it.** ML-DSA's `K` is part of its private key, and each
  signature leaves it on the stack of the worker thread that signed.
- **The shared secret and its halves are left after every exchange.**
  `K` is also moved by value between the transport's type-state stages
  (`transport.rs`), a copy the probe cannot see from inside `kex`.
- **The exchange hash puts `K` through SHA-256 on the stack.** `H` is
  not a secret, but computing it leaves `K` in the release profile. Today
  the transport calls `sign` right after it, with no `.await` between
  them, so `sign`'s wipe would clear it only because of that call
  order.
- **The load is one call,** made when the server starts.
- **A residue after the host key is dropped is an artifact of the
  harness,** which moves the key by value into `drop`. In production the
  key lives in an `Arc<HostKey>` and is dropped in place.

**How deep the operations go, and what a wipe costs.** Measured on an M4
Pro in high-performance mode. The x86_64 timings ran under emulation and
are not a cost.

| Operation | Depth, release | Depth, dev | Time, arm64 release |
|---|---|---|---|
| exchange | 32 KiB | 110 KiB | 72 µs |
| exchange hash | about 1 KiB | 20 KiB | — |
| derive | 1.2 KiB | 20 KiB | — |
| sign | 80 KiB | 215 KiB | 310 µs |
| load | 200 KiB | more than 384 KiB | once |

`zeroize::zeroize_stack` costs about 5.3 ns per KiB on arm64: 0.67 µs for
128 KiB.

**A prototype on the same branch cleared everything.** It is the design
below. With it the probe finds no chunk of any value in any of the four
configurations, and the full test suite passes on arm64 in both
profiles.

## Decision

We will wipe the stack below the key exchange, the exchange hash, each
key derivation, each host-key signature and each host-key load. We will also keep the shared
secret and the host key's signing key on the heap.

### 1. The shared secret and the signing key live behind a `Box`

- **The shared secret.** `HybridOutcome::shared_secret` and the
  transport's `NewKeys` stage hold `K` as `Box<Zeroizing<[u8; 32]>>`. The
  stages of the type-state machine are moved by value, and a move then
  copies a pointer, not `K`.
- **The signing key.** `HostKey` holds its `SigningKey` as
  `Box<SigningKey>`. That key carries ML-DSA's expanded private key, so
  building a `HostKey` or moving one copies a pointer, not the key.

### 2. Each operation wipes after its work

`kex::hybrid_exchange`, `kex::exchange_hash`, `kex::derive_key`,
`HostKey::sign`, `HostKey::from_openssh_pem` and `HostKey::from_seeds`
each become a thin wrapper, as ADR-0061 §2 does:

- The wrapper calls an `#[inline(never)]` inner function that does the
  work, then calls `zeroize::zeroize_stack`, then returns the result.
- The wipe is inside the function, not at its call sites. The exchange,
  the exchange hash and the signature each have two call sites, the first
  key exchange and the re-key, and a caller cannot forget what it never
  had to do. That also holds where one wipe would happen to cover
  another today: no function relies on the call that follows it.
- **`host_key::generate_host_key` gets no wipe.** `quantumssh keygen` writes the
  key file and the process exits.

### 3. The wipe sizes

| Function | Wipe | Dev depth | Release margin |
|---|---|---|---|
| `hybrid_exchange` | 128 KiB | 110 KiB | 4× |
| `exchange_hash` | 32 KiB | 20 KiB | about 30× |
| `derive_key` | 32 KiB | 20 KiB | about 25× |
| `HostKey::sign` | 256 KiB | 215 KiB | 3× |
| `from_openssh_pem`, `from_seeds` | 512 KiB | more than 384 KiB | 2.5× |

- **Why the dev profile sets the size.** The tests of §5 run in both
  profiles, as ADR-0061's do, and the dev profile goes deeper. One size
  per function covers both, rather than two sizes that each have to stay
  right.
- **What it costs.** About 0.7 µs for the exchange, 0.2 µs for the
  exchange hash, 0.7 µs for the four derivations (the encryption key and
  IV of each direction; AEAD derives no MAC key) and 1.3 µs for the
  signature. That is about 3 µs per key exchange against about 380 µs of
  work, under 1 %. The load adds about 2.7 µs, once.
- **Room for the wipe.** Every call runs on a thread with at least
  2 MiB of stack: the main thread, a tokio worker, or a test thread.
- **If a size stops holding,** because a toolchain or a primitive crate
  makes an operation deeper, the test of §5 fails, and the size is raised
  in that PR.

### 4. `zeroize` is unchanged

`zeroize_stack` is already in use (ADR-0061 §4). No package is added.

### 5. A test keeps it true

The tests are built like ADR-0061 §5's. They run on Linux, in safe Rust,
and read the stack of their own thread through `/proc`.

- **The probe sees.** The planted-value control.
- **The exchange leaves nothing.** After `hybrid_exchange`, no chunk of
  `K`, `K_PQ`, `K_CL`, the X25519 secret raw or clamped, or `m`. The
  test supplies the randomness through `hybrid_exchange_with`, so the
  secrets are values it knows.
- **The exchange hash leaves nothing:** no chunk of `K`, raw or
  word-swapped.
- **The derivation leaves nothing:** no chunk of the derived key, raw or
  word-swapped.
- **The host key leaves nothing:**
  - after `from_seeds` and after `sign`, no chunk of the seeds, of
    Ed25519's expanded halves, or of ML-DSA's `K`;
  - `K` is read from ML-DSA's deprecated `to_expanded` encoding, in the
    test only.

CI's `build (ubuntu-latest)` step that runs ADR-0061's tests runs these
too, in the dev and the release profile, and fails if they did not run.

### 6. What the wipe does not reach

- **Values the probe cannot name.** ML-DSA's `s1`, `s2` and `t0` in
  their unpacked and NTT forms, the hedged randomness of each signature,
  and Ed25519's reduced scalar. The wipe clears the whole region, so it
  clears these too. The tests only check the values they can name.
- **Registers,** and any copy the compiler places above a wrapper's
  frame, as ADR-0061 says of its own wipe.
- **`H`,** the exchange hash, which is not a secret: the client receives
  it signed.

**Why an ADR, not an RFC.** This adds no dependency, changes no default
and no protocol, and changes no public interface of the binary. It is
ADR-0061's mechanism, applied to three more places.

## Consequences

### Positive

- **Every measured case is cleared.** The key exchange, the exchange
  hash, the key derivation and the host key stop leaving their secrets on
  the stack, on both architectures and in both profiles.
- **ML-DSA's `K` no longer stays on a worker thread's stack** after each
  key exchange.
- **Threat model §4.3 can close #286's part.** It keeps only what no
  wipe reaches.
- **No dependency, no `unsafe`,** and three source files: `kex.rs`,
  `host_key.rs` and `transport.rs`.

### Negative

- **It is best effort,** as ADR-0061's wipe is (§6).
- **About 3 µs per key exchange,** under 1 % of its work.
- **aarch64 on Linux has no automated check.** CI runs the tests on
  x86_64, as for ADR-0061. The aarch64 figures are the ones in this ADR.

### Neutral

- **Two more heap allocations:** one for `K` per key exchange, and one
  for the signing key per load.
- **While a session is live, its keys are in memory in any case.** What
  this changes is what an idle worker thread's stack holds between key
  exchanges.

## Alternatives considered

### Alternative 1: leave it as documented

Threat model §4.3 already says this is not measured. Rejected: it is now
measured, a long-lived secret is left after every key exchange, and the
mitigation needs no `unsafe` and no dependency.

### Alternative 2: wipe at the call sites in the transport

Rejected, as in ADR-0061: eight call sites, each a place to forget, and
tests and fuzz targets call these functions too.

### Alternative 3: one wipe at the end of the whole key exchange

Rejected. The transport awaits I/O between the signature and the end of
the exchange. While that task waits, other tasks run on the thread, over
a stack that still holds the residue.

### Alternative 4: sizes per profile

Use smaller wipes in release, behind `cfg(debug_assertions)`. Rejected:
two sizes per function to keep right, for about 2 µs per key exchange.

## Links

- [#286](https://github.com/gonzafg2/quantumssh/issues/286); [ADR-0061](0061-wipe-the-stack-below-the-transport-ciphers.md); [threat model](../threat-model.md) §4.3.
- `zeroize` 1.9, `zeroize_stack`; `ml-dsa` 0.1.2, `ExpandedSigningKey::to_expanded`.

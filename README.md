# QuantumSSH

[![OpenSSH interop](https://img.shields.io/github/actions/workflow/status/gonzafg2/quantumssh/interop.yml?branch=main&style=flat-square&label=OpenSSH%20interop)](https://github.com/gonzafg2/quantumssh/actions/workflows/interop.yml)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/gonzafg2/quantumssh?style=flat-square&label=OpenSSF%20Scorecard)](https://scorecard.dev/viewer/?uri=github.com/gonzafg2/quantumssh)
[![OpenSSF Best Practices](https://img.shields.io/cii/level/17478?style=flat-square&label=OpenSSF%20Best%20Practices)](https://www.bestpractices.dev/projects/17478)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.21448953-1682D4?style=flat-square&logo=zenodo&logoColor=white)](https://doi.org/10.5281/zenodo.21448953)
[![License](https://img.shields.io/badge/License-Apache%202.0-D22128?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.92%2B-CE422B?style=flat-square&logo=rust&logoColor=white)](rust-toolchain.toml)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-2EA043?style=flat-square)](docs/adr/0018-phase-1-unsafe-code-forbid-workspace.md)
[![status](https://img.shields.io/badge/status-alpha-E36209?style=flat-square)](#status)

> SSH for the next 30 years, not the past 30.
> **Open source. No NDAs. No exceptions.**

**QuantumSSH** is a memory-safe, post-quantum-first SSH server written in Rust. It is designed from scratch for a world where encrypted traffic can be recorded today and decrypted later, once a quantum computer can break its key exchange.

We are not forking OpenSSH. We are not adding PQ algorithms as an option. We are building the SSH server we believe should exist by default in 2030 — and we are building it as **genuinely open infrastructure**, freely auditable, freely forkable, freely usable.

---

## Status

🚧 **Alpha — `0.4.4` released, with the last fixes of stage 1 of the audit; Phase 2 complete. Not for production before Phase 3.** Stage 1, the AI-assisted review, is published: [`docs/audits/ai-review/report-v0.4.0.md`](./docs/audits/ai-review/report-v0.4.0.md).

Phase 0 (foundation) and Phase 1 (walking skeleton) are done: the greenfield SSH-2 server in Rust accepts OpenSSH 10.x clients end-to-end (hybrid `mlkem768x25519-sha256`, Ed25519 host keys at the time, publickey auth, single-command `exec`, structured `tracing`, CI interop gate).

Phase 2 (“Usable”) is done and shipped as `0.1.0`, the first public release — tracked in [#109](https://github.com/gonzafg2/quantumssh/issues/109). It brought: TOML configuration file and StrictModes checks, concurrent accept loop with admission control, graceful shutdown, interactive PTY sessions, systemd integration, SFTP, OpenSSH user certificates, the composite post-quantum host key, and the freeze of the negotiation profile, audit-log schema and configuration schema. The server is not hardened for production: it has had no security audit yet (Phase 3). Per-user privilege separation shipped in [`0.3.0`](https://github.com/gonzafg2/quantumssh/releases/tag/v0.3.0) as account mode, on Linux ([#43](https://github.com/gonzafg2/quantumssh/issues/43)): each session runs as the listed account its user name selects. Service-account mode keeps threat model §8.12's posture. Continuous fuzzing of every pre-authentication parser runs since [ADR-0060](./docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md).

Supporting infrastructure (DNS, TLS, email, signing, repository hardening) is described in [`docs/infrastructure.md`](./docs/infrastructure.md); independent verification recipes live in [`docs/operations.md`](./docs/operations.md). Decision records live in [`docs/adr/`](./docs/adr/) and [`docs/rfcs/`](./docs/rfcs/). Running the server under systemd: [`docs/deployment.md`](./docs/deployment.md).

### What is post-quantum today

| Layer | Algorithm | Post-quantum? |
|---|---|---|
| Key exchange | `mlkem768x25519-sha256`, the only one offered | **Yes.** ML-KEM-768 (NIST category 3) with X25519; both halves must succeed |
| Host authentication | `ssh-mldsa44-ed25519`, the only host-key algorithm | **Yes.** ML-DSA-44 (NIST category 2) with Ed25519; both signatures must verify |
| User-certificate authority | `ssh-mldsa44-ed25519`, the only CA key type accepted | **Yes.** The same composite |
| User keys | `ssh-mldsa44-ed25519` or `ssh-ed25519`, bare or in a certificate | **The composite: yes**, as for host keys. **`ssh-ed25519`: no.** Classical, accepted for a window. Both on `main`, not released yet |
| Session encryption | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` | **Yes.** 256-bit symmetric keys. Grover's algorithm leaves them about 128 bits of strength; Shor's, which breaks X25519 and Ed25519, does not apply |

Traffic recorded today is protected by the key exchange, whatever signs the handshake. Against a quantum computer that protection is the ML-KEM-768 half alone, from a crate that has had no independent audit ([below](#what-vouches-for-the-primitives)). What is not post-quantum is an `ssh-ed25519` user key: an attacker with a quantum computer able to break Ed25519 could derive its private key from the public key and log in as that user, though not read sessions recorded before ([threat model §7](./docs/threat-model.md#7-residual-risk)). Composite user keys ([RFC-0025](./docs/rfcs/0025-post-quantum-user-keys.md)) are on `main` and not released yet. The first release that includes them, a `0.4.x` before `0.5.0` unless an audit funded first holds them back ([RFC-0027](./docs/rfcs/0027-feature-work-merges-before-the-independent-audit.md)), opens a window in which both types are accepted; a later release refuses `ssh-ed25519`. An operator can refuse it sooner with `[auth] refuse_ed25519_user_keys` ([`docs/deployment.md`](./docs/deployment.md#composite-user-keys)).

### What vouches for the primitives

QuantumSSH writes the protocol and takes its cryptographic primitives from existing crates. Not all of them have had an independent audit. The audits they do report predate the versions pinned here, and the project knows of no other:

| Crates | Independent audit |
|---|---|
| `ml-kem`, `ml-dsa` (the post-quantum halves) | None. Each crate's README says so ([ADR-0019](./docs/adr/0019-phase-1-ml-kem-crate-rustcrypto.md), [ADR-0035](./docs/adr/0035-ml-dsa-crate-rustcrypto.md)) |
| `module-lattice`, `sha3`, `shake`, `keccak`, `ctutils`, `cmov` (arithmetic, hashing and constant-time helpers under them) | None. `ctutils` and `cmov` say so; the others state none, and `module-lattice` carries RustCrypto's hazmat warning |
| `aes-gcm`, `aes`, `ghash`, `polyval`, `chacha20`, `poly1305` | One, by NCC Group, reported in February 2020 with no significant findings. It covers earlier versions. It predates `poly1305`'s AVX2 backend, the ARM backends of `aes` and `chacha20`, and the unpadded Poly1305 call this server uses |
| `curve25519-dalek`, under `x25519-dalek` and `ed25519-dalek` | Its changelog records a Quarkslab audit in the 1.x series. The project knows of none of the 5.x series used here, or of the two crates above it ([ADR-0036](./docs/adr/0036-dalek-3x-coordinated-bump.md)). Its README and changelog also report formal verification of parts of the crate |
| `sha2`, `ctr`, `subtle`, `getrandom` | None stated by the crates |

The table lists the crates that implement an algorithm. The crates under them that carry traits, buffers and erasure, `zeroize` among them, state no audit either.

This repository's tests check ML-KEM-768 and ML-DSA-44 against NIST ACVP vectors, and X25519, the ChaCha20 keystream and Poly1305 against one published vector each. AES-256-GCM, Ed25519 and SHA-2 have no known-answer test of their own here; the conformance suite exercises them against a stock OpenSSH client. That is evidence of conformance, not an audit.

Some cryptographic code is this project's own, and no crate audit covers it: the `chacha20-poly1305@openssh.com` construction, assembled from the `chacha20` and `poly1305` crates; the AES-GCM nonce counter; the hybrid key exchange around ML-KEM-768 and X25519, with the randomness it passes to ML-KEM's encapsulation, its combiner and the key derivation; and the composite signature's message and encoding. That code is in the Phase 3 audit's scope.

The Phase 3 audit is scoped to how QuantumSSH calls these crates, not to the crates themselves ([`docs/audits/scope.md`](./docs/audits/scope.md)). The hybrid design stands in for the missing audits in one case only: a cryptographic weakness confined to one half of the key exchange or of the host-key signature leaves the other half standing against an attacker without a quantum computer. It does not contain a memory-safety bug in a crate, a fault in what both halves share (the system's randomness, the hash that combines them), or a fault in the session ciphers, which have no second half. Against an attacker with a quantum computer, the post-quantum half stands alone.

## Install

QuantumSSH is alpha software and has had no security audit yet: it is not for production before Phase 3.

- **Release binaries.** Each [release](https://github.com/gonzafg2/quantumssh/releases) publishes static Linux binaries (`x86_64`, `aarch64`) and a macOS arm64 binary, with a PGP-signed `SHA256SUMS` and build provenance. Verify a download as [`SECURITY.md`](./SECURITY.md#verifying-a-release) explains before you install it.
- **Homebrew** (macOS arm64, Linux), for a single-user evaluation: `brew install gonzafg2/quantumssh/quantumssh`.
- **From source**, with the Rust toolchain [`rust-toolchain.toml`](./rust-toolchain.toml) pins: `cargo build --release`.

To run it as a service, follow [`docs/deployment.md`](./docs/deployment.md): systemd, the configuration file, account mode, Homebrew and Windows through WSL2. Clients must be OpenSSH 10.6 or newer ([§10](./docs/deployment.md#10-clients-openssh-106-or-newer)).

---

## The problem

SSH is the protocol that runs the internet's plumbing. Every server, every deployment, every CI pipeline, every embedded device with a control plane — they all speak SSH. The dominant implementation, OpenSSH, is a triumph of careful C engineering and has served us extraordinarily well.

But it carries two compounding burdens:

**1. Memory unsafety.** OpenSSH is ~120,000 lines of C. Despite world-class discipline from its maintainers, the broader ecosystem it depends on (and the shells, PAM modules, and OS primitives it integrates with) has produced a steady cadence of CVEs over the years. The 2024 `xz-utils` backdoor, which targeted OpenSSH's authentication path through a compression dependency, made clear how fragile the trust chain has become.

**2. The quantum cliff.** SSH was built on classical public-key cryptography: Diffie-Hellman key exchange over finite fields and elliptic curves, authenticated by classical signatures (RSA, ECDSA, Ed25519). All of them fall to Shor's algorithm on a sufficiently capable quantum computer. The key exchange has started to move: OpenSSH "has offered post-quantum key agreement (KexAlgorithms) by default since release 9.0 (April 2022)" ([OpenSSH](https://www.openssh.org/pq.html)). It is still classical on any connection whose two ends do not negotiate a hybrid exchange — an older server or client, an implementation without one, a configuration that disables it. The signatures that authenticate hosts and users are further behind: "most currently-used signature algorithms (including RSA and ECDSA) can be broken by a quantum computer" (same page), and OpenSSH enabled a post-quantum one, the composite `ssh-mldsa44-ed25519`, only in 10.6, in October 2026 ([release notes](https://www.openssh.org/txt/release-10.6)). The threat model that matters today is not "quantum computers exist tomorrow" — it is **harvest-now-decrypt-later**. NIST describes it as the threat "in which adversaries collect encrypted data now with the goal of decrypting it once quantum technology matures" ([NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), §1). RFC 10042 states it for SSH: "an adversary could record the encrypted communication sent between the client and server in an SSH session and later decrypt it when sufficiently large quantum computers become available" ([§1](https://www.rfc-editor.org/rfc/rfc10042.html#section-1)). Both describe a threat; neither reports an observed case. A session that protects information with a long shelf life — source code, infrastructure secrets, regulated banking data, personal correspondence — is exposed to it when its key exchange is classical: "Traffic sent today is at risk of decryption unless post-quantum key agreement is used" ([OpenSSH](https://www.openssh.org/pq.html)).

OpenSSH is responding. Version 10.0 made the ML-KEM hybrid key exchange the default. GitHub rolled out hybrid post-quantum SSH access (`sntrup761x25519-sha512@openssh.com`) on 17 September 2025; the algorithm is selected automatically for modern clients with no opt-in required. The direction is right. But the implementations are bolted onto a 25-year-old codebase in a memory-unsafe language, retaining decades of legacy algorithms, configuration surface, and edge cases — every line of which is a potential attack surface and a maintenance burden.

CVE-2026-123158 ("sshole", fixed in OpenSSH 10.6p2 on 5 November 2026) shows what that surface costs. On Alpine and other musl-based systems without PAM, `sshd`'s password authentication, which OpenSSH enables by default, accepted a password of 257 to 1024 bytes for any account whose `/etc/shadow` password field is `*`, the usual state of a key-only account: it holds no password hash, so no password should match. Locked accounts, whose field is `!`, were not affected ([Alpine's advisory](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/)). `sshd` hashed the password with another account's salt, musl's SHA-512 `crypt()` rejects a key over 256 bytes by returning `*`, and that equals the stored `*`. It was not a memory-safety bug; two components that were each correct disagreed at their seam. QuantumSSH has no password authentication to bypass ([threat model §5.3.5](./docs/threat-model.md#535-password-authentication-bypass)).

We think there is room for a different answer.

---

## The vision

QuantumSSH is built around four technical commitments and one structural one.

**Memory-safe by construction.** Written in Rust. No first-party `unsafe`, anywhere: the workspace sets `unsafe_code = "forbid"` ([ADR-0018](./docs/adr/0018-phase-1-unsafe-code-forbid-workspace.md)), with no `#[allow]` escape. The borrow checker is a feature, not a tax.

**Post-quantum by default, not by opt-in.** Hybrid key exchange (ML-KEM + X25519) is the default and only supported family. Users do not need to know what PQ means or how to configure it. The right thing happens out of the box. Host keys are post-quantum too: the composite `ssh-mldsa44-ed25519` (ML-DSA-44 and Ed25519, both required) is the only host-key algorithm ([RFC-0012](./docs/rfcs/0012-composite-host-key-cutover.md)), so clients need OpenSSH 10.6 or later. User keys came last, because user authentication carries no harvest-now-decrypt-later exposure: on `main` a user key may be the same composite, and `ssh-ed25519` stays accepted for a window. That ordering is deliberate; see the [threat model §6.1](./docs/threat-model.md#61-cryptographic-posture).

**Zero legacy.** No SSH-1. No RSA. No DSA. No ECDSA over NIST curves. No CBC modes. No `diffie-hellman-group1/14-sha1`. No `ssh-rsa`. No password authentication. No compression. None of it is compiled in, not merely configured off, and the line moves with what NIST and the IETF disallow ([RFC-0009](./docs/rfcs/0009-zero-legacy-moving-frontier.md)). We refuse to inherit 25 years of "it's still there because someone's old router needs it."

**Small attack surface.** The `0.1.0` MVP is public-key authentication, command execution, an interactive PTY shell, and SFTP. That is it. Today the server does public-key authentication, single-command `exec`, interactive PTY sessions, and SFTP ([#109](https://github.com/gonzafg2/quantumssh/issues/109)). Port forwarding, X11 forwarding, agent forwarding, and other features are explicit opt-ins, gated behind feature flags and configuration.

**Open source as a permanent commitment.** This is not a marketing posture. See the next section.

---

## Open source, really

Cryptographic infrastructure earns trust through three things: time, scrutiny, and the ability for anyone to verify the claims. The third is non-negotiable, and we are explicit about it because the broader landscape is increasingly using *open* as a marketing word for things that are not.

**QuantumSSH is, and will always be, Apache 2.0.**

We commit publicly and permanently to:

- **No source-available licensing.** Source-available is not open source. We will not adopt licenses that restrict commercial use, fork rights, redistribution, or modification.
- **No NDAs to read the code.** Every line is in the public repository from the first commit. Always.
- **No "Enterprise Edition" with fundamentally different code.** If we ever offer paid services, they will be services around the open project (support, hosting, integration), not a bifurcated codebase where the real version is private.
- **No relicensing rug-pull.** Every contributor's work stays under the license they contributed under. We will not pull a future BUSL or AGPL conversion on accepted contributions. Governance will be structured to make such a move structurally hard, not just unlikely.
- **No patents enforced against the project.** Apache 2.0's patent grant flows in both directions. Any patents Fleming Science and Technologies SpA holds related to this work are licensed to all users of the project, royalty-free, irrevocably.

This commitment is in the README on purpose. If a future version of this project quietly removes this section, that itself is the signal something has changed. We invite the community to hold us to this.

---

## Non-goals

We are deliberately not trying to be:

- **A drop-in replacement for OpenSSH.** Configuration files, command-line flags, and behaviors will diverge where doing so produces a safer or simpler system.
- **Backwards-compatible with old clients.** If your client cannot speak modern, hybrid-PQ SSH, it does not connect. Period.
- **The fastest SSH server.** OpenSSH is fast enough. Our optimization target is correctness, then security, then ergonomics. Performance comes after.
- **An academic research vehicle.** We use the algorithms NIST has standardized and that the broader community is converging on. We do not invent crypto.

---

## Roadmap

### Phase 0 — Foundation (complete)
- ✅ Manifesto, README, governance model
- ✅ Threat model document — see [`docs/threat-model.md`](./docs/threat-model.md); structural changes go through the RFC process from here.
- ✅ SSH stack foundation decision — **greenfield on existing primitive crates**, not `russh`; decided and accepted in [RFC-0003](./docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md) (2026-06-10, [#9](https://github.com/gonzafg2/quantumssh/issues/9)).

Phase 0 also delivered the project's supporting infrastructure (DNS with DNSSEC, TLS with HSTS preload submission, inbound email forwarding, a published project PGP key, branch protection on `main` enforcing signed commits, and CI scaffolding) and the initial ADR catalog. See [`docs/infrastructure.md`](./docs/infrastructure.md) for the current state, [`docs/operations.md`](./docs/operations.md) for independent verification recipes, and [`docs/adr/`](./docs/adr/) for the decision records (the catalog has grown with Phase 1 and Phase 2).

### Phase 1 — Walking skeleton (complete)
Tracked in [#9](https://github.com/gonzafg2/quantumssh/issues/9) (closed). Stack and tooling decisions are Accepted:

- **Stack:** greenfield SSH-2 transport, KEX, auth, and channel layers on existing primitive crates (`ml-kem`, `x25519-dalek`, `ed25519-dalek`, `chacha20` + `poly1305`, `aes-gcm`) — no `russh` dependency ([RFC-0003](./docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md)). Which of them have had an audit is under [What vouches for the primitives](#what-vouches-for-the-primitives).
- **Workspace:** `crates/quantumssh` (binary) + `crates/quantumssh-core` (library), `unsafe_code = "forbid"` workspace-wide ([ADR-0017](./docs/adr/0017-phase-1-workspace-topology-two-crates-flat.md), [ADR-0018](./docs/adr/0018-phase-1-unsafe-code-forbid-workspace.md)).
- **ML-KEM-768 crate:** `RustCrypto/ml-kem` ([ADR-0019](./docs/adr/0019-phase-1-ml-kem-crate-rustcrypto.md)).
- **CI interop gate:** every PR exercises a real OpenSSH 10.x client end-to-end ([ADR-0020](./docs/adr/0020-phase-1-ci-openssh-interop-gate.md)).

Acceptance criteria (all met):
- ✅ Server listens on a port, accepts a connection
- ✅ Hybrid PQ key exchange (`mlkem768x25519-sha256` — only algorithm offered)
- ✅ Ed25519 host key (replaced before `0.1.0` by the composite `ssh-mldsa44-ed25519`, [RFC-0012](./docs/rfcs/0012-composite-host-key-cutover.md))
- ✅ Public-key authentication only
- ✅ Single-command execution
- ✅ Structured logging via `tracing`
- ✅ A real OpenSSH 10.x client completes connect/auth/exec/close in CI (hard gate)

Also landed in Phase 1 beyond the original checklist: AEAD-only ciphers, strict-kex, re-keying ([ADR-0026](./docs/adr/0026-phase-1-rekeying-policy.md)), and the Phase-1 audit-log schema ([ADR-0024](./docs/adr/0024-phase-1-log-event-schema.md)).

### Phase 2 — Usable (complete)
Tracked in [#109](https://github.com/gonzafg2/quantumssh/issues/109). Scoping (non-normative): [`docs/plans/phase2-scoping.md`](./docs/plans/phase2-scoping.md).

- ✅ Configuration file (TOML, not `sshd_config`) — [RFC-0010](./docs/rfcs/0010-configuration-file.md), [ADR-0029](./docs/adr/0029-phase-2-config-file-v1-schema-parser-strictmodes.md), implemented in [#128](https://github.com/gonzafg2/quantumssh/pull/128)
- ✅ Concurrent connections, admission limits, graceful shutdown — [ADR-0028](./docs/adr/0028-phase-2-concurrent-connections-limits-graceful-shutdown.md), implemented in [#129](https://github.com/gonzafg2/quantumssh/pull/129)
- ✅ Interactive PTY sessions — [ADR-0038](./docs/adr/0038-phase-2-interactive-pty-sessions.md), implemented in [#189](https://github.com/gonzafg2/quantumssh/pull/189), [#192](https://github.com/gonzafg2/quantumssh/pull/192) and [#193](https://github.com/gonzafg2/quantumssh/pull/193)
- ✅ SFTP subsystem — [RFC-0013](./docs/rfcs/0013-sftp-subsystem.md), [ADR-0041](./docs/adr/0041-sftp-v3-server-in-a-re-exec-helper.md), [ADR-0042](./docs/adr/0042-exec-finished-channel-byte-counts.md), implemented in [#196](https://github.com/gonzafg2/quantumssh/pull/196)
- ✅ OpenSSH user certificates from trusted CAs — [RFC-0008](./docs/rfcs/0008-ssh-certificate-authentication.md), [ADR-0050](./docs/adr/0050-accept-openssh-user-certificates.md), [ADR-0051](./docs/adr/0051-certificate-audit-fields.md), implemented in [#237](https://github.com/gonzafg2/quantumssh/pull/237)
- ✅ Composite post-quantum host key `ssh-mldsa44-ed25519` — [RFC-0012](./docs/rfcs/0012-composite-host-key-cutover.md), [ADR-0035](./docs/adr/0035-ml-dsa-crate-rustcrypto.md), [ADR-0047](./docs/adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md), [ADR-0048](./docs/adr/0048-openssh-interop-client-on-debian-forky.md), implemented in [#242](https://github.com/gonzafg2/quantumssh/pull/242)
- ✅ systemd integration — [ADR-0043](./docs/adr/0043-systemd-notify-service-and-reference-unit.md), implemented in [#198](https://github.com/gonzafg2/quantumssh/pull/198); operator guide in [`docs/deployment.md`](./docs/deployment.md)
- ✅ First public release: `0.1.0` (one-way freeze of negotiation profile + audit-log `schema_version`)

### Phase 3 — Hardening
Tracked in [#248](https://github.com/gonzafg2/quantumssh/issues/248).

- ✅ Continuous fuzzing with `cargo-fuzz` of every pre-authentication parser — [ADR-0060](./docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md), implemented in [#272](https://github.com/gonzafg2/quantumssh/pull/272). The channel layer's inbound messages and window arithmetic have their target since [#292](https://github.com/gonzafg2/quantumssh/pull/292) ([#271](https://github.com/gonzafg2/quantumssh/issues/271)); the SFTP request handlers have theirs, run in a confined container, since [#328](https://github.com/gonzafg2/quantumssh/pull/328) ([ADR-0076](./docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md), [#270](https://github.com/gonzafg2/quantumssh/issues/270)).
- OSS-Fuzz integration, once the project meets its bar
- ✅ Conformance tests against the OpenSSH client — [ADR-0062](./docs/adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md), implemented in [#290](https://github.com/gonzafg2/quantumssh/pull/290): a case for every documented behaviour a stock client can reach, refusals included, listed in [`tests/interop/CASES.md`](./tests/interop/CASES.md) and run on every PR and every release artifact
- ✅ Per-user privilege separation, which closes threat model §8.12 in account mode — decided by [RFC-0020](./docs/rfcs/0020-privilege-separation-root-launcher-and-session-helper.md), on the identity model of [RFC-0019](./docs/rfcs/0019-identity-model-ssh-user-name-to-os-account.md); shipped in [`0.3.0`](https://github.com/gonzafg2/quantumssh/releases/tag/v0.3.0) as account mode on Linux ([#43](https://github.com/gonzafg2/quantumssh/issues/43))
- ✅ Reproducible builds of the Linux release tarballs, checked by the maintainer's rebuild before signing — decided by [RFC-0022](./docs/rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md), [ADR-0078](./docs/adr/0078-build-the-linux-release-tarballs-with-one-script.md) to [ADR-0082](./docs/adr/0082-documents-text-for-reproducible-builds.md), implemented in [#333](https://github.com/gonzafg2/quantumssh/pull/333) and first shipped in [`0.4.0`](https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.0); anyone can rebuild a release with `scripts/rebuild-release.sh`
- Security audit, after an AI-assisted review — decided by [RFC-0023](./docs/rfcs/0023-the-phase-3-security-audit.md); implementation through its ADRs. The AI-assisted review is done and its [report](./docs/audits/ai-review/report-v0.4.0.md) published. The independent audit is to be paid by a program that contracts the auditor ([ADR-0085](./docs/adr/0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md)); as of 2026-12-08 no program has funded it, and the project has no channel for donations
- Post-quantum user keys: `ssh-mldsa44-ed25519` accepted next to `ssh-ed25519` for a window that opens in the first release that includes them, a `0.4.x` before `0.5.0` unless an audit funded first holds them back, then alone — decided by [RFC-0025](./docs/rfcs/0025-post-quantum-user-keys.md) and sequenced by [RFC-0027](./docs/rfcs/0027-feature-work-merges-before-the-independent-audit.md); implemented on `main` in [#429](https://github.com/gonzafg2/quantumssh/pull/429) ([ADR-0100](./docs/adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) to [ADR-0104](./docs/adr/0104-the-user-key-window-opens-after-0.5.0.md)), not released yet
- First production-candidate release: `0.5.0`
- ✅ Prebuilt binaries (Linux x86_64/aarch64, macOS arm64) with provenance, and a Homebrew tap ([RFC-0017](docs/rfcs/0017-alpha-distribution.md)): shipped in [`0.2.0`](https://github.com/gonzafg2/quantumssh/releases/tag/v0.2.0), tap [`gonzafg2/homebrew-quantumssh`](https://github.com/gonzafg2/homebrew-quantumssh)

### Phase 4 — Ecosystem
- Distribution packages (Debian, Arch, Alpine, homebrew-core)
- Documentation site
- Reference deployment patterns
- Quantum-readiness guidance for regulated industries

Each phase ships when it is ready, not on a calendar. We do not estimate Phase durations: the schedule is a function of correctness, scrutiny, and community formation, and committing to a timeline would invert the priority. We are not in a hurry. Cryptographic infrastructure earns trust slowly.

---

## Why Rust, why now

Rust is the first systems language with C's performance characteristics, memory safety as a core guarantee, and a modern toolchain. It is being adopted for exactly this class of problem: the Linux kernel is integrating Rust drivers; Cloudflare replaced nginx with Pingora (Rust); Microsoft is rewriting parts of Windows in Rust; ISRG (the foundation behind Let's Encrypt) funds memory-safe rewrites of `sudo`, `ntpd`, and the DNS stack through their [Prossimo](https://www.memorysafety.org/) project.

SSH has not yet had its moment as truly open, memory-safe, post-quantum infrastructure. We think it is overdue.

We also think the post-quantum transition is the right inflection point. Every infrastructure team in the world will need to migrate to PQ-capable SSH within the next decade. They can do it by upgrading OpenSSH incrementally, or they can do it by adopting a tool that was designed for that world from day one. Both are valid. We are building the second option, and keeping it open while we do.

---

## Project values

- **Correctness over cleverness.** Boring code that obviously works beats elegant code that probably works.
- **Documentation is part of the product.** A protocol implementation no one understands is a protocol implementation no one can audit.
- **Spanish and English are first-class.** Documentation, blog posts, and conference talks will exist in both languages. Latin America has been a consumer of systems software for too long. We intend to be a producer.
- **Small surface, sharp edges.** We will say no to features more often than yes. Every feature is a permanent commitment to maintain, audit, and reason about.
- **Open governance.** Design decisions go through public RFCs. There is no benevolent dictator in the long run; there is a community that documents its reasoning so newcomers can understand how things came to be.

---

## Related work

We owe the community honesty about what already exists in this space. Several projects share part of QuantumSSH's territory, and our positioning is best understood next to theirs.

**OpenSSH** is the mature, dominant implementation. Written in C, actively maintained, and integrating PQ key exchange (`mlkem768x25519-sha256` is the default in 10.0+). It carries 25 years of legacy by design — a feature for compatibility, a burden for security. QuantumSSH is not a replacement for OpenSSH; it is an alternative with different tradeoffs.

**`russh`** is a Rust library implementing the SSH protocol, both client and server primitives. QuantumSSH does not depend on `russh` as a crate — Phase 1 implements the SSH-2 protocol layers greenfield, on existing cryptographic primitive crates ([RFC-0003](./docs/rfcs/0003-phase-1-ssh-stack-greenfield-vs-russh.md)). `russh` is the closest reference implementation we read while building, and that role is acknowledged in RFC-0003 §"What does not change": the project's protocol work in Rust is a teaching artifact, not a competitor.

**Open Quantum Safe (`liboqs`, `liboqs-rust`)** at the University of Waterloo provides the post-quantum primitives that make this kind of project possible at all. Their `openssh` fork is research-oriented and, as of December 2026, based on OpenSSH 10.4 (its default branch, `OQS-v10`). QuantumSSH does not depend on `liboqs`: [ADR-0019](./docs/adr/0019-phase-1-ml-kem-crate-rustcrypto.md) chose RustCrypto's pure-Rust `ml-kem` over `liboqs-rust` (C bindings). Their work made the field legible for everyone building on it; we do not fork their SSH.

**Microsoft `Quantum-Safe-OpenSSH`** was published as a research fork of OpenSSH with PQ algorithms, distributed as Azure VM images. It was explicitly research-only and not for production. As of December 2026, its repository is no longer available at `github.com/microsoft/Quantum-Safe-OpenSSH`.

**`qssh`** is a related effort: a post-quantum secure shell written in Rust, with its own protocol and formal verification claims. As of December 2026, its source is public and it is distributed under *GPL-3.0-only* or, at the recipient's choice, a Paraxiom commercial license. We respect the work and the choice of model. QuantumSSH takes a different path: Apache 2.0, public from the first commit, contributions open to anyone without prior agreement. The two projects are not interchangeable, and the community is better served by having both directions explored.

If we have missed your project, please open an issue and we will add it.

---

## Origin

QuantumSSH is initiated and currently led by [Gonzalo Fleming Garrido](https://flemingtechnologies.cl/) at **Fleming Science and Technologies SpA** in Chile. The project is open source from the first commit and welcomes contributors from anywhere.

The companion document [`MANIFIESTO.es.md`](./MANIFIESTO.es.md) explains in Spanish why this project exists and what we hope it becomes. Reading it is encouraged but not required.

---

## Getting involved

- **Watch this repository** to follow the journey.
- **Open an issue** to discuss design decisions, propose features, or challenge assumptions. No NDA required, ever.
- **Try it on a test machine.** The Homebrew evaluation path in [`docs/deployment.md` §12](./docs/deployment.md#12-homebrew-a-single-user-evaluation-path) runs it on macOS arm64 or Linux, listening on `127.0.0.1:2222` only. Open an issue for what breaks or what the guide gets wrong.
- **Try to break it.** The audit's [scope](./docs/audits/scope.md) lists the code in priority order, starting with the pre-authentication path, and the questions to check each area against. Report a vulnerability privately, as [`SECURITY.md`](./SECURITY.md) says; anything else in an issue.
- **Reach out** if you have experience with: SSH protocol internals, post-quantum cryptography, fuzzing, formal verification, or systems Rust at scale.

We are explicitly looking for collaborators with cryptography backgrounds. If that is you, please introduce yourself.

---

## License

QuantumSSH is licensed under the **Apache License 2.0** (see [`LICENSE`](./LICENSE)).

Apache 2.0 was chosen deliberately:

- It is the de facto standard for modern systems infrastructure (Kubernetes, Tokio, most of the Rust ecosystem).
- It includes a patent grant, which matters in a project that touches cryptographic algorithms.
- It is permissive enough for adoption in regulated industries (banking, government, healthcare) without legal friction.
- It is compatible with most other open-source licenses for downstream integration.

This license choice is explicitly permanent. See the *Open source, really* section above.

Copyright (c) 2026 Fleming Science and Technologies SpA and contributors.

---

## Acknowledgements

This project stands on the shoulders of:

- The **OpenSSH** team, whose 25 years of careful work taught the world what a good SSH implementation looks like.
- The **Open Quantum Safe** project at the University of Waterloo, whose `liboqs` and `liboqs-rust` libraries make post-quantum cryptography accessible to implementers.
- The **`russh`** project, whose protocol work in Rust is the closest reference implementation QuantumSSH reads while building its own greenfield transport layer. Its prior art on Terrapin handling, the hybrid KEX migration, and the architectural shape of session-channel handling informed the design even though QuantumSSH does not depend on the crate.
- **ISRG / Prossimo** and the **Sovereign Tech Fund**, whose models of funding memory-safe critical infrastructure inspire our roadmap.
- The **NIST Post-Quantum Cryptography** standardization team, whose multi-year process gave us algorithms we can build on.

---

*Built in Chile. Written for the world. Designed for the next thirty years. Open, and staying open.*

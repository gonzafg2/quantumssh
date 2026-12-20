# ADR 0101: Refuse to start when two loaded keys share a component key

- **Status:** Accepted
- **Date:** 2026-12-20 (accepted with the implementing pull request [#429](https://github.com/gonzafg2/quantumssh/pull/429); drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0025](../rfcs/0025-post-quantum-user-keys.md) (Accepted 2026-12-06; [#380](https://github.com/gonzafg2/quantumssh/issues/380)). It answers RFC-0025's sixth unresolved question, and it widens §2's check to the rule of the draft's `-01`.
  - [ADR-0100](0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) adds the composite user key this check reads. The other decisions of RFC-0025 are [ADR-0102](0102-the-auth-refuse-ed25519-user-keys-switch.md), [ADR-0103](0103-user-key-algorithm-on-auth-succeeded.md) and [ADR-0104](0104-the-user-key-window-opens-after-0.5.0.md).
  - The loading rules it adds to: [ADR-0040](0040-refuse-authorized-keys-options-until-enforced.md), [ADR-0050](0050-accept-openssh-user-certificates.md) §3, [ADR-0070](0070-account-sections-grammar-and-startup-errors.md) §3.

## Context

RFC-0025 §2 cites the composite signature draft, which forbids reusing
component key material between a composite key and a non-composite
one. The window is the first configuration in which one server lists
both key types for one person, so the RFC decides that the server
refuses, at load, a composite key whose Ed25519 half is also listed as
an `ssh-ed25519` key.

The draft's current revision, `-01` (2026-11-17), states the rule more
widely in its §7: no reuse of component key material "between composite
and non-composite keys, or between multiple composite keys". Two
different composite keys that share an Ed25519 half, or an ML-DSA half,
break it too.

A stock client cannot break the rule: `ssh-keygen -t mldsa44-ed25519`
generates both halves fresh. A key built by another tool from an
existing seed can.

RFC-0025's sixth unresolved question leaves two points open:
- whether the server refuses to start or only warns;
- whether it compares across the key files of different accounts.

The project lead chose on 2026-12-07: refuse to start, and compare
across every file.

## Decision

At startup, once every key file has loaded, the server compares the
component keys of every key it holds. If one component belongs to two
different keys, the server does not start.

### 1. What is compared

- **The components of each key:**
  - an `ssh-ed25519` key has one, its 32-byte Ed25519 key;
  - an `ssh-mldsa44-ed25519` key has two, its 1,312-byte ML-DSA-44 key
    and its 32-byte Ed25519 key.
- **Two keys are different** when their public-key blobs differ. One
  user key listed twice is not reuse: a key may appear in two accounts'
  files (RFC-0019 §5), and this check does not change that.
- **One key in two roles is refused.** A user key whose blob equals a CA
  key or the host key is refused as reuse, though the blob is the same.
  Only the user key files share keys with each other.
- **Every key the server loads at startup:**
  - the user key files: `authorized_keys` in service-account mode, and
    each `[[account]]`'s key file in account mode;
  - the CA keys of `trusted_user_ca_keys`;
  - the host key.

  The CA keys and the host key are composite (ADR-0050 §4, ADR-0047). A
  CA whose Ed25519 half is a user's `ssh-ed25519` key, or a user's
  composite key that shares a half with the host key, is the same reuse.

The check is one map from each component to the blob of the first key
that holds it, built once at startup.

### 2. The refusal

- `server.config_error` with class `invalid_authorized_keys`, the class
  of a key file that was read but cannot be loaded (RFC-0014 §4,
  ADR-0070 §3). The CA file and the host key keep their own classes for
  their own errors; a shared component is reported under this one.
- The message names both places, each as a file and a line number, or
  `host key` for the host key, and which component they share,
  `Ed25519` or `ML-DSA-44`. It carries no key material: no base64, no
  fingerprint.
- It names the first pair found, in the order the files load and their
  lines.

### 3. What it does not cover

- **Certificates.** They arrive with a request, not at startup. A
  certified key that shares a component with a listed key is not
  detected. Checking it would add a lookup to the pre-authentication
  path for a case that a stock issuer cannot produce.
- **Key files after startup.** Key files load only at startup
  (`docs/deployment.md`), so there is nothing else to check.

## Consequences

### Positive

- The server never loads two keys that share key material, which the
  draft forbids, whatever their roles among the keys of §1.
  Certificates are outside the check (§3).
- It fails closed, like every other key-file error, and it runs once at
  startup, outside the pre-authentication surface.

### Negative

- In account mode, one account's bad line stops the server for every
  account, as any invalid line does today (ADR-0070).
- The certificate path is not covered (§3).
- The message tells an operator who reads the log that two lines share
  key material. Both lines are in files the operator already controls.

### Neutral

- No new class: `invalid_authorized_keys` exists, so RFC-0014's
  contract does not change.

## Alternatives considered

### Alternative 1: warn and load

It keeps the server up. Not chosen: the draft forbids the reuse, and
every other defect in a key file stops the server.

### Alternative 2: compare within one file only

It is simpler. Not chosen: in account mode the reuse can sit in two
accounts' files, and the draft's rule is about the key, not the file.

### Alternative 3: RFC-0025 §2's case only

Compare only a composite key's Ed25519 half with the `ssh-ed25519`
keys. Not chosen: the draft's `-01` also forbids reuse between
composite keys, and the same map covers both at no extra cost.

### Alternative 4: compare the user key files only

Not chosen. The CA file and the host key are loaded anyway, and
leaving them out would let one key's material sign both as a CA or host
key and as a user key.

## Verification

Unit tests:
- refused, with both places and the component named:
  - an `ssh-ed25519` key and a composite key that share the Ed25519
    key, in one file and in two accounts' files;
  - two composite keys that share the Ed25519 half, and two that share
    the ML-DSA-44 half;
  - a user key identical to a CA key, and one identical to the host
    key;
  - a user composite key that shares a half with a CA key, and one that
    shares a half with the host key;
- loaded: the same `ssh-ed25519` key, or the same composite key, in two
  accounts' files.

Each refusal's message is checked for the absence of the key's base64
and fingerprint.

## Links

- Decision source: RFC-0025 §2 and its sixth unresolved question.
- The draft:
  [`draft-ietf-sshm-composite-sigs-01`](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/),
  §7.
- Related ADRs: ADR-0040, ADR-0047, ADR-0050, ADR-0070, ADR-0100,
  ADR-0102, ADR-0103, ADR-0104.
- Related RFCs: RFC-0012, RFC-0014, RFC-0019.

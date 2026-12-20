# ADR 0100: Accept `ssh-mldsa44-ed25519` user keys, bare and certified

- **Status:** Accepted; how the Consequences' sentence on ADR-0104's sequencing reads after RFC-0027 is in [ADR-0108](0108-post-quantum-user-keys-merge-before-0.5.0-and-the-applications-name-the-latest-release.md) §3
- **Date:** 2026-12-20 (accepted with the implementing pull request [#429](https://github.com/gonzafg2/quantumssh/pull/429); drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0025](../rfcs/0025-post-quantum-user-keys.md) (Accepted 2026-12-06; [#380](https://github.com/gonzafg2/quantumssh/issues/380)). Its other decisions are [ADR-0101](0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md), shared component keys; [ADR-0102](0102-the-auth-refuse-ed25519-user-keys-switch.md), the switch; [ADR-0103](0103-user-key-algorithm-on-auth-succeeded.md), the audit field; and [ADR-0104](0104-the-user-key-window-opens-after-0.5.0.md), the window and when this merges.
  - Supersedes the user-authentication algorithm of [ADR-0021](0021-phase-1-negotiation-profile.md): `ssh-ed25519` alone, and `server-sig-algs = ssh-ed25519`.
  - Supersedes two points of [ADR-0050](0050-accept-openssh-user-certificates.md): §2's "No profile change" and §4's "The certified key stays Ed25519". The rest of ADR-0050 stands, the composite-only CA of §4 included.
  - The verifier it reuses: [ADR-0035](0035-ml-dsa-crate-rustcrypto.md) and [ADR-0047](0047-host-key-algorithm-ssh-mldsa44-ed25519.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

User authentication is the one layer still classical. The server
accepts `ssh-ed25519` keys, bare or certified as
`ssh-ed25519-cert-v01@openssh.com` (ADR-0050), while the key exchange,
the host key and the user CA each have a post-quantum half. RFC-0025
decides that the server accepts the composite `ssh-mldsa44-ed25519` as
a user key, chooses policy D, and leaves the implementing details to
ADRs (§7).

This ADR fixes the wire, the bounds, the certificate and the key files.
RFC-0025's ninth unresolved question asks that the draft and the client
be checked again when implementation starts. What was checked for this
ADR:

- **OpenSSH 10.6p2**, run on 2026-12-07:
  - `ssh -Q key` and `ssh -Q sig` list `ssh-mldsa44-ed25519` and
    `ssh-mldsa44-ed25519-cert`;
  - the default identity files end with `~/.ssh/id_mldsa44_ed25519`,
    after `id_ed25519` and `id_ed25519_sk`;
  - `ssh-keygen -lf` prints, for a composite key, `SHA256:` and the
    unpadded base64 SHA-256 of its public-key blob, the format of
    `authenticated_identity`.
- **A certificate written by `ssh-keygen` 10.6p2**, decoded field by
  field: §4 states its layout.
- **The draft is at `-01`** (2026-11-17), a working-group document with
  no last call yet. RFC-0025 cited `-00` at acceptance, an erratum that
  [#402](https://github.com/gonzafg2/quantumssh/pull/402) corrects. From `-00` to `-01`, the
  sections on `ssh-mldsa44-ed25519` did not change: the name, the key
  and signature encodings, and the message both halves sign, with an
  empty ML-DSA context. `-01` adds a section on SSH certificates that
  names `ssh-mldsa44-ed25519-cert`, with the composite key as the
  certified key. Its §7 forbids reusing component key material between
  composite and non-composite keys, or between composite keys
  (ADR-0101).
- **No OpenSSH release since 10.6p2** (2026-11-05). Its
  `ssh-mldsa-eddsa.c` is unchanged from 10.6p1 and still cites
  `draft-miller-sshm-mldsa44-ed25519-composite-sigs-00`. OpenSSH's
  development branch cites `-01` and lists the composite types first in
  the default algorithm order, but has not released that change. The
  default identity files keep their order there.
- **NIST IR 8547 is final** (October 2026). It gives EdDSA at 128 bits
  of classical strength "Deprecated after 2030" and "Disallowed after
  2035". Under RFC-0009 a deprecation date starts a managed migration
  (RFC-0007); it does not make Ed25519 legacy.

## Decision

### 1. What a `publickey` request may name

| | Algorithm name | Key blob | Signature |
|---|---|---|---|
| Bare Ed25519 key | `ssh-ed25519` | as today | as today |
| Ed25519 certificate | `ssh-ed25519-cert-v01@openssh.com` | as today (ADR-0050) | as today |
| Bare composite key | `ssh-mldsa44-ed25519` | `string "ssh-mldsa44-ed25519"`, `string key` of 1,344 bytes: 1,371 bytes | `string "ssh-mldsa44-ed25519"`, `string signature` of 2,484 bytes: 2,511 bytes |
| Composite certificate | `ssh-mldsa44-ed25519-cert` | §4 | as for the bare composite key |

- **The request is RFC 4252 §7's**, unchanged, and so is the signed
  data that `auth_signed_data` builds: the session identifier and the
  request up to the signature.
- **The key is ML-DSA-44's public key followed by Ed25519's** (1,312
  and 32 bytes), and the signature is ML-DSA-44's followed by Ed25519's
  (2,420 and 64 bytes), as the host key is (ADR-0047).
- **Names must agree.** The blob's key type must equal the request's
  algorithm name, as ADR-0050 §2 requires today. The signature's name
  must be the algorithm of the key it is by: `ssh-mldsa44-ed25519` for a
  composite key or certificate, `ssh-ed25519` for an Ed25519 one. A
  request that breaks this is malformed and ends the connection, as a
  non-`ssh-ed25519` signature does today.
- **Any other name** is refused as today: `SSH_MSG_USERAUTH_FAILURE`,
  `auth.failed`, one attempt spent, and the rest of the request not
  read.

### 2. Bounds before any cryptographic work

- **Each bound is the algorithm's, and exact for the composite.** The
  parser reads a bare composite key blob with a bound of 1,371 bytes and
  a composite signature with a bound of 2,511, with 2,484 for the raw
  signature inside it. `KEY_BLOB_BOUND` (1,024) and `SIGNATURE_BOUND`
  (256) stay the bounds of the Ed25519 fields.
- **A longer field** ends the connection as malformed, as an over-bound
  Ed25519 field does today. **A shorter key blob** matches no listed
  key, since every loaded composite key is 1,371 bytes. **A shorter
  signature** fails `composite::VerifyingKey::verify`'s length check,
  which runs before any decoding.
- **No allocation grows.** `parse_userauth_request` borrows its fields
  from the packet, which `wire::MAX_PACKET` bounds at 35,000 bytes.

### 3. Verification

- **A bare composite key is never decoded from the request.** The
  server looks its blob up among the keys it loaded at startup, as it
  does for Ed25519, and verifies with the key it decoded then. A key
  that is not listed costs a lookup and no cryptographic work.
- **Verification is `composite::VerifyingKey`**, the code that checks a
  CA's signature on a certificate today (`cert.rs`). `from_bytes`
  refuses a key whose Ed25519 half is not a curve point or is weak, and
  `verify` needs both halves to verify over the same message
  representative. No new dependency and no new primitive enter the
  tree.
- **`resolve_account`'s check covers composite keys.** In account mode
  a bare key that the requested name does not list is refused before any
  account's file is read (RFC-0019 §5, `auth.rs`). The check now applies
  to `ssh-mldsa44-ed25519` as it does to `ssh-ed25519`, so the timing
  argument of its comment holds for both.
- **The cost of a bad signature.** A peer that knows an authorized
  composite public key can make the server run one ML-DSA-44 and one
  Ed25519 verification per attempt. `MAX_AUTH_ATTEMPTS` (12) and
  admission control bound it. The implementing pull request measures
  one failed composite verification against one failed Ed25519
  verification, in the release profile, and records both.

### 4. The composite certificate

`ssh-keygen` 10.6p2 writes a certificate of type
`ssh-mldsa44-ed25519-cert` with ADR-0050's fields, in its order:

| Field | Encoding | In the decoded certificate |
|---|---|---|
| type | `string` | `ssh-mldsa44-ed25519-cert` |
| nonce | `string` | 32 bytes |
| certified key | `string` | 1,344 bytes: ML-DSA-44 public key, then Ed25519 public key |
| serial | `uint64` | |
| role | `uint32` | 1, user |
| key id | `string` | |
| principals | `string` | a list of `string` |
| valid after, valid before | `uint64`, `uint64` | |
| critical options | `string` | empty |
| extensions | `string` | the five default ones, 130 bytes |
| reserved | `string` | empty |
| signature key | `string` | the CA's composite blob, 1,371 bytes |
| signature | `string` | the CA's composite signature, 2,511 bytes |

The only field that differs from the Ed25519 certificate is the
certified key: one `string` of 1,344 bytes where Ed25519 has 32. With
one principal the certificate was 5,497 bytes, inside
`CERT_BLOB_BOUND` (16 KiB). The type name has no `-v01@openssh.com`
suffix.

- **ADR-0050 §5's checks apply unchanged**, in their order, with
  ADR-0097's refinement of check 1.
- **The certified key is decoded only after check 3**, once the CA
  signature has verified. Until then the parser keeps the 1,344 bytes
  as bytes. Decoding an ML-DSA public key expands its matrix, and that
  is cryptographic work on peer bytes (RFC-0025 §3).
- **The request signature** is then a composite signature by the
  certified key.
- **`authenticated_identity`** is the fingerprint of the certified
  key's plain blob, `string "ssh-mldsa44-ed25519"` and `string key`, as
  for Ed25519 (ADR-0050 §7). ADR-0051's `cert_*` fields do not change.
- **The CA stays composite-only** (ADR-0050 §4).

### 5. Key files

- **`authorized_keys` and each account's key file may hold
  `ssh-ed25519` and `ssh-mldsa44-ed25519` lines**, in any order.
  ADR-0040's refusal of options applies to both. Any other key type
  fails the load as today, with `invalid_authorized_keys` naming the
  line.
- **A composite line that `from_bytes` refuses fails the load**: a key
  of the wrong length, or a weak or invalid Ed25519 half.
- **A composite line is long:** its base64 field is 1,828 characters,
  where Ed25519's is 68.
- **During the window, a diagnostic at startup** for each key file that
  holds `ssh-ed25519` keys gives the file and their number, as
  RFC-0025's guide describes. Diagnostic records are outside RFC-0014's
  contract. A user who holds only a certificate has no line to count;
  ADR-0103's audit field covers that user.
- ADR-0101 adds the check for shared component keys, and ADR-0102 the
  switch that refuses `ssh-ed25519` lines.

### 6. `server-sig-algs`

`server-sig-algs` carries `ssh-mldsa44-ed25519,ssh-ed25519`, or
`ssh-mldsa44-ed25519` alone with the switch set (ADR-0102). Certificate
types stay out of it, as ADR-0050 §2 records of sshd. Adding a
user-authentication algorithm is additive (RFC-0015 §3), so the
negotiation profile stays version 1.

### 7. The attempt budget

`MAX_AUTH_ATTEMPTS` stays 12. The stock client offers the composite
last among its default identity files and after the keys of its
agent, so with many keys loaded it can run out of attempts first. The
implementing pull request adds to `docs/deployment.md` the advice to use
`IdentitiesOnly`, and a conformance case covers an agent that holds
other keys (§8).

### 8. Tests, fuzzing and documents

The implementing pull request carries what RFC-0025 §7 lists:

- **Fuzzing** (ADR-0060 §9): the `userauth_request` and
  `user_certificate` targets and their seeds, with composite keys,
  signatures and certificates, and lengths one byte off each bound.
- **In-process tests** for what no stock client sends (ADR-0062 §1): a
  composite key blob or signature of the wrong length, a signature whose
  name does not match the key, and a certificate whose certified key is
  decoded only after its CA signature verifies; and a unit test of §5's
  startup diagnostic, its file and count.
- **Conformance cases** in `tests/interop/cases.sh`, with their lines in
  `CASES.md`:
  - a composite key accepted, and an unlisted one refused;
  - a composite certificate accepted;
  - an Ed25519 key and an Ed25519 certificate accepted;
  - `legacy_user_keys_refused`, whose `server-sig-algs` assertion
    changes;
  - account mode with a composite key;
  - the attempt budget, with an agent that holds other keys.

  The cases for the switch are ADR-0102's.
- **Documents:** threat model §5.3.1, §6.1, §6.3 and §7; `README.md`;
  `docs/deployment.md`; the binary's `USAGE` text; `CLAUDE.md`; the
  CHANGELOG; `auth.rs`'s module documentation; and `composite.rs`'s
  reference to the draft, which moves to `-01`.

## Consequences

### Positive

- A user can hold a login with a post-quantum half, and then every
  public-key primitive of the server has one.
- No dependency is added: the composite verifier and `ml-dsa` are in
  the tree already.
- The certificate layout was taken from a certificate the stock tool
  wrote, not from the draft's text alone.

### Negative

- Pre-authentication code changes, in the surface the threat model
  trusts most, and the audit of `v0.4.4` does not cover it. ADR-0104
  sequences the merge after `0.5.0` for that reason.
- `ml-dsa`, which has no independent audit (ADR-0035), now verifies
  peer signatures on every server, not only where
  `trusted_user_ca_keys` is set. The composite bounds one failure: if the
  ML-DSA half accepts a bad signature, Ed25519 still has to verify.
- Key files grow by about 1.8 kB per composite key, and a paste error
  in a long line shows as a failed start.
- No hardware-backed composite keys: OpenSSH 10.6 has no security-key
  variant and no PKCS#11 mechanism for the composite (RFC-0025,
  Drawbacks).
- The encoding comes from an Internet-Draft and can still change. For
  user keys that costs every user's key and certificate.

### Neutral

- `authenticated_identity` keeps its format (RFC-0014 §4), and
  `auth_method` stays `publickey`.
- The Ed25519 paths do not change during the window.

## Alternatives considered

### Alternative 1: one larger bound for every algorithm

Raise `KEY_BLOB_BOUND` and `SIGNATURE_BOUND` above the composite sizes
for all requests. Not chosen: per-algorithm bounds refuse an oversized
Ed25519 field as early as today, and RFC-0025 §3 asks for exact ones.

### Alternative 2: decode the certified key while parsing, as for Ed25519

It keeps one code path. Not chosen: it would expand an ML-DSA matrix
from a certificate whose CA signature has not been checked, and
RFC-0025 §3 forbids that.

### Alternative 3: also accept a vendor name, `ssh-mldsa44-ed25519-cert-v01@openssh.com`

No released client sends it; OpenSSH 10.6p2 writes and offers
`ssh-mldsa44-ed25519-cert`. Adding a name later is additive, as
ADR-0050 Alternative 5 says of `ssh-ed25519-cert`.

## Links

- Decision source: RFC-0025 §1 to §4 and §7.
- Related ADRs: ADR-0021, ADR-0035, ADR-0040, ADR-0047, ADR-0050,
  ADR-0051, ADR-0060, ADR-0062, ADR-0097, ADR-0101, ADR-0102, ADR-0103,
  ADR-0104.
- Related RFCs: RFC-0012, RFC-0014, RFC-0015, RFC-0019.
- Threat model: §4.1, §5.3, §6.3, §7.

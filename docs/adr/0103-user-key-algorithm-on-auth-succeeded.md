# ADR 0103: `auth.succeeded` records the user key's algorithm in `user_key_algorithm`

- **Status:** Accepted
- **Date:** 2026-12-20 (accepted with the implementing pull request [#429](https://github.com/gonzafg2/quantumssh/pull/429); drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0025](../rfcs/0025-post-quantum-user-keys.md) (Accepted 2026-12-06; [#380](https://github.com/gonzafg2/quantumssh/issues/380)). It answers the RFC's fourth unresolved question.
  - Adds a field to an event of audit-log schema version 1, which [RFC-0014](../rfcs/0014-audit-log-schema-v1.md) §5 counts as additive.
  - The other decisions of RFC-0025 are [ADR-0100](0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md), [ADR-0101](0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md), [ADR-0102](0102-the-auth-refuse-ed25519-user-keys-switch.md) and [ADR-0104](0104-the-user-key-window-opens-after-0.5.0.md).
  - The certificate fields it sits next to: [ADR-0051](0051-certificate-audit-fields.md).

## Context

During RFC-0025's window the server accepts two user-key algorithms.
The RFC's guide gives the operator three ways to see where the
migration stands, and the first is the audit log: each `auth.succeeded`
carries the algorithm of the key that authenticated, and for a
certificate the algorithm of the certified key. Being a field of the
audit record, it is part of RFC-0014's contract, so an operator can rely
on it.

Today `auth.succeeded` carries `authenticated_identity` and
`auth_method`, plus ADR-0051's four `cert_*` fields for a certificate.
`authenticated_identity` is the fingerprint of the key whose possession
was proven, which does not say its algorithm. `auth_method` stays
`publickey` (RFC-0025 §6).

The RFC left the field's name open, and whether `auth.failed` carries
it too. The project lead chose on 2026-12-07: `auth.succeeded` only.

## Decision

### 1. The field

| Event | Field | Type | Values |
|---|---|---|---|
| `auth.succeeded` | `user_key_algorithm` | string | `ssh-ed25519` or `ssh-mldsa44-ed25519` |

- **Always present** on `auth.succeeded`, from the release that opens
  the window. RFC-0014 §4 lets only a field added after version 1 be
  conditional; this one has no reason to be.
- **The algorithm of the key whose possession was proven.** For a
  certificate it is the certified key's algorithm, never the
  certificate's type. A certificate is told apart by
  `cert_ca_fingerprint`, as ADR-0051 already does.
- **The server writes its own constant.** The value is the name of the
  algorithm that verified the signature, not the string the client
  sent, so no peer text reaches the field.
- **The name** parallels `host_key_algorithm` on `kex.completed`, and
  says whose key it is.
- **A string, like `host_key_algorithm`**, and not an enumeration:
  RFC-0014 types algorithm names as strings.

### 2. Not on `auth.failed`

`auth.failed` keeps `auth_method` and `failure_count`.

- On a failure nothing is authenticated: the algorithm is what the peer
  chose to name. ADR-0050 §5 logs nothing from a certificate that fails,
  for the same reason.
- A `none` request, the stock client's first, has no key at all, so the
  field would have to be conditional.
- The migration's progress is measured by who logs in, and with what.
  After the switch (ADR-0102), a user who still tries Ed25519 leaves
  `auth.failed` records and no `auth.succeeded`, and the startup
  diagnostic of ADR-0100 §5 counts the lines left.

### 3. Both log formats

The JSON encoder writes the field like the others (RFC-0014,
ADR-0046). The human format shows it too, though that format is not a
contract.

## Consequences

### Positive

- An operator can count, from the audit log alone, which users still
  authenticate with Ed25519 during the window, certificates included.
- The field is the server's own value, so it adds nothing an attacker
  can write to the log.

### Negative

- Failed attempts with an Ed25519 key are not told apart from other
  failures in the audit tier.

### Neutral

- Schema version 1 stays: a new field on an existing event is additive
  (RFC-0014 §5), and consumers must accept it.
- After the window, the field reads `ssh-mldsa44-ed25519` on every
  record. It stays, because removing a field is a breaking change.

## Alternatives considered

### Alternative 1: also on `auth.failed`, as a closed enumeration

It would show who still tries Ed25519 after the switch is set. Not
chosen: it records an unauthenticated choice of the peer at the audit
tier, and it has to be conditional for `none` requests.

### Alternative 2: `key_algorithm`

Shorter. Not chosen: next to `host_key_algorithm`, a bare
`key_algorithm` does not say whose key it is.

### Alternative 3: the request's algorithm name

For a certificate that is `ssh-mldsa44-ed25519-cert` or
`ssh-ed25519-cert-v01@openssh.com`. Not chosen: the certificate's
presence is already recorded by the `cert_*` fields, and one value per
key type is simpler to count.

## Verification

- Unit tests of the encoder: the field on `auth.succeeded`, for a bare
  key and for a certificate of each algorithm, with the certified key's
  algorithm.
- The conformance cases that check `auth.succeeded` assert the field's
  value for each key type the case uses.

## Links

- Decision source: RFC-0025's guide-level explanation, §6, and its
  fourth unresolved question.
- Related ADRs: ADR-0046, ADR-0050, ADR-0051, ADR-0100, ADR-0101,
  ADR-0102, ADR-0104.
- Related RFCs: RFC-0014.

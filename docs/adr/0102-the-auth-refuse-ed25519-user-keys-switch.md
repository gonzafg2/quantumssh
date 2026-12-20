# ADR 0102: `[auth] refuse_ed25519_user_keys` refuses Ed25519 user keys and certificates before the window closes

- **Status:** Accepted
- **Date:** 2026-12-20 (accepted with the implementing pull request [#429](https://github.com/gonzafg2/quantumssh/pull/429); drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0025](../rfcs/0025-post-quantum-user-keys.md) (Accepted 2026-12-06; [#380](https://github.com/gonzafg2/quantumssh/issues/380)). It is policy D's switch, and it answers the RFC's third unresolved question and the switch's half of its fifth.
  - [ADR-0100](0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) sets what the window accepts. The other decisions of RFC-0025 are [ADR-0101](0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md), [ADR-0103](0103-user-key-algorithm-on-auth-succeeded.md) and [ADR-0104](0104-the-user-key-window-opens-after-0.5.0.md).
  - Adds an optional key to configuration schema version 1, which [RFC-0016](../rfcs/0016-config-schema-v1.md) §2 counts as additive.
  - The profile it narrows: [RFC-0015](../rfcs/0015-negotiation-profile-v1.md) §2 and §3.

## Context

RFC-0025 chose policy D: the server accepts `ssh-ed25519` and
`ssh-mldsa44-ed25519` user keys for a window, then only the composite,
and one optional `[auth]` key lets an operator refuse `ssh-ed25519`
before the window closes. The RFC fixes what the key does: it refuses
`ssh-ed25519` user keys and Ed25519 certificates, as the closing release
will, and unsetting it restores the window's behaviour. It also fixes
two limits: the key can only narrow what the server accepts, so it is
not a downgrade path (RFC-0010), and it stays after the window (RFC-0025
§6).

The RFC left three points open:
- the key's name, and whether a command-line flag mirrors it;
- whether a server with it set still carries profile version 1;
- whether a key file with an `ssh-ed25519` line fails to load or is
  skipped. The RFC proposes failing the load, for the closing release.
  The switch makes a server behave as that release will, so it decides
  the question for the switch now.

The project lead chose on 2026-12-07: the name
`refuse_ed25519_user_keys`; profile version 1, narrowed by the operator.

## Decision

### 1. The key

| Key | Type | Default | Modes |
|---|---|---|---|
| `auth.refuse_ed25519_user_keys` | boolean | `false` | Service-account mode and account mode |

- **No command-line flag.** RFC-0010: everything new lives only in the
  file.
- **The name says what it refuses**, so its meaning holds after the
  window, when the release refuses `ssh-ed25519` whatever the key says.
- **An older binary** fails closed on a file that sets it, with
  `schema_error` naming the key (RFC-0016 §2).

### 2. With `true`

- **Key files.** A key file that holds an `ssh-ed25519` line fails to
  load: `authorized_keys` in service-account mode, or any account's key
  file in account mode. The server does not start. It reports
  `server.config_error` with class `invalid_authorized_keys` (RFC-0014
  §4, ADR-0070 §3). The message names the file and the line, and says
  that `auth.refuse_ed25519_user_keys` is set. In account mode one such
  file stops the server for every account, as any invalid line does.
- **Requests.** A `publickey` request that names `ssh-ed25519` or
  `ssh-ed25519-cert-v01@openssh.com` is refused like any other
  unsupported key type. The server answers
  `SSH_MSG_USERAUTH_FAILURE`, emits `auth.failed` and spends an attempt,
  and it does not read the rest of the request. An Ed25519 certificate
  is refused here, since certificates are not loaded at startup.
- **`server-sig-algs`** is `ssh-mldsa44-ed25519` alone (RFC-0025 §1).
- **Nothing else changes.** The CA file is composite-only already
  (ADR-0050 §4), and so is the host key.

### 3. With `false`, or absent

The window's behaviour (ADR-0100).

### 4. After the window

The closing release accepts the key with either value, and neither
value brings `ssh-ed25519` back: the key adds a refusal and never
accepts more (RFC-0025 §6). `true` then changes nothing. Removing the key
is a schema change for a later RFC.

### 5. Fail the load, not skip the line

A key file with an `ssh-ed25519` line fails to load, under the switch
now and, as RFC-0025 proposes, after the window. That is the rule for
every unsupported key type today, and what ADR-0050 §4 did to an
`ssh-ed25519` line in the CA file at the host-key cut-over.

The ADR that implements the closing release confirms or replaces this
rule for that release. Until then, failing the load is what the switch
does, so an operator who rehearses the closing with the switch sees what
the closing release will do.

### 6. The profile

A server with the switch set still implements negotiation profile
version 1. The profile states what a release offers. The switch is the
operator's access decision for one server, like a key file that lists
no `ssh-ed25519` key.

- On the wire, the difference is `server-sig-algs`, which RFC-0015 §2
  says carries `ssh-ed25519` in version 1. A stock client consults that
  list for RSA keys only (RFC-0025 §2), so dropping the name does not
  change what the client offers.
- `docs/deployment.md` states the difference where it documents the
  key.

## Consequences

### Positive

- An operator who has migrated closes the classical path on that day,
  in service-account mode too, without waiting for the closing release
  or for certificates to expire.
- The closing release becomes a change the operator has already made
  and can undo by unsetting the key.

### Negative

- One more configuration key, which stays after its use (RFC-0025 §6).
- A missed `ssh-ed25519` line shows as a server that does not start.
  The server has no mode that checks a key file without starting
  (RFC-0025, eighth unresolved question).
- A version-1 client that offers only an Ed25519 key cannot log in to
  a server with the switch set, although version 1 lists that
  algorithm. That is the operator's choice, and §6 records it.

### Neutral

- RFC-0014's contract does not change. The class exists, and
  `auth.failed` keeps its fields.
- `server.config_override` does not list the key: it records only keys
  a command-line flag overrides.

## Alternatives considered

### Alternative 1: `require_composite_user_keys` or `post_quantum_user_keys_only`

These name what is required rather than what is refused. Not chosen:
the first becomes ambiguous if a second composite is ever accepted, and
the second is less precise, since the composite is hybrid.

### Alternative 2: skip `ssh-ed25519` lines with a warning

It keeps the server up. Not chosen: it can leave an account with no
key and no error, and every other unsupported line stops the server.

### Alternative 3: keep `ssh-ed25519` in `server-sig-algs` with the switch set

The wire would stay version 1 to the letter. Not chosen: RFC-0025 §1
gives `ssh-mldsa44-ed25519` alone for the switch, and keeping the name
would need an erratum (ADR-0052) for a list a stock client ignores.

### Alternative 4: a command-line flag too

Not chosen: RFC-0010 keeps new settings in the file only.

## Verification

- Unit tests: the key parsed as a boolean, and refused with any other
  type; a key file with an `ssh-ed25519` line refused with the switch
  set and loaded without it, in both modes; `server-sig-algs` with and
  without it.
- In-process tests: Ed25519 key and Ed25519 certificate requests
  refused with the switch set, each spending one attempt.
- Conformance cases in `tests/interop/cases.sh`, with their lines in
  `CASES.md`: an Ed25519 key and an Ed25519 certificate refused with
  the switch set (RFC-0025 §7).

## Links

- Decision source: RFC-0025 §1, §5 (policy D), §6, and its third and
  fifth unresolved questions.
- Related ADRs: ADR-0050, ADR-0052, ADR-0070, ADR-0100, ADR-0101,
  ADR-0103, ADR-0104.
- Related RFCs: RFC-0010, RFC-0014, RFC-0015, RFC-0016.

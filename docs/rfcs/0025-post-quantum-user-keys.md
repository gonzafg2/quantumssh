# RFC 0025: Post-quantum user keys — `ssh-mldsa44-ed25519` for user authentication

- **Status:** Draft
- **Authors:** Gonzalo Fleming Garrido, from a draft written by Claude Code at his request
- **Created:** 2026-12-05
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Implementation PR:** TBD. Nothing is implemented until this RFC is accepted.

## Summary

User authentication is the one layer of QuantumSSH that is still
classical: the server accepts only `ssh-ed25519` user keys. This RFC
proposes that it accept the composite `ssh-mldsa44-ed25519` as a user
key: in `authorized_keys`, in an account's key file, and certified as
`ssh-mldsa44-ed25519-cert`. It also decides what happens to
`ssh-ed25519` user keys, and that is the decision it asks for. Three
policies are set out:

- **A.** Accept both, with no end date.
- **B.** Accept only the composite, from one release on.
- **C.** Accept both for a bounded window, then only the composite.

The RFC recommends **C**, with the window closing at `0.5.0`. The key
exchange and the host key do not change.

## Motivation

**The gap.** Every other layer has a post-quantum half that must hold:

| Layer | Algorithm | Post-quantum half |
|---|---|---|
| Key exchange | `mlkem768x25519-sha256` | ML-KEM-768 |
| Host authentication | `ssh-mldsa44-ed25519` | ML-DSA-44 |
| User-certificate authority | `ssh-mldsa44-ed25519` | ML-DSA-44 |
| User keys | `ssh-ed25519`, bare or certified | none |

The threat model records it in §6.1 and §7: "The user-key half
persists: user authentication stays classical `ssh-ed25519`, and
post-quantum user keys are a separate, still open decision".
[RFC-0006](0006-post-quantum-host-key-signatures.md) and
[RFC-0012](0012-composite-host-key-cutover.md) each left it as "a
separate decision". This RFC is that decision.

**What the gap costs.** Threat model §7 splits the exposure in two
steps. Deriving a private key needs only the public key, and user
public keys are often public, on code forges for instance. Using it
needs only a connection to the server. There is no retroactive
exposure: a forged login cannot reach sessions already recorded. So
the whole mitigation is the date on which the server stops accepting
the classical key. §7 says it: "migration before day zero voids the
harvest".

**Why now.**

1. **The procedure has nothing left to wait for.**
   [RFC-0007](0007-cryptographic-primitive-migration-procedure.md)
   puts signatures in the live-only class, whose migration "MAY wait
   behind both" working-group adoption of the identifier and a stock
   release of the reference client that ships it. Both happened: the
   SSHM working group adopted the composite on 2026-08-22, and
   OpenSSH 10.6 shipped it on 2026-10-06. The next override in the
   tree is the NIST IR 8547 backstop.
2. **The client population is already there.** Since RFC-0012 the
   host key is the composite and nothing else, so a client must be
   OpenSSH 10.6 or later to connect at all. Every client that can
   reach this server today can generate and use a composite user
   key. The usual reason to keep a classical algorithm, clients that
   cannot do better, does not exist here.
3. **A primitive that stands alone is unhedged against any break,
   not only a quantum one.** The key exchange and host
   authentication each need two unrelated primitives to fail. User
   authentication needs one. On 2026-12-05 Anthropic and OpenAI
   stated that their researchers "found weaknesses in some of the
   cryptography that protects the internet"
   (<https://www.anthropic.com/news/joint-statement-cryptography>).
   The statement names no algorithm, and this RFC does not assume it
   concerns Ed25519. It is cited for what it shows about the layout:
   the composite is the only arrangement in which the server does not
   need to know.
4. **The project's own claim.** A server that calls itself
   post-quantum-first should not have a login a quantum computer
   could forge.

**What goes wrong if we do not.** The migration then runs through
RFC-0007's emergency path, on the day a break is credible. That is a
flag day for every operator at once, with no window. Until each
operator acts, anyone who holds a user's public key can log in, and
the audit log records a valid authentication under that user's
fingerprint.

## Guide-level explanation

This section describes policy C, the recommended one.

### A user

```sh
ssh-keygen -t mldsa44-ed25519        # OpenSSH 10.6 or later
```

This writes `~/.ssh/id_mldsa44_ed25519` and its `.pub`. The public
line starts with `ssh-mldsa44-ed25519` and is about 1,850 characters
long, where an Ed25519 line has 80. The stock client needs no
configuration to use it: the file is one of its default identities,
and the type is in its default `PubkeyAcceptedAlgorithms`.

### An operator

The operator appends that line to `authorized_keys` in
service-account mode, or to the account's key file in account mode.
The configuration file does not change.

**During the window** both key types load, and the server says which
one is in use:

- at start, one warning for each key file that still holds
  `ssh-ed25519` keys, with their number;
- on each `auth.succeeded`, the algorithm of the key that
  authenticated.

There is one trap. A stock client that has both `~/.ssh/id_ed25519`
and `~/.ssh/id_mldsa44_ed25519` offers the Ed25519 key first, so
while both lines are authorized that user keeps logging in with
Ed25519. What migrates a user is removing the `ssh-ed25519` line from
the server's key file. On the client, `IdentitiesOnly yes` with
`IdentityFile ~/.ssh/id_mldsa44_ed25519` has the same effect for one
host.

**After the window** an `ssh-ed25519` line is an unsupported key
type. The file that holds it fails to load and the error names the
line, as happens today for any key type other than `ssh-ed25519`.
`server-sig-algs` carries `ssh-mldsa44-ed25519` alone. The CHANGELOG
entry of that release is a migration note.

**The order matters.** A release older than the window refuses a key
file with a composite line, and a release after it refuses one with
an Ed25519 line. The steps are:

1. upgrade to a window release;
2. add the composite lines;
3. confirm in the audit log that each user authenticates with the
   composite;
4. remove the Ed25519 lines;
5. upgrade past the window.

### Certificates

```sh
ssh-keygen -s user_ca -I alice -n alice ~/.ssh/id_mldsa44_ed25519.pub
```

The CA key is the composite, as
[ADR-0050](../adr/0050-accept-openssh-user-certificates.md) already
requires. The certificate's type is `ssh-mldsa44-ed25519-cert`. The
server accepts it next to `ssh-ed25519-cert-v01@openssh.com` during
the window, and alone after it.

## Reference-level explanation

### 1. What the server accepts

| | Today | Window (C) | After the window (C) |
|---|---|---|---|
| `publickey` algorithm names | `ssh-ed25519`, `ssh-ed25519-cert-v01@openssh.com` | those two, `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` | `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` |
| `server-sig-algs` | `ssh-ed25519` | `ssh-mldsa44-ed25519,ssh-ed25519` | `ssh-mldsa44-ed25519` |
| Key types a key file may hold | `ssh-ed25519` | `ssh-ed25519`, `ssh-mldsa44-ed25519` | `ssh-mldsa44-ed25519` |
| Negotiation profile | version 1 | version 1 | version 2 |

`server-sig-algs` lists signature algorithms and leaves certificate
types out, as ADR-0050 §2 records of sshd. Policy A is the "Window"
column with no third column. Policy B is the third column with no
second.

### 2. Wire format

The request is RFC 4252 §7's, unchanged. For a composite key:

- **Algorithm name:** `ssh-mldsa44-ed25519`.
- **Key blob:** `string "ssh-mldsa44-ed25519"`, then `string key`
  with 1,344 bytes, the ML-DSA-44 public key (1,312) followed by the
  Ed25519 public key (32). 1,371 bytes in all.
- **Signature:** `string "ssh-mldsa44-ed25519"`, then
  `string signature` with 2,484 bytes, the ML-DSA-44 signature
  (2,420) followed by the Ed25519 signature (64). 2,511 bytes in all.
- **Signed data:** what `auth_signed_data` builds today, the session
  identifier and the request up to the signature. It is the
  composite's message.

Verification is `composite::VerifyingKey`, the code that already
checks a CA's signature on a certificate (`cert.rs`). `from_bytes`
refuses a key whose Ed25519 half is weak, and `verify` needs both
halves to verify. No new dependency and no new primitive enter the
tree.

**The client, read in OpenSSH 10.6p1's source** (tag `V_10_6_P1`,
commit `a8c72b842423f0774f542d3c2197247c3dd28d74`):

| Fact | Where |
|---|---|
| Key types `ssh-mldsa44-ed25519` and `ssh-mldsa44-ed25519-cert` | `ssh-mldsa-eddsa.c`, `sshkey_mldsa44_ed25519_impl`, `_cert_impl` |
| `ssh-keygen -t mldsa44-ed25519` | `ssh-keygen.c` |
| Default identity `~/.ssh/id_mldsa44_ed25519`, after `id_ed25519` and `id_ed25519_sk` | `pathnames.h`, `readconf.c` |
| Both types in the default `PubkeyAcceptedAlgorithms`, last in their groups | `myproposal.h`, `KEX_DEFAULT_PK_ALG` |
| The key blob and the signature blob above | `ssh-mldsa-eddsa.c`, `ssh_mldsa44_ed25519_serialize_public`, `_sign` |
| The client consults `server-sig-algs` for RSA keys only; it offers a composite key whether or not the server lists the name | `sshconnect2.c`, `key_sig_algorithm` |
| No security-key (`sk-`) variant of the composite | `myproposal.h` |

These were read, not run: the session that drafted this RFC had no
OpenSSH 10.6 binary. The implementation PR's conformance cases run
them.

### 3. Bounds and cost before authentication

- **Bounds are per algorithm and exact.** `KEY_BLOB_BOUND` is 1,024
  and `SIGNATURE_BOUND` is 256 today (`auth.rs`), below the composite
  sizes. A composite key blob is 1,371 bytes and its signature 2,511;
  any other length is refused before any cryptographic work. The
  Ed25519 bounds stay as they are.
- **No allocation sized by the peer.** `parse_userauth_request`
  borrows its fields from the packet, which `wire::MAX_PACKET` bounds
  at 35,000 bytes.
- **A signature is checked only for a key the server lists**, as
  today: `resolve_for` runs before `verify_auth_signature`
  (`transport.rs`). A peer that knows an authorized public key can
  make the server verify a bad composite signature. That costs more
  than an Ed25519 check, and `MAX_AUTH_ATTEMPTS`, 12 for a
  connection, and admission control bound it. The implementation PR
  measures the cost.
- **`MAX_AUTH_ATTEMPTS` stays 12.** A client with both identities
  uses one probe for each and one signed request.
- **Fuzzing.** `parse_userauth_request` and the key-file parser are
  pre-authentication parsers. Their targets and seeds change in the
  implementation PR (ADR-0060 §9).

### 4. Certificates

- The certified key may be the composite, in a certificate of type
  `ssh-mldsa44-ed25519-cert`. The request signature is then a
  composite signature by the certified key.
- The CA stays composite-only (ADR-0050 §4).
- A certificate of a composite key signed by a composite CA is about
  5.4 kB before principals and options, inside `CERT_BLOB_BOUND`
  (16 KiB).
- The implementing ADR fixes the certificate's field layout against a
  certificate that `ssh-keygen` 10.6 writes, as ADR-0050 did for
  Ed25519. It supersedes ADR-0050's "The certified key stays
  Ed25519".

### 5. The three policies

| | A: both, no end date | B: composite only, at once | C: both for a window, then composite only |
|---|---|---|---|
| Profile | Version 1, additive | Version 2 in the next release | Version 1 in the window, version 2 at its end |
| A user's Ed25519 key | Works until its line is removed | Stops at the upgrade | Works until the window closes |
| Staged migration | Yes | No | Yes |
| Classical login can be forged | Until each operator acts, or NIST disallows Ed25519 | No, after the upgrade | Until the window closes |
| Code paths for user keys | Two, indefinitely | One | Two for the window, then one |

**A. Accept both, with no end date.** It is the smallest change and
breaks nothing. Its cost is that it makes user authentication
post-quantum by opt-in. An authorized Ed25519 key stays forgeable for
as long as its line stays, and the stock client prefers the Ed25519
identity when it has both. RFC-0012's §"Why exactly one algorithm"
found the same two things of host keys: a stock client does not pick
the composite while the classical algorithm is offered, and the
classical path stays forgeable. The end date is then set from
outside, by NIST's disallow date or by an emergency.

**B. Accept only the composite, at once.** It is what RFC-0012 did
for the host key, and it leaves one code path. RFC-0012 did it before
`0.1.0`, when the project had no public release. Now there are
released versions, and B gives their operators no way to stage the
change. The current
release refuses a key file that holds a composite line, and the new
one would refuse a file that holds an Ed25519 line, so no key file is
valid for both. The binary and every key file would have to change in
the same step. An operator who upgrades over SSH and gets that step
wrong is locked out.

**C. Accept both for a window, then only the composite.** The window
release is additive. The closing release is the breaking one, and it
is announced from the first day of the window. It costs two code
paths for the length of the window, the warning and the log field
that make the window visible, and one breaking change. It ends where
B ends, with a server whose every public-key primitive has a
post-quantum half.

**Why a window here, when RFC-0012 refused one.** RFC-0012 says that
offering `ssh-ed25519` next to the composite "during a migration
window protects nobody". That holds for host keys because the trust
sits in each client's `known_hosts`, which the server cannot edit.
For user keys the trust sits in the server's own key files, one line
for each key. Removing a user's Ed25519 line ends that user's
exposure on that day, whatever the server still accepts for others.
A window therefore protects each user from the moment their line
goes, and it lets the operator do that before the release that makes
it mandatory. RFC-0012 also had no released version to migrate.

**Recommendation: C, closing at `0.5.0`.** `0.5.0` is the first
production candidate. Closing there means the alpha line carries the
breaking change, where it is cheapest, and no production release ever
accepts a classical-only login. The choice of release interacts with
the audit; see §Unresolved questions.

### 6. The frozen contracts

- **Negotiation profile
  ([RFC-0015](0015-negotiation-profile-v1.md)).** §3 lists "adding a
  user-authentication algorithm to `server-sig-algs`" as additive, so
  the window keeps version 1. Removing `ssh-ed25519` changes a §2
  behaviour a client observes and removes a name, so it is breaking
  and makes version 2, with a CHANGELOG migration note.
- **Audit-log schema ([RFC-0014](0014-audit-log-schema-v1.md)).**
  `authenticated_identity` keeps its format: `SHA256:` and the hash
  of the public-key blob the client proved possession of, which for
  a composite key is what `ssh-keygen -lf` prints for it.
  `auth_method` stays `publickey`. The algorithm of the key is a new
  field on `auth.succeeded`, additive under §5.
- **Configuration schema ([RFC-0016](0016-config-schema-v1.md)).** No
  key is added, removed or retyped. `auth.authorized_keys`,
  `auth.trusted_user_ca_keys` and an account's key file keep their
  meaning. After the window, a key file with `ssh-ed25519` lines
  stops loading. That is not one of §2's breaking changes, which are
  about keys of the configuration file, but it is a change an
  operator must act on, and the migration note covers it.
- **Zero legacy ([RFC-0009](0009-zero-legacy-moving-frontier.md)).**
  Ed25519 is not legacy: neither NIST nor the IETF disallows it. A
  window that keeps it is inside RFC-0009, and so is closing the
  window before any disallow date, since the floor is a minimum.

### 7. What the implementation PR carries

Not in this RFC's pull request. Once the RFC is accepted:

- the composite user key and certificate type, on
  `composite::VerifyingKey`;
- the fuzz targets and seeds for the changed parsers;
- conformance cases in `tests/interop/cases.sh` with their lines in
  `CASES.md`: a composite key accepted, a composite certificate
  accepted, a composite signature of the wrong length refused, and
  an Ed25519 key accepted in the window or refused after it;
- threat model §6.1 and §7, `README.md`, `docs/deployment.md` and the
  CHANGELOG;
- the implementing ADR, which supersedes the user-authentication
  algorithm of [ADR-0021](../adr/0021-phase-1-negotiation-profile.md)
  and the certified-key rule of ADR-0050.

## Drawbacks

- **It changes pre-authentication code after the audit's freeze.**
  [ADR-0096](../adr/0096-freeze-v0.4.3-for-the-independent-audit.md)
  froze `v0.4.3` for the independent audit: "Later changes are
  outside the audit." The user-authentication path is in the surface
  the threat model trusts most.
- **An unaudited ML-DSA implementation is reached by more peers.**
  `ml-dsa` has no independent audit
  ([ADR-0035](../adr/0035-ml-dsa-crate-rustcrypto.md)). It already
  parses peer-supplied signatures before authentication, in
  certificates, but only where `trusted_user_ca_keys` is set. With
  this RFC every server does. The composite bounds one failure: a
  defect that makes the ML-DSA half accept a bad signature leaves
  Ed25519. A defect that makes it reject a good one locks users out.
- **No hardware-backed composite keys.** OpenSSH 10.6 has no
  security-key variant of the composite. A user whose Ed25519 key is
  held by a hardware token, through an agent, would move to a key in
  a file. Against theft of the key today, that is a step down. Under
  B, and under C once the window closes, those users have no
  alternative.
- **The identifier comes from an Internet-Draft.**
  `draft-ietf-sshm-composite-sigs` is not an RFC. The host key
  already carries this risk (RFC-0012's Drawbacks).
- **Size.** A public key of 1,344 bytes and a signature of 2,484,
  where Ed25519 has 32 and 64. Key files grow by about 1.8 kB a key.
- **A breaking change, under B and C.** An operator who ignores the
  warnings is locked out at the upgrade that closes the window.

## Rationale and alternatives

- **Why the composite.** It is the algorithm the stock client ships,
  it is already the host key and the CA key, and it needs no new
  dependency. RFC-0006 fixed hybrid-only for signatures.
- **Pure ML-DSA user keys.** Rejected by RFC-0006, and no stock
  client has the type.
- **`ssh-mldsa87-p384`.** Its ECDSA half is on the zero-legacy floor
  (RFC-0012).
- **Wait for the draft to become an RFC.** RFC-0007's gates are
  working-group adoption and a client release, and the host key did
  not wait.
- **A configuration key that selects the accepted algorithms.**
  Rejected. It would make the stronger setting an option, and version
  1 of the configuration schema has no algorithm-selection key
  (RFC-0016).
- **Do nothing.** User authentication stays the one classical layer
  until an emergency or 2035 sets the date.

## Prior art

- **[RFC-0012](0012-composite-host-key-cutover.md).** The same
  algorithm, cut over at once, with the argument for a single
  algorithm that §5 applies to user keys.
- **OpenSSH 10.6.** Its `sshd` accepts the composite next to every
  classical type by default. That is policy A, the choice of a
  general-purpose server.
- **OpenSSH and `ssh-rsa`.** The RSA/SHA-1 signature was accepted
  next to its SHA-2 successors for years. OpenSSH 8.2 announced its
  deprecation in February 2020, and 8.8 turned it off by default in
  September 2021. An open-ended overlap lasted until a release set a
  date.
- **`draft-ietf-sshm-composite-sigs`.** The algorithm and its
  encodings.
- **NIST IR 8547.** Deprecation of quantum-vulnerable signatures
  after 2030 and disallowance after 2035, RFC-0007's backstop.

## Unresolved questions

1. **The policy: A, B or C.** The decision this RFC asks for.
2. **If C, the release that closes the window.** `0.5.0` is
   recommended. The alternative is the first release after `0.5.0`,
   so that the production candidate is the audited code plus fixes.
3. **Sequencing against the audit.** Three orders are possible:
   - implement now, in a `0.4.x`, and ask a funder to scope the later
     commit, which ADR-0096 allows through a superseding ADR;
   - implement after stage 2 reports and before `0.5.0`, with a
     review of the difference;
   - implement after `0.5.0`.

   The first has the auditor read the final authentication path. The
   last keeps `0.5.0` closest to the audited commit and leaves the
   production candidate with a classical login.
4. **Whether the removal needs its own RFC.** RFC-0015 §3 asks of a
   breaking change "their own RFC". This RFC proposes to be that RFC
   for the removal of `ssh-ed25519`, since the addition and the
   removal are one policy. The maintainer may prefer a short second
   RFC when the window closes.
5. **The log field.** Its name, and whether `auth.failed` carries it
   too. Left to the implementing ADR.
6. **After the window, fail the load or skip the line.** §Guide-level
   proposes failing the load, the rule for every unsupported key type
   today, and what ADR-0050 §4 did to an `ssh-ed25519` line in the CA
   file at the host-key cut-over. Skipping with a warning keeps the
   server up and can leave it with no key.
7. **The draft's revision and the client's release** are checked
   again when the implementation starts.

## Future possibilities

- A composite with a higher ML-DSA parameter set, once one exists
  that avoids a NIST curve.
- Hardware-backed composite keys, once the client has them.
- Generating user keys with `quantumssh keygen`, which
  [RFC-0018](0018-host-key-generation.md) scopes to host keys.
- Other removals that wait for profile version 2 can share it.

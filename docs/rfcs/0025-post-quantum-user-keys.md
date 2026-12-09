# RFC 0025: Post-quantum user keys — `ssh-mldsa44-ed25519` for user authentication

- **Status:** Accepted (2026-12-06). Its sequencing against the audit, the sentence of its Summary on when the window opens and the recommendation that closes §5, is superseded by [RFC-0027](0027-feature-work-merges-before-the-independent-audit.md) §1 and §3.
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-05
- **Roadmap issue:** [#380](https://github.com/gonzafg2/quantumssh/issues/380), which tracks this decision. Phase 3 ([#248](https://github.com/gonzafg2/quantumssh/issues/248)) has no item for it; §5 proposes where it goes.
- **Implementation PR:** TBD. Nothing is implemented until this RFC is accepted.

> **Post-acceptance errata** (per [ADR-0052](../adr/0052-permit-annotated-errata-in-rfcs.md)):
>
> - **2026-12-07** ([PR #402](https://github.com/gonzafg2/quantumssh/pull/402)): two statements were wrong at acceptance,
>   as the recheck that the ninth unresolved question asks for found:
>   - The Drawbacks said `draft-ietf-sshm-composite-sigs` is at `-00`.
>     `-01` was published on 2026-11-17. It changes nothing in the
>     encoding of `ssh-mldsa44-ed25519`. The Drawbacks now say so.
>   - The Prior art cited NIST IR 8547's initial public draft of November
>     2024. The final report was published in October 2026. Its Table 2
>     gives EdDSA at 128 bits of classical strength "Deprecated after
>     2030" and "Disallowed after 2035". The initial draft gave it only
>     the disallow date. The Prior art now cites the final report.

## Summary

User authentication is the one layer of QuantumSSH that is still
classical: the server accepts only `ssh-ed25519` user keys. This RFC
proposes that it accept the composite `ssh-mldsa44-ed25519` as a user
key: in `authorized_keys`, in an account's key file, and certified as
`ssh-mldsa44-ed25519-cert`. It also asks what becomes of
`ssh-ed25519` user keys, and that is the decision it asks for. Four
policies are set out:

- **A.** Accept both, with no end date.
- **B.** Accept only the composite, from one release on.
- **C.** Accept both for a window, then only the composite.
- **D.** C, with a configuration key that lets an operator refuse
  `ssh-ed25519` before the window closes.

The RFC recommends **D**, and the project lead chose it on the pull
request on 2026-12-06. The window opens in the first release after
`0.5.0`, so that `0.5.0` is the audited code, unless the audit can
cover the change. Removing `ssh-ed25519` is a breaking
change of the negotiation profile and takes its own RFC
([RFC-0015](0015-negotiation-profile-v1.md) §3). This RFC decides
that the removal will happen and sets limits for its date. The key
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
the mitigation is the day the server stops accepting the classical
key. §7 says it: "migration before day zero voids the harvest". Which
day that is depends on the mode:

- In account mode, with bare keys, it is the day an account's
  `ssh-ed25519` lines are removed and the server restarted.
- In service-account mode every authenticated key runs as the service
  account (ADR-0016), so the exposure ends only when the last
  `ssh-ed25519` line is gone.
- A certificate over an Ed25519 key stays accepted until it expires:
  "Expiry is the only revocation" (ADR-0050 §1).

**Why now.**

1. **The procedure has nothing left to wait for.**
   [RFC-0007](0007-cryptographic-primitive-migration-procedure.md)
   names the host key and the certificate CA key as live-only. This
   RFC classifies user keys the same way, for the same reason: a
   forged signature is a live attack, with nothing recorded to break
   later. Migration in that class "MAY wait behind both"
   working-group adoption of the identifier and a stock release of
   the reference client that ships it. Both happened: the SSHM
   working group adopted the composite on 2026-08-22, and OpenSSH
   10.6 shipped it on 2026-10-06. RFC-0007's emergency path is not
   invoked here: nothing the author has read shows Ed25519 to be
   practically broken. If it is shown, that path applies and
   `ssh-ed25519` user keys stop at once, whatever window is open.
2. **Most of the client population is already there.** Since RFC-0012
   the host key is the composite and nothing else, so a client must
   be OpenSSH 10.6 or later to connect at all. Every client that can
   reach this server today can generate and use a composite key held
   in a file. A key held in a PKCS#11 token cannot move: the stock
   client reaches Ed25519 keys on a token and has no composite
   mechanism for one (see Drawbacks).
3. **A primitive that stands alone is unhedged against any break,
   not only a quantum one.** The key exchange and host
   authentication each need two unrelated primitives to fail. User
   authentication needs one. On 2026-12-05 Anthropic and OpenAI
   stated that their researchers "found weaknesses in some of the
   cryptography that protects the internet"
   (<https://www.anthropic.com/news/joint-statement-cryptography>).
   The statement names no algorithm. It says the findings do not
   affect NIST's post-quantum standards and are not an immediate
   threat to the public. This RFC does not assume it concerns
   Ed25519 and does not rest on it. It is cited for what it shows
   about the layout: a layer with one primitive depends on knowing
   which primitive is weak. A composite does not, as long as the
   fault is confined to one half. The halves share one thing, the
   SHA-512 hash of the message.

   NSA's advisory of the same week, *Immediate Actions to Push Toward
   Post-Quantum* (PP-26-4956, December 2026,
   <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>),
   asks organizations to inventory where cryptography is used, SSH
   among the protocols it names, and to record the algorithms that
   neither CNSA 2.0 nor CNSA 1.0 approves. EdDSA is on its list. The
   list follows from CNSA, which never approved EdDSA; it does not
   say EdDSA is broken. Its interim answer, CNSA 1.0, is RSA, or ECDH
   and ECDSA over P-384. RSA and ECDSA over NIST curves are on the
   zero-legacy floor ([RFC-0011](0011-zero-legacy-floor-reconciliation.md)),
   and a classical-only key exchange is what the second commitment
   rejects. What it does ask applies here: after an upgrade, "Do not
   leave non-PQC defaults in place." A server that keeps `ssh-ed25519`
   for user keys with no end date would do that.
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

This section describes policy D, the one chosen.

### A user

```sh
ssh-keygen -t mldsa44-ed25519        # OpenSSH 10.6 or later
```

This writes `~/.ssh/id_mldsa44_ed25519` and its `.pub`. The public
line starts with `ssh-mldsa44-ed25519` and is about 1,850 characters
long, where an Ed25519 line has 80. The key is new: both halves are
generated, and neither comes from an existing Ed25519 key (§2).

### An operator

The operator appends that line to `authorized_keys` in
service-account mode, or to the account's key file in account mode,
and restarts the server. Key files load at startup, and a restart
ends every session (`docs/deployment.md`).

**During the window** both key types load. Three things tell the
operator where the migration stands:

- **The audit log.** Each `auth.succeeded` carries the algorithm of
  the key that authenticated; for a certificate, the algorithm of
  the certified key. This is a field of the audit record, so an
  operator can rely on it (RFC-0014).
- **A diagnostic at start** for each key file that still holds
  `ssh-ed25519` keys, with their number. Diagnostics are outside
  RFC-0014's contract, and a user who has only a certificate has no
  line to count.
- **The switch.** One optional key in `[auth]` makes the server
  refuse `ssh-ed25519` user keys and Ed25519 certificates, as the
  closing release will. Unsetting it restores the window's
  behaviour, with no downgrade of the binary.

There is one trap. A stock client offers the keys of an agent first,
then its default identity files in order, and
`~/.ssh/id_mldsa44_ed25519` is the last of them. A client that also
has `~/.ssh/id_ed25519`, and no certificate, offers the Ed25519 key
first. While both lines are authorized, that user keeps logging in
with Ed25519.
`ssh -o IdentitiesOnly=yes -i ~/.ssh/id_mldsa44_ed25519` makes the
client use the composite. The Ed25519 line stays forgeable until it
is removed.

**After the window**, or with the switch set, an `ssh-ed25519` line
is an unsupported key type. The file that holds it fails to load and
the error names the line, as happens today for any key type other
than `ssh-ed25519`. In account mode one such file stops the whole
server from starting. `server-sig-algs` carries
`ssh-mldsa44-ed25519` alone. The CHANGELOG entry of the closing
release is a migration note.

**The order matters.**

1. Upgrade to a window release. Nothing changes for users.
2. Each user generates a composite key. Add the composite lines and
   restart. From here a release older than the window refuses to
   start with these key files, so keep the old files for a rollback.
3. Each user logs in once with
   `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_mldsa44_ed25519`, and the
   audit log shows the composite for that login.
4. Reissue certificates over composite keys. A certificate over an
   Ed25519 key stays accepted until it expires, the switch is set,
   or the window closes.
5. Remove the `ssh-ed25519` lines, set the switch and restart. The
   server now behaves as the closing release will. If a line was
   missed, the server does not start, and unsetting the switch
   brings it back.
6. Upgrade past the window.

The server has no mode that checks a key file without starting. A
paste error in a line of 1,850 characters shows as a failed start.

### Certificates

```sh
ssh-keygen -s user_ca -I alice -n alice ~/.ssh/id_mldsa44_ed25519.pub
```

The CA key is the composite, as
[ADR-0050](../adr/0050-accept-openssh-user-certificates.md) already
requires. The certificate's type is `ssh-mldsa44-ed25519-cert`. The
server accepts it next to `ssh-ed25519-cert-v01@openssh.com` during
the window, and alone after it or with the switch set.

## Reference-level explanation

### 1. What the server accepts

| | Today | Window | Switch set, or after the window |
|---|---|---|---|
| `publickey` algorithm names | `ssh-ed25519`, `ssh-ed25519-cert-v01@openssh.com` | those two, `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` | `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` |
| `server-sig-algs` | `ssh-ed25519` | `ssh-mldsa44-ed25519,ssh-ed25519` | `ssh-mldsa44-ed25519` |
| Key types a key file may hold | `ssh-ed25519` | `ssh-ed25519`, `ssh-mldsa44-ed25519` | `ssh-mldsa44-ed25519` |
| Negotiation profile | version 1 | version 1 | version 2 after the window; see §6 for the switch |

`server-sig-algs` lists signature algorithms and leaves certificate
types out, as ADR-0050 §2 records of sshd. Its order has no effect on
a stock client, which consults it for RSA keys only. Policy A is the
"Window" column with nothing after it. Policy B is the last column
with no window. Policy C is the table without the switch.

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

**Fresh keys.** The draft forbids reusing component key material
between composite and non-composite keys (RFC-0012, Guide-level
explanation). The window is the first configuration in which one
server lists both types for one person. At load, the server refuses
a composite key whose Ed25519 half is also listed as an
`ssh-ed25519` key.

**The client, read in OpenSSH 10.6p1's source** (tag `V_10_6_P1`,
commit `a8c72b842423f0774f542d3c2197247c3dd28d74`):

| Fact | Where |
|---|---|
| Key types `ssh-mldsa44-ed25519` and `ssh-mldsa44-ed25519-cert` | `ssh-mldsa-eddsa.c`, `sshkey_mldsa44_ed25519_impl`, `_cert_impl` |
| `ssh-keygen -t mldsa44-ed25519` | `ssh-keygen.c` |
| Default identity `~/.ssh/id_mldsa44_ed25519`, after `id_ed25519` and `id_ed25519_sk` | `pathnames.h`, `readconf.c` |
| Both types in the default `PubkeyAcceptedAlgorithms`, last in their groups | `myproposal.h`, `KEX_DEFAULT_PK_ALG` |
| The key blob and the signature blob above | `ssh-mldsa-eddsa.c`, `ssh_mldsa44_ed25519_serialize_public`, `_sign` |
| The first request is `none`; then certificates, then agent keys, then keys that exist only as files | `sshconnect2.c`, `userauth_none`, `pubkey_prepare` |
| The client consults `server-sig-algs` for RSA keys only; it offers a composite key whether or not the server lists the name | `sshconnect2.c`, `key_sig_algorithm` |
| No security-key (`sk-`) variant of the composite | `myproposal.h` |
| Ed25519 keys on a PKCS#11 token, and no composite mechanism | `ssh-pkcs11.c` |

These were read, not run: the session that drafted this RFC had no
OpenSSH 10.6 binary. The implementation PR's conformance cases run
them.

### 3. Bounds and cost before authentication

- **Bounds are per algorithm and exact.** `KEY_BLOB_BOUND` is 1,024
  and `SIGNATURE_BOUND` is 256 today (`auth.rs`), below the composite
  sizes. A composite key blob is 1,371 bytes and its signature 2,511;
  any other length is refused before any cryptographic work. The
  Ed25519 bounds stay as they are.
- **No unbounded allocation.** `parse_userauth_request` borrows its
  fields from the packet. What the request path allocates is bounded
  by the packet, which `wire::MAX_PACKET` bounds at 35,000 bytes.
- **What is verified, and for whom.** A request signature is checked
  only for a key the server lists, or for a certificate whose CA
  signature verified, as today. A CA signature is checked for any
  certificate that names a trusted CA, on probes too, as today: a
  peer that knows a CA's public key can make the server run one
  composite verification for each request, without knowing a user
  key. This RFC adds one requirement. A certified composite key is
  decoded only after the CA signature verifies, because decoding an
  ML-DSA public key expands its matrix, and that is cryptographic
  work on peer bytes.
- **A bad composite signature costs more than a bad Ed25519 one.** A
  peer that knows an authorized public key can make the server check
  one. `MAX_AUTH_ATTEMPTS` and admission control bound it. The
  implementation PR measures the cost.
- **The attempt budget.** `MAX_AUTH_ATTEMPTS` stays 12. Each request
  that does not authenticate spends one: the stock client's first
  `none`, and each key it probes, known or not. The twelfth ends the
  connection. The composite is the stock client's last default
  identity and follows the agent's keys, so it must be among the
  first ten keys the client offers. After the window every Ed25519
  key offered before it is a failed probe. `docs/deployment.md`
  recommends `IdentitiesOnly`.
- **Fuzzing.** The `userauth_request` and `user_certificate` targets
  and their seeds change in the implementation PR (ADR-0060 §9). The
  key-file parser reads the operator's input at startup and has no
  fuzz target today.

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
  Ed25519" and its "`server-sig-algs` stays `ssh-ed25519`".

### 5. The policies

| | A: both, no end date | B: composite only, at once | C: both for a window, then composite only | D: C, with the switch |
|---|---|---|---|---|
| Profile | Version 1, additive | Version 2 in that release | Version 1 in the window, version 2 at its end | As C |
| A user's Ed25519 key | Works until its line is removed | Stops at the upgrade | Works until its line is removed or the window closes | As C, or until the operator sets the switch |
| An Ed25519 certificate | Works until it expires | Stops at the upgrade | Works until it expires or the window closes | As C, or until the switch |
| One server accepts both for a time | Yes | No | Yes | Yes |
| The closing can be rehearsed and undone | Does not close | With a second instance | No: the closing release cannot be undone by configuration | Yes |
| Code paths for user keys | Two, indefinitely | One | Two for the window, then one | Two for the window, then one |
| New configuration keys | None | None | None | One |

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
`0.1.0`, when the project had no public release. B leaves no period
in which one running server accepts both. An operator can still
rehearse it: a second instance of the new release on another port,
with its own key file, runs next to the old one. In account mode with
certificates only, the key files are valid for both releases and
users can hold both certificates before the upgrade. B's cost is
that the production key files and the binary change at one restart,
and that a key file with composite lines cannot go back to the older
release.

**C. Accept both for a window, then only the composite.** The window
release is additive. The closing release is the breaking one, and it
is announced from the first day of the window. It costs two code
paths for the length of the window, the log field that makes the
window visible, and one breaking change. It ends where B ends, with a
server whose every public-key primitive has a post-quantum half.

**D. C, with the switch.** One optional key in `[auth]` refuses
`ssh-ed25519` user keys and Ed25519 certificates before the window
closes. It adds four things to C:

- An operator who has migrated closes the classical path on that
  day, not at the closing release.
- It closes the Ed25519 certificate path without waiting for
  expiry.
- It covers service-account mode, where removing one user's line
  protects nothing while another's remains.
- It makes the closing release a change the operator has already
  made and can undo.

It can only narrow what the server accepts, so it is not a downgrade
path (RFC-0010, "The config surface cannot become a downgrade path").
Its cost is one configuration key that outlives its use: after the
window it changes nothing, and it stays, because removing it would
break the files that set it (§6). RFC-0010 did not propose migration
keys at all.

**Why a window here, when RFC-0012 refused one.** RFC-0012 gives two
reasons why offering `ssh-ed25519` next to the composite "during a
migration window protects nobody".

- *Stock clients would never pick the composite.* This applies to
  user keys unchanged: the trap above is the same fact. The switch
  and `IdentitiesOnly` are what answer it.
- *The classical path stays forgeable.* For host keys the trust sits
  in each client's `known_hosts`, which the server cannot edit. For
  user keys it sits in the server's own key files. In account mode,
  removing an account's `ssh-ed25519` lines and restarting ends that
  account's exposure. In service-account mode it ends when the last
  line is gone, and a certificate stays accepted until it expires.

So a window protects an operator who acts during it, and only as far
as the mode allows. The switch is what lets an operator finish.
RFC-0012 also had no released version to migrate.

**Limits of the window.** A window with no date is policy A. This
RFC proposes two limits, and the RFC that closes the window names the
release inside them:

- not sooner than 90 days after the release that opens it;
- not later than twelve months after it.

**Sequencing against the audit.**
[ADR-0096](../adr/0096-freeze-v0.4.3-for-the-independent-audit.md)
froze `v0.4.3` for the independent audit: "Later changes are outside
the audit. That includes A3-02's fix and any `0.4.x` after `0.4.3`."
`0.5.0` is the first production candidate, and
[RFC-0023](0023-the-phase-3-security-audit.md) says that "The audit
is all that stands between the project and `0.5.0`" and that no date
for it can be promised. Three orders are possible:

| Order | What `0.5.0` is |
|---|---|
| The window opens before `0.5.0`, with no audit of the change | The audited code, plus user-authentication code that no auditor read. If the window also closed at `0.5.0`, the path the auditor read would be gone |
| The window opens before `0.5.0`, and the audit covers the change | The audited code. It needs a funder to ask for a later commit and an ADR that supersedes ADR-0096 |
| The window opens in the first release after `0.5.0` | The audited code plus fixes, with a classical login that the README states |

**Recommendation: D, with the window opening in the first release
after `0.5.0`.** The second order is better if a funder agrees to
it, and only the maintainer knows where those conversations stand.
The first is the one this RFC advises against. The cost of the
recommendation is that the first production candidate has a classical
login. Threat model §7 and the README already say so. The project lead
chose D on the pull request on 2026-12-06.

### 6. The frozen contracts

- **Negotiation profile
  ([RFC-0015](0015-negotiation-profile-v1.md)).** §3 lists "adding a
  user-authentication algorithm to `server-sig-algs`" as additive, so
  the window keeps version 1. Removing `ssh-ed25519` removes a name
  and changes a behaviour a client observes, so it is breaking.
  RFC-0015 requires version 2 "with their own RFC and a CHANGELOG
  migration note". That RFC defines version 2 in full, as RFC-0015
  did for version 1. With the switch set, a deployment refuses a
  client that version 1 promises to accept. That is the operator's
  choice for one server, and whether such a server still carries
  version 1 is a point for the maintainer.
- **Audit-log schema ([RFC-0014](0014-audit-log-schema-v1.md)).**
  `authenticated_identity` keeps its format: `SHA256:` and the hash
  of the public-key blob the client proved possession of, which for
  a composite key is what `ssh-keygen -lf` prints for it.
  `auth_method` stays `publickey`. The algorithm of the key is a new
  field on `auth.succeeded`, additive under §5.
- **Configuration schema ([RFC-0016](0016-config-schema-v1.md)).**
  The switch is "a new optional key", which §2 lists as additive. No
  key is removed or retyped, the switch included: the closing release
  keeps accepting it, since removing a key needs `schema_version = 2`
  (§2), and an operator who followed the migration steps has it set.
  Its meaning is to add a refusal to what the release accepts, never
  to accept more, so it keeps that meaning after the window, when the
  release refuses `ssh-ed25519` whatever the key says. Removing it
  later is a schema change for a later RFC. After the window, a key file with
  `ssh-ed25519` lines stops loading. This RFC reads RFC-0016 as
  freezing the keys of the configuration file and not the format of
  the files they name. The maintainer is asked to confirm that
  reading, because RFC-0016's guide promises that a file `0.1.0`
  accepts "is accepted, with the same meaning" by later releases,
  and an unchanged deployment would not start.
- **Zero legacy ([RFC-0009](0009-zero-legacy-moving-frontier.md)).**
  Ed25519 is not legacy: neither NIST nor the IETF disallows it. A
  window that keeps it is inside RFC-0009, and so is closing the
  window before any disallow date, since the floor is a minimum.

### 7. What the implementation PR carries

Not in this RFC's pull request. Once the RFC is accepted:

- the composite user key and certificate type, on
  `composite::VerifyingKey`, and the switch;
- `resolve_account`'s `ssh-ed25519` special case, with the timing
  argument its comment makes (`auth.rs`);
- the `userauth_request` and `user_certificate` fuzz targets and
  their seeds;
- conformance cases in `tests/interop/cases.sh` with their lines in
  `CASES.md`:
  - a composite key accepted, and an unlisted one refused;
  - a composite certificate accepted;
  - an Ed25519 key and an Ed25519 certificate accepted in the
    window, and refused with the switch set;
  - `legacy_user_keys_refused`, whose `server-sig-algs` assertion
    changes;
  - account mode;
  - the attempt budget, with an agent that holds other keys;
- in-process tests and fuzz seeds for a composite key or signature
  of the wrong length, which no stock client sends (ADR-0062 §1);
- threat model §5.3.1, §6.1, §6.3 and §7, `README.md`,
  `docs/deployment.md`, the binary's `USAGE` text, `CLAUDE.md` and
  the CHANGELOG;
- the implementing ADR, which supersedes the user-authentication
  algorithm of [ADR-0021](../adr/0021-phase-1-negotiation-profile.md)
  and ADR-0050 §2 and §4.

## Drawbacks

- **It changes pre-authentication code that the audit does not
  cover**, unless the audit is extended (§5). The
  user-authentication path is in the surface the threat model trusts
  most.
- **An unaudited ML-DSA implementation is reached by more peers.**
  `ml-dsa` has no independent audit
  ([ADR-0035](../adr/0035-ml-dsa-crate-rustcrypto.md)). It already
  parses peer-supplied signatures before authentication, in
  certificates, but only where `trusted_user_ca_keys` is set. With
  this RFC every server does. The composite bounds one failure: a
  defect that makes the ML-DSA half accept a bad signature leaves
  Ed25519. A defect that makes it reject a good one locks users out.
- **No hardware-backed composite keys.** OpenSSH 10.6 has no
  security-key variant of the composite and no PKCS#11 mechanism for
  it. A user whose Ed25519 key is held by a token would move to a key
  in a file. Threat model §7 calls compromise of a user's endpoint
  or private key "the dominant lateral-movement risk", so for that
  user the move is a step down against the larger risk of today.
  Once Ed25519 is refused, those users have no alternative.
- **The identifier and the encoding come from an Internet-Draft.**
  `draft-ietf-sshm-composite-sigs` is at `-01` (2026-11-17), whose
  encoding of `ssh-mldsa44-ed25519` is `-00`'s, and "the encoding can
  still change" (RFC-0012's Drawbacks). OpenSSH 10.6 already required
  regenerating the keys that 10.4 and 10.5 wrote. For the host key
  such a change costs one key for each server. For user keys it costs
  every user's key, line and certificate, and after the window there
  is no classical login left to carry the change.
- **Size.** A public key of 1,344 bytes and a signature of 2,484,
  where Ed25519 has 32 and 64. Key files grow by about 1.8 kB a key.
- **A breaking change, under B, C and D.** An operator who has not
  migrated is locked out at the upgrade that closes the window. In
  account mode one remaining `ssh-ed25519` line stops the server.
- **One more configuration key, under D**, for the length of the
  window.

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
  not wait. The cost of not waiting is in Drawbacks.
- **A configuration key that selects the accepted algorithms, or
  that turns the composite on.** Rejected. It would make the stronger
  setting an option. The switch of policy D is a different key: it
  can only refuse the classical algorithm, and after the window it
  stays with nothing left to refuse (§6).
- **Do nothing.** User authentication stays the one classical layer
  until an emergency or a disallow date sets the day.

## Prior art

- **[RFC-0012](0012-composite-host-key-cutover.md).** The same
  algorithm, cut over at once, with the two reasons for a single
  algorithm that §5 weighs for user keys.
- **OpenSSH 10.6.** Its default `PubkeyAcceptedAlgorithms` holds the
  composite next to its classical types. That is policy A, the choice
  of a general-purpose server.
- **OpenSSH and `ssh-rsa`.** The RSA/SHA-1 signature was accepted
  next to its SHA-2 successors for years, and a later release turned
  it off by default while keeping a configuration override. The
  author recalls 8.2, of February 2020, for the announcement and 8.8,
  of September 2021, for the change, and did not check the release
  notes for this RFC.
- **`draft-ietf-sshm-composite-sigs`.** The algorithm and its
  encodings.
- **NIST IR 8547**, final, October 2026
  (<https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>). Its
  Table 2 gives EdDSA at 128 bits of classical strength "Deprecated
  after 2030" and "Disallowed after 2035".

## Unresolved questions

1. **Sequencing against the audit** (§5). Whether a funder would
   scope the change is known to the maintainer and not to this
   draft.
2. **The window's limits.** 90 days and twelve months are a proposal.
3. **The switch.** Its name, whether a command-line flag mirrors it,
   and whether a server with it set still carries profile version 1
   (§6).
4. **The log field.** Its name, and whether `auth.failed` carries it
   too. Left to the implementing ADR.
5. **After the window, fail the load or skip the line.** This RFC
   proposes failing the load, the rule for every unsupported key type
   today, and what ADR-0050 §4 did to an `ssh-ed25519` line in the CA
   file at the host-key cut-over. In account mode one account's file
   then stops the whole server. Skipping with a warning keeps the
   server up and can leave an account with no key.
6. **Reused key material** (§2). Whether the server refuses the load
   or warns, and whether it compares across the key files of
   different accounts.
7. **The reading of RFC-0016** in §6.
8. **A check mode for key files**, so that an operator can test a
   file without a restart. It would be a new feature, and this RFC
   does not propose it.
9. **The draft and the client** are checked again when the
   implementation starts: the draft's revision, the client's
   release, and the draft name each side cites. OpenSSH 10.6's
   source cites `draft-miller-sshm-mldsa44-ed25519-composite-sigs-00`
   and `composite.rs` cites `draft-ietf-sshm-composite-sigs-00`.

## Future possibilities

- A composite with a higher ML-DSA parameter set, once one exists
  that avoids a NIST curve.
- Hardware-backed composite keys, once the client has them.
- Generating user keys with `quantumssh keygen`, which
  [RFC-0018](0018-host-key-generation.md) scopes to host keys.
- Other removals that wait for profile version 2 can share its RFC.

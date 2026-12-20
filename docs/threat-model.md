# QuantumSSH Threat Model

> **Status:** Substantive. This document supersedes the skeleton committed
> in the initial scaffold. It establishes the project's defensive posture
> as of acceptance and is the authoritative reference for what
> QuantumSSH defends, against whom, under what assumptions, and where
> the boundaries of those defences sit.
>
> **Maintenance:** Substantive changes to this document — additions to or
> removals from the asset list, threat-actor tiers, trust boundaries, in-
> scope attack vectors, or non-goals — go through the RFC process
> ([`docs/rfcs/`](rfcs/README.md)). Typographical and factual corrections may land
> as ordinary documentation pull requests. The intent is the same as the
> ADR errata mechanism in [ADR-0015](adr/0015-permit-annotated-errata-in-adrs.md):
> revisions are visible in git history; structural changes are deliberate.

This document is meant to be read by:

- **Implementers** writing or reviewing protocol, cryptographic, or
  process-isolation code, who need to know which adversaries the code
  must withstand and which it explicitly does not.
- **Auditors** assessing whether QuantumSSH's claims are matched by its
  design and its code.
- **Operators** deciding whether QuantumSSH is appropriate for a given
  deployment, and which complementary controls they need to add.

**Contents.** §1 Scope and posture · §2 Assets · §3 Threat actors · §4 Trust boundaries · §5 Attack vectors · §6 Mitigations · §7 Residual risk · §8 Out of scope · §9 References.

The model is deliberately concrete. Attack vectors are described at a
level of detail that an implementer can use to design tests; mitigations
cross-reference the architectural and operational decisions recorded in
[`docs/adr/`](adr/) and the RFCs in [`docs/rfcs/`](rfcs/) that govern
the protocol and cryptographic layers.

---

## 1. Scope and posture

### 1.1 What this document is

A threat model — an enumeration of the security-relevant things
QuantumSSH protects, the adversaries it expects, the trust boundaries
inside the system, the classes of attack that cross those boundaries,
and the design choices that respond to them. It is not a risk assessment
(no likelihoods or impact ratings are assigned), not a security policy
(no operational controls are mandated), and not a verification claim
(no proof of correctness is asserted).

### 1.2 What QuantumSSH is, for this model

QuantumSSH is a memory-safe, post-quantum-first SSH server, written in
Rust, intended for production use as the listening side of an SSH
session. The default profile (Phase 1–2 target; Phase 1 has landed — see
the [README roadmap](../README.md#roadmap) for the current phase) is
designed to support:

- Hybrid post-quantum key exchange (`mlkem768x25519-sha256`) — Phase 1.
- Composite `ssh-mldsa44-ed25519` host keys
  (`draft-ietf-sshm-composite-sigs`) — Phase 2, replacing Phase 1's
  Ed25519 ([RFC-0012](rfcs/0012-composite-host-key-cutover.md)).
- Public-key user authentication only — Phase 1.
- Single-command execution — Phase 1. Interactive PTY and SFTP — Phase 2.

Port forwarding, X11 forwarding, agent forwarding, and other features
are opt-in, gated behind explicit configuration. The threat model
covers the default profile as the primary subject and notes where opt-
in features extend the attack surface.

This model does **not** cover the QuantumSSH client. A client-side
threat model will be added before any client code lands.

### 1.3 Defensive posture, in one sentence

QuantumSSH defends session confidentiality, integrity, and host
authenticity against adversaries up to and including Very High
capability (NIST SP 800-30 Rev.1, Appendix D), under the
assumption that the host operating system and its administrators are
not themselves the adversary. It does not defend against adversaries
who have already compromised the host kernel, the operator account,
or the user's private key material.

---

## 2. Assets

The assets QuantumSSH protects are organised by what is being protected
about them. Each asset entry names the asset, gives its locations
inside the system, and states which of confidentiality (C), integrity
(I), authenticity (A), and availability (V) are within the protection
goal — and at what strength. Strength is qualified rather than
numerical: *long-term* means "must remain protected for decades against
harvest-now-decrypt-later", *session* means "must remain protected for
the lifetime of an SSH session against an in-line attacker", *channel*
means "must remain protected against tampering between endpoints" (this
document uses *channel* in two senses; SSH-protocol channels in §2.5
onward are always qualified by context).

### 2.1 Session plaintext

**What.** The plaintext of every byte carried inside an SSH session:
command strings, shell input and output, SFTP file content, terminal
escape sequences, and the structure of channel messages.

**Where.** Inside the encrypted SSH transport once a session is
established (RFC 4253); inside server memory while in flight to or from
the channel layer.

**Goal.** Confidentiality (long-term), integrity (channel),
authenticity (channel). Long-term confidentiality is the project's
motivating threat: any session plaintext recorded today must remain
confidential against an adversary holding the ciphertext for decades.

### 2.2 User authentication material

**What.** The fact that a particular user authenticated, the
public-key fingerprints presented during authentication, and any
authentication-protocol metadata that could be used to mount targeted
follow-up attacks. Private keys themselves are *not* QuantumSSH-side
assets — they live with the user — but their public counterparts and
the linkage to a user identity are.

**Where.** The `authorized_keys` configuration source (file or other
backend), the authentication code path (RFC 4252), and the audit
record.

**Goal.** Integrity (long-term — `authorized_keys` integrity is what
authentication is built on), authenticity (channel — clients must be
able to prove key possession; the server must be able to verify it
without learning the private key), confidentiality (modest — the
fact-of-authentication is exposed to the operator by design).

### 2.3 Host key material

**What.** The host's long-term private signing key (the composite
`ssh-mldsa44-ed25519`: an ML-DSA-44 seed and an Ed25519 seed,
[RFC-0012](rfcs/0012-composite-host-key-cutover.md)), which the server
uses to authenticate itself to clients during the SSH transport
handshake.

**Where.** On-disk under operator control, and in process memory while
the server is running.

**Goal.** Confidentiality (long-term — disclosure ends host
authenticity until rotation), integrity (long-term — substitution
enables impersonation), availability (best-effort — loss requires
operator-led rotation but does not directly expose past sessions
provided forward secrecy holds in the key-exchange layer).

### 2.4 Symmetric session keys and KEM secrets

**What.** The ephemeral shared secrets derived from the hybrid key
exchange (`mlkem768x25519-sha256`), the symmetric encryption and
integrity keys derived from them, and the ephemeral KEM private key
material that participates in the exchange.

**Where.** Process memory during the handshake and the active session;
never persisted to disk.

**Goal.** Confidentiality (session, plus a stronger goal: must not be
recoverable after the session ends — forward secrecy), integrity
(session). The combination is what makes harvest-now-decrypt-later
defence work: an adversary who later breaks one of the asymmetric
primitives still must break the other to recover the session key, and
the ephemeral KEM material is gone.

### 2.5 Command execution authority

**What.** The bounded ability to run programs and access files on the
host as the authenticated user, with the privileges that user holds in
the operating system.

**Where.** The session's connection to the host OS — process creation,
PTY allocation, file system access — established after authentication.

**Goal.** Integrity (channel — execution requests must match the
authenticated user's intent, not an attacker's substitution),
authenticity (the user the host believes is executing the command is
the user who authenticated). Confinement *beyond* what the host OS
provides for that user is **not** a QuantumSSH-side goal; see §8.

**Phase-bounded reality.** The authority described above holds in
account mode, which a configuration selects by listing accounts
(RFC-0019). Each connection logs in to one listed account, and its
session runs as that account, with its UID, its primary group and its
supplementary groups. A single-threaded helper sets them; the root
launcher starts it, and it checks that root cannot be regained before it
runs anything (RFC-0020; ADR-0064, ADR-0065). Service-account mode, which
a configuration with no `[[account]]` entry selects and which macOS
always uses, runs every command as the OS identity of the QuantumSSH
service account, not as the authenticated user. §8.12 describes that
posture.

### 2.6 Configuration and policy

**What.** The server's configuration file (TOML), the host key paths,
the authentication backend pointer, listener address and port, feature-
flag settings, and any other operator-controlled policy.

**Where.** Configuration files on disk, environment, command-line
arguments at startup.

**Goal.** Integrity (long-term — configuration tampering is policy
tampering), authenticity (the configuration the server loads must be
the configuration the operator wrote). Confidentiality of
configuration is **not** a primary goal: the operator is trusted, and
configuration secrets (if any) must be referenced rather than
embedded.

### 2.7 Audit record

**What.** The structured log records produced via `tracing`: connection
acceptance, authentication outcomes (success and failure), session
lifecycle events, command-execution boundaries, configuration load, and
protocol errors significant enough to indicate attack. Each
command-execution boundary record includes the *authenticated identity*
(`authenticated_identity` field — the key fingerprint that
authenticated) and the *executing UID* (`executing_uid` field — the
OS-level numeric UID under which the command actually runs) as separate
fields. In service-account mode they make the gap documented in §8.12
visible to anyone reviewing server logs. In account mode `executing_uid`
is the listed account's UID, and the `account` field names it (RFC-0019
§6).

**Where.** Standard logging sinks under operator control (stderr,
journald, files, log shippers).

**Goal.** Integrity at emission (records emitted by the server must
reflect what actually happened) plus a one-way emission path to a sink
the attacker cannot reach from inside the server process; long-term
integrity belongs to the sink and is not the server's goal.
Authenticity (records must be attributable to the server, not
forgeable from inside the session). Availability (modest — the system
continues to function if the log sink fails, with operator-visible
degradation).

### 2.8 Service availability

**What.** The server's ability to accept and serve well-formed
sessions for the operator's intended user population.

**Where.** The listener socket, the connection-accept loop, the
session machinery.

**Goal.** Availability (best-effort, *not* DoS-resistant). QuantumSSH
applies basic resource discipline (handshake budgets, per-connection
limits) but is explicitly **not** a DoS-defence layer; that
responsibility belongs to the operating environment. See §8.

---

## 3. Threat actors

### 3.1 Framework

Threat-actor capability is described using the qualitative scale of
NIST SP 800-30 Rev.1, Appendix D, Table D-3. The scale's five levels
are, verbatim:

| Level | Capability |
|---|---|
| Very High | Very sophisticated expertise, well-resourced, generates opportunities for multiple successful, continuous, and coordinated attacks. |
| High | Sophisticated expertise, significant resources, multiple successful coordinated attacks. |
| Moderate | Moderate resources, expertise, and opportunities for multiple successful attacks. |
| Low | Limited resources, expertise, and opportunities for a successful attack. |
| Very Low | Very limited resources, expertise, and opportunities for a successful attack. |

> **Terminology note.** NIST SP 800-30 Rev.1 does **not** use the
> "Tier I–V" labels that some secondary literature applies to this
> scale; the "Tier" terminology in Appendix D refers to the
> *organisational* tiers (Tier 1 / 2 / 3) defined in SP 800-39, which
> are unrelated to adversary capability. This document uses NIST's
> own qualitative labels (Very Low → Very High) to avoid the
> confusion.

The companion scales for intent (Table D-4) and targeting (Table D-5)
are referenced where they materially distinguish one actor from
another.

Where a particular technique aligns with a MITRE ATT&CK Enterprise
technique, the technique ID is cited (e.g. `T1190`). ATT&CK IDs are
informative cross-references, not normative classification.

### 3.2 In-scope actors

The actors below define the **upper bound** of capability QuantumSSH's
design responds to. The most consequential one for the project's
architecture is the Very-High harvest-now-decrypt-later adversary;
§3.2.1–§3.2.4 inherit the protections built for that case; §3.2.5 is
that case. §3.2.6 is structurally distinct: it is the one in-scope
adversary that operates
*behind* the project's own trust boundary rather than across it, and its
mitigations are in §6.4 rather than §6.1–§6.3.

#### 3.2.1 Opportunistic remote attacker (Very Low – Low)

**Capability.** Limited resources and expertise; uses publicly
available tooling; opportunistic scanning of internet-reachable
addresses.

**Intent.** Disrupt or deface without concern for detection
(Table D-4, Very Low). Credential harvesting at scale.

**Targeting.** "May or may not target any specific organisations"
(Table D-5, Very Low). Targets are the population of reachable
sshd-style listeners.

**Typical techniques.** Internet-wide port scanning;
password-guessing and credential-stuffing against any
authentication backend that accepts passwords (`T1110.001`,
`T1110.004`); attempting known-vulnerable CVE chains against
fingerprinted server versions (`T1190`).

**Implication for design.** Defaults must close these vectors
without operator action: no password authentication, no exposure of
detailed server-version banners, no debug verbosity to the wire.
A remote compromise of the process that reads the network must not
directly yield UID 0. In account mode that process runs as the
unprivileged service account, and reaches the listed accounts only
through the launcher (§4.2). A listed account's own way to root, such
as `sudo` or the `docker` group, stays within reach (§4.2, §7).

#### 3.2.2 Authenticated peer (Low – Moderate)

**Capability.** Holds a valid public-key credential for the host.
May be a benign user with an accident or a malicious tenant in a
shared environment.

**Intent.** Range from accidental misuse to deliberate lateral
movement; in the malicious case, "obtain critical or sensitive
information … by establishing a foothold" (Table D-4, Moderate).

**Targeting.** Knows specifics of the host they have access to
(Table D-5, Moderate or higher).

**Typical techniques.** Session-channel abuse and protocol
misbehaviour after auth; misuse of forwarding features if enabled
(`T1572` protocol tunneling, `T1090` SOCKS proxy via `ssh -D`);
ssh-agent hijacking against forwarded agents (`T1563.001`);
attempting privilege escalation through interaction with the host
shell.

**Implication for design.** Authentication grants access to the
authenticated user's authority on the host and nothing more.
Forwarding features must be opt-in, off by default, and bounded
when on.

#### 3.2.3 Network-positioned adversary (Moderate – High)

**Capability.** Can observe or modify packets between the client
and the server. May hold a position on the path (ISP, transit
network, on-premises switch), may have transient access through
ARP or DHCP manipulation (`T1557.002`, `T1557.003`) or evil-twin
wireless (`T1557.004`), may operate a TLS-terminating middlebox the
operator did not consent to.

**Intent.** Capture sessions for analysis (Table D-4, Moderate or
High), or impersonate the server to compromise clients.

**Targeting.** Persistent against high-value targets
(Table D-5, High).

**Typical techniques.** Passive sniffing (`T1040`) — defeated by
the transport encryption; active KEX downgrade attempts — defeated
by the algorithm-negotiation MAC binding; substitution of the host
key during the handshake — defeated by client-side host-key
verification when correctly used; transport replay — defeated by
sequence-number authentication; traffic analysis (timing,
keystroke-length leakage) — partially defeated, see §6.

**Implication for design.** The transport must assume a hostile
channel. Algorithm negotiation must be authenticated, host
identity must be cryptographically demonstrated by the server, and
no in-band fallback to weaker primitives may exist.

#### 3.2.4 Targeted intruder (High)

**Capability.** "Sophisticated level of expertise, significant
resources" (Table D-3, High). A funded criminal group, a red team
operating against a defined target, or a state-affiliated actor
operating below the threshold of supply-chain or implant
operations.

**Intent.** Establish a foothold while "very concerned about
minimising detection" (Table D-4, High).

**Targeting.** Persistent against a specific organisation, focuses
on "high-value resources and specific employees" (Table D-5, High).

**Typical techniques.** Pre-authentication parser exploitation
against complex protocol fields (`T1190`), credential abuse of
exposed `~/.ssh` private keys recovered from compromised user
endpoints (`T1552.004`, `T1078`), `authorized_keys` injection on
hosts where another path to the file system already exists
(`T1098.004`), session hijack via ssh-agent socket replay if
forwarding is enabled (`T1563.001`, `T1550`), tampering with the
audit channel to obscure the intrusion (`T1685.004`, `T1685.006`).

**Implication for design.** The pre-authentication parser must be
the smallest possible attack surface, with no first-party `unsafe`
Rust in the default profile (dependencies on that path may contain
internal `unsafe`, per ADR-0018's carve-out; §7 says what is known of
the primitive crates' audits). Logging must be a one-way path to a sink the
attacker cannot reach from inside the server process. Every
post-authentication action must be attributable to the
authenticated user.
In account mode, an intruder who compromises the network server can
start sessions as any listed account, so the operator's list bounds
what that compromise reaches (§4.2, §7).

#### 3.2.5 Nation-state with HNDL capability (Very High)

**Capability.** "Very sophisticated level of expertise,
well-resourced" (Table D-3, Very High). Can operate signals
intelligence collection at internet scale, fund original
cryptanalysis, mount supply-chain operations against open-source
infrastructure, and hold ciphertext for decades pending future
decryption capability.

**Intent.** "Undermine, severely impede, or destroy a core
mission or business function … by exploiting a presence in the
organisation's information systems" (Table D-4, Very High).

**Targeting.** Persistent, multi-vector, multi-year against
specific targets including supply chains and supporting personnel
(Table D-5, Very High).

**Typical techniques.** Bulk recording of encrypted SSH sessions
(`T1040`-class, at scale) for later cryptanalysis; original work
on quantum cryptanalysis or implementation cryptanalysis; supply-
chain compromise of dependencies in the build pipeline
(`T1195.002` — illustrated by the 2024 `xz-utils` operation, which
targeted OpenSSH's authentication path through a compression
dependency); attempts to influence standards, defaults, or
upstream maintainers; targeted parser exploitation
pre-authentication (`T1190`). (The long-lived-implant path against the
maintainer's development environment is now subsumed by §3.2.6.)

**Implication for design.** The post-quantum-by-default key
exchange is precisely the response to the harvest-now-decrypt-
later component of this threat. Supply-chain risk is addressed by
the project's signed-commits and signed-tags posture (see
ADR-0006) and by dependency-discipline controls (`deny.toml`
enforced in CI; see §5.5.2 and §6.4); the published binaries carry
§6.4's release provenance (RFC-0017), and the Linux tarballs are
reproducible (§6.4, RFC-0022).

The HNDL adversary is "Very High" with respect to capability, but
*nothing* about QuantumSSH's defence requires the adversary to be a
nation-state in practice. Bulk passive recording of ciphertext is
cheap; the cryptanalytic capability that decrypts it later is the
expensive part. The asymmetry is what motivates the project's
default.

#### 3.2.6 Project maintainer compromise (Moderate – High)

**Capability.** Spans two distinguishable tiers, each realisable
through procedurally distinct paths.

At the **Moderate** end (Table D-3, Moderate): *compromise of an
existing maintainer* via credential phishing against developer-platform
accounts (GitHub, package registries), theft of the maintainer's SSH
signing key through opportunistic endpoint compromise, or registry-side
account takeover via session-token reuse (procedure exemplars:
`ua-parser-js` 2021, `eslint-scope` 2018).

At the **High** end (Table D-3, High): persistent implants in the
maintainer's development environment capable of injecting code at
commit, build, or release time; or *infiltration to acquire merge rights
legitimately*, sub-divided into (a) **co-maintainer addition** under
social-engineering pressure on the original maintainer (procedure
exemplar: `xz-utils` 2024 / CVE-2024-3094, against the OpenSSH
authentication path) and (b) **handoff to a malicious successor** when
the original maintainer steps away (procedure exemplar: `event-stream`
2018).

**Intent.** Ranges from "obtain critical or sensitive information …
by establishing a foothold" (Table D-4, Moderate) — when the
compromised project is a stepping stone to downstream targets — to
"undermine, severely impede, or destroy a core mission or business
function" (Table D-4, Very High) — when the goal is to discredit the
project itself or its users.

**Targeting.** By definition deliberate against this specific project
(Table D-5, High). Where the project is a supply-chain vector to
higher-value downstream consumers, targeting matches the Very-High
row's "supply chains and supporting personnel" language.

**Typical techniques.** Credential phishing (`T1566`) and
session-cookie theft (`T1539`) against the maintainer's platform
accounts; theft of signing material from a compromised developer
endpoint (`T1552.004` for private keys at rest); persistent implants on
the maintainer's workstation enabling code injection at build time
(`T1195.002` realised at the maintainer rather than at the dependency);
long-game cultivation of a new contributor identity to acquire
co-maintainer rights (`T1195.002`, procedure exemplar: `xz-utils` 2024
/ CVE-2024-3094); maintainership handoff to a malicious successor
(`T1195.002`, procedure exemplar: `event-stream` 2018); abuse of
repository CI to introduce malicious code via workflow files
(`T1195.002`); attempts to publish a malicious tag, release artifact,
or container image under the project's name.

ATT&CK does not cleanly map the social-engineering-of-maintainer path;
`T1195.002` (Supply Chain Compromise: Compromise Software Supply Chain)
is used here as the umbrella technique. This parallels the §5.5.3
entry's explicit note that no specific ATT&CK technique applies.

**Implication for design.** Repo-side controls must keep the
authoritative source on `main` defensible even when one maintainer is
the only human in the loop. Commit signing (ADR-0006) and branch
protection (ADR-0008) constrain what an attacker can publish under the
project's name; dependency discipline (`deny.toml`, `cargo-deny` in CI)
bounds the surface that a compromised maintainer could silently widen.
Reproducible builds of the Linux tarballs (§6.4, RFC-0022) let the
maintainer before signing, and anyone after, detect divergence
between a signed tag and the binaries released for it, which retains
value against the build-pipeline-compromise sub-case. They do not
defend against a maintainer who merges malicious source on `main` and
produces matching reproducible binaries from it. Against that sub-case, the bound is
source-side review and the controls in §6.4. See §5.5.2.b and §7 for
the residual.

The endpoint-hardening of the maintainer's personal workstation is
**not** in scope for QuantumSSH's controls; see §8.11.

---

### 3.3 Non-adversarial threat sources

NIST SP 800-30 Rev.1 distinguishes adversarial threat sources from
three non-adversarial categories (Table D-6, Range of Effects). They
are noted here for completeness:

- **Accidental.** Operator misconfiguration, fat-finger errors,
  inadvertent exposure. Mitigated by configuration validation and
  defaults that fail closed.
- **Structural.** Bugs in QuantumSSH itself, or in any upstream
  cryptographic primitive library. Mitigated by Rust's memory-safety
  guarantees, by minimising the surface, by the Phase 3 audit, and
  by continuous fuzzing.
- **Environmental.** Host kernel failures, hardware faults, power
  loss, RNG corruption. Mitigated by relying on OS-provided
  randomness with no fallback, and by accepting that hardware-level
  defences are out of scope.

---

## 4. Trust boundaries

A trust boundary is a place where data, code, or authority crosses
between regions of differing trust. The boundaries below are where
QuantumSSH's security argument changes hands. They are described in
terms of what crosses, what is trusted on each side, and what the
boundary enforces.

### 4.1 Network boundary — wire ↔ process

**Where.** The TCP socket between the listening server and a
remote endpoint, in particular the bytes received before any
authentication has occurred.

**Trusted on the wire side.** Nothing. The peer is anonymous,
potentially adversarial, potentially in-line on the network path.

**Trusted on the process side.** That the protocol parser, the
algorithm negotiator, and the key-exchange code reject malformed
or hostile input without state corruption, without memory unsafety,
and without escalating the peer's authority.

**What the boundary enforces.** That bytes from the wire never
reach a privileged code path or a destination file system before
authentication completes; that algorithm negotiation produces a
hybrid post-quantum KEX or fails closed; that no degradation to a
weaker primitive is possible by attacker choice.

### 4.2 Process boundary — server ↔ host OS

**Where.** Every system call, every file descriptor obtained, every
process spawned, every PTY allocated.

**Trusted on the server side.** That the server's process owner is
the user the operator intended. That the file system permissions
on host key material, on `authorized_keys`, and on configuration
files are correct.

**Trusted on the host side.** That the kernel enforces process
isolation, file permissions, and PTY ownership; that the network
stack delivers packets to the configured listener and only to it.

**What the boundary enforces.** That the QuantumSSH process
operates entirely within the privilege envelope the OS has granted
it; that no QuantumSSH-side mechanism *expands* that envelope.
Confinement of *the authenticated user* is the OS's job; QuantumSSH
will not implement its own sandboxing layer over what the OS
provides.

**In account mode, a second boundary: network server ↔ launcher**
(RFC-0020; ADR-0063 to ADR-0067).

- *Trusted by the launcher from the server:* nothing.
  - Every message is bounded and read by a fuzzed parser, and a
    malformed message ends the service (ADR-0063).
  - No descriptor, path or program crosses from the server.
  - The values that do cross are the account's name, the session's
    kind, the `exec` command and, with a PTY, `TERM`, the window size
    and the terminal modes. Each has a bound (ADR-0063 §3).
  - `TERM` must match ADR-0038 §2's pattern, and is the only variable
    of the session's environment that comes from the server
    (ADR-0065 §3).
  - The modes go through the parser the server already uses and
    fuzzes.
  - Only the account's shell interprets the command.
- *Checked by the launcher before each session:*
  - the account is listed;
  - it resolves now, in files that pass RFC-0019 §8's check;
  - its UID is neither 0 nor the network server's (ADR-0064).

  The launcher does not check that the connection authenticated as
  that account.
- *Reached by a compromised network server:* a session as any listed
  account, and through it whatever that account can reach.
  - That includes root, if the account has a way there such as `sudo`
    or the `docker` group (ADR-0067).
  - It never includes UID 0 directly, an unlisted account, or a
    program the launcher did not choose.
  - The host key, which the network server holds, is exposed as in
    service-account mode.
  - So is the audit log. The network server writes every audit
    record, `authenticated_identity` and `executing_uid` included
    (ADR-0024, ADR-0066). A compromised server can write false records
    for the sessions it starts, or none. The launcher knows which
    accounts got sessions, but writes no record of them: it shares the
    server's stderr, so the server could imitate any record it wrote
    there.
- *Held by the network server:* the service account's UID, no
  supplementary groups, no capabilities, `no_new_privs` (ADR-0066),
  and a session keyring of its own in place of the launcher's
  (ADR-0094).

### 4.3 Key-material boundary — disk ↔ memory

**Where.** The point at which the host private key is read from
disk into process memory, and the point at which session-derived
symmetric keys come into existence inside process memory.

**Trusted on the disk side.** That file permissions are correct
and the operator did not store the key in a location the
filesystem cannot protect.

**Trusted on the memory side.** That key material is kept in
memory only for as long as it is needed, and is zeroised on a
best-effort basis via the `zeroize` crate after use (the guarantee
is bounded by what the compiler does not reorder). The erasure
reaches the values that hold a key for as long as it is in use,
which are erased when dropped. It does not reach the short-lived
copies a primitive crate or the compiler leaves on the stack while
it works. Both transport ciphers left session keys or the AES key
schedule there, so each of their operations now wipes the stack
below it
([ADR-0061](adr/0061-wipe-the-stack-below-the-transport-ciphers.md)).
The key exchange, the exchange hash, the key derivation, and loading
and signing with the host key left the shared secret, derived keys and
the host key's private key there too. Each now wipes the stack below
it in the same way
([ADR-0075](adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md)).
These wipes are best effort too: each clears a region of the stack,
not registers, and the tests that bind them run on Linux only.
Operators who
require memory-confidentiality against an attacker with paging-
file access must additionally configure `mlockall`/equivalent or
disable swap at the host; the server itself cannot unilaterally
prevent paging on every supported OS. Key material is not exposed
through error messages or panic output.

**What the boundary enforces.** That host private keys never leave
the process by any path other than the cryptographic operations
that legitimately use them; that the values holding session keys
are erased when the keys are replaced or the session ends. Of the
short-lived copies described above, those of the transport ciphers,
the key exchange, the key derivation and the host-key operations are
wiped, on a best-effort basis (ADR-0061, ADR-0075). The rest are
outside this guarantee.

### 4.4 Configuration boundary — operator ↔ runtime

**Where.** The TOML configuration file loaded at startup, the
command-line arguments, and the environment.

**Trusted on the operator side.** That the operator-authored
configuration expresses the operator's intent. That the
configuration file's filesystem permissions exclude unauthorised
writers.

**Trusted on the runtime side.** That the parsed configuration is
the configuration the operator wrote; that defaults applied to
unspecified options are the documented defaults; that no
configuration option weakens the cryptographic profile of the
default below what the project's design admits.

**What the boundary enforces.** That an operator who follows the
documentation gets the secure default. That any configuration
that would lower the security floor is either impossible to
express or is required to be explicit, named, and warned about in
the audit record at startup.

### 4.5 Operator ↔ user boundary — administrative vs interactive authority

**Where.** The conceptual line between the operator (the human or
automation that owns the host and runs QuantumSSH) and the
authenticated user (the human or automation that connects through
QuantumSSH to do work on the host).

**Trusted on the operator side.** That the operator has chosen
the user population, the authentication policy, the audit
disposition, and the feature flag set. The operator is not the
adversary; if they were, QuantumSSH is moot.

**Trusted on the user side.** Only what their authentication
demonstrates: that they hold the private key corresponding to a
public key the operator has listed. Nothing more.

**What the boundary enforces.** That the operator's
configurational authority does not flow into the user's
interactive authority, and vice versa: the user cannot reconfigure
the server through the session, and the operator's configuration
choices do not silently raise the user's privileges beyond what
their OS account holds.

---

## 5. Attack vectors

This section enumerates the classes of attack the design considers in
scope and describes, for each, the mechanism, the assets it targets,
the actors who realise it, the ATT&CK reference where one applies, and
a concrete handle an implementer can use to design a test.

The grouping follows the conceptual phases of an SSH session
(connection, key exchange, authentication, session, lifecycle) rather
than the MITRE ATT&CK tactic structure, because the design questions
QuantumSSH must answer are phase-shaped. Cross-references to ATT&CK
tactics are noted in each subsection header.

### 5.1 Pre-handshake (transport-layer reachability)

ATT&CK tactic alignment: Reconnaissance, Resource Development,
Initial Access.

#### 5.1.1 Banner and version fingerprinting

**Mechanism.** An attacker opens a TCP connection and reads the
SSH protocol version exchange banner (RFC 4253 §4.2). Detailed
version strings let the attacker target known-vulnerable releases.

**Assets at risk.** Session plaintext (via downstream exploitation),
service availability (via targeted CVE chains).

**Actors.** Opportunistic remote attacker, targeted intruder.

**ATT&CK reference.** `T1190` (Exploit Public-Facing Application)
in its preparation phase.

**Test handle.** Banner emitted to anonymous peer must convey only
what RFC 4253 §4.2 requires: protocol version, comma-separated
software-version string. The software-version string must not
include a build-system minor-release identifier or operator-
provided metadata in the default configuration.

#### 5.1.2 Pre-authentication parser exploitation

**Mechanism.** An attacker sends malformed or boundary-stretching
binary packets — oversized lengths, recursive structures, malformed
multiple-precision integers, malformed name-lists — aimed at
triggering memory unsafety, integer overflow, or panic-induced
denial of service in the parser.

**Assets at risk.** Process-level confidentiality and integrity
(memory disclosure or arbitrary code execution); service
availability (panic loop).

**Actors.** Targeted intruder, nation-state.

**ATT&CK reference.** `T1190` (Exploit Public-Facing Application).

**Test handle.** Pre-authentication parsing must be exercised by a
fuzzer (`cargo-fuzz`, OSS-Fuzz) with corpora derived from the
RFC 4253 binary packet grammar. No path that observes attacker-
chosen length fields may allocate without an explicit bound. No
first-party `unsafe` Rust is permitted in the pre-authentication
path — workspace-enforced by ADR-0018's `unsafe_code = "forbid"`,
which is what an auditor should test against. Dependencies on that
path may contain internal `unsafe`; they are admitted only through
the RFC lane (the RFC-0003 primitive crates, the RFC-0004 runtime).
Any first-party exception requires an RFC. [ADR-0060](/docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md) implements the fuzzer.
Every pre-authentication parser has a cargo-fuzz target in `fuzz/`,
seeded from that grammar and the OpenSSH 10.6p1 client's handshake.
Each target allocates under a 64 MiB cap, so an unbounded allocation is
a finding.

#### 5.1.3 Connection exhaustion and slowloris

**Mechanism.** An attacker holds open many TCP connections without
completing the handshake, exhausting per-process file descriptor
limits or per-connection memory.

**Assets at risk.** Service availability.

**Actors.** Opportunistic remote attacker upward.

**ATT&CK reference.** No specific ATT&CK technique; addressed at
the network layer in defender taxonomies.

**Test handle.** Per-source connection rate limits, total
concurrent half-open connection caps, and handshake-completion
deadlines must be configurable; the defaults must be documented
and the test suite must include a slow-handshake scenario. See §8
on the explicit limits of QuantumSSH's DoS posture.

### 5.2 Key exchange

ATT&CK tactic alignment: Credential Access, Adversary-in-the-Middle.

#### 5.2.1 Passive recording for future cryptanalysis (HNDL)

**Mechanism.** A network-positioned adversary records the full
encrypted SSH transport, stores it, and later applies improved
classical cryptanalysis or a cryptographically relevant quantum
computer (CRQC) to recover the session key from the recorded
asymmetric key-exchange material, then decrypts the session.

**Assets at risk.** Session plaintext (long-term confidentiality),
user-typed authentication material visible inside the session.

**Actors.** Nation-state (Very High) is the canonical realiser;
the *recording* part of the attack is cheap and within reach of
lower tiers.

**ATT&CK reference.** `T1040` (Network Sniffing) covers the
recording side; the cryptanalytic side has no specific ATT&CK
technique because ATT&CK assumes a defender-relevant time horizon.

**Test handle.** The default key exchange must be
`mlkem768x25519-sha256` (per RFC 10042).
Algorithm negotiation must not permit any non-hybrid post-quantum
or non-post-quantum-only exchange in the default profile. Both
halves of the hybrid must contribute to the derived key; failure
of either half must abort the connection, not silently fall back
to the surviving half.

#### 5.2.2 Algorithm downgrade

**Mechanism.** An on-path attacker rewrites the algorithm-
negotiation `SSH_MSG_KEXINIT` to remove the post-quantum exchange
from the offer, forcing both sides to a weaker primitive both
nominally support.

**Assets at risk.** Session plaintext (collapsed to classical
strength against future CRQC).

**Actors.** Network-positioned adversary and upward.

**ATT&CK reference.** `T1557` (Adversary-in-the-Middle), generic
form.

**Test handle.** The negotiation MAC must bind the agreed
algorithm list to the derived session key. A test must verify
that mutating the `KEXINIT` of either party causes the handshake
to abort. Algorithm-name binding alone is insufficient
post-CVE-2023-48795 (Terrapin): a prefix-truncation attack on the
binary packet protocol manipulates sequence numbers across the
NEWKEYS boundary despite a correct KEXINIT MAC. The hardening is
the strict-kex extension (`kex-strict-c-v00@openssh.com` /
`kex-strict-s-v00@openssh.com`), which the server must offer and
require by default in the in-scope profile; test cases must
verify that a peer omitting strict-kex is rejected when the
operator has not opted into legacy-client mode. The server must
refuse offers that do not include the default hybrid PQ method.

#### 5.2.3 Host-key substitution

**Mechanism.** An on-path attacker presents a host key of their
choosing to a connecting client, hoping the client's
known-hosts state is empty or that the user dismisses the
warning.

**Assets at risk.** Session plaintext, user authentication
material exchanged inside the session.

**Actors.** Network-positioned adversary and upward.

**ATT&CK reference.** `T1557`.

**Test handle.** This vector is fundamentally client-side.
QuantumSSH's server-side responsibility is to make
authentication-by-host-key cleanly anchorable: expose the
host-key fingerprint in operationally usable forms so the
operator can publish it. SSHFP records under a DNSSEC-signed
zone are one such form; the publication itself and the DNSSEC
operation are the operator's responsibility, not the server's.
The host key is the composite `ssh-mldsa44-ed25519`
([RFC-0012](rfcs/0012-composite-host-key-cutover.md)); its SHA-256
fingerprint is as compact as an Ed25519 key's, enough for out-of-band
verification. SSHFP
publication of the composite key waits for an SSHFP algorithm
number (RFC-0012 §Drawbacks).

#### 5.2.4 Key-derivation flaw

**Mechanism.** Implementation bugs in the KDF (typo, wrong
context string, missing input, byte-order error) cause derived
session keys to be predictable, reused, or correlated across
sessions.

**Assets at risk.** Session plaintext.

**Actors.** Any actor able to observe the resulting weakness.

**ATT&CK reference.** No specific ATT&CK technique; this is an
implementation-cryptanalysis vector.

**Test handle.** RFC 10042 (August 2026) does not itself publish
hybrid-combiner test vectors; the substitute is layered.
Component-level vectors must be reproduced byte-for-byte: NIST
ACVP-Server vectors for the ML-KEM-768 half
(`gen-val/json-files/ML-KEM-keyGen-FIPS203` and
`ML-KEM-encapDecap-FIPS203`) and RFC 7748 §6.1 vectors for the
X25519 half. Hybrid-combiner output (`K = HASH(K_PQ || K_CL)`)
and the SSH-level exchange hash `H` must be testable against
fixed inputs; a golden vector captured against an OpenSSH 10.x
peer with a fixed-RNG test profile closes that gap
(`crates/quantumssh-core/tests/vectors/mlkem768x25519-sha256-openssh.txt`).
The profile preloads a fixed-seed `getrandom(3)`,
`scripts/fixed-getrandom.c`, into the unchanged release binary,
so no build of the server carries a fixed-RNG path.

### 5.3 Authentication

ATT&CK tactic alignment: Credential Access, Initial Access.

#### 5.3.1 Online credential guessing

**Mechanism.** An attacker attempts authentication repeatedly,
either against a single user or sprayed across many.

**Assets at risk.** Command execution authority (and through it,
the assets the user has on the host).

**Actors.** Opportunistic remote attacker upward.

**ATT&CK reference.** `T1110.001` (Password Guessing),
`T1110.004` (Credential Stuffing); not applicable to public-key
auth in the cryptographic sense, but applicable as a denial
mechanism.

**Test handle.** Password authentication is **not** compiled in
([RFC-0011](rfcs/0011-zero-legacy-floor-reconciliation.md)); there is
no profile that offers it. Public-key authentication does not benefit
the attacker from repetition: either the attacker holds the
private key or they do not. A connection has a budget of 12
authentication requests. Each one that fails spends one, and so does
a probe of a key the server knows; the twelfth ends the connection
with `SSH_DISCONNECT_BY_APPLICATION` (11), reason
`too-many-auth-attempts`. A peer that knows an authorized public key
can make the server verify one bad signature per request. In the
release profile a failed `ssh-mldsa44-ed25519` verification took a
median of 22.1 µs and a failed `ssh-ed25519` one 19.2 µs (p99 28.5 µs
and 26.8 µs; 5,000 runs each on one Apple M4 Pro, 2026-12-20;
[ADR-0100](adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) §3). The composite's Ed25519 half runs only once its
ML-DSA half verifies. Authentication-failure events must be
rate-limited per source. The per-target-user dimension is
deliberately omitted: on a public-key-only server, per-user
counters create a user-enumeration oracle, where the attacker
would learn which usernames exist by observing whether their
counter advances. Failures are recorded in the audit channel
with deduplication metadata.

#### 5.3.2 Stolen private key (off-host compromise)

**Mechanism.** An attacker compromises a user's endpoint and
exfiltrates their SSH private key (`~/.ssh/id_*`), then uses it
to authenticate against the host.

**Assets at risk.** Command execution authority on every host
that trusts the stolen key.

**Actors.** Targeted intruder upward.

**ATT&CK reference.** `T1552.004` (Unsecured Credentials: Private
Keys), `T1078` (Valid Accounts).

**Test handle.** This is *not* defeatable from inside QuantumSSH
once the key is in the attacker's hands: from the server's
viewpoint, the attacker is the legitimate user. QuantumSSH's
contribution is to make compensating controls discoverable —
short-lived certificates (designed in
[RFC-0008](rfcs/0008-ssh-certificate-authentication.md), implemented
per [ADR-0050](adr/0050-accept-openssh-user-certificates.md)), audit-
record fidelity, and configurable per-key restrictions
(`from=`, `command=`, `no-port-forwarding`, equivalents in
QuantumSSH's own syntax; not yet implemented, and until they are,
a key line carrying options is refused at startup per
[ADR-0040](adr/0040-refuse-authorized-keys-options-until-enforced.md))
— but the primary defence lives in the user's endpoint hygiene.

#### 5.3.3 `authorized_keys` injection

**Mechanism.** An attacker who has acquired write access to the
`authorized_keys` source (file or backend) adds a key they
control. From then on, the attacker authenticates as the user
whose `authorized_keys` was tampered with.

**Assets at risk.** Persistence on the host.

**Actors.** Targeted intruder, nation-state.

**ATT&CK reference.** `T1098.004` (Account Manipulation: SSH
Authorized Keys).

**Test handle.** QuantumSSH does not write to the
`authorized_keys` source under any circumstance — it only reads.
The configuration must permit operators to choose backends that
make injection visible (file with audit-logged
opens, signed-key authorities, certificate-based authentication
with revocation). Authentication events must record the *key
fingerprint* that authenticated, not just the username, to
support post-hoc detection of unfamiliar keys.

#### 5.3.4 Authentication-process tampering

**Mechanism.** An attacker who has reached the host file system
modifies QuantumSSH's binary, replaces its configuration, or
modifies its authentication backend (e.g., PAM module if PAM is
ever integrated) to admit themselves.

**Assets at risk.** All assets on the host.

**Actors.** Targeted intruder upward.

**ATT&CK reference.** `T1556` (Modify Authentication Process),
sub-techniques as applicable; `T1554` (Compromise Host Software
Binary).

**Disposition.** This vector is **out of scope** for QuantumSSH-
side defence — by the time it applies, the attacker already has
the privileges the defence would need to act on. The project's
contribution is upstream: signed releases, reproducible Linux release
tarballs (RFC-0022), and ADRs (ADR-0006) that document the signing posture
the operator's verification can rely on.

#### 5.3.5 Password authentication bypass

**Mechanism.** A defect in the path that checks a password, in the
server's comparison, the C library's `crypt()`, PAM or
`/etc/shadow` handling, admits a password that does not match. It
takes a single attempt and no credential.

**Assets at risk.** Command execution authority of the account
admitted.

**Actors.** Opportunistic remote attacker upward, once a procedure
is public.

**ATT&CK reference.** `T1190` (Exploit Public-Facing Application).

**Test handle.** Password authentication is **not** compiled in
([RFC-0011](rfcs/0011-zero-legacy-floor-reconciliation.md)), so
there is no password path to break: the server never calls
`crypt()`, reads `/etc/shadow` or loads PAM, and that holds for
its musl release builds too.

**Procedure exemplar.** CVE-2026-123158 ("sshole"), fixed in
OpenSSH Portable 10.6p2 on 2026-11-05, on Linux systems with musl
libc and PAM disabled, which includes Alpine's default `sshd`. For
an account with no password hash, whose `/etc/shadow` password
field is `*` (the usual state of a key-only account; locked
accounts, whose field is `!`, were not affected), that field is no
usable salt, so `sshd`
hashed the submitted password with the salt of another account's
hash (`pick_salt()` in `openbsd-compat/xcrypt.c`). With a SHA-512
salt, musl's `crypt()` rejects a key longer than 256 bytes and
returns `*`, its error marker, which compared equal to the stored
`*`. `sshd` itself refuses passwords over 1024 bytes, which bounds
the range. It is a logic bug at the seam between `sshd` and libc,
not a memory-safety bug, and `PasswordAuthentication no` avoided
it. References: the OpenSSH 10.6p2 release notes
(<https://www.openssh.org/releasenotes.html>); Alpine's advisory
(<https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/>);
musl `src/crypt/crypt_sha512.c` (`KEY_MAX`); OpenSSH 10.6p1
`auth-passwd.c` (`sys_auth_passwd`, `MAX_PASSWORD_LEN`).

### 5.4 Session and channel layer

ATT&CK tactic alignment: Execution, Persistence, Lateral Movement,
Collection, Command and Control.

#### 5.4.1 Session hijacking via ssh-agent forwarding

**Mechanism.** A user enables agent forwarding when connecting to
a host. A malicious user (or compromised root) on that host
connects to the user's forwarded `SSH_AUTH_SOCK` and uses it to
authenticate to third hosts.

**Assets at risk.** Command execution authority on every host the
user's key opens.

**Actors.** Authenticated peer (Moderate) upward.

**ATT&CK reference.** `T1563.001` (SSH Hijacking via agent
socket), `T1550` (Use Alternate Authentication Material).

**Test handle.** Agent forwarding is **off by default** and
behind an explicit feature flag. When enabled, sessions must be
loggable as having opted in; per-key configuration must allow
operators to forbid agent forwarding for keys that should never
have it.

#### 5.4.2 Command injection across forwarding

**Mechanism.** Port forwarding (local or remote) carries TCP
streams that the client picked. An authenticated user with
forwarding enabled can reach internal services from the server's
network perspective; an adversary who has compromised an
authenticated account inherits the same reach.

**Assets at risk.** Network confidentiality of services adjacent
to the host.

**Actors.** Authenticated peer upward.

**ATT&CK reference.** `T1572` (Protocol Tunneling), `T1090`
(Proxy).

**Test handle.** Port forwarding (local, remote, dynamic) is
**off by default** and behind explicit feature flags. Per-user
and per-key restrictions must be supported. Allowed-destination
lists must be expressible without an external policy engine.

#### 5.4.3 PTY misuse and terminal-escape injection

**Mechanism.** A user with a PTY can write bytes whose terminal-
escape semantics affect the operator-side terminal of any tool
that consumes the audit log naively (e.g., a `cat` of a log file
that included raw session output).

**Assets at risk.** Operator-side trust in the audit channel.

**Actors.** Authenticated peer upward.

**ATT&CK reference.** No specific ATT&CK technique; addressed in
defender taxonomies as log-injection.

**Test handle.** Session content is **not** recorded in the
audit channel by QuantumSSH; only event metadata is recorded. If
session recording is ever added as an opt-in (post-Phase 2 RFC),
escape-sequence-safe encoding is a precondition for the RFC's
acceptance.

#### 5.4.4 Exfiltration over the SSH channel

**Mechanism.** An authenticated attacker uses the SSH session
itself — through interactive output, SFTP, or forwarded streams —
to exfiltrate data they have legitimate read access to.

**Assets at risk.** None that QuantumSSH was protecting; the user
already had legitimate read access by hypothesis.

**Actors.** Authenticated peer upward.

**ATT&CK reference.** `T1041` (Exfil over C2 channel), `T1071`
(Application Layer Protocol), `T1573` (Encrypted Channel).

**Disposition.** This is **out of scope** for QuantumSSH-side
defence; access control to data the user can read is the host's
job. The QuantumSSH contribution is logging fidelity — a session
recorded as having opened an SFTP subsystem, transferred N
bytes, and closed it, even if the *content* of the transfer is
not recorded. That record is `exec.finished` with
`request_type = "subsystem"` and its `bytes_received` and
`bytes_sent` fields ([ADR-0042](adr/0042-exec-finished-channel-byte-counts.md)).

#### 5.4.5 SFTP request handling

**Mechanism.** An authenticated peer sends crafted SFTP packets to the
server's SFTP helper. It chooses lengths, counts and handles to exhaust
memory or file descriptors or to reach a parser or handler defect, or
paths (`..`, symlinks, `~`) to reach files outside the directory the
operator expected.

**Assets at risk.** Service availability (§2.8), the integrity of the
SFTP helper process, and the files that the session's account can reach:
the service account's in service-account mode (§8.12), the listed
account's in account mode.

**Actors.** Authenticated peer upward.

**ATT&CK reference.** `T1210` (Exploitation of Remote Services) for a
parser or handler defect. Path tricks map to no technique, because
neither mode confines the helper beyond its account's own permissions,
so there is no confinement to escape.

**Test handle.**

- The helper is first-party Rust with no `unsafe`. It runs in its own
  single-threaded process, outside the server process that holds the
  host key ([RFC-0013](/docs/rfcs/0013-sftp-subsystem.md)).
- Every attacker-controlled length is bounded (a packet ≤ 256 KiB, the
  read clamp, the handle cap), and malformed input ends the session.
  The framing and field parsers are pure functions, fuzzed by
  [ADR-0060](/docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)'s `sftp` target. The request handlers act on the filesystem
  and pass paths to the OS unconfined. A scratch directory does not
  confine absolute paths, `..` or symlinks, so the `sftp_handlers`
  target fuzzes them, through the helper's own `serve`, only inside a
  disposable container of the gate image that leaves nothing of the
  host writable
  ([ADR-0076](/docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md),
  [#270](https://github.com/gonzafg2/quantumssh/issues/270)).
- The helper runs as the service account in service-account mode. In
  account mode it runs as the listed account, after ADR-0065's
  identity change. In both modes nothing confines it beyond that
  account, by design (§2.5, §8.8;
  [ADR-0077](/docs/adr/0077-the-sftp-helper-is-confined-by-its-account-alone.md)):
  any path the account can reach is reachable, which is the access
  a `shell` session already has. An account whose shell is
  `nologin` cannot open a shell, but its SFTP sessions still reach
  every path the account can. QuantumSSH has no counterpart to
  OpenSSH's `ChrootDirectory`.

### 5.5 Server lifecycle and operations

ATT&CK tactic alignment: Persistence, Defense Evasion.

#### 5.5.1 Audit-log tampering on the host

**Mechanism.** An attacker who has reached the host's audit sink
(file, journald, log shipper) edits records to remove their
intrusion.

**Assets at risk.** Audit record integrity.

**Actors.** Targeted intruder upward.

**ATT&CK reference.** `T1685.004` (Disable or Modify Linux Audit
System Log), `T1685.006` (Clear Linux or Mac System Logs). These
identifiers reflect the v19 (April 2026) reorganisation of
ATT&CK's defence-evasion mappings; older mappings (`T1070.002`,
`T1562.006`) are now consolidated under `T1685`.

**Test handle.** QuantumSSH must support emitting structured
records (JSON) suitable for one-way shipment to an external sink
the attacker cannot reach from inside the server's process or
host. Format stability of the log schema is part of the public
interface from Phase 2 onward, so log-shipping configurations do
not silently break.

#### 5.5.2 Supply-chain compromise of dependencies and maintainership

Supply-chain attacks against an SSH implementation come in two
categorically distinct sub-cases, with overlapping mitigations but
different actor mappings.

**5.5.2.a Upstream dependency compromise.** A dependency in
QuantumSSH's build pipeline is backdoored upstream — by registry
attack, by compromise of a dependency maintainer's account, or by
social-engineering as in the 2024 `xz-utils` operation
(CVE-2024-3094), which targeted OpenSSH's authentication path through
a compression dependency.

**Assets at risk.** Every asset, because the attacker now runs inside
the server process.

**Actors.** Nation-state (Very High) is the realistic actor at the
coordinated-supply-chain scale; lower tiers realise registry-attack
variants.

**ATT&CK reference.** `T1195.002` (Supply Chain Compromise: Compromise
Software Supply Chain). The 2024 `xz-utils` incident is not at present
documented as a procedure example under `T1195.002`; the primary public
references are Red Hat RHSB-2024-001 and the NIST NVD entry for
CVE-2024-3094.

**Test handle.** Dependency discipline is recorded in `deny.toml`; the
`cargo deny` invocation runs in CI. From `0.2.0` on, each release also
publishes an attested CycloneDX SBOM of the binary's dependency graph,
with the rest of the release controls in §6.4's "Release provenance"
(RFC-0017). The Linux tarballs are reproducible (§6.4, RFC-0022). That
detects a release build that differs from the tagged source. It does
not detect a compromised crate that `Cargo.lock` pins, which every
rebuild reproduces.

---

**5.5.2.b Project maintainer compromise.** A current QuantumSSH
maintainer's credentials, signing key, or development environment is
compromised, or merge rights are acquired legitimately by a malicious
newcomer (co-maintainer addition or full handoff). The attacker
publishes malicious code under the project's name through paths the
repository's controls treat as legitimate.

**Assets at risk.** Every asset, because the attacker controls what
enters `main` and what binaries ship under the project's name.

**Actors.** §3.2.6 (Project maintainer compromise). Also reachable,
at lower fidelity, by a nation-state operating §3.2.5's
supply-chain and standards-influence capabilities.

**ATT&CK reference.** `T1195.002` as the umbrella technique; `T1566`,
`T1552.004`, `T1539` for credential-compromise sub-cases. ATT&CK does
not cleanly cover the infiltration sub-cases; see §3.2.6.

**Test handle.** The §6.4 controls (signed commits, branch protection,
release provenance, and reproducible builds of the Linux tarballs) collectively
bound but do not eliminate this risk; see §7 for the residual.

#### 5.5.3 Host private key compromise

**Mechanism.** The host's private key is read off disk by an
attacker who has reached the host file system, or extracted from
process memory by an attacker who has reached the running
process.

**Assets at risk.** Host authenticity for every client that has
ever cached this key.

**Actors.** Targeted intruder upward.

**ATT&CK reference.** No specific ATT&CK technique; addressed as
a credential-access pattern with host-key semantics.

**Test handle.** Forward secrecy in the key-exchange layer
ensures that compromise of the host private key does **not**
expose past session plaintexts. This guarantee depends on the
ephemeral KEM material having been destroyed after the session
(see §2.4) and on the host key not being used in the key
exchange in a way that leaks the ephemeral. Operators must have
a documented rotation procedure (Phase 2). The server must
refuse to start if host-key file permissions are world-readable
in the default configuration.

#### 5.5.4 Operator-account compromise

**Mechanism.** The operator's account on the host (the account
under which QuantumSSH runs or whose authority configures it) is
compromised. The attacker rewrites configuration, replaces host
keys, modifies `authorized_keys`, edits logs, or starts a
replacement binary.

**Assets at risk.** All host assets.

**Actors.** Targeted intruder upward.

**ATT&CK reference.** `T1078` (Valid Accounts).

**Disposition.** **Out of scope.** The operator is, by the
project's posture, not the adversary. Operators concerned about
self-defence against operator-account compromise must look to
host-level controls (privileged-access workstations, MFA on
operator login, immutable infrastructure, log shipping to
external systems) — none of which QuantumSSH attempts to
replace.

---

## 6. Mitigations

This section summarises, by category, the design choices that respond
to the attack vectors above. Each item cross-references the
authoritative record — the ADR or the (future) RFC — rather than
repeating it.

### 6.1 Cryptographic posture

- **Hybrid post-quantum key exchange by default.**
  `mlkem768x25519-sha256` from RFC 10042 is the only key exchange
  offered in the default profile. Failure of either half
  aborts the handshake; there is no silent fallback.
  Defends §5.2.1, §5.2.2.
- **Composite post-quantum host keys.** `ssh-mldsa44-ed25519`
  (`draft-ietf-sshm-composite-sigs`) is the only host-key algorithm
  offered ([ADR-0047](adr/0047-host-key-algorithm-ssh-mldsa44-ed25519.md)).
  Every host signature pairs ML-DSA-44 with Ed25519 and is valid only
  when both halves verify, so a defect confined to the ML-DSA half
  degrades host authentication to Ed25519 alone, not below it.
  Fingerprints stay compact. Defends §5.2.3.
- **Composite post-quantum user keys, next to `ssh-ed25519` for a
  window.** A user key may be `ssh-mldsa44-ed25519`, bare or in an
  `ssh-mldsa44-ed25519-cert` certificate ([ADR-0100](adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md)). Its
  signatures pair ML-DSA-44 with Ed25519 and are valid only when both
  halves verify, as the host key's are. `ssh-ed25519` keys and
  certificates stay accepted for a window that a later release closes
  ([ADR-0104](adr/0104-the-user-key-window-opens-after-0.5.0.md) §2); `[auth] refuse_ed25519_user_keys` closes it for
  one server before that ([ADR-0102](adr/0102-the-auth-refuse-ed25519-user-keys-switch.md)). A component key belongs to
  one loaded key in one role: two keys that share one, or one key in two
  roles, stop the server at startup ([ADR-0101](adr/0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md)). Defends §5.3.2
  against a CRQC, for the users who move to the composite.
- **`ssh-ed25519` user keys are classical, by deliberate
  sequencing.** The user-authentication algorithm
  [ADR-0021](adr/0021-phase-1-negotiation-profile.md) fixed
  (`ssh-ed25519` only), which stays accepted for the window above,
  relies on elliptic-curve signatures that a
  cryptographically relevant quantum computer (CRQC) would break.
  Host authentication was in the same position until the RFC-0012
  cut-over, and the reasoning below is why it could move second.
  Unlike key exchange, signatures carry no retroactive exposure: a
  future CRQC cannot forge an authentication that already happened.
  A passive recorder does capture the host *public* key — every SSH
  key-exchange method sends it in its reply before session encryption
  exists, a structural property the hybrid KEX preserves — and a CRQC
  could later derive the private half; but that buys only future
  impersonation, voided by migrating to a post-quantum algorithm
  before day zero (same-algorithm key rotation does not close this;
  see §7), whereas recorded traffic stays broken once captured. The
  threat to authentication therefore begins only on the day such a
  machine exists, and only against key material that outlives it
  (see §7). The post-quantum migration is therefore sequenced:
  confidentiality first (done — the hybrid KEX above), signatures
  when an interoperable standard exists. As of June 2026 OpenSSH
  ships no post-quantum signature algorithm and the IETF drafts are
  still competing (pure ML-DSA vs composite Ed25519+ML-DSA; see §9
  references); adopting one prematurely would break interoperability
  with every deployed client for no present-day security gain. Both
  of RFC-0006's adoption gates fired in 2026: the SSHM working group
  adopted `draft-ietf-sshm-composite-sigs` on 2026-08-22, and
  OpenSSH 10.6 shipped `ssh-mldsa44-ed25519` on 2026-10-06.
  [RFC-0012](rfcs/0012-composite-host-key-cutover.md) made that
  composite the only host-key algorithm before `0.1.0`. The residual
  exposure and the migration trigger are
  recorded in §7; the migration path is defined in
  [RFC-0006](rfcs/0006-post-quantum-host-key-signatures.md) (the
  composite target, drafted as `ssh-mldsa44-ed25519@openssh.com`
  and adopted as `ssh-mldsa44-ed25519`) and RFC-0012, tracked under
  issue #109. [RFC-0025](rfcs/0025-post-quantum-user-keys.md) extends the composite to user keys
  (above).
- **Forward secrecy.** Ephemeral KEM secrets are not persisted and
  are zeroised after derivation. Defends §5.5.3.
- **Negotiation MAC binding.** The agreed algorithm list is bound
  into the derived session key (RFC 4253 §7), preventing
  silent downgrade. Defends §5.2.2.
- **Strict KEX (Terrapin defence).**
  `kex-strict-{c,s}-v00@openssh.com` is advertised and required
  by default; peers that fail to negotiate strict-kex are
  rejected in the default profile. Sequence numbers are reset on
  the strict-kex boundary, closing the CVE-2023-48795
  prefix-truncation vector that algorithm-name binding alone does
  not address. Defends §5.2.2.
- **No legacy primitives.** No SSH-1, no RSA, no DSA, no ECDSA over
  NIST curves, no CBC modes, no `diffie-hellman-group1-sha1`, no
  `diffie-hellman-group14-sha1`, no `ssh-rsa` (SHA-1-signed RSA
  host keys), no password authentication, no compression — none
  of it compiled in (the permanent floor,
  [RFC-0011](rfcs/0011-zero-legacy-floor-reconciliation.md)).
  The key-exchange items align with RFC 9142's MUST-NOT and
  SHOULD-NOT lists for new deployments; the signature,
  password-authentication and compression items are on the
  project's floor independently of RFC 9142, which governs KEX
  methods only.

### 6.2 Implementation posture

- **Memory safety as a primary defence.** Rust with the borrow
  checker, no first-party `unsafe` in the pre-authentication code
  path in the default profile (ADR-0018; dependency-internal
  `unsafe` is admitted through the RFC lane — RFC-0003, RFC-0004).
  Defends §5.1.2.
- **Smallest plausible attack surface.** The MVP target is pubkey
  auth (Phase 1), command execution (Phase 1), PTY and SFTP
  (Phase 2). Everything else is opt-in behind a feature flag.
  Defends §5.4 generally.
- **Continuous fuzzing ([ADR-0060](/docs/adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)).** cargo-fuzz runs on the pinned
  stable toolchain, with no sanitizer, over a target for every
  pre-authentication parser, SFTP framing and field parsing, terminal
  modes, the channel layer's inbound messages and window arithmetic,
  and the records the account-mode launcher reads (ADR-0063 §6). The
  SFTP request handlers are fuzzed only in a confined container of the
  gate image
  ([ADR-0076](/docs/adr/0076-fuzz-the-sftp-request-handlers-in-a-confined-container.md)).
  - Every PR builds every target and replays its seeds and
    regressions, and `main` is fuzzed every day.
  - A finding is encrypted to the security key before it leaves the
    runner.
  - Without AddressSanitizer, a memory-safety bug in a dependency's
    `unsafe` code shows only if it crashes.
  - OSS-Fuzz integration stays on the roadmap, deferred until the
    project meets its bar.

  Defends §5.1.2.
- **Audit log shape stable from Phase 2.** Structured records via
  `tracing`, written as JSON at schema version 1
  ([RFC-0014](/docs/rfcs/0014-audit-log-schema-v1.md)): every record
  carries `schema_version`, and every catalogue event is on the audit
  tier, which `RUST_LOG` cannot reach. Defends §5.5.1.

### 6.3 Authentication posture

- **Public-key only — no other method is compiled in.** Defends §5.3.1.
- **Authentication-event records include key fingerprint.** Defends
  §5.3.3 post-hoc detection. A certificate authentication adds its
  key ID, serial, CA fingerprint and principal
  ([ADR-0051](adr/0051-certificate-audit-fields.md)). `auth.succeeded`
  also names the user key's algorithm, the certified key's for a
  certificate ([ADR-0103](adr/0103-user-key-algorithm-on-auth-succeeded.md)), so an operator can see who still logs
  in with `ssh-ed25519`.
- **No cryptographic work on a request's own key.** A request's
  algorithm name must match its key blob's type, and its signature's
  name the key's algorithm, or the connection ends. Each field has a
  length bound per algorithm, exact for the composite, checked before
  any cryptographic work. A bare key is looked up among the keys loaded at startup and
  never decoded from the request; a certified composite key is decoded
  only after the CA signature verifies, because decoding an ML-DSA
  public key is cryptographic work on peer bytes ([ADR-0100](adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) §1,
  §2, §4).
- **User certificates from operator-listed CAs.** OpenSSH user
  certificates for `ssh-mldsa44-ed25519` and Ed25519 keys, from the
  CAs in `[auth] trusted_user_ca_keys`
  ([ADR-0050](adr/0050-accept-openssh-user-certificates.md)). Short
  lifetimes narrow §5.3.2's window, because expiry is the only
  revocation. The certificate parser runs before authentication on
  bounded input, and a certificate that carries any critical option is
  refused until that option is enforced.
  In service-account mode the CA file is the access boundary: every
  certificate a trusted CA issued gets in, whatever its principal. In
  account mode a certificate logs in only to the listed account that its
  principals name, so the operator's list bounds what a trusted CA can
  reach (RFC-0019 §5).
- **Account binding (account mode).** RFC-0019 §2, §3, §5 and §8.
  Defends §5.3.1 and §5.3.3.
  - **The user name is fixed at the first request.** The first
    `SSH_MSG_USERAUTH_REQUEST` fixes it, and a later request with
    another name ends the connection.
  - **The name selects one operator-listed account.** A key
    authorizes only the accounts whose key files list it, and a
    certificate only the account its principals name.
  - **An unlisted name fails as a wrong key does,** in its reply and
    in its timing, so the list is not an enumeration oracle. A key
    that some account lists is refused a few nanoseconds later than a
    key in no file, whatever the name, as the server finds it in its
    index of every account's keys. That can tell whether a public key
    is installed for some account, not whether a name is listed.
  - **Every file that grants access to an account** is owned by root,
    with root-owned ancestors and no symlink. The server never reads
    a user's home.
- **No `authorized_keys` writes from the server.** Defends §5.3.3
  in-band.
- **Per-key restrictions (planned).** `from=`, `command=`, forwarding
  restrictions expressible in configuration. Defends §5.4.1, §5.4.2
  selectively once implemented. Until then, an `authorized_keys` line
  that carries options is refused at startup instead of loading
  unrestricted
  ([ADR-0040](adr/0040-refuse-authorized-keys-options-until-enforced.md)).

### 6.4 Operational posture (project-side)

- **Signed commits on `main`** (ADR-0006, enforced via branch
  protection per ADR-0008). GitHub marks a commit *Verified* when its
  SSH signature validates against any key registered to the signer's
  GitHub account; branch protection blocks a merge if any commit in the
  PR is not so marked. Defends §5.5.2.b against commits that carry no
  verifiable signature. Does **not** pin to a specific key fingerprint
  (any key registered on the signer's account passes); does not defend
  against theft of the maintainer's signing key or against a
  co-maintainer's own registered key. Downstream consumers who want
  fingerprint-level pinning can build a local `allowed_signers` file
  from the keys currently registered on the project's GitHub account
  (see `docs/operations.md` §"Signed-commit verification") — this is a
  consumer-side policy, not a control the project enforces centrally.
- **Branch protection on `main`** (ADR-0008). Defends §3.2.6 against
  direct push and force-push. With zero required reviews during
  single-maintainer phases, it does not add a four-eyes constraint;
  that defence activates when `GOVERNANCE.md`'s transition criteria are
  met.
- **Dependency discipline** (`deny.toml`, `cargo-deny` in CI). Defends
  §5.5.2.a against introduction of dependencies with non-allowlisted
  licences, from unapproved registries, with wildcard version
  requirements, or with active RustSec advisories. Does **not** defend
  §5.5.2.b: `deny.toml` is enforced *by* the maintainer, so a
  compromised maintainer can edit it.
- **Release provenance** (RFC-0017; ADR-0053, ADR-0054, ADR-0057).
  From `0.2.0` on, a tag-triggered workflow builds each release, gates
  it on the published bytes and attests every tarball and the SBOM; the
  maintainer signs a recomputed `SHA256SUMS`; releases are immutable.
  *Defends against:*
  - substitution of a release asset after publication (immutable
    releases);
  - an asset built outside the project's workflow. A provenance
    attestation binds each tarball and the SBOM to the workflow file,
    the commit and the tag that produced it;
  - a release tag pushed with a stolen write credential to an
    unreviewed commit. The tag rulesets narrow who can create one and
    forbid moving or deleting it. Before signing `SHA256SUMS`, the
    maintainer checks the tag's PGP signature and that the attested
    commit is on `main`;
  - an asset swapped between CI and publication. The maintainer signs
    `SHA256SUMS` only after checking the attestations and recomputing
    the checksums from the verified files and from the digests the
    gates tested. The gates run with read-only permissions, only on
    bytes whose origin was checked.

  *Does **not** defend against:*
  - a compromise of the release workflow itself or of GitHub Actions.
    For the Linux tarballs, "Reproducible builds" below detects it;
  - a compromise of `gate-image.yml`, which publishes and attests the
    image every interop and systemd gate runs in (ADR-0059): an image it
    attested would pass `tests/gate-image/verify.sh`;
  - a maintainer who tags malicious source;
  - a compromise of the project PGP key. ADR-0057 covers revocation,
    rotation (ADR-0005) and what they mean for releases already signed;
  - a user who checks only the attestation and not `SHA256SUMS.asc`.
    That user gets no check of the maintainer's signature;
  - a compromise of the tap repository or its formula. `brew install`
    trusts the formula's `sha256`, not the PGP signature. The tap's
    branch protection and its CI check (ADR-0056) narrow this, and a
    user who wants the full chain verifies the tarball as on Linux.

  It is not a substitute for reproducible builds, below, which let a
  third party rebuild a Linux tarball and compare it. The attestations give
  SLSA Build Level 2 (ADR-0053 §5).
- **Reproducible builds** (RFC-0022; ADR-0078 to ADR-0081). Since
  [#333](https://github.com/gonzafg2/quantumssh/pull/333), the two Linux tarballs of a release
  are reproducible bit for bit from the signed tag.
  - `scripts/release/build.sh` builds them: on GitHub's runners for
    the release, and in a container for a rebuild. It remaps every
    build path and links with the toolchain's `rust-lld`.
  - Before signing `SHA256SUMS`, the maintainer rebuilds both on
    their own machine and requires the same bytes (ADR-0080).
  - Anyone can run the same rebuild with `scripts/rebuild-release.sh`.
  - Every pull request compares a runner build with a container
    rebuild (ADR-0081).

  *Defends against:*
  - a compromised release workflow or GitHub Actions run that ships
    Linux tarballs other than the ones the tagged source builds to.
    The maintainer's rebuild detects it before signing, and any third
    party can detect it after.

  *Does **not** defend against:*
  - a maintainer who tags malicious source. It rebuilds to the same
    bytes;
  - a compromise of the inputs every build shares: the toolchain as
    rustup distributes it, and the crates `Cargo.lock` pins. Every
    rebuild reproduces the same compromise;
  - a compromise of the release workflow together with the rebuild
    image. The default image, `buildpack-deps`, is a Docker Official
    Image. It is not built by this repository's workflows, so a
    compromise of those workflows or of this repository's tokens does
    not reach it. Docker builds its `amd64` variant on machines that
    include GitHub Actions (ADR-0079), so a compromise of GitHub's
    platform as a whole is not ruled out for that variant. A
    rebuilder can name another image;
  - a compromise of the maintainer's machine. It runs the one rebuild
    that gates the signature, and the signing key lives there
    (§3.2.6);
  - the macOS tarball, which is not reproducible. It keeps the
    release provenance above.

### 6.5 Documentation as defence

A protocol implementation that no operator understands cannot be
operated safely. QuantumSSH treats the threat model, the ADR catalog,
the operations runbook ([`docs/operations.md`](operations.md)), and the
infrastructure overview ([`docs/infrastructure.md`](infrastructure.md))
as load-bearing artifacts, not afterthoughts. The verification recipes
in `operations.md` exist so that an operator can confirm the security
claims against the running system, not against this document.

---

## 7. Residual risk

Even with the mitigations above, QuantumSSH leaves residual risk that
operators must account for. The principal items, by category, are:

- **Compromise of the user's endpoint or private key** (§5.3.2)
  remains the dominant lateral-movement risk and is not addressable
  server-side; certificate-based authentication with short-lived
  certificates (ADR-0050) narrows the window but does not close it.
- **Compromise of the host or operator account** (§5.5.4, §8.1)
  defeats QuantumSSH by hypothesis; host-level controls are the
  operator's responsibility.
- **Compromise of the network server in account mode** (§4.2).
  - **What it yields:** a remote code-execution bug in the process
    that reads the network yields a session as every listed account,
    and whatever those accounts can reach, including root through
    `sudo` or a group such as `docker`.
  - **What it does not yield:** UID 0 directly, or an unlisted
    account.
  - **What it can falsify:** the audit records of the sessions it
    starts. No second process writes an independent record (§4.2).
  - **The bound** is the operator's list. OpenSSH's monitor verifies
    authentication itself and bounds the same compromise more tightly
    (RFC-0020, Alternative 3).
  - **In service-account mode,** the same compromise yields the
    service account, which every session already runs as.
- **Session keyrings under a filter that denies the join but not every
  keyring call** (ADR-0074 §2, ADR-0094 §2).
  - **What is in place.** Each account-mode session joins a session
    keyring of its own after the identity change, and the network
    server joins one before it serves. A key that one session links
    into its `@s` is out of reach of the other sessions and of the
    network server, and the server does not possess the launcher's
    keyring.
  - **What is left.** Where the join is denied, the helper probes its
    session keyring's ID. It lets the session go on only when the probe
    is denied too, as when `keyctl` is blocked as a whole; otherwise the
    session fails. The network server applies the same rule, and where
    it fails, account mode does not start. A filter may still deny both
    calls but allow another keyring call: another `keyctl` operation,
    `add_key` or `request_key`. The session and the network server then
    keep the keyring the unit's processes share, and a key a session
    adds there is within reach of the others. Docker's default profile
    denies all three system calls.
  - **The advice.** Under such a filter, keep no secret in the session
    keyring of an account-mode session.
- **SFTP-only accounts are not jailed** (§5.4.5, ADR-0077). In
  account mode, an account whose shell is `nologin` cannot open a
  shell, but its SFTP sessions reach every path the account can
  read or write. The bound is the account's own permissions:
  file modes, groups and ACLs on what it should not reach.
- **Cryptographic primitives might be broken** (ML-KEM, X25519,
  Ed25519, AES-GCM, ChaCha20-Poly1305, SHA-2 family). The hybrid
  posture means *both* asymmetric primitives must fall for the
  asymmetric handshake to fail, against an adversary without a CRQC
  (the next entry covers one with it); the symmetric primitives are
  conservative and well-studied. The project commits to following
  NIST and IETF guidance on primitive deprecation and to surfacing
  upgrades as RFCs.
- **Quantum resistance rests on one family, module lattices.**
  Against an adversary with a CRQC the classical halves add nothing.
  The key exchange then stands on ML-KEM-768 and host authentication
  on ML-DSA-44. Both are built on module lattices over the ring
  Z[x]/(x^256 + 1). ML-KEM-768 is the middle of its standard's three
  parameter sets, at NIST category 3, and ML-DSA-44 the lowest of
  three, at category 2 (§8.7 states the gap to CNSA 2.0 for the key
  exchange). The profile has no second post-quantum family. For that
  adversary, or for one who breaks the classical halves by other
  means, a practical attack on module lattices at those sizes is a
  failure the hybrid posture does not cover. For the key exchange it
  would be retroactive: it reaches every session recorded until the
  key exchange is replaced. §8.10 holds a dated reading of the
  published results and restates the events the project watches.
- **Classical signatures against a future CRQC** (§6.1). If a
  cryptographically relevant quantum computer arrives before the
  project migrates to post-quantum signatures, the exposure splits
  into two steps. *Derivation* needs only passive material: the host
  public key travels in cleartext in every handshake, and user
  public keys are often genuinely public (e.g. on code forges), so a
  passive recorder plus a CRQC yields the private halves offline.
  *Exploitation* requires an active position: a real-time
  man-in-the-middle on new sessions using the derived host key, or
  authenticating as the user. Even then, passive adversaries cannot
  touch session confidentiality (recorded traffic stays protected by
  the hybrid KEX) or past authentications (no retroactive forgery) —
  and the derived keys are only valuable while they remain in
  service: migration before day zero voids the harvest.
  The exposure is bounded by a single fact: closing the gap requires
  only that the software speak the new signature algorithm before
  day zero — and because SSH key deployment has no certificate
  hierarchy to re-roll, unlike long-lived PKI roots, adoption can
  proceed as soon as the software does.
  (Rotating within a classically broken algorithm bounds nothing: a
  replacement Ed25519 key is exactly as derivable as the one it
  replaces.) The migration trigger is RFC-0006's two adoption gates:
  SSHM working-group adoption of the draft, and a stock release of
  the reference client shipping it (the drafts that competed before
  adoption are listed in §9); the migration path is defined in
  [RFC-0006](rfcs/0006-post-quantum-host-key-signatures.md). Both
  gates fired by October 2026 (§6.1):
  [RFC-0012](rfcs/0012-composite-host-key-cutover.md) cut host
  authentication over to `ssh-mldsa44-ed25519` before `0.1.0`, which
  closes the host-key half of the exposure described here, provided
  clients remove the old Ed25519 key from `known_hosts`. The user-key
  half persists for every `ssh-ed25519` user key. Composite user keys
  are implemented on `main` and not released yet
  ([RFC-0025](rfcs/0025-post-quantum-user-keys.md), ADR-0100 to ADR-0104): the server accepts
  `ssh-mldsa44-ed25519` user keys beside `ssh-ed25519` for a window,
  then alone. Until an `ssh-ed25519` key is gone from every file that
  lists it, or `[auth] refuse_ed25519_user_keys` is set, a CRQC can
  forge a login with it, whatever composite key the same user also
  holds. A composite user key cannot live on a security key or a
  PKCS#11 token: OpenSSH 10.6 has neither for it.
- **Implementation flaws not caught by review, tests, or fuzzing.**
  The Phase-3 security audit is the principal compensating control;
  the project's posture is that bugs will exist and the goal is to
  find them before adversaries do.
- **Primitive crates without an audit of the pinned versions.** The
  Phase-3 audit is scoped to how QuantumSSH calls its primitive
  crates, not to the crates
  ([RFC-0023](rfcs/0023-the-phase-3-security-audit.md),
  [`docs/audits/scope.md`](audits/scope.md)). `ml-kem` and `ml-dsa`,
  the post-quantum halves, have never had an independent audit
  ([ADR-0019](adr/0019-phase-1-ml-kem-crate-rustcrypto.md),
  [ADR-0035](adr/0035-ml-dsa-crate-rustcrypto.md)), nor have the
  constant-time helpers under them. With composite user keys, `ml-dsa`
  verifies peer signatures before authentication on every server, not
  only where `trusted_user_ca_keys` is set ([ADR-0100](adr/0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md)). The audits the AES-GCM, ChaCha20
  and Poly1305 crates and `curve25519-dalek` report predate the
  versions pinned here, and the project knows of none for the other
  primitive crates ([`README.md`, "What vouches for the primitives"](../README.md#what-vouches-for-the-primitives)).
  The first-party code built on them is in the Phase-3 scope, and no
  crate audit covers it: the `chacha20-poly1305@openssh.com`
  construction, the hybrid key exchange's combiner and the composite
  signature's encoding.
  For the post-quantum halves, what stands in is conformance to NIST
  ACVP vectors and the hybrid posture, in one case only: a
  cryptographic weakness confined to the ML-KEM half leaves X25519,
  and one confined to the ML-DSA half leaves Ed25519 (§6.1), against
  an adversary without a CRQC. The hybrid posture does not contain a
  memory-safety bug in a dependency's `unsafe` code (§6.2), a fault
  in what both halves share, or a fault in the session ciphers,
  which have no second half. Against an adversary with a CRQC, the
  post-quantum half stands alone, and a defect there is not covered.
- **Traffic analysis** (packet timing, packet sizes, keystroke
  cadence). Padding and timing defences are an active research area;
  QuantumSSH inherits whatever the underlying transport library
  offers and does not at this stage promise resistance to a
  sophisticated traffic-analysis adversary.

- **Single-maintainer window for §3.2.6** (§5.5.2.b). Until
  `GOVERNANCE.md`'s transition criteria are met (three regular
  contributors over six months plus a `0.1.0` release) and
  `required_approving_review_count` rises from 0 to 1, a maintainer
  whose credentials, signing key, and development endpoint are
  simultaneously compromised retains the ability to publish under the
  project's name through the normal PR flow. The compensating controls
  are release provenance (§6.4), reproducible builds of the Linux tarballs
  (§6.4), and downstream
  signed-commit verification against a locally built `allowed_signers`
  file (see `docs/operations.md` §"Signed-commit verification").
  The bound is not zero.

The intent of listing residual risk explicitly is the same intent
behind §8: an operator who deploys QuantumSSH should know what they
are still on the hook for.

---

## 8. Out of scope

The threats below are explicitly **not** what QuantumSSH attempts to
defend against. Each is listed with a short rationale, so that an
operator can recognise the gap and choose a complementary control.
Being explicit here is as important as being explicit about goals:
silence implies a coverage that does not exist.

### 8.1 Compromise of the host kernel or operator account

If the OS kernel is malicious, or if the operator's privileged
account is in adversary hands, QuantumSSH is downstream of the
compromise. The host owns the file system the host key lives on,
the process memory the session key lives in, and the system calls
the server uses. Defending an SSH server against its own host is
not a tractable goal and not one this project pursues.

### 8.2 Compromise of the user's client endpoint or private key

When the attacker holds the user's private key, the server cannot
distinguish them from the user. Compensating controls
(certificate-based authentication with short lifetimes, per-key
restrictions, hardware-bound credentials) narrow the window; the
primary defence is the user's endpoint hygiene, which is outside
this project.

### 8.3 Denial of service as a primary objective

QuantumSSH applies basic resource discipline (handshake budgets,
per-connection limits, configurable rate limits) but is not a DoS-
defence layer. Volumetric attacks, distributed exhaustion, and
amplification are addressed at the network layer and by upstream
operational tooling.

### 8.4 Covert channels

RFC 4251 §9 already states that the SSH protocol "was not designed
to eliminate covert channels". QuantumSSH inherits that posture: a
user with a legitimate session can encode information in timing,
packet sizes, output patterns, or PTY content. Defending against
that is a domain-specific problem (data-loss prevention, behavioural
analytics) outside QuantumSSH's scope.

### 8.5 Traffic-analysis resistance beyond what the transport provides

Packet-length and packet-timing analysis can reveal information
about session content (notably keystroke timing in interactive
sessions). The protocol does some shaping (block padding); strong
resistance to traffic analysis is a research-grade problem and not
a Phase-1 or Phase-2 deliverable.

### 8.6 Backward compatibility with pre-modern SSH clients

If a client cannot speak the hybrid post-quantum key exchange, it
does not connect. This is a stated non-goal in the README and the
manifesto. Operators with legacy clients should either upgrade them
or continue using OpenSSH on those endpoints during the transition.

### 8.7 Compliance with National Security System (NSS) requirements

NSA CNSA 2.0 mandates **ML-KEM-1024** and **ML-DSA-87** for U.S.
National Security Systems. QuantumSSH's default,
`mlkem768x25519-sha256`, uses ML-KEM-**768** — consistent with
RFC 10042 and with the OpenSSH 10.0 default, but *below*
CNSA 2.0's NSS requirement. QuantumSSH is not targeting
NSS deployments; operators in that space should consult the
controlling authority and the current CNSA 2.0 advisory before
relying on any open-source SSH implementation.

### 8.8 Replacement for host-level hardening

QuantumSSH does not implement its own sandboxing, its own
mandatory-access-control layer, its own audit subsystem, or its own
key-management daemon. It uses the operating system's facilities
for those concerns and assumes the operator has chosen and
configured them appropriately.

### 8.9 Hardware-level adversaries

Side-channel attacks against the host CPU (cache timing, power
analysis, electromagnetic emanation), fault injection, and physical
attacks on the host's storage are outside this project's scope.
Operators deploying on shared, multi-tenant, or physically
accessible hardware must add hardware-level controls.

### 8.10 Indefinite forward secrecy against unknown future capability

The post-quantum-by-default posture defends against the
harvest-now-decrypt-later adversary modelled on currently anticipated
cryptanalytic capability (classical advances on lattice problems,
quantum advances per Shor's algorithm and successors). It cannot
defend against unknown future cryptanalytic breakthroughs that
target the chosen primitives directly. The project's commitment is
to track NIST and IETF guidance and to migrate before the applicable
NIST/IETF disallow dates, not to anticipate breakthroughs that have not yet
occurred. The **mechanism** for that migration — the
retroactive-exposure decision tree, the supersession mechanics, and the
dynamic definition of "legacy" — is
[RFC-0007](rfcs/0007-cryptographic-primitive-migration-procedure.md).

**Position as of 2026-12-05, amended 2026-12-06.** This entry covers
two publications, and the two documents of the United States
government that one of them links, which were read a day later. It
cites only what was read at the source (§9). It records
a reading and restates the events the project already watches. It
decides nothing: the commitment above stands, and a new trigger or a
change to the profile takes an RFC.
[#380](https://github.com/gonzafg2/quantumssh/issues/380) tracks the
review of the posture against the same announcements.

*The November 2026 lattice papers.* On 2026-11-30 Anthropic published
four papers on lattice problems with a Lean 4 formalization of their
results. The repository states that the results "were discovered by
an internal research Claude model" and marks itself a research
artifact that is not maintained. Three of the papers relate the
hardness of lattice problems to one another and are not attacks. The
first, *Galactic quasi-polynomial quantum algorithms for integral and
module lattices*, states this:

- Quantum algorithms approximate SVP, SIVP and CVP on module lattices
  over the rings Z[x]/(x^n + 1), n a power of two, and solve random
  instances of search Module-LWE with short secret and error "for
  suitable moduli of polynomial size". The bounds are
  quasi-polynomial in n if and only if the module rank is at most
  polylogarithmic in n. ML-KEM and ML-DSA use that ring, with
  n = 256 and a small fixed rank.
- The Module-LWE results hold "for all sufficiently large n". The
  standards fix n = 256. The paper reaches them through families of
  parameters that extend each parameter set to growing n and "are
  not part of the standards", and its hypotheses exclude ratios of
  error to modulus of n^(-1/2) and above.
- It calls the algorithms galactic, "asymptotically fast but too
  slow for inputs of realistic size", and "not practical for the
  parameter sets of cryptographic standards". Its lower bound for
  its own algorithm is general: for a module lattice of rank k it
  samples on lattices of rank above n^(52k²). Here k is the rank of
  the lattice the algorithm works on, not the scheme's module rank.
  For ML-KEM-512, with n = 256 and module rank 2, that lattice has
  rank 5, and the paper prints n^(52·25) = 2^10400. The bound grows
  with the rank, ML-KEM-768 has a higher module rank than ML-KEM-512,
  and the paper prints no figure for it.
- For the three ML-DSA parameter sets it says that a term of the
  probability bound in its theorem exceeds 1, so the theorem
  guarantees nothing for them as they stand, and that "The
  Module-SIS parameters of ML-DSA are not treated".
- For lattices without a module structure its bounds "give no
  sub-exponential bound for LWE and SIS". The rings of NTRU-HPS,
  NTRU-HRSS and NTRU Prime "are not of the form R", the ring it
  treats.
- Its related work cites other 2026 results on the same problems,
  among them classical algorithms with running time
  2^O(n / log log n) for Module-LWE and Module-SIS at fixed rank,
  and the withdrawal of the Hawk signature scheme after an attack
  that "uses the module structure". The author of this entry has not
  read those works.

What follows under RFC-0007 differs for the two uses of the family.

- *Key exchange.* It is in the retroactive class. That class has no
  emergency path, because it has no gate to void. Its tree starts
  when NIST or the IETF deprecates the primitive or standardises a
  replacement, and neither has happened in what the author has read.
  RFC-0007 names no trigger for a published result that weakens a
  retroactive-class primitive while its guidance stands. For traffic
  recorded today the question is whether ML-KEM-768 falls within the
  lifetime of the recorded data (§5.2.1), not whether it is broken
  now. The paper gives no ground to say that it will: by its own
  account its algorithms are not practical against any standard
  parameter set. It gives no ground to say that it cannot: its bound
  describes these algorithms as analysed, not later ones that use
  the same structure.
- *Host authentication.* It is in the live-only class. Its emergency
  path needs a primitive that is "practically broken now", and by
  the paper's account ML-DSA-44 is not.

*The joint statement of 2026-12-05.* Anthropic and OpenAI stated that
their researchers "found weaknesses in some of the cryptography that
protects the internet", weaknesses that "are in the underlying
mathematics". The statement names no algorithm and publishes no
method. It says the findings "do not affect NIST's post-quantum
standards", which "rely on different math principles that do not
share the same weaknesses", that they are not an immediate threat to
the public, and that they are unrelated to the lattice papers. The
author cannot tell from it which primitive is concerned. If it is a
classical public-key one, three things follow for this project:

- User authentication is classical only (§7).
- The key exchange and host authentication would stand on their
  post-quantum halves alone, with no quantum computer involved. That
  is the dependence on module lattices that §7 describes, reached by
  another road.
- The project signs its releases with an Ed25519 key
  (`SECURITY.md`, §6.4).

*The two documents of the United States government that the joint
statement links,* both of 2026-12-02 and read on 2026-12-06:

- **The joint statement published by CISA,** from the Office of the
  National Cyber Director, the NSA and CISA. It says that frontier AI
  companies disclosed discoveries that affect "some cryptography
  currently in use". It names no algorithm, and assesses that the
  discoveries are not an immediate and widespread threat. It asks
  government and industry to upgrade, and sets no deadline.
- **The NSA's announcement.** It advises the owners of National
  Security Systems to accelerate their transition to post-quantum
  cryptography and to prioritise CNSA 2.0, which §8.7 compares with
  this profile. It names no algorithm either, and gives no guidance
  for other systems. It links an advisory, *Immediate Actions to Push
  Toward Post-Quantum*, which was not read for this entry.

Neither is an event of the list below. Neither comes from NIST or the
IETF, names a primitive, or recommends a higher parameter set outside
National Security Systems. No assessment of the lattice papers by
another body was read.

**What the project already watches.** These are the events that
RFC-0007 and the June 2026 headroom review
([#42](https://github.com/gonzafg2/quantumssh/issues/42)) name. This
list restates them and adds none. None changes the profile from this
document: each one starts an RFC, and a key-exchange change has no
adoption gate, because its exposure is retroactive.

1. **NIST or the IETF deprecates a primitive this server uses, or
   standardises a replacement** (RFC-0007). That starts the decision
   tree.
2. **A non-lattice key exchange.** #42: "FIPS-HQC final + a
   registered SSH hybrid name → re-evaluate the single-KEX posture."
   HQC is code-based. In June 2026 its draft FIPS was not published
   and no SSH draft used it.
3. **A structural result on one lattice family.** #42 deferred
   `sntrup761x25519-sha512` because NTRU Prime is still a lattice
   scheme and a second key exchange doubles the negotiation surface
   before authentication, with this "Trigger to revisit: published
   structural cryptanalysis affecting ML-KEM but not NTRU Prime (or
   vice versa)." The first paper has that shape in the asymptotic
   sense only: it reaches the ring of ML-KEM and not NTRU Prime's.
   #42 does not say whether an asymptotic result counts. #42 is
   closed, and the revisit has not been started.
4. **A higher parameter set.** #42 found nothing to do: the only
   registered SSH hybrid with ML-KEM-1024 was
   `mlkem1024nistp384-sha384`, which
   [ADR-0021](adr/0021-phase-1-negotiation-profile.md) left out, and
   the draft's ML-DSA-87 composite is `ssh-mldsa87-p384`, whose ECDSA
   half is on the zero-legacy floor
   ([RFC-0012](rfcs/0012-composite-host-key-cutover.md)). That is
   the state those records give, not checked again for this entry.
   A higher set is larger, not different: it widens the margin
   against the same family.

A second key exchange offered next to ML-KEM would not hedge the
sessions of a stock client. The negotiated key exchange is the first
name on the client's list that the server also offers (ADR-0021),
and OpenSSH 10.6 lists `mlkem768x25519-sha256` first. A hedge for
every session means replacing ML-KEM, which is a new profile version
([RFC-0015](rfcs/0015-negotiation-profile-v1.md)), or a key exchange
that combines two post-quantum families.

**What those records do not cover.** This entry notes each gap and
fills none. Filling one is a decision and takes an RFC.

- RFC-0007 has no trigger for a result that weakens a
  retroactive-class primitive while its guidance stands, and none
  for a published estimate that puts a parameter set below its NIST
  category.
- No trigger covers the classical half of a hybrid being named as
  weakened. #380 watches for that.
- No trigger covers a second post-quantum family for host
  authentication. SLH-DSA (FIPS 205, §9) is hash-based.
- RFC-0007 left the cadence and the owner of this watch unresolved.

### 8.11 Hardening of the maintainer's personal endpoint

Operating-system controls, MFA enforcement on personal platform
accounts, and hardware-backed key storage on the maintainer's personal
workstation are the maintainer's responsibility as an operator of their
own development environment. QuantumSSH's controls cannot reach into
that environment. Operators concerned about the strength of these
endpoint defences rely on the project's transparency posture — public
source, signed commits, reproducible builds of the Linux tarballs — rather than
on this document's coverage of the maintainer's endpoint.

### 8.12 Per-user UID isolation in service-account mode

In service-account mode, QuantumSSH executes the authenticated user's
command under the operating system identity of the QuantumSSH service
account (the account that owns the listening process), **not** under
the OS identity of the authenticated user. A configuration with no
`[[account]]` entry selects this mode, and it is the only mode on macOS
(RFC-0019 §1). Two consequences follow.

First, operators must deploy service-account mode with the assumption
that any key in `authorized_keys` is operationally equivalent to a key
for the service account. Its supported posture is single-user: one
operator, one set of keys, one account. Multi-user deployments use
account mode.

Second, file system and process accesses performed by commands run in
this mode inherit the service account's authority, not the
authenticated user's. Every command-execution record of this mode
carries `executing_uid = <service account UID>`, and `server.started`
carries `identity_mode` `service_account` (RFC-0019 §6), so the mode is
visible in the log.

Account mode closes this non-goal: each session runs as its listed
account (§2.5, §4.2). RFC-0020 is the follow-up RFC that the original
closure condition named. See
[RFC-0002](rfcs/0002-threat-model-phase1-uid-model-and-non-goal.md) and
[ADR-0016](adr/0016-phase-1-service-account-uid-model.md) for the
original rationale, and
[RFC-0020](rfcs/0020-privilege-separation-root-launcher-and-session-helper.md)
for its closure.

---

## 9. References

### Standards and primary documents

- IETF RFC 4251, *The Secure Shell (SSH) Protocol Architecture*,
  January 2006. <https://datatracker.ietf.org/doc/html/rfc4251>
- IETF RFC 4252, *The Secure Shell (SSH) Authentication Protocol*,
  January 2006. <https://datatracker.ietf.org/doc/html/rfc4252>
- IETF RFC 4253, *The Secure Shell (SSH) Transport Layer Protocol*,
  January 2006. <https://datatracker.ietf.org/doc/html/rfc4253>
- IETF RFC 4254, *The Secure Shell (SSH) Connection Protocol*,
  January 2006. <https://datatracker.ietf.org/doc/html/rfc4254>
- IETF RFC 8709, *Ed25519 and Ed448 Public Key Algorithms for the
  Secure Shell (SSH) Protocol*, February 2020.
  <https://datatracker.ietf.org/doc/html/rfc8709>
- IETF RFC 9142, *Key Exchange (KEX) Method Updates and
  Recommendations for Secure Shell (SSH)*, January 2022.
  <https://datatracker.ietf.org/doc/html/rfc9142>
- IETF RFC 10042, *Post-Quantum/Traditional Hybrid Key Exchange with
  the Module-Lattice-Based Key-Encapsulation Mechanism for Use in SSH*,
  August 2026.
  <https://datatracker.ietf.org/doc/html/rfc10042>
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism
  Standard*, 13 August 2024.
  <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*,
  13 August 2024.
  <https://csrc.nist.gov/pubs/fips/204/final>
- NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*,
  13 August 2024.
  <https://csrc.nist.gov/pubs/fips/205/final>
- NIST SP 800-227, *Recommendations for Key-Encapsulation Mechanisms*,
  September 2025 (final).
  <https://csrc.nist.gov/pubs/sp/800/227/final>

### Risk-assessment framework

- NIST SP 800-30 Rev.1, *Guide for Conducting Risk Assessments*,
  September 2012, in particular Appendix D, "Threat Sources",
  Tables D-2 (threat sources), D-3 (adversary capability), D-4
  (adversary intent), D-5 (adversary targeting), and D-6 (range of
  effects for non-adversarial sources).
  <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf>
- NIST SP 800-39, *Managing Information Security Risk*, March 2011
  (source of the organisational Tier 1 / 2 / 3 model referenced in
  the terminology note in §3.1).
  <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-39.pdf>

### Attack taxonomy

- MITRE ATT&CK Enterprise Matrix, v19 (April 2026). Technique IDs
  cited inline in §5.
  <https://attack.mitre.org/>

### Post-quantum transition guidance

- NSA Cybersecurity Advisory, *Announcing the Commercial National
  Security Algorithm Suite 2.0* (U/OO/194427-22), reissued 30 May
  2025. Original advisory 7 September 2022.
  <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- NSA CNSA 2.0 FAQ (U/OO/6072712-26), Ver. 2.2, October 2026.
  <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
- CISA, NSA, NIST joint Cybersecurity Information Sheet,
  *Quantum-Readiness: Migration to Post-Quantum Cryptography*,
  21 August 2023.
  <https://www.cisa.gov/sites/default/files/2023-08/Quantum-Readiness_Final_CLEAR_508c%20(3).pdf>
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*,
  October 2026 (final; it obsoletes the initial public draft of
  November 2024). "NIST will deprecate quantum-vulnerable public-key
  cryptography after 2030 and disallow its use under NIST standards
  and guidelines after 2035" (§4). Tables 2 and 4 give both dates to
  every quantum-vulnerable signature and key-establishment family,
  EdDSA and elliptic-curve Diffie-Hellman among them; the draft gave
  the deprecation date only at 112 bits of security strength. The
  dates are rules for use under NIST standards; the report gives no
  date for a CRQC.
  <https://doi.org/10.6028/NIST.IR.8547>
  <https://csrc.nist.gov/pubs/ir/8547/final>
- Michele Mosca, *Cybersecurity in an era with quantum computers:
  will we be ready?*, Cryptology ePrint Archive Paper 2015/1075,
  5 November 2015 (canonical reference for the *x + y > z*
  inequality used to size HNDL exposure).
  <https://eprint.iacr.org/2015/1075>
- OpenSSH project, *Post-Quantum Cryptography in OpenSSH* — current
  state of post-quantum key agreement and the project's position on
  post-quantum signatures (none shipped as of June 2026).
  <https://www.openssh.org/pq.html>
  <!-- openssh.org is the canonical web host: openssh.com/pq.html
       301-redirects to openssh.org/pq.html (verified 2026-06-11).
       The @openssh.com algorithm suffixes are protocol identifiers,
       not URLs. -->
- IETF Internet-Drafts for post-quantum SSH signatures, competing
  and unsettled as of June 2026: pure ML-DSA
  (`draft-rpe-ssh-mldsa`, `draft-sfluhrer-ssh-mldsa`) and composite
  Ed25519+ML-DSA (`draft-josefsson-ssh-ed25519mldsa65`,
  `draft-sun-ssh-composite-sigs`). Per §6.1 and §7, QuantumSSH
  adopts none until one is settled and deployed by the reference
  client; [RFC-0006](rfcs/0006-post-quantum-host-key-signatures.md)
  fixes the migration target as the composite
  `ssh-mldsa44-ed25519@openssh.com` (`draft-miller-sshm`), gated on that
  settlement and deployment. The SSHM working group adopted the
  composite as `draft-ietf-sshm-composite-sigs` on 2026-08-22, with
  the final identifier `ssh-mldsa44-ed25519`, and OpenSSH 10.6
  shipped it on 2026-10-06;
  [RFC-0012](rfcs/0012-composite-host-key-cutover.md) cut the host
  key over to it before `0.1.0`.
  <https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/>

### Published results and statements read for §8.10

- Anthropic, four papers on lattice problems with a Lean 4
  formalization of their results, published 2026-11-30; read
  2026-12-05 at the commit that added them. The first is *Galactic
  quasi-polynomial quantum algorithms for integral and module
  lattices*.
  <https://github.com/anthropics/formal-math/tree/44431b0b294e191241f480adc840c811fda1f44e/lattices>
- Anthropic and OpenAI, *Joint statement from Anthropic and OpenAI on
  recent advances in cryptography*, 5 December 2026; read 2026-12-05.
  <https://www.anthropic.com/news/joint-statement-cryptography>
- Office of the National Cyber Director, NSA and CISA, *Joint
  Statement on Recent Advances in Cryptographic and Cybersecurity
  Capabilities*, 2 December 2026; read 2026-12-06.
  <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>
- NSA, *NSA Advises Immediate Transition to Post-Quantum Cryptography
  to Protect National Security Systems*, 2 December 2026; read
  2026-12-06.
  <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>

### Project-internal references

- [`README.md`](../README.md) — project introduction, vision, and
  open-source posture.
- [`MANIFIESTO.es.md`](../MANIFIESTO.es.md) — Spanish-language
  manifesto.
- [`docs/infrastructure.md`](infrastructure.md) — operational
  topology referenced from §6.5.
- [`docs/operations.md`](operations.md) — verification recipes
  referenced from §6.5.
- [`docs/adr/`](adr/) — architecture decision records; ADR-0006
  (commit signing), ADR-0008 (branch protection), and ADR-0015
  (errata mechanism) are cited inline.
- [`SECURITY.md`](../SECURITY.md) — coordinated disclosure process.

# The security audit's scope

Both stages of the Phase 3 security audit work from this document:
- stage 1, the AI-assisted review;
- stage 2, the independent audit.

It implements [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md)
§1, with the frozen commit and the severity scale of
[ADR-0084](../adr/0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md).
Each later pass of stage 1 gets its commit here, before its first run
([ADR-0110](../adr/0110-a-pass-of-stage-1-reviews-the-areas-changed-since-the-last-pass.md)
§1).

Stage 1 sends this document, whole, to every run, with the prompt in
[`ai-review/prompt.md`](ai-review/prompt.md)
([ADR-0083](../adr/0083-run-the-ai-assisted-review-through-three-cli-tools-read-only.md)).

## The frozen commits

| Stage | Tag | Commit |
|---|---|---|
| 1, the AI-assisted review: pass 1 | `v0.4.0` | `69bdcc75db128e576638cbc278e67930a1b7dddd` |
| 1, the AI-assisted review: pass 2 | None: `main` after [#429](https://github.com/gonzafg2/quantumssh/pull/429) | `532e43eef34b6ba300e95b3b75577e43be6122fc` |
| 2, the independent audit | `v0.4.4` ([ADR-0099](../adr/0099-freeze-v0.4.4-for-the-independent-audit.md)) | `1dcfb46408fc310806f2b8a94d2c37f651a5de4e` |

Every path below is at the commit of its stage or pass. Each area gives
its line count at the three commits, inline tests included. Area 6 has
two files that `v0.4.0` does not. No other file in scope was added,
moved or removed between `v0.4.0` and pass 2's commit.

## What pass 2 reviews

Pass 2 reviews all six areas (ADR-0110 §2):
- **Its feature work** is post-quantum user keys:
  [RFC-0025](../rfcs/0025-post-quantum-user-keys.md), implemented by
  ADR-0100 to ADR-0103 in #429. It changes the code of areas 1, 2, 3
  and 5, and one line of an inline test in area 4. It adds no file.
  Areas 1, 2, 3 and 5 list the decisions it adds, "at pass 2".
- **The fixes** released in `0.4.2`, `0.4.3` and `0.4.4` changed files
  in all six areas, and no pass has read them.

A run reviews its area whole, fixes and feature work alike
([RFC-0027](../rfcs/0027-feature-work-merges-before-the-independent-audit.md)
§2).

## The areas, in priority order

Each area lists:
- its code;
- the threat-model sections it answers to;
- the decisions that govern it;
- the questions to check it against.

The questions are where to start, not a limit. A defect the questions
do not name is still a finding.

### 1. The pre-authentication path

- **Code** (5,956 lines at `v0.4.0`, 6,323 at `v0.4.4`, 6,332 at
  pass 2), in `crates/quantumssh-core/src/`:
  - `wire.rs`, the version exchange and the binary packet layer;
  - `kex.rs`, the hybrid key exchange `mlkem768x25519-sha256`, with
    strict-kex;
  - `transport.rs`, the transport's type-state machine;
  - `cipher.rs`, the AEAD ciphers and their stack wipes;
  - `host_key.rs` and `composite.rs`, the composite host key
    `ssh-mldsa44-ed25519`.
- **Threat model:** §4.1, the highest-trust surface; §4.3; §5.1; §5.2;
  §6.1; §6.2.
- **Decisions:**
  - ADR-0021, the negotiation profile;
  - ADR-0026, re-keying;
  - ADR-0061 and ADR-0075, the stack wipes;
  - RFC-0003, the type-state transport;
  - RFC-0012 and ADR-0047, the composite host key;
  - at pass 2:
    - ADR-0100 §3, `composite.rs` verifies composite user keys'
      signatures too;
    - ADR-0100 §6 and ADR-0102, the `server-sig-algs` that
      `transport.rs` sends;
    - ADR-0103, the `user_key_algorithm` that `transport.rs` logs on
      `auth.succeeded`.
- **Questions:**
  - Is every length or count read from the peer bounded before it sizes
    an allocation or a loop?
  - Can a peer that does not offer `mlkem768x25519-sha256`, or does not
    negotiate strict-kex, get past the key exchange? Does a failure of
    either hybrid half abort it?
  - Does each stage of the type-state machine accept only the messages
    valid in that stage, with sequence numbers reset as strict-kex
    requires?
  - Are nonces, keys and re-keying limits handled so that no key and
    nonce pair is reused?
  - Is every key, shared secret and KEM secret zeroized after use, and
    kept out of logs, errors and panics?

### 2. Authentication

- **Code** (2,154 lines at `v0.4.0`, 2,410 at `v0.4.4`, 3,475 at
  pass 2): `auth.rs` and `cert.rs`, in `crates/quantumssh-core/src/`.
- **Threat model:** §2.2, §5.3, §6.3; at pass 2, also §6.1, which
  states the composite user key.
- **Decisions:** ADR-0040, `authorized_keys` options; RFC-0008 with
  ADR-0050 and ADR-0051, user certificates; since `v0.4.0`, ADR-0097,
  the order of a certificate's options and extensions; at pass 2,
  RFC-0025 with:
  - ADR-0100, `ssh-mldsa44-ed25519` user keys, bare and certified, and
    the rules for a `publickey` request;
  - ADR-0101, no component key shared by two loaded keys, and no key
    in two roles;
  - ADR-0102, `[auth] refuse_ed25519_user_keys`;
  - ADR-0103, the key's algorithm on `auth.succeeded`.
- **Questions:**
  - Does a signature bind the session identifier, the user name, the
    service and the key, as RFC 4252 requires?
  - Is `authorized_keys` only read, never written? Can a malformed line
    change how the lines after it are read?
  - Are a certificate's validity window, principals, key type and
    signing CA checked before it is accepted?
  - Are attempts bounded, and does a failure leak which check failed?

### 3. The account-mode privilege boundary

- **Code** (3,121 lines at `v0.4.0`, 3,246 at `v0.4.4`, 3,259 at
  pass 2):
  - `launcher/` (`mod.rs`, `client.rs`, `runtime.rs`), the root
    launcher and its protocol;
  - `session_helper.rs` and `account.rs`, the identity change and its
    keyring, in `crates/quantumssh-core/src/`;
  - `account_mode.rs`, in `crates/quantumssh/src/`;
  - `contrib/systemd/quantumssh-account-mode.service`, the account-mode
    unit, which the release tarball ships (ADR-0067, ADR-0073).
- **Threat model:** §2.5, §4.2, §4.5, and §8.12 for what
  service-account mode leaves out.
- **Decisions:** RFC-0019, RFC-0020, RFC-0021, and ADR-0063 to ADR-0074;
  since `v0.4.0`:
  - ADR-0090, the launcher's reaps;
  - ADR-0092, StrictModes;
  - RFC-0024 with ADR-0094, the network server's session keyring;
  - at pass 2, ADR-0100 §5, ADR-0101 and ADR-0102, which govern how
    `account_mode.rs` loads each account's key file.
- **Questions:**
  - Who can reach the launcher, and can a request it accepts name an
    account the configuration does not list?
  - Does the identity change drop supplementary groups, the group and
    the user so that none can be regained?
  - Does any file descriptor, environment variable or keyring from the
    privileged side reach the session?
  - Can the network server, as the service account, make the launcher
    act for an identity it did not authenticate?
  - Does the account-mode unit let only the launcher notify systemd, and
    does what it leaves out, such as `NoNewPrivileges=`, match RFC-0020
    §8?

### 4. The session layer

- **Code** (5,694 lines at `v0.4.0`, 5,947 at `v0.4.4`, 5,948 at
  pass 2), in `crates/quantumssh-core/src/`:
  - `channel.rs`, channels and their windows;
  - `exec.rs`;
  - `pty.rs`;
  - `sftp.rs`.
- **Threat model:** §2.1, §2.5, §2.7, §5.4.
- **Decisions:**
  - ADR-0024, ADR-0042 and RFC-0014, the audit log;
  - RFC-0013, ADR-0041, ADR-0076 and ADR-0077, SFTP;
  - since `v0.4.0`, ADR-0090, the session leader's reap.
- **Questions:**
  - Can window or packet-size arithmetic overflow, or let a peer make
    the server buffer without bound?
  - Can an SFTP path reach outside what the account may reach, through
    `..`, symbolic links or a race between check and use?
  - Do terminal modes and `exec` requests reach the session only as
    their decision allows?
  - Does every `exec.*` event carry `authenticated_identity` and
    `executing_uid` as separate fields, and `command` as a structured
    field, never in a message string?

### 5. The rest of the server

- **Code** (4,419 lines at `v0.4.0`, 4,857 at `v0.4.4`, 4,968 at
  pass 2):
  - `admission.rs`, `server.rs` and `lib.rs`, in
    `crates/quantumssh-core/src/`;
  - `main.rs`, `config.rs`, `keygen.rs`, `log_fields.rs`,
    `log_json.rs` and `notify.rs`, in `crates/quantumssh/src/`;
  - `contrib/systemd/quantumssh.service`, the reference unit, and the
    example `config.toml`, which the release tarball takes from
    `docs/deployment.md` §4.
- **Threat model:** §2.6, §2.8, §4.4, §5.5, §6.4.
- **Decisions:**
  - ADR-0043, systemd;
  - RFC-0014 and ADR-0046, the JSON log encoder;
  - RFC-0018 and ADR-0058, `quantumssh keygen`;
  - since `v0.4.0`:
    - ADR-0091 and ADR-0095, the files `keygen` and the server refuse;
    - ADR-0092, StrictModes;
    - ADR-0093, how the host key is read;
  - at pass 2:
    - ADR-0101, the check `main.rs` runs at startup over the host key,
      the CAs and the user key files;
    - ADR-0102, the configuration key `[auth] refuse_ed25519_user_keys`;
    - ADR-0100 §5, the diagnostic for a key file that still holds
      `ssh-ed25519` keys.
- **Questions:**
  - Does an invalid or missing configuration value fail closed?
  - Do admission limits hold against a single peer that opens
    connections and stalls them?
  - Can a value from the peer break out of its field in the JSON
    encoder?
  - Does `keygen` write private keys with permissions that only their
    owner can read, and refuse to overwrite?

### 6. Release integrity

- **Code** (1,168 lines at `v0.4.0`, 1,343 at `v0.4.4`, 1,343 at
  pass 2):
  - `.github/workflows/release.yml`;
  - `scripts/release/` (`build.sh`, `check-binary.sh`, `package.sh`,
    `pinned-signature-check.sh`, and at `v0.4.4` also
    `check-gate-records.sh` and `release-notes.sh`);
  - `scripts/rebuild-release.sh`, `scripts/verify-release.sh` and
    `scripts/verify-download.sh`;
  - the pin set, `keys/release-keys.txt`.
- **Threat model:** §6.4.
- **Decisions:** ADR-0053, ADR-0054, ADR-0057, and RFC-0022 with
  ADR-0078 to ADR-0082; since `v0.4.0`, ADR-0098, the draft's notes.
- **Questions:**
  - Can anyone but the release key's holder produce a `SHA256SUMS` that
    `verify-download.sh` accepts?
  - Can a workflow input, a tag name or an artifact name reach a shell
    command unquoted?
  - Does `verify-release.sh` compare what it claims to compare before it
    reports a draft ready to sign?

## The questions for every area

The reviewers check every area against:
- the threat model's attack vectors and mitigations (§5, §6);
- the manifesto's five commitments, as `CLAUDE.md` states them for
  review:
  - no first-party `unsafe`;
  - no non-hybrid key exchange;
  - no legacy algorithm compiled in;
  - nothing past the phase's scope;
  - nothing that narrows the licence;
- the hard security rules in `CLAUDE.md`.

A claim in the documents is not evidence. Check it against the code.

## Out of scope

- The primitive crates themselves, as in `SECURITY.md`'s scope:
  - `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`;
  - `aes-gcm`, `chacha20`, `poly1305`, `tokio`;
  - the rest of `Cargo.lock`.

  How QuantumSSH calls them is in scope.
- Code that is not compiled into the release binary:
  - `fuzzing.rs` (`cfg(fuzzing)`) and `stack_probe.rs` (Linux tests);
  - `crates/*/tests/`, `fuzz/`, and `scripts/` other than the release
    scripts above.
- The operating system, the kernel and the container runtimes.
- The CI reviewers' workflows, and the website.
- Denial of service by volume, distribution or amplification (threat
  model §8.3). A single peer that stops the server for everyone is in
  scope.

## The severity scale

From ADR-0084 §3. The maintainer rates each finding that holds; each
tool also rates its own.

| Severity | Meaning |
|---|---|
| Critical | A peer who has not authenticated can reach it, and it exposes key material or session data, bypasses authentication, or runs code; or someone on the network path, without authenticating to the server, can read, forge or alter a session's plaintext, downgrade the key exchange, or impersonate the server to a legitimate client (threat model §3.2.3, §3.2.5); or someone who does not hold the release key can get a release artifact they control accepted by `verify-download.sh` |
| High | It crosses a trust boundary from an authenticated user, for example out of account mode's session into another account or into root; or a single peer who has not authenticated, with a few connections, not by volume, can stop the server for every user; or someone who does not hold the release key can change what the release workflow builds, signs or publishes, even where `verify-download.sh` would reject the result |
| Medium | It weakens a mitigation the threat model claims, without a full crossing on its own |
| Low | A defect whose impact is bounded by another control the threat model names |
| Informational | Hardening, or a mismatch between the documents and the code with no security impact |

## Reporting a vulnerability

A finding that affects a released version goes through `SECURITY.md`,
never a public issue. Stage 1's findings reach the maintainer through
the runs' outputs, which stay private until ADR-0084 §5 publishes them.

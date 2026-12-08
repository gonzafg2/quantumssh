# Security Policy

QuantumSSH is cryptographic infrastructure. Security is the project's
primary product. This document explains how to report vulnerabilities,
what you can expect from us in return, and the boundaries of the
embargoed-disclosure process.

## Reporting a vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

Send a private report to:

```
security@quantumssh.org
```

If you wish to encrypt your report, use the project's PGP key:

```
Primary key fingerprint:    66DB 5100 B070 0E4A E051  971F 9A8D FF06 AFD2 5B24
Encryption subkey:          12A8 BCF0 3709 5A50 06E9  E6F6 4CFE 72E9 E72F A113
UID:                        QuantumSSH Security <security@quantumssh.org>
Algorithm:                  Ed25519 (sign, cert) + Curve25519 (encrypt)
Created:                    2026-05-10
Expires:                    2028-05-09
```

The full ASCII-armored public key is published in this repository at
[`keys/security.asc`](./keys/security.asc). To import it locally and
**verify the fingerprint before trusting it** — never skip this step
on a security-sensitive key:

```sh
# 1. Download (do NOT pipe directly to gpg --import without inspecting).
curl -fsSL -o quantumssh-security.asc \
  https://raw.githubusercontent.com/gonzafg2/quantumssh/main/keys/security.asc

# 2. Verify the fingerprint OFFLINE against the value printed above.
#    Expected primary fingerprint:
#      66DB 5100 B070 0E4A E051  971F 9A8D FF06 AFD2 5B24
gpg --show-keys quantumssh-security.asc

# 3. Only after the fingerprint matches, import.
gpg --import quantumssh-security.asc
```

For extra assurance, cross-check the fingerprint against the
DNSSEC-signed record `_release-key.quantumssh.org`, which a separate
credential controls
([ADR-0057](docs/adr/0057-release-signing-with-the-project-pgp-key.md)):

```sh
delv @1.1.1.1 TXT _release-key.quantumssh.org
```

Accept it only when the output says `; fully validated`. `delv`
validates the DNSSEC chain against the root trust anchor itself, so the
resolver only carries the records. Neither `dig +dnssec` nor a
resolver's `ad` flag over plain UDP proves anything. macOS's own `delv`
is built without crypto support and cannot validate; use the one in
Homebrew's `bind`, or `bind9-dnsutils`/`bind-tools` on Linux.
`quantumssh.org` itself is not a second channel, because it redirects to
this repository.

If you cannot encrypt your report, plain email is acceptable; do not
delay disclosure waiting on PGP setup.

You can also report through GitHub's private vulnerability reporting:
on the repository's **Security** tab, choose **Report a vulnerability**,
or go straight to
<https://github.com/gonzafg2/quantumssh/security/advisories/new>. The
report stays private, and this policy applies to it as to an email.

A useful report typically includes:

- A clear description of the vulnerability and its impact.
- Affected versions, commits, or configurations.
- Steps to reproduce, ideally with a minimal proof of concept.
- The root cause, if you know it.
- Any suggested mitigation or fix, if you have one.
- Whether you intend to publish independently, and your preferred
  attribution (real name, handle, or anonymous).

## Verifying a release

From `0.2.0` on, each release publishes three tarballs (Linux `x86_64`
and `aarch64`, macOS arm64), a CycloneDX SBOM, `SHA256SUMS` and
`SHA256SUMS.asc`. The same key as above signs the release's `v*` tag and
its `SHA256SUMS`
([ADR-0057](docs/adr/0057-release-signing-with-the-project-pgp-key.md)).
In this order
([ADR-0054](docs/adr/0054-release-artifact-integrity.md) §6):

1. **The pin set and the signature.**
   [`keys/release-keys.txt`](keys/release-keys.txt) lists every release
   key and its role: `current`, `retired` (rotated out, valid within its
   window) or `revoked`. From a checkout of `main`, run
   `scripts/verify-download.sh vX.Y.Z <dir>` on the directory holding
   `SHA256SUMS` and `SHA256SUMS.asc`. It imports every listed key into
   a throwaway GnuPG home and runs the pinned signature check:
   - it fails on a revoked, bad or, for the current key, expired
     signature;
   - it accepts a retired key only for a release whose immutable record
     GitHub timestamped inside the key's window, on that release's
     recorded assets.

   A bare `gpg --verify` is not enough, because it reports "Good
   signature" for a revoked or expired key. Check the current
   fingerprint the script prints against the one above.
2. **The downloads:** `sha256sum --ignore-missing -c SHA256SUMS`.
3. **The provenance (recommended):**

   ```sh
   gh attestation verify <tarball> -R gonzafg2/quantumssh \
     --signer-workflow gonzafg2/quantumssh/.github/workflows/release.yml \
     --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners
   ```

Steps 1 and 2 are the minimum. Checking only the attestation gives no
check of the maintainer's signature. To check a tag itself, with the key
imported, run
`git verify-tag --raw vX.Y.Z 2>&1 | scripts/release/pinned-signature-check.sh keys/release-keys.txt`.
That runs the same pinned check on GnuPG's status lines.
[`docs/deployment.md`](docs/deployment.md) §1 walks through a Linux
install with these steps.

If the release key is ever revoked for compromise, step 1 fails for
every release, by design. For a release the advisory lists as
unaffected, the recipe becomes:

1. `gh release verify-asset vX.Y.Z SHA256SUMS`, which checks the file
   against the immutable release's recorded digest;
2. a match between that `SHA256SUMS` digest and the advisory, which the
   successor key signs;
3. `sha256sum --ignore-missing -c SHA256SUMS`, so the downloads match
   the `SHA256SUMS` just authenticated;
4. the provenance check, `gh attestation verify` with the pins shown
   above. It is not optional here, because the PGP path is unavailable.

## What you can expect from us

We commit publicly to the following response targets:

| Milestone                                          | Target                   |
|----------------------------------------------------|--------------------------|
| Acknowledgement of receipt                         | Within 3 business days   |
| Initial assessment and severity triage             | Within 7 days            |
| First patch, mitigation, or substantive update     | Within 14 days           |
| Coordinated disclosure (default embargo period)    | 90 days                  |
| Maximum embargo extension for complex coordination | Up to 120 days           |

Business days are Monday to Friday in Chile's time zone
(`America/Santiago`), where the maintainer works.

If a report falls outside our scope, we will say so explicitly and
quickly, rather than leaving you waiting.

## How we handle a report

The project lead ([`GOVERNANCE.md`](GOVERNANCE.md)) handles every
report, from the acknowledgement to the published advisory:

1. **Record.** Each report becomes a draft GitHub security advisory in
   this repository; a report made through GitHub is one already. Only
   the repository's administrators, today the maintainer alone, and the
   people the draft adds as collaborators can see it. The reporter is
   added if they have a GitHub account and want to be.
2. **Triage.** The maintainer reproduces the issue, decides whether it
   is in scope, and records in the draft the affected versions and the
   severity, on the project's scale in
   [`docs/audits/scope.md`](docs/audits/scope.md#the-severity-scale)
   ([ADR-0084](docs/adr/0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) §3).
   You hear the outcome within the targets above. A report
   out of scope is closed, and you are told why.
3. **Fix.** The fix is prepared without disclosing the issue. Before
   the release, you are offered the chance to check that it fixes what
   you reported.
4. **Release and advisory.** The advisory is published with the release
   that fixes the issue, or when the embargo ends, whichever comes
   first. It names the affected versions and, once a fix is released,
   the fixed ones; it carries the CVE identifier when one is warranted,
   and credits you as you asked. The notes of the release that fixes
   the issue point to it.

An incident in the project's own infrastructure is handled as a report
against every release it can affect. The maintainer confirms it, finds
when the exposure began and its root cause, and states both in the
advisory, which tells users which releases are affected and how to
check a download. By kind:

- **An exposed release key, or a compromised maintainer account or
  signing key.** The maintainer revokes what was exposed. A revoked
  release key follows the pin set and the recipe in
  [Verifying a release](#verifying-a-release).
- **A tampered workflow or gate image.** The maintainer restores it
  from a known-good commit or digest, and rotates every secret and
  token it could reach
  ([access and credentials](docs/infrastructure.md#access-and-credentials)).
  The advisory names every release it built.
- **A compromised crate that `Cargo.lock` pins.** The maintainer moves
  to a version without the compromise, or drops the crate, and tells
  its upstream maintainers. The advisory names every release that
  shipped it. A rebuild does not detect this case, because it
  reproduces the same lockfile
  ([threat model](docs/threat-model.md) §5.5.2.a).
- **Software passed off as QuantumSSH.** The maintainer publishes a
  notice that names this repository's releases and the Homebrew tap
  `gonzafg2/homebrew-quantumssh` as the only channels, with the steps
  in [Verifying a release](#verifying-a-release), and reports the copy
  to whoever hosts it.
- **An embargoed report exposed before its advisory.** The maintainer
  tells the reporter at once and agrees with them on publishing early.

## Coordinated disclosure

Until the advisory is published, please do not share the report or its
details with anyone else. If you need to, for example to coordinate
with another affected project, tell us first.

The default embargo period is **90 days** from the date of
acknowledgement. The embargo may be extended to up to **120 days** when
coordination with downstream packagers, distributions, or interoperating
projects justifies it. Any extension beyond 90 days will be discussed
with the reporter.

For vulnerabilities that warrant a CVE identifier, we will request one
through MITRE's CVE Numbering Authority program.

We will credit reporters by name (or pseudonym, or anonymously) in the
release notes, the advisory, and the project changelog, unless they
request otherwise.

## Scope

In scope:

- The QuantumSSH server and any first-party crates published from this
  repository.
- Cryptographic protocol logic, key handling, authentication, and
  session management code authored in this repository.
- Configuration parsing, command-line handling, and any exposed control
  surfaces shipped with the server.
- The release artifacts and what builds and checks them: the release
  workflow, the gate image, the pin set `keys/release-keys.txt`, the
  verification scripts, and the Homebrew tap
  `gonzafg2/homebrew-quantumssh`.
- The project's domain and its DNS records, including
  `_release-key.quantumssh.org`.

This is the scope of reports. The independent audit has its own,
narrower scope ([`docs/audits/scope.md`](docs/audits/scope.md)).

While the project is in alpha, only the latest release is supported: a
fix ships in a new release, and earlier releases get no patches.

Out of scope (please report to the upstream project instead):

- Vulnerabilities in the third-party crates we build on (`ml-kem`,
  `x25519-dalek`, `ed25519-dalek`, `chacha20`, `poly1305`, `aes-gcm`,
  `tokio`, or any other dependency in `Cargo.lock`). We will of course
  react to upstream advisories, but
  primary disclosure should be coordinated with the upstream maintainers.
- Issues in operating system kernels, system libraries, or container
  runtimes that QuantumSSH happens to run on.
- Social-engineering, phishing, or physical-access attack scenarios that
  do not exploit a defect in QuantumSSH itself.

## What we do not offer (yet)

- **No bug bounty program.** We do not currently offer monetary rewards
  for vulnerability reports. We hope to introduce one as the project
  matures and funding allows; until then, we will be honest that we
  cannot pay you, and will credit your work generously.
- **No safe-harbor legal commitments beyond good faith.** Fleming Science
  and Technologies SpA will not pursue legal action against researchers
  acting in good faith and in accordance with this policy. We cannot
  speak for third parties whose systems may be involved in your testing.

## Hardening reports and non-vulnerability findings

Reports of weak defaults, configuration footguns, or hardening
opportunities that are not exploitable vulnerabilities are very welcome
as ordinary issues or pull requests. The same goes for documentation
improvements that reduce the chance of users misconfiguring the server.

## Thank you

The people who report vulnerabilities responsibly are doing the project,
and its users, a substantial favour. We take that seriously.

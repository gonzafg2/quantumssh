# Operations and verification

QuantumSSH makes a number of operational and cryptographic claims in
`README.md`, `SECURITY.md`, and `GOVERNANCE.md`. The point of this
document is to make it possible for anyone — auditor, contributor,
careful user — to verify those claims independently, without having to
take the maintainers at their word.

Nothing in this guide requires special access. Every check below runs
against public endpoints from any machine with `dig`, `curl`, `openssl`,
`gpg`, `git`, `gh`, and `jq` installed.

If any of the verifications below produces a result that contradicts
this document, that itself is a signal worth reporting through the
embargoed-disclosure process in `SECURITY.md`. Drift from documented
state is meaningful information.

For a description of what is configured and the rationale behind each
choice, see [`infrastructure.md`](./infrastructure.md). This document
focuses on independent verification of those configurations.

---

## DNS chain of trust (DNSSEC)

The project domain `quantumssh.org` is signed end-to-end. The chain of
trust descends from the IANA root, through the `.org` TLD, down to the
zone hosted on Cloudflare:

```mermaid
flowchart TB
    subgraph TRUST["Trust chain (DNSSEC)"]
        Root["IANA root&nbsp;(<code>.</code>)"]
        Org[".org TLD"]
        Zone["quantumssh.org zone"]
        Root -->|"DS in root"| Org
        Org -->|"DS in .org<br/>(submitted via Namecheap)"| Zone
    end

    subgraph CONTENT["Zone contents (Cloudflare DNS)"]
        DNSKEY["DNSKEY<br/>KSK + ZSK<br/>ECDSA P-256"]
        Records["A &middot; AAAA &middot; MX &middot; TXT &middot; CAA"]
        Zone --> DNSKEY
        DNSKEY -- "signs" --> Records
    end

    subgraph EDGE["Endpoints"]
        Web["apex + www<br/>HTTPS 301<br/>github.com/gonzafg2/quantumssh"]
        Mail["security@ + conduct@<br/>Cloudflare Email Routing"]
    end

    Records -- "A / AAAA (proxied)" --> Web
    Records -- "MX" --> Mail
```

You can verify the chain end-to-end:

```sh
# Authenticated Data flag must be set when querying through a
# validating resolver (Cloudflare, Google, Quad9, OpenDNS, Verisign).
dig +adflag quantumssh.org @1.1.1.1 | grep '^;; flags:'
# Expected: flags include "ad", e.g. "flags: qr rd ra ad"

# DS record published in the parent .org zone:
dig +short DS quantumssh.org @1.1.1.1
# Expected: a record with algorithm 13 (ECDSAP256SHA256) and digest type 2 (SHA-256).

# DNSKEY records in the zone itself:
dig +short DNSKEY quantumssh.org @1.1.1.1
# Expected: two records, one KSK (flag 257) and one ZSK (flag 256), algorithm 13.
```

For a graphical chain validator that walks every step:

```
https://dnssec-analyzer.verisignlabs.com/quantumssh.org
```

A common false negative: Lumen / Level3 public resolvers (`4.2.2.2`
and friends) historically do not perform DNSSEC validation, so the
`AD` flag never appears there. Use a validating resolver instead.

## TLS configuration

The web endpoints (apex and `www`) front through Cloudflare with the
following posture:

- TLS 1.2 and 1.3 supported; TLS 1.0 and 1.1 rejected.
- Modern AEAD ciphers only (no CBC, no RC4, no export-grade).
- HSTS active, `max-age=31536000` (one year), `includeSubDomains` and
  `preload` set ([ADR-0012](./adr/0012-hsts-max-age-bumped-to-one-year.md)).
- Certificate issued by an authority listed in the project's CAA record.

```sh
# TLS 1.2 and 1.3 must succeed:
echo | openssl s_client -connect www.quantumssh.org:443 \
  -servername www.quantumssh.org -tls1_2 2>&1 | grep -E 'Cipher|Protocol' | head -2
echo | openssl s_client -connect www.quantumssh.org:443 \
  -servername www.quantumssh.org -tls1_3 2>&1 | grep -E 'Cipher|Protocol' | head -2

# TLS 1.0 and 1.1 must fail (cipher should report "(NONE)"):
echo | openssl s_client -connect www.quantumssh.org:443 \
  -servername www.quantumssh.org -tls1   2>&1 | grep "Cipher"
echo | openssl s_client -connect www.quantumssh.org:443 \
  -servername www.quantumssh.org -tls1_1 2>&1 | grep "Cipher"

# HSTS header must be present:
curl -sI https://www.quantumssh.org | grep -i strict-transport-security
# Expected: strict-transport-security: max-age=31536000; includeSubDomains; preload

# Certificate metadata:
echo | openssl s_client -connect www.quantumssh.org:443 \
  -servername www.quantumssh.org 2>&1 | \
  openssl x509 -noout -issuer -subject -dates
```

## Web redirect and `security.txt`

Every path but one redirects to the repository, keeping the path; the
one is `/.well-known/security.txt`, which Cloudflare serves
([ADR-0105](./adr/0105-serve-security-txt-from-cloudflare-outside-the-redirect-rule.md)).

```sh
# The redirect keeps the path:
curl -sI https://quantumssh.org/issues | grep -i '^location'
# Expected: location: https://github.com/gonzafg2/quantumssh/issues

# HTTP is upgraded on the same host first:
curl -sI http://quantumssh.org/issues | grep -i '^location'
# Expected: Location: https://quantumssh.org/issues

# security.txt is served over HTTPS, on the apex and on www, and each
# host's URI is one of its Canonical fields (RFC 9116 §2.5.2):
curl -s https://quantumssh.org/.well-known/security.txt
curl -s https://www.quantumssh.org/.well-known/security.txt | grep '^Canonical'
# Expected: the fields of ADR-0105 §1, then its two Canonical lines

# and plain HTTP for it goes to HTTPS on the same host:
curl -sI http://quantumssh.org/.well-known/security.txt | grep -i '^location'
# Expected: Location: https://quantumssh.org/.well-known/security.txt

# HSTS preload: still eligible, and preloaded:
curl -sS 'https://hstspreload.org/api/v2/preloadable?domain=quantumssh.org'
# Expected: "errors": []
curl -sS 'https://hstspreload.org/api/v2/status?domain=quantumssh.org'
# Expected: "status": "preloaded"
```

Compare the file's `Contact` and `Encryption` fields with
[`SECURITY.md`](../SECURITY.md); a difference is drift to report.

## Certificate Authority Authorization (CAA)

The domain restricts which Certificate Authorities are allowed to issue
certificates for it. This is defense in depth: even if an attacker
compromises a different CA, that CA is contractually required to refuse
to issue for `quantumssh.org`.

```sh
dig +short CAA quantumssh.org @1.1.1.1 | sort
```

You should see `issue` and `issuewild` records authorising
`letsencrypt.org` and `pki.goog` (plus the auto-managed Cloudflare set
that covers their cert pool), and an `iodef` record routing CAA-violation
notifications to `mailto:security@quantumssh.org`.

## Project PGP key

The project security PGP key is published at
[`keys/security.asc`](../keys/security.asc) and its fingerprint is recorded in
[`SECURITY.md`](../SECURITY.md). To verify the key is authentic without
trusting any single source, cross-check three independent paths and
confirm they all yield the same fingerprint:

**1. Repository copy (raw file):**

```sh
curl -fsSL -o /tmp/quantumssh-security.asc \
  https://raw.githubusercontent.com/gonzafg2/quantumssh/main/keys/security.asc
gpg --show-keys /tmp/quantumssh-security.asc | grep -E '^\s+[0-9A-F]{4}'
```

**2. `SECURITY.md` declaration (different content, same value):**

```sh
curl -fsSL https://raw.githubusercontent.com/gonzafg2/quantumssh/main/SECURITY.md \
  | grep -i 'fingerprint'
```

**3. The canonical value, recorded here:**

```
66DB 5100 B070 0E4A E051  971F 9A8D FF06 AFD2 5B24
```

**4. The DNSSEC-signed record, set through a separate credential
([ADR-0057](./adr/0057-release-signing-with-the-project-pgp-key.md)):**

```sh
delv @1.1.1.1 TXT _release-key.quantumssh.org
```

`delv` validates the chain against the root trust anchor itself, so the
resolver only carries the records; accept the value only when the output
says `; fully validated`. macOS's own `delv` is built without crypto
support; use Homebrew's `bind`.

If all four match, the key is authentic. Only then import it for use:

```sh
gpg --import /tmp/quantumssh-security.asc
```

Encryption subkey: `12A8 BCF0 3709 5A50 06E9  E6F6 4CFE 72E9 E72F A113`.
Algorithm: Ed25519 (sign, cert) plus Curve25519 (encrypt). Expires
2028-05-09; rotation will be announced in this repository ahead of
expiry.

## Signed-commit verification

Every commit on `main` is signed (SSH signature) by the project
maintainer. The branch-protection rule on `main` enforces this server
side, so a commit lacking a verifiable signature cannot land.

To verify a clone independently:

```sh
git clone https://github.com/gonzafg2/quantumssh
cd quantumssh

# Fetch the maintainer's currently uploaded SSH signing keys from
# GitHub's public API (no auth needed) and build a local trust file:
curl -fsSL https://api.github.com/users/gonzafg2/ssh_signing_keys \
  | jq -r '.[] | "gonzafg2@gmail.com \(.key)"' \
  > /tmp/qsh-allowed-signers

# Verify the latest commit:
git -c gpg.format=ssh \
    -c gpg.ssh.allowedSignersFile=/tmp/qsh-allowed-signers \
    log --show-signature -1 main
```

Look for a line beginning `Good "git" signature for gonzafg2@gmail.com`.
If the signature does not validate, do not trust the contents of the
clone.

## Branch protection on `main`

The configuration of `main` is enforced server-side by GitHub. Anyone
can read the protection rules to confirm what is required:

```sh
gh api repos/gonzafg2/quantumssh/branches/main/protection \
  --jq '{
    required_signatures:     .required_signatures.enabled,
    required_status_checks:  .required_status_checks.contexts,
    required_linear_history: .required_linear_history.enabled,
    enforce_admins:          .enforce_admins.enabled
  }'
```

Expected output (formatting irrelevant; values matter):

```json
{
  "required_signatures":     true,
  "required_status_checks":  ["build (ubuntu-latest)", "build (macos-latest)", "cargo deny", "commit-lint", "openssh-interop", "reproducible (x86_64-unknown-linux-musl)", "reproducible (aarch64-unknown-linux-musl)"],
  "required_linear_history": true,
  "enforce_admins":          true
}
```

A missing or weakened value here is a meaningful event and we would
want to know about it.

## Tag rulesets on `v*`

Release tags are protected by two repository rulesets
([ADR-0053](./adr/0053-release-workflow.md) §4):

```sh
for id in $(gh api repos/gonzafg2/quantumssh/rulesets --jq '.[] | select(.target == "tag") | .id'); do
  gh api "repos/gonzafg2/quantumssh/rulesets/$id" \
    --jq '{name, enforcement, include: .conditions.ref_name.include, rules: [.rules[].type], bypass: [.bypass_actors[] | "\(.actor_type) \(.actor_id)"]}'
done
```

Expected: both `active` on `refs/tags/v*`. One holds `creation`, which
only `RepositoryRole 5` (the admin role) bypasses. The other holds
`update` and `deletion` with no bypass actor.

## Gate image

The interop and systemd gates run in an attested image
([ADR-0059](./adr/0059-gate-image-published-to-ghcr.md)). This checks
the digest pinned on `main`, the same way CI does:

```sh
D="$(gh api repos/gonzafg2/quantumssh/contents/.github/workflows/interop.yml --jq .content | base64 -d \
  | grep -oE 'ghcr.io/gonzafg2/quantumssh-gate@sha256:[0-9a-f]{64}')"
gh attestation verify "oci://$D" -R gonzafg2/quantumssh \
  --signer-workflow gonzafg2/quantumssh/.github/workflows/gate-image.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://ghcr.io/token?scope=repository:gonzafg2/quantumssh-gate:pull&service=ghcr.io"
```

Expected: `gh attestation verify` exits `0`. Outside a terminal it
prints nothing; add `--format json` to see the attested workflow, ref and
commit. The anonymous token request returns `200`, because the package
is public.
`docker buildx imagetools inspect "$D"` lists `linux/amd64` and
`linux/arm64`. If a stale `ghcr.io` credential in the local Docker
configuration makes the verification fail with "denied", run it with an
empty `DOCKER_CONFIG`.

## Release rebuild

The two Linux tarballs of a release are reproducible bit for bit from
the signed tag
([RFC-0022](./rfcs/0022-reproducible-builds-of-the-linux-release-tarballs.md),
[ADR-0078](./adr/0078-build-the-linux-release-tarballs-with-one-script.md)
to [ADR-0081](./adr/0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md)).
The maintainer rebuilds both before signing `SHA256SUMS`
(`scripts/verify-release.sh`, step 6), and every pull request compares
a runner build with a container rebuild. A user's rebuild of one
tarball is step 4 of [`deployment.md`](./deployment.md) §1. The macOS
tarball is not reproducible.

The rebuild runs in the image pinned in `scripts/rebuild-release.sh`,
a Docker Official Image that this repository's workflows do not build.
This checks it:

```sh
D="$(sed -n 's/^IMAGE=//p' scripts/rebuild-release.sh)"
docker buildx imagetools inspect "$D"
```

Expected: the index lists `linux/amd64` and `linux/arm64` among its
platforms, and each one's `org.opencontainers.image.source` annotation
names `https://github.com/docker-library/buildpack-deps.git`.

**A different digest.** Keep both tarballs, and compare them with
[`diffoscope`](https://diffoscope.org/). Report it in an issue, or
through [`SECURITY.md`](../SECURITY.md)'s private channel if it may be
a compromise. `scripts/rebuild-release.sh <tag> <target> <dir>` writes
the rebuilt tarball to `<dir>`.

## Fuzzing

Every pre-authentication parser has a cargo-fuzz target in `fuzz/`
([ADR-0060](./adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)). `fuzz.yml` fuzzes each target daily on `main`. A finding
is uploaded as an artifact named `fuzz-crash-<target>-<run_id>` and is
encrypted to the security key's encryption subkey. This shows the
recipient of such an artifact:

```sh
gh run download <run_id> -R gonzafg2/quantumssh -n fuzz-crash-<target>-<run_id>
gpg --list-packets fuzz-crash-<target>.tar.gz.gpg | grep 'pubkey enc'
```

Expected: `keyid 4CFE72E9E72FA113`, the `cv25519` subkey of
`66DB5100B0700E4AE051971F9A8DFF06AFD25B24`
([`keys/security.asc`](../keys/security.asc)). The job log names only the
target that failed.

**Triage, for the maintainer.** Decrypting needs the private key:

```sh
gpg --decrypt fuzz-crash-<target>.tar.gz.gpg | tar -xz
cat <target>.output                          # libFuzzer's report
cargo fuzz run --sanitizer none <target> <target>/crash-<sha1>
```

- **Assess it under `SECURITY.md`.** A vulnerability goes through a
  private security advisory. Anything else is fixed in an ordinary PR.
- **Judge an overflow or `debug_assert!` panic by the release binary.**
  The release binary wraps or skips instead of panicking, which can be
  worse than a closed connection (ADR-0060 §8).
- **Commit the reproducer with the fix.** The fix commits the input,
  minimized with `cargo fuzz tmin`, to `fuzz/regressions/<target>/`.
  `build (ubuntu-latest)` then replays it on every PR.

**A confined target's finding** (`sftp_handlers`, ADR-0076) is reproduced
and minimized only through `scripts/fuzz-confined.sh`, in a container of
the gate image. It needs Docker, and a GitHub token for `verify.sh`.
Neither `cargo fuzz run` nor `cargo fuzz tmin` runs it: the target
refuses to start outside the container.

```sh
export GH_TOKEN="$(gh auth token)"
bash scripts/fuzz-confined.sh build <target>      # on Linux, scripts/fuzz-prepare.sh <target> also works
bash scripts/fuzz-confined.sh replay <target> <target>/crash-<sha1>
bash scripts/fuzz-confined.sh tmin <target> <target>/crash-<sha1> <dir>
```

`tmin` writes `<dir>/minimized`, which the fix commits to
`fuzz/regressions/<target>/`. The replay prints libFuzzer's report,
bounded, and exits 1 if the input still fails.

## Reporting drift

If any verification above produces a result that contradicts what this
document claims, please:

- For non-sensitive drift (typo, expired link, command no longer works),
  open a regular issue.
- For drift that suggests configuration regression or active compromise
  (signatures failing, DNSSEC chain broken, branch protection silently
  weakened), follow the embargoed channel in
  [`SECURITY.md`](../SECURITY.md).

The maintainer takes verifiability seriously. Reports of drift, even
small ones, are read.

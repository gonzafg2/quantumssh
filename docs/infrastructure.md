# Infrastructure

This document describes the third-party services QuantumSSH depends on
and the configurations that connect them. The reasoning behind each
non-obvious choice lives in its own Architecture Decision Record under
[`docs/adr/`](./adr/); this document cites them rather than restating
them.

It is a companion to [`operations.md`](./operations.md), which contains
copy-pasteable commands that verify the same configurations from the
outside. Where this document says *what* is set, that one says *how to
check that what is described here is what is actually deployed*, and
the ADRs say *why*.

The project runs no service of its own: each operator deploys the
SSH server, and there is no API to monitor and no database to back
up. The infrastructure described below supports the project's identity, the
integrity of its source, the inbound channels for collaboration and
security reports, and the trust artefacts (signed commits, published
PGP key) that the manifesto's "open source, really" commitment depends
on.

## Status and scope

QuantumSSH closed Phase 0 on 2026-05-10. The repository scaffolding,
governance documents, CI workflows, project PGP key, DNS zone with
DNSSEC, TLS termination with HSTS, CAA whitelist, inbound email
forwarding, and branch protection on `main` were all put in place
across that single window. At that point no Rust source code had been
written and the `Cargo.toml` was a virtual manifest with no member
crates; the two crates landed in M0 (#62, 2026-06-12) — see
[Workspace topology](#workspace-topology).

This document is gap-honest. The project does **not** currently publish
an SLO or a status page, does not run a third-party security audit (one
is planned for Phase 3 per the roadmap in `README.md`), and does not
operate a bug bounty programme. The single-maintainer governance, which
lasts until the transition to a maintainer team, is documented in
[`GOVERNANCE.md`](../GOVERNANCE.md), as is
the formal commitment to transition to a maintainer team when criteria
are met. None of those gaps are hidden in the verification recipes:
[`operations.md`](./operations.md) tells external observers what they
can confirm, and by omission what they cannot.

## Service topology

```mermaid
flowchart LR
    subgraph REG["Registrar (Namecheap)"]
        Domain["quantumssh.org<br/>delegation + DS"]
    end

    subgraph CF["DNS host + edge (Cloudflare)"]
        Zone["Authoritative zone<br/>DNSSEC ECDSA P-256"]
        Edge["Edge proxy<br/>Universal SSL<br/>HSTS"]
        Rules["Redirect Rules<br/>apex + www -> repo<br/>security.txt"]
        Mail["Email Routing<br/>security@ conduct@"]
        Zone --> Edge
        Zone --> Rules
        Zone --> Mail
    end

    subgraph GH["Source of record (GitHub)"]
        Repo["gonzafg2/quantumssh<br/>signed commits<br/>linear history"]
        Protect["Branch protection<br/>required checks<br/>signatures<br/>admin-enforced"]
        Sec["Security features<br/>Dependabot CodeQL<br/>secret scanning"]
        CI["CI workflows<br/>workspace-empty guards"]
        Pkg["GHCR packages<br/>gate image + sources"]
        Repo --> Protect
        Repo --> Sec
        Repo --> CI
        CI --> Pkg
    end

    subgraph OBS["External observers"]
        Auditor["auditor / contributor<br/>dig curl openssl gh"]
    end

    Domain -- "DS in .org" --> Zone
    Rules -- "301" --> Repo
    Mail -- "forward" --> Lead["Project lead<br/>(out of scope)"]
    Auditor -. "verifies per docs/operations.md" .-> Zone
    Auditor -. "verifies per docs/operations.md" .-> Edge
    Auditor -. "verifies per docs/operations.md" .-> Repo
```

Four parties, three operational dependencies:

- **Namecheap** holds the `.org` registration and publishes the DNSSEC
  DS record to the parent zone. Its only ongoing job is to renew the
  domain and keep the DS record current.
- **Cloudflare** hosts the authoritative DNS zone, terminates TLS at
  the edge, redirects HTTP traffic to the repository, and forwards
  inbound email to the maintainer's destination address.
- **GitHub** holds the source of record, runs the CI workflows,
  enforces branch protection, and operates the security-feature stack
  (Dependabot, CodeQL, secret scanning, push protection). Its container
  registry hosts the image the interop and systemd gates run in, and that
  image's Debian sources (§"Gate image").
- **External observers** verify all of the above using only public
  endpoints, with the recipes in [`operations.md`](./operations.md).
  The solid edges in the diagram are configuration; the dotted edges
  are verification — they are deliberately different concerns.

## Domain and DNS

### Registrar — Namecheap

The registrar's job in this project is narrow: hold the `.org`
delegation and publish the DNSSEC DS record to the parent zone.
Domain renewal is set to auto-renew. A registrar lapse would break the
redirect, invalidate the inbound email aliases, and silently take the
DNSSEC chain out of trust (the DS record in `.org` references this
zone's KSK). The standard registrar grace period applies if auto-renew
ever fails.

Decision rationale: see [ADR-0002](./adr/0002-registrar-namecheap.md).

### DNS host — Cloudflare

Cloudflare's free plan hosts the authoritative DNS zone, terminates TLS
at the edge (Universal SSL), runs the apex/`www` redirect rule, and
forwards inbound email via Email Routing. The zone is served by two
Cloudflare anycast nameservers, fixed by the free plan.

Decision rationale: see [ADR-0001](./adr/0001-dns-host-cloudflare.md).

### DNSSEC

The zone is signed end-to-end. The KSK and ZSK use ECDSA P-256
(algorithm 13), which yields short signatures and broad resolver
support. The DS record was submitted to the `.org` parent zone via the
Namecheap UI; once it propagated, the `AD` flag started returning from
validating resolvers within minutes.

Coverage caveat: Lumen / Level3 public resolvers (`4.2.2.2` and the
neighbouring `4.2.2.x` addresses) historically do not perform DNSSEC
validation. They will continue to resolve the zone correctly but will
never set the `AD` flag. This is a property of those resolvers, not the
zone, and it affects every DNSSEC-signed domain identically. Cloudflare
(`1.1.1.1`), Google (`8.8.8.8`), Quad9 (`9.9.9.9`), OpenDNS, and
Verisign all validate. See [`operations.md`](./operations.md) for the
exact `dig` invocation.

### Records reference

| Record | Name | Purpose |
|---|---|---|
| A (proxied) | `quantumssh.org` | Apex, Cloudflare anycast handles all traffic |
| CNAME (proxied) | `www` | Flattens to apex; subject to the same Redirect Rule |
| MX | `quantumssh.org` | Three Cloudflare Email Routing endpoints, priorities 11/20/44 |
| TXT (SPF) | `quantumssh.org` | `v=spf1 include:_spf.mx.cloudflare.net ~all`, auto-managed |
| TXT (DMARC) | `_dmarc` | `v=DMARC1; p=reject; rua=...` — see [Authentication posture](#authentication-posture) |
| TXT (DKIM) | `cf2024-1._domainkey` | Auto-managed by Cloudflare Email Routing |
| CAA | `quantumssh.org` | Eleven records — see [Certificate Authority Authorization](#certificate-authority-authorization) |
| DNSKEY | `quantumssh.org` | KSK + ZSK, ECDSA P-256 (algorithm 13) |
| TXT | `_release-key` | The current release-key fingerprint, DNSSEC-signed; updated at every key rotation ([ADR-0057](./adr/0057-release-signing-with-the-project-pgp-key.md)) |

Reproducing these records requires registrar and DNS-host accounts the
project does not share; the `dig` invocations to read them are in
[`operations.md`](./operations.md).

## Web endpoints

### Apex and www redirect

`https://quantumssh.org` and `https://www.quantumssh.org` return HTTP
301 to `https://github.com/gonzafg2/quantumssh`, preserving the request
path. A request for `https://quantumssh.org/issues` redirects to
`https://github.com/gonzafg2/quantumssh/issues`. The implementation is
a Cloudflare Redirect Rule (their successor to Page Rules) rather than
a static page or a GitHub Pages site, because the project does not yet
have a website and a stateless 301 is the least machinery that
satisfies the use case. When a project site exists in the future the
Redirect Rule will be disabled or replaced; the DNS records and the
proxy state can stay.

HTTP requests are upgraded to HTTPS on the **same host** first, by
Cloudflare's "Always Use HTTPS" setting, before the Redirect Rule
fires. The rule's filter is scoped to `ssl` so it does not match HTTP
traffic and bypass the upgrade; the resulting chain for an HTTP request
is two 301 hops (`http://quantumssh.org/X` → `https://quantumssh.org/X`
→ `https://github.com/gonzafg2/quantumssh/X`), with the first hop
staying on the project's own host. This shape is required for HSTS
preload-list eligibility — see
[ADR-0014](./adr/0014-hsts-preload-submitted.md).

### `security.txt`

`https://quantumssh.org/.well-known/security.txt`, and the same path on
`www`, is served by Cloudflare's `security.txt` setting, since
2026-12-04
([ADR-0105](./adr/0105-serve-security-txt-from-cloudflare-outside-the-redirect-rule.md)).
It lists the contacts, the key and the policy of
[`SECURITY.md`](../SECURITY.md), and expires on 2027-12-03. Two
Redirect Rules make room for it:

| Order | Rule | Matches | Sends to |
|---|---|---|---|
| 1 | `Redirect quantumssh.org to GitHub` | HTTPS on the apex or `www`, any path but `/.well-known/security.txt` | The repository, keeping the path |
| 2 | `security.txt: HTTP to HTTPS on the same host` | Plain HTTP for `/.well-known/security.txt` | The same URL over HTTPS |

Rule 2 exists because the setting answers before "Always Use HTTPS".
The file is unsigned: the setting has no field for a signature.

### TLS posture

TLS 1.0 and TLS 1.1 are rejected at handshake time; TLS 1.2 and TLS 1.3
are supported with modern AEAD ciphers only. The HSTS header is served
with `max-age=31536000; includeSubDomains; preload` (one year). The
domain is on the browser HSTS preload list (`hstspreload.org`
status: `preloaded` when checked on 2026-12-07). It was submitted on
2026-05-11;
browsers other than Chromium follow the list on their own cadence.

Decision rationale: the original ADR setting the header lives at
[ADR-0003](./adr/0003-hsts-preload-deferred.md); the subsequent bump
from 6-month to 1-year `max-age` is recorded in
[ADR-0012](./adr/0012-hsts-max-age-bumped-to-one-year.md); the
preload-list submission itself (and the Redirect Rule scope change
that made the domain preload-eligible) is recorded in
[ADR-0014](./adr/0014-hsts-preload-submitted.md), which together with
ADR-0012 fully supersedes ADR-0003.

The certificate is part of Cloudflare's Universal SSL pool; the current
chain is from Let's Encrypt, but Cloudflare may rotate the issuing CA
across renewals among the authorities listed in
[Certificate Authority Authorization](#certificate-authority-authorization)
below. [`operations.md`](./operations.md) has the `openssl s_client`
invocation that prints the live cert.

### Certificate Authority Authorization

The project's explicit CAA records authorise Let's Encrypt and Google
Trust Services. Cloudflare auto-injects six additional records covering
the CAs it may rotate to for Universal SSL renewals (Sectigo, DigiCert,
SSL.com, each for both `issue` and `issuewild`). The effective policy
is a whitelist of five well-known CAs. An IODEF mailto record routes
CAA-violation notifications to `security@quantumssh.org`.

Decision rationale (keeping the auto-injected pool): see
[ADR-0007](./adr/0007-caa-whitelist-includes-cloudflare-pool.md).

## Email

### Inbound aliases

Two aliases accept mail under the project domain:

- `security@quantumssh.org` — embargoed security disclosures
  ([`SECURITY.md`](../SECURITY.md) is authoritative on the process)
- `conduct@quantumssh.org` — Code of Conduct reports
  ([`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md))

Both are configured through Cloudflare Email Routing and forwarded to
the project lead's verified destination address. The project does not
operate its own mail server. There is no shared inbox and no
out-of-hours coverage beyond the maintainer's availability. Each
security report is recorded as a draft GitHub security advisory
([`SECURITY.md`](../SECURITY.md), "How we handle a report").

### Authentication posture

DMARC is published with `p=reject` and an aggregate-reporting URI.
DMARC-compliant receivers are instructed to reject mail that fails
alignment under `quantumssh.org` outright; `p=reject` is a policy
*request* and enforcement varies across the receiver ecosystem (major
mailbox providers honour it, some legacy mailservers ignore DMARC
entirely). SPF and DKIM records are auto-managed by Cloudflare Email
Routing for the receiving side.

Decision rationale: the original observation-window stance at `p=none`
is recorded in [ADR-0004](./adr/0004-dmarc-p-none-monitoring.md); the
subsequent tightening directly to `p=reject` (skipping the
intermediate `p=quarantine` step that ADR-0004 had contemplated, on
the grounds that the project sends no outbound mail) is recorded in
[ADR-0013](./adr/0013-dmarc-tightened-to-p-reject.md).

## Identity and signing

### Project PGP key

The project security PGP key is published at
[`keys/security.asc`](../keys/security.asc) and its fingerprint is
recorded in [`SECURITY.md`](../SECURITY.md). The key is Ed25519 for
sign and cert, with a Curve25519 subkey for encryption, and expires two
years from issue. Rotation is reminded 60 and 30 days before expiry.

Decision rationale (the two-year expiry): see
[ADR-0005](./adr/0005-pgp-key-two-year-expiry.md).

The same key's primary signs release tags and each release's
`SHA256SUMS`
([ADR-0057](./adr/0057-release-signing-with-the-project-pgp-key.md)).
[`keys/release-keys.txt`](../keys/release-keys.txt) is the pin set of
release keys with their roles, and `_release-key.quantumssh.org`
publishes the current fingerprint through a credential other than the
repository's.

Fingerprint verification, key import, and the embargoed-disclosure
workflow itself are documented in [`SECURITY.md`](../SECURITY.md) and
in the "Project PGP key" section of [`operations.md`](./operations.md).

### Commit signing

Commit signatures are produced by an SSH key (Ed25519), not a GnuPG
key. The same SSH key is used for authenticating to GitHub, so the
trust root is a public artefact already exposed at
`api.github.com/users/<maintainer>/ssh_signing_keys`. PGP is the
project's tool for embargoed-disclosure encryption and, since
[ADR-0057](./adr/0057-release-signing-with-the-project-pgp-key.md),
for signing release tags and `SHA256SUMS`. Commits stay on SSH.

Decision rationale (SSH-not-GPG): see
[ADR-0006](./adr/0006-commit-signing-ssh-not-gpg.md).

External signature verification is documented in
[`operations.md`](./operations.md).

## Repository hardening

### Branch protection on `main`

The `main` branch enforces signed commits, linear history, all CI
status checks passing, and merges only via pull request. It does not
require human approving reviews. Force pushes are disallowed, deletion
is disallowed, and admins are not exempt (`enforce_admins` is `true`).

Decision rationale (the zero approving-reviews configuration during
solo maintainership): see
[ADR-0008](./adr/0008-branch-protection-zero-required-reviews.md).

### Tag rulesets on `v*`

Two repository rulesets protect release tags
([ADR-0053](./adr/0053-release-workflow.md) §4). Bypass actors apply to
a whole ruleset, not to one rule, so each rule set sits in its own:

| Ruleset | Rules | Bypass |
|---|---|---|
| `v* tags: only the admin creates them (ADR-0053 §4)` | `creation` | The repository admin role |
| `v* tags: never moved or deleted, no bypass (ADR-0053 §4)` | `update`, `deletion` | None |

`rehearsal-*` tags are outside both, so a rehearsal's tag and draft can
be deleted afterwards.

### Immutable releases

The repository's immutable-releases setting is on since 2026-11-04
([ADR-0054](./adr/0054-release-artifact-integrity.md) §5). A published
release's tag and assets are locked, and GitHub attaches a release
attestation that `gh release verify` and `gh release verify-asset`
check. `v0.1.0`, published before the setting, stays mutable.
`gh api repos/gonzafg2/quantumssh/immutable-releases` reads it back.

### Required status checks

Seven CI contexts must report success before a PR can merge
([ADR-0031](./adr/0031-required-status-checks-commit-lint-and-openssh-interop.md),
[ADR-0081](./adr/0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md)):

- `build (ubuntu-latest)` — formats, lints, tests, and builds on Linux,
  builds every fuzz target and replays its seeds and regressions
  ([ADR-0060](./adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)),
  and runs the stack-residue tests by name in the dev and the release
  profile, and the transport ciphers' again with the software AES
  backend
  ([ADR-0061](./adr/0061-wipe-the-stack-below-the-transport-ciphers.md),
  [ADR-0075](./adr/0075-wipe-the-stack-below-the-key-exchange-derivation-and-host-key.md))
- `build (macos-latest)` — same on macOS
- `cargo deny` — license, advisories, sources, and bans
- `commit-lint` — every commit subject in the PR follows Conventional Commits
- `openssh-interop` — the OpenSSH conformance suite, every case of
  `tests/interop/CASES.md` against a stock client
  ([ADR-0020](./adr/0020-phase-1-ci-openssh-interop-gate.md),
  [ADR-0062](./adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md))
- `reproducible (x86_64-unknown-linux-musl)` and
  `reproducible (aarch64-unknown-linux-musl)` — each builds its tarball
  on the release's runner and in the rebuild container, and requires
  the same bytes
  ([ADR-0081](./adr/0081-a-pull-request-check-compares-a-runner-build-with-a-container-rebuild.md))

The full configuration is readable via `gh api` (see
[`operations.md`](./operations.md) for the invocation).

`interop.yml`'s `gate-image` job, which verifies the gate image before
`openssh-interop` runs it, is deliberately not required. If it fails,
`openssh-interop` is skipped, and GitHub counts a skipped job as passing.
The same verification runs in `build (ubuntu-latest)`, which is required
and fails instead ([ADR-0059](./adr/0059-gate-image-published-to-ghcr.md)
§4).

### Security features

Server-side, the repository runs:

- **Dependabot** vulnerability alerts and automated security updates
- **CodeQL** default setup (Rust + GitHub Actions analysis)
- **Secret scanning** with push protection
- **GitGuardian** account-level scan on every PR
- **`cargo-deny`** action on every PR
- **`cargo-audit`** on a weekly cron (Mondays 06:00 UTC)
- **OpenSSF Scorecard** of `main`, weekly and on every push, published
  to scorecard.dev and uploaded to code scanning; a signal, not a
  required check ([ADR-0086](./adr/0086-run-openssf-scorecard-on-main-and-publish-its-results.md))

All of these are configured to fail loud, not silent. During Phase 0
the cron and the PR action were gated by lightweight predicates while
the workspace was still empty; the predicates remain in the workflows
and are inert now that it has members (see
[CI guard implementation note](#ci-guard-implementation-note)).

### What the maintainer follows

The automation above covers the crates in `Cargo.lock` and the pinned
toolchain. Beyond it, the maintainer follows:

- Rust's security announcements;
- OpenSSH's release announcements, since the conformance suite runs a
  stock OpenSSH client
  ([ADR-0062](./adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md));
- the GitHub releases and advisories of the repositories of `ml-kem`,
  `ml-dsa` and the dalek crates.

This list records what is followed today. It sets no cadence.

### Access and credentials

The project has one maintainer, who holds every account and key below.

| Account, key or secret | What it can do | Decided in |
|---|---|---|
| The maintainer's GitHub account | Administers the repository: settings, branch protection, rulesets and security advisories. Its admin role is the only one that may create `v*` tags | [ADR-0008](./adr/0008-branch-protection-zero-required-reviews.md), [ADR-0053](./adr/0053-release-workflow.md) §4 |
| Commit-signing SSH key (Ed25519) | Signs every commit, and authenticates to GitHub | [ADR-0006](./adr/0006-commit-signing-ssh-not-gpg.md) |
| Project PGP key | Decrypts reports sent to `security@`; its primary signs release tags and each `SHA256SUMS` | [ADR-0005](./adr/0005-pgp-key-two-year-expiry.md), [ADR-0057](./adr/0057-release-signing-with-the-project-pgp-key.md) |
| Cloudflare account | The DNS zone, `_release-key` included, TLS, the Redirect Rules, `security.txt` and Email Routing | [ADR-0001](./adr/0001-dns-host-cloudflare.md), [ADR-0057](./adr/0057-release-signing-with-the-project-pgp-key.md), [ADR-0105](./adr/0105-serve-security-txt-from-cloudflare-outside-the-redirect-rule.md) |
| Namecheap account | The `.org` registration and the DS record | [ADR-0002](./adr/0002-registrar-namecheap.md) |
| Each workflow's `GITHUB_TOKEN` | What its job declares. Only `gate-image.yml`'s `publish` job, on `main`, can write packages | [ADR-0059](./adr/0059-gate-image-published-to-ghcr.md) |
| `CLAUDE_CODE_OAUTH_TOKEN` | Runs the Claude reviewer (`claude-code-review.yml`, `claude.yml`) | [ADR-0033](./adr/0033-proof-of-review-for-every-automated-reviewer.md) |
| `OPENCODE_GO_API_KEY`, `DEEPSEEK_API_KEY` | Run the opencode reviewer | [ADR-0032](./adr/0032-opencode-reviewer-provider-model-variable-and-proof-of-review.md), [ADR-0049](./adr/0049-opencode-reviewer-on-a-pinned-opencode-2-cli.md) |
| The Codex cloud GitHub App | Reviews pull requests. It holds repository write permission, which the project does not use | [ADR-0037](./adr/0037-codex-reviews-via-chatgpt-github-app.md) |
| GitGuardian | Scans every pull request for secrets, at the account level | [Security features](#security-features) |
| Zenodo's GitHub integration | Archives each published release and mints its DOI | [RFC-0017](./rfcs/0017-alpha-distribution.md) |
| The Homebrew tap `gonzafg2/homebrew-quantumssh` | Holds no secret; the maintainer bumps it by hand | [ADR-0056](./adr/0056-homebrew-tap.md) |

The yearly security posture review in the
[calendar](#calendar-of-time-bound-actions) goes through this table.

## Build and CI scaffolding

### Gate image

The OpenSSH interop gate and the systemd test run in one image, built by
`.github/workflows/gate-image.yml` and pinned by digest in
`.github/workflows/interop.yml` and `tests/systemd/run_in_docker.sh`
([ADR-0059](./adr/0059-gate-image-published-to-ghcr.md)).

| Package | Contents | First published |
|---|---|---|
| `ghcr.io/gonzafg2/quantumssh-gate` | OCI index, `linux/amd64` and `linux/arm64`: Debian forky at the ADR-0048 snapshot with `openssh-client` 1:10.6p1-1 | `sha256:88a4c0e6…`, from `c07b43e`, 2026-11-06 |
| `ghcr.io/gonzafg2/quantumssh-gate-sources` | The Debian source package of everything in the gate image, tagged `sha256-<hex of the gate index digest>` | `sha256:43444e37…`, same run |

- **Visibility.** Both packages are public. GHCR created them private on
  first publish, and the project lead made them public by hand on
  2026-11-06. That setting lives only in GitHub, not in the repository.
- **Access.** Each package inherits its access from this repository.
  Only `gate-image.yml`'s `publish` job, on `main`, holds
  `packages: write`, `id-token: write` and `attestations: write`.
- **Retention.** No version is deleted while a commit on `main` or a
  release tag pins it, so old commits and release tags can still be
  rerun.
- **Trust.** It comes from the attestation, not from the registry. Any
  workflow in the repository that holds `packages: write` could push to
  the package. `tests/gate-image/verify.sh` accepts only a digest that
  `gate-image.yml` attested on `refs/heads/main`.
- **Bump.** A bump takes two PRs (ADR-0059 §5):
  1. the first moves the pin in `tests/gate-image/Dockerfile`; on
     merge, `gate-image.yml` publishes the new image;
  2. the second moves the digest in both files.

### Fuzzing

The fuzz targets live in `fuzz/`, a package with its own workspace and
lockfile, outside the root workspace ([ADR-0060](./adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)).

- **Toolchain.** cargo-fuzz, pinned in `scripts/fuzz-prepare.sh`, builds
  with `--sanitizer none` on the toolchain `rust-toolchain.toml` pins.
- **Dependencies.** `scripts/align-fuzz-lock.py` aligns every package
  `fuzz/Cargo.lock` shares with the root `Cargo.lock` before each build.
  `deny.yml` checks the fuzz package against the same `deny.toml`, which
  carries an NCSA exception for `libfuzzer-sys` only.
- **Runs.** `fuzz.yml` fuzzes each target for 60 seconds on PRs that
  touch the code or the root manifests, and for 20 minutes daily on
  `main`. It is not a required check.
- **Corpus.** The corpus is kept in the Actions cache, one new entry per
  daily run.
- **Findings.** A finding is encrypted to the security key by
  `scripts/fuzz-run.sh`.
- **Seeds and fixtures.** They are written by `scripts/fuzz-seeds.py`.

### Workspace topology

The `Cargo.toml` at the repo root is a workspace manifest whose
`members` are `crates/quantumssh-core` and `crates/quantumssh`
([ADR-0017](./adr/0017-phase-1-workspace-topology-two-crates-flat.md)).
During Phase 0 it was `members = []` with no Rust source code; the
workspace-level structural decisions were locked in ahead of the first
crate so Phase 1 inherited them without retrofitting. The CI workflows
guarded against Cargo's refusal to operate on an empty manifest until
the first crate landed; the guards self-disabled on that event and stay
in the workflows, inert.

Decision rationale (shipping the virtual manifest in Phase 0): see
[ADR-0009](./adr/0009-workspace-no-members-during-phase-0.md).

### Toolchain and edition

The workspace pins `resolver = "3"`, `edition = "2024"`, and
`rust-version = "1.92"`. The `rust-toolchain.toml` pins an exact stable
release, which every CI job reads
([ADR-0039](./adr/0039-rust-toolchain-pinned-to-exact-release.md)).
Workspace lints set `unsafe_code = "forbid"`
([ADR-0018](./adr/0018-phase-1-unsafe-code-forbid-workspace.md)),
inherited by both crates: there is no per-block opt-in, `#[allow]`
cannot override it, and first-party `unsafe` would need a superseding ADR — per
the "memory-safe by construction" commitment in `README.md`.

Decision rationale (the specific resolver / edition / MSRV pinning):
see [ADR-0010](./adr/0010-toolchain-pinning-resolver-3-edition-2024-msrv-1-92.md).

### CI guard implementation note

Each of the three workflows that ran a Cargo subcommand during Phase 0
(`ci.yml`, `deny.yml`, `audit.yml`) is gated by a small predicate, but
the predicates are not the same across them: they match the actual
failure mode of the Cargo command they protect. `interop.yml`, added in
M5 once the workspace had members, runs `cargo build` with no guard.

- `ci.yml` and `deny.yml` are gated on **`workspace.members` being
  non-empty**, read from `Cargo.toml` with the standard-library
  `tomllib` module. These workflows run `cargo fmt`, `cargo clippy`,
  `cargo test`, `cargo build`, and `cargo-deny` — all of which refuse
  to operate on a virtual manifest with no members.
- `audit.yml` is gated on **`Cargo.lock` being present**, via a
  one-line bash test. `cargo-audit` scans the lockfile rather than
  the manifest, so it cares about the lockfile's existence rather
  than the workspace's member list.

Both predicates self-disable when their respective condition resolves;
neither requires a workflow edit at the Phase 0 → Phase 1 transition.

Decision rationale (why two narrow predicates rather than one shared
mechanism): see [ADR-0011](./adr/0011-ci-guards-workspace-state.md).

## Calendar of time-bound actions

| Date | Event |
|---|---|
| 2027-05-10 | Annual security posture review |
| 2027-11-03 | `security.txt`: renew `Expires` in Cloudflare, 30 days before it passes ([ADR-0105](./adr/0105-serve-security-txt-from-cloudflare-outside-the-redirect-rule.md)) |
| 2027-12-03 | `security.txt` expires |
| 2028-03-10 | PGP rotation: 60-day warning before expiry |
| 2028-04-09 | PGP rotation: 30-day final warning |
| 2028-05-09 | Project PGP key expires |
| Quarterly | TLS cert is renewed automatically by Cloudflare (Let's Encrypt 90-day cadence); no maintainer action required |

The HSTS preload submit-or-skip decision originally targeted for
2026-07-10 was resolved ahead of schedule on 2026-05-11 by
[ADR-0014](./adr/0014-hsts-preload-submitted.md) (submitted to the
preload list).

Material changes to any of these dates, or new entries, are reflected
in `CHANGELOG.md` and announced via the `security` label on the issue
tracker.

## What this document does not cover

- **Verification commands** for any of the configurations above:
  [`operations.md`](./operations.md).
- **Decision rationale** for each non-obvious configuration: the
  Architecture Decision Records under [`docs/adr/`](./adr/), cited
  inline above.
- **Embargoed-disclosure process**, PGP fingerprint, response targets,
  scope and exclusions: [`SECURITY.md`](../SECURITY.md).
- **Governance**, license commitments, maintainer-team transition
  criteria, the RFC-vs-ADR boundary: [`GOVERNANCE.md`](../GOVERNANCE.md).
- **Project vision** and the "Open source, really" commitments:
  [`README.md`](../README.md) (English),
  [`MANIFIESTO.es.md`](../MANIFIESTO.es.md) (Spanish).
- **Threat model**: [`docs/threat-model.md`](./threat-model.md)
  (substantive; structural changes go through the RFC process).
- **Contribution workflow**, DCO sign-off, commit conventions:
  [`CONTRIBUTING.md`](../CONTRIBUTING.md).
- **Per-record DNS step-by-step or registrar / DNS-host panel
  walk-throughs**: not public. This document states what is
  configured; reproducing it requires accounts the project does not
  share.

## Change log of this document

Material changes to the configurations described above are recorded in
`CHANGELOG.md` under the relevant section. Drift between this document
and externally observable reality should be reported via the embargoed
channel in [`SECURITY.md`](../SECURITY.md) — divergence between
documented and deployed state is itself meaningful information.

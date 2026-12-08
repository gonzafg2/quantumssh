# ADR 0105: Serve `security.txt` from Cloudflare, outside the Redirect Rule

- **Status:** Accepted
- **Date:** 2026-12-08 (accepted by the project lead; drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Supersedes the filter expression and the target of the Redirect Rule in [ADR-0014](0014-hsts-preload-submitted.md) §1. The rest of ADR-0014 stands: the `ssl` clause, the two-hop chain for HTTP, and the preload submission.
  - [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) defines the file.
  - Prepares the audit applications of [ADR-0085](0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md); roadmap [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - Documented state: [`docs/infrastructure.md`](../infrastructure.md) §"Web endpoints"; checks in [`docs/operations.md`](../operations.md).

## Context

OSTIF's audit-preparation guide asks a project for a private reporting
channel and a published policy, and suggests mirroring the policy at
`/.well-known/security.txt` ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)).
The project has both, in [`SECURITY.md`](../../SECURITY.md). Its domain
redirects every HTTPS request to the repository (ADR-0014), so until
2026-12-04 that path returned 301 like any other.

On 2026-12-04 the project lead turned on Cloudflare's `security.txt`
setting for the zone. Cloudflare evaluates the Redirect Rule first, so
the path still returned 301. The same day, the rule's expression gained
an exclusion of the path. No file in the repository recorded either
change.

A pass over OSTIF's guide on 2026-12-07 found two more problems:

- The rule's target had become a static URL, so every path went to the
  repository's root. ADR-0014 and `docs/infrastructure.md` say the path
  is kept. No record says when the target changed.
- Cloudflare's setting answers plain HTTP with 200, before "Always Use
  HTTPS" upgrades the request. RFC 9116 §3 requires the `https` scheme.

The project lead chose on 2026-12-07 to keep the path again, and to
send plain HTTP for the file to HTTPS on the same host. Both were set
that day.

The review of this ADR found a third problem: the file named only the
apex as its `Canonical` URI, although it is served on `www` too. RFC
9116 §2.5.2 says a file retrieved from a URI that no `Canonical` field
lists "SHOULD NOT be trusted". A second `Canonical` field, for `www`,
was added on 2026-12-07.

## Decision

### 1. The file

Cloudflare's `security.txt` setting serves the file on the apex and on
`www`. Its fields:

| Field | Value |
|---|---|
| `Contact` | `mailto:security@quantumssh.org` |
| `Contact` | `https://github.com/gonzafg2/quantumssh/security/advisories/new` |
| `Encryption` | `https://raw.githubusercontent.com/gonzafg2/quantumssh/main/keys/security.asc` |
| `Policy` | `https://github.com/gonzafg2/quantumssh/blob/main/SECURITY.md` |
| `Preferred-Languages` | `en, es` |
| `Canonical` | `https://quantumssh.org/.well-known/security.txt` |
| `Canonical` | `https://www.quantumssh.org/.well-known/security.txt` |
| `Expires` | `2027-12-03T00:00:00Z` |

- **It follows `SECURITY.md`.** When a contact or the key changes, the
  file changes in the same step. `SECURITY.md` stays the policy.
- **Every host that serves it is a `Canonical` URI.** A host added to
  the zone that serves the file adds its URI to the field.
- **It is unsigned.** The setting has no field for a signature. RFC 9116
  §2.3 recommends an OpenPGP cleartext signature but does not require
  one. The `Encryption` and `Policy` fields point into the repository,
  where `SECURITY.md` prints the key's fingerprint.
- **It is renewed before it expires.** RFC 9116 §2.5.5 recommends an
  `Expires` less than a year ahead. The calendar in
  `docs/infrastructure.md` carries a reminder 30 days before.

### 2. Two Redirect Rules

Cloudflare evaluates them in this order:

| Order | Name | Filter expression | Target (dynamic, 301, query string dropped) |
|---|---|---|---|
| 1 | `Redirect quantumssh.org to GitHub` | `(http.host eq "quantumssh.org" or http.host eq "www.quantumssh.org") and ssl and http.request.uri.path ne "/.well-known/security.txt"` | `concat("https://github.com/gonzafg2/quantumssh", http.request.uri.path)` |
| 2 | `security.txt: HTTP to HTTPS on the same host` | `(http.host eq "quantumssh.org" or http.host eq "www.quantumssh.org") and not ssl and http.request.uri.path eq "/.well-known/security.txt"` | `concat("https://", http.host, http.request.uri.path)` |

- **Rule 1 keeps ADR-0014's `ssl` clause.** "Always Use HTTPS" still
  upgrades every other HTTP request on the same host first, which HSTS
  preload requires. Its target keeps the path again, as ADR-0014
  states.
- **Rule 2 exists because Cloudflare's setting answers before "Always
  Use HTTPS".** Its single hop stays on the same host.
- **A change to either rule** is a new ADR that supersedes this
  section, as this one supersedes ADR-0014 §1's expression.

## Consequences

### Positive

- A researcher or a scanner that looks in the standard place finds the
  contacts, the key and the policy.
- Every other path redirects as documented again: `/issues` reaches the
  repository's issues.
- The HTTP chain keeps its first hop on the project's host.
  `hstspreload.org` reported no errors after both rules were set.

### Negative

- The file lives in Cloudflare's account, not in the repository. A
  drift between it and `SECURITY.md` shows only when someone runs the
  check in `docs/operations.md`.
- The file is unsigned.
- Two rules must stay in step. Removing rule 2 brings back the plain
  HTTP answer with no other sign.

### Neutral

- `SECURITY.md` says `quantumssh.org` is not a second channel for the
  key's fingerprint, because it redirects to the repository. That
  stays true: the file points back to the repository for the key.
- `hstspreload.org` now reports the domain as `preloaded`. ADR-0014
  recorded `pending`.

## Alternatives considered

### Alternative 1: serve the file from a Worker or a Pages site

It would keep the file's text in the repository. Not chosen: it adds a
deployment to a domain that has none, for a file of eight lines.

### Alternative 2: redirect the path to `SECURITY.md`

RFC 9116 §3 allows a redirect. Not chosen: the target is not in the
file's format, so tools that parse the file would find nothing.

### Alternative 3: no `security.txt`

The guide calls it optional. Not chosen: the domain exists, and the
file costs one setting.

### Alternative 4: leave plain HTTP answering 200

Browsers would still use HTTPS, because the domain is preloaded. Not
chosen: RFC 9116 §3 requires HTTPS, and other clients do not read the
preload list.

## Verification

- `curl -s https://quantumssh.org/.well-known/security.txt` prints the
  fields of §1, and the same URL on `www` prints them too, both
  `Canonical` lines included.
- `curl -sI http://quantumssh.org/.well-known/security.txt` answers 301
  to the same URL over HTTPS.
- `curl -sI https://quantumssh.org/issues` answers 301 to
  `https://github.com/gonzafg2/quantumssh/issues`.
- `curl -sS 'https://hstspreload.org/api/v2/preloadable?domain=quantumssh.org'`
  reports no errors.

`docs/operations.md` carries these commands.

## Links

- Decision source: OSTIF's
  [best-practices guide](https://github.com/ostif-org/best-practices-guide),
  chapter 2; Cloudflare's
  [`security.txt` documentation](https://developers.cloudflare.com/security-center/infrastructure/security-file/).
- Related ADRs: ADR-0001, ADR-0012, ADR-0014, ADR-0085.

# ADR 0096: Freeze `v0.4.3` for the independent audit

- **Status:** Accepted; superseded by [ADR-0099](0099-freeze-v0.4.4-for-the-independent-audit.md), which freezes `v0.4.4`
- **Date:** 2026-12-05 (accepted with the implementing PR [#375](https://github.com/gonzafg2/quantumssh/pull/375); drafted 2026-12-05)
- **Deciders:** Project lead
- **Related:**
  - Names the commit that [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §3 freezes for stage 2: "A tag on `main` that includes stage 1's fixes".
  - It is the tag [ADR-0088](0088-contact-ostif-once-the-tag-for-the-audit-exists.md) waits for before OSTIF is contacted.
  - Stage 1's report comes later, when [ADR-0084](0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) §5 allows.
  - The one stage-1 finding left out of it, A3-02, waits on [RFC-0024](https://github.com/gonzafg2/quantumssh/pull/366) and ADR-0094.
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

RFC-0023 §3 freezes "a tag on `main` that includes stage 1's fixes" for
the independent audit. It leaves open which tag. Changes merged during
the audit are outside it, and the audit's report says so.

Stage 1, the AI-assisted review of `v0.4.0`, is triaged. Every finding
that holds at Low or above is fixed in a release, except one:

- **The five with an advisory:** fixed in `0.4.2` (2026-12-05). All five
  advisories are published.
- **A1-01 and M-01:** fixed in `0.4.3` (2026-12-05), by #371 and #370
  (ADR-0095).
- **The other findings at Low or above:** fixed in `0.4.2` by ordinary
  pull requests.
- **The Informational findings:** stage 1's report answers each one
  (ADR-0084 §4).
- **A3-02, Low, holds but is not fixed.** Its fix makes the account-mode
  network server join a kernel session keyring of its own. That
  broadens RFC-0021's "Its use", which needs a new RFC (ADR-0052):
  - RFC-0024, a draft in #366, opened on 2026-12-04;
  - its 14-day comment period ends around 2026-12-18;
  - its implementing ADR is ADR-0094.

Waiting for A3-02 would mean RFC-0024's comment period, its
implementation and a `0.4.4` release. The funding applications would
wait as long: OSTIF waits for this tag (ADR-0088), and the other
applications describe the commit to be audited.

## Decision

We will freeze **`v0.4.3`** for the independent audit:
- tag object `daf6ce99c8d1ffa34109a3f43d71b431c7eff019`;
- commit `a1ae74b25ccc9efdf897c62fff076ae7b53ca3a9`;
- released on 2026-12-05, with its Linux tarballs rebuilt to the same
  bytes before signing (RFC-0022).

`docs/audits/scope.md` names it as stage 2's commit, in place of its
"TBD". No file in scope was added, moved or removed since `v0.4.0`, so
the scope's paths hold for both stages.

- **A3-02 stays in the frozen code.** Stage 1's report lists it as
  holding, with its fix pending under RFC-0024. The auditor receives
  that report (RFC-0023 §3), so A3-02 is known before the audit starts.
- **Later changes are outside the audit.** That includes A3-02's fix and
  any `0.4.x` after `0.4.3`. The audit's report says so, as RFC-0023 §3
  requires.
- **The applications name `v0.4.3`.**
  - OSTIF is contacted now (ADR-0088).
  - Sovereign Tech Resilience and OTF's applications name `v0.4.3` as
    the commit to audit.
- **A funder may scope a later commit.** If a program asks for a newer
  one, a superseding ADR names it.

## Consequences

### Positive

- The applications can go out now, not after RFC-0024's window and
  another release.
- The frozen commit is a published release that anyone can verify and
  rebuild.

### Negative

- The audited code still has A3-02. The auditor may report it again; its
  answer is the fix under RFC-0024.
- Fixes merged after `v0.4.3` are not audited unless a funder scopes a
  later commit.

### Neutral

- `0.5.0` still comes after the audit (RFC-0023 §3).

## Alternatives considered

### Alternative 1: wait for A3-02's fix and freeze `0.4.4`

Every stage-1 finding that holds would be fixed in the frozen code. It
was not chosen. It delays every application by RFC-0024's comment
period, the implementation and a release, for one Low finding that
stage 1's report already discloses.

### Alternative 2: freeze `v0.4.2`

All five advisories' fixes are in it. It was not chosen, because it
lacks the fixes for A1-01 and M-01, which `v0.4.3` has.

## Links

- The release: <https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.3>
- Related ADRs: ADR-0084, ADR-0085, ADR-0088, ADR-0094 (Proposed).

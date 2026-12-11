# ADR 0099: Freeze `v0.4.4` for the independent audit

- **Status:** Accepted; two bullets of its Decision, "The applications name `v0.4.4`" and "if a program asks for a newer commit, an ADR that supersedes this one names it", are superseded by [ADR-0108](0108-post-quantum-user-keys-merge-before-0.5.0-and-the-applications-name-the-latest-release.md) §2 (RFC-0027 §3). The rest stands until a program accepts an application
- **Date:** 2026-12-07 (accepted with the implementing PR [#396](https://github.com/gonzafg2/quantumssh/pull/396); drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Supersedes [ADR-0096](0096-freeze-v0.4.3-for-the-independent-audit.md), which froze `v0.4.3`.
  - Names the commit that [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §3 freezes for stage 2: "A tag on `main` that includes stage 1's fixes".
  - It is the tag the applications of [ADR-0085](0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md) and [ADR-0088](0088-contact-ostif-once-the-tag-for-the-audit-exists.md) name. None has gone out yet.
  - [RFC-0025](../rfcs/0025-post-quantum-user-keys.md)'s sequencing names ADR-0096 as the ADR a later commit supersedes. That is now this ADR.
  - Stage 1's report: [`docs/audits/ai-review/report-v0.4.0.md`](../audits/ai-review/report-v0.4.0.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

ADR-0096 froze `v0.4.3` so that the funding applications would not
wait for A3-02's fix. Its first alternative, freezing `0.4.4`, was
rejected only for that wait: RFC-0024's comment period, the
implementation and a release.

That wait is over, and no application has been sent:
- RFC-0024 was accepted in
  [#366](https://github.com/gonzafg2/quantumssh/pull/366), with its
  comment period shortened by the project lead;
- A3-02 (AIR-012) was fixed in
  [#391](https://github.com/gonzafg2/quantumssh/pull/391), under
  ADR-0094;
- the eleven Informational rows of stage 1's report were fixed too
  ([#376](https://github.com/gonzafg2/quantumssh/issues/376));
- `0.4.4` shipped all twelve fixes on 2026-12-07.

`v0.4.3` has none of the twelve. From `v0.4.3` to `v0.4.4`, 17 files
in scope change or are added, in five of its six areas, among them:
- the account-mode privilege boundary: `account_mode.rs`,
  `launcher/runtime.rs` and `session_helper.rs`;
- release integrity: `release.yml`, `verify-release.sh`, and two new
  scripts that it runs.

Under ADR-0096, none of that would be audited.

## Decision

We will freeze **`v0.4.4`** for the independent audit:
- tag object `2696a1b68a611c28ec765a1ad2ce947f1250a61f`;
- commit `1dcfb46408fc310806f2b8a94d2c37f651a5de4e`;
- released on 2026-12-07, with its Linux tarballs rebuilt to the same
  bytes before signing (RFC-0022).

`docs/audits/scope.md` names it as stage 2's commit, in place of
`v0.4.3`.

- **Area 6 adds two scripts** that `verify-release.sh` runs:
  - `scripts/release/check-gate-records.sh`, the gates' records
    (AIR-027);
  - `scripts/release/release-notes.sh`, the draft's notes (ADR-0098).

  No other file in scope was added, moved or removed since `v0.4.0`.
- **Each area states two line counts:** stage 1's, at `v0.4.0`, and
  stage 2's, at `v0.4.4`. The scope grows from 22,512 lines to 24,126.
- **Each area lists the decisions taken since `v0.4.0`** that govern
  its code: ADR-0090 to ADR-0095, ADR-0097, ADR-0098 and RFC-0024.
- **Every stage-1 finding that holds is fixed in the frozen code,
  except AIR-006.** It is Informational, and was closed with no code
  change because #371 bounds it. The auditor receives stage 1's report
  (RFC-0023 §3), which links each fix's pull request and says why
  AIR-006 was closed.
- **The applications name `v0.4.4`.**
- **The rest of ADR-0096 holds:**
  - later changes are outside the audit, and the audit's report says
    so (RFC-0023 §3);
  - if a program asks for a newer commit, an ADR that supersedes this
    one names it.

## Consequences

### Positive

- The auditor reads the privilege boundary and the release checks as
  they ship, not as they were before the stage-1 fixes.
- Of stage 1's findings that hold, only AIR-006 is in the audited code,
  and stage 1's report says why, so the auditor need not report the
  others again.

### Negative

- The applications wait for this ADR's pull request.
- The audit covers 348 more lines than at `v0.4.3`, which a quote may
  price.

### Neutral

- `0.5.0` still comes after the audit (RFC-0023 §3).
- The `0.4.4` entry of `CHANGELOG.md` says the audit reviews `v0.4.3`.
  It stays as released; this ADR records the change.

## Alternatives considered

### Alternative 1: keep `v0.4.3` (ADR-0096)

It was not chosen. ADR-0096's reason, the wait for A3-02's fix, no
longer applies. Keeping `v0.4.3` would leave the twelve fixes
unaudited, among them a change to the privilege boundary.

### Alternative 2: freeze `main` after `0.4.4`

It was not chosen. RFC-0023 §3 freezes a tag, and a release is one
that anyone can verify and rebuild. `main` after `0.4.4` holds only
documentation.

## Links

- The release: <https://github.com/gonzafg2/quantumssh/releases/tag/v0.4.4>
- Related ADRs: ADR-0084, ADR-0085, ADR-0088, ADR-0094, ADR-0096, ADR-0098.

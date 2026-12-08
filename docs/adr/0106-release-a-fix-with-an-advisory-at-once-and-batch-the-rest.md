# ADR 0106: Release a fix with an advisory at once, and batch the rest

- **Status:** Accepted
- **Date:** 2026-12-08 (accepted by the project lead; drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Answers, for stage 2 and after, the unresolved question "Releases between the stages" of [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md).
  - Works within [`SECURITY.md`](../../SECURITY.md)'s response targets and its rule for publishing an advisory.
  - The release that carries the audit's fixes, `0.5.0`: [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) and [ADR-0104](0104-the-user-key-window-opens-after-0.5.0.md). The severity scale: [ADR-0084](0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) §3.
  - Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

> **Post-acceptance errata** (per [ADR-0015](0015-permit-annotated-errata-in-adrs.md)):
>
> - **2026-12-08** ([PR #410](https://github.com/gonzafg2/quantumssh/pull/410)):
>   The Context dated the three stage-1 releases by their changelog
>   headings, which date the release commit (2026-12-04, 2026-12-05,
>   2026-12-06), and called them "three consecutive days". They were
>   published on 2026-12-05 (`0.4.2` and `0.4.3`) and 2026-12-07
>   (`0.4.4`), as the stage-1 report and ADR-0099 state. Corrected to the
>   publication dates. The decision does not change.

## Context

RFC-0023 left one question open: whether stage 1's fixes ship as
`0.4.x` patch releases or wait for one release, decided by the
maintainer per finding. Stage 1 shipped them in three releases,
published between 2026-12-05 and 2026-12-07:

- `0.4.2` (2026-12-05): the fixes with an advisory, five of them, and
  the others confirmed by then;
- `0.4.3` (2026-12-05): two Low fixes, no advisory;
- `0.4.4` (2026-12-07): one Low and eleven Informational fixes, no
  advisory.

Each release had its reason, but no rule was written. OSTIF's
audit-preparation guide asks projects to cut down on releases where
possible, so that users get more fixes in fewer updates. Stage 2's
findings will arrive from an outside auditor, on a date no one can
promise, and the rule is easier to set before they do.

`SECURITY.md` already fixes what a reporter is owed: a first patch,
mitigation or update within 14 days, and an advisory published with
the release that fixes the issue, or when the embargo ends. Whether a
finding gets an advisory is decided per finding, as `0.4.2` did.

## Decision

### 1. A fix with an advisory ships at once

A fix whose finding has an advisory ships in a release as soon as it
is ready, within `SECURITY.md`'s targets. That release also takes every
other fix that is ready on that day.

### 2. Every other fix waits for the next release

A fix without an advisory, whatever its severity, waits for the next
release, whether a release of §1 or a planned one. The maintainer may
release earlier, and the release notes then say why.

### 3. Stage 2's findings

- A stage-2 finding with an advisory follows §1, as a `0.4.x` patch
  release.
- The others land on `main` and ship in the next release, by §1 and
  §2. That is `0.5.0` at the latest, the release that carries the
  audit's fixes (RFC-0023, ADR-0104).

### 4. What does not change

- The advisory still follows `SECURITY.md`: it is published with the
  release that fixes the issue, or when the embargo ends. Batching never
  holds back an advisory.
- A fix of §2 still lands on `main` through a pull request when it is
  ready. Only its release waits. A fix of §1 is prepared without
  disclosing the issue, as `SECURITY.md` says.

## Consequences

### Positive

- Users get the fixes without an advisory in fewer updates.
- The rule is written before stage 2's findings arrive, and the
  release notes of a release outside it have to give a reason.

### Negative

- A fix without an advisory can sit on `main`, public and unreleased,
  until the next release. Its commit shows what it fixes.
- The rule leaves the advisory decision where it is. A finding whose
  fix would show an exploitable issue needs an advisory, so that §1
  applies. A finding wrongly left without one waits for the next
  release.

### Neutral

- Stage 1's releases are unchanged. This ADR records how they went and
  applies from stage 2 on.

## Alternatives considered

### Alternative 1: one release per finding

Each fix would reach users at once. Not chosen: it is the opposite of
the guide's advice, and every release costs the maintainer a signing
and a rebuild check (ADR-0080).

### Alternative 2: batch everything until `0.5.0`

The fewest releases. Not chosen: a fix with an advisory cannot wait for
an audit with no date, and `SECURITY.md`'s targets would break.

### Alternative 3: a fixed cadence, such as monthly releases

Predictable for users. Not chosen: one maintainer, and an audit with no
date, make a calendar a promise the project cannot keep.

## Verification

- Each release after this ADR's acceptance states in its notes the
  advisories it carries, and, for a release outside §1 and §2, why it
  was cut.
- Each `0.4.x` release during stage 2 carries at least one fix with an
  advisory, or its notes say why it was cut.

## Links

- Decision source: RFC-0023's unresolved questions; OSTIF's
  [best-practices guide](https://github.com/ostif-org/best-practices-guide),
  chapter 7.
- Related ADRs: ADR-0080, ADR-0084, ADR-0099, ADR-0104.
- Related RFCs: RFC-0023.

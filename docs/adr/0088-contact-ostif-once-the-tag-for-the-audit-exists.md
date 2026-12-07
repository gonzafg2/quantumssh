# ADR 0088: Contact OSTIF once the tag for the audit exists

- **Status:** Accepted
- **Date:** 2026-12-07 (accepted once OSTIF was contacted, after [ADR-0099](0099-freeze-v0.4.4-for-the-independent-audit.md) named `v0.4.4` as the tag for the audit, as [#248](https://github.com/gonzafg2/quantumssh/issues/248) records; drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Supersedes the **When** of the OSTIF row in [ADR-0085](0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md) §1, which read "Now, through its intake form". The rest of ADR-0085 stands. Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - The tag is the one [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §3 freezes for the audit. [ADR-0084](0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) §5 sets when stage 1's report is published.

## Context

ADR-0085 §1 orders the audit applications and says when each goes
out. Three are "Now": Sovereign Tech Resilience, OSTIF and OTF
Security Lab.

OSTIF works differently from the other two. Its first step is a
conversation that scopes the audit. Then come its questionnaire, a
request for proposals that the project approves, and its search for
sponsors (<https://ostif.org/get-an-audit/>, checked on 2026-12-04).
The scope it starts from is the code to audit.

That code does not exist yet. RFC-0023 §3 audits a tag on `main` that
includes stage 1's fixes, and stage 1's triage has not finished.

On 2026-12-04 the maintainer decided to send OSTIF's intake form once
that tag exists.

## Decision

We will contact OSTIF once the tag for the audit exists: the tag on
`main` with stage 1's fixes, which RFC-0023 §3 freezes for the audit.

- **What it starts from.** OSTIF's first conversation then scopes the
  frozen code, with stage 1's fixes in it.
- **Stage 1's report.** It may come later than the tag: ADR-0084 §5
  publishes it once every advisory it needs is out. It is sent to
  OSTIF when it is published.
- **What does not change.** Sovereign Tech Resilience and OTF Security
  Lab stay at "Now". Who applies, what every application states, and
  withdrawing the others once one program funds the whole scope all
  stand as ADR-0085 decides them.

## Consequences

### Positive

- OSTIF scopes the code it would audit, not a commit that stage 1's
  fixes will change.
- The application can point at the tag, and at stage 1's report once
  it is out.

### Negative

- OSTIF's search for sponsors cannot start before the tag exists. If
  it is the program that funds the audit, the audit, and `0.5.0` after
  it, wait that much longer.
- NLnet Restack's next deadline, 3 January 2027, may come before OSTIF
  is contacted at all.

### Neutral

- ADR-0085's order of programs is unchanged. OSTIF stays second; only
  its timing moves.

## Alternatives considered

### Alternative 1: contact OSTIF now, as ADR-0085 says

Its search for sponsors would start sooner. It was not chosen, because
the conversation would scope a commit that stage 1's fixes will change.

### Alternative 2: wait for `0.5.0`

It was not chosen. `0.5.0` comes after the audit (RFC-0023 §3), so
waiting for it would wait for the audit OSTIF is asked to arrange.

## Links

- The intake form: <https://forms.clickup.com/90132124106/f/2ky4p4ea-3833/O6UZRESBTKJLR0VB72>,
  linked from <https://ostif.org/get-an-audit/>.
- Related ADRs: ADR-0084, ADR-0085.

# ADR 0089: A Claude model proposes the stage 1 verdicts, and the maintainer decides them

- **Status:** Accepted; [ADR-0110](0110-a-pass-of-stage-1-reviews-the-areas-changed-since-the-last-pass.md) uses it again at every pass after the first, on the most capable Claude model when the triage starts
- **Date:** 2026-12-05 (accepted with [#377](https://github.com/gonzafg2/quantumssh/pull/377), which published the proposals, their comparison and the report; drafted 2026-12-04)
- **Deciders:** Project lead
- **Related:**
  - Extends [ADR-0084](0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md): §4's report gains a line, and §5 publishes the proposals with the runs and the report. The rest of ADR-0084 stands.
  - Works within [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §2, whose triage the maintainer does, and whose runs leave Claude out. Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

Stage 1 of the audit ran eighteen times: three tools over six areas,
on `v0.4.0` ([ADR-0083](0083-run-the-ai-assisted-review-through-three-cli-tools-read-only.md)).
RFC-0023 §2 has the maintainer give every finding one answer: holds,
does not hold, or residual. ADR-0083 named the cost: eighteen runs to
read and merge, duplicates included.

RFC-0023 left Claude out of the three runs. The maintainer writes the
code with Claude Code, so a Claude run "would not be a second look from
outside the model that wrote it".

On 2026-12-04 the maintainer decided to have a Claude model propose a
verdict for each finding, and then decide each one. The maintainer
chose this over having the model only collect and group the findings,
knowing it cuts against RFC-0023's reason for leaving Claude out. Once
the first workflow had run, the maintainer added a second one to check
it.

## Decision

We will have a Claude model propose a verdict for each stage 1 finding,
and the maintainer will decide every finding.

### 1. What the model proposes

For each finding, with duplicates across runs grouped:
- a verdict: holds, does not hold, residual, or needs reproduction;
- a severity from ADR-0084 §3, for findings that hold or are residual;
- the code that decides it, quoted from `v0.4.0` with its path and
  line;
- a step that would confirm the verdict.

### 2. How it runs

A Claude Code workflow on `claude-fable-5-2`, with four agents:
- it reads an extracted copy of `v0.4.0`, the scope document and the
  eighteen outputs, and nothing else;
- it builds, tests and runs nothing, and uses no network;
- three agents take two areas each, and propose a verdict for each
  finding;
- a fourth agent tries to break every proposed dismissal. A dismissal
  it can break becomes "needs reproduction".

A second workflow on the same model, with the same limits and four
more agents, then checks the first:
- three agents triage the eighteen outputs again, without seeing the
  first workflow's proposals. They take each finding as false until the
  code shows it holds, and rate any that holds by the worst case a
  realistic attacker reaches;
- a fourth agent compares the two triages finding by finding. For each
  disagreement on a verdict or a severity, it quotes the code that
  decides it and says which side the code supports, or what would
  settle it.

### 3. The guards

The model that wrote the code may lean toward dismissing findings
against it. So:
- a proposed dismissal quotes the lines that make the claim false;
- the fourth agent re-checks every dismissal;
- the second workflow reaches its verdicts without seeing the first's,
  and every disagreement between them reaches the maintainer marked as
  one;
- the maintainer decides every finding against the quoted code. RFC-0023's
  opening statement, "The maintainer chose the tools, ran them, and
  decided which findings held", stays true.

### 4. Disclosure

- **The report** (ADR-0084 §4) says, right after its opening statement,
  that a Claude model proposed the verdicts, and names it.
- **The proposals** of both workflows, and their comparison, are
  published with the raw runs and the report, in the same pull request
  ADR-0084 §5 describes, unedited. A reader can
  see where the maintainer's verdict differs from them.

## Consequences

### Positive

- Every finding reaches the maintainer grouped, located and argued, with
  a way to confirm it.
- The proposals are public, so a reader can check the maintainer's
  verdicts against them.

### Negative

- The verdicts start from proposals by the model the code was written
  with. The guards narrow that bias; they do not remove it.
- One more vendor's systems see the findings before they are published,
  the risk RFC-0023's Drawbacks name for the runs.
- The published proposals add to what ADR-0084 §5 holds back until the
  last advisory.

### Neutral

- The three runs, and who decides, do not change.

## Alternatives considered

### Alternative 1: the model only collects and groups the findings

It would extract every finding, group the duplicates and quote the
code each cites, with no verdict. It keeps the triage further from the
model that wrote the code. The maintainer chose the proposals instead,
which save arguing each verdict from scratch.

### Alternative 2: a model from another vendor proposes the verdicts

It would avoid the bias this ADR guards against. The maintainer chose
Claude. This alternative stays open if the published proposals show a
bias.

### Alternative 3: the maintainer triages alone

This is RFC-0023 §2 as written. It was not chosen because of its cost,
eighteen outputs read and merged by hand.

## Links

- The workflow's output stays private with the raw runs until ADR-0084
  §5 publishes them.
- Related ADRs: ADR-0083, ADR-0084.

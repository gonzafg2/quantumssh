# ADR 0084: Freeze the AI-assisted review at `v0.4.0`, and publish its scope, prompt, runs and report under `docs/audits/`

- **Status:** Proposed
- **Date:** TBD (date the ADR is accepted; drafted 2026-12-03)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §1, §2 and the second item of its §6 (Accepted 2026-12-03; [#336](https://github.com/gonzafg2/quantumssh/pull/336)). Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - [ADR-0083](0083-run-the-ai-assisted-review-through-three-cli-tools-read-only.md) runs the review; this ADR fixes what it reviews and how its results are published.
  - Follows `SECURITY.md` for findings that affect a released version.

## Context

RFC-0023 has both stages work from one scope document, and stage 1
publish a report that answers every finding. It leaves to this ADR:
- the frozen commit;
- the scope document;
- the report's format.

It also requires that a finding which affects a released version be
fixed and disclosed under `SECURITY.md` before the report is published.

`v0.4.0` was published on 2026-12-03. Its tag is signed by the release
key, its Linux tarballs were rebuilt to the same bytes before signing
(RFC-0022), and it is what users install. Since that tag, `main` has
changed only in documentation (#335).

## Decision

We will review the commit of `v0.4.0`. The scope and the prompt are
published before the runs. A Claude model proposes a verdict for each
finding, and the maintainer decides it. The raw runs, the proposals and
the report are published together, once every finding that holds is
fixed and disclosed.

### 1. The frozen commit

Stage 1 reviews `69bdcc75db128e576638cbc278e67930a1b7dddd`, the commit
of the signed tag `v0.4.0`. A finding against it is a finding against a
released version, so `SECURITY.md` applies to it unchanged.

Stage 2 freezes its own commit later. RFC-0023 §3 requires that commit
to include stage 1's fixes.

### 2. The layout

| Path | What | Published |
|---|---|---|
| `docs/audits/scope.md` | RFC-0023 §1's areas and questions, the out-of-scope list, the severity scale of §3 below, and each stage's frozen commit | Before the first run |
| `docs/audits/ai-review/prompt.md` | ADR-0083's prompt template | Before the first run |
| `docs/audits/ai-review/runs/v0.4.0/<area>-<tool>.md` | The eighteen raw outputs, unedited, each with ADR-0083's header line | With the report |
| `docs/audits/ai-review/report-v0.4.0.md` | The report | After the fixes, §5 |

Publishing the scope and the prompt first lets anyone see what the
runs were asked before seeing what they found.

### 3. The severity scale

The maintainer rates each finding that holds. The scale weighs who can
reach the code and what they gain:

| Severity | Meaning |
|---|---|
| Critical | A peer who has not authenticated can reach it, and it exposes key material or session data, bypasses authentication, or runs code; or someone on the network path, without authenticating to the server, can read, forge or alter a session's plaintext, downgrade the key exchange, or impersonate the server to a legitimate client (threat model §3.2.3, §3.2.5); or someone who does not hold the release key can get a release artifact they control accepted by `verify-download.sh` |
| High | It crosses a trust boundary from an authenticated user, for example out of account mode's session into another account or into root; or a single peer who has not authenticated, with a few connections, not by volume, can stop the server for every user; or someone who does not hold the release key can change what the release workflow builds, signs or publishes, even where `verify-download.sh` would reject the result |
| Medium | It weakens a mitigation the threat model claims, without a full crossing on its own |
| Low | A defect whose impact is bounded by another control the threat model names |
| Informational | Hardening, or a mismatch between the documents and the code with no security impact |

Each tool also rates its own findings on this scale. The report keeps
the maintainer's rating, and shows where the tools rated differently.

Denial of service by volume, distribution or amplification stays out of
scope, as threat model §8.3 puts it. A single peer that stops the
server is in scope: it defeats the handshake budgets and
per-connection limits that §2.8 claims.

### 4. The report

`report-v0.4.0.md` has:

1. **The opening statement** that RFC-0023 requires, word for word:
   "This is not an independent audit. The maintainer chose the tools,
   ran them, and decided which findings held."
2. **The runs:** a table of all eighteen, with the tool and its
   version, the model ID, the effort, the date, the commit, and the
   prompt's SHA-256, each linking to its raw output.
3. **The findings.** One row per distinct finding, IDs `AIR-001`
   onward:
   - the area and the location;
   - a summary;
   - the runs that reported it;
   - the severity;
   - the verdict: holds, does not hold, or residual;
   - the evidence, or the pull request and release that fixed it.

   Runs that report the same defect make one row that lists every run
   that reported it.
4. **The areas with no finding that held,** stated as that and nothing
   more, with no coverage figure (RFC-0023 §2).

### 5. Findings that hold, and when the report is published

- **A finding that holds and affects `v0.4.0`** is handled as a report
  under `SECURITY.md`. It is triaged in a draft GitHub security
  advisory and fixed in the advisory's temporary private fork. Its
  advisory comes out before the report: with the fixed release unless
  its embargo ends first, and with a CVE when one is warranted.
  - Its embargo under `SECURITY.md` (90 days by default, 120 at most)
    starts the day the maintainer opens its draft advisory. No outside
    reporter acknowledges a finding from the maintainer's own runs, so
    that day stands in for `SECURITY.md`'s date of acknowledgement.
- **Every other finding** is fixed in an ordinary pull request, which
  names its `AIR-` ID once the report is out. Before then the pull
  request describes the change, not the finding.
- **The raw runs and the report** stay off the repository until every
  finding handled under `SECURITY.md` has its advisory published, in
  whichever of these two ways comes first for that finding:
  - its fix is released, with the advisory;
  - its own embargo ends, and the advisory is published without a fix.

  The runs, the proposals of §6 and the report are then published
  together, in one pull request. Nothing in the raw runs or the
  proposals is edited.

### 6. Verdicts proposed by a Claude model

The maintainer has a Claude model propose a verdict for each finding
before deciding it.
- **What it proposes.** For each finding, with duplicates across runs
  grouped:
  - a verdict: holds, does not hold, residual, or needs reproduction;
  - a severity from §3;
  - the code that decides it, quoted from `v0.4.0`;
  - a step that would confirm it.
- **How it runs.** A Claude Code workflow on `claude-fable-5-2`,
  reading an extracted copy of `v0.4.0` and the eighteen outputs, with
  no build, test or network access. Three agents take two areas each.
  A fourth tries to break every proposed dismissal, and turns a
  dismissal it can break into "needs reproduction".
- **Why it needs a guard.** RFC-0023 kept Claude out of the runs
  because the code is written with Claude Code. The same model,
  proposing verdicts on that code, may lean toward dismissing findings.
  So:
  - a proposed dismissal quotes the lines that make the claim false;
  - the fourth agent re-checks every dismissal;
  - the maintainer decides every finding against the quoted code.
- **Disclosure.** The report says, right after its opening statement,
  that a Claude model proposed the verdicts, and names it. The
  proposals are published with the raw runs, unedited, so a reader can
  see where the maintainer's verdict differs from them.

## Consequences

### Positive

- The review covers exactly what users run, signed and reproducible.
- Anyone can read the prompt, the raw answers and the triage, and check
  one against the other.
- A finding that affects users reaches them as an advisory, with a fix
  unless its embargo ends first, never first through the report.

### Negative

- The report waits for the last advisory. Each finding's wait is
  bounded by its own embargo: 90 days by default, 120 at most, from
  the day its draft advisory is opened.
- The raw runs will be long, and include every finding that does not
  hold.
- The verdicts start from proposals by the model the code was written
  with. §6's guards narrow that bias; they do not remove it, and the
  published proposals let a reader check it.
- Code merged after `v0.4.0` is not reviewed in stage 1. Today that is
  documentation only.

### Neutral

- The severity scale is the project's, not CVSS. An advisory still
  carries the CVSS score GitHub's form asks for.

## Alternatives considered

### Alternative 1: the head of `main` at the first run

It was not chosen. That commit is neither tagged nor released, so a
finding against it would not say which released version it affects.

### Alternative 2: publish each finding as it is triaged

It was not chosen. A finding that holds would be public before its
fix.

### Alternative 3: publish only the report, not the raw runs

The repository would stay shorter. It was not chosen. Without the raw
runs, no one could check the triage, which is the only part of stage 1
a person decides.

### Alternative 4: CVSS as the only scale

It was not chosen. CVSS scores one vulnerability in isolation. It does
not express whether a mitigation the threat model claims holds, which
is what the review checks.

## Links

- Code or configuration that implements this decision:
  `docs/audits/scope.md` and `docs/audits/ai-review/prompt.md`, in the
  implementing pull request.
- Related ADRs: ADR-0083.
- Related RFCs: RFC-0022, RFC-0023 §1, §2 and §6.
- `SECURITY.md`: "What you can expect from us", "Coordinated
  disclosure".

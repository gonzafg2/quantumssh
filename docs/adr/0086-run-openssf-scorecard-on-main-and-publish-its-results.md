# ADR 0086: Run OpenSSF Scorecard on `main`, publish its results, and treat the score as a signal

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Project lead
- **Related:**
  - Prepares the audit applications of [ADR-0085](0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md) (RFC-0023 §4). Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - The checks below read what [ADR-0053](0053-release-workflow.md), [ADR-0057](0057-release-signing-with-the-project-pgp-key.md) and [ADR-0060](0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md) decided.

## Context

OSTIF, one of the programs ADR-0085 applies to, asks applicants to read
its best-practices guide first. Chapter 4's self-check lists the
OpenSSF Scorecard among the self-guided security reviews to run.

Scorecard is the Open Source Security Foundation's automated check of
a repository. Its documentation lists 20 checks of the repository's
settings, workflows and releases, each scored from 0 to 10. Its GitHub
action, `ossf/scorecard-action`, runs it in the repository's own
workflow:
- with `publish_results: true`, the results go to the Scorecard API,
  which is what enables a badge and lets anyone read them;
- the results also go to GitHub code scanning, as SARIF.

The latest release is v2.6.0, of 2026-11-19. Publishing imposes rules
on the workflow, which the API enforces:
- no environment variables or defaults at the top level;
- no write permission at the workflow level;
- only the Scorecard job may hold `id-token: write`;
- that job runs on a GitHub-hosted Ubuntu runner, with no job-level
  environment, defaults, containers or services, and only these
  actions: `actions/checkout`, `actions/upload-artifact`,
  `github/codeql-action/upload-sarif`, `ossf/scorecard-action` and
  `step-security/harden-runner`.

Some checks cannot see what this project does, according to the checks'
own documentation:
- **Code-Review** counts approvals from people. Reviews by bots, AI
  included, do not count. The project has one maintainer, who merges
  after Claude Code Review and Codex review each pull request.
- **Branch-Protection** reads some settings only with an admin token
  when the branch uses classic branch protection, as `main` does. The
  rest it scores with the workflow's token. Repository rulesets it can
  read in full.
- **CII-Best-Practices** reads the OpenSSF Best Practices badge, which
  the project does not have.

The first run, on 2026-12-04 against `4792718` with Scorecard v5.7.0,
scored 18 checks and the repository 8.1. Two checks scored 10 where the
documentation read for the draft of this ADR said they would not:
- **Fuzzing** found the cargo-fuzz targets of ADR-0060. The
  documentation lists OSS-Fuzz, ClusterFuzzLite, Go and a few
  property-testing libraries, not cargo-fuzz.
- **Signed-Releases** found `SHA256SUMS.asc` (ADR-0057) on each of the
  last three releases, and that each is an immutable release. The
  documentation gives 10 only for a `*.intoto.jsonl` provenance asset;
  the release's provenance is a GitHub attestation (ADR-0053), not an
  asset.

## Decision

We will run Scorecard on `main` through its GitHub action, publish its
results, and show its badge. The score informs; it does not decide.

### 1. The workflow

A new workflow, `.github/workflows/scorecard.yml`, follows the action's
example for public repositories:
- **When.** On a push to `main`, weekly on a schedule, and on a change
  to a branch protection rule. Not on pull requests: Scorecard reads
  the default branch only.
- **Permissions.** None at the workflow level. The one job holds
  `security-events: write`, to upload the SARIF, and `id-token: write`,
  which signs the results it publishes.
- **Cache.** `cache-mode: none`, as in the example.
- **Steps.**
  - `actions/checkout`, without persisting credentials;
  - `ossf/scorecard-action` v2.6.0, with `publish_results: true`;
  - `actions/upload-artifact`, keeping the SARIF file for five days;
  - `github/codeql-action/upload-sarif`.
- **Pins.** Each action is pinned to a full commit SHA with its version
  in a comment, like every action in the repository. Dependabot's
  `github-actions` entry keeps the pins current.

The workflow follows the publishing rules above, so the API accepts
its results.

### 2. Published results and a badge

The results are published, and `README.md` shows the Scorecard badge,
linked to the results on scorecard.dev. The score is for readers
outside the project, such as funders and auditors. They can check a
published score; they cannot check a score kept in the repository.

### 3. No token but the workflow's

The workflow uses the token GitHub gives it. Branch-Protection is
then scored on the settings that token can read.

A fine-grained token with administration read would let the check read
the rest. That would be a long-lived secret held for a score, and it
is not added. Moving `main` from classic branch protection to a ruleset
would also let the check read everything. That is a separate decision,
not taken here.

### 4. The score is a signal

- **Not a gate.** The workflow is not a required check and does not
  run on pull requests.
- **Its alerts are triaged like CodeQL's.** An alert that points at a
  real weakness is fixed. Any other is dismissed in code scanning with
  its reason.
- **No decision changes to raise the score.** The single maintainer
  (`GOVERNANCE.md`) stays, and `main` requires no approval that no
  second person could give. Where a check cannot see what the project
  does, the Context of this ADR records why.

The OpenSSF Best Practices badge is a separate self-assessment that the
maintainer files at bestpractices.dev. This ADR does not decide it.

## Consequences

### Positive

- A public score that funders and auditors can check, renewed weekly
  and on every push to `main`.
- Code scanning alerts for the repository's own supply chain:
  workflow token permissions, dangerous workflow patterns, unpinned
  dependencies.
- Dependabot keeps the workflow current, as it does the others.

### Negative

- The public score is low on checks that cannot see the project's
  practice: Code-Review and, in part, Branch-Protection. A
  reader may take the number at face value. This ADR names the reasons,
  and the applications can cite it.
- One more third-party action holds `id-token: write`. It is limited
  to the Scorecard job, and the token only signs the published
  results.
- The SARIF artifact is public for five days. It holds the same results
  that are published anyway.

### Neutral

- A weekly run on a GitHub-hosted runner, free for a public repository.

## Alternatives considered

### Alternative 1: run the Scorecard CLI once, before applying

No workflow and no badge. It was not chosen: a reader outside the
project could not check the result, and it would be stale by the
audit.

### Alternative 2: run the workflow without publishing

Code scanning alerts only. It was not chosen: the score is for readers
outside the project, and only a published score is theirs to check.

### Alternative 3: a fine-grained token for Branch-Protection

It was not chosen, for the reason in §3.

## Links

- Code or configuration that implements this decision:
  `.github/workflows/scorecard.yml` and the badge in `README.md`
  ([#342](https://github.com/gonzafg2/quantumssh/pull/342)).
- The published results:
  <https://scorecard.dev/viewer/?uri=github.com/gonzafg2/quantumssh>.
- Related ADRs: ADR-0053, ADR-0057, ADR-0060, ADR-0085.
- Related RFCs: RFC-0023 §4.
- Sources, checked on 2026-12-04:
  - OSTIF's guide, <https://github.com/ostif-org/best-practices-guide>,
    chapter 4;
  - the action's README and its example workflow at v2.6.0,
    <https://github.com/ossf/scorecard-action>;
  - the checks' documentation,
    <https://github.com/ossf/scorecard/blob/main/docs/checks.md>.

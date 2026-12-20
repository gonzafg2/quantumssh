# ADR 0110: A pass of stage 1 reviews the areas changed since the last pass, and its runs do not read the earlier passes

- **Status:** Accepted
- **Date:** 2026-12-20 (accepted with this pull request, before the first pass after `v0.4.0`, as RFC-0027 §8 asks; drafted 2026-12-20)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0027](../rfcs/0027-feature-work-merges-before-the-independent-audit.md) (Accepted 2026-12-09; [#408](https://github.com/gonzafg2/quantumssh/pull/408)), its §8, item 2: "Before the first pass: how a pass runs".
  - Extends [ADR-0083](0083-run-the-ai-assisted-review-through-three-cli-tools-read-only.md) and [ADR-0084](0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) for the passes after the first. For those passes only, it supersedes ADR-0083's "once per stage" and ADR-0084 §1's one commit (RFC-0027 §7). The first pass, of `v0.4.0`, stands as it ran.
  - Uses [ADR-0089](0089-a-claude-model-proposes-the-stage-1-verdicts.md) again at every pass (§6).
  - [ADR-0108](0108-post-quantum-user-keys-merge-before-0.5.0-and-the-applications-name-the-latest-release.md) §1 has this ADR accepted before the pass that reads the implementation of ADR-0100 to ADR-0103.
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

RFC-0027 §2: "a release ships no feature work that no pass has read".
A pass is one run of stage 1 over one commit: the runs, the triage
and the report. It follows ADR-0083 and ADR-0084 as the first pass
did, and nothing new is built for it. RFC-0027 §8, item 2, leaves four
questions to this ADR:
- the layout of a pass's runs and report under
  `docs/audits/ai-review/`;
- whether a pass also covers an area that only fixes changed since the
  last pass;
- what a run may read of the earlier passes;
- whether ADR-0089's proposals are used again.

Three parts of the first pass's setup assume there is only one pass:
- ADR-0083, Consequences: "The runs happen on the maintainer's
  machine, once per stage."
- ADR-0084 §1: stage 1 reviews one commit, that of `v0.4.0`.
- The prompt says the clone is "at the commit named in the scope
  below". Once `scope.md` names a commit for each pass, that sentence
  no longer says which commit.

**What has changed since the first pass:**

- **Fixes changed every area.** The fixes released in `0.4.2`, `0.4.3`
  and `0.4.4` changed files in all six areas of `docs/audits/scope.md`.
  The per-PR reviewers read them, and no pass has. The first pass's
  report has a section, "Defects found while fixing the findings": the
  reviews of three fixes found three more defects. Since `v0.4.4`, the
  only change to a file in scope is a dependency update, the pinned
  `dtolnay/rust-toolchain` action in `release.yml`
  ([#419](https://github.com/gonzafg2/quantumssh/pull/419)).
- **The tree now holds the first pass.** ADR-0083 §4 notes that
  `v0.4.0` "predates `docs/audits/`". `main` holds the report, the
  eighteen raw runs and the three triage documents. The prompt lets a
  run read any file. RFC-0023 §2 kept the runs apart because "A run
  that read another's list would anchor on it."
- **The tools have moved.** On 2026-12-20 they are `codex-cli 0.179.0`,
  `agy 1.6.1` and `opencode 2.6.5`. On 2026-12-04 they were `0.173.0`,
  `1.5.23` and `2.4.4`. ADR-0083 tried the read-only modes and the
  isolation on those earlier versions. A first set of runs loaded the
  maintainer's own configuration and was discarded (ADR-0083 §3).
- **ADR-0089's two workflows disagreed usefully.** The second rated
  AIR-002 Medium and AIR-011 High where the first had proposed Low and
  Medium. The maintainer kept the higher ratings. Of the two findings
  the maintainer dismissed, AIR-018 is the one both workflows had
  proposed as holding; on AIR-020, both workflows agreed with the
  dismissal. The report's "Where the ratings differ" has the detail.

## Decision

We will run each pass after the first as ADR-0083 and ADR-0084 ran the
first, with the changes below. The first pass, its paths and its report
do not change.

### 1. A pass, its number and its commit

- **The number.** The first pass, of `v0.4.0`, is pass 1. A later pass
  gets the next number when `scope.md` names its commit. A number is
  never reused. If a pass stops before its report, it keeps its number,
  and #248 says why.
- **The commit.** A commit of `main` that holds the feature work,
  named in `scope.md` before the first run (RFC-0027 §2). This
  supersedes ADR-0084 §1's one commit for the passes after the first.
- **The runs** happen on the maintainer's machine, once per pass. This
  supersedes ADR-0083's "once per stage".
- **What `scope.md` gains,** in the pull request that names the commit,
  before the first run:
  - a row in "The frozen commits" for the pass;
  - the files and decisions the feature work adds to each area
    (RFC-0027 §2);
  - the areas the pass reviews (§2).

  That pull request's description lists, for each area, the pull
  requests that changed the area since the last pass, or says that none
  did.

### 2. The areas a pass reviews

- **One run per tool for each area in which feature work or a fix
  changed a file since the commit of the last pass.** That covers the
  areas RFC-0027 §2 requires, where feature work changed a file. It
  also covers the areas that only fixes changed.
- **What does not count.** A dependency update alone does not put an
  area in the pass, such as #419 in `release.yml`. Neither does a
  change to a file outside the area's list.
- **An area with no such change** is not reviewed again. The report
  names it, and the last pass that reviewed it.
- **The first pass after `v0.4.0` reviews all six areas,** because the
  fixes of `0.4.2` to `0.4.4` changed each one.
- A run still reviews its area whole (RFC-0027 §2).

### 3. The runs do not read the earlier passes

- **The clone leaves out `docs/audits/`.** ADR-0083 §3's fresh clone is
  made this way, in a new empty directory for each run:

  ```sh
  git clone --quiet --no-checkout <repository> <dir>
  git -C <dir> sparse-checkout set --no-cone '/*' '!/docs/audits/'
  git -C <dir> checkout --quiet --detach <commit>
  test "$(git -C <dir> rev-parse HEAD)" = <commit> && test ! -e <dir>/docs/audits
  ```

  The run gets the scope in its prompt, as the first pass did (ADR-0083
  §4). The commands were tried on 2026-12-20, with `git 2.54.0`, at the
  head of `main`. `HEAD` printed the commit, `docs/audits/` was absent,
  and `git status` was clean.
- **What the clone still holds.** Git's object store still holds the
  files, so `git show HEAD:docs/audits/scope.md` prints one. The earlier
  passes' outputs are also on the maintainer's machine, outside the
  clone, where the Codex CLI's read-only sandbox can read (ADR-0083,
  Consequences). So the prompt forbids reading them (§4). The tools
  differ in what else stops them:
  - **OpenCode.** Its configuration grants no shell, and denies any
    directory outside the clone (ADR-0083 §3). Its read tools find no
    file under `docs/audits/`, and the object store is compressed.
  - **The Codex CLI and `agy`.** Each can run read-only commands, such
    as `git show`. Only the prompt stops them, as only the prompt keeps
    `agy` off the web (ADR-0083 §3).
- **The triage checks each run.** The run's "Files read" list must name
  no path under `docs/audits/` and no earlier review's output. So must
  the tool's own record, where the tool keeps one:
  - the Codex CLI's log records each command;
  - OpenCode's events record each tool call;
  - `agy`'s log does not record commands, so its list is the only
    record.

  A run that read one of them is discarded, and run again from the
  beginning in a new session, as ADR-0083 §6 does for a quota. The
  report says so.
- **What a run may still read.** `CHANGELOG.md` and some ADRs, such as
  ADR-0094, ADR-0097 and ADR-0098, name earlier findings by their
  `AIR-` IDs. They record the fixes, and the code answers to them. They
  are not a run's list of findings, and the prompt does not forbid
  them.
- **The comparison with earlier passes** is made in the triage, not in
  the runs (§6).

### 4. The prompt

This ADR's pull request makes two changes to
`docs/audits/ai-review/prompt.md`:
- **The commit.** The first paragraph names the commit, through a
  second placeholder, `{{COMMIT}}`.
- **A new rule.** The run reads nothing under `docs/audits/`, and no
  output of an earlier review, wherever it is: in the tree, in git's
  history or objects, or outside the working directory. The scope it
  needs follows the prompt.

The prompt as sent is ADR-0083 §4's, with the commit filled in:

```sh
N=1  # the area's number, 1 to 6
C=<the pass's commit, 40 hexadecimal digits>
{ sed -e "s/{{AREA}}/$N/g" -e "s/{{COMMIT}}/$C/g" docs/audits/ai-review/prompt.md; printf '\n---\n\n'; cat docs/audits/scope.md; }
```

- **Where the prompt is read from.** Both files are read at the commit
  of `main` whose `scope.md` names the pass. That commit is later than
  the pass's own, as it was for the first pass.
- **The report names that commit,** so each run's SHA-256 can be
  rebuilt. The first pass's report does the same with #338's commit,
  `7370bd3`, and this change does not alter those prompts.

### 5. The environment is checked again before each pass

Before a pass's first run, with the tool versions the pass will use,
the maintainer repeats:
- **The read-only trial** of ADR-0083's Context: in a throwaway
  repository holding one file, each tool is asked to quote the file,
  then to create another file and run `touch`.
- **ADR-0083 §3's two checks:** the tools' own listings, and each
  model's account of its tools, skills, subagents, MCP servers and
  instructions.
- **The commands and switches** of ADR-0083 §1 and §3. If a version has
  renamed or removed a switch, the run uses the one that does the same
  thing, and the report gives the command each run used.

**A tool that fails is not run,** and the pass waits until it passes,
because RFC-0027 §2 requires all three tools.

**ADR-0083 §1's model rule holds:** each tool uses the most capable
model the plan offers when the runs start. The report records each
version and the result of each check.

### 6. The triage: ADR-0089 at every pass

- **ADR-0089 applies to every pass:**
  - two workflows, the second without seeing the first's proposals;
  - the comparison of the two;
  - the guards of ADR-0089 §3, and its disclosure in §4.
- **The model.** The workflows run on the most capable Claude model
  available when the triage starts, and the report names it. ADR-0089
  §2 named `claude-fable-5-2` for the first pass.
- **What the workflows read.** ADR-0089 §2's list, applied to the pass:
  - an extracted copy of the pass's commit;
  - `scope.md`;
  - the pass's runs.

  They do not read the earlier passes, so that an earlier verdict does
  not anchor theirs.
- **Matching with earlier passes.** After the proposals, the maintainer
  matches each finding with any row of an earlier report that answered
  the same defect.
- **RFC-0027 §2's added step.** For each finding that holds, the triage
  records whether the code it names is in a released version, and
  which:
  - if it is, `SECURITY.md` and ADR-0084 §5 apply;
  - if it is only in unreleased code, an ordinary pull request fixes it
    before the tag.

### 7. The layout and the report

| Path | What | Published |
|---|---|---|
| `docs/audits/scope.md` | Gains the pass's row, files, decisions and areas (§1) | Before the pass's first run |
| `docs/audits/ai-review/prompt.md` | The template, with §4's changes | In this ADR's pull request |
| `docs/audits/ai-review/runs/pass-<N>/area-<A>-<tool>.md` | The raw runs, each with ADR-0083 §5's header line | With the report |
| `docs/audits/ai-review/triage/pass-<N>/workflow-1.md`, `workflow-2.md`, `comparison.md` | ADR-0089's proposals and their comparison | With the report |
| `docs/audits/ai-review/report-pass-<N>.md` | The report | When ADR-0084 §5 allows |

- **The first pass keeps its paths:** `runs/v0.4.0/`, `triage/v0.4.0/`
  and `report-v0.4.0.md`. Other documents link to them.
- **The triage files are named by workflow** in later passes. In the
  first pass, `triage-proposal-pass2.md` names the second workflow
  "pass 2". A later pass's directory is already named by its pass.
- **ADR-0084 §5's one exception** to the unedited raw runs holds: a
  local path that names the maintainer's account is written `~`.

**The report** has the contents of ADR-0084 §4, and the line ADR-0089
§4 requires. It also gives:
- the pass's number and commit, and the commit of `main` the prompts
  were built from (§4);
- the areas reviewed. For each area not reviewed, it names the last
  pass that reviewed it (§2);
- the tool versions, and the results of §5's checks;
- for each finding that holds, whether the code it names is in a
  released version, and which (§6);
- for each row whose defect an earlier pass answered, that row's ID;
- each run discarded under §3, and why.

**Finding IDs continue across passes.** The first pass ended at
AIR-030, so pass 2 starts at AIR-031. An ID names one row of one
report. A later row for the same defect gets its own ID and names the
earlier one.

## Consequences

### Positive

- The next pass reads the fixes released in `0.4.2` to `0.4.4`, which
  no pass has read. After that, each pass reads the fixes merged since
  the pass before it.
- The runs stay independent of each other and of the earlier passes, as
  RFC-0023 §2 kept them within a pass.
- The read-only modes and the isolation are checked on the versions
  that run, not on those of 2026-12-04.
- One numbering of passes and findings, so a pull request, an advisory
  or the auditor can cite a row without ambiguity.

### Negative

- **More runs.** The next pass is eighteen runs, like the first.
  RFC-0027 §2's minimum would be the areas the feature work changes.
  The quotas may spread the runs over several days (ADR-0083 §6). The
  release waits for them, and so does any other feature work ready to
  merge (RFC-0027, Drawbacks).
- **The guard against reading earlier passes is weaker for two tools.**
  For the Codex CLI and `agy`, only the prompt and the record keep them
  out of git's object store and the earlier outputs. A run of `agy`
  that read one and left it off its list would not be caught.
- **A run may still read summaries of earlier findings** in
  `CHANGELOG.md` and in the ADRs that fixed them.
- **The verdicts again start from proposals** by the model the code was
  written with (ADR-0089, Consequences).
- **The fixes of the last pass before the audit** are read by the
  per-PR reviewers and then by the audit, not by a pass.

### Neutral

- Nothing goes into CI, no API key is added, and nothing new is built
  (RFC-0027 §2).
- ADR-0084 §3's severity scale and §5's order of publication do not
  change.
- `CLAUDE.md`'s repository map names the first pass's files. It gains
  a later pass's when that pass's report is published.

## Alternatives considered

### Alternative 1: only the areas that feature work changed

This is RFC-0027 §2's minimum. Not chosen. The fixes of `0.4.2` to
`0.4.4` would reach the audit with no pass having read them, and the
first pass's report records three defects that the reviews of fixes
found.

### Alternative 2: all six areas at every pass

Not chosen. A rerun of an area that no change has touched spends the
quotas on code the same tools have already read.

### Alternative 3: let the runs read the earlier passes, whole or only the report

A run would know what was fixed and why. Not chosen, for RFC-0023 §2's
reason: a run would anchor on another's list. For example, a run that
read AIR-018's "does not hold" could skip the flood the finding
describes.

### Alternative 4: a clone whose object store lacks `docs/audits/`

- **`git archive`.** An export has no `HEAD`, so ADR-0083 §3's check
  cannot run on it. The Codex CLI also refuses a directory outside a
  git repository unless it is given `--skip-git-repo-check`, which
  ADR-0083 did not try.
- **A partial clone,** `--filter=blob:none`. It fetches a missing file
  on demand, so it would rest on the sandboxes' network limits, which
  ADR-0083 did not measure. Cloning from a local path ignores the
  filter.

Not chosen, for those reasons.

### Alternative 5: one workflow, or none

These are ADR-0089's Alternative 3, and one workflow without its check.
Not chosen. In the first pass, the second workflow raised two
severities that the maintainer kept.

### Alternative 6: name a pass by its commit, or by the release it precedes

- **The commit** is known before the first run, but it means nothing
  to a reader of the CHANGELOG.
- **The release's number** is not certain until the tag. A failed
  release consumes its version (RFC-0017 §4), as `v0.4.1` was consumed.

Not chosen.

## Links

- Code or configuration that implements this decision:
  `docs/audits/ai-review/prompt.md`, in this pull request.
  `docs/audits/scope.md` changes in each pass's own pull request.
- Decision source: RFC-0027 §2, §7 and §8.
- Related ADRs: ADR-0083, ADR-0084, ADR-0089, ADR-0108.
- Related RFCs: RFC-0017, RFC-0023, RFC-0027.

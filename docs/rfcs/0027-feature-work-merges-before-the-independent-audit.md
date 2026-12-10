# RFC 0027: Feature work merges before the independent audit, and the audit reviews the release current when it is funded

- **Status:** Accepted (2026-12-09). The project lead shortened the 14-day comment period on [#408](https://github.com/gonzafg2/quantumssh/pull/408), with the reason stated there (`docs/rfcs/README.md`, step 5).
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-08
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Supersedes:** [RFC-0025](0025-post-quantum-user-keys.md)'s sequencing against the audit only, in the four places §7 lists: the sentence of its Summary on when the window opens, the recommendation that closes its §5, the first bullet of its Drawbacks and its first unresolved question. The rest of RFC-0025 stands. [RFC-0023](0023-the-phase-3-security-audit.md) is extended in its §2 and superseded nowhere (§7).
- **Implementation PR:** TBD. Nothing changes until this RFC is accepted. The implementing ADRs follow (§8).

## Summary

The independent audit of RFC-0023 is the last condition for `0.5.0`,
the first production candidate. Today it also holds feature work off
`main`:
[ADR-0104](../adr/0104-the-user-key-window-opens-after-0.5.0.md) §1
lets the implementation of post-quantum user keys (RFC-0025) merge
only once the tag `v0.5.0` exists. No program has agreed to fund the
audit, so neither the audit nor that merge has a date.

This RFC proposes one decision: **feature work waits for the
independent audit only while an audit is under way, not while it is
unfunded.** In full:

1. **Until a program funds the audit,** feature work that its own RFC
   or ADRs have decided merges to `main` and ships in `0.4.x`
   releases. RFC-0025's implementation is the first.
2. **Before a release ships feature work,** stage 1, the AI-assisted
   review, runs again on it.
3. **When a program funds the audit,** a new ADR names the latest
   release as the commit the audit reviews, in place of `v0.4.4`
   ([ADR-0099](../adr/0099-freeze-v0.4.4-for-the-independent-audit.md)).
4. **From that ADR until `v0.5.0`,** no feature work merges.
5. **`0.5.0`** is that commit plus the audit's fixes, with no feature
   the auditor did not read.

Three things do not change. Only the independent audit meets #248's
item "An independent audit report published, with its findings
answered". `0.5.0` is tagged after it. Every release before `0.5.0`
is alpha and not for production.

## Motivation

**The gate today.** Three decisions chain. The first two are
Accepted, and the third is merged as Proposed:

- RFC-0023 puts `0.5.0` after the independent audit: "`0.5.0` is
  tagged after it." Its Drawbacks add: "No date for `0.5.0` can be
  promised until an application is accepted."
- ADR-0099 freezes `v0.4.4` as the commit the audit reviews.
- ADR-0104 §1: "The pull request that implements ADR-0100 to ADR-0103
  merges to `main` only once the tag `v0.5.0` exists." Its Context
  gives the reason. The release workflow's precheck fails unless the
  tagged commit is an ancestor of `origin/main` (`release.yml`,
  [RFC-0017](0017-alpha-distribution.md) §4). So whatever `main` holds
  when `v0.5.0` is tagged is in `0.5.0`, and RFC-0025 §5 advises
  against a `0.5.0` with user-authentication code that no auditor
  read.

ADR-0104 §1 is the one written gate, and it names one feature. No
other document holds feature work back. Its reasoning holds for any
change to code in the audit's scope, so every such feature would wait
on the same argument.

**The audit has no date.** Under
[ADR-0085](../adr/0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md),
three applications went out on 2026-12-07, each naming `v0.4.4`. #248
records where the four programs of RFC-0023 §4 stood that day:

| Program | On 2026-12-07 |
|---|---|
| Sovereign Tech Resilience | Sent. No answer |
| OSTIF | Sent, and declined the same day: it cannot raise funds for projects outside widely used infrastructure |
| OTF Security Lab | Sent, and dismissed the same day: the lab funds projects for users facing censorship and surveillance in repressive contexts |
| NLnet Restack | Not sent. Its next deadline is 3 January 2027, and it asks for a "European dimension" that Chile does not meet without an exception (RFC-0023 §4) |

ADR-0104 merged in
[#401](https://github.com/gonzafg2/quantumssh/pull/401) on 2026-12-07.
#248 records the two refusals later that day.

**What waits with it.** Post-quantum user keys. RFC-0025's Summary:
"User authentication is the one layer of QuantumSSH that is still
classical". ADR-0104's Consequences state the cost of its own
sequencing: "The window waits for the audit, which has no date. Until
then the exposure RFC-0025 describes stays: anyone who can forge
Ed25519 and holds a user's public key can log in as that user."

**What the gate protects, and what it does not.**

- It protects `0.5.0`. The production candidate holds no feature
  work, user authentication included, that no auditor read.
- It does not protect anyone who runs a `0.4.x` release. No release
  has had an independent audit: `README.md` says the server "has had
  no security audit yet". Holding a feature back keeps those users on
  a classical login, and gives them no audited code in exchange.
- While an audit is under way, the gate costs the length of that
  audit. While no audit is funded, it costs an unknown time.

This RFC keeps the gate for the first period, where it buys
something, and drops it for the second.

**The project already wrote this path down.** RFC-0025 §5 calls it
its second order: "The window opens before `0.5.0`, and the audit
covers the change". ADR-0104 §1 ends with it: "If a funder agrees to
audit a commit that includes the change", an ADR that supersedes
ADR-0099 names that commit. ADR-0099 itself says that "if a program
asks for a newer commit, an ADR that supersedes this one names it".
Each of them waits for a funder to ask. Under this RFC the project
names the newer commit, and the funder is told.

## Guide-level explanation

**Someone who runs a `0.4.x` release.**

- Releases keep the `0.4.x` numbers. Some of them now add a feature.
- The CHANGELOG entry of a release that adds one says so at its top,
  with what reviewed the new code: stage 1, and no independent audit.
- The status is the same in every document: alpha, not for
  production.
- Only the latest release gets fixes (`SECURITY.md`, "Scope"). Taking
  a fix therefore means taking the features released before it.

**A contributor.** A pull request that implements a decided feature
merges when it is ready and reviewed. It does not wait for `v0.5.0`.
The one exception is the freeze, which starts when an audit is funded
and ends at `v0.5.0`.

**The maintainer.** For post-quantum user keys, the order is:

1. This RFC is accepted, and an ADR supersedes ADR-0104 §1.
2. The implementation of ADR-0100 to ADR-0103 merges. Those ADRs
   become Accepted with it, as ADR-0104 §1 already says.
3. Stage 1 runs on a commit of `main` that holds it. The maintainer
   triages the findings and merges the fixes.
4. The next `0.4.x` release is tagged. It opens RFC-0025's window, and
   ADR-0104 §2's limits count from it.
5. Later, a program accepts an application. An ADR supersedes
   ADR-0099 and names the latest release. The freeze starts.
6. The audit runs, its fixes merge, and `0.5.0` is tagged
   (RFC-0023 §3).

**A funder or an auditor.** An application names the latest release
on the day it is sent, and says that the audit reviews the latest
release on the day its scope is agreed. The auditor receives the
scope document and every report of stage 1.

| | A `0.4.x` release before the audit | `0.5.0` |
|---|---|---|
| Feature work | May add it | Adds none that the auditor did not read |
| What reviewed the code in scope | The per-PR reviewers, the tests, the fuzzers, the conformance suite, and stage 1 | The same, and the independent audit, in the areas it covers (§3) |
| Status | Alpha, not for production | The first production candidate |

## Reference-level explanation

**Terms.**

- **In scope:** code in one of the six areas of
  [`docs/audits/scope.md`](../audits/scope.md).
- **Feature work:** a change to code in scope that adds or changes
  behaviour, decided by its own RFC or ADRs, and is not the fix of a
  defect. The fix of a finding, a dependency update, and a change
  outside the six areas are not feature work. Outside them are, among
  others, `crates/*/tests/`, `fuzz/`, the CI reviewers' workflows and
  the documents (`scope.md`, "Out of scope"). The release workflow, the
  release scripts, the systemd units and the example configuration
  are inside them (areas 5 and 6), and a change to their behaviour is
  feature work. The project lead, who authorizes each merge, decides a
  borderline case and says so in the pull request.
- **A pass:** one run of stage 1 over one commit, as RFC-0023 §2
  describes it: the runs, the triage and the report.
- **The freeze:** the time from the ADR that names the audit's commit
  (§3) to the tag `v0.5.0`.

### 1. Feature work merges before `0.5.0`

- Outside the freeze, feature work merges to `main` when its pull
  request is ready and reviewed, whether or not `v0.5.0` exists.
- **This RFC opens no feature.** Each one still needs its own RFC or
  ADRs (`CLAUDE.md`, "RFC vs ADR vs plain PR"), and the fourth
  commitment still rejects what is beyond the phase's scope.
- **The pull request's rules are unchanged:** its fuzz targets and
  seeds
  ([ADR-0060](../adr/0060-continuous-fuzzing-cargo-fuzz-on-the-pinned-stable-toolchain.md)
  §9), its conformance cases
  ([ADR-0062](../adr/0062-conformance-suite-driven-by-the-stock-openssh-client.md)
  §8), and the automated reviewers.
- **The first feature is RFC-0025's.** The implementation of ADR-0100
  to ADR-0103 merges without waiting for `v0.5.0`. The first release
  that includes it opens the window. Policy D, the window's limits
  (ADR-0104 §2) and the rest of RFC-0025 stand.

### 2. A pass of stage 1 before the release

**The rule: a release ships no feature work that no pass has read.**

A pass follows
[ADR-0083](../adr/0083-run-the-ai-assisted-review-through-three-cli-tools-read-only.md)
and
[ADR-0084](../adr/0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md)
as the first one did. Nothing new is built for it.

- **The tools and the environment.** The Codex CLI, `agy` and the
  OpenCode CLI, each read-only on a fresh clone, none building or
  running the code, each on the most capable model the maintainer's
  plan offers when the runs start (ADR-0083 §1, §3). The runs happen
  on the maintainer's machine, under the existing plans. Nothing goes
  into CI, and no API key is added.
- **The prompt.** ADR-0083 §4's template, with `scope.md` after it.
  `scope.md` gains the commit, and any file or decision the feature
  work adds.
- **The commit.** A commit of `main` that holds the feature work,
  named in `scope.md` before the first run, as RFC-0023 §2 requires.
  It is not a released tag. ADR-0084 reviewed `v0.4.0` and rejected
  the head of `main`, because "a finding against it would not say
  which released version it affects". So the triage of a later pass
  adds one step: for each finding that holds, whether the code it
  names is in a released version.
  - If it is, `SECURITY.md` and ADR-0084 §5 apply, as in the first
    pass.
  - If it is only in unreleased code, an ordinary pull request fixes
    it before the tag.
- **The areas.** One run per tool for each area of `scope.md` in which
  feature work changed a file (ADR-0083 §2). A run reviews its area
  whole, as the prompt asks, so it also reads the fixes merged in that
  area since the last pass.
- **The triage.** Every finding gets one of RFC-0023 §2's answers:
  holds, does not hold, or residual. If a Claude model proposes the
  verdicts again, the report says so, as
  [ADR-0089](../adr/0089-a-claude-model-proposes-the-stage-1-verdicts.md)
  §4 requires.
- **The release waits for the triage.** The tag comes after every
  finding in the feature work that holds is fixed, and every residual
  is recorded in threat model §7.
- **No feature work merges between the pass and the tag.** From the
  commit a pass names until its release is tagged, only the fixes of
  its triage and what §4 lets through merge to `main`. A tag is an
  ancestor of `main` (RFC-0017 §4), so feature work merged in that
  window would ship in the release unread. Feature work ready in that
  window waits for the tag, and for the next pass.
- **The report.** It opens with RFC-0023's statement, "This is not an
  independent audit", and has ADR-0084 §4's contents. It is published
  with its raw runs under `docs/audits/ai-review/`, when ADR-0084 §5
  allows.
- **The CHANGELOG entry** of a release that ships feature work opens
  with three statements:
  - what the release adds;
  - that a pass of stage 1 reviewed it, with the report once it is
    published;
  - that no independent audit has read it.
- **A release with fixes only does not wait for a pass.**
  `SECURITY.md`'s targets and
  [ADR-0106](../adr/0106-release-a-fix-with-an-advisory-at-once-and-batch-the-rest.md)
  §1 govern it, as today. If a release with fixes only is cut while
  `main` holds feature work that no pass has read, the maintainer
  reverts that work from `main`, tags the fix, and merges the work
  again, where it waits for its pass. That covers a fix with an
  advisory (ADR-0106 §1) and an early release of other fixes (ADR-0106
  §2). A tag must be an ancestor of `main` (RFC-0017 §4), so this is
  how the release still ships no feature work that no pass has read.
  Otherwise a fix without an advisory waits for the next release
  (ADR-0106 §2), which may be the feature release.

### 3. The audit reviews the release current when it is funded

- **Until a program accepts an application,** ADR-0099 stands, and
  `scope.md` names `v0.4.4` for stage 2. The ADR of §8, item 1,
  supersedes the two bullets of its Decision that §7 names. What
  changes is how that tag is read: it is where the audit's commit
  stands today, and it moves.
- **When a program accepts,** and before the auditor starts, a new ADR
  supersedes ADR-0099 and names the commit.
  - It is a release tag, as RFC-0023 §3 and ADR-0099 require: the
    latest release.
  - `main` holds no feature work beyond it. If `main` holds feature
    work that no release has shipped, the maintainer either ships it
    first, with its pass, or reverts it from `main` until after
    `0.5.0`. The ADR says which.
  - If the audit covers only part of the scope, `0.5.0` holds no
    feature work outside the areas it covers. The tag the audit names
    may already hold such work, shipped in a `0.4.x`, and a tag does
    not move (RFC-0017 §4). So that work is reverted on `main` before
    `0.5.0` is tagged, the revert being one of the changes §4 lets
    through, or `0.5.0` waits for an audit that covers it. The ADR
    says which. The code outside the areas covered that no feature
    work added stays in `0.5.0` unaudited, and the ADR names those
    areas.
  - `scope.md` names the tag, with each area's files, line count and
    decisions at it, as ADR-0099 did for `v0.4.4`.
- **What the auditor receives** is RFC-0023 §3's list, with every
  pass's report in place of one.
- **Telling the programs.**
  - *Who.* The maintainer, who represents the project in the
    application to Sovereign Tech Resilience (ADR-0085 §1).
  - *When.* Once this RFC is accepted. Until then ADR-0099 stands as
    written. If the program answers before that, the maintainer tells
    it then that this RFC is open.
  - *What.* That `v0.4.4` was the latest release when the application
    was sent. That the audit would review the latest release on the
    day its scope is agreed. What has changed in scope since `v0.4.4`,
    as `scope.md` states it. The notice points to this RFC.
  - *Where it is recorded.* In #248, with the answer, as ADR-0085
    records every application.
  - *The other programs.* OSTIF and OTF have answered, and there is
    nothing to tell them. An application sent after this RFC is
    accepted names the latest release of that day and says that the
    commit moves.

  The first change the commit gains is post-quantum user
  authentication. #248 records that the application to Sovereign Tech
  Resilience was sent "for Security Audits and Post-Quantum Encryption
  Readiness".

### 4. The freeze

- From the ADR of §3 until the tag `v0.5.0`, no feature work merges to
  `main`.
- **What does merge:**
  - the fixes of the audit's findings (RFC-0023 §3, ADR-0106);
  - other fixes, under `SECURITY.md`;
  - dependency updates;
  - the reverts of feature work that §3 calls for;
  - changes outside the six areas, as the Terms define them.
- **Why.** The precheck of `release.yml` and the maintainer's own
  check tag only an ancestor of `main` (RFC-0017 §4). What `main`
  holds at the tag is in `0.5.0`.
- **Who enforces it.** The project lead, who authorizes each merge, as
  in ADR-0104 §1. Nothing in CI does.
- **If the audit does not take place,** an ADR that supersedes §3's
  ADR ends the freeze.

### 5. `0.5.0`, and the releases before it

**`0.5.0`** is the commit of §3, plus the audit's fixes, plus what §4
lets through. It holds no feature work that the auditor did not read.

- RFC-0023 §3's condition is unchanged: it "is tagged after every
  finding rated critical or high is fixed and released, and every
  other finding has its answer".
- #248's last two acceptance items are unchanged.
- If no program funds the audit, there is no `0.5.0`. RFC-0023's
  Drawbacks already say so: "If none is, `0.5.0` waits, and the
  project says so in #248."

**Releases before `0.5.0` are `0.4.x`,** whether they carry fixes or
feature work.

- **What RFC-0017 says.** Its one standing rule about numbers is in
  §4: "A failed release consumes its version", and the fix "ships as
  the next patch version". That rule is unchanged. Its Unresolved
  questions name one release: "that release adds a feature and is
  `0.2.0`. A release that only adds artifacts would be `0.1.1`." The
  CHANGELOG shows the same
  practice since: `0.2.0`, `0.3.0` and `0.4.0` each have an "Added"
  section, and `0.4.2`, `0.4.3` and `0.4.4` have none.
- **What this RFC does to it.** It departs from that practice: a
  `0.4.x` release may have an "Added" section. It breaks no rule. The
  CHANGELOG follows Semantic Versioning 2.0.0, whose item 4 says of
  `0.y.z`: "Anything MAY change at any time." Its items 6 and 7, which
  tie fixes to the patch number and features to the minor one, apply
  to `x > 0` (<https://semver.org/spec/v2.0.0.html>).
- **Why.** `0.5.0` already names one release:
  - "First production-candidate release: `0.5.0`", in `README.md`'s
    roadmap and in #248;
  - the release that follows the audit, in RFC-0023 §3, RFC-0025,
    ADR-0088, ADR-0099, ADR-0104 and ADR-0106.

  A feature release called `0.5.0` would give that name to code no
  auditor read. A reader who learned the name from any of those
  documents could take it for the production candidate.
- **What it costs.** A patch number that carries a feature. The three
  statements of §2 at the top of the CHANGELOG entry are there for
  that reader.

### 6. The status stays

Every release before `0.5.0` is alpha and not for production, whatever
it adds. The statements that say so stay as they are, until the
independent audit's report is published and its fixes are released:

- `README.md`:
  - the `status-alpha` badge;
  - "Status": "Not for production before Phase 3", and "The server is
    not hardened for production: it has had no security audit yet";
  - "Install": "QuantumSSH is alpha software and has had no security
    audit yet: it is not for production before Phase 3."
- `SECURITY.md`, "Scope": "While the project is in alpha, only the
  latest release is supported".
- `docs/deployment.md`: "QuantumSSH is **alpha**", and "Staying up to
  date".
- `CLAUDE.md`: "**Status: alpha.**", and "It is **not** hardened for
  production: it has had no security audit."
- The binary's `USAGE` text, which ends its first line with "(alpha)".
- The README of the Homebrew tap, `gonzafg2/homebrew-quantumssh`.

A pass of stage 1 changes none of them. RFC-0023's Summary says of
stage 1: "It is never called an audit." The rows of its guide's table
stand: the status line changes after stage 2, on the commit the
auditor's report names.

### 7. Changes to accepted decisions

**Superseded by this RFC:**

- **RFC-0025, Summary.** "The window opens in the first release after
  `0.5.0`, so that `0.5.0` is the audited code, unless the audit can
  cover the change." The window opens in the first release that
  includes the implementation, before `0.5.0`, and the audit covers
  the change (§1 and §3 of this RFC).
- **RFC-0025 §5, "Sequencing against the audit".** Its last paragraph
  recommends "D, with the window opening in the first release after
  `0.5.0`", the third order of its table. This RFC takes the second
  order, "The window opens before `0.5.0`, and the audit covers the
  change". It changes that row's condition: the project names the
  later commit, and no funder has to ask for it. The first order stays
  the one to avoid, and §5 of this RFC keeps it out of `0.5.0`. Policy
  D stands.
- **When §3 reverts feature work.** The second order holds for each
  feature that a release ships before the audit's commit. Feature work
  that the ADR of §3 reverts from `main` takes the third order: it
  ships in the first release after `0.5.0`, and the audit does not
  cover it.
- **RFC-0025, Drawbacks, first bullet.** "It changes
  pre-authentication code that the audit does not cover, unless the
  audit is extended (§5)." Under §3 of this RFC the audit is extended
  to each feature that a release ships before the audit's commit.
  Until it runs, a pass of stage 1 has read that code, and no audit
  has. Code that §3 reverts is not audited, and does not ship in
  `0.5.0`. If a `0.4.x` shipped it before the revert, it ran there
  unaudited (Drawbacks).
- **RFC-0025, first unresolved question,** "Sequencing against the
  audit". ADR-0104 records how it was settled. §1 of this RFC settles
  it again.

RFC-0025's text is not edited ([`README.md`](README.md), "After
acceptance"). At this RFC's acceptance its Status line points here.

**Extended by this RFC:**

- **RFC-0023 §2, "The commit".** "A commit on `main`, named in the
  scope document before the first run. Every run reviews that commit,
  and no other." That describes one pass. Stage 1 now has a pass
  before each release that ships feature work, each with its own named
  commit (§2). At this RFC's acceptance RFC-0023's Status line points
  here.

**Unchanged in RFC-0023:**

- Its Summary's "`0.5.0` is tagged after it", and §3's commit ("A tag
  on `main` that includes stage 1's fixes, frozen for the audit") and
  condition for `0.5.0`.
- Its Drawbacks say: "A frozen commit ages. Code merged after stage
  2's commit is not audited, and `0.5.0` will contain some." That
  stays true of fixes and of changes outside the scope. §4 keeps
  feature work out of it.
- RFC-0023 does not say that `0.5.0` is the audited code. That
  sentence is RFC-0025's and ADR-0104's.

**Superseded later, by the implementing ADRs** (§8):

- **ADR-0104 §1,** "The implementation merges after `v0.5.0`", whole.
  Its §2, §3 and §4 stand. ADR-0104 is Proposed.
- **ADR-0099,** when a program accepts an application (§3). Two
  bullets of its Decision go first, superseded by the ADR of §8, item
  1, and they bind until that ADR is accepted:
  - "The applications name `v0.4.4`", which §3 changes for an
    application sent after this RFC;
  - "if a program asks for a newer commit, an ADR that supersedes this
    one names it": under §3 the project names it.
- **ADR-0083 and ADR-0084,** for the passes after the first. ADR-0083's
  "The runs happen on the maintainer's machine, once per stage" and
  ADR-0084 §1's one commit are superseded: a pass runs before each
  release that ships feature work, each on its own commit (§2). The
  rest of both is extended, and ADR-0084 §2's layout gains the
  passes.
- **ADR-0100,** Consequences: "the audit of `v0.4.4` does not cover
  it. ADR-0104 sequences the merge after `0.5.0` for that reason."
  ADR-0100 is Proposed.
- **ADR-0107 §3:** "implementing RFC-0025's post-quantum user keys
  after `0.5.0` (ADR-0104)". ADR-0107 is Proposed.

**Unchanged:** ADR-0085, ADR-0088, and ADR-0106, whose §3 keeps
`0.4.x` for a stage-2 fix with an advisory and "`0.5.0` at the latest"
for the others. `MANIFIESTO.es.md` does not change.

**Documents the implementing pull requests change,** not this RFC:

- `README.md`: "for the first release after `0.5.0`" under "What is
  post-quantum today", and the roadmap's line on post-quantum user
  keys;
- `docs/deployment.md` §10: "until a release after `0.5.0` accepts
  composite user keys";
- `docs/audits/scope.md`, at each pass and when the audit's commit is
  named;
- #248's text for the audit and for `0.5.0`.

### 8. What the implementing ADRs decide

1. **At acceptance: the merge order.** An ADR supersedes ADR-0104 §1
   and the two bullets of ADR-0099's Decision that §7 names, says how
   ADR-0100's and ADR-0107's sentences read after it, and records the
   notice of §3.
2. **Before the first pass: how a pass runs.** An ADR extends ADR-0083
   and ADR-0084, and supersedes ADR-0083's "once per stage" and
   ADR-0084 §1's one commit for the passes after the first (§7). It
   decides:
   - the layout of a pass's runs and report under
     `docs/audits/ai-review/`;
   - whether a pass also covers an area that only fixes changed since
     the last pass;
   - what a run may read of the earlier passes (Unresolved questions);
   - whether ADR-0089's proposals are used again.
3. **When a program accepts: the audit's commit.** An ADR supersedes
   ADR-0099 (§3).

## Drawbacks

- **The audit's scope and cost grow.** The scope is 24,126 lines at
  `v0.4.4` (ADR-0099), and each feature adds to it. ADR-0099 already
  notes that 348 more lines are something "a quote may price". The
  size of RFC-0025's implementation is not known: the code is not
  written. A funder that pays for a fixed number of days gets fewer
  days for each line.
- **An application cannot state the final scope.** The commit moves
  until a program accepts, so a program reads a size that may be out
  of date when it decides.
- **It moves the scope of an application already sent.** Sovereign
  Tech Resilience received `v0.4.4` on 2026-12-07. This RFC was
  drafted the next day, and the notice of §3 follows its acceptance. A
  project that moves its scope that soon can read as unsettled, to a
  program that judges prevalence, which RFC-0023 §4 calls "this
  project's weakness at its age".
- **User-authentication code that no auditor read ships in alpha
  releases.** It is pre-authentication code, in the surface the threat
  model trusts most (§4.1), and it makes `ml-dsa`, which has no
  independent audit, verify peer signatures on every server (RFC-0025,
  Drawbacks). Stage 1 is the weaker control: RFC-0023 §2 says that "a
  model's silence about a module is not evidence that the module is
  sound".
- **A user cannot stay behind.** Only the latest release gets fixes
  (`SECURITY.md`), so a user who wants a fix takes the feature
  released before it.
- **Each feature release costs a pass.** The first pass was eighteen
  runs and 31 findings to answer
  ([`report-v0.4.0.md`](../audits/ai-review/report-v0.4.0.md)), and
  the plans have quotas: ADR-0083 §6 says the runs "may be spread over
  several days". The release waits for it, and so does any other
  feature work ready to merge (§2).
- **A fix with an advisory during a pass costs a revert** (§2). The
  feature work leaves `main` and merges again after the tag.
- **The model that wrote the code may propose the verdicts again.**
  ADR-0089's Consequences: the guards "narrow that bias; they do not
  remove it".
- **A patch number carries a feature** (§5). RFC-0025's guide adds a
  concrete cost: once composite lines are in the key files, "a release
  older than the window refuses to start with these key files". An
  operator who goes back from one `0.4.x` to an earlier one can hit
  that.
- **More features under the alpha label.** RFC-0017's Drawbacks say of
  the binaries and the tap: "It can look more mature than it is."
  Each feature adds to that.
- **The freeze returns, at a time nobody chooses.** Feature work open
  when a program accepts waits until `v0.5.0`.
- **Nothing here brings the audit closer.** If no program funds it,
  the project ships alpha releases with no production candidate, for
  as long as that lasts.
- **RFC-0025 and ADR-0104 no longer read alone.** A reader of
  RFC-0025 §5 or of ADR-0104 §1 has to know this RFC exists.

## Rationale and alternatives

### Why this design

- It keeps the gate where it protects something, on `0.5.0`, and
  removes it where it protects nobody, on alpha releases that are
  unaudited in whole.
- It keeps the manifesto, RFC-0023 and #248's acceptance as written.
  The independent audit is still required, and still last.
- It reuses what exists: stage 1's tools, prompt and scope document,
  and ADR-0099's own way of moving the commit. The release workflow
  and its ancestor rule are untouched.
- `0.5.0` keeps one meaning in every document that names it.

### Alternative 1: keep waiting

ADR-0104 §1 as it is. `0.5.0` is then the audited code with nothing
else to argue about, and the audit's scope stays at `v0.4.4`. Not
chosen:

- The wait has no date. On 2026-12-07 two programs had answered no,
  one had not answered, and the fourth has a rule Chile does not meet
  without an exception.
- For all of that time the login stays classical, which RFC-0025 was
  accepted to end, and the implementation is "written against a
  `main` that may move in the meantime" (ADR-0104, Consequences).
- The wait buys alpha users nothing (Motivation).

### Alternative 2: merge now, and tag `0.5.0` from a release branch

ADR-0104's first alternative: `0.5.0` "would come from a branch off
`v0.4.4` with the audit's fixes". Not chosen, for ADR-0104's two
reasons and one more:

- "the precheck's ancestor test is a guarantee of RFC-0017 §4, so
  dropping it needs an RFC";
- "two maintained branches cost more than one maintainer has";
- that `0.5.0` would lack the composite user keys that `0.4.x`
  releases before it accepted. A deployment whose key files hold
  composite lines could not move to the production candidate.

Merging now and releasing nothing until the audit comes to the same
branch. A fix must ship (`SECURITY.md`), its tag must be an ancestor
of `main`, and `main` would hold the feature.

### Alternative 3: drop the independent audit

Stage 1 would be the audit, and `0.5.0` could be tagged now. Not
chosen. RFC-0023 rejected it as its own first alternative:

- it contradicts the manifesto, "una auditoría de seguridad seria es
  indispensable", and threat model §7, where the audit "is the
  principal compensating control";
- it is not independent: the maintainer chooses the tools, runs them
  and decides which findings hold;
- no one answers for what it misses;
- an operator would read "audited" as a claim it is not.

It would also leave #248's acceptance item unmet, and it would have to
amend the manifesto, as RFC-0023 said of it.

### Alternative 4: feature releases take `0.5.0` and later numbers

The production candidate would get a later number. It follows the
practice of §5: a feature raises the minor number. Not chosen, for
§5's reason. ADR-0106 §3, which names `0.4.x` and `0.5.0`, would also
be wrong. The project lead did not choose it at acceptance
(Unresolved questions).

### Alternative 5: pre-release versions, such as `0.5.0-alpha.1`

Semantic Versioning orders them before `0.5.0`. Not chosen:

- `scripts/verify-download.sh`, `scripts/verify-release.sh`,
  `scripts/rebuild-release.sh` and `scripts/release/build.sh` each
  accept only `X.Y.Z`. Changing them changes release-integrity code,
  area 6 of the audit's scope, for a label.
- The name would still carry `0.5.0`.

### Alternative 6: ship the feature compiled out, or off by default

The code would merge, and releases would not accept composite user
keys until the audit. Not chosen:

- compiled out, the release binaries give users nothing, and the
  project builds and tests two configurations;
- off by default, it is the configuration key RFC-0025's Rationale
  rejected: "It would make the stronger setting an option."

### What not doing this costs

Post-quantum user keys, and every later feature in scope, wait for a
funding decision that is not the project's to make.

## Prior art

- **This repository.** The audit's commit has moved once already:
  ADR-0099 superseded ADR-0096 and moved it from `v0.4.3` to `v0.4.4`,
  because under ADR-0096 the twelve fixes of `0.4.4` would not be
  audited. RFC-0025 §5's second order and ADR-0104 §1's last bullet
  describe the path this RFC takes.
- **rustls.** Its `0.1.0` was published on crates.io on 2016-08-27
  (<https://crates.io/crates/rustls/versions>, checked on 2026-12-08).
  Cure53 audited it in May and June 2020 (RFC-0023, Prior art). It
  released for almost four years before that audit.
- **sudo-rs.** Its README records two audits: "an audit of version
  0.2.0 was performed in August 2023, and a second audit of version
  0.2.8 in August 2025"
  (<https://github.com/trifectatechfoundation/sudo-rs>, checked on
  2026-12-08). Each audit names the version it read, and the project
  released between them.
- **Semantic Versioning 2.0.0,** item 4, quoted in §5.

## Unresolved questions

The project lead resolved the first question at acceptance
(2026-12-09), on the pull request: releases before `0.5.0` are
`0.4.x`, as §5 proposes. The others stay open for the ADRs and events
they name.

1. **The numbers before `0.5.0`.** §5 proposes `0.4.x`, and
   Alternative 4 is the other answer. The project lead chose `0.4.x`
   on the pull request.
2. **A program that would audit only `v0.4.4`, or only part of the
   scope.** The ADR of §3 decides whether to accept. §5 holds either
   way, through §3's rule for a partial audit: `0.5.0` has no feature
   work that the auditor did not read. So
   an audit of `v0.4.4` alone, after feature work has shipped, would
   not be enough for `0.5.0`.
3. **Sovereign Tech Resilience answers during this RFC's comment
   period.** §3 says the maintainer then tells it that this RFC is
   open. Whether to accept an offer scoped to `v0.4.4` before the RFC
   is decided is the project lead's call.
4. **The window may close before `0.5.0`.** ADR-0104 §2 closes it "no
   later than twelve months after the release that opens it", and that
   release is now a `0.4.x`. The release that closes it removes
   `ssh-ed25519`, a breaking change that needs negotiation profile
   version 2 and its own RFC (RFC-0015 §3). If the audit is not done
   by then, that RFC decides what the release is called, or moves the
   limit.
5. **What a run may read of the earlier passes.** ADR-0083 §4 notes
   that `v0.4.0` "predates `docs/audits/`". A later commit holds the
   first pass's report, raw runs and triage proposals, and the prompt
   lets a run read any file. RFC-0023 §2 kept the runs apart because
   "A run that read another's list would anchor on it." The ADR of §8
   decides.
6. **Whether ADR-0107's application has been sent** with §3's "after
   `0.5.0`". This draft does not know. If it has, the maintainer tells
   that program too.
7. **How long the project keeps applying,** and whether it looks for
   another way to pay for the audit. RFC-0023's Drawbacks leave it at
   "`0.5.0` waits". This RFC does not change that.

## Future possibilities

- A first audit of part of the scope, such as the pre-authentication
  path, if a program offers less than the whole.
- A second audit after later features. RFC-0023's Future possibilities
  already name "An audit after each change that redraws a trust
  boundary, once the project has the funds".
- Release branches, once the project has more than one maintainer.
  Alternative 2 would then cost less.

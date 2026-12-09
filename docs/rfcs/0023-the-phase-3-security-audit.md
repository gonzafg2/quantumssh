# RFC 0023: The Phase-3 security audit: an AI-assisted review first, then an independent audit

- **Status:** Accepted (2026-12-03). The project lead shortened the 14-day comment period on [#336](https://github.com/gonzafg2/quantumssh/pull/336), with the reason stated there (`docs/rfcs/README.md`, step 5). Its §2 is extended by [RFC-0027](0027-feature-work-merges-before-the-independent-audit.md) §2: stage 1 has a pass before each release that ships feature work.
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-03
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Implementation PR:** [#338](https://github.com/gonzafg2/quantumssh/pull/338), the scope and stage 1's prompt; the implementing ADRs are ADR-0083 to ADR-0085, in [#337](https://github.com/gonzafg2/quantumssh/pull/337)

## Summary

Phase 3's security audit happens in two stages, in this order, over one
written scope.

1. **An AI-assisted review.** The maintainer runs language models from
   three vendors over a frozen commit. Each runs on its own, against the
   scope and the threat model's claims. Every finding gets an answer:
   fixed, shown not to hold, or recorded as a residual risk. The result
   is published as an AI-assisted review. It is never called an audit.
2. **An independent audit.** A security firm with no tie to the project
   audits a later frozen commit, which includes stage 1's fixes. A
   grant or a funding program pays for it. Its report is published
   unedited, with the project's answer to each finding.

Only stage 2 meets #248's acceptance item "An independent audit report
published, with its findings answered". `0.5.0` is tagged after it.

This RFC keeps the manifesto's commitment to a professional audit. It
adds stage 1 before that audit, and does not replace it.

## Motivation

**The commitment.**

- `MANIFIESTO.es.md`, "Necesidad de auditoría profesional": "una
  auditoría de seguridad seria es indispensable". It puts the cost at
  50,000 to 200,000 US dollars, and names Prossimo, Sovereign Tech Fund
  and NLnet as the programs to apply to. Its timeline puts the first
  audit "antes del año dos".
- `README.md`, Phase 3: "Security audit (community-funded or
  grant-funded)".
- [RFC-0003](0003-phase-1-ssh-stack-greenfield-vs-russh.md) planned
  Phase 3 as "hardening and audit", with a "professional security
  audit".
- The threat model, §7: for "Implementation flaws not caught by review,
  tests, or fuzzing", "The Phase-3 security audit is the principal
  compensating control".
- #248's acceptance: "An independent audit report published, with its
  findings answered". Its workstream line says the audit's funding and
  scope are still to be decided, and that it goes last, "once the code
  it would audit is stable".

**Why now.** Every other acceptance item of #248 is met: privilege
separation, continuous fuzzing, the conformance suite, and reproducible
releases, the last with `0.4.0` on 2026-12-03. The audit is all that
stands between the project and `0.5.0`. Funding takes months:
Alpha-Omega's cycle, for example, runs 12 weeks from submission to
decision (§4). The applications have to start before the code is final.

**What review covers today.** Every pull request is reviewed by
automated reviewers: Claude Code Review, Codex through its GitHub App,
and, on demand, opencode
([ADR-0033](../adr/0033-proof-of-review-for-every-automated-reviewer.md),
[ADR-0037](../adr/0037-codex-reviews-via-chatgpt-github-app.md),
[ADR-0049](../adr/0049-opencode-reviewer-on-a-pinned-opencode-2-cli.md)).
Every PR also runs the tests, the fuzz seeds and the conformance suite.
That leaves three gaps:

- **Nobody reviews the whole system.** Each review reads one diff. An
  invariant that spans modules is reviewed only when a PR touches it,
  and then only from that PR's side. Examples are a length that one
  layer checks and another relies on, or the boundary between the
  account-mode launcher and the session helper.
- **Nobody outside the project has reviewed the code.** The maintainer
  wrote it, chose its reviewers, and triaged their findings.
- **The threat model's claims are not checked one by one.** It names
  auditors as one of its readers ("Auditors assessing whether
  QuantumSSH's claims are matched by its design and its code"). No one
  has done that yet.

**Why a stage before the paid audit.** A funded audit buys a fixed
number of expert days. Days spent on findings that a cheaper review
would have caught are days not spent on what only experts find. A
published AI-assisted review, with its findings fixed, also shows a
funder the work already done.

## Guide-level explanation

`docs/audits/` holds three kinds of document:

- **The scope.** One document that both stages work from. It lists the
  code in scope, in priority order, and the threat-model claims to
  check against it.
- **The AI-assisted review.** For each run: the commit, the tool, the
  model and its version, the date and the prompt. Then every finding,
  with its answer and the PR that fixed it, if one did. The report
  opens with what it is not:

  > This is not an independent audit. The maintainer chose the tools,
  > ran them, and decided which findings held.

- **The audit.** The firm's report, unedited, and the project's answer
  to each finding.

What a user reads changes in three steps:

| When | `README.md` status | Threat model §7 |
|---|---|---|
| Today | No security audit | The audit is the principal compensating control |
| After stage 1 | An AI-assisted review is published; no independent audit yet | Unchanged |
| After stage 2 | Audited by the firm, on the commit the report names | Names the report, and the residuals it leaves |

The `0.5.0` release notes link the audit report and the answers.

## Reference-level explanation

### 1. The scope

Both stages use the same scope document. Stage 2 also receives stage
1's report. First-party code today is about 18,500 lines in
`quantumssh-core` and 3,300 in the binary, inline tests included.

**In scope, in priority order:**

1. **The pre-authentication path.** The version exchange, the binary
   packet layer (`wire`), the hybrid key exchange
   `mlkem768x25519-sha256` with strict-kex (`kex`), the transport's
   type-state machine (`transport`), the AEAD ciphers and their stack
   wipes (`cipher`), and the composite host key (`host_key`,
   `composite`). This is threat model §4.1's highest-trust surface.
2. **Authentication.** Public-key authentication, `authorized_keys`
   parsing, and user certificates (`auth`, `cert`).
3. **The account-mode privilege boundary.** The root launcher and its
   protocol (`launcher`), the session helper's identity change
   (`session_helper`, `account`), and the keyring (RFC-0019, RFC-0020,
   RFC-0021).
4. **The session layer.** Channels and their windows (`channel`),
   `exec`, the PTY (`pty`), and SFTP (`sftp`).
5. **The rest of the server.** Admission control (`admission`), the
   accept loop (`server`), configuration parsing, and `quantumssh
   keygen`.
6. **Release integrity.** The release workflow and the scripts that
   build, sign and check a release (ADR-0053, ADR-0054, RFC-0022).

**The questions.** For each area, the reviewers check the code against
the threat model's attack vectors and mitigations (§5, §6), and against
the manifesto's five commitments as `CLAUDE.md` states them for
review: no first-party `unsafe`, no non-hybrid key exchange, no legacy
algorithm compiled in, nothing past the phase's scope, nothing that
narrows the licence.

**Out of scope:**

- the primitive crates themselves, as in `SECURITY.md`'s scope
  (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `aes-gcm`,
  `chacha20`, `poly1305`, `tokio` and the rest of `Cargo.lock`). How
  QuantumSSH calls them is in scope;
- the operating system, the kernel and the container runtimes;
- the CI reviewers' workflows, and the website.

### 2. Stage 1: the AI-assisted review

- **The commit.** A commit on `main`, named in the scope document
  before the first run. Every run reviews that commit, and no other.
- **Three vendors, three command-line tools.** Each vendor's models run
  through one tool, under the maintainer's existing plans:
  - OpenAI, through the Codex CLI, on the ChatGPT plan;
  - Google, through Antigravity's CLI, `agy`, which runs Gemini;
  - DeepSeek, through the OpenCode CLI, on the OpenCode Go plan that
    the opencode reviewer already uses (ADR-0032).

  Models from different vendors are trained apart. We expect them to
  share fewer blind spots than three runs of one model, though nobody
  has measured that here. Claude is
  not one of the three. The maintainer writes the project's code with
  Claude Code, so a Claude run would not be a second look from outside
  the model that wrote it.
- **Independent runs.** Each run gets the same scope document and the
  same prompt, and none sees another's findings. A run that read
  another's list would anchor on it.
- **Read-only.** Each run reads a checkout of the commit. It cannot
  write to the checkout or run commands that change anything, and it
  holds no credential for the repository, as ADR-0049's opencode
  reviewer does.
- **Triage.** The maintainer gives every finding one answer:
  - **holds:** fixed in a pull request, with a test that fails before
    the fix where one can be written;
  - **does not hold:** with the evidence, such as the code path, a test
    or a fuzz run;
  - **residual:** true but accepted, and recorded in threat model §7.

  A finding that holds and affects a released version is handled under
  `SECURITY.md` like any other report: fix, release, advisory, and a
  CVE when one is warranted. The report is published only after those
  fixes are.
- **The report** goes to `docs/audits/` in a pull request, with the
  contents listed in the guide-level explanation. It states no coverage
  figure: a model's silence about a module is not evidence that the
  module is sound.

### 3. Stage 2: the independent audit

- **The auditor.** A security firm or team with:
  - no employment by, contract with, or contribution to the project;
  - published audits of protocol or cryptographic code, ideally in
    Rust.

  The funding program may choose the firm. If it does not, the
  maintainer does, and the implementing ADR records why.
- **Funding.** §4 lists the programs to apply to.
- **The commit.** A tag on `main` that includes stage 1's fixes,
  frozen for the audit. Changes merged during the audit are outside it,
  and the report says so.
- **What the auditor receives:** the scope document, stage 1's report,
  the threat model, the ADRs and RFCs, and the repository.
- **Findings** go through `SECURITY.md`'s private channel and its
  timelines: a first patch, mitigation or substantive update within 14
  days, and a 90-day default embargo. The report is published when the
  fixes for its exploitable findings are released, or when the embargo
  ends, whichever comes first.
- **The report** is published unedited, in `docs/audits/`, with the
  project's answer to each finding: fixed (the PR and the release),
  accepted as a residual (threat model §7), or disputed (with the
  reasoning).
- **`0.5.0`** is tagged after every finding rated critical or high is
  fixed and released, and every other finding has its answer.

### 4. Funding

The programs below were checked on their own pages on 2026-12-03. Their
terms change, so the implementing ADR checks them again before applying.

**Where to apply, in this order:**

1. **Sovereign Tech Resilience** (Sovereign Tech Agency). It pays
   contracted firms to audit open-source projects, and it also lists
   post-quantum readiness and the move to memory safety among its
   aims. Applications are reviewed as they arrive, and no geography
   rule is stated. It judges a project's prevalence, which is this
   project's weakness at its age
   (<https://www.sovereign.tech/programs/resilience>,
   <https://www.sovereign.tech/programs/bug-resilience/criteria>).
2. **OSTIF.** It runs an audit end to end: intake, a request for
   proposals, and the choice of firm. It puts a first audit at 30,000
   to 200,000 US dollars and helps a project find sponsors, so it is a
   route to a funder rather than a funder
   (<https://ostif.org/get-an-audit/>).
3. **OTF Security Lab** (Open Technology Fund). It audits projects
   relevant to internet freedom, worldwide. The application would have
   to make that case for an SSH server
   (<https://www.opentech.fund/labs/security-lab/>).
4. **NLnet Restack.** Audits are an eligible activity, and NLnet's
   grantees can get one from Radically Open Security. A first grant is
   5,000 to 50,000 euros, and the next deadline is 3 January 2027.
   Projects need a "European dimension": at least 60% of the funds to
   people from Horizon Europe-eligible countries, which do not include
   Chile. Proposals from elsewhere are considered only if they are "of
   exceptional quality" and the proposer holds "unique technical
   expertise" (<https://nlnet.nl/restack/eligibility/>,
   <https://nlnet.nl/propose/>).

The maintainer may apply to several at once. Once one funds the whole
scope, the others are withdrawn.

**Programs that do not fit today.** Two of them are among the three the
manifesto names:

- **Sovereign Tech Fund** requires a project to "already exist and
  demonstrate a history and community", and excludes "recently
  launched projects" (<https://www.sovereign.tech/programs/fund>). The
  Agency's Resilience program, above, is the route instead.
- **Prossimo** takes no applications. It picks software that is "very
  widely used" (<https://www.memorysafety.org/about/>).
- **Alpha-Omega** (OpenSSF). Its next submission window runs from 1 to
  31 January 2027, but its own guidance, updated on 2026-11-30, weighs
  against this project on four counts. It says that solo or
  single-maintainer projects have limited reach, and that it invests
  in projects that "are", not "what will be". It is "generally
  skeptical" of corporate open source, and it has "a strong bias for
  funding non-profit entities". For audits, it now points projects to
  the AI companies' own security programs
  (<https://alpha-omega.dev/blog/what-makes-a-good-alpha-omega-grant-proposal/>,
  <https://alpha-omega.dev/grants/how-to-apply/>).

NLnet, the third, closed the NGI Zero Commons Fund, its main call when
the manifesto was written, on 1 June 2026. Restack, above, is one of
its successors (<https://nlnet.nl/commonsfund/>).

**Who applies.** Fleming Science and Technologies SpA, which
`SECURITY.md` already names, or the maintainer as an individual,
whichever each program accepts. Neither is a non-profit. The
implementing ADR decides, per program.

### 5. What changes in the documents

The implementing pull requests change, not this RFC:

- `README.md`: the Phase 3 audit item and the status line, as the table
  in the guide-level explanation shows;
- `docs/threat-model.md` §7: the "Implementation flaws" bullet, after
  stage 2;
- #248's workstream line for the audit.

`MANIFIESTO.es.md` does not change.

### 6. What the implementing ADRs decide

1. **Stage 1's runs.** The model and its version for each tool, the
   prompt, and the environment each run in. The runs use the
   maintainer's existing subscriptions, without new API keys.
2. **The scope document and the report format,** and the frozen commit.
3. **The funding applications:** who applies, to which programs, and
   when.
4. **Stage 2's auditor,** once an application is accepted.

## Drawbacks

- **Stage 1 costs the maintainer's time.** Three runs over about 22,000
  lines will produce findings that do not hold, and each needs an
  answer with evidence. curl's experience shows both sides: a flood of
  AI-generated reports that did not hold, and one researcher's
  AI-assisted list that led to about 50 merged fixes. How long triage
  takes here is not measured.
- **Stage 1 may read as more than it is.** A published review with few
  findings can be mistaken for an audit. The report's opening statement
  and the README's wording exist for that reason.
- **Stage 2 depends on a funder.** No date for `0.5.0` can be promised
  until an application is accepted. If none is, `0.5.0` waits, and the
  project says so in #248.
- **Vendors see the findings.** The code is public, but a finding sent
  to or produced by a vendor's service sits in that vendor's systems
  before it is fixed. The per-PR reviewers already work under the same
  condition.
- **A frozen commit ages.** Code merged after stage 2's commit is not
  audited, and `0.5.0` will contain some.

## Rationale and alternatives

### Why this design

- It keeps the manifesto's commitment, which names a professional audit,
  as written.
- It spends the paid days where they count most, after the cheaper
  findings are gone.
- It uses models from three vendors, none of them the one the code was
  written with.
- It states plainly, in the report and in the README, what each stage
  shows and what it does not.

### Alternative 1: the AI-assisted review is the audit

It would cost nothing and could finish in weeks. It was not chosen:

- It contradicts the manifesto, which this RFC would then have to amend,
  and the threat model's §7.
- It is not independent. The maintainer would choose the tools, run
  them, and decide which findings hold.
- No one answers for what it misses. A model that reports nothing about
  a module gives no evidence about it.
- An operator deciding whether to run QuantumSSH in production would
  read "audited" as a claim it is not.

### Alternative 2: the independent audit alone

It was not chosen. The auditor would spend paid days on findings that
stage 1 can remove, and the application would have no review to show.

### Alternative 3: a bug bounty instead of an audit

It was not chosen. `SECURITY.md` says the project offers no bounty,
because it has no funds for one. A bounty also pays for findings, not
for coverage of a scope.

### Alternative 4: an open call for volunteer reviewers

Volunteers are welcome at any time. It was not chosen as the audit
itself: nobody commits to a scope or a date.

### Alternative 5: formal verification of parts of the code

It would prove properties that review can only sample. It was not
chosen for Phase 3: no part of the code is specified formally, and the
work is larger than the audit. Future possibilities keeps it.

### What not doing this costs

`0.5.0` cannot be tagged under #248, and the threat model's principal
control for implementation flaws stays unmet.

## Prior art

- **rustls.** Cure53 audited rustls, ring and webpki in May and June
  2020. The CNCF paid for it, and the report is public
  (<https://cure53.de/pentest-report_rustls.pdf>).
- **sudo-rs.** Radically Open Security audited sudo-rs in September
  2023, funded by NLnet and ISRG. The report is public and in the
  repository's `docs/audit/`, with one moderate and two low findings
  (<https://tweedegolf.nl/en/blog/106/sudo-rs-first-security-audit>).
  The project's README records a second audit, of 0.2.8, in August
  2025.
- **AI-assisted review.** Google's Big Sleep agent found an exploitable
  stack buffer underflow in SQLite in 2024, in code that had not
  shipped, which fuzzing had not found
  (<https://projectzero.google/2024/10/from-naptime-to-big-sleep.html>).
  In 2025, curl merged about 50 fixes from one researcher's
  AI-assisted reports, after many AI-generated reports that did
  not hold (<https://daniel.haxx.se/blog/2025/10/10/>).

## Unresolved questions

- **Which program funds stage 2,** and therefore which firm audits and
  when. This depends on the applications.
- **Releases between the stages.** Stage 1's fixes may ship as `0.4.x`
  patch releases, or wait for one release. The maintainer decides per
  finding, under `SECURITY.md`.

## Future possibilities

- An audit after each change that redraws a trust boundary, once the
  project has the funds.
- A bug bounty, once funding allows (`SECURITY.md`).
- OSS-Fuzz, once the project meets its bar: "a significant user base
  and/or be critical to the global IT infrastructure"
  (<https://google.github.io/oss-fuzz/getting-started/accepting-new-projects/>).
- Formal verification of the transport's type-state machine or the
  key-exchange state.
- Audits of the primitive crates, coordinated with their upstream
  projects.

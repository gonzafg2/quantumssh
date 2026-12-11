# ADR 0108: Post-quantum user keys merge before `0.5.0`, and the applications name the latest release

- **Status:** Accepted
- **Date:** 2026-12-11 (accepted with this pull request, [#417](https://github.com/gonzafg2/quantumssh/pull/417), as RFC-0027 §8 asks at acceptance; drafted 2026-12-11)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0027](../rfcs/0027-feature-work-merges-before-the-independent-audit.md) (Accepted 2026-12-09; [#408](https://github.com/gonzafg2/quantumssh/pull/408)), its §8, item 1: "At acceptance: the merge order".
  - Supersedes [ADR-0104](0104-the-user-key-window-opens-after-0.5.0.md) §1, whole. ADR-0104 §2, §3 and §4 stand.
  - Supersedes two bullets of [ADR-0099](0099-freeze-v0.4.4-for-the-independent-audit.md)'s Decision: "The applications name `v0.4.4`", and "if a program asks for a newer commit, an ADR that supersedes this one names it". The rest of ADR-0099 stands until a program accepts an application (RFC-0027 §3).
  - States how a sentence of [ADR-0100](0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md) and one of [ADR-0107](0107-apply-to-the-github-secure-open-source-fund-as-the-maintainer.md) read after it (§3).
  - Records the notice to Sovereign Tech Resilience that RFC-0027 §3 requires (§4), under [ADR-0085](0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

RFC-0027 was accepted on 2026-12-09. Feature work now waits for the
independent audit only while an audit is under way:
- outside the freeze, feature work merges to `main` when it is ready
  and reviewed (§1);
- a release ships no feature work that no pass of stage 1 has read
  (§2);
- when a program accepts an application, an ADR supersedes ADR-0099
  and names the latest release as the audit's commit (§3);
- from that ADR until `v0.5.0`, no feature work merges (§4).

These decisions still say otherwise:
- ADR-0104 §1: "The pull request that implements ADR-0100 to ADR-0103
  merges to `main` only once the tag `v0.5.0` exists."
- ADR-0099's Decision: "The applications name `v0.4.4`", and "if a
  program asks for a newer commit, an ADR that supersedes this one
  names it".
- ADR-0100's Consequences and ADR-0107 §3, which cite ADR-0104's order.

RFC-0027 §7 lists them as "Superseded later, by the implementing ADRs",
and §8, item 1, gives them to this ADR. Until it is accepted, the two
bullets of ADR-0099 bind (RFC-0027 §7).

Where the programs stand, as #248 records them:

| Program | State |
|---|---|
| Sovereign Tech Resilience | Sent on 2026-12-07, naming `v0.4.4`. No answer |
| OSTIF | Declined on 2026-12-07 |
| OTF Security Lab | Dismissed on 2026-12-07 |
| NLnet Restack | Not sent. ADR-0085 sends it only if the other three do not fund the whole scope |
| GitHub Secure Open Source Fund | Not sent. It is not an audit application (ADR-0107) |

`v0.4.4` is still the latest release. On 2026-12-11, `git diff v0.4.4`
against `main` shows no change to a file that `docs/audits/scope.md`
lists. `Cargo.lock` has two dependency updates, `sha2` and
`pin-project-lite` ([#399](https://github.com/gonzafg2/quantumssh/pull/399),
[#403](https://github.com/gonzafg2/quantumssh/pull/403)), and
`scope.md` leaves it out.

## Decision

### 1. RFC-0025's implementation merges when it is ready

This section supersedes ADR-0104 §1.

- The pull request that implements ADR-0100 to ADR-0103 merges to
  `main` when it is ready and reviewed. It does not wait for `v0.5.0`.
- **What still holds it back:**
  - the freeze of RFC-0027 §4, if a program has accepted an
    application by then;
  - a pass of stage 1 between its commit and its tag (RFC-0027 §2).

  The project lead, who authorizes each merge, checks both. Nothing in
  CI does. The pull request cites this section in its description.
- **ADR-0100 to ADR-0104** stay Proposed until that pull request, and
  become Accepted with it, as ADR-0104 §1 said.
- **The release that opens the window** is the first that includes the
  implementation. It is a `0.4.x` (RFC-0027 §5), unless the last bullet
  of this section reverts the implementation: then it is the first
  release after `0.5.0` (RFC-0027 §7).
  - It is tagged after a pass of stage 1 has read the implementation,
    every finding that holds in it is fixed, and every residual is
    recorded in threat model §7 (RFC-0027 §2).
  - Its CHANGELOG entry opens with RFC-0027 §2's three statements:
    what the release adds; that a pass of stage 1 reviewed it, with the
    report once it is published; and that no independent audit has
    read it.
  - The same entry announces the window and its limits (ADR-0104 §2).
- **How a pass runs** is the ADR of RFC-0027 §8, item 2, which is
  accepted before that pass.
- **If a program accepts an application first,** the ADR that names the
  audit's commit decides whether the implementation ships before the
  freeze, with its pass, or is reverted from `main` until after
  `0.5.0` (RFC-0027 §3).

### 2. The applications name the latest release

This section supersedes the two bullets of ADR-0099 named above.

- **An application sent after this ADR is accepted** names the latest
  release on the day it is sent. It says that the audit reviews the
  latest release on the day its scope is agreed, and that the commit
  moves until then (RFC-0027 §3).
- **The project names the newer commit.** When a program accepts, and
  before the auditor starts, an ADR supersedes ADR-0099 and names the
  latest release. The program does not have to ask for it.
- **The rest of ADR-0099 stands until then.** `scope.md` names `v0.4.4`
  for stage 2, with its line counts. It is read as where the audit's
  commit stands today. Changes merged after the commit an ADR names are
  outside the audit, and its report says so (RFC-0023 §3).

### 3. How ADR-0100 and ADR-0107 read

Both are Proposed. RFC-0027 §8 asks this ADR to say how their
sentences read, and their text is not edited.

- **ADR-0100, Consequences.** "Pre-authentication code changes, in the
  surface the threat model trusts most, and the audit of `v0.4.4` does
  not cover it. ADR-0104 sequences the merge after `0.5.0` for that
  reason." It reads: the audit of `v0.4.4` does not cover it. The
  implementation merges without waiting for `v0.5.0` (§1). If an audit
  funded first holds it back, it is reverted from `main` and ships in
  the first release after `0.5.0`, outside the audit (RFC-0027 §7).
  Otherwise a pass of stage 1 reads it before its release. The audit covers it when the audit's commit is a
  release that holds it and the audit's scope includes every area the
  implementation changes, area 2, Authentication, among them. If a
  program accepts an audit that leaves one of them out, RFC-0027 §3
  applies: the implementation is reverted on `main` before `0.5.0`, or
  `0.5.0` waits for an audit that covers it. Until then, `0.4.x`
  releases ship pre-authentication code that no auditor has read
  (RFC-0027, Drawbacks).
- **ADR-0107 §3.** "implementing RFC-0025's post-quantum user keys after
  `0.5.0` (ADR-0104)". It reads: implementing RFC-0025's post-quantum
  user keys, which merge without waiting for `v0.5.0` (this ADR, §1).
  The application states it that way.

### 4. The notice to Sovereign Tech Resilience

RFC-0027 §3 requires it, and fixes who, when and what.

- **Who.** The maintainer, who represents the project in the
  application (ADR-0085 §1).
- **When.** Once RFC-0027 is accepted, which it was on 2026-12-09. It
  does not wait for this ADR.
- **How.** Through the channel of the application, at
  <https://apply.sovereign.tech>.
- **Where it is recorded.** In #248, with the date it went out and the
  answer, as ADR-0085 records every application.
- **The text.** Before sending it, the maintainer checks that `v0.4.4`
  is still the latest release and that the scope has not changed.

> Our application of 7 December 2026, for Security Audits and
> Post-Quantum Encryption Readiness, named QuantumSSH `v0.4.4` as the
> commit to audit. It was the latest release that day.
>
> On 9 December 2026 the project accepted RFC-0027:
> <https://github.com/gonzafg2/quantumssh/blob/main/docs/rfcs/0027-feature-work-merges-before-the-independent-audit.md>.
> Under it, the audit reviews the latest release on the day its scope
> is agreed, not `v0.4.4` as such. Until a program funds the audit,
> decided features merge and ship in `0.4.x` releases, each reviewed
> first by another round of the AI-assisted review. Once a program
> funds it, no feature work merges until `0.5.0`, the first production
> candidate, which comes after the audit.
>
> Today `v0.4.4` is still the latest release, and nothing in the
> audit's scope has changed since it. The first feature to merge will
> be post-quantum user authentication (RFC-0025): composite
> ML-DSA-44 + Ed25519 user keys, decided and not yet implemented.
> `docs/audits/scope.md` will state each area's files and line counts
> at the release the audit reviews, and the auditor will receive the
> report of every round of the AI-assisted review.
>
> The rest of the application stands. The project is alpha and not
> for production, and the AI-assisted review is not an audit.

### 5. The documents this ADR's pull request changes

- `README.md`, under "What is post-quantum today" and in the roadmap:
  post-quantum user keys are decided for a `0.4.x` release before
  `0.5.0`, or for the first release after it if an audit funded first
  holds them back (§1).
- `docs/deployment.md` §10: user authentication stays `ssh-ed25519`
  until a release accepts composite user keys.
- The Status lines of ADR-0099, ADR-0100, ADR-0104 and ADR-0107 point
  here.

`docs/audits/scope.md` changes at each pass and when the audit's
commit is named (RFC-0027 §7), not here.

## Consequences

### Positive

- The implementation of post-quantum user keys no longer waits on a
  date nobody can promise. The exposure ADR-0104 records, "anyone who
  can forge Ed25519 and holds a user's public key can log in as that
  user", can end during the window, not only after the audit. Opening
  the window does not end it: `ssh-ed25519` stays accepted. It ends
  as RFC-0025 §5 says, for an account in account mode when its
  `ssh-ed25519` lines are removed and the server restarted, in
  service-account mode when the last line is gone, and for every user
  when `auth.refuse_ed25519_user_keys` is set (ADR-0102). A
  certificate over an Ed25519 key stays accepted until it expires,
  unless the switch is set.
- An audit of the whole scope reviews the code that ships, user
  authentication included. A partial one keeps the feature work
  outside its areas out of `0.5.0` (RFC-0027 §3). Either way, `0.5.0`
  holds no feature work that no auditor read (RFC-0027 §5).

### Negative

- RFC-0027's Drawbacks apply: pre-authentication code that only stage 1
  has read ships in a `0.4.x` release, and it makes `ml-dsa`, which has
  no independent audit, verify peer signatures on every server.
- Sovereign Tech Resilience learns, after its application, that the
  scope may grow. A program that judges a project's maturity may read
  that as unsettled (RFC-0027, Drawbacks).
- The release that opens the window costs a pass of stage 1.

### Neutral

- `v0.4.4` stays the commit named for stage 2 until a program accepts.
  Nothing in the audit's scope has changed since it.
- ADR-0104 §2, §3 and §4, the window's limits, the configuration
  schema's reading and the absence of a check mode, are unchanged.

## Alternatives considered

### Alternative 1: one ADR for each superseded decision

Not chosen. RFC-0027 §8 gives this order to one ADR, and the
superseded parts are one decision: when feature work merges against
the audit. Split, ADR-0104 §1 could be superseded while ADR-0099 still
named `v0.4.4` for new applications.

### Alternative 2: edit ADR-0100, ADR-0104 and ADR-0107 in place

They are Proposed, so their text could change. Not chosen: RFC-0027 §8
asks this ADR to say how they read, and a decision recorded in one
place, with Status lines that point to it, is easier to supersede
later.

### Alternative 3: send no notice until a program answers

Not chosen. RFC-0027 §3 requires it once the RFC is accepted, so the
program decides on the scope it would actually fund.

## Links

- Decision source: RFC-0027 §1, §2, §3, §7 and §8.
- Related ADRs: ADR-0083, ADR-0084, ADR-0085, ADR-0099, ADR-0100,
  ADR-0104, ADR-0106, ADR-0107.
- Related RFCs: RFC-0017, RFC-0023, RFC-0025, RFC-0027.

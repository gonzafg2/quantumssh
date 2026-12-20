# ADR 0104: The user-key window opens after `0.5.0`, and its implementation merges after that tag

- **Status:** Accepted; §1 is superseded by [ADR-0108](0108-post-quantum-user-keys-merge-before-0.5.0-and-the-applications-name-the-latest-release.md) §1 (RFC-0027): the implementation merges when it is ready, without waiting for `v0.5.0`. §2, §3 and §4 stand. The three Negative consequences that follow from §1 fall with it: that user authentication stays classical in `0.5.0`, that the window waits for the audit, and that the implementation waits on a moving `main`
- **Date:** 2026-12-20 (accepted with the implementing pull request [#429](https://github.com/gonzafg2/quantumssh/pull/429); drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Implementing ADR of [RFC-0025](../rfcs/0025-post-quantum-user-keys.md) (Accepted 2026-12-06; [#380](https://github.com/gonzafg2/quantumssh/issues/380)). It answers the RFC's second, seventh and eighth unresolved questions, and records how its first was settled. The startup diagnostic of the RFC's guide is ADR-0100 §5's.
  - It sequences the implementation of [ADR-0100](0100-accept-ssh-mldsa44-ed25519-user-keys-and-certificates.md), [ADR-0101](0101-refuse-to-start-when-two-loaded-keys-share-a-component-key.md), [ADR-0102](0102-the-auth-refuse-ed25519-user-keys-switch.md) and [ADR-0103](0103-user-key-algorithm-on-auth-succeeded.md).
  - The constraint it follows: the release workflow's precheck ([ADR-0053](0053-release-workflow.md); [RFC-0017](../rfcs/0017-alpha-distribution.md) §4). The frozen commit: [ADR-0099](0099-freeze-v0.4.4-for-the-independent-audit.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

RFC-0025 chose policy D, with the window opening in the first release
after `0.5.0`, so that `0.5.0` is the audited code. The audit reviews
`v0.4.4` (ADR-0099), and RFC-0023 makes the audit the last condition
for `0.5.0`, with no date that can be promised.

The release workflow tags only what `main` holds. Its precheck fails
unless the tagged commit is an ancestor of `origin/main`
(`release.yml`, ADR-0053). The audit's fixes will land on `main`. Code
merged to `main` before `v0.5.0` is tagged would then be part of
`0.5.0`, unless `0.5.0` were tagged on an earlier commit that lacks
those fixes. That is the first order of RFC-0025 §5's table, the one it
advises against: user-authentication code that no auditor read, in the
first production candidate.

The RFC also left open:
- the window's limits, proposed as 90 days and twelve months;
- its reading of RFC-0016 (§6): the configuration schema freezes the
  file's keys, not the format of the files they name;
- a mode that checks key files without starting, which it does not
  propose.

The project lead chose on 2026-12-07: write and merge the decisions
now, and the code after `0.5.0`.

## Decision

### 1. The implementation merges after `v0.5.0`

- The pull request that implements ADR-0100 to ADR-0103 merges to
  `main` only once the tag `v0.5.0` exists.
- Nothing in CI enforces this: the project lead, who authorizes each
  merge, does. The implementing pull request cites this section in its
  description.
- Until then, these five ADRs stay Proposed. They become Accepted with
  that pull request.
- The first release after `0.5.0` that includes it opens the window. Its
  CHANGELOG entry announces the window and its limits (§2).
- **If a funder agrees to audit a commit that includes the change**,
  RFC-0025 §5's second order, an ADR that supersedes ADR-0099 names that
  commit, and it supersedes this section too.

### 2. The window's limits

- The window closes **no sooner than 90 days and no later than twelve
  months** after the release that opens it. These are RFC-0025 §5's
  limits, now decided.
- The release that closes it is named by the RFC that defines
  negotiation profile version 2. RFC-0015 §3 requires that RFC and a
  CHANGELOG migration note for removing `ssh-ed25519`.

### 3. The configuration schema and the key files

RFC-0016 freezes the configuration file: its keys, their types and
their meanings. It does not freeze the format of the files those keys
name. That is RFC-0025 §6's reading, and the project lead confirms it.

- So the closing release may refuse to start an unchanged deployment
  whose key files still hold `ssh-ed25519` lines without breaking
  RFC-0016. Whether it does is the closing release's decision: ADR-0102
  §5 makes it the switch's rule and leaves that release to confirm or
  replace it. If it does, the closing RFC's migration note says so.
- `auth.refuse_ed25519_user_keys` stays accepted after the window
  (ADR-0102 §4).

### 4. No check mode

The server gains no mode that checks a key file without starting. It
would be a new feature, which RFC-0025 does not propose. A paste error
in a composite line shows as a failed start, and the operator keeps the
old files for a rollback (RFC-0025's guide).

## Consequences

### Positive

- `0.5.0` is the audited code plus the audit's fixes, with no user
  authentication code that no auditor read.
- The decisions are reviewed now, while RFC-0025 is fresh, and the code
  that follows has a settled design to implement.

### Negative

- User authentication stays classical in `0.5.0`, the first production
  candidate. Threat model §7 and `README.md` already say so.
- The window waits for the audit, which has no date. Until then
  the exposure RFC-0025 describes stays: anyone who can forge Ed25519 and holds a
  user's public key can log in as that user.
- The implementation is written against a `main` that may move in the
  meantime, so it may need rework before it merges.

### Neutral

- RFC-0007's emergency path is unchanged. If Ed25519 is shown to be
  practically broken, `ssh-ed25519` user keys stop at once, through
  that path, whatever this ADR says (RFC-0025's Motivation).

## Alternatives considered

### Alternative 1: merge the implementation now, and tag `0.5.0` from a release branch

`0.5.0` would come from a branch off `v0.4.4` with the audit's fixes.
Not chosen: the precheck's ancestor test is a guarantee of RFC-0017 §4,
so dropping it needs an RFC, and two maintained branches cost more than
one maintainer has.

### Alternative 2: write the code now and leave its pull request open

Not chosen: months of rebasing over a moving `main`, for code that
cannot merge before the tag.

### Alternative 3: open the window in `0.5.0`

Not chosen: it is the order RFC-0025 §5 advises against, unless the
audit covers the change, which §1 handles.

## Links

- Decision source: RFC-0025 §5, §6, and its first, second, seventh and
  eighth unresolved questions.
- Related ADRs: ADR-0053, ADR-0099, ADR-0100, ADR-0101, ADR-0102,
  ADR-0103.
- Related RFCs: RFC-0007, RFC-0015, RFC-0016, RFC-0017, RFC-0023.

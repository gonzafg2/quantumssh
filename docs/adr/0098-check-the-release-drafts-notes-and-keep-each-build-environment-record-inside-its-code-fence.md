# ADR 0098: Check the release draft's notes, and keep each build-environment record inside its code fence

- **Status:** Accepted
- **Date:** 2026-12-06 (accepted with the implementing PR [#389](https://github.com/gonzafg2/quantumssh/pull/389); drafted 2026-12-06)
- **Deciders:** Project lead
- **Related:**
  - Refines [ADR-0054](0054-release-artifact-integrity.md) §4, the maintainer's check. A new step 7 compares the draft's notes before `ready to sign`, which becomes step 8, and the `--publish` form repeats it. [ADR-0080](0080-the-maintainer-rebuilds-the-linux-tarballs-before-signing.md)'s step 6 keeps its number.
  - Refines [ADR-0053](0053-release-workflow.md) §2. The `publish` job refuses a build-environment record that could leave its code fence in the notes.
  - Fixes AIR-029, an Informational finding of stage 1 of the Phase-3 audit ([RFC-0023](../rfcs/0023-the-phase-3-security-audit.md)), tracked in [#376](https://github.com/gonzafg2/quantumssh/issues/376). The report is [`docs/audits/ai-review/report-v0.4.0.md`](../audits/ai-review/report-v0.4.0.md).
  - Phase 3 roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

ADR-0053 §2 has each build job record the runner's `ImageOS` and
`ImageVersion`, and `rustc -vV`, in `build-env-<target>.txt`. The
`publish` job puts the records into the draft's notes. Each record is
copied as it is, between a line of three backticks before it and one
after it (`release.yml`, "Create the draft release").

- **A record can leave its fence.** A record holding a line of three
  backticks closes the fence early, and the lines after it render as
  Markdown on the release page: a heading, a link, false download or
  verification steps. So does a record without a final newline: its
  last line absorbs the closing fence, and the next record renders
  outside any fence.
- **Nothing checks the notes.** `scripts/verify-release.sh` checks the
  tag, the assets, the attestations, `SHA256SUMS`, the gates' records
  and the Linux rebuild. It never reads the release body. No step of
  ADR-0054 §4 names it either.
- **Who can write a record.** The build job, after `cargo build` has
  run every dependency's build script there. ADR-0053 keeps such a
  script out of the jobs that attest and publish (threat model
  §5.5.2.a). The build-environment record is a way from the build job
  into the published page that no later job checked. A build script
  runs as the same user, in the same job, as the record step after it.
- **What an honest run writes.** Fixed labels, the image's name and
  version, and `rustc -vV`'s lines: printable ASCII with no backtick.
  The three records of `v0.4.3` are such text.
- **The finding.** Stage 1 found both halves: the records are embedded
  raw, and the maintainer's check never reads the body (AIR-029). Its
  two triage passes rated it Informational. One called it residual,
  because a compromised release run is outside threat model §6.4's
  defences. The other called it holds, because §6.4 does not name the
  unchecked body.
- **What the same attacker already has.** A build script that controls
  the build job also controls the macOS tarball, which no rebuild
  checks. The notes add a channel to the reader of the release page,
  not to the bytes.

## Decision

### 1. The record rule

A build-environment record goes into the notes only if:

- it is not empty;
- it ends with a newline;
- every byte other than a newline is printable ASCII, `0x20` to `0x7E`;
- it holds no backtick.

The `publish` job applies the rule before it writes the notes. A record
that breaks it stops the job, so no draft is created.

**Why it is enough.** The fence is opened with backticks. CommonMark
closes such a block only at a line of three or more backticks. With no
backtick in the records, and each record ending with a newline, the
closing fence written after a record is the first line that can close
its block. No byte of a record renders outside a fence. The ASCII rule
also keeps carriage returns, control characters and bidirectional
overrides off the page.

### 2. The maintainer's check, step 7

`scripts/verify-release.sh` gains a step between the rebuild (step 6)
and `ready to sign`, which becomes step 8:

1. Find the tag's successful release run, as step 5 does.
2. Download its build-environment artifacts. They must be exactly one
   record for each of the three targets.
3. Write the notes with `scripts/release/release-notes.sh`. It applies
   §1's rule and prints the text the `publish` job writes.
4. Require the draft's body to be byte-identical to that text.

The `--publish` form runs the step again, immediately before printing
the publish command. Notes changed after the first check stop the
release.

### 3. One text, in two places

The `publish` job keeps running no project code: it has no checkout. It
writes the notes inline, as before. `scripts/release/release-notes.sh`
holds the same text and the same rule, for the maintainer's check. The
two are kept in step by:

- **a test.** `tests/release/run_release_checks.sh` requires the script
  to reproduce `v0.4.3`'s published notes byte for byte, from that
  release's records;
- **step 7 itself.** A change to one text without the other fails the
  next rehearsal (ADR-0053 §4), before any release.

### 4. What does not change

- The notes' content, and what the records hold.
- The assets, `SHA256SUMS` and its signature: the notes are not signed.
- ADR-0054 §4's other steps, and the `--publish` form's other checks.

## Consequences

### Positive

- **Text from the build job cannot reach the release page outside a
  fence.** The `publish` job refuses it, and so does the maintainer's
  check.
- **The page outside the fences is the workflow's fixed text.** A
  publish job that wrote other notes is caught at step 7, even if it
  replaced the records: the replacement must pass §1's rule, and the
  notes must be written from it.
- **Notes changed between the check and publishing stop the release.**

### Negative

- **The maintainer adds no text to the draft's notes before
  publishing.** Step 7 refuses any. The notes of `v0.4.2` and `v0.4.3`
  were published as the workflow wrote them.
- **The text lives in two files.** Changing it means changing
  `release.yml` and `release-notes.sh` together. §3 makes a mismatch
  fail; it does not prevent one.
- **An honest record that breaks the rule stops the release.** A future
  `rustc -vV` or image version holding a backtick or a non-ASCII byte
  would do so. The rule would then be revisited by a new ADR. No record
  so far has.

### Neutral

- **A compromised release run stays outside threat model §6.4's
  defences.** It still controls the macOS tarball. The rule only takes
  the release page away from it.
- **Step 7 makes three more `gh` calls** and downloads three small
  artifacts.

## Alternatives considered

### Alternative 1: escape the records instead of refusing them

Open each fence with more backticks than the record's longest run, or
escape the Markdown. Rejected: an honest record never holds a backtick.
Refusing one shows the compromise, where escaping it would publish it
quietly.

### Alternative 2: print the notes for the maintainer to read

Rejected: it relies on someone reading every line at every release. The
comparison is exact and costs nothing.

### Alternative 3: write the notes with `release-notes.sh` in the `publish` job

One copy of the text. Rejected: the job that creates the release would
check out and run project code. ADR-0053 §2 says it "uploads the assets
and does nothing else", and ADR-0053 keeps what the build runs out of
the jobs that attest and publish.

### Alternative 4: publish the records as assets instead of in the notes

Rejected: it changes ADR-0054 §1's fixed set of assets, and the records
would still need a reader. The notes are where ADR-0053 §2 states them.

## Verification

### Tests

`tests/release/run_release_checks.sh`, run by CI on Linux and macOS:

- **`notes_v0_4_3_reproduced`:** `release-notes.sh` writes `v0.4.3`'s
  published notes from its three records, byte for byte. The fixtures
  are in `tests/release/fixtures/v0.4.3/`.
- **Refused records:**
  - a closing fence and a heading appended to a record;
  - a non-ASCII byte;
  - a carriage return;
  - no final newline;
  - an empty record;
  - no record at all.

### Runs

- **The `publish` step.** It was run as `release.yml` holds it,
  stopping before `gh release create`, in an `ubuntu:24.04` container
  on 2026-12-06, on `v0.4.3`'s records:
  - **before this ADR,** from `main` at `4c69d39`: a record with a
    closing fence and `# Download here` appended passed, and the
    heading rendered outside the fence. A record without a final
    newline passed too;
  - **with this ADR:** both stopped the step. The unchanged records
    gave notes identical to `v0.4.3`'s.
- **Step 7 against `v0.4.3`.** `release_run` and `check_notes` from
  `verify-release.sh` found run 47529023574 and its three records. They
  required the published notes to be what `release-notes.sh` writes,
  and passed. The draft check of step 2 does not apply to a published
  release.
- **The rehearsal `rehearsal-adr0098-1`** (ADR-0053 §4), on `main` at
  `ea3bb2f`, on 2026-12-06:
  - release run
    [47652791210](https://github.com/gonzafg2/quantumssh/actions/runs/47652791210)
    passed every job, `attest` and `publish` included, and made a draft
    of five assets;
  - `verify-release.sh rehearsal-adr0098-1` passed every step and ended
    with `rehearsal verified`. Step 5 bound each of the four gate
    records to its target's line of `SHA256SUMS`, step 6 rebuilt both
    Linux tarballs to the same bytes, and step 7 found the draft's notes
    byte-identical to what `release-notes.sh` writes from the run's
    three records;
  - the draft and its tag were then deleted.

  `--publish` refuses a rehearsal tag. Its step 7 is the same
  `check_notes`, and runs first with the next release.

## Links

- Code that implements this decision:
  `scripts/release/release-notes.sh`; `check_notes` and step 7 in
  `scripts/verify-release.sh`; the "Create the draft release" step in
  `.github/workflows/release.yml`.
- Tests: `tests/release/run_release_checks.sh`, with its fixtures in
  `tests/release/fixtures/v0.4.3/`.
- Related ADRs: ADR-0053, ADR-0054, ADR-0055, ADR-0080.
- Prior art: CommonMark 0.31.2, §4.5 "Fenced code blocks".

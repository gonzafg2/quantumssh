# RFC 0026: The project lead decides until the transition to a maintainer team, not until Phase 2 ends

- **Status:** Accepted (2026-12-09). The project lead shortened the 14-day comment period on [#406](https://github.com/gonzafg2/quantumssh/pull/406), with the reason stated there (`docs/rfcs/README.md`, step 5).
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-07
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Implementation PR:** this RFC's own pull request. It amends `GOVERNANCE.md` as its Amendments section requires, the way RFC-0009 amended `MANIFIESTO.es.md` in [#96](https://github.com/gonzafg2/quantumssh/pull/96).

## Summary

`GOVERNANCE.md` says the project lead leads "during Phases 0-2", and
it hands project-shaping decisions to "a majority of the maintainer
team thereafter". Phase 2 ended with `0.1.0` on 2026-11-03. No
maintainer team exists, because the transition's first condition, three
regular contributors besides the project lead, has never held. Read
literally, the document names no one to make a project-shaping
decision in Phase 3. This RFC is one, a governance change, so its pull
request records the explicit affirmation of the project lead, the only
maintainer.

This RFC makes the transition the only thing that ends the
project-lead model. Until the transition, in any phase, the project
lead holds the authority that the text gives "during Phases 0-2". After
the transition, a majority of the maintainer team holds it. The
conditions for the transition stay as they are, and so do how decisions
are made and the license commitment.

## Motivation

The gap shows wherever `GOVERNANCE.md` or a document that restates it
uses phase numbers:

| Where | What it says |
|---|---|
| `GOVERNANCE.md`, "Current model" | "QuantumSSH is in **Phase 0 to Phase 2** of the roadmap" |
| `GOVERNANCE.md`, "How decisions are made" | Project-shaping decisions "require explicit affirmation from the project lead during Phases 0-2, and from a majority of the maintainer team thereafter" |
| `GOVERNANCE.md`, "The license commitment (binding)" | "Unanimous agreement of all current maintainers (during Phases 0-2, this means the project lead)" |
| `docs/rfcs/README.md`, "Decision rule" | "the project lead (during Phases 0–2) or a majority of the maintainer team (after the transition described in `GOVERNANCE.md`)" |
| `docs/infrastructure.md`, opening | "The single-maintainer governance during Phases 0-2" |

The phases were a proxy for the transition: the document expected a
maintainer team by the end of Phase 2. The release condition held with
`0.1.0`. The contributor condition did not: the repository's only human
contributor is the project lead.

Other documents already read `GOVERNANCE.md` by the transition, not
by the phase. Threat model §7 keeps its single-maintainer window open
"Until `GOVERNANCE.md`'s transition criteria are met", and ADR-0008
waits for the maintainer team to grow "past one person, per the
transition criteria in `GOVERNANCE.md`".

The gap has a cost now:
- A pass over OSTIF's audit-preparation guide on 2026-12-07 found it
  ([#248](https://github.com/gonzafg2/quantumssh/issues/248)), under
  the first item of Least Authority's checklist, which the guide points
  to: keep the project's documentation up to date. An auditor or a
  funder that reads the document sees governance that ended with
  Phase 2 and nothing after it.
- The GitHub Secure Open Source Fund asks for "a clear governance
  structure prior to kick-off"
  (<https://github.com/open-source/github-secure-open-source-fund>).
- The project-shaping decisions are the ones the gap touches:
  governance, license, code of conduct, and scope changes that
  contradict the README.

## Guide-level explanation

After this RFC, `GOVERNANCE.md` reads as follows. The project lead
leads until the transition to a maintainer team, and the phase of the
roadmap does not change that.

- **Today.** QuantumSSH is in Phase 3 with one maintainer. The project
  lead affirms project-shaping decisions and settles an RFC that does
  not reach consensus, as during Phases 0 to 2.
- **When the transition happens.** Once three regular contributors
  besides the project lead exist, the project lead invites them, and
  the maintainer team takes over those decisions. This can happen in
  Phase 3 or in a later phase.
- **The release condition** has held since `0.1.0`. The document says
  so, so that a reader knows which condition is still missing.

Nothing changes in how a pull request, an RFC or an ADR is decided.

## Reference-level explanation

### 1. `GOVERNANCE.md`

**"Current model: temporary BDFL", first paragraph.** From:

> QuantumSSH is in **Phase 0 to Phase 2** of the roadmap (see `README.md`).
> During this period, the project is led by a single benevolent dictator:

to:

> Until the transition to a maintainer team described below, the
> project is led by a single benevolent dictator, whatever phase of the
> roadmap (see `README.md`) it is in:

**"Transition to a maintainer team"**, after the two conditions, a new
sentence:

> The second condition has held since `0.1.0` was released on
> 2026-11-03. The first has not.

**"How decisions are made"**, the project-shaping bullet. From
"require explicit affirmation from the project lead during Phases 0-2,
and from a majority of the maintainer team thereafter" to "require
explicit affirmation from the project lead until the transition to a
maintainer team, and from a majority of the maintainer team after it".

**"The license commitment (binding)"** does not change. Its item 1
requires "Unanimous agreement of all current maintainers". Until the
transition, the only current maintainer is the project lead, so the
requirement already names who agrees. Its parenthetical, "(during
Phases 0-2, this means the project lead)", stays as written. The
Amendments section allows that section to change only through its own
procedure: unanimous agreement and a public comment period of at least
60 days. This RFC does not run that procedure for a parenthetical whose
operative words already work; Drawbacks and Alternative 4 say what that
costs.

### 2. `docs/rfcs/README.md`, "Decision rule"

From "the project lead (during Phases 0–2) or a majority of the
maintainer team (after the transition described in `GOVERNANCE.md`)"
to "the project lead (until the transition to a maintainer team
described in `GOVERNANCE.md`) or a majority of the maintainer team
(after it)".

### 3. `docs/infrastructure.md`, opening

From "The single-maintainer governance during Phases 0-2 is documented
in `GOVERNANCE.md`" to "The single-maintainer governance, which lasts
until the transition to a maintainer team, is documented in
`GOVERNANCE.md`".

### 4. What does not change

- The two conditions for the transition, and the project lead's
  commitment to act on them.
- How day-to-day, substantial and project-shaping decisions are made,
  apart from who affirms the last ones after Phase 2.
- The license commitment and its procedure.
- ADR-0008's Context and RFC-0001 also say "Phases 0–2" when they
  restate `GOVERNANCE.md`. They stay as written: an accepted ADR or RFC
  changes only through errata or supersession (ADR-0015, ADR-0052),
  and both were right when accepted. This RFC is the record that the
  phase numbers no longer bound the project lead's authority.

## Drawbacks

- **The project-lead model has no end date.** It ends only when three
  regular contributors exist, and none does today. This was already
  true, since the transition needed both conditions. The phase numbers
  hid it, and this RFC says it openly.
- **One stale parenthetical stays** in the binding section: "(during
  Phases 0-2, this means the project lead)". A reader has to see that
  "all current maintainers" is the operative phrase. The next change
  to that section, which needs its 60-day procedure anyway, can update
  it.
- **It does not settle continuity.** If the project lead becomes
  unavailable, the document names no one else. This RFC does not
  propose a fix; see Unresolved questions.

## Rationale and alternatives

The transition is the event the document cares about. The phases were
its expected date. Tying the authority to the event removes the gap,
and no later phase can reopen it.

### Alternative 1: extend the period to Phases 0-3

Not chosen. It leaves the same gap open at the end of Phase 3, which
could come before any maintainer team does.

### Alternative 2: start the transition at `0.1.0` alone

Not chosen. With no regular contributors, the "maintainer team" would
be the project lead alone under another name.

### Alternative 3: leave the text and read it the same way

Not chosen. `GOVERNANCE.md` is read by auditors, funders and
contributors who do not know the history, and it changes only through
an RFC.

### Alternative 4: also amend the binding section, with its 60-day period

It would remove the stale parenthetical too. Not chosen by default: it
turns a 14-day RFC into a 60-day one, pinned as an issue and announced
on the main channels, to change words that bind nothing. The project
lead can still choose it during this RFC's comment period. The
parenthetical would then become "(until the transition to a maintainer
team, this means the project lead)", and this RFC would stay open for
the 60 days.

## Prior art

- Python ended its BDFL model when Guido van Rossum stepped down in
  July 2018. PEP 13 then set up an elected Steering Council
  (<https://peps.python.org/pep-0013/>). The trigger was the BDFL
  leaving, not a release or a phase.

## Unresolved questions

- **Continuity.** Who acts if the project lead is unavailable for a
  long time: who holds the release key, the domain and the repository,
  and who may publish an advisory. Threat model §7 states the
  single-maintainer residual. A later RFC can propose a clause, once
  someone besides the project lead could take it on.
- **RFC-0007's watch cadence.** RFC-0007 left to `GOVERNANCE.md` who
  watches NIST and IETF and how often. This RFC does not decide it.
  `docs/infrastructure.md`, "What the maintainer follows", lists the
  sources and sets no cadence.

## Future possibilities

- A security lead or a security team, once a maintainer team exists.
- A continuity clause, as above.

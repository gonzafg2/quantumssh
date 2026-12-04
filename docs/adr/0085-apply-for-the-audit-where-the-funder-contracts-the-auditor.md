# ADR 0085: Apply for the audit first where the funder contracts the auditor, and create no non-profit for now

- **Status:** Proposed
- **Date:** TBD (date the ADR is accepted; drafted 2026-12-03)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §3, §4 and the third item of its §6 (Accepted 2026-12-03; [#336](https://github.com/gonzafg2/quantumssh/pull/336)). Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - The auditor, once an application is accepted, is the fourth item of RFC-0023 §6 and gets its own ADR.

## Context

RFC-0023 §4 lists where to apply for stage 2's audit, in this order:
1. Sovereign Tech Resilience;
2. OSTIF;
3. OTF Security Lab;
4. NLnet Restack.

It leaves to this ADR who applies: Fleming Science and Technologies
SpA, which `SECURITY.md` names, or the maintainer as an individual.

The four programs pay in two ways. All four pages were checked on
2026-12-03.

| Program | What the project receives | Who may apply |
|---|---|---|
| Sovereign Tech Resilience | An audit by a firm the Agency contracts | A project; no geography rule is stated |
| OSTIF | An audit it runs, paid by sponsors it helps find | A project, after a first conversation with OSTIF |
| OTF Security Lab | An audit it arranges | Individuals 18 or older, worldwide, among others |
| NLnet Restack | Money, 5,000 to 50,000 euros for a first grant; audits by Radically Open Security as a service to grantees | Individuals and organisations; a "European dimension" that Chile does not meet without an exception |

The maintainer also asked how the company could create a non-profit
arm. Chilean law does not allow one inside a company. Civil Code
article 547 leaves companies out of Title XXXIII. A non-profit is a
separate legal person (article 546): a fundación or a corporación,
under Law 20.500. A company may be its founder or a member. Setting
one up takes these steps:
1. a name certificate from the Registro Civil;
2. statutes, ideally on the Ministry of Justice's model, which the
   municipality may not object to (article 548);
3. a constitutive act signed before a notary, a Registro Civil officer
   or a municipal officer, and filed with the municipal secretary
   within 30 days;
4. 30 days in which the municipality may object;
5. registration in the Registro Nacional de Personas Jurídicas sin
   Fines de Lucro, which is free and creates the legal person;
6. a RUT from the SII.

One legal guide puts the whole process at two to five months. A
non-profit then keeps accounts, files an annual report and balance
sheet, and falls under the Ministry of Justice's oversight. It may pay
a director, or a company related to one, for work other than the
director's post. The board sets that pay, and the payment is reported
to the board in detail (article 551-1).

The one program whose guidance prefers non-profits is Alpha-Omega.
RFC-0023 §4 moved it to the programs that do not fit today, on other
grounds as well: one maintainer, a young project, and a company behind
it.

## Decision

We will apply first to the programs that contract the auditor
themselves, as the project, through the maintainer. We will receive
money, if a program pays any, through the company. We will not create a
non-profit until a program that fits requires one.

### 1. The applications

| Order | Program | Applicant | When |
|---|---|---|---|
| 1 | Sovereign Tech Resilience | The project, represented by the maintainer | Now: it reviews applications as they arrive |
| 2 | OSTIF | The project, represented by the maintainer | Once the tag for the audit exists, through its intake form |
| 3 | OTF Security Lab | The maintainer, as an individual | Now |
| 4 | NLnet Restack | The company | At a call after these three answer, if none funds the full scope |

- **Why these three first.** In each, the program arranges the audit and
  chooses the firm, and the program or its sponsors pay it. No money reaches the project, so nothing has to be invoiced, taxed or
  accounted for in Chile, whoever applies. All three go before NLnet for
  that reason; OSTIF's application waits for the tag, as the next item
  says.
- **OSTIF once the tag for the audit exists.** That tag is the one on
  `main` with stage 1's fixes, which RFC-0023 §3 freezes for the audit.
  OSTIF's first step is a conversation that scopes the audit, so that
  conversation starts from the frozen code, with stage 1's fixes in it.
  Stage 1's report may come later: ADR-0084 §5 publishes it once every
  advisory it needs is out, which can lag the tag. It is sent to OSTIF
  then.
  The cost is time: OSTIF's search for sponsors cannot start before the
  tag exists.
- **NLnet last.** It is the only one that pays money, and its European
  dimension makes it the least likely to accept. Its next deadline, 3
  January 2027, comes before the others are likely to answer, and may
  come before OSTIF is contacted at all.
- **Withdrawing.** Once one program funds the whole scope of RFC-0023
  §1, the other applications are withdrawn.
- **What every application states.** Only what the repository shows:
  - the scope document (ADR-0084);
  - stage 1's report, once it is published;
  - the threat model;
  - RFC-0023;
  - the project's state, alpha, one maintainer, no production
    adoption recorded.

### 2. Money, if a program pays any

- **The company receives it.** It can sign a contract, issue an
  invoice, and keep the accounts that a payment from abroad needs.
- **The maintainer receives it as an individual** only where a program
  pays natural persons and nobody else.
- A grant tied to deliverables may be taxed as income, and possibly
  VAT, rather than treated as a donation. Before signing, an accountant
  confirms how it is taxed.

### 3. No non-profit for now

We will not create a fundación or corporación now:
- none of the four programs requires one;
- the one that prefers one, Alpha-Omega, has objections a non-profit
  would not remove;
- it costs two to five months and yearly reporting.

We revisit this if a program that fits requires a non-profit
recipient. The faster route then is a fiscal sponsor, before a Chilean
fundación.

**Open Source Collective** accepts projects from anywhere and charges
10% of what it receives. It requires the repository to live under an
organisation account, not a personal one, and this repository is under
`gonzafg2` today. Some funders also require a 501(c)(3), which it is
not: it is a 501(c)(6).

## Consequences

### Positive

- Three applications can go out with no new legal entity and no money
  to account for: two now, and OSTIF's once the tag for the audit
  exists.
- Each application rests on what the repository shows, which is what a
  funder can check.
- The steps and the costs of a non-profit are on record, for the day a
  funder requires one.

### Negative

- Sovereign Tech Resilience weighs a project's prevalence, and OTF
  weighs relevance to internet freedom. Neither favours a young SSH
  server, and both may decline.
- No date for stage 2 follows from this ADR. RFC-0023's Drawbacks
  already say so.

### Neutral

- The company stays the entity behind `SECURITY.md`'s legal statement.
  Nothing about the project's licence or governance changes.

## Alternatives considered

### Alternative 1: create a Chilean fundación now

It would make the project eligible where a non-profit is required. It
was not chosen, for the reasons in §3.

### Alternative 2: join Open Source Collective now

It would give the project a non-profit host in days. It was not chosen.
Its 10% fee buys nothing that the first three programs need, since they
pay no money. It also requires moving the repository to an
organisation account, which changes every URL and pin that names
`gonzafg2/quantumssh`:
- the release attestations' signer workflow;
- the Homebrew tap;
- the documentation.

### Alternative 3: every application from the company

It was not chosen. OTF's Security Lab takes individuals, and the
audit-only programs pay no money. A company applicant would also add
weight to the "corporate open source" reading that Alpha-Omega already
holds against projects like this one.

## Links

- Code or configuration that implements this decision: none. The
  applications and their outcomes are recorded in #248.
- Related ADRs: ADR-0084.
- Related RFCs: RFC-0023 §3, §4 and §6.
- Sources, checked on 2026-12-03:
  - <https://www.sovereign.tech/programs/resilience>;
  - <https://ostif.org/get-an-audit/>;
  - <https://www.opentech.fund/labs/security-lab/>;
  - <https://nlnet.nl/restack/eligibility/>;
  - <https://alpha-omega.dev/blog/what-makes-a-good-alpha-omega-grant-proposal/>;
  - Open Source Collective's eligibility and fees,
    <https://docs.oscollective.org/interested-in-joining-osc/acceptance-criteria>
    and <https://docs.oscollective.org/welcome-and-introduction-to-osc/fees>;
  - the Civil Code, Title XXXIII,
    <https://www.bcn.cl/leychile/navegar?idNorma=172986>;
  - the Ministry of Justice's model statutes,
    <https://www.minjusticia.gob.cl/modelos-estatutos-asociaciones-y-fundaciones/>;
  - the registration procedure,
    <https://www.chileatiende.gob.cl/fichas/11333-registro-de-personas-juridicas-sin-fines-de-lucro>.

# ADR 0107: Apply to the GitHub Secure Open Source Fund as the maintainer, for security work that is not the audit

- **Status:** Proposed; how §3's "after `0.5.0` (ADR-0104)" reads after RFC-0027 is in [ADR-0108](0108-post-quantum-user-keys-merge-before-0.5.0-and-the-applications-name-the-latest-release.md) §3
- **Date:** TBD (date the ADR is accepted; drafted 2026-12-07)
- **Deciders:** Project lead
- **Related:**
  - Sits next to [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §4 and [ADR-0085](0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md), which choose where to apply for stage 2's audit. It changes neither. It follows ADR-0085 §2 on who receives money.
  - The governance the program asks for: `GOVERNANCE.md`, as [RFC-0026](../rfcs/0026-the-project-lead-decides-until-the-transition-not-until-phase-2-ends.md) amended it (accepted 2026-12-09, [#406](https://github.com/gonzafg2/quantumssh/pull/406)).
  - Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).

## Context

ADR-0085 sent three applications for stage 2's audit on 2026-12-07.
On the same day OTF's Security Lab dismissed its application and OSTIF
declined. Sovereign Tech Resilience has not answered. NLnet comes after
those three answer (ADR-0085 §1).

A search for other funders on 2026-12-07 found the GitHub Secure Open
Source Fund. It does not pay for an audit, but it pays maintainers for
security work. Its page
(<https://github.com/open-source/github-secure-open-source-fund>),
read on 2026-12-07, says:

| Term | What the page says |
|---|---|
| Money | 10,000 US dollars per project: 6,000 during the program, 2,000 at the 6-month check-in and 2,000 at the 12-month one. "All funding goes directly to the maintainers" |
| Program | Three weeks: 15 hours of instruction, workshops and work on project-specific security milestones, with meetings in Pacific time; then 2.5 hours at each check-in, 20 hours in all |
| Also | Office hours with the GitHub Security Lab, security health reviews twice a year, incident-response planning and support, Azure credits |
| Who may apply | A maintainer 18 or older, or a team of up to two, located in a region GitHub Sponsors supports. Chile is one ([GitHub's list](https://docs.github.com/en/sponsors/getting-started-with-github-sponsors/about-github-sponsors#supported-regions-for-github-sponsors)) |
| The project | A clear open-source license; "demonstrated community traction and adoption"; "clear governance structure prior to kick-off" |
| When | Rolling. One application is considered for every session; selected applicants have a virtual interview |
| Selection | "evaluated upon the program and funding ability to impact security". GitHub also invites "important, fast growing projects" |

On 2026-12-07 the repository showed:
- 6 stars and 2 forks;
- one human contributor, the maintainer;
- 162 downloads of release assets across six releases, counting
  signatures and the maintainer's own checks;
- no recorded production use.

The traction the program asks for is this project's weakness, as it
was for Sovereign Tech Resilience (ADR-0085's Consequences).

The amount is no route to stage 2. RFC-0023 §4 cites OSTIF's estimate
for a first audit: 30,000 to 200,000 US dollars.

## Decision

We will apply to the GitHub Secure Open Source Fund now, with the
maintainer as the applicant. The program pays security work around
the audit, and the audit applications stay as they are.

### 1. The applicant and the money

- **The maintainer applies**, alone, since there is no second
  maintainer.
- **The maintainer receives the money as an individual**, through a
  GitHub Sponsors profile, because the program pays maintainers and
  nobody else. That is the exception in ADR-0085 §2.
- **The Sponsors profile** is set up if the project is selected,
  before the first payment. The application says that none exists
  today.
- **Tax.** Before the maintainer signs or accepts the program's terms,
  an accountant confirms how the money is taxed, as ADR-0085 §2
  requires.

### 2. What the application states

Only what the repository shows, as in ADR-0085 §1:
- the alpha status, one maintainer and the numbers above;
- the five advisories published with `0.4.2`, which stage 1 found;
- the threat model, `SECURITY.md` and stage 1's report;
- the work the money would pay for, from §3.

### 3. What the money pays for

The maintainer's time on security work the project has already
decided:
- fixing stage 2's findings, under ADR-0106;
- implementing RFC-0025's post-quantum user keys after `0.5.0`
  (ADR-0104);
- the project-specific milestones the program sets with GitHub.

It does not pay for the audit, and it does not replace the
applications of ADR-0085.

### 4. Withdrawing

ADR-0085 §1 withdraws the other audit applications once one program
funds the whole audit. This application is not one of them and stays
open.

## Consequences

### Positive

- An application that costs one form, to a program that takes
  maintainers in Chile and applications all year.
- If selected: paid time for decided security work, a review by the
  GitHub Security Lab, and a path for incident support.

### Negative

- The project is likely to be turned down on traction.
- Selection costs 20 hours, with meetings in Pacific time.
- The money goes to a person, not to the company. It is taxed as the
  accountant says, and the project's accounts do not show it.

### Neutral

- The Azure credits are of no use: the project runs no service
  (`docs/infrastructure.md`).
- Whatever the answer, the audit applications go on as ADR-0085 says.

## Alternatives considered

### Alternative 1: do not apply

Not chosen. The form is short, and the program is the only one found
that pays maintainers in Chile for security work and takes
applications all year.

### Alternative 2: a FUTO microgrant

FUTO gives one-time microgrants of 1,000 to 5,000 US dollars to "small
or early-stage projects", and takes applications by email
(<https://futo.org/grants/>). Not chosen now: it is at most half the
amount, and it ties no security work to the money. It can be a later
ADR.

### Alternative 3: HeroDevs' Open Source Sustainability Fund

It funds maintainer time and independent audits, but for projects "the
world runs on", such as Axios, Vue.js and Apache Tomcat
(<https://www.herodevs.com/sustainability-fund>). Not chosen: the
project is far from that.

## Links

- Decision source: the search for funders of 2026-12-07; the program's
  page and GitHub's list of Sponsors regions, as cited above.
- Related ADRs: ADR-0085, ADR-0104, ADR-0106, ADR-0108.
- Related RFCs: RFC-0023, RFC-0025; RFC-0026, accepted on 2026-12-09
  ([#406](https://github.com/gonzafg2/quantumssh/pull/406)).

# RFC 0028: The manifesto states as fact only what its sources support — MANIFIESTO amendment, no commitment changed

- **Status:** Accepted (2026-12-09). The project lead shortened the 14-day comment period on [#414](https://github.com/gonzafg2/quantumssh/pull/414), with the reason stated there (`docs/rfcs/README.md`, step 5).
- **Authors:** Gonzalo Fleming Garrido
- **Created:** 2026-12-08
- **Roadmap issue:** [#248](https://github.com/gonzafg2/quantumssh/issues/248) (Phase 3)
- **Amends:** `MANIFIESTO.es.md`, in five paragraphs: statements of fact, and one statement of plan that names two programs this project cannot apply to (§5.1). No commitment, no opinion, no heading and no part of the signature changes.
- **Implementation PR:** this RFC's own pull request. It amends `MANIFIESTO.es.md` the way RFC-0009 did in [#96](https://github.com/gonzafg2/quantumssh/pull/96) and RFC-0011 in [#167](https://github.com/gonzafg2/quantumssh/pull/167).

## Summary

`MANIFIESTO.es.md` states ten things as fact that are wrong, have no
source, or stopped being true. This RFC makes **one decision**: each of
the ten is replaced by what its source says today, and nothing else in
the manifesto changes.

The ten are in five paragraphs:

1. **"El segundo es el reloj cuántico."** What SSH's key exchange rests
   on today, the claim that governments are recording SSH traffic to
   decrypt it "en 10 o 15 años", and "ya está comprometida".
2. **"OpenSSH está respondiendo."** Since which release
   `sntrup761x25519-sha512@openssh.com` is in OpenSSH, and "no ML-KEM"
   about GitHub.
3. **"La ventana regulatoria."** CNSA 2.0 "para 2033", and "ENISA
   recomienda migración antes de 2030".
4. **"La ventana de oportunidad."** Microsoft's fork, and `qssh`'s
   license.
5. **"Necesidad de auditoría profesional."** The funding programs the
   project will apply to: two of the three it names take no
   application from it.

The five commitments, the voice, the structure and every judgment stay
as written. §6 lists the judgments, and §7 the statements of fact that
were checked and left alone.

## Motivation

**A fact-check found them.** A fact-check done for a paper about the
project compared the repository's documents with each other and with
their sources. Two pull requests corrected what a plain documentation
pull request may correct:

- [#410](https://github.com/gonzafg2/quantumssh/pull/410) rewrote the
  README's harvest-now-decrypt-later passage, which said
  "Nation-state adversaries are recording encrypted SSH sessions
  today, betting they can decrypt them in 10–15 years", with no
  source.
- [#412](https://github.com/gonzafg2/quantumssh/pull/412) rewrote the
  README's sentence that said "Today's SSH key exchange relies on
  classical Diffie-Hellman over elliptic curves".

Both left the manifesto, and said why. #410: "It is the Spanish
founding text and is not reworded in a documentation PR." #412: "The
manifesto changes only through an RFC." This is that RFC.

**The manifesto now contradicts the README.**

| The manifesto says | The README says, since #410 and #412 |
|---|---|
| "Hoy, el intercambio de claves SSH se apoya en Diffie-Hellman sobre curvas elípticas y RSA." | "SSH was built on classical public-key cryptography", and OpenSSH "has offered post-quantum key agreement (KexAlgorithms) by default since release 9.0 (April 2022)" |
| "agencias de inteligencia de varios gobiernos están grabando tráfico SSH cifrado en este momento, apostando a poder descifrarlo en 10 o 15 años" | NIST IR 8547 and RFC 10042, quoted, and "Both describe a threat; neither reports an observed case." |
| "Cualquier sesión que proteja información de larga duración […] ya está comprometida." | Such a session "is exposed to it when its key exchange is classical" |

**It contradicts itself.** The paragraph that says SSH key exchange
rests "hoy" on elliptic-curve Diffie-Hellman and RSA is followed by
one that says OpenSSH has shipped a hybrid post-quantum exchange since
9.0 and that "La 10.0 hizo de ML-KEM el default".

**A read of the whole text found the rest.** The same check, applied
to every statement of fact in the manifesto, found seven more: the
release in which OpenSSH's hybrid exchange became the default, a date
that only an earlier NSA document gives, a recommendation attributed
to the wrong body, a clause about GitHub and two statements about
other projects that today's sources do not support, and two funding
programs that this project cannot apply to. §2 to §5 give each one.

**What goes wrong if they stay.**

- The README sends the reader to the manifesto for the project's
  reasons. A reader who checks them finds an accusation against
  unnamed governments with no source, and a statement about another
  project's license that has not matched that license since August
  2026.
- The manifesto asks to be checked. Its fifth commitment rests trust
  on "la posibilidad de que cualquier persona pueda verificar las
  afirmaciones". Statements that fail that check weaken the
  commitments printed next to them.
- The urgency argument does not need the unsourced version. NIST, the
  IETF and OpenSSH state the threat, and that is enough to act on.

## Guide-level explanation

After this RFC, a reader of the manifesto finds the same document: the
same nine sections, the same five commitments, the same voice. Five
paragraphs read differently.

- **The quantum clock.** SSH was built on classical public-key
  cryptography. What is still classical today is named: the key
  exchange of any connection whose two ends do not negotiate a hybrid
  one, and the signatures that authenticate hosts and users.
  Harvest-now-decrypt-later is stated as a threat, with the three
  sources that describe it, and with no date and no claim that anyone
  has been caught doing it. A long-lived session is "exposed" when its
  key exchange is classical; it is no longer "already compromised".
- **OpenSSH's response.** The hybrid exchange is the default since
  9.0, which is what the release notes say. The sentence about GitHub
  no longer says "no ML-KEM".
- **The regulatory window.** The NSA's dates are the ones its current
  FAQ gives, 2027 and 2031. The European date is attributed to the
  European Union's coordinated roadmap, and to high-risk use cases.
- **The window of opportunity.** Microsoft "published" a fork; the
  text no longer says it has one. `qssh` is described by what it is
  today: its own protocol, under GPL-3.0 or a commercial license.
- **The audit.** The programs named are ones the project can apply to.

## Reference-level explanation

Every source below was read on 2026-12-08. Unless a line says
otherwise, it was fetched from its own site, and each quotation was
matched against the fetched text.

### 1. "El segundo es el reloj cuántico"

From:

> **El segundo es el reloj cuántico.** Hoy, el intercambio de claves
> SSH se apoya en Diffie-Hellman sobre curvas elípticas y RSA. Ambos
> caen frente al algoritmo de Shor en una computadora cuántica
> suficientemente capaz. La amenaza que importa hoy no es *"las
> computadoras cuánticas existirán mañana"*. La amenaza es
> **harvest-now-decrypt-later**: agencias de inteligencia de varios
> gobiernos están grabando tráfico SSH cifrado en este momento,
> apostando a poder descifrarlo en 10 o 15 años. Cualquier sesión que
> proteja información de larga duración —código fuente, secretos de
> infraestructura, datos bancarios regulados, correspondencia
> personal— ya está comprometida.

to:

> **El segundo es el reloj cuántico.** SSH se construyó sobre
> criptografía de llave pública clásica: intercambio de claves
> Diffie-Hellman, sobre campos finitos y sobre curvas elípticas,
> autenticado con firmas clásicas (RSA, ECDSA, Ed25519). Todo eso cae
> frente al algoritmo de Shor en una computadora cuántica
> suficientemente capaz. El intercambio de claves ya empezó a cambiar,
> pero sigue siendo clásico en toda conexión cuyos dos extremos no
> negocian uno híbrido: un servidor o un cliente antiguo, una
> implementación que no lo tiene, una configuración que lo apaga. Las
> firmas que autentican a servidores y usuarios van más atrás: OpenSSH
> habilitó una post-cuántica, la compuesta `ssh-mldsa44-ed25519`,
> recién en la versión 10.6, de octubre de 2026. La amenaza que
> importa hoy no es *"las computadoras cuánticas existirán mañana"*.
> La amenaza es **harvest-now-decrypt-later**: un adversario puede
> grabar hoy tráfico SSH cifrado y descifrarlo más adelante, cuando
> exista una computadora cuántica capaz de romper su intercambio de
> claves. Así la plantean
> [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf),
> [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html#section-1)
> y [OpenSSH](https://www.openssh.org/pq.html): los tres describen una
> amenaza; ninguno reporta un caso observado. Cualquier sesión que
> proteja información de larga duración —código fuente, secretos de
> infraestructura, datos bancarios regulados, correspondencia
> personal— queda expuesta a ella cuando su intercambio de claves es
> clásico.

The sentence "La amenaza que importa hoy no es…" stays word for word.
Three statements change.

**1.1 The key exchange.** "Hoy, el intercambio de claves SSH se apoya
en Diffie-Hellman sobre curvas elípticas y RSA" is wrong for the
implementation the manifesto itself calls dominant.

- OpenSSH: "OpenSSH has offered post-quantum key agreement
  (KexAlgorithms) by default since release 9.0 (April 2022), initially
  via the sntrup761x25519-sha512 algorithm. More recently, in OpenSSH
  9.9, we have added a second post-quantum key agreement
  mlkem768x25519-sha256 and it was made the new default scheme in
  OpenSSH 10.0 (April 2025)." <https://www.openssh.org/pq.html>
- **Which connections stay classical.** The same page, on the warning
  that 10.1 added: "it means that the server you connected to did not
  offer one of the two post-quantum key agreement algorithms". Its
  remedy is to update the server, and for a current server to "check
  whether the KexAlgorithms option has disabled their use".
- **The signatures.** The same page: "most currently-used signature
  algorithms (including RSA and ECDSA) can be broken by a quantum
  computer". The 10.6 release notes, "released on 2026-10-06": "All:
  enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm."
  <https://www.openssh.org/txt/release-10.6>. The 10.4 notes had it as
  "experimental support" that "is not enabled by default".
- **What SSH was built on.** RFC 10042 §1: SSH "performs key
  establishment using key exchange methods based on Elliptic Curve
  Diffie-Hellman (ECDH) style schemes", and a large quantum computer
  would render "the current key exchange and authentication methods in
  SSH insecure". The new sentence lists what the README lists.

**1.2 The recording, and its date.** "agencias de inteligencia de
varios gobiernos están grabando tráfico SSH cifrado en este momento,
apostando a poder descifrarlo en 10 o 15 años" has no source, in the
manifesto or in any other document of the repository. The three
sources that describe the threat describe it as one that can happen:

- NIST IR 8547 §1: "Encrypted data remains at risk because of the
  “harvest now, decrypt later” threat in which adversaries collect
  encrypted data now with the goal of decrypting it once quantum
  technology matures."
  <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- RFC 10042 §1: "While large quantum computers are not available
  today, an adversary could record the encrypted communication sent
  between the client and server in an SSH session and later decrypt it
  when sufficiently large quantum computers become available."
  <https://www.rfc-editor.org/rfc/rfc10042.html#section-1>
- OpenSSH: "The attacker need not perform this attack in real time;
  they may collect encrypted SSH sessions now and then decrypt them
  later once they have access to a quantum computer."
- **No observed case.** A search of the three for "harvest",
  "collect", "captur", "record", "intercept" and "store now" finds the
  threat described, and no report that it has been observed.
- **No source gives "10 o 15 años".** OpenSSH gives a wider range, for
  the machine and not for the decryption: "Estimates for when a
  cryptographically-relevant quantum computer will arrive, based on
  the rate of progress in the field, range from 5-20 years, with many
  observers expecting them to arrive in the mid-2030s." NIST IR 8547
  dates no quantum computer (#412). The new text gives no range.

**1.3 "ya está comprometida".** It states as done what the sources
state as a risk with a condition. OpenSSH: "Traffic sent today is at
risk of decryption unless post-quantum key agreement is used." The new
sentence keeps the list of what is at stake and says such a session
"queda expuesta a ella cuando su intercambio de claves es clásico".

### 2. "OpenSSH está respondiendo"

From:

> Desde la versión 9.0 incluye `sntrup761x25519-sha512@openssh.com`
> como intercambio híbrido. La 10.0 hizo de ML-KEM el default. GitHub
> habilitó SSH post-cuántico híbrido (el mismo
> `sntrup761x25519-sha512@openssh.com`, no ML-KEM) el 17 de septiembre
> de 2025, seleccionado automáticamente sin configuración para
> clientes modernos.

to:

> Desde la versión 9.0 usa por defecto
> `sntrup761x25519-sha512@openssh.com` como intercambio híbrido. La
> 10.0 hizo de ML-KEM el default. GitHub habilitó SSH post-cuántico
> híbrido (el mismo `sntrup761x25519-sha512@openssh.com`) el 17 de
> septiembre de 2025, seleccionado automáticamente sin configuración
> para clientes modernos.

The rest of the paragraph stays as written.

**2.1 "incluye" becomes "usa por defecto".** OpenSSH has included that
algorithm since 8.5, disabled, and made it the default in 9.0.

- The 8.5 release notes, "released on 2021-03-03": "The previous
  sntrup4591761x25519-sha512@tinyssh.org method is replaced with
  sntrup761x25519-sha512@openssh.com", and "this both the updated
  method and the one that it replaced are disabled by default".
  <https://www.openssh.org/txt/release-8.5>
- The 9.0 release notes, "released on 2022-04-08": "use the hybrid
  Streamlined NTRU Prime + x25519 key exchange method by default
  ("sntrup761x25519-sha512@openssh.com")".
  <https://www.openssh.org/txt/release-9.0>

**2.2 "no ML-KEM" goes.** It was true of the day it describes and is
not true of GitHub now.

- GitHub's post of 2025-09-15 announces
  `sntrup761x25519-sha512`, "also known by the older name
  `sntrup761x25519-sha512@openssh.com`", and says: "We’ll enable the
  new algorithm on September 17, 2025". The date, the algorithm and
  the automatic selection stay.
  <https://github.blog/engineering/platform-security/post-quantum-security-for-ssh-access-on-github/>
- On 2026-12-08, `ssh -vv -T git@github.com` shows the server's
  proposal starting with
  `mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com`,
  and an OpenSSH 10.6p2 client negotiates `mlkem768x25519-sha256`.
- The README's sentence, which #410 checked and left, has no such
  clause. Dropping two words aligns the manifesto with it and adds no
  statement about today that would age.

### 3. "La ventana regulatoria"

From:

> La NSA, en su guía CNSA 2.0, exige criptografía post-cuántica en
> sistemas de seguridad nacional para 2033. ENISA recomienda migración
> antes de 2030.

to:

> La NSA, en su guía CNSA 2.0, exige criptografía post-cuántica en
> sistemas de seguridad nacional: desde 2027 en toda adquisición
> nueva, y a fines de 2031 su uso pasa a ser obligatorio. La hoja de
> ruta coordinada de la Unión Europea recomienda migrar los casos de
> uso de alto riesgo a más tardar a fines de 2030.

The rest of the paragraph stays as written.

**3.1 CNSA 2.0, "para 2033".** The date comes from the advisory of
2022, where it is one of three, for some classes of product. The NSA's
current FAQ gives other dates, and they are earlier.

The NSA's host refuses scripted downloads, so both documents were read
through a search service's copy of the files at the URLs the threat
model cites. A reviewer can open them in a browser.

- **What 2033 was.** The advisory, *Announcing the Commercial National
  Security Algorithm Suite 2.0*, under "Other requirements for NSS":
  "NSA anticipates the following timetable". In it, 2033 is the date
  of exclusive use for three classes and of replacement for a fourth:
  - "Web browsers/servers and cloud services: support and prefer CNSA
    2.0 by 2025, and exclusively use CNSA 2.0 by 2033."
  - "Operating systems: support and prefer CNSA 2.0 by 2027, and
    exclusively use CNSA 2.0 by 2033."
  - "Niche equipment (e.g., constrained devices, large public-key
    infrastructure systems): support and prefer CNSA 2.0 by 2030, and
    exclusively use CNSA 2.0 by 2033."
  - "Custom applications and legacy equipment: update or replace by
    2033."

  Two other classes had 2030: software and firmware signing, and
  "Traditional networking equipment (e.g., virtual private networks,
  routers)". For the whole: "NSA expects the transition to QR
  algorithms for NSS to be complete by 2035 in line with NSM-10."
  <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- **What is required now.** The FAQ, "October 2026 Ver. 2.2", under
  "What is NSA’s recommended timeframe for CNSA 2.0 adoption?":
  - "CNSSP 15 states that by January 1, 2027, CNSA 2.0 algorithms
    will be required in all new acquisitions for NSS".
  - "By December 31, 2030, all NSS equipment and services that cannot
    support CNSA 2.0 must be phased out unless otherwise granted an
    exception."
  - "By December 31, 2031, CNSA 2.0 algorithms are mandated for use,
    unless otherwise noted, to achieve full QR for NSS."

  <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>
- **For which systems.** The same FAQ: "NSA does not mandate
  requirements on any other entity outside of NSS." The manifesto's
  "en sistemas de seguridad nacional" already says so, and stays.
- The new sentence gives the first and the last of the FAQ's three
  dates. The dates are CNSSP 15's, which the FAQ reports; "la NSA, en
  su guía CNSA 2.0" stays as the manifesto's attribution.

**3.2 "ENISA recomienda migración antes de 2030".** The date is real;
the body and the scope are not.

- **Whose recommendation.** *A Coordinated Implementation Roadmap for
  the Transition to Post-Quantum Cryptography*, "Part 1, Version: 1.1,
  EU PQC Workstream, 11.06.2025". The European Commission published it
  on 23 June 2025: "The EU Member States, supported by the Commission,
  issued a roadmap and timeline". Its author is the NIS Cooperation
  Group's work stream on post-quantum cryptography, "co-chaired by
  Germany, France and the Netherlands".
  <https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography>,
  <https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography>
- **What it recommends.** "high-risk use cases should be transitioned
  to PQC as soon as possible, no later than the end of 2030." Its
  timeline: "By 31.12.2030: […] The PQC transition for high-risk use
  cases has been completed", and "By 31.12.2035: The PQC transition
  for medium-risk use cases has been completed." So 2030 is for
  high-risk use cases, and it is "no later than the end of", not
  "before".
- **ENISA's part.** The roadmap gives ENISA a supporting one, in two
  sentences: "The EU, via the Commission and ENISA, provides a bridge
  between the PQC roadmap and the activities undertaken under the
  ECCG", and "The Commission and ENISA can also support peer sharing
  between Member States". ENISA's own page for its webinars on the
  subject attributes the roadmap the same way: "The NIS Cooperation
  group published in June 2025 a Roadmap for the Transition to the
  PQC".
  <https://www.enisa.europa.eu/events/enisa-pqc-webinars-how-is-estonia-approaching-the-post-quantum-cryptography-transition>
  No ENISA publication with a 2030 date was found.

### 4. "La ventana de oportunidad"

From:

> Microsoft tiene un fork experimental para Azure. Existe también
> `qssh`, otro proyecto en Rust con foco post-cuántico, distribuido
> bajo un modelo source-available con NDA.

to:

> Microsoft publicó un fork experimental para Azure. Existe también
> `qssh`, otro proyecto en Rust con foco post-cuántico, con un
> protocolo propio y distribuido bajo GPL-3.0 o una licencia
> comercial.

The rest of the paragraph stays as written, including the judgment
that follows it (§6).

**4.1 "tiene" becomes "publicó".**

- The fork is `microsoft/Quantum-Safe-OpenSSH`, which the README's
  "Related work" names. On 2026-12-08 its repository answers 404, to
  the GitHub API and to a plain request for its page. The Wayback
  Machine's index reports a copy of 2024-10-12.
- A search service's copy of the repository shows it archived, and
  created on 2020-04-21. Its README: "This project makes available,
  through the Azure marketplace, Linux virtual machines pre-configured
  with post-quantum enabled OpenSSH." It builds on Open Quantum Safe's
  "fork of openssh-portable 7.9", and is "intended for research,
  prototyping, and experimentation purposes only".
- Whether Azure's marketplace still lists the images was not
  established: the listing refuses scripted requests.
- "publicó" is true either way. "tiene" is not supported today.

**4.2 `qssh`'s license.** The statement matched `qssh`'s own license
file when the manifesto was written, and stopped matching it on
2026-08-08.

- **Then.** Commit `540cd461`, authored on 2026-03-21, "Initial public
  release — README, license, and collaboration model", carries a
  "Paraxiom Source Collaboration License v1.0": "Source code for this
  project is maintained in a private repository and is available under
  a **Collaboration Agreement**", and "An NDA or collaboration
  agreement may be required depending on context."
- **Now.** Commit `fe89b16d`, of 2026-08-08: "chore: relicense to
  GPL-3.0 with commercial option". The README: "Two regimes, at the
  recipient's choice: **GPL-3.0-only** (the default, reciprocal) or a
  **Paraxiom commercial licence** for products that cannot carry the
  GPL." The source is in the public repository, and crates.io lists
  every version since `0.4.2` (2026-09-13) as `GPL-3.0-only`.
  <https://github.com/Paraxiom/qssh>,
  <https://crates.io/crates/qssh/versions>
- **Two things that do not fit.** The repository's one-line
  description still ends "Source available under collaboration
  agreement." And crates.io lists the versions before `0.4.2`, of
  September 2025 to February 2026, as `MIT OR Apache-2.0`, all of them
  yanked. Neither changes what the license file and the README say
  today.
- **Its own protocol.** The README's first line: "A post-quantum
  secure shell written in Rust, with its own protocol." And: "it
  speaks its own protocol by design, shares no code with OpenSSH, and
  does not interoperate with OpenSSH peers."
- **Why the new clause has two facts.** The paragraph names each
  earlier effort by what sets it apart. For `qssh` that was its
  license, which no longer sets it apart in the way the text said. The
  new clause says what does today, in `qssh`'s own words: its
  protocol, and its two licenses. "con un protocolo propio" is the one
  place where this RFC adds a fact instead of replacing one; the
  fourth unresolved question asks whether to keep it.

### 5. "Necesidad de auditoría profesional"

From:

> Vamos a postular a programas de financiamiento como Prossimo,
> Sovereign Tech Fund y NLnet.

to:

> Vamos a postular a programas de financiamiento como los de la
> Sovereign Tech Agency y NLnet.

The rest of the paragraph stays as written, the cost included (§7).

**5.1 Two of the three take no application from this project.**
[RFC-0023](0023-the-phase-3-security-audit.md) §4 established it on
2026-12-03 and said so: "Programs that do not fit today. Two of them
are among the three the manifesto names". Checked again:

- **Prossimo.** Its page describes how it chooses: "We identify high
  impact projects, build and maintain relationships with maintainers
  and funders, help develop plans, and coordinate the work." Its first
  risk criterion is "Very widely used (nearly every server and/or
  client)". The page has no application process.
  <https://www.memorysafety.org/about/>
- **Sovereign Tech Fund.** "The open source component must already
  exist and demonstrate a history and community. Speculative or
  recently launched projects are not eligible."
  <https://www.sovereign.tech/programs/fund>
- **Where the project applies.** RFC-0023 §4 and
  [ADR-0085](../adr/0085-apply-for-the-audit-where-the-funder-contracts-the-auditor.md)
  put first Sovereign Tech Resilience, a program of the same Sovereign
  Tech Agency, and keep NLnet, through Restack. The new sentence names
  the Agency and NLnet, and not one program of each, so that the next
  change of program does not make it false.
- **This is the one change to a statement of plan.** The other nine
  describe the world. This one describes what the project will do, and
  it is here because its premise is a fact about two programs: the
  sentence names them as programs the project will apply to, and they
  take no application from it. It falls under the one decision: the
  sentence is replaced by what its sources support. The project lead
  kept it at acceptance (fifth unresolved question).

### 6. What does not change

- **The five commitments.** No line of "Cinco compromisos" is in this
  pull request's diff. Three statements inside them could be read as
  statements of fact. They are listed here and not changed, because a
  commitment's text is outside this RFC:
  - "Es el primer lenguaje de sistemas con el rendimiento de C,
    garantías de seguridad de memoria en tiempo de compilación, y
    herramientas modernas." A claim of priority. It was not checked.
  - "25 años", in the third commitment. See §7.
  - "Port forwarding, X11 forwarding, agent forwarding y todo lo demás
    son opt-in explícitos, detrás de feature flags y configuración."
    It states the rule for such features. None of the three exists in
    the server today.
- **The voice and the structure.** The nine sections, their headings,
  the epigraph and the signature stay.
- **Every judgment.** The statements below are opinions, forecasts or
  rhetoric. None has a source to check it against, and none changes.
  - *El punto de partida:* SSH "sostiene internet", and "Cada
    despliegue, cada servidor, cada pipeline de CI, cada dispositivo
    embebido con un plano de control habla SSH"; OpenSSH as "una obra
    maestra", written "con disciplina ejemplar"; an ecosystem that
    "ha producido una secuencia constante de CVEs", with no count;
    "lo frágil que se ha vuelto la cadena de confianza"; which threat
    "importa hoy"; "La dirección es correcta"; a base that "ningún
    equipo —por bueno que sea— puede auditar exhaustivamente".
  - *La hipótesis:* all of it. It states what the project is.
  - *Lo que no somos:* "OpenSSH es lo suficientemente rápido";
    "Implementarla es difícil; inventarla está fuera de discusión."
  - *Por qué ahora:* "Rust llegó a la madurez para sistemas
    críticos"; "SSH todavía no ha tenido su momento […] Pensamos que
    llegó tarde"; "En Latinoamérica esto va a llegar"; "Cada uno toma
    una ruta válida. Ninguno ocupa el espacio que QuantumSSH apunta a
    llenar […] Ese espacio está abierto."
  - *Para quién es esto:* industries that "no encuentran herramientas
    pensadas para ese mundo"; an SSH server as "una pieza que falta";
    "Hemos sido consumidores de software de sistemas durante décadas."
  - *Lo que estamos dispuestos a aceptar:* "Nadie va a poner
    QuantumSSH en producción el primer año"; "un nicho dentro de un
    nicho"; "el activo más valioso del proyecto".
  - *Cómo medimos el éxito* and *Una invitación:* goals and an
    invitation.
- **The judgment after §4's change.** "Ninguno ocupa el espacio que
  QuantumSSH apunta a llenar" was written when `qssh`'s source needed
  an agreement. It stays as the author's judgment. One fact bears on
  it and is now in the text: `qssh` speaks its own protocol, not SSH.
- **Code, configuration, and every other document.**

### 7. Statements of fact checked and left as they are

| The manifesto says | What the source says | Left because |
|---|---|---|
| OpenSSH is "aproximadamente 120.000 líneas de C" | `openssh-10.6p2.tar.gz`: 123,661 lines in the `.c` files outside `regress/` and `openbsd-compat/`, counted again; #410 counted the same | It holds |
| "La puerta trasera de `xz-utils` en 2024, que apuntaba directamente al camino de autenticación de OpenSSH a través de una dependencia de compresión" | The report of 2024-03-29: "openssh does not directly use liblzma. However debian and several other distributions patch openssh to support systemd notification, and libsystemd does depend on lzma." The backdoor redirected `RSA_public_decrypt`, called "during a pubkey login". <https://www.openwall.com/lists/oss-security/2024/03/29/4> | It holds for the `sshd` those distributions shipped. The dependency was theirs, not OpenSSH's; the first unresolved question asks whether to say so |
| "La 10.0 hizo de ML-KEM el default." | The 10.0 release notes: "the hybrid post-quantum algorithm mlkem768x25519-sha256 is now used by default for key agreement" | It holds |
| GitHub, "el 17 de septiembre de 2025, seleccionado automáticamente sin configuración para clientes modernos" | GitHub's post: the date in §2.2, and "it will automatically choose the new algorithm by default if your client prefers it. No configuration change should be necessary unless you modified your client’s defaults." | It holds |
| "una base de 25 años" | "OpenSSH 1.2.2 release, which was shipped with OpenBSD 2.6 in December 1, 1999": 27 years. <https://www.openssh.org/history.html> | A round number, and the third commitment uses the same one |
| "Cloudflare reemplazó nginx con Pingora (Rust) y reportó reducciones significativas de CPU y memoria." | Cloudflare, 2022-09-14: "requiring only a third of the CPU and memory resources of our previous proxy infrastructure". <https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/> | It holds |
| "Microsoft reescribe partes de Windows en Rust." | Windows Insider Blog, 2023-07-12: "win32kbase_rs.sys contains a new implementation of GDI region. While this is a small trial, we will continue to increase the usage of Rust in the kernel." Microsoft Learn today: "We're expanding the integration of Rust into Windows kernel". <https://blogs.windows.com/windows-insider/2023/07/12/announcing-windows-11-insider-preview-build-25905/> | It holds |
| "El kernel de Linux acepta drivers en Rust." | The tree has them: `drivers/net/phy/ax88796b_rust.rs`, `drivers/gpu/nova-core/`. <https://docs.kernel.org/rust/> | It holds |
| ISRG "financia reescrituras de `sudo`, `ntpd` y el stack DNS a través de su proyecto Prossimo" | Prossimo: "we funded a joint development effort […] to rewrite sudo and su in Rust"; "Prossimo contracted Tweede golf to implement NTP in Rust"; "We are investing in a DNS implementation called Hickory DNS". Its work on the first two "is complete". <https://www.memorysafety.org/> | It holds. Two of the three are finished, and the present tense covers the third |
| "Reguladores bancarios en UK, EU y Estados Unidos están emitiendo guías de "preparación cuántica"." | United Kingdom: the PRA, the FCA and the Bank of England, *Effective practices: Cyber risk and resilience management relating to quantum computing*, 19 November 2026. European Union: the EBA, 3 December 2026, "banks need to start preparing now for the transition to post-quantum cryptography (PQC)"; the chair of the ECB's Supervisory Board, 22 September 2026, "Banks therefore need to prepare for a transition to quantum-resistant cryptography." United States: the G7 Cyber Expert Group, "chaired by the U.S. Department of the Treasury and the Bank of England", 25 September 2024 and 12 January 2026; New York's Department of Financial Services, 3 December 2026 | It holds today. The British regulators call theirs "not part of the regulators’ formal expectations", and the Treasury says of the G7 group's: "The roadmap and its associated timeline are not prescriptive" |
| "OpenSSH integra post-cuántico incrementalmente." | The release notes of 8.5, 9.0, 9.9, 10.0, 10.4 and 10.6, as §1 and §2 quote them | It holds |
| "Open Quantum Safe mantiene forks de investigación." | `open-quantum-safe/openssh`: last push 2026-11-19, "currently based on OpenSSH version **10.4**", "for prototyping and evaluation purposes". Its `boringssl` fork is live too; its `libssh` and `openssl` forks are archived | It holds |
| "Apache 2.0 desde el primer commit." | The first commit, `99d8209` of 2026-05-10, has `LICENSE` with the Apache License 2.0, and the manifesto | It holds |
| "Usamos los algoritmos que NIST estandarizó y a los que la comunidad converge." | ML-KEM is FIPS 203 and ML-DSA is FIPS 204; `mlkem768x25519-sha256` is RFC 10042 and OpenSSH's default | It holds |
| An audit "cuesta entre 50 mil y 200 mil dólares" | OSTIF: "initial audits could range anywhere from $30k to $200k". <https://ostif.org/get-an-audit/> | An estimate inside the one range a source gives |

### 8. Restatements this pull request does not change

- **`README.md`, "Related work".** Three sentences were out of date
  when this RFC was drafted:
  - of `qssh`, the *source-available collaboration license* (§4.2);
  - of "Microsoft `Quantum-Safe-OpenSSH`", "distributed as Azure VM
    images", in the present tense (§4.1);
  - of Open Quantum Safe's `openssh` fork, "based on older OpenSSH"
    (§7).

  The README is not the founding text, so a documentation pull
  request corrected them during this RFC's comment period:
  [#415](https://github.com/gonzafg2/quantumssh/pull/415).
- **`docs/threat-model.md` §9** cited the CNSA 2.0 FAQ as "Ver. 2.1,
  December 2024". #415 updated it to Ver. 2.2 of October 2026, the
  copy read for §3.1.
- **RFC-0023** quotes the manifesto's three programs in its
  Motivation. It was right when accepted and stays as written
  (ADR-0052).

## Drawbacks

- **A third amendment in five months.** RFC-0009 said touching the
  manifesto "should be rare". This one changes five paragraphs; each
  of the two before it changed one.
- **The new facts will age too.** OpenSSH 10.6, the dates 2027 and
  2031, and `qssh`'s license are true on 2026-12-08. When one of them
  moves, the manifesto needs another RFC and another 14 days. The
  changes that could avoid a date or a name do (§2.2, §5.1); the
  others cannot without losing what the sentence says.
- **The quantum paragraph is longer, and has three links.** The
  manifesto had one external link. Sources are the point of the
  change, but the paragraph reads less like a manifesto than it did.
- **The urgency reads cooler.** "ya está comprometida" was the
  paragraph's strongest line. What replaces it is what the sources
  support.
- **Three sources were not read from their own site.** A search
  service's copy stands in for §3.1's two NSA documents, whose host
  refuses scripted downloads, and for the README of Microsoft's fork,
  whose repository no longer answers (§4.1).

## Rationale and alternatives

The manifesto argues from facts to commitments. If a reader finds a
fact wrong, the reader has a reason to doubt the argument, and the
commitments are what the project is asking that reader to trust.
Correcting the facts in place, and only the facts, keeps the argument
and what it rests on in the same document.

### Alternative 1: leave the manifesto as a historical document, with an erratum note

The text would stay as written in May 2026, under a dated note that
lists what is no longer accurate, the way ADR-0015 and ADR-0052 let an
accepted ADR or RFC carry an erratum.

- **For it.** A founding text has a date, and a reader may want the
  words that founded the project. It changes no sentence of the
  author's.
- **Against it.** Not chosen:
  - An ADR or an RFC records a decision taken on a date, and its
    erratum protects that record. The manifesto is not such a record.
    It has no acceptance date, it speaks in the present tense, and
    RFC-0009 and RFC-0011 already amended it in place.
  - Three of the ten are not a matter of time passing: OpenSSH had
    included `sntrup761x25519-sha512@openssh.com` since 8.5, no source
    attributes the 2030 date to ENISA, and the claim about governments
    never had a source. A note cannot present those as history.
  - The reader meets the wrong statement first and the correction
    second, if at all. The README sends readers to this text.
  - Git keeps the words of May 2026 for anyone who wants them.

### Alternative 2: amend it

Chosen, as §1 to §5 do: the smallest replacement that makes each
statement true, with its source in this RFC.

### Alternative 3: correct it in a plain documentation pull request

[#23](https://github.com/gonzafg2/quantumssh/pull/23) did that on
2026-05-24, for GitHub's algorithm. Not chosen: since
[#164](https://github.com/gonzafg2/quantumssh/pull/164), where all
three automated reviewers flagged a manifesto edit in a documentation
pull request (RFC-0011, Motivation), the manifesto changes only
through an RFC, and #410 and #412 held to that. A comment period is
the right cost for the founding text, even when no commitment moves.

### Alternative 4: remove the dated facts

The manifesto could name no release, no date and no other project,
and never age. Not chosen: "Por qué ahora" is an argument from dated
facts, and without them it is an assertion.

### What not doing this costs

The README and the manifesto keep disagreeing. The paper that
prompted the fact-check, a funder or an auditor reads the founding
text of a security project and finds statements its own README
withdrew.

## Prior art

- [RFC-0009](0009-zero-legacy-moving-frontier.md) and
  [RFC-0011](0011-zero-legacy-floor-reconciliation.md), the two
  amendments of the manifesto, both of commitment #3. This one follows
  their layout and touches no commitment.
- #410 and #412, which corrected the same statements in the README
  and the threat model, and whose evidence §1 reuses and checks again.
- [ADR-0015](../adr/0015-permit-annotated-errata-in-adrs.md) and
  [ADR-0052](../adr/0052-permit-annotated-errata-in-rfcs.md), the
  errata mechanism that Alternative 1 would borrow.

## Unresolved questions

The project lead resolved them at acceptance (2026-12-09), on the pull
request, with the answer each one proposes: questions 1 and 2 leave
the manifesto's text as it is, the funding sentence changes as §5
says, question 7 records what stays unverified, and the comment period
was shortened on #414.

1. **The `xz-utils` sentence.** "a través de una dependencia de
   compresión" reads as a dependency of OpenSSH. It was one of
   `libsystemd`, which distributions' patches linked into `sshd` (§7).
   The README says the same. This RFC leaves both. The project lead
   may prefer the precise version here, with the README following in
   a documentation pull request.
2. **"25 años".** OpenSSH is 27 years old. The number is in "El punto
   de partida" and in the third commitment. Changing one and not the
   other would be worse than leaving both.
3. **GitHub and ML-KEM.** §2.2 removes "no ML-KEM". The alternative
   is to say that GitHub offers ML-KEM today, which no GitHub
   announcement was found for, and which would age.
4. **"con un protocolo propio"** (§4.2). Keep the added fact, or
   replace the license clause alone.
5. **The funding sentence** (§5.1). Change it as proposed, or leave a
   statement of plan as its author wrote it and let RFC-0023 be the
   record.
6. **The cost of an audit.** "entre 50 mil y 200 mil dólares" against
   OSTIF's "$30k to $200k". Left as the author's estimate.
7. **What was not verified.**
   - The two NSA documents, from the NSA's own host. Of the FAQ, the
     text after its "CNSSP 15 and NSM-10" section was not read, the
     answer on Executive Order 14412 included.
   - Whether Azure's marketplace still lists Microsoft's images.
   - "el primer lenguaje de sistemas…", inside the first commitment.
8. **The comment period.** `docs/rfcs/README.md`, step 5: 14 days,
   which end on 2026-12-22. The project lead may shorten it on the
   pull request, with the reason stated.

## Future possibilities

- A lighter lane for a correction of fact in the manifesto, as
  ADR-0052 gave accepted RFCs. It would be a change to how the
  founding text is governed, and so its own RFC.
- An English translation of the manifesto. None exists.

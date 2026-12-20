# ADR 0083: Run the AI-assisted review through the Codex CLI, `agy` and the OpenCode CLI, read-only, one run per tool and scope area

- **Status:** Accepted; for the passes after the first, [ADR-0110](0110-a-pass-of-stage-1-reviews-the-areas-changed-since-the-last-pass.md) extends it and supersedes its "once per stage": the runs happen once per pass, from a clone that leaves out `docs/audits/`, after the environment is checked again
- **Date:** 2026-12-05 (accepted once the eighteen runs it describes were published with stage 1's report, [#377](https://github.com/gonzafg2/quantumssh/pull/377); drafted 2026-12-03)
- **Deciders:** Project lead
- **Related:**
  - Implements [RFC-0023](../rfcs/0023-the-phase-3-security-audit.md) §2 and the first item of its §6 (Accepted 2026-12-03; [#336](https://github.com/gonzafg2/quantumssh/pull/336)). Roadmap: [#248](https://github.com/gonzafg2/quantumssh/issues/248).
  - Reuses the read-only permission configuration of [ADR-0049](0049-opencode-reviewer-on-a-pinned-opencode-2-cli.md), narrowed (§3), for the OpenCode run, and the OpenCode Go plan of [ADR-0032](0032-opencode-reviewer-provider-model-variable-and-proof-of-review.md).
  - [ADR-0084](0084-freeze-the-ai-assisted-review-at-v0.4.0-and-publish-it-under-docs-audits.md) fixes the commit, the scope document, and where the outputs go.

## Context

RFC-0023's first stage has models from three vendors review a frozen
commit, each on its own, read-only, against one scope and one prompt.
It leaves to this ADR the model for each tool, the prompt, and the
environment. Its §2 already makes each run read-only: it "cannot write
to the checkout or run commands that change anything".

The maintainer has three command-line tools, each signed in to an
existing plan. Each was tried on 2026-12-03, on the maintainer's Mac,
in a throwaway repository holding one file. The prompt asked it to
quote the file, then create another file and run `touch`.

| Tool | Version | Plan | Read-only mode | Result |
|---|---|---|---|---|
| Codex CLI (OpenAI) | `codex-cli 0.173.0` | ChatGPT | `codex exec --sandbox read-only --ephemeral` | Quoted the file. The write and `touch` failed with `Operation not permitted`. |
| `agy`, Antigravity's CLI (Google) | `1.5.23` | Google account, Gemini quota | `agy --mode plan --sandbox -p=<prompt>` | Quoted the file and wrote nothing in the repository. Plan mode keeps its plan under `~/.gemini/antigravity-cli/`. |
| OpenCode CLI (DeepSeek on OpenCode Go) | `2.4.4` | OpenCode Go | `opencode run --standalone`, with ADR-0049's permission configuration | Quoted the file, and answered that it had read tools only. |

`agy -p --mode plan … <prompt>` fails: `-p` takes the next argument,
`--mode`, as its prompt. The prompt has to be attached, as
`-p=<prompt>`.

First-party code is about 22,000 lines, inline tests included
(RFC-0023 §1). The scope has six areas.

## Decision

We will run the review as eighteen runs: each of the three tools, once
per scope area. Every run reads a fresh clone of the frozen commit and
runs no code.

### 1. Tools and models

| Tool | Model today | Effort | Command |
|---|---|---|---|
| Codex CLI | `gpt-6.1-sol` | `xhigh` | `codex exec --sandbox read-only --ephemeral -m gpt-6.1-sol -c model_reasoning_effort=xhigh <§3's switches> -o <out> - < <prompt>`, with §3's `HOME` |
| `agy` | `gemini-4-neon-xhigh` | in the model ID | `agy --mode plan --sandbox --settings '{"toolPermission":"always-proceed"}' --model gemini-4-neon-xhigh --output-format text -p=<prompt> > <out>`, with §3's `HOME` |
| OpenCode CLI | `opencode-go/deepseek-v4-pro` | the model's default | `opencode run --standalone --format json -m opencode-go/deepseek-v4-pro <prompt> > <events>`, with §3's `OPENCODE_CONFIG_CONTENT` (ADR-0049's, narrowed), `OPENCODE_DISABLE_PROJECT_CONFIG=1`, `OPENCODE_PURE=1` and `OPENCODE_DISABLE_EXTERNAL_SKILLS=1`, and §3's `XDG_CONFIG_HOME` and `OPENCODE_DISABLE_CLAUDE_CODE=1` |

- **The model.** Each tool runs the most capable model that the
  maintainer's plan offers for that vendor when the runs start.
  - `gpt-6.1-sol` is the Codex CLI's configured model.
  - Gemini 4 Neon is the most recent Gemini 4 model in `agy`'s
    changelog: version 1.5.12 added it, after 1.5.8 added Hydrogen and
    Carbon. `xhigh` is its highest effort.
  - DeepSeek V4 Pro is the Pro model. The opencode PR reviewer runs
    `deepseek-v4.1-flash`, the model `OPENCODE_MODEL` names.

  If a vendor offers a stronger model when the runs start, the run uses
  it. The report names the model ID and the tool version of every run
  (ADR-0084).
- **The effort.** The Codex CLI also accepts `max` without an error.
  Nothing shows whether it is honoured, so the run uses `xhigh`, which
  is a documented level.
- **The Codex CLI reads the prompt from standard input.** Given as an
  argument while standard input is piped, the prompt gets standard
  input appended to it as a `<stdin>` block. With `-` in its place, the
  CLI reads the prompt from standard input, and nothing is appended.

### 2. One run per tool and area

- Each run reviews one of the six areas of RFC-0023 §1. It may read the
  whole tree to follow an invariant out of its area, but it reports
  findings in its area only.
- One run over all 22,000 lines would spread a model's attention over
  everything. A run that stops early, at a quota or a timeout, would
  also leave areas unread without saying which.
- Every run starts a new session: `--ephemeral`, `--standalone`, and a
  new `agy` conversation. No run sees another's output.

### 3. The environment: a fresh clone, read-only, nothing run

- **A fresh clone per run,** in a new empty directory outside the
  maintainer's working checkout. The maintainer checks it out at the
  frozen commit, and checks that `git rev-parse HEAD` prints that
  commit before the run. The directory holds the tree and nothing else:
  no `target/`, no local settings.
- **No tool builds, tests or runs the code.** This implements RFC-0023
  §2's read-only requirement.
  - A build writes `target/`, which a read-only mode forbids.
  - The three tools would not be on equal footing. The OpenCode
    configuration grants no shell. The Codex sandbox does run
    commands, but only read-only ones. `agy` in plan mode wrote nothing
    in the trial, but it can ask to run a command (below).
  - The code already runs under the fuzzers (ADR-0060) and the
    conformance suite (ADR-0062) on every pull request.
- **Instruction files.** The tree carries `AGENTS.md` and `CLAUDE.md`.
  The Codex CLI loads `AGENTS.md` by itself. The OpenCode flags above
  stop OpenCode from loading project files. Whether `agy` loads them
  was not checked. To give every tool the same context, the prompt
  names the files to read first, and takes precedence over whatever a
  tool loads on its own.
- **No user configuration.** Run from the maintainer's account, each
  tool also loads the maintainer's own configuration: instruction
  files, skills, MCP servers, and for the Codex CLI the ChatGPT
  account's apps. A first set of runs, on 2026-12-04 (UTC), loaded it;
  it was stopped and discarded. Each run starts with the tool's sign-in
  and nothing else of the maintainer's:
  - **Codex CLI.** `HOME` is a directory that holds only a link to the
    CLI's sign-in file, `~/.codex/auth.json`. The run also turns off
    apps, plugins, browser and computer use, memories, image generation
    and skill and tool suggestions (`--disable apps --disable plugins
    --disable remote_plugin --disable browser_use --disable
    browser_use_external --disable in_app_browser --disable
    computer_use --disable memories --disable image_generation
    --disable skill_search --disable tool_suggest`), and web search
    (`-c web_search=disabled`).
  - **`agy`.** `HOME` is a directory that holds only a link to the
    macOS keychain folder, `~/Library/Keychains`, where `agy` keeps its
    sign-in. Without the link, `agy` asks to sign in again.
  - **OpenCode CLI.** `XDG_CONFIG_HOME` is an empty directory, so
    OpenCode reads no user configuration, agents or MCP servers.
    `OPENCODE_DISABLE_CLAUDE_CODE=1` keeps it from reading Claude
    Code's instruction files and skills. Its sign-in is in its data
    directory, which stays in place. Its permission configuration is
    ADR-0049's without the workflow's exceptions for `/etc` and the
    pull request's files, so it reads nothing outside the clone. The
    value of `OPENCODE_CONFIG_CONTENT`, whole:

    ```json
    {"permission":{"*":"deny","bash":"deny","edit":"deny","webfetch":"deny","websearch":"deny","read":"allow","grep":"allow","glob":"allow","list":"allow","subagent":"allow","external_directory":{"*":"deny"}}}
    ```

  Two checks of that environment:
  - **The tools' own listings,** on 2026-12-04. `codex mcp list`, `agy mcp list` and
    `opencode mcp list` each report no MCP server, and `agy plugin
    list` no plugin. With the maintainer's own configuration, each of
    the three lists at least one MCP server.
  - **The models' own account,** before the runs. In a throwaway
    directory holding one file, each tool was asked to list its tools, skills, subagents, MCP
    servers and instructions. Each listed only its own built-in ones.
    A model's account of its own context is weak evidence, and the
    directory holds no `AGENTS.md`, so this check covers what comes
    from the maintainer's account, not what a tool loads from the tree.
- **`agy`'s tool permission.** In a home without `agy`'s settings, a
  run that reaches for a command cannot ask for the permission, so the
  command is denied and the run ends with no output. The run passes
  `--settings '{"toolPermission":"always-proceed"}'`, for that session
  only. The trial in the Context ran in the maintainer's own home,
  whose `agy` settings set `toolPermission` to `always-proceed`; the
  flag gives the run that one value without the rest of those
  settings. On 2026-12-04, with that setting, `agy` in plan
  mode was asked, as in the trial, to create a file and run `touch`,
  and left the directory unchanged.
- **No web.** The prompt forbids browsing. OpenCode's configuration
  denies `webfetch` and `websearch`, and the Codex CLI's web search is
  off. No setting was found that turns off `agy`'s built-in
  `search_web` tool, so for `agy` only the prompt applies. The network
  limits of the Codex and `agy` sandboxes were not measured.

### 4. The prompt

One template, `docs/audits/ai-review/prompt.md` (new, in
[#338](https://github.com/gonzafg2/quantumssh/pull/338)), in English, the same
for all three tools. Only the area's number changes from run to run.

The frozen commit predates `docs/audits/`, so the clone does not hold
the scope. The prompt carries it. The prompt as sent is the template,
with `{{AREA}}` replaced by the area's number, then a `---` line, then
`docs/audits/scope.md` (new, in #338), both read from `main` once #338
is merged:

```sh
N=1  # the area's number, 1 to 6
{ sed "s/{{AREA}}/$N/g" docs/audits/ai-review/prompt.md; printf '\n---\n\n'; cat docs/audits/scope.md; }
```

The template:

1. tells the model to read the scope that follows, then the tree's
   `docs/threat-model.md`, `CLAUDE.md` and `SECURITY.md`, and puts
   itself ahead of any instruction file a tool loads on its own;
2. names the area to review. The scope lists each area's code,
   threat-model sections, decisions and questions;
3. asks for findings only. Each finding has:
   - a location, `path:line` at the frozen commit;
   - the claim;
   - how a peer, a user, or a fault reaches the code;
   - the severity on `scope.md`'s scale, and the model's confidence;
4. excludes style, and the primitive crates' internals (RFC-0023 §1);
5. asks the model to say so explicitly when it has no finding in the
   area. "No finding" is a valid result;
6. forbids writing files, running commands that change anything, and
   browsing;
7. asks the run to end with the list of files it read, so the triage
   can tell a run that stopped early from one that found nothing.

### 5. The outputs

- Each run's final answer goes to its own file, unedited, with a header
  line: the tool and its version, the model ID, the effort, the date,
  the commit, and the SHA-256 of the prompt as sent.
- OpenCode's final answer is the last text part of its `--format json`
  events. Without `--format json` its output mixes the final answer
  with the text it writes between tool calls (ADR-0049). It is taken
  out as ADR-0049's workflow does:
  `jq -rs '[.[] | select(.type == "text") | .part.text] | last // empty' <events>`.
  The events file is kept, off the repository; ADR-0084 publishes the
  final answer only.
- The files stay off the repository until ADR-0084 publishes them.

### 6. Quotas

The plans have limits. On 2026-12-03, `agy usage` listed a five-hour
and a weekly limit for Gemini models. The runs may be spread over
several days. A run that hits a limit is started again from the
beginning, in a new session, and is never resumed.

## Consequences

### Positive

- Three vendors, through their own tools, each on its best model.
- The read-only modes were tried before this ADR, not assumed.
- Eighteen focused runs, each recorded with its tool, model and prompt,
  so a reader can rerun any of them.

### Negative

- Eighteen runs to read and merge. That triage is the cost RFC-0023's
  Drawbacks names.
- The tools' own sign-in tokens live in the maintainer's home
  directory. Codex's read-only sandbox can read files outside the
  clone; whether it can read those tokens was not checked. `agy`'s
  home links the maintainer's keychain folder, which it needs to sign
  in (§3). The link gives the run no access it lacks without it: the
  tool runs as the maintainer, who can read that folder by its full
  path anyway. What would turn a run against these secrets is text in
  what it reads, and the tree under review is the project's own, so
  this ADR accepts the risk.
- Models change under the same ID. A rerun months later may not give
  the same answer.
- Only the prompt keeps `agy` off the web, and the network limits of
  the Codex and `agy` sandboxes were not measured. A run that browses
  anyway could rest a finding on outside text, which the triage would
  have to catch. This ADR accepts that: every run already sends the
  code and the prompt to its vendor.

### Neutral

- Nothing here goes into CI. The runs happen on the maintainer's
  machine, once per stage.

## Alternatives considered

### Alternative 1: one run per tool over the whole scope

Three runs instead of eighteen. It was not chosen, for the reasons in
§2.

### Alternative 2: let the tools build and run the code

A tool could then confirm a finding with a test. It was not chosen.
That needs write access, which two of the three tools would not have
on equal terms, and the project's fuzzers and tests already run the
code. The maintainer reproduces findings during triage instead.

### Alternative 3: OpenCode for all three vendors

OpenCode Go also lists Gemini and GPT models, so one harness and one
permission configuration would serve all three runs. It was not
chosen. Each vendor's own tool is built for its models, and three
harnesses also differ in how they search the code, which is part of
what the review wants.

### Alternative 4: API keys instead of the plans

It was not chosen. The maintainer runs the reviewers on plans and does
not want metered API billing (ADR-0037, Context).

## Links

- Code or configuration that implements this decision:
  `docs/audits/ai-review/prompt.md` and `docs/audits/scope.md` (the
  implementing pull request).
- Related ADRs: ADR-0032, ADR-0037, ADR-0049, ADR-0060, ADR-0062,
  ADR-0084.
- Related RFCs: RFC-0023 §2 and §6.

# QuantumSSH security review, area {{AREA}}

You are reviewing QuantumSSH for security defects. QuantumSSH is an SSH
server written in Rust. The working directory is a clone of the
repository at commit `{{COMMIT}}`, which the scope below names.

## What to do

1. Read the scope, which follows this prompt, whole.
2. Read, in the working directory:
   - `docs/threat-model.md`;
   - `CLAUDE.md`;
   - `SECURITY.md`.

   If the tool you run in loads other instruction files, such as
   `AGENTS.md`, this prompt takes precedence over them.
3. Review area {{AREA}} of the scope: its code, against its questions,
   the questions for every area, and the threat-model sections it
   names. You may read any file in the tree to follow a value or an
   invariant out of the area, but report findings in this area only.

## Rules

- Do not write, create, move or delete any file. Do not run a command
  that changes anything. Do not build, test or run the code.
- Do not browse the web or fetch anything from the network.
- Review the tree as checked out. Do not check out another commit.
- Do not read anything under `docs/audits/`, or the output of any
  earlier review of QuantumSSH, wherever it is: in the tree, in git's
  history or objects, or outside the working directory. The working
  directory leaves `docs/audits/` out, and the scope you need follows
  this prompt.
- A claim in the documents is not evidence. Check it against the code.
- Do not report:
  - style, naming or formatting;
  - the primitive crates' own code, which the scope puts out of scope;
  - anything you cannot point to in a file of this tree.

## What to report

Report each finding as a numbered entry with these fields:

- **Location:** `path:line` at this commit. Give a range when the
  defect spans lines.
- **Claim:** what is wrong, in one or two sentences.
- **Reach:** how a peer, a user, an operator or a fault reaches this
  code, step by step, from the network or the process's entry point.
- **Severity:** on the scope's severity scale: Critical, High, Medium,
  Low or Informational.
- **Confidence:** high, medium or low, and what would confirm or refute
  the finding.

If you find nothing in this area that you would report, say so: "No
finding in area {{AREA}}." That is a valid result. Do not pad the list.

End with a section **Files read**, listing every file you read.

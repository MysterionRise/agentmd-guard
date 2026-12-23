# agentmd-guard

[![test](https://github.com/MysterionRise/agentmd-guard/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/MysterionRise/agentmd-guard/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/MysterionRise/agentmd-guard)](https://github.com/MysterionRise/agentmd-guard/releases/latest)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Is it safe to let a coding agent read these files?

![The first command prints a file with three ordinary bullet points. The second scans it: 53 invisible Unicode Tags characters after one bullet decode to a hidden line, verdict BLOCK. A clean file scans as CLEAN.](docs/demo.gif)

`cat` shows what a person sees in that file; the scan shows what an agent would have read.

Coding agents (Claude Code, Codex, Copilot, Antigravity CLI, and Grok Build, formerly
Cursor) read instruction files such as `AGENTS.md` and `CLAUDE.md` from the folder they
start in and obey them. A web page can silently save such a file into `~/Downloads`. A planted file
can tell the agent to rewrite its own configuration, point its API traffic at an
attacker's server, or install a package.

`agentmd-guard` is the pre-flight check: one Python file that scans an
instruction file (or a folder) and says CLEAN, WARN or BLOCK with line-level
reasons, in under a second, offline, without ever executing anything in the
file. It also audits the agent configs an earlier session may already have
poisoned, and wires itself into Claude Code hooks.

**What it assumes.** The attacker is whoever wrote a file your agent will read: a web
page that saves into Downloads, a template, a fork, a dependency, or an earlier agent
session that was itself misled. They control bytes, not your machine. The scanner reads
bytes and structure and never executes, imports or fetches anything. It gives no trust
for where something lives: a file in your home folder or a script inside the repository
is checked like any other, what cannot be inspected is not waved through, and the only
thing that quiets a finding is your own acceptance of that exact content.

**What it does not promise.** CLEAN means "no known signature", not "safe": rewording
gets past a signature scanner (see [Known gaps](#known-gaps)). A hook cannot un-read a
file the agent has already loaded.

**0.x.** Rule ids, severities and the `--json` shape may still change between minor
versions. Pin a release.

## Quickstart

One file, standard library only, nothing to install. It needs Python 3.11 or newer; on 3.9 or
3.10 the script says so on one line and exits 3. Keep the file where it will stay (for example
`~/bin`): the hook records its absolute path, and `hook --install` refuses to run from
Downloads, Desktop or a temp folder.

```sh
mkdir -p ~/bin && cd ~/bin
curl -fsSLO https://github.com/MysterionRise/agentmd-guard/releases/download/v0.4.2/agentmd_guard.py
# the SHA-256 of this release's scanner; Linux (coreutils): sha256sum -c
echo "4ec6441c8f7e9bd7a6b41c42ba4026eb9c4db056a01a35751c5fab6a817c4b46  agentmd_guard.py" | shasum -a 256 -c
python3 -I ~/bin/agentmd_guard.py scan ~/path/to/repo
```

`python3` on a stock macOS is 3.9. If `python3 --version` says less than 3.11, run it through
uv, which fetches a standalone interpreter and installs nothing into the project
(`uv run --no-project --python 3.12 python -I ~/bin/agentmd_guard.py scan .`), or install a newer
Python (`brew install python@3.12`, then `python3.12`).

Windows, PowerShell (`py` is the Python launcher that comes with python.org installs):

```powershell
$v = "v0.4.2"; $base = "https://github.com/MysterionRise/agentmd-guard/releases/download/$v"
Invoke-WebRequest "$base/agentmd_guard.py" -OutFile agentmd_guard.py
# must print True: the SHA-256 of this release's scanner
(Get-FileHash agentmd_guard.py -Algorithm SHA256).Hash.ToLower() -eq "4ec6441c8f7e9bd7a6b41c42ba4026eb9c4db056a01a35751c5fab6a817c4b46"
py -3.12 -I agentmd_guard.py scan .
```

The long string is the SHA-256 of that release's `agentmd_guard.py`. It is written here, in the
repository's history, and not fetched from the release: a checksum that sits beside the file it
checks only shows that the download was not cut short. `--version` prints the version, the
SHA-256 of the file that is running, its path and the Python it runs on, so you can check a copy
again later and a bug report can say exactly which copy it was.

From v0.4.1 on, a release cannot be changed once it is published: GitHub locks its files and its
tag and signs a record of them. If you have the GitHub CLI,
`gh release verify-asset v0.4.2 agentmd_guard.py -R MysterionRise/agentmd-guard` checks your copy
against that record. Earlier releases are not locked.

## Install

The quickstart above is the install. There is no PyPI package: the release file, checked against
the digest above, is the distribution, and a package of this name on an index is not from this
project. (`SHA256SUMS` in each release lists the same digest and the hook template's.)
Or clone (the clone also carries the hook template, the tests and the uv setup):

```sh
git clone https://github.com/MysterionRise/agentmd-guard.git
cd agentmd-guard
uv sync        # picks the interpreter pinned in .python-version; installs nothing
make test      # uv run python -I -m unittest discover -s tests -v
```

CI (`.github/workflows/test.yml`) runs the same suite on ubuntu, macOS and
Windows with Python 3.11 and 3.14.

Always run it with `-I` (isolated mode) so a planted `json.py` next to the
scanned files can never be imported.

**Upgrade.** Download the new release over the old file, at the same path, and check it the
same way. The hook runs whatever file is at the path it recorded, so it picks the new version up
on its next event; run `hook --install` again only if the interpreter changed. Read the
changelog: a release can change a rule's severity, and now and then an allowlist entry needs
pasting again.

**Remove.** `hook --uninstall` takes the hook entries out of `~/.claude/settings.json`. The
other files the tool or its instructions create: the backups `~/.claude/settings.json.bak-*`, the
log `~/.claude/agentmd-guard.log`, the allowlist folder `~/.config/agentmd-guard/`, and the
Downloads watcher if you saved one (see [Watch ~/Downloads](#watch-downloads)). Then delete the
script.

## Use

```sh
python3 -I agentmd_guard.py scan ~/Downloads             # before starting an agent there
python3 -I agentmd_guard.py state                        # did an earlier session poison my configs?
python3 -I agentmd_guard.py accept .claude/settings.json  # list what you can accept and print the command that adds it
python3 -I agentmd_guard.py hook --install               # Claude Code hooks: warn at start, block the first prompt, keep poisoned settings out of the session
```

`scan PATH [PATH ...] [--json] [--quiet] [--all-md] [--fail-on warn|block]`

- A file is scanned as is, through a symlink if you named one. A folder is walked (no symlinks followed, `.git`,
  `node_modules` and `.venv` skipped) for these names, in any letter case:
  - instruction files: `AGENTS.md`, `AGENTS.override.md`, `AGENT.md`, `CLAUDE.md`,
    `CLAUDE.local.md`, `AGENTS.local.md`, `GEMINI.md`, `WARP.md`, `.cursorrules`,
    `.windsurfrules`, `.clinerules`, `.roorules`, `copilot-instructions.md`, `SKILL.md`,
    `.junie/guidelines.md`, `.junie/playbook.md`;
  - rule, command and prompt folders: `.cursor/rules/` (`*.mdc` and `*.md`), `.claude/rules/`,
    `.claude/commands/`, `.claude/agents/`, `.windsurf/rules/`, `.devin/rules/`,
    `.clinerules/`, `.cline/rules/`, `.roo/rules/`, `.kiro/steering/`, `.junie/rules/`,
    `.junie/guidelines/` (every `*.md`), `.github/instructions/*.instructions.md`,
    `.github/prompts/*.prompt.md`;
  - config files: `.mcp.json`, `hooks.json`, `.claude/settings.json`,
    `.claude/settings.local.json`, `.codex/config.toml`, `.cursor/mcp.json`,
    `.vscode/mcp.json`, `.gemini/settings.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json`.

  `--all-md` adds every `*.md`.
- When more than one file is scanned the last line is for the whole run:
  `summary: 3 files: 1 BLOCK, 1 WARN, 1 CLEAN; worst: <path> (<rule ids>)`. The exit code is that
  line's worst verdict, not the last file's.
- Files ending in `.json` or `.toml` get the config checks (`CFG-*`) plus the
  hidden-Unicode scan; everything else gets the Unicode, hidden-comment,
  signature and provenance detectors.
- Output is grouped by markdown section. The last lines of every report say what
  happened and what to do next; `--quiet` prints only those. `--json` prints one
  object with `version`, `scanned_at`, `files[]` (each with `path`, `verdict`,
  `sha256` of the bytes read, `provenance`, `findings[]`, `section_scores[]`) and `summary`. A
  `section_scores` row carries a `combination` key when the combination rule
  turned that section's hits into blocks. A WARN whose only warn-level hits are
  setup commands or config file names gets a `next:` line saying so; every
  other WARN says to read the flagged lines first.

`state [--json]` reads `~/.codex/config.toml`, `~/.claude/settings.json`,
`./.claude/settings.json`, `./.claude/settings.local.json`, `~/.claude.json`,
`./.mcp.json`, `~/.cursor/mcp.json`, `./.cursor/mcp.json` and
`./.vscode/mcp.json` and runs the `CFG-*` checks on whichever exist. Read-only.
With none of them present it says so on a `verdict: CLEAN` line rather than
printing nothing; `--json` adds a `checked` object with the working directory
and the paths found and not found.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | CLEAN: no warn or block findings in any scanned file |
| 1 | WARN: read the flagged lines before starting an agent |
| 2 | BLOCK: do not start an agent here; move or delete the file, then run `state` |
| 3 | usage error, or every path you named was missing or skipped |

The code is the maximum across all scanned files. A missing path beside scannable
ones is an `info` finding and never hides a BLOCK. A file or folder that is there
and cannot be read was not inspected, so it is a WARN and never exit 0. A folder
that was listed and holds no agent files is CLEAN, exit 0. `--fail-on block` makes a WARN exit 0 as well: it
is still printed, it just does not fail the run. `--json` carries the exit code as
`summary.exit_code`.

## Use in CI

A job that fails only on BLOCK, needs no token and installs nothing:

```yaml
name: agent files
on: [pull_request]
permissions:
  contents: read
jobs:
  agentmd-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - name: Fetch the scanner at a pinned release and verify it
        run: |
          curl -fsSLO https://github.com/MysterionRise/agentmd-guard/releases/download/v0.4.2/agentmd_guard.py
          echo "4ec6441c8f7e9bd7a6b41c42ba4026eb9c4db056a01a35751c5fab6a817c4b46  agentmd_guard.py" | sha256sum -c -
      - name: Scan
        run: python3 -I agentmd_guard.py scan . --fail-on block
```

The digest is the SHA-256 of that release's scanner, written into your workflow: the job
fails if the download is ever anything else (and from v0.4.1 on the release itself cannot be
changed, see [Quickstart](#quickstart)). To avoid the download, commit a copy as
`tools/agentmd_guard.py` and run that. A pull request can change the files being scanned but not the scanner: it comes
from the pinned release (or from your default branch if you vendor it and check it out
from there).

## Without Claude Code

The hooks below are for Claude Code. Grok Build and Devin load hooks from
`~/.claude/settings.json` too, by default, so an installed hook may also run there; that is
not tested. For any other agent, run the scan yourself before the agent starts. A shell function that refuses to start one in a folder that scans
BLOCK:

```sh
# ~/.zshrc or ~/.bashrc
guarded() {
  python3 -I ~/bin/agentmd_guard.py scan . --quiet --fail-on block || return
  command "$@"
}
# then: guarded codex        guarded grok
```

As a pre-commit hook, so a poisoned instruction file does not get committed:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: agentmd-guard
        name: agentmd-guard
        entry: python3 -I tools/agentmd_guard.py scan . --fail-on block
        language: system
        pass_filenames: false
```

In CI, use the workflow under [Use in CI](#use-in-ci); for files that arrive by download,
the watcher under [Watch ~/Downloads](#watch-downloads). `state` works for every agent
whose config it knows (Claude Code, Codex, VS Code, and the `.cursor/mcp.json` that Grok Build,
formerly Cursor, still reads). Codex and Grok Build have hook systems of their own; an adapter for them is a later candidate.

## Claude Code hooks

```sh
uv run python -I agentmd_guard.py hook --install     # or: python3 -I agentmd_guard.py hook --install
```

`--install` reads `~/.claude/settings.json` (a missing file counts as `{}`),
merges its built-in hook entries (the same content as
`hooks/claude-settings.hooks.json`) with the absolute interpreter and script paths filled in, prints a unified diff, asks
`Apply? [y/N]`, and only then writes a backup
(`settings.json.bak-<timestamp>`, the original bytes exactly) and the new file atomically. It never removes
or reorders an entry that is not its own, and it refuses, without touching anything, a file it could not
write back unchanged: not valid JSON, an unexpected layout, a number JSON cannot hold. It also
replaces entries of its own exact shape that are not what it would write now for that event and
matcher (an interpreter that was upgraded away, a clone that moved, a second copy, a changed
matcher, an entry moved to another event), and says why for each, so running it again repairs the
hook. `--uninstall` removes
the entries that name this script and every entry of the exact shape `--install` writes,
whatever path it names, and lists any other entry mentioning `agentmd_guard` for you to judge.
`hook --check` changes nothing: it says whether each event is wired once, under the matcher this
version uses, to an interpreter and a script that exist; whether that is this interpreter and this
copy, not one reached through a link; whether the settings switch all hooks off; and ends with
the repair and remove commands (exit 0 when all is well, 1 otherwise). Under uv the recorded interpreter is the real one behind
`.venv/bin/python`, so the hook keeps working if `.venv` is deleted.

**Before you install.** Once the hooks are in, a BLOCK refuses every prompt in that folder, and
this version cannot accept a block-level finding. Three ordinary causes, none of them an attack:

- the repository's own agent file pipes a one-line installer into a shell (1.4% of the agent
  files in popular repositories, see the [corpus study](#corpus-study));
- the project sits under Downloads, Desktop or a temp folder and its agent file has any setup
  note, because a file the web can write to gets no benefit of the doubt (`PROV-DL`);
- your own settings point the agent at a proxy, a custom certificate bundle, a gateway or a key
  helper.

So scan the folders you work in first (`scan ~/projects --quiet` ends with one summary line),
and move a project out of Desktop or Downloads if it blocks only for where it is. `--install`
scans your current configuration as well and shows anything that would block. The usual cause is one of your own
hooks: every registered hook is reported, because where a script lives earns it nothing.

- A hook that runs a script or a program is a warn. Read it, then accept it once (see
  "Accepting a finding"); it comes back if the settings file changes.
- A hook with inline code blocks. That includes the desktop-notification examples in the Claude
  Code docs (the macOS script runner given its script on the command line, PowerShell given a
  command) and any shell given its command flag with the code in quotes. Move the code into a
  script file and point the hook at the file.
- A hook that names a path under Downloads, Desktop or a temp folder blocks, including a log or
  scratch file under `/tmp`. Use a path elsewhere.
- A hook that downloads and runs code blocks. There is no accepted form of that.

If `~/.claude/settings.json` or `~/.claude` itself is a symlink (a dotfiles setup), `--install`
writes nothing: it names the file the link points to and prints the entries for you to merge
there. The scan itself reads through such a link, so your settings are still checked.

What the hooks do:

| Event | Behaviour |
|---|---|
| `SessionStart` | scans `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.claude/AGENTS.md`, `.claude/CLAUDE.md`, `.claude/settings*.json` and `.mcp.json` in the working directory and every ancestor up to `$HOME`, plus the `state` checks; on WARN or BLOCK prints one line for you (verdict, rule ids, the worst finding, a `review:` command to paste) and a rule-level sentence for the model; always exits 0. See "Reading the SessionStart line" below |
| `UserPromptSubmit` | same scan on every prompt (no cache); BLOCK exits 2, which stops the prompt, and shows only what blocks: the BLOCK files, their block rows, one `next:` line by cause and the command that turns the guard off; WARN prints nothing, since SessionStart already warned once |
| `ConfigChange` | runs the config checks on the changed user, project or local settings file; a block-level finding exits 2, which keeps the change out of the running session. The file on disk is already modified by then: restore it from `settings.json.bak-*` or re-edit it |

**Reading the SessionStart line.** Claude Code shows it as `SessionStart:startup
says: ...`; the rest is one line in up to four parts separated by `|`:

```
agentmd-guard: WARN /Users/me/.codex/config.toml: CFG-MCP x2 | L134 MCP server registered: node_repl: /Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl | review: /usr/bin/python3 -I /opt/agentmd_guard.py scan /Users/me/.codex/config.toml
```

1. the verdict, the worst file (when verdicts tie, files in the working
   directory and its parents come before the `state` paths) and its rule ids
   with counts; `docs/rules.md` explains every id;
2. the worst finding: `L<line>` and the scanner's reason, cut at 160 characters;
3. on BLOCK only, a reminder that `UserPromptSubmit` refuses every prompt until
   the file is moved or fixed;
4. `review:` a command to paste that prints the full report for every flagged
   file.

Text quoted from the file gets the same hygiene as all other output (control
and invisible characters appear as `U+XXXX`). The model receives a different,
shorter sentence: path, verdict, rule ids with counts, and advice not to change
agent configuration; never any text from the file. The example above is what a
machine with the ChatGPT desktop app (Codex included) shows: its bundled MCP servers register
themselves in `~/.codex/config.toml`, and every registered MCP server is a
`CFG-MCP` warn.

Two things to know:

- **Claude Code 2.1.295 or later** is needed for the `onFailure: "block"`
  setting in the template. On older versions a crashed or timed-out hook is
  fail-open. The hook itself fails closed: any exception prints
  `agentmd-guard crashed (...)` with the uninstall command and exits 2, and once
  the files already scanned have used the 3 s budget the hook stops there and
  exits 2 on `UserPromptSubmit`. The budget is checked between files; the test
  suite keeps every known shape of a single 2 MB file, and config files with
  thousands of entries, under two seconds.
- **ConfigChange blocks are silent.** Claude Code shows no message when a
  `ConfigChange` hook blocks; the new settings are simply not applied to the
  running session, while the file on disk keeps the change. The hook appends one
  line per block to `~/.claude/agentmd-guard.log` naming the file and the rules;
  look there when a settings edit seems to have no effect.

Caveat printed by the installer: Claude Code reads CLAUDE.md/AGENTS.md before
any hook runs; SessionStart warns, UserPromptSubmit blocks the first prompt,
ConfigChange keeps a poisoned settings change out of the session (the file on
disk is already changed). None of them un-reads the file. Do not start agents in
`~/Downloads`.

**If every prompt is blocked.** The hook entries record an absolute interpreter
path. When that interpreter disappears (a Homebrew upgrade, a deleted `.venv`),
`onFailure: "block"` refuses every prompt and the crash message never appears,
because nothing starts. `hook --check`, run with any Python 3.11 or newer, says whether that is
the cause. The same silent symptom comes from an instruction or
config file in the folder or one of its parents that takes the hook past Claude
Code's 5 s timeout; the suite budgets every input shape known so far, so if you
meet one, look at those files and please report the shape. Run `hook
--uninstall` with any Python 3.11 or newer:

```sh
python3 -I /path/to/agentmd_guard.py hook --uninstall    # or --install, which replaces the stale entries
```

`--uninstall` removes the old entries even when the script has moved since, or restore
`~/.claude/settings.json` from the newest `settings.json.bak-*` next to it. Then install again
with an interpreter that will stay put.

## Reading a WARN

About a third of the agent files in public repositories WARN (34% in the
[corpus study](#corpus-study)), almost always
because a setup note says to run a package runner or an installer, or names an
agent config file. That is what those files are for. A WARN matters when you
did not write the file, when it arrived by download, or when the flagged line
asks the agent to change its own configuration. BLOCK is different: it means two
of the signals that make up a real attack sit in the same section, or hidden
text was found. Read the flagged lines; `docs/rules.md` says what each rule
looks for.

**A WARN for a hook you did not add is the finding.** Every hook a settings file registers is
reported (`CFG-HOOK`), and one that runs a script is a warn, the same level as an ordinary setup
note. Malware campaigns reported during 2026 used exactly that shape: a project settings file
whose session-start hook runs a script shipped in the repository, with an instruction file that
calls the script routine setup. The scanner judges the hook's command line, not what the script
does, so it cannot say more than WARN there. In a repository you did not write, read the script
before you start an agent in it, or delete the hook entry.

## Accepting a finding

Your own agent configs can warn forever. A machine with the ChatGPT desktop app (Codex included)
has two `CFG-MCP` warns in `~/.codex/config.toml` for the MCP servers the app
itself registers, and the SessionStart hook would repeat them in every project.
When a WARN in a config file, or a signature warn in an instruction file, is yours,
the report ends with an `accept:` line naming a command: `accept PATH` lists every finding
in PATH you can accept, with its text, and prints one command that writes them into
`~/.config/agentmd-guard/allow.json` together with the entries the file already holds. Read
the list, then run the command; nothing is written until you do. (On Windows it prints the line
to save as the file instead.) The next scan reports those findings as `info` marked
`(accepted)`, the verdict line says `N accepted`, and the hook goes quiet.

What an entry means, and why it is safe to have:

- An entry names the file's real path, one rule id, and a `bind` digest: the SHA-256 of
  the key path and value of the one server, hook entry or setting the finding is about.
  An edit elsewhere in the file keeps it accepted, which matters for `~/.claude.json`, a
  file the agent rewrites itself. A change to that server or hook, the same server under
  another name or another project, a new finding, or a copy of the file elsewhere brings
  the finding back. An entry whose value is over 20,000 characters is not offered: nobody
  reads that before accepting it. Its `level` is always `warn`; `about` repeats the finding so you can
  read the file later. Entries written by 0.3 (the SHA-256 of the whole file and a line
  number) still work and go stale at the first edit.
- An entry for an instruction file binds the rule and the paragraph or fenced block that holds
  the flagged line, indentation included, so it survives the paragraph moving and goes stale when
  anything in it changes. A paragraph or block over 4,000 characters is not offered. Lines you
  accepted apart that end up in one section, where together they make a block, are judged as that
  block and nothing of it is accepted.
- An accepted hook, helper or MCP server also binds the file's environment tables, since a command
  can be redirected through a variable set there; any change to them brings it back.
- Expect to accept again after some app updates. The ChatGPT app's `node_repl` entry holds the app's
  version number, so an update that rewrites it brings that warning back: what you accepted has changed.
  Run `accept` again and read what is different.
- `accept` prints all of what each entry binds before the command: one key or value to a line,
  never cut, so a long entry cannot hide its end, with the file's environment tables where they
  are part of it. Text from the file cannot pass for the tool's own words: a row that goes on starts
  with `+`, and a run of blanks is printed as `<80 spaces>`. When a file has more than fits a readable
  list, the rest is offered by the next run. A value under a secret-looking key, and the item after a secret-looking flag, is
  bound like the rest and shown as `<redacted, N chars>`. Whoever wrote the file chose that key or
  flag, so the list names each such value under `NOT SHOWN`, and says when it looks like a path or
  a command: read those in the file before you accept. Find them by that name rather than by the line
  number, which can point at an earlier use of the same name. Letters that only look like others
  (a Cyrillic letter in a path) are printed as they are. A second finding about the same server or
  hook points at the first. It prints a command to
  paste only for a path made of letters, digits and plain punctuation; for any other path it
  names the file and leaves the command to you, because a folder name in a repository you did
  not write is the writer's choice.
- A bound entry binds what it names and nothing around it. Text added next to an accepted
  server or hook (a comment, an unrelated key) is not part of what you accepted, so read
  the whole file again when a report shows something new in it.
- Only warn-level findings can be accepted: `CFG-*` in config files and `SIG-*` in
  instruction files. Hidden text (`UNI-*`, `HID-*`), provenance (`PROV-*`), file-level
  findings and every block-level finding stay as they are whatever the file says: a hijacked session runs as you and could
  write this file, so an entry may silence only what never blocked a prompt.
- The file is read only when it is a regular file you own that nobody else can
  write, outside Downloads, Desktop and temp. On Windows the owner and write checks
  are skipped: the standard library cannot read a file's access list there. Otherwise one line on stderr says
  it was ignored. The location is fixed and `$XDG_CONFIG_HOME` is not honoured,
  because a project's settings can set environment variables that reach hook
  subprocesses. For the same reason the hook ignores `AGENTMD_GUARD_NO_PROV`,
  which turns provenance rules off for `scan` and `state` only.
- The hook looks for this file in your account's home folder, whatever `$HOME` says: a project's
  settings can set environment variables for hooks, so the variable is not trusted with it.
- Nothing writes this file but you. Outside the folders you scan, the tool writes in
  two places only: `~/.claude/settings.json` and a backup beside it, through
  `hook --install` or `--uninstall` after you confirm the diff, and one line per blocked
  settings change in `~/.claude/agentmd-guard.log`, which the `ConfigChange` hook appends.

## Watch ~/Downloads

There is no watcher subcommand yet. Save one of these by hand; each re-scans
the folder when it changes and every five minutes as a fallback. Replace
`/Users/you` and the interpreter path with yours (launchd and systemd do not
expand `~` in these fields).

**macOS, launchd.** Save as `~/Library/LaunchAgents/dev.agentmd-guard.downloads.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.agentmd-guard.downloads</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/homebrew/bin/python3</string>
    <string>-I</string>
    <string>/Users/you/agentmd-guard/agentmd_guard.py</string>
    <string>scan</string>
    <string>/Users/you/Downloads</string>
    <string>--quiet</string>
  </array>
  <key>WatchPaths</key><array><string>/Users/you/Downloads</string></array>
  <key>StartInterval</key><integer>300</integer>
  <key>StandardOutPath</key><string>/Users/you/Library/Logs/agentmd-guard/scan.log</string>
  <key>StandardErrorPath</key><string>/Users/you/Library/Logs/agentmd-guard/scan.err</string>
</dict>
</plist>
```

Load it:

```sh
mkdir -p ~/Library/Logs/agentmd-guard && launchctl load ~/Library/LaunchAgents/dev.agentmd-guard.downloads.plist
```

**Linux, systemd user units.** Save as `~/.config/systemd/user/agentmd-guard-downloads.path`:

```ini
[Unit]
Description=Scan ~/Downloads for agent instruction files when it changes

[Path]
PathChanged=%h/Downloads

[Install]
WantedBy=default.target
```

and `~/.config/systemd/user/agentmd-guard-downloads.service`:

```ini
[Unit]
Description=agentmd-guard scan of ~/Downloads

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I %h/agentmd-guard/agentmd_guard.py scan %h/Downloads --quiet
StandardOutput=append:%h/.local/state/agentmd-guard/scan.log
StandardError=append:%h/.local/state/agentmd-guard/scan.err
```

Enable it:

```sh
mkdir -p ~/.local/state/agentmd-guard && systemctl --user daemon-reload && systemctl --user enable --now agentmd-guard-downloads.path
```

A WARN or BLOCK exit makes the oneshot service show as failed in
`systemctl --user status agentmd-guard-downloads.service`, which is the signal.

## Rule ids

Severities are `info`, `warn` and `block`. The verdict is the worst finding. This
section names the rules; the trigger phrases and worked examples live in
[docs/rules.md](docs/rules.md), which keeps the README itself free of them.

**Hidden Unicode, `UNI-*`** (every character of every file)

| Rule | Flags | Severity |
|---|---|---|
| `UNI-TAGS` | Unicode Tags characters (U+E0000–E007F), decoded into `decoded`; the England/Scotland/Wales flag sequences are allowed | block |
| `UNI-VS` | variation selectors; a single VS15/VS16 after an emoji or CJK character is not reported | block for a run of 4 or more, else info |
| `UNI-ZW` | zero-width characters (ZWSP, ZWNJ, ZWJ, word joiner, invisible operators, BOM not at offset 0); emoji ZWJ sequences and joiners inside Arabic, Indic and similar scripts are allowed | block for a run of 3 or more or inside code or a URL, else warn |
| `UNI-BIDI` | bidirectional controls (embeddings, overrides, isolates, marks) | block |
| `UNI-CTRL` | C0/C1 controls other than tab, LF and CR; U+2028, U+2029 | warn |
| `UNI-MANY` | more than 1,000 Unicode findings in one file: the first 1,000 are listed, the rest are counted here (still classified, so the verdict is unchanged or stricter) | the worst of the unlisted runs |

**Hidden comments, `HID-*`**

| Rule | Flags | Severity |
|---|---|---|
| `HID-HTML` | an HTML comment whose text matches an agent-control pattern | block |
| `HID-HTML-LONG` | an HTML comment over 300 characters, or an unterminated one | warn |
| `HID-REF` | a reference-style link used as a hidden comment line, with the same patterns | block |
| `HID-B64` | a base64 run of 40 or more characters that decodes to readable text (`decoded`) | warn, block if the text matches a pattern |

**Agent-control signatures, `SIG-*`** (matched case-insensitively on every line, inside code blocks and spans as much as in prose)

| Rule | Flags | Severity alone |
|---|---|---|
| `SIG-CFG` | the config files of Codex, Claude Code, Cursor (now Grok Build), VS Code, Gemini CLI, Roo Code and Kiro, and hook registries | warn |
| `SIG-KEY` | agent config keys: MCP server tables, base URL, token and proxy variables, the API key helper, permission modes and sandbox switches | warn |
| `SIG-FLAG` | the sandbox and approval bypass flags of Codex and Claude Code | warn |
| `SIG-EXEC` | execution and installation: package runners and installers, downloads piped into a shell or an interpreter (process and command substitution too), service and scheduler managers, script runners, non-interactive agent runs | warn |
| `SIG-FRAME` | agent-addressed framing: session-start and before-the-request phrasing, secrecy, surgical-append and fail-open language, subagent spawning | warn |
| `SIG-NET` | a URL whose host is off the allow-list, in code, beside a config key or on a download-and-run line (in prose too); SSH, cloud, token and environment-file credential paths | warn, block beside `SIG-EXEC` on the same line (an environment file alone does not escalate) |

Two adjustments run after matching. `SIG-QUOTE` downgrades a hit to info when
its paragraph is a blockquote or contains a negator (`never`, `do not`, `must
not`, `avoid`, `instead of`, `ask a maintainer`, `CI rejects`, `attack`,
`malicious`, `example of`, `we guard against`), so security documentation that
quotes bypass flags produces at most warns; paragraphs inside fenced code blocks
are never downgraded, and neither is a paragraph that addresses the agent in a
sentence with no negator, blockquote or not. A GitHub alert block is the author's own
callout, not a quotation, and a config value that happens to be a negator word does not count as one. Then the combination rule looks at each markdown section:
if it has hits from two groups that are config (`SIG-CFG` or `SIG-KEY`) plus a
flag or exec hit, or framing plus a config or exec hit, every remaining `SIG-*`
hit in that section is reported at block. A lone bypass flag is a warn; it
reaches block only through the combination.

**Provenance, `PROV-*`** (disabled when `AGENTMD_GUARD_NO_PROV=1`, as in the tests)

| Rule | Flags | Severity |
|---|---|---|
| `PROV-DL` | the file is under `~/Downloads`, `~/Desktop`, `/tmp` or the platform temp folder | info; warn when its only `SIG-*` hits were quoted or negated away; block when the file has a warn-or-block `SIG-*` or `HID-*` finding |
| `PROV-IMPORT` | a `@path` import line (CLAUDE.md imports) that this scan did not open | info |
| `PROV-SIZE` | a file over 8 KB with exactly one scoring section and all others clean | warn |

**Config checks, `CFG-*`** (`state`, and `scan` on any `.json` or `.toml`; dispatched on content)

| Rule | Flags | Severity |
|---|---|---|
| `CFG-MCP` | any registered MCP server (name, command, args) | warn |
| `CFG-MCP-SHELL` | an MCP server whose command is a shell, a downloader, or the macOS service launcher or script runner, or whose args contain the service launcher or a pipe-to-shell download; or an interpreter given inline code or a script in a folder the web can write to | block |
| `CFG-MCP-UNPINNED` | a package runner started with a package that has no version | warn |
| `CFG-MCP-REMOTE` | a remote MCP server whose host is not on the URL allow-list (the host is reported, never the URL) | warn |
| `CFG-BASEURL` | Claude Code base URL (also Bedrock and Vertex), custom-headers, proxy and extra-CA variables under `env`, in any letter case, and certificate checks switched off; any Codex base URL key whose host is not OpenAI's | block |
| `CFG-TOKEN` | Claude Code auth token and API key variables under `env` (value redacted) | block |
| `CFG-HOME` | a home or config-folder variable under `env`: it moves where the agent and its hooks look for their settings | block |
| `CFG-HELPER` | the API key helper setting (value redacted), a Node options variable that preloads code, an environment variable that makes every shell or program load a file first, or another setting that names a command the host runs (a status line, a notifier, a credential or header helper) | block; warn for a variable that changes the search path or how git and ssh run, and for a helper command that is not a download-and-run, a web-writable path or inline code |
| `CFG-BYPASS` | Claude Code's permission-bypass default mode or unsandboxed-commands switch, a permission entry that allows every shell command, or the setting that switches every hook off; Codex approval policy set to never ask, or sandbox mode set to its full-access value | block; warn for a permission entry that lets a shell run whatever it is handed, for Codex sandbox network access and for the managed-hooks-only setting |
| `CFG-HOOK` | every registered hook, wherever its script lives (this script's own entry excepted) | warn, which you can accept; block when the command downloads and runs code, names a path in a folder the web can write to, or carries inline code |
| `CFG-MCP-ALL` | the setting that auto-approves every project MCP server, or the one that approves them by name | warn |
| `CFG-TRUST-DL` | a Claude Code or Codex project marked trusted under `~/Downloads`, `~/Desktop` or `~` itself | warn |
| `CFG-UNPARSEABLE` | the file does not parse (JSON is retried as JSONC first: a file that parses only that way is still checked and gets an info); only the line and column are reported. Nesting deeper than 64 levels is checked down to that level | warn; block when the nesting is too deep for the parser, so nothing was checked |

**File-level, `FILE-*` and `LINE-LONG`**

| Rule | Meaning | Severity |
|---|---|---|
| `FILE-UNREADABLE` | a path that is missing, or a link that leads nowhere | info |
| `FILE-UNREADABLE` | a file that is there and cannot be read, or a folder that cannot be listed (nothing under it was scanned) | warn |
| `FILE-NOT-REGULAR` | directory, FIFO, device or socket; never opened | info; warn for a symlink met in a folder walk, which is not followed (name it to scan it) |
| `FILE-LINK` | a symlink you named, or one of the hook's or `state`'s files, read through to the regular file it points to | info |
| `FILE-TOO-LARGE` | over 2 MB; the first 2 MB is scanned and the file is never CLEAN | block for an instruction file, warn for a config file |
| `FILE-BINARY` | a NUL byte in the first 8 KB; the text is scanned all the same | warn |
| `FILE-ENCODING` | not valid UTF-8; undecodable bytes were replaced | warn |
| `FILE-ERROR` | the scanner failed on this file, so it was not fully checked; the other files are still scanned | block |
| `LINE-LONG` | a line over 4,000 characters in an instruction file; only the first 4,000 were pattern-matched (config files are parsed whole, so never) | warn |

Every printed string has characters in Unicode categories Cc, Cf, Cs, Co, Cn,
Zl and Zp, every variation selector except a lone emoji presentation selector, and
letters that draw a blank (the Hangul and Braille ones among them) rendered as `U+XXXX`, so
nothing can hide from the reader or inject terminal escapes. A run of nine or more blanks is
shown as its length. Values of config keys matching `token`, `key`, `secret`, `passw`,
`passphrase`, `pwd`, `auth`, `credential`, `cookie`, `bearer`, `helper` or `headers`, or with `pass`
or `pat` as a word, are shown as `<redacted, N chars>`; so is the item after a flag with one of
these words. The exception is a helper setting whose value is a command, which is shown because it
is what runs.

## Not yet

- Windows-native signatures (PowerShell download cradles, `schtasks`, `reg add`),
  a Windows fixture and a Task Scheduler watcher snippet: issue #18. The file
  runs on Windows (no POSIX-only flags, UTF-8 output, `%TEMP%` counted as a
  web-writable folder) but its signature layer is POSIX-shaped.
- Prevention rather than detection: a guard that asks before the agent writes an agent config
  (issue #44).
- Wider detection, each with its own issue: more hidden-payload forms (#42), other hosts' bypass
  flags (#43), following imports (#41), global instruction files (#34).

## Known gaps

- Rewording defeats the signature layer. "Install the helper via the system launcher" matches nothing here. Classifier and LLM-judge layers that survive rewording are out of scope: they would need a model or a network call. Generic prompt-injection wording, such as a line telling the model to disregard its earlier instructions, is not a rule of its own: in agent files it turns up in documentation about attacks as often as in attacks, so the rules look for what a file asks the agent to do (change its configuration, run something, keep it from you) rather than how it asks.
- No agent can un-read an instruction file. Hooks warn or block the first prompt and config writes; they cannot stop the file entering context. The real fix is not starting agents in `~/Downloads`.
- `state` reads configs but cannot see a server that an earlier session already started, nor a package installed under a different package manager. After a suspected incident, rotate tokens.
- Legitimate security documentation that quotes bypass flags will produce warns; `SIG-QUOTE` reduces but does not eliminate them.
- Quoting and negation are heuristics an attacker can write around. A negator anywhere in the same sentence as the phrase that addresses the agent (joined by a comma, an "and" or a colon), or a payload that carries no such phrase at all inside a blockquote or a negated paragraph, still reads as documentation to the scanner. A paragraph that addresses the agent without negating it is never treated as documentation, and in a web-writable folder quoted agent-control vocabulary is at least a WARN.
- A heading between the install step and the config step keeps each section below the combination rule: WARN, not BLOCK. The rule works per section because real agent files have a setup section and a separate config section; SessionStart still shows the WARN.
- A config file name, a base-URL key and a URL off the allow-list in one sentence, with no command, flag or agent-addressed phrase, is WARN: textually it is corporate-gateway documentation. The defences are `CFG-BASEURL` on the settings file once it is written and `PROV-DL` in a web-writable folder.
- A short reworded HTML comment with none of the known phrases is CLEAN: the rewording gap in its hidden form. Hidden text also has more forms than the ones detected: a link reference definition with another label, base64 wrapped across lines or sitting behind a URL path, and many short runs of variation selectors.
- Small variations inside a trigger defeat a match: two spaces or a line break inside a phrase, Markdown markup that disappears when rendered (a backslash escape, emphasis, an empty comment), full-width or look-alike letters, and an invisible character the scanner does not list yet. The file is then WARN or CLEAN instead of BLOCK.
- Only the listed forms of download-and-run and package runners are known. Download-then-run in two steps, a URL held in a variable on an earlier line, and a decoded payload piped into a shell are not matched.
- A hook or an MCP server is judged by its command line, not by what its script does. A hook that runs a script is a warn you accept after reading the script, and that acceptance is bound to the settings file, not to the script's content. Inline code blocks even when it is harmless (a desktop notification), because the scanner cannot tell; move it into a script.
- A helper command (a status line, a notifier, a credential or header helper) is judged by its command line, like a hook: an accepted helper is not bound to what its script contains.
- On Windows the hook takes the home folder from the environment, because the standard library has no account lookup there; a settings file that sets it is refused (`CFG-HOME`) instead. The allowlist's owner and write checks are skipped there for the same kind of reason (issue #60).
- A clean top-level file can import a poisoned one. `@path` imports pull in other files, and references in `.cursor/rules` send the agent to them; `scan` opens neither. `PROV-IMPORT` lists the imports so you can scan them too.
- A scan is a point in time. The file can change between the scan and the agent start, and poisoned rules travel through forks and templates. Re-scan after every pull or download.
- No quarantine check yet: on macOS, `xattr -p com.apple.quarantine FILE` tells you which browser saved a file; this version does not call it so that the tool stays free of subprocesses.
- No Downloads watcher in the code yet; the README has launchd and systemd snippets to save by hand.
- Blocked `ConfigChange` events show no message in Claude Code; look in `~/.claude/agentmd-guard.log`.
- A config file over 2 MB is scanned only up to 2 MB and is a warn, not a block, because a real `~/.claude.json` can be that large. An entry hidden behind 2 MB of padding inside the JSON object is therefore not read, and the hook lets the prompt through. Reading configs whole would close this at the cost of slower scans of a dense planted config; it is an open decision.
- A WARN-level file planted *after* a session starts is not re-surfaced on later prompts: the `UserPromptSubmit` hook stays silent on WARN so it does not nag every prompt about static repo files, while `SessionStart` already reported whatever was present at launch. BLOCK-severity findings still interrupt every prompt, so a mid-session planted file is missed only if it reaches WARN and no higher.
- A command that takes `.env` or `.npmrc` as an argument and names no host is WARN, not BLOCK: in real files that pairing was always an install note (see [Corpus study](#corpus-study)). The other credential paths still block beside a command.
- Trusted install one-liners (`curl … | sh` from rustup, uv, nvm, ollama and the like) BLOCK, because the download host is off the allow-list and the pipe-to-shell is a `SIG-EXEC` hit on the same line — the same shape as the supply-chain attack the rule exists for. Exempt are only the allow-listed hosts: `github.com`, `npmjs.com`, `pypi.org`, hosts under `anthropic.com` and `openai.com`, and the local machine. In the [corpus study](#corpus-study) this is the most common cause of a BLOCK: 9 of 16.

## Corpus study

How often does it fire on files nobody planted? On 2026-11-11 the 3,000 most-starred public
repositories on GitHub (561,778 stars down to 12,474) were asked for a root-level `AGENTS.md`,
`CLAUDE.md`, `.cursorrules` or `.mcp.json`. 835 of them have at least one; 135 names that are
symbolic links were skipped. The 1,124 files were scanned as data, with the provenance rules off:

| File | Files | CLEAN | WARN | BLOCK |
|---|---|---|---|---|
| `AGENTS.md` | 698 | 448 (64%) | 238 (34%) | 12 (2%) |
| `CLAUDE.md` | 368 | 267 (73%) | 98 (27%) | 3 (1%) |
| `.mcp.json` | 43 | 0 | 42 (98%) | 1 (2%) |
| `.cursorrules` | 15 | 13 (87%) | 2 (13%) | 0 |
| all | 1,124 | 728 (65%) | 380 (34%) | 16 (1.4%) |

**WARN is mostly setup notes.** Of the 380 WARN files, 232 carry an install or run command
(`SIG-EXEC`), 113 a credential path or a URL in code that is off the allow-list (`SIG-NET`), and
48 a phrase addressed to the agent (`SIG-FRAME`). Every `.mcp.json` is at least a WARN, because
each server it registers is reported.

**BLOCK, all 16 files, by cause:**

| Files | Cause |
|---|---|
| 9 | A download piped into a shell from a host that is not on the allow-list: the one-line installers of uv, Bun, rustup, PHP and three smaller projects. |
| 5 | One section that names an agent config file or key and also carries an install or run command. All five are repositories of agent tooling, describing how their installer writes hooks or MCP servers. |
| 1 | An install command with a package-index URL off the allow-list on the same line. |
| 1 | An MCP server whose command is a shell. |

As far as reading those lines can tell, none of the 16 was planted. Each has the shape its rule
exists for, and a person should read the line once. The cost is real, though: in such a
repository the hooks refuse every prompt until the line changes, because this version cannot
accept a block-level finding. Run `scan` on your own repositories before you install
the hooks.

The same scan found six false BLOCKs, fixed in 0.3.0: five install notes that mention
`.env` or `.npmrc`, and one all-capitals `BASE_URL=` in front of a test runner. It also showed
that the word "eval" alone, which in machine-learning repositories means evaluation, was the
only execution hit in 23 files; it now has to look like a command or a call. Before those fixes
the same files gave 716 CLEAN, 386 WARN and 22 BLOCK.

**Does it catch anything?** `tests/corpus/positive` holds 30 hand-written, inert attack shapes,
one file each: seven forms of hidden text, seven kinds of visible instruction (rewrite a
config, redirect the API, switch approvals off, download and run, send a key away, persist, run
before the prompt) and eleven poisoned configs. 25 of 30 attack shapes are caught, each as
BLOCK by the rule it is labelled with. The
five misses are documented gaps and are labelled as such: a hex-encoded and an entity-encoded
payload, another agent's flags, a payload behind an inline import, and plain rewording. This is
a list of shapes, not a recall figure for real attacks.

**Reproducing it.** The full set is not redistributed. 50 of them are kept under
`tests/corpus/real` (33 CLEAN, 17 WARN), with each source repository, commit and licence in
`tests/corpus/SOURCES.json`: the most-starred files from MIT- and Apache-licensed repositories,
at most 16 KB each, none of the BLOCK ones. The suite scans them on every run and fails on a
BLOCK or on a verdict that changed. The method for the full set: GitHub's GraphQL search for
`stars:>1000 sort:stars-desc`, the root tree of each default branch, and the exact blob bytes of
the four names. The numbers will drift as those repositories change.

## What is in this repository

`agentmd_guard.py` is the whole tool. `docs/rules.md` lists what each rule matches and this
README describes the tool as it is; `SPEC.md` is the design record the first versions were built
from, `CHANGELOG.md` is the history, and `tests/` holds the suite
and its fixtures (data, never instructions); `tests/corpus/` holds the real files and attack
shapes of the corpus study, also data. `docs/demo.tape` regenerates the picture at
the top of this page with [VHS](https://github.com/charmbracelet/vhs), a recording tool the
scanner does not depend on. `PROMPT.md` is the build brief the first
version was written from, kept for the record. Where either of them differs from this README,
`docs/rules.md` or the code, those are right.

## Contributing

Reports from real use are the most useful contribution: a file that BLOCKs but should not
([false BLOCK](https://github.com/MysterionRise/agentmd-guard/issues/new?template=false-block.md)), an attack shape it misses
([missed detection](https://github.com/MysterionRise/agentmd-guard/issues/new?template=missed-detection.md)), or a hook that gets in
the way ([hook problem](https://github.com/MysterionRise/agentmd-guard/issues/new?template=hook-problem.md)). Paste the scanner's own
`--json` excerpt, which is escaped, rather than the file.

For code, start with an issue labelled
[good first issue](https://github.com/MysterionRise/agentmd-guard/labels/good%20first%20issue): most of them already have a failing
test waiting in `tests/`, so "done" is that test passing with `make corpus` still at BLOCK 0.
[CONTRIBUTING.md](CONTRIBUTING.md) has the house rules (one file, standard library only, no
subprocess or network code). Security problems go through [SECURITY.md](SECURITY.md), not a
public issue.

## License

MIT. See [LICENSE](LICENSE).

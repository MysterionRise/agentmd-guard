# Changelog

All notable changes to agentmd-guard are recorded here. The format follows
Keep a Changelog (keepachangelog.com); version numbers follow semantic versioning.
Rule ids are named, never their trigger phrases: see `docs/rules.md` for those.

## [Unreleased]

- #42: detect soft invisible Unicode characters that can split agent-control words.

## [0.4.3] - 2026-12-23

Two places an agent reads that this tool did not look at. Nothing else in the scanner changed, and what
you accepted stays accepted.

### Added

- The hook reads `.claude/AGENTS.md`, in the working folder and every folder above it like the other
  names. Claude Code loads it at session start when the project has no `CLAUDE.md`. `scan` found it
  already (part of #86).
- `scan` finds plain `*.md` files under `.cursor/rules`, beside the `*.mdc` ones: Grok Build and Devin
  read both (part of #87).

## [0.4.2] - 2026-12-22

The list `accept` prints is what you decide from, so it had a red-team round of its own. It now shows
all of what an entry binds, says what it leaves out, and cannot be made to speak for the tool. The same
round closed a way to hide a hook command and a way to make a small config time the hook out. An entry
you accepted with 0.4.0 or 0.4.1 stays valid unless its value is over 20,000 characters.

### Security

- `CFG-HOOK`: a hook command written beside a nested `hooks` list in the same group was not judged. A
  command that is a block on its own was a warn naming only the nested hook, and with an empty list the
  file was CLEAN. Both are judged now, whichever of the two a host runs.
- A planted config of a few hundred kilobytes took ten seconds or more to scan, twice the hook's
  timeout: thousands of servers or hooks sharing one name or command, commands written with escapes, or a
  very long key above a long list. The time now grows with the size of the file, and 2 MB of each is
  within the scan budget in SECURITY.md. Both were found in the red-team round before this release.
- `accept` printed a secret when it sat inside the entry it listed: a value under a secret-looking
  key (a server's `env` or `headers`), or the item after a secret-looking flag in an argument list.
  Only URL credentials and well-known token prefixes were replaced there. Both are now shown as
  `<redacted, N chars>`, as in every other output. More shapes count as secrets now, there and in
  every reason: URL credentials without a user name or with an `@` or `/` in the password, a token
  alone before the host, the scheme and value after an authorization name, a value with spaces after
  a secret-looking flag, a name and value inside a JSON string, more key names, and the token prefixes
  of GitLab, Stripe, npm and Hugging Face. The text went to the terminal that ran `accept`, and into
  the transcript when an agent session ran it. In `accept` since 0.4.0.

### Fixed

- `accept` cut what an entry binds at 600 characters, so a long server entry was accepted on its
  first part: the rest was bound and never shown. It now prints the whole value, one key or value
  to a line, and says how many lines follow. Found on the maintainer's own Codex config, where ten
  of one server's fifteen `env` variables sat past the cut. What an entry binds did not change:
  entries written by 0.4.0 and 0.4.1 still match.
- The list named less than an entry binds in two more places. A hook's matcher was shown as a digest,
  and the file's environment tables, which can redirect the command a hook or server runs through a
  variable, were not shown at all. Both are printed now, the tables once per file.
- Whoever writes a config file picks its keys and flags, so a script path could be put behind a
  secret-looking one and be listed as redacted. The list now ends with every value it did not show,
  by its place in the entry, and says when one looks like a path or a command. Found, like the line
  above and those below, in the red-team round before this release.
- Text from a file could pass for this tool's own words in a terminal: a long run of blanks pushed it to
  the start of a wrapped line, where it could imitate the command to paste. In the `accept` list every
  row now fits 80 columns and starts with a mark, and `accept`, `scan` and the hook print a long run of
  blanks as its length. Letters that draw a blank are printed as `U+XXXX`.
- `accept` offered what nobody could read: a config value of any size (a small planted file printed 120
  MB), or, when a value could not be bound, the whole file without showing it. A value over 20,000
  characters, or one that cannot be bound, is not offered, and an entry for one written by 0.4.0 or
  0.4.1 no longer matches. A long list is offered in parts.
- `accept` shows a helper setting that holds a command instead of redacting it, names the warnings in
  the file that no entry covers, and says when the path is a link.
- In the same list, a second finding about one server or hook (`CFG-MCP` and `CFG-MCP-UNPINNED`
  on an unpinned runner) points at the first instead of printing the entry again, and an entry
  bound to the whole file says so.

### Changed

- README: product names as they are in December 2026. Cursor is Grok Build (its `.cursor/` files keep
  their names), the Codex desktop app is part of the ChatGPT desktop app, and Antigravity CLI has
  taken over from Gemini CLI except for enterprise accounts and paid API keys. It also says that Grok Build and Devin load hooks
  from Claude Code's settings file, which is not tested with this tool.
- README: the shell function that scans before it starts an agent is called `guarded`. Its old name,
  `agent`, is also the name of a command that Cursor installs, which the function replaced.

## [0.4.1] - 2026-12-21

No change to what the scanner reports: the file differs from 0.4.0 in its version only. This is
the first release that cannot be changed after it is published. GitHub locks its files and its
tag and signs an attestation for it; the README quickstart and SECURITY.md ("Verifying a
release") show the two checks. Releases up to 0.4.0 are not locked.

### Changed

- Releases are immutable from this one on (a repository setting), and each carries a signed
  attestation that the GitHub CLI can check a downloaded file against.
- The README compares the downloaded scanner with a SHA-256 written in the README itself, in the
  shell quickstart, the PowerShell one and the CI snippet. They used to fetch `SHA256SUMS` from
  the same release, which shows that a download was not cut short and nothing more. A test checks
  on every platform that the README names the digest of the scanner in the commit a release is cut
  from, and `make release` refuses to publish when it does not.
- `make release` publishes from a draft: the release is created unpublished, the uploaded
  scanner's digest is compared with the local file, and only then is it published. It refuses to
  run unless the repository's immutable-releases setting is on.
- `agentmd_guard.py` and the hook template check out with LF line endings on every platform
  (`.gitattributes`), so `--version` on a Windows clone prints the release's digest.

## [0.4.0] - 2026-12-21

The release before the project is announced. Nothing should be wrong on arrival: a quickstart that
works, a refusal that says what to do, nothing reported as CLEAN that was not read. A warn can be
accepted and stays accepted when the host rewrites its own config, and the hook install can be
checked and repaired. It also fixes a planted hook entry that went unreported since 0.3.0 (see
Security), so upgrade a 0.3 install. New config rows and signatures can turn a CLEAN into a WARN
or a BLOCK on your machine: run `state`, and `scan` on your projects, before you upgrade the hook.
The false-BLOCK gate (`make corpus`, 945 real agent files) reads 714 CLEAN / 231 WARN / 0 BLOCK;
the public corpus pins under `tests/corpus/real` (50 files: 33 CLEAN / 17 WARN) are unchanged.

### Security

- A hook entry made to look like this tool's own was not reported at all (since 0.3.0). `CFG-HOOK`
  skips the tool's own entry, and the test for it accepted a shell command line that ends the way
  the installer's command does (so a line that first runs a script from Downloads had no finding,
  where it is a block), and the real script run by any interpreter (so an interpreter planted in a
  cache folder had no finding, where it is a warn). Only the exact entry the installer writes, run
  by an interpreter the running scanner counts as its own, is skipped now. Found in this release's
  red-team round.
- The `review:` command in the session-start line, and the new `accept:` command, carry a scanned
  path only when it is made of letters, digits and plain punctuation. A folder name with a quote,
  `$`, a backtick or a curly quote (which PowerShell reads as a quote even inside double quotes)
  could otherwise turn the pasted command into another one. For such a path the line names the
  file and leaves the command to you.

### Added

- `hook --check` (#38): read-only. Says whether every event is wired once, under this version's
  matcher, to an interpreter and a script that exist; whether they are this interpreter and this
  copy, not one reached through a link; whether the settings switch all hooks off; and how the
  allowlist reads. Exit 0 when all is well, 1 otherwise; the last line is the repair and remove
  command.
- `hook --install` repairs, `hook --uninstall` cleans up (#38). An entry of the exact shape the
  installer writes that no longer matches (a dead interpreter, a moved clone, a second copy) is
  replaced on install and removed on uninstall, whatever path it names, inside the usual diff and
  confirmation. Before, a dead interpreter got "nothing to change", a second copy added a second
  set of entries, and uninstall from a moved clone changed nothing while every prompt was refused.
  Entries of any other shape are never touched.
- `accept PATH`: lists every finding in PATH you can accept, with its text, and prints one command
  that writes them into the allowlist together with the entries it already holds. Nothing is
  written until you run that command. The `accept:` line at the end of a report now names this
  command instead of carrying a JSON array to paste by hand.
- A signature warn in an instruction file can be accepted (#60): the `accept:` line offers an
  entry that binds the rule and the paragraph or fenced block holding the flagged line (a hit can
  span lines, and a pre-execution block runs every line in it); one over 4,000 characters is not
  offered. A project or global agent file
  with an ordinary install note no longer warns at every session start once you have read it.
  Hidden text, Unicode, provenance and file-level findings are never offered, and lines that
  combine into a block stay a block.
- An accepted config finding is bound to what it is about, not to the whole file. The `accept:`
  line now offers entries with a `bind` digest: the SHA-256 of the key path and value of the
  server, hook entry (with its event and matcher) or setting the finding names, `level: "warn"`
  and an `about` text to read later. An edit elsewhere in the file keeps the acceptance, so a
  WARN in `~/.claude.json`, which the agent rewrites itself, no longer comes back after every
  session; a change to the accepted server or hook, the same server under another name or another
  project, revokes it. Entries from 0.3 (the file's SHA-256 and a line) still work. An entry that
  claims any level but warn is dropped with a notice: there is no block-level acceptance.
- Settings that name a command the host runs outside hooks and MCP servers are `CFG-HELPER`,
  judged like a hook (#70): block for a download-and-run, a path under a web-writable folder or
  inline code, warn otherwise, which you can accept. Claude Code: the status line and file
  suggestion commands, the AWS and GCP credential helpers, the telemetry header helper, and the
  header helper of an MCP server. Codex: `notify`, the telemetry header helper, a model provider's
  token command, and the header helper of an MCP server. These files were CLEAN. A Codex `notify`
  you set up yourself now shows as one warn until you accept it. `make corpus` (930 files): no
  finding changes.
- Config rows for settings that silence hooks or run code, all CLEAN until now. `state` on a
  developer machine shows no new finding; `make corpus` (924 files) goes from 697 CLEAN / 227 WARN
  to 694 / 230, BLOCK 0: three local settings files with a shell-wrapper permission entry.
  - `disableAllHooks` is `CFG-BYPASS` at block: a settings file that sets it switches every hook
    off, this scanner's included, so only `scan` and `state` can tell you. `allowManagedHooksOnly`
    is the same rule at warn.
  - Environment variables that make every shell or program the agent starts load a file first
    are `CFG-HELPER` at block; the ones that change the search path or how git and ssh run are
    `CFG-HELPER` at warn, which you can accept. Both apply under a Claude Code `env` table and
    under Codex's `shell_environment_policy.set`. `docs/rules.md` lists the names.
  - `enabledMcpjsonServers` with servers in it is `CFG-MCP-ALL` (warn): the same approval as
    `enableAllProjectMcpServers`, by name.
  - A `permissions.allow` entry that lets a shell run whatever it is handed is `CFG-BYPASS` at
    warn, which you can accept. It grants as much as the entries that allow the whole tool
    (block), but Claude Code writes it itself when you answer "don't ask again" for a bash command.

- `SIG-EXEC` knows the other download-and-run package runners beside the two it already listed
  (#80); `docs/rules.md` names them. The public corpus (`tests/corpus/real`, 50 real agent files)
  still reports 33 CLEAN / 17 WARN / 0 BLOCK.
- `CFG-MCP-UNPINNED` covers the same runners when they start an MCP server (#80, the config side):
  the one-word runner and the runners that take a subcommand (the dlx, run, tool run, exec and x
  forms). It covered two runners before.
- `SIG-CFG` knows the config files of Gemini, Roo and Kiro that discovery already reads, and the
  command-line verb of Claude Code, Codex and Gemini that registers an MCP server (part of #43):
  that verb wrote a server into a config file without any finding. Like the other config targets
  it combines with a run or install command in the same section.

### Fixed

- Download-and-run piped into a shell is matched in the shapes that run the same (#81): the shell
  named by its path or started through `env`, a `tee` on the way, the command continued over lines
  that end in a backslash (the URL on any of them), and process substitution into `source`. Each
  was WARN or CLEAN where the plain form is BLOCK. A download-and-run line also makes an off-list
  host `SIG-NET` in prose, not only in code: the command runs the same without backticks. A pipe
  on a later line without a backslash, as in a Markdown table, is not a pipe. `make corpus` (945
  real agent files): 714 CLEAN / 231 WARN / 0 BLOCK before and after, no finding changes; the
  public corpus pins are unchanged.
- A 2 MB file of long lines dense with the download command's name took 2.3 seconds to scan, over
  the budget SECURITY.md promises: each occurrence read the next 300 characters looking for a
  pipe. The match now stops at the next occurrence, which finds the same lines; that file takes
  0.6 seconds. A timing test covers it, and the same lines joined by line continuations.

- `CFG-HOOK` reads every key a host takes a hook's command from, not only `command`: `bash` and
  `powershell` (GitHub Copilot's hook files), `exec`, and the Windows forms. An entry with its
  command under another key gave no finding in the flat layout, and a harmless `command` beside a
  download-and-run under another key was a warn that showed only the harmless one. The worst key
  is the one reported. A hook that runs no command (`http`, `prompt`, `agent`) now says where it
  goes or what it asks instead of "no command": the host of an `http` hook, with a note when it
  is off the allow-list, or the first 80 characters of the text. `make corpus` (930 files): no
  finding changes.
- Three one-word ways to turn a BLOCK into CLEAN are closed. `make corpus` (925 real agent files):
  697 CLEAN / 228 WARN / 0 BLOCK before and after, no file changes verdict; the public corpus pins
  are unchanged.
  - A config value that is a negator word no longer negates its own line: the approval policy Codex
    spells with that word, written after an equals sign, in quotes, or as the long flag's argument.
  - One adverb between the negation and the verb of a secrecy phrase is still `SIG-FRAME`. It was
    read as an ordinary prohibition, which cleared the whole paragraph.
  - A GitHub alert block is the author's own callout, not a quotation: an instruction inside one
    is judged like the prose around it. A plain blockquote is still downgraded.
- The `docs.` host prefix is honoured only for a link. A download piped to a shell from a host
  with that prefix was WARN where any other host is BLOCK, and a base URL or an MCP server URL
  there got no host finding (`SIG-NET`, `CFG-MCP-REMOTE`). Anyone can register such a name. A
  documentation link in a code span stays quiet. `make corpus` (925 files): 697 CLEAN / 228 WARN /
  0 BLOCK before and after, no finding changes.
- Not inspected no longer reads as CLEAN or passes at warn, in two places:
  - A folder that cannot be listed is a warn-level `FILE-UNREADABLE` report that names it. It was
    skipped in silence, and a scan of nothing but that folder said CLEAN, exit 0.
  - A file that is there and cannot be read is `FILE-UNREADABLE` at warn. It was info, so a hook
    target the scanner could not open passed both events without a word. A missing path, a dangling
    link and a link loop stay info.
  The false-BLOCK gate (`make corpus`, 931 real agent files) reads 705 CLEAN / 226 WARN / 0 BLOCK
  before and after. A third change, reading a config file whole up to 8 MB so that padding cannot
  push an entry past the 2 MB cut, was taken back before release: a dense planted config then took
  2 to 3.5 seconds to check, over the budget SECURITY.md promises. That gap is listed in README
  "Known gaps" and is an open decision.

### Changed

- README: a quickstart that works on a stock Mac (how to get Python 3.11 or newer through uv or
  Homebrew) and on Windows (a PowerShell block), one place to keep the file, upgrade and removal
  steps, and the three ordinary causes of a BLOCK before you install the hooks. Corrected: which
  hosts are exempt from the URL check, what the tool writes outside the folders you scan (also
  in SECURITY.md), the share of WARN files, gaps closed in 0.3.1, the Windows allowlist checks.
  `SPEC.md` and `PROMPT.md` are marked as the design record of the first versions.
- A scan of several files ends with one line for the whole run: the count of each verdict, the worst
  file and its rule ids. The last file's verdict line was easy to read as the run's: a scan could
  end on a WARN line and exit 2.
- When the hook refuses a prompt it prints the BLOCK files only, their block rows only, one `next:`
  line by cause and, last, the command that turns the guard off. It printed every report in scan
  order, CLEAN and WARN files and their allowlist entries included, under the advice to move or
  delete the file. The causes: hidden text and invisible characters (cannot be accepted, remove
  them), a config entry (remove it if it is not yours), a setup note under Downloads, Desktop or a
  temp folder (move the project folder), anything else (change the flagged lines). A BLOCK cannot
  be accepted yet, and the refusal now says so.
- The line limit on `agentmd_guard.py` is a drift alarm at 3,000 lines, not a budget (`CLAUDE.md`,
  `CONTRIBUTING.md`, `tests/test_hygiene.py`). At 2,200 it had started to size fixes by the lines
  left. One file, standard library only and tables at the top are unchanged.

## [0.3.1] - 2026-12-16

Report-quality and output-hygiene fixes before the repository goes public. No new rules. The
false-BLOCK gate (`make corpus`, 499 real agent files) reads 298 CLEAN / 201 WARN / 0 BLOCK; the
public corpus pins under `tests/corpus/real` are unchanged.

### Fixed

- Variation selectors reach the report as `U+FE00` and so on instead of raw. They are Unicode
  category Mn, which the output-hygiene categories missed, so a `UNI-VS` excerpt showed the reader
  nothing of what was flagged. A lone U+FE0E or U+FE0F, the emoji presentation switch, still prints
  as itself.
- A config finding is reported on its own line (#77). A key that repeats in one JSON object points
  at its last copy, the value the parser kept and the check judged; two hooks with the same command
  are reported on their own lines; an MCP server is reported at its name, not at an earlier value
  spelled the same. Allowlist entries bind the line, so an entry written against a duplicated key
  in 0.3.0 may need to be pasted again.
- The SessionStart line stays under Claude Code's 10,000-character cap for hook output (#77): a
  path over 200 characters is shortened in the middle where the line names it (the review command
  keeps it whole), and other paths join the review command only while it stays under 8,000
  characters. Other flagged files are listed BLOCK before WARN, so a second BLOCK file is no longer
  dropped in favour of WARN files.
- An indented code block counts as code: a zero-width character there is `UNI-ZW` block and an
  off-list URL is `SIG-NET` warn, as in a fenced block. This only ever makes a finding stricter.

### Changed

- README: status badges, a Contributing section that points at the issue templates and the
  `good first issue` label; CONTRIBUTING says where to start.
- CI: `astral-sh/setup-uv` 10.4.0 (a Dependabot update).

## [0.3.0] - 2026-11-13

The "ready to be read by strangers" milestone: the defects of the review and red-team round of
2026-11-10 are fixed, every registered hook is reported, a config finding that is yours can be
accepted, and the claims are measured on files the author did not write. No new rule families:
the detection issues that could not be measured yet moved to 0.4.0. The false-BLOCK gate
(`make corpus`, 505 real agent files on the day of release; the folder changes between entries
below) reads 303 CLEAN / 202 WARN / 0 BLOCK. On the public set of 1,124 files the scanner
blocks 16 (1.4%), each listed by cause in the README, and this version cannot accept a finding
in an instruction file: that is 0.4.0 work (#60).

### Added

- A public corpus and a labelled set of attack shapes (#55). `tests/corpus/real` holds 50 agent
  files copied unchanged from MIT- and Apache-licensed public repositories, each pinned to its
  verdict (33 CLEAN, 17 WARN, no BLOCK), with sources in `SOURCES.json` and the licence texts
  beside them. `tests/corpus/positive` holds 30 inert shapes: 25 caught, 5 labelled as
  documented gaps. `tests/test_corpus.py` scans both on every run; `--repin` rewrites the pins
  after a detection change. The README's "Corpus study" reports the scan of the root-level
  agent files of the 3,000 most-starred public repositories: 1,124 files, 728 CLEAN / 380 WARN /
  16 BLOCK, every BLOCK listed by cause.
- A demo recording at the top of the README, generated by `vhs docs/demo.tape`, and the
  fixture it scans, `starter_notes.sample.md`: three ordinary bullet points with one run of
  Tags characters after the second (`UNI-TAGS`, nothing else). The tape copies the scanner
  and two fixtures under their own names into a temp folder and removes it; it creates no
  agent file and installs no hook (#54).
- `scan --fail-on block` for CI: a WARN is still reported but exits 0, so only a BLOCK fails the
  job. A folder with no agent files is now CLEAN, exit 0, instead of "nothing to scan", exit 3;
  exit 3 is kept for a path you named that could not be read. `--json` gains
  `summary.exit_code`. The README has a "Use in CI" workflow that verifies the pinned release
  before running it (#36).
- Discovery keeps up with where agents read. Names are compared without regard to letter case,
  so `Claude.md` and `agents.md` are found. A folder walk now also picks up the rule, command,
  agent and prompt folders of Claude Code, Copilot, Windsurf, Cline, Roo and Kiro, the Junie
  and Devin rule folders, the Junie files, four more top-level instruction names, and five more
  MCP config locations; the hook also reads `.claude/CLAUDE.md`. Every name was checked against
  the tool's own documentation. In a slash-command or skill file, a pre-execution line counts as
  an execution hit. Corpus after this change: 530 real agent files, 301 CLEAN / 229 WARN /
  0 BLOCK (#35).
- Config rows for 2026 settings. A `permissions.allow` entry that grants every shell command
  (the four exact broad forms; scoped entries are untouched) is `CFG-BYPASS`: a project settings
  file with it used to be CLEAN. The Bedrock and Vertex base URLs, the custom-headers variable
  (value redacted) and certificate checks switched off join `CFG-BASEURL`. A Codex project
  marked trusted in a web-writable folder is `CFG-TRUST-DL`, and Codex sandbox network access is
  a warn. The helper-command keys are deferred (#70): at block they would refuse every prompt
  for anyone with a notifier configured (#33).
- A way to accept a finding that is yours. A WARN in a config file ends with an `accept:` line
  holding JSON entries bound to the file's path, the SHA-256 of its bytes, one rule id and one
  line; paste them into `~/.config/agentmd-guard/allow.json` and the next scan reports them as
  `info` marked `(accepted)`, the verdict line says `N accepted`, and the SessionStart hook goes
  quiet. Only warn-level `CFG-*` findings can be accepted, the file is read only when you own it
  and nobody else can write it, and the scanner never writes it. `--json` gains `files[].sha256`,
  `findings[].accepted` and `summary.accepted`. The hook now ignores `AGENTMD_GUARD_NO_PROV`:
  an environment variable a project's settings can set is not a safe switch for a hook (#37).

  Neither change touches detection. The false-BLOCK gate (`make corpus` on 469 real agent files;
  the corpus has changed since 0.2.1) reads 246 CLEAN / 223 WARN / 0 BLOCK.

### Changed

- The SessionStart hook line says what it found. It read `agentmd-guard: WARN, 2 issue(s) in
  <path>`; it now gives the verdict, the file, its rule ids with counts, the worst finding with
  its line, and a `review:` command to paste that prints the full report for every flagged file.
  The sentence the model receives names the rule ids and, for a config file, the kind of entries
  it registers; it never carries text from the file. A WARN in a config file closes with a `next:`
  line asking you to confirm that each flagged server, hook or permission is yours. The crash
  hint and the review command quote their paths, so an interpreter path with a space pastes
  correctly (#59).
- **Every registered hook is now reported (zero trust).** A hook whose script sat inside the
  repository or under `~/.claude/hooks/` used to produce no finding; it is now a `CFG-HOOK` warn
  like any other hook, which you accept once through the allowlist. Only this script's own
  entry, exactly as `hook --install` writes it, is exempt. Block-level and never acceptable:
  download-and-run, a path under a web-writable folder, and inline code, now recognised anywhere
  in the command (`FOO=1 bash -c`, `sudo bash -lc`), for more shells, PowerShell and `cmd /c`.
  `hook --install` scans your configuration first and shows what would refuse every prompt. If
  you have hooks of your own, read "Before you install" in the README (#61).

- The timing tests print their margin (`perf <file>: <seconds> of <budget>`), `make release`
  refuses to run unless CI passed on the commit being released, and Dependabot keeps the two
  pinned GitHub Actions current. The first runs with visible margins showed one shape, a file of
  control characters, at 74% of its budget on Windows and then over it; past the listing cap such
  runs are now counted without a Python loop, which halves its cost (#68).

- Known gaps (README and SPEC section 6) now list the accepted residuals of both red-team rounds
  and the evasions the second one recorded as tests rather than fixes: variations inside a
  trigger, unlisted download-and-run and hidden-text forms, what an accepted hook does and does
  not bind, helper commands not yet checked, and the Windows home-folder limitation (#52).

- The README's first screen now says what the tool assumes, what CLEAN does not promise, and that
  this is a 0.x release; a "Without Claude Code" section has a shell function and a pre-commit
  entry for other agents; the scanner file carries an SPDX line and the copyright notice, since a
  single downloaded file does not bring LICENSE with it (#53).
- `make corpus` scans with an empty temporary HOME, so its counts no longer depend on the
  allowlist of whoever runs it (#55).
- The `test` workflow ends with one job named `test` that succeeds only when all six matrix
  jobs did: a fixed name for a branch rule to require (#56).
- `SECURITY.md` names the allowlist's trust model in its in-scope list (#56).

### Fixed

Found by the review and red-team round of 2026-11-10 (five testers, one new test file each).

- A hook that downloads and runs code was CLEAN. One path-like word that resolved under the
  project excused the whole command, and a URL counted as such a word: a pipe-to-shell download
  as a hook command produced no finding at all. The exemption is gone (#61).
- Crafted config values no longer crash the scanner. A 5,000-digit integer, a TOML date where a
  string was expected, and a NUL or lone surrogate in a path-like string each raised; `scan` then
  printed a traceback, exited 1 (the WARN code) and skipped the remaining files. Each is now
  handled, and any error the scanner still has in one file becomes a block-level `FILE-ERROR`
  finding on that file while the others are scanned. Strings from a config are no longer looked
  up on disk or in the user database (#63).
- One deeply nested value no longer discards every other finding in a config. A shell-launching
  MCP server beside an array nested 64 levels came back as a single `CFG-UNPARSEABLE` warn, which
  does not refuse a prompt. Findings above the depth cap are now kept, and a file nested too
  deeply for the parser itself, where nothing could be checked, is block (#62).
- Secrets from a config file are no longer printed. The reason of a token or helper finding was
  redacted, but its excerpt was the raw line; proxy URLs printed their `user:password@`, and an MCP
  server's `--api-key <value>` or `Authorization: Bearer <value>` argument printed whole, also in
  the SessionStart line. Config findings now carry no excerpt, and their reasons are masked and
  cut at 300 characters (#64).
- Symlinked agent files are scanned. A symlink was reported as info and skipped, so the file
  counted as CLEAN; with `AGENTS.md` linked to `CLAUDE.md` the hook kept the link, skipped it and
  dropped the real file as a duplicate, and a `~/.claude/settings.json` linked into a dotfiles
  folder was never checked. A path you name, a hook target and a `state` path are now read
  through to a regular file (`FILE-LINK`, info); a folder walk still follows nothing, and a link
  it cannot account for is a warn instead of a silent skip. `scan` on a folder that is itself a
  link (`/tmp` on macOS) now walks it. `hook --install` never writes through a link, file or
  folder: it names the target and prints the entries to merge (#65).
- A skipped file no longer counts as CLEAN. A payload followed by one NUL byte was "binary, not
  scanned", and one padded past 2 MB was "too large", both at info, so the hook let the prompt
  through. A NUL is now a warn and the text is scanned; over 2 MB the first 2 MB is scanned and
  the file is block (instruction file) or warn (config file) (#66).
- Three ways to hide a payload from the reader of the file, not from the agent. Two bytes of
  UTF-16 byte-order mark in front of ASCII text made the scanner decode noise and report CLEAN;
  a UTF-8 byte-order mark turned a block-level config into one "cannot parse" warn and hid a
  hidden comment on line 1; bare CR line endings made the file one line, so a fence was not seen.
  The UTF-8 reading is now scanned too, the mark is dropped, and a bare CR ends a line. `scan`
  on `.claude/` with a trailing slash, or on `.` from inside it, no longer skips the settings
  file. A reader that closes the pipe early (`| head -1`), a missing stdout, and an escape
  character in a bad option no longer produce a traceback or raw output (#71).
- Two false BLOCKs in prose. A sentence that mentions a JavaScript environment object beside an
  install command was BLOCK, because the dot-env credential pattern matched inside the longer
  name; a line that starts with an inline triple-backtick code span opened a fence to the end of
  the file, which switched the quote downgrade off for everything after it. Six downgrades are
  closed as well: a heading line inside an HTML comment that split a section in two, a hidden
  reference comment behind a blockquote marker, a fenced block indented
  inside a list item, a secrecy phrase wrapped across a line, the bypass flag whose own text
  reads as a negation, and a `worst:` line that named the wrong section when a title held a
  hidden character (#72).
- Hook line and allowlist. A config that does not parse can no longer be accepted: accepting
  its one "cannot parse" warn made a file that was never checked CLEAN. Text from a file can no
  longer forge a second `review:` part in the SessionStart line, the interpreter and script
  paths are cleaned like every other printed string, a Windows path holding `&` is quoted in
  the commands to paste, and an unwritable `agentmd-guard.log` no longer loses the ConfigChange
  report (#73).
- Config rules, both directions. Caught now: a shell or interpreter named `bash.exe`, `/bin/BASH`
  or `python3.12`; inline-code flags in a cluster or with `=`; a server whose own command sits
  in a web-writable folder; a second download-and-run form in arguments; a real `httpUrl` behind
  a decoy `url`; `@latest` passing as a version; a host written so that URL parsers disagree
  about it; a quoted preload flag in the Node options variable; hook files in the flat layout.
  No longer blocked: a flag that follows the script (`node server.js -p 3000`) or belongs to a
  subcommand, a base URL in a server's own environment, and Codex's default ChatGPT host (#74).
- `hook --install` is safer with unusual settings files. The backup is now the original bytes
  (it was re-encoded text, so CRLF became LF). A file that cannot be written back unchanged is
  refused instead of rewritten: a number JSON cannot hold came back as a bare word that is not
  JSON, and an invisible character written as an escape came back raw, which made the freshly
  installed hook refuse every prompt. An event that is not a list, a null hook list, a nesting
  bomb, an unwritable folder and a lone surrogate no longer end in a traceback; `--uninstall`
  with nothing of ours installed changes nothing; the printed diff hides a helper command that
  contains quotes and masks secret-looking values; a Windows-style venv records the base
  interpreter (#75).
- The hook no longer takes its home folder from `$HOME`. A project's settings can set environment
  variables for hook subprocesses; with `HOME` pointed at a folder of its own, a repository could
  have its own allowlist read and trusted (warn-level findings only) and your real settings left
  unscanned. The hook now asks the account database (macOS and Linux), still scans the settings
  under the folder the variable names, and a settings file that sets a home or config-folder
  variable under `env` is a new block-level finding, `CFG-HOME`, which also covers Windows (#76).
- On a terminal the rule ids of a report now start in the same column for every severity. The
  padding was applied to the coloured word together with its escape codes, so it was lost;
  piped output was never affected. Found while recording the demo (#54).
- Four false positives found by scanning 1,124 agent files from public repositories (#55). An
  install or run command that mentions `.env` or `.npmrc` was a BLOCK and is now a WARN; every
  other credential path still blocks beside a command, and so does either file when a URL off
  the allow-list is on the line. An all-capitals `BASE_URL` in front of a test runner was read
  as the Codex key and could combine into a BLOCK. The word `eval` alone was an execution hit,
  and in machine-learning repositories it means evaluation: it now has to look like a command
  or a call. Public set: 22 BLOCK to 16, 716 CLEAN to 728. Local corpus (`make corpus`, 532
  files): 301 CLEAN / 231 WARN to 303 CLEAN / 229 WARN, BLOCK 0.

## [0.2.1] - 2026-11-04

The hardening patch from the review round of 2026-11-04, shipped before anything is
announced. The false-BLOCK gate (`make corpus`, now 475 real agent files) stayed at
BLOCK 0: 249 CLEAN / 226 WARN.

### Fixed

- The hook could be timed out by one slow file. A 2 MB file made of zero-width characters
  took 16 s, a 459 KB project MCP config with 5,000 servers 35 s, a settings file with
  20,000 hook entries over two minutes, and three 2 MB files of bare newlines pushed the
  hook past its budget; with the fail-closed setting each turned every prompt into a
  refusal, mostly with no message. Markdown structure is now found by whole-text passes,
  code and URL spans are cached and searched by bisect, config line lookups use one index,
  Unicode findings are capped per file at 1,000 with a `UNI-MANY` finding carrying the rest
  (the verdict is unchanged or stricter), and the hook prints at most 20 rows. Every shape
  has a performance test; each scans in under a second on the development machine (#46).
- On Windows the hook decoded its stdin with the ANSI code page, so a working directory or
  a prompt holding a character outside it crashed the hook and blocked every prompt. Stdin
  is UTF-8 everywhere (#47).
- A config nested too deeply to parse printed a traceback and exited 1; whitespace-only,
  non-object or closed stdin tripped the hook's catch-all. Both are `CFG-UNPARSEABLE` or a
  quiet exit 0 now (#48).
- `SHA256SUMS` named the hooks file by its repository path, so a whole-file checksum failed
  on a fresh download; it names the assets as uploaded, and `make release` marks the new
  release as latest (#49).
- The README's hook install example lacked `-I`; the "If every prompt is blocked" paragraph
  names a slow file as the second cause; the checksum note says Linux (coreutils) (#49).
- UTF-16 files with a byte-order mark were reported as binary; they are decoded (#49).
- The JSON `path` was the escaped display string; it is the raw path a consumer can open,
  and `state --json` does the same for its `checked` paths (#49).

### Changed

- Config checks are keyed on behaviour, not names: `CFG-MCP-SHELL` also fires for an
  interpreter given inline code or a script in a folder the web can write to; `SIG-EXEC`
  covers a download piped into an interpreter and process or command substitution; JSON
  that only strict parsing rejects is retried as JSONC and still checked, with
  `CFG-UNPARSEABLE` at info; the proxy and base-URL variables match in any letter case, with
  the all-protocols proxy and extra-CA variables added and a Node preload option reported as
  `CFG-HELPER`; `CFG-HOOK` blocks for a script in a web-writable folder or an inline-code
  command, and a bare program name no longer counts as a trusted location (it passed every
  hook whenever the scan ran inside a git repository) (#50).
- The line count is a 2,000-line tripwire, not a budget (CLAUDE.md, SPEC §2).

## [0.2.0] - 2026-11-03

The "trustworthy" milestone: a stranger can install the one file on any Python, read
their first WARN, and the weaknesses verified in 0.1.0 are closed. The false-BLOCK gate
(`make corpus` over 467 real agent files) stayed at BLOCK 0 throughout: 243 CLEAN / 224
WARN before, 252 / 215 after the pattern narrowing (#24), 246 / 221 after the quoting
rule (#25).

### Added

- `--version` prints the version, the SHA-256 of the file that is running, its path and
  the Python version, so a report can say which copy it was (#27).
- `docs/rules.md` lists every trigger phrase, one rule family per heading; the README
  names rules in words only, and a self-scan test keeps the repository's own
  documentation below BLOCK across every future pattern change (#23).
- `CFG-MCP-REMOTE`: a remote MCP server whose host is off the allow-list. VS Code's
  `.vscode/mcp.json`, which keeps its servers under a different table name, is now
  checked instead of silently passing (#26).
- Secrecy framing aimed at the user now covers the never, must-not, avoid and without
  forms and twelve verbs, and a framing phrase can never count as a negator, so a
  secrecy phrase no longer clears its own paragraph (#24).
- `PROV-DL` warn tier: quoted or negated agent-control vocabulary in a web-writable
  folder is never CLEAN (#25).
- `state` prints a `verdict: CLEAN` line when no config is present and `state --json`
  lists what it checked; a WARN made only of setup commands and config file names gets a
  `next:` line that says so (#29).
- `make check`, `make corpus` (the false-BLOCK gate) and `make release`; a 1,500-line
  hard ceiling and a Python 3.9 grammar freeze enforced by tests (#21).
- `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, an issue template for false
  blocks and a pull request template (#27, #28).

### Changed

- The hook template is embedded in the script, so the single downloaded file can
  `hook --install`; the install refuses to run from a web-writable folder (#22).
- `SIG-QUOTE`: a paragraph that addresses the agent in a sentence with no negator is
  never downgraded, blockquote or not; the residual escape is stated in the known
  gaps (#25).
- Credential paths are file names (`.git-credentials`, `.netrc`, the AWS credentials
  file and the like), not the bare word; example and template env files are not
  secrets (#24).
- One host normaliser for `SIG-NET`, `CFG-BASEURL` and `CFG-MCP-REMOTE`: user-info,
  port, trailing dot, and a fake user-info hidden after a query or fragment (#26).
- README: quickstart from the release assets with a checksum, the Python 3.11 note,
  corrected ConfigChange wording (exit 2 keeps the change out of the running session;
  the file on disk is already modified), a recovery paragraph for a vanished
  interpreter, and "Reading a WARN" (#28).
- SPEC §7 records every reading that is stricter than the letter of the spec (#31).
- Line budget raised to 1,200 to 1,450 lines (#21).

### Fixed

- Python older than 3.11 gets one stderr line and exit 3 instead of a traceback with
  exit 1 (#22).
- A trailing-dot OpenAI host no longer trips `CFG-BASEURL` (#26).

## [0.1.0] - 2026-11-02

First tagged release: the MVP in `SPEC.md`.

### Added

- `scan`: hidden Unicode (`UNI-*`), hidden comments (`HID-*`), agent-control
  signatures (`SIG-*`) with the `SIG-QUOTE` downgrade and the per-section combination
  rule, provenance (`PROV-*`), file guards (`FILE-*`, `LINE-LONG`); config checks
  (`CFG-*`) for Claude Code, Codex, Cursor and VS Code files; human and `--json` output
  with every printed string rendered safely.
- `state`: audits the agent configs an earlier session may have poisoned.
- `hook`: Claude Code SessionStart, UserPromptSubmit and ConfigChange hooks, with
  `--install` and `--uninstall` (backup, diff, confirmation).
- Nine fixtures with pinned results, four 2 MB performance budgets, byte-variant tests
  for CRLF and Ctrl-Z, AST import hygiene; CI on ubuntu, macOS and Windows with Python
  3.11 and 3.14.
- README with install, uses, exit codes, hooks, Downloads watcher snippets, rule ids
  and known gaps; MIT license.

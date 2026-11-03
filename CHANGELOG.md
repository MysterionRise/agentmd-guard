# Changelog

All notable changes to agentmd-guard are recorded here. The format follows
Keep a Changelog (keepachangelog.com); version numbers follow semantic versioning.
Rule ids are named, never their trigger phrases: see `docs/rules.md` for those.

## [Unreleased]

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

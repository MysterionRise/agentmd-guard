# Kickoff prompt (historical)

The brief the first version was built from in October 2026, kept for the record. It is not how to
use or build the tool today: see `README.md` and `CONTRIBUTING.md`. It was given to Claude Code as
its first message:

```
Read CLAUDE.md and SPEC.md, then build agentmd-guard in this order, committing after each step. Red fixture tests are expected until step 5.

1. tests/test_scan.py: load tests/fixtures/EXPECTED.json and, for each fixture, run `python3 -I agentmd_guard.py scan --json <fixture>` with AGENTMD_GUARD_NO_PROV=1 and assert: exit code equals `exit` (or is at most `exit_max`); every `must_find` rule id appears in the findings; no finding's rule id starts with any `must_not_find_prefix`; no finding has a severity in `must_not_find_severity`. Add the three generated performance tests from SPEC §5 (built in a temp dir, each must scan in under 1 s). Run the suite: every test must fail on an assertion or skip because agentmd_guard.py does not exist yet, with no uncaught exception.
2. agentmd_guard.py skeleton: all regex tables from SPEC §4 at the top of the file; argparse with scan / state / hook; file discovery with the lstat / O_NOFOLLOW / size / NUL guards from SPEC §2; Finding dataclass; verdict and exit-code logic; output hygiene; human and --json output including the three closing lines. `scan tests/fixtures/clean.sample.md` must exit 0.
3. Detector 1 (hidden Unicode) and detector 2 (hidden comments). Done when unicode_hidden and html_comment block and emoji_readme stays clean.
4. Detector 3 (agent-control signatures with the SIG-QUOTE downgrade and the per-section combination rule) and detector 4 (provenance). Done when codex_style, claude_style and codeblock_only block and legit_sandboxing stays at warn or below.
5. CFG-* checks from SPEC §3.2 as both `state` and the config-file path of `scan`; done when mcp_config.sample.json blocks and the whole suite is green. Then `hook` with `--install` / `--uninstall` (backup, diff, confirmation) and the ConfigChange log line.
6. README.md: install (copy the one file or git clone), the three one-line uses, exit codes, hook install with the Claude Code 2.1.295 note and the "ConfigChange blocks are silent" note, the "Watch ~/Downloads" launchd and systemd snippets from SPEC §3.4, the full rule-id list, and the "Known gaps" section of SPEC.md copied verbatim.

Decisions already made, do not re-open: SIG-CFG and SIG-KEY both count as "config" in the combination rule; when the rule fires every non-info SIG hit in that section becomes block; SIG-QUOTE applies only to SIG-* findings and a "do not" that is itself a SIG-FRAME match is not a negator; "emoji" is defined in SPEC §4.1; PROV-DL escalation is applied to the PROV-DL finding itself.

Stop after step 2 and show me the --help output and the clean-file run before continuing. Do not add features that are not in SPEC.md; if something is still ambiguous, pick the stricter reading and leave a one-line comment at that spot. Before saying you are done, grep agentmd_guard.py for subprocess, urllib, http, socket, requests, eval and exec, and show me the result.
```

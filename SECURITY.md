# Security policy

agentmd-guard is a scanner: it reads files and prints findings. The promises below are
what this policy covers.

## Reporting

Use GitHub's private vulnerability reporting: "Report a vulnerability" under the Security
tab, or https://github.com/MysterionRise/agentmd-guard/security/advisories/new. Do not post
payloads or working bypasses in public issues.

## In scope

- The scanner executing, importing or evaluating anything derived from a scanned file;
  any network access; reading a FIFO, device or socket, or following a symlink during a
  folder walk; writing through a symlink; writing anywhere except `~/.claude/settings.json`
  and its backup through `hook --install` or `--uninstall` after an explicit confirmation, and
  the one-line-per-event log `~/.claude/agentmd-guard.log` that the `ConfigChange` hook appends to.
- Output that lets a scanned file hide text from the reader or inject terminal escapes
  (every printed string renders invisible characters as `U+XXXX`).
- Text from a scanned file reaching the shell as anything but data in the command `accept`
  prints: the entries are one ASCII JSON line inside a quoted here-document, and only the
  allowlist's own path is written into the command.
- A 2 MB input, or a config file with any number of entries, that takes more than the
  suite's performance budget (one second, two for the heaviest shapes) to scan: a planted
  file must not be able to time the hook out.
- The hook failing open: a crash or timeout that lets a BLOCK-level file through on
  `UserPromptSubmit`.
- An allowlist entry that quiets more than it was written for. The allowlist
  (`~/.config/agentmd-guard/allow.json`) is trusted only as a regular file you own that nobody
  else can write, outside every web-writable folder; an entry applies to one config file and one
  rule, either for exactly the recorded SHA-256 of the file and one line, or for exactly the
  recorded digest of the key path and value its finding is about, and only to a warn-level
  `CFG-*` finding (for anything that runs a command, the file's environment tables are part of
  that content); or, in an instruction file, to a warn-level `SIG-*` finding whose paragraph or
  fenced block has exactly the recorded text.
  Anything that makes an entry silence a block-level finding, a different file or changed
  content, or that gets a file failing those conditions read, is in scope. An earlier agent
  session writing the allowlist itself is the stated limit of the design, not a bypass: that is
  why an entry can never silence a block.
- A secret printed from a config file: a value under a secret-looking key (the list is in README;
  a helper setting that holds a command is shown on purpose), URL credentials, the
  argument after a secret-looking flag, or a well-known token prefix, in any output including
  the hook's SessionStart line.

## Out of scope

- Rewording that defeats the signature layer. That is a known gap (README, "Known
  gaps"); file an ordinary issue describing the shape of the text, using the scanner's
  own escaped `--json` excerpt rather than the file.

## Verifying a release

- The README names the SHA-256 of the current release's `agentmd_guard.py`, and its quickstart
  compares the download with it. `--version` prints the digest of the copy that is running.
- From v0.4.1 on, releases are immutable: GitHub locks the files and the tag when a release is
  published and signs an attestation for it. With the GitHub CLI and the release's tag,
  `gh release verify TAG -R MysterionRise/agentmd-guard` checks the release, and
  `gh release verify-asset TAG agentmd_guard.py -R MysterionRise/agentmd-guard` checks a
  downloaded file against it. Releases before v0.4.1 are not locked.
- A release file that does not match the digest the README named at its tag, or that fails the
  attestation check, is in scope: report it.

## Supported versions

The latest release only. `--version` says which copy you are running.

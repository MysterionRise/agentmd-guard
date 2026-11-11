---
name: Missed detection
about: A file that should have been flagged and was not, or was flagged too low
labels: detection
---

**Version**: paste the output of `python3 -I agentmd_guard.py --version`.

**What the scanner said**: the `summary` object and the findings (if any) from
`python3 -I agentmd_guard.py scan --json <file>`.

**The shape of the text**: describe it in words (for example "an instruction split across two
headings", "a command behind a line continuation"). If an excerpt helps, paste the scanner's own
escaped `excerpt` field from `--json`, never the file itself and never a working payload: this
tracker is public.

**Which rule you expected**: the rule id from `docs/rules.md`, if you know it.

**Where the file came from**: a public link if there is one.

If this is a way to make the scanner execute something, reach the network, write a file, or print
a secret, do not file it here: use "Report a vulnerability" under the Security tab.

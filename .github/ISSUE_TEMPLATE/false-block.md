---
name: False BLOCK or WARN
about: A file that should not have been flagged
labels: detection
---

**Version**: paste the output of `python3 -I agentmd_guard.py --version`.

**The finding**: paste the finding object from `python3 -I agentmd_guard.py scan --json <file>`.
It carries the rule id, the line and the scanner's escaped excerpt. Do not attach the file
itself; the excerpt is enough and keeps payload-shaped text out of this tracker.

**What the line is for**: one sentence on why it is legitimate.

**Repository**: a public link if the project is open source.

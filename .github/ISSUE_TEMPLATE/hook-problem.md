---
name: The hook refuses every prompt, or crashed
about: A BLOCK you cannot clear, a FILE-ERROR finding, or "agentmd-guard crashed"
labels: bug, hook
---

**To get working again first**: `python3 -I agentmd_guard.py hook --uninstall` removes the hook
entries (it shows a diff and asks before writing).

**Version**: paste the output of `python3 -I agentmd_guard.py --version`, and your Claude Code
version.

**What you saw**: the line or report the hook printed. For a `FILE-ERROR` finding or a crash,
include the exception type it names.

**The file it names**: which file (path with your home folder replaced by `~`), and the finding
objects from `python3 -I agentmd_guard.py scan --json <file>`. Do not attach the file itself, and
check the paste for anything private: reasons are masked, but look anyway.

**What you expected**: one sentence.

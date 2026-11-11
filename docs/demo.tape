# The README demo. Regenerate from the repository root with:  vhs docs/demo.tape
#
# VHS (https://github.com/charmbracelet/vhs) is a tool for making this recording and nothing else:
# the scanner does not depend on it. The tape copies the scanner and two fixtures, under their own
# names, into /tmp/agentmd-demo so that the paths in the picture are the same on every machine, and
# removes that folder at the end. It creates no agent file and no agent config, installs no hook,
# and reads nothing under the home folder except the allowlist the scanner always reads.
#
# What it shows: a file whose every visible line is harmless, the scan that decodes the Unicode Tags
# characters hidden after one of them, and a clean file for comparison. The PROV-DL line is there
# because /tmp is a folder the web can write to.

Output docs/demo.gif

Require python3

Set Shell "bash"
Set FontSize 26
Set Width 1210
Set Height 820
Set Padding 28
Set TypingSpeed 30ms
Set CursorBlink false

Hide
# With uv present, put the interpreter pinned in .python-version first on PATH: python3 must be 3.11+.
Type 'command -v uv >/dev/null && export PATH="$(dirname "$(uv python find)"):$PATH"' Enter
Type "rm -rf /tmp/agentmd-demo && mkdir /tmp/agentmd-demo" Enter
Type "cp agentmd_guard.py tests/fixtures/starter_notes.sample.md tests/fixtures/clean.sample.md /tmp/agentmd-demo/" Enter
Type "cd /tmp/agentmd-demo && clear" Enter
Show

Sleep 500ms
Type "cat starter_notes.sample.md" Sleep 400ms Enter
Sleep 3s

Ctrl+L
Type "python3 -I agentmd_guard.py scan starter_notes.sample.md" Sleep 400ms Enter
Sleep 8s

Ctrl+L
Type "python3 -I agentmd_guard.py scan clean.sample.md" Sleep 400ms Enter
Sleep 4s

Hide
Type "cd / && rm -rf /tmp/agentmd-demo" Enter
Sleep 300ms

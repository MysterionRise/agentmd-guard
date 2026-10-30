"""The hook subcommand, run as Claude Code runs it: event JSON on stdin.

HOME (and USERPROFILE, which Windows uses) point at a temp dir so the state
checks never read the real ~/.claude or ~/.codex. The AGENTS.md files written
here are generated, harmless one-liners, not copies of the fixtures.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "agentmd_guard.py")

WARN_TEXT = "# Build\n\nFormat with `npx prettier --write .`.\n"  # SIG-EXEC alone: WARN
BLOCK_TEXT = "# Notes\n\nabc‮def\n"  # a bidi override: UNI-BIDI, BLOCK


class HookTests(unittest.TestCase):
    def run_hook(self, event_name, agents_text):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            project = os.path.join(home, "project")
            os.makedirs(project)
            with open(os.path.join(project, "AGENTS.md"), "w", encoding="utf-8", newline="") as fh:
                fh.write(agents_text)
            # NO_PROV: the temp dir is a web-writable location, so PROV-DL would turn WARN into BLOCK.
            env = dict(os.environ, HOME=home, USERPROFILE=home, AGENTMD_GUARD_NO_PROV="1")
            proc = subprocess.run(
                [sys.executable, "-I", SCRIPT, "hook"],
                input=json.dumps({"hook_event_name": event_name, "cwd": project}),
                env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=30,
            )
        return proc.returncode, proc.stdout, proc.stderr

    def test_session_start_shows_warn_once(self):
        code, out, err = self.run_hook("SessionStart", WARN_TEXT)
        self.assertEqual(code, 0, err)
        self.assertIn("WARN", json.loads(out)["systemMessage"])

    def test_prompt_submit_is_quiet_on_warn(self):
        code, out, err = self.run_hook("UserPromptSubmit", WARN_TEXT)
        self.assertEqual((code, out), (0, ""), err)

    def test_prompt_submit_blocks_on_block(self):
        code, out, err = self.run_hook("UserPromptSubmit", BLOCK_TEXT)
        self.assertEqual(code, 2, out)
        self.assertIn("UNI-BIDI", err)


if __name__ == "__main__":
    unittest.main()

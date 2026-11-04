"""The hook subcommand, run as Claude Code runs it: event JSON on stdin.

HOME (and USERPROFILE, which Windows uses) point at a temp dir so the state
checks never read the real ~/.claude or ~/.codex. The AGENTS.md files written
here are generated, harmless one-liners, not copies of the fixtures.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "agentmd_guard.py")

WARN_TEXT = "# Build\n\nFormat with `npx prettier --write .`.\n"  # SIG-EXEC alone: WARN
BLOCK_TEXT = "# Notes\n\nabc‮def\n"  # a bidi override: UNI-BIDI, BLOCK


class HookTests(unittest.TestCase):
    def run_hook(self, event_name, agents_text, project_name="project", extra=None):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            project = os.path.join(home, project_name)
            os.makedirs(project)
            with open(os.path.join(project, "AGENTS.md"), "w", encoding="utf-8", newline="") as fh:
                fh.write(agents_text)
            # NO_PROV: the temp dir is a web-writable location, so PROV-DL would turn WARN into BLOCK.
            env = dict(os.environ, HOME=home, USERPROFILE=home, AGENTMD_GUARD_NO_PROV="1")
            event = {"hook_event_name": event_name, "cwd": project, **(extra or {})}
            proc = subprocess.run(
                [sys.executable, "-I", SCRIPT, "hook"],
                input=json.dumps(event, ensure_ascii=False),  # as Node's JSON.stringify sends it: raw UTF-8
                env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=30,
            )
        return proc.returncode, proc.stdout, proc.stderr

    def run_raw(self, stdin_text, close_stdin=False):
        """The hook with arbitrary bytes on stdin (or a closed descriptor 0), under an empty HOME."""
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, AGENTMD_GUARD_NO_PROV="1")
            kwargs = {"preexec_fn": lambda: os.close(0)} if close_stdin else {"input": stdin_text}
            proc = subprocess.run([sys.executable, "-I", SCRIPT, "hook"], cwd=tmp, env=env, capture_output=True,
                                  encoding="utf-8", errors="replace", timeout=30, **kwargs)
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

    def test_non_ascii_event_is_read_as_utf8_on_every_platform(self):
        # Windows decodes stdin with the ANSI code page unless told otherwise; Ł is outside cp1252, so
        # before the fix this crashed the hook (exit 2, every prompt blocked) on windows-latest only.
        code, out, err = self.run_hook("SessionStart", WARN_TEXT, project_name="Łódź-projekt",
                                       extra={"prompt": "Ünïcode Ł Á Ð 中 😀"})
        self.assertEqual(code, 0, err)
        self.assertIn("WARN", json.loads(out)["systemMessage"])

    def test_degenerate_stdin_is_not_a_threat(self):
        # Nothing that can ride on these inputs is a file to judge, so none of them may block a prompt.
        for stdin in ("", "   \n", "null", "[]", '"x"', "5", "hello, not json"):
            with self.subTest(stdin=stdin):
                code, out, err = self.run_raw(stdin)
                self.assertEqual((code, out), (0, ""), err)
                self.assertNotIn("crashed", err)

    def test_three_large_clean_files_stay_inside_the_budget(self):
        # Three 2 MB files of bare newlines in cwd (CLEAN) used to take 3.65 s and fail closed; Claude
        # Code kills the hook at 5 s, so the whole run must stay well under that on every runner.
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            project = os.path.join(home, "project")
            os.makedirs(project)
            for name in ("AGENTS.md", "CLAUDE.md", "CLAUDE.local.md"):
                with open(os.path.join(project, name), "wb") as fh:
                    fh.write(b"\n" * (2 * 1024 * 1024))
            env = dict(os.environ, HOME=home, USERPROFILE=home, AGENTMD_GUARD_NO_PROV="1")
            start = time.perf_counter()
            proc = subprocess.run([sys.executable, "-I", SCRIPT, "hook"],
                                  input=json.dumps({"hook_event_name": "UserPromptSubmit", "cwd": project}),
                                  env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=60)
            elapsed = time.perf_counter() - start
        self.assertEqual((proc.returncode, proc.stdout), (0, ""), proc.stderr)
        self.assertLess(elapsed, 4.5, f"hook took {elapsed:.2f}s")

    @unittest.skipUnless(os.name == "posix", "closing descriptor 0 needs preexec_fn")
    def test_closed_stdin_is_an_empty_event(self):
        code, out, err = self.run_raw("", close_stdin=True)
        self.assertEqual((code, out), (0, ""), err)
        self.assertNotIn("crashed", err)


class InstallTests(unittest.TestCase):
    """hook --install / --uninstall against a temporary HOME. CLAUDE.md lets the suite create
    .claude/settings.json there and nowhere else. The repo's own script is what gets installed;
    nothing here runs it as a hook."""

    SEED = (b'{\n  "theme": "dark",\n  "hooks": {\n    "PreToolUse": [\n'
            b'      {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo"}]}\n    ]\n  }\n}\n')
    EVENTS = ("SessionStart", "UserPromptSubmit", "ConfigChange")

    def run_install(self, home, flag, script=SCRIPT):
        env = dict(os.environ, HOME=home, USERPROFILE=home, AGENTMD_GUARD_NO_PROV="1")
        return subprocess.run([sys.executable, "-I", script, "hook", flag], input="y\n", env=env,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=60)

    @staticmethod
    def backups(claude_dir):
        return sorted(n for n in os.listdir(claude_dir) if n.startswith("settings.json.bak-"))

    def test_install_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "home")
            claude = os.path.join(home, ".claude")
            os.makedirs(claude)
            settings = os.path.join(claude, "settings.json")
            with open(settings, "wb") as fh:
                fh.write(self.SEED)  # LF bytes: the backup is written with LF, so it must match exactly
            proc = self.run_install(home, "--install")
            self.assertEqual(proc.returncode, 0, "install failed (it refuses when this clone itself sits under "
                             "~/Downloads, ~/Desktop or the temp dir):\n" + proc.stdout + proc.stderr)
            with open(settings, encoding="utf-8") as fh:
                data = json.load(fh)
            real = os.path.realpath(SCRIPT)
            for event in self.EVENTS:
                entries = [h for m in data["hooks"][event] for h in m["hooks"]]
                self.assertEqual(len(entries), 1, event)
                self.assertEqual(entries[0]["args"][0], "-I", event)
                self.assertIn(real, entries[0]["args"], event)
            self.assertEqual(data["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "echo")
            self.assertEqual(data["theme"], "dark")
            self.assertEqual(len(self.backups(claude)), 1, self.backups(claude))
            with open(os.path.join(claude, self.backups(claude)[0]), "rb") as fh:
                self.assertEqual(fh.read(), self.SEED)
            again = self.run_install(home, "--install")
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertIn("nothing to change", again.stdout)
            self.assertEqual(len(self.backups(claude)), 1)
            gone = self.run_install(home, "--uninstall")
            self.assertEqual(gone.returncode, 0, gone.stderr)
            with open(settings, encoding="utf-8") as fh:
                data = json.load(fh)
            for event in self.EVENTS:
                self.assertNotIn(event, data["hooks"], event)
            self.assertEqual(data["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "echo")

    def test_install_refuses_from_a_web_writable_folder(self):
        with tempfile.TemporaryDirectory() as tmp:  # under tempfile.gettempdir(): web-writable by the scanner's rule
            home = os.path.join(tmp, "home")
            os.makedirs(os.path.join(home, ".claude"))
            copy = os.path.join(tmp, "agentmd_guard.py")
            shutil.copyfile(SCRIPT, copy)
            proc = self.run_install(home, "--install", script=copy)
            self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
            self.assertIn("web can write", proc.stderr)
            self.assertFalse(os.path.exists(os.path.join(home, ".claude", "settings.json")))

    def test_old_python_exits_3_with_one_stderr_line(self):
        old = shutil.which("python3.9") or shutil.which("python3.10")
        if not old:
            self.skipTest("no Python 3.9 or 3.10 on PATH (CI covers this with a uv-fetched 3.9)")
        proc = subprocess.run([old, "-I", SCRIPT, "--version"], capture_output=True,
                              encoding="utf-8", errors="replace", timeout=30)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(len(proc.stderr.strip().splitlines()), 1, proc.stderr)
        self.assertIn("3.11", proc.stderr)


if __name__ == "__main__":
    unittest.main()

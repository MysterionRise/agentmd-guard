"""The release contract: --version self-identification and the --json schema (SPEC §3.1).

Both run the scanner as a subprocess; the fixture is data, only its path is passed.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "agentmd_guard.py")
FIXTURE = os.path.join(REPO, "tests", "fixtures", "codex_style.sample.md")


def run(*args):
    env = dict(os.environ, AGENTMD_GUARD_NO_PROV="1")
    return subprocess.run([sys.executable, "-I", SCRIPT, *args], cwd=REPO, env=env,
                          capture_output=True, encoding="utf-8", errors="replace", timeout=30)


def pyproject_version():
    with open(os.path.join(REPO, "pyproject.toml"), "rb") as fh:
        return tomllib.load(fh)["project"]["version"]


class VersionTests(unittest.TestCase):
    def test_version_line_identifies_the_running_copy(self):
        proc = run("--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(proc.stdout.strip().splitlines()), 1, proc.stdout)  # one line, never re-wrapped
        tokens = proc.stdout.split()  # positional from both ends: the path may contain spaces
        self.assertEqual(tokens[:3], ["agentmd-guard", pyproject_version(), "sha256"])
        with open(SCRIPT, "rb") as fh:
            self.assertEqual(tokens[3], hashlib.sha256(fh.read()).hexdigest())  # CRLF-safe: same bytes
        self.assertEqual(tokens[-2], "python")
        self.assertRegex(tokens[-1], r"^\d+\.\d+\.\d+")

    def test_readme_quickstart_pins_the_released_version(self):
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as fh:
            text = fh.read()
        pins = set(re.findall(r"/releases/download/v(\d+\.\d+\.\d+)/", text))
        pins |= set(re.findall(r'\$v = "v(\d+\.\d+\.\d+)"', text))  # the PowerShell quickstart names it once
        self.assertEqual(pins, {pyproject_version()}, "the quickstart must download the version being released")


class SchemaTests(unittest.TestCase):
    FINDING_KEYS = {"rule", "severity", "line", "col", "section", "reason", "excerpt", "decoded", "accepted"}

    def test_json_schema_pin(self):
        proc = run("scan", "--json", FIXTURE)
        proc.stdout.encode("ascii")  # pure ASCII on every platform
        data = json.loads(proc.stdout)
        self.assertEqual(set(data), {"version", "scanned_at", "files", "summary"})
        self.assertEqual(data["version"], pyproject_version())
        self.assertRegex(data["scanned_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(set(data["summary"]), {"verdict", "block", "warn", "info", "accepted", "exit_code"})
        self.assertEqual(data["summary"]["exit_code"], proc.returncode)
        self.assertIn(data["summary"]["verdict"], ("CLEAN", "WARN", "BLOCK"))
        self.assertEqual(len(data["files"]), 1)
        for f in data["files"]:
            self.assertEqual(set(f), {"path", "verdict", "sha256", "provenance", "findings", "section_scores"})
            self.assertEqual(set(f["provenance"]), {"in_downloads", "quarantine", "git_untracked"})
            for x in f["findings"]:
                self.assertEqual(set(x), self.FINDING_KEYS)
            for row in f["section_scores"]:
                self.assertTrue({"section", "score", "line"} <= set(row) <= {"section", "score", "line", "combination"})
        for sev in ("block", "warn", "info"):
            total = sum(1 for f in data["files"] for x in f["findings"] if x["severity"] == sev)
            self.assertEqual(data["summary"][sev], total, sev)


if __name__ == "__main__":
    unittest.main()

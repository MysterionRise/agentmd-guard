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
        checks = re.findall(r"gh release verify-asset v(\d+\.\d+\.\d+) ", text)  # the attestation command names it too
        self.assertTrue(checks, "the README shows how to check a download against the release's attestation")
        self.assertEqual(pins | set(checks), {pyproject_version()}, "the quickstart must download the version being released")

    def test_readme_names_one_digest_and_at_a_release_it_is_this_scanner(self):
        """The README tells people to compare the download with a SHA-256 written there: the shell quickstart, the
        PowerShell one and the CI snippet. It is one digest everywhere. When nothing is unreleased, as in the commit
        a release is cut from, it is the digest of the scanner in this tree, so CI checks the pin on every platform
        before `make release` will run. A change to the scanner therefore needs its line under [Unreleased]."""
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as fh:
            digests = re.findall(r"\b[0-9a-f]{64}\b", fh.read())
        self.assertGreaterEqual(len(digests), 3, "shell quickstart, PowerShell quickstart, CI snippet")
        self.assertEqual(len(set(digests)), 1, digests)
        with open(os.path.join(REPO, "CHANGELOG.md"), encoding="utf-8") as fh:
            unreleased = re.search(r"^## \[Unreleased\]\n(.*?)^## \[", fh.read(), re.S | re.M)
        self.assertIsNotNone(unreleased, "CHANGELOG.md keeps an [Unreleased] section above the releases")
        if not unreleased.group(1).strip():
            with open(SCRIPT, "rb") as fh:
                self.assertEqual(digests[0], hashlib.sha256(fh.read()).hexdigest(),
                                 "the README must name the digest of the scanner being released")

    def test_released_files_are_the_same_bytes_on_every_checkout(self):
        """.gitattributes keeps the two release assets LF on Windows too: there a clone's --version digest, and
        the digest test above, would otherwise never match the release."""
        for rel in ("agentmd_guard.py", os.path.join("hooks", "claude-settings.hooks.json")):
            with open(os.path.join(REPO, rel), "rb") as fh:
                self.assertNotIn(b"\r", fh.read(), rel)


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

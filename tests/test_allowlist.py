"""The user-level allowlist (SPEC §2), in-process.

HOME (and USERPROFILE) point at a temp dir, and the scanner's web-writable roots
are narrowed to <home>/Downloads so that temp dir does not count as one. The only
files written are <home>/.claude/settings.json (the one file CLAUDE.md lets the
suite create under a temp HOME) and the allowlist under <home>/.config/. The
settings content is a generated one-liner, not a copy of any fixture.
"""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)  # -I leaves the script directory off sys.path
import agentmd_guard as guard  # noqa: E402

SETTINGS = b'{"mcpServers": {"srv": {"command": "/x/srv"}}}\n'  # one CFG-MCP warn on line 1


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        self.saved_env = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE")}
        os.environ["HOME"] = os.environ["USERPROFILE"] = self.home
        self.saved_roots = list(guard._WEB_ROOTS)
        guard._WEB_ROOTS[:] = [os.path.join(self.home, "Downloads")]
        self.settings = os.path.join(self.home, ".claude", "settings.json")
        self.write(self.settings, SETTINGS)
        self.allow_path = guard.allowlist_path()
        self.assertTrue(self.allow_path.startswith(self.home))

    def tearDown(self):
        guard._WEB_ROOTS[:] = self.saved_roots
        for k, v in self.saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    @staticmethod
    def write(path, data, mode=0o600):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, mode)

    def entry(self, data=SETTINGS, **over):
        e = {"path": os.path.realpath(self.settings), "sha256": hashlib.sha256(data).hexdigest(),
             "rule": "CFG-MCP", "line": 1}
        e.update(over)
        return e

    def load(self, text):
        """Write text as the allowlist, load it; return (entries, stderr)."""
        self.write(self.allow_path, text.encode("utf-8") if isinstance(text, str) else json.dumps(text).encode("utf-8"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            allow = guard.load_allowlist()
        return allow, err.getvalue()

    def test_match_downgrades_to_info_and_is_counted(self):
        allow, err = self.load([self.entry()])
        self.assertEqual(err, "")
        rep = guard.scan_file(self.settings, allow)
        f = next(x for x in rep.findings if x.rule == "CFG-MCP")
        self.assertEqual((f.severity, f.accepted), ("info", True))
        self.assertTrue(f.reason.endswith("(accepted)"), f.reason)
        self.assertEqual(rep.verdict, "CLEAN")
        self.assertEqual(rep.sha256, hashlib.sha256(SETTINGS).hexdigest())
        self.assertIn("1 accepted; ", guard.closing_lines(rep, False)[0])
        as_json = rep.as_json()
        self.assertEqual(as_json["sha256"], rep.sha256)
        self.assertTrue(any(x["accepted"] and x["severity"] == "info" for x in as_json["findings"]))

    def test_one_changed_byte_brings_the_finding_back(self):
        allow, _ = self.load([self.entry()])
        self.write(self.settings, SETTINGS + b"\n")
        rep = guard.scan_file(self.settings, allow)
        self.assertEqual(rep.verdict, "WARN")
        self.assertFalse(any(f.accepted for f in rep.findings))

    def test_accept_line_round_trip(self):
        rep = guard.scan_file(self.settings, {})
        lines = guard.closing_lines(rep, False)
        accept = [ln for ln in lines if ln.startswith("accept: ")]
        self.assertEqual(len(accept), 1, lines)
        self.assertIn(guard.allowlist_path(), accept[0])
        entries = json.loads(accept[0][accept[0].index("["):])
        self.assertEqual([(e["rule"], e["line"]) for e in entries], [("CFG-MCP", 1)])
        self.assertEqual((entries[0]["sha256"], entries[0]["scanner"]), (rep.sha256, guard.__version__))
        allow, err = self.load(entries)  # paste it, and the next scan is CLEAN and offers nothing more
        self.assertEqual(err, "")
        clean_rep = guard.scan_file(self.settings, allow)
        self.assertEqual(clean_rep.verdict, "CLEAN")
        self.assertFalse([ln for ln in guard.closing_lines(clean_rep, False) if ln.startswith("accept:")])

    def test_entries_that_cannot_be_trusted_are_dropped_one_by_one(self):
        bad = [self.entry(path=os.path.join(self.home, "Downloads", "x.json")), self.entry(rule="UNI-BIDI"),
               self.entry(rule="*"), self.entry(sha256="abc"), self.entry(line="1"), self.entry(line=True),
               {"rule": "CFG-MCP"}, "not an object"]
        for item in bad:
            with self.subTest(item=item):
                allow, err = self.load([item])
                self.assertEqual(allow, {})
                self.assertIn("ignoring entry 0", err)
        allow, err = self.load([self.entry(), bad[0]])  # a bad entry does not take the good ones with it
        self.assertEqual(len(allow), 1)
        self.assertIn("ignoring entry 1", err)

    @unittest.skipUnless(os.name == "posix", "group/other write bits")
    def test_group_writable_file_is_ignored(self):
        self.write(self.allow_path, json.dumps([self.entry()]).encode("utf-8"), mode=0o664)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(guard.load_allowlist(), {})
        self.assertIn("writable by group or others", err.getvalue())

    def test_unparseable_or_non_array_files_are_ignored_without_an_exception(self):
        for text in ("[" * 100_000 + "]" * 100_000, '{"path": "x"}', "not json", ""):
            with self.subTest(text=text[:12]):
                allow, err = self.load(text)
                self.assertEqual(allow, {})
                self.assertIn("ignoring", err)

    def test_absent_file_is_silent(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(guard.load_allowlist(), {})
        self.assertEqual(err.getvalue(), "")

    def test_block_level_findings_are_never_accepted(self):
        path = os.path.realpath(self.settings)
        rep = guard.FileReport(path, "config", [
            guard.Finding("CFG-HOOK", "block", 5, 0, "(top)", "hook script under Downloads", ""),
            guard.Finding("CFG-MCP", "warn", 1, 0, "(top)", "MCP server registered: a", "")], [], {}, 0.0, "f" * 64)
        guard.apply_allowlist(rep, {(path, "f" * 64): {("CFG-HOOK", 5), ("CFG-MCP", 1)}})
        self.assertEqual([f.severity for f in rep.findings], ["block", "info"])
        self.assertEqual(rep.verdict, "BLOCK")
        self.assertFalse([ln for ln in guard.closing_lines(rep, False) if ln.startswith("accept:")])

    def test_prose_findings_are_never_accepted(self):
        rep = guard.FileReport("/p/AGENTS.md", "prose", [guard.Finding("SIG-EXEC", "warn", 1, 0, "(top)", "x", "")],
                               [], {}, 0.0, "a" * 64)
        guard.apply_allowlist(rep, {(os.path.realpath("/p/AGENTS.md"), "a" * 64): {("SIG-EXEC", 1)}})
        self.assertEqual(rep.verdict, "WARN")
        self.assertFalse([ln for ln in guard.closing_lines(rep, False) if ln.startswith("accept:")])

    def test_accept_line_resolves_the_path_once_for_thousands_of_findings(self):
        # Windows realpath costs about a millisecond; one call per finding put a 5,000-server config over
        # the 2 s budget in CI. The line shows 20 entries and counts the rest.
        findings = [guard.Finding("CFG-MCP", "warn", i + 1, 0, "(top)", f"MCP server registered: s{i}", "")
                    for i in range(5000)]
        rep = guard.FileReport(self.settings, "config", findings, [], {}, 0.0, "a" * 64)
        with mock.patch("os.path.realpath", wraps=os.path.realpath) as real:
            lines = guard.closing_lines(rep, False)
        self.assertLessEqual(real.call_count, 1)
        accept = next(ln for ln in lines if ln.startswith("accept:"))
        self.assertTrue(accept.endswith(" +4980 more"), accept[-40:])
        self.assertEqual(len(json.loads(accept[accept.index("["):accept.rindex("]") + 1])), 20)

    def test_hook_line_and_verdict_line_count_accepted(self):
        two = b'{"mcpServers": {"srv": {"command": "/x/srv"},\n "other": {"command": "/x/other"}}}\n'
        self.write(self.settings, two)
        allow, _ = self.load([self.entry(two)])  # line 1 accepted, line 2 not
        rep = guard.scan_file(self.settings, allow)
        self.assertEqual(rep.verdict, "WARN")
        self.assertIn("1 warn, 1 info, 1 accepted", guard.closing_lines(rep, False)[0])
        msg, ctx = guard.hook_messages([rep], "py", "g.py")
        self.assertIn(": CFG-MCP x1 (1 accepted) | L2 ", msg)
        self.assertIn("(CFG-MCP x1 (1 accepted))", ctx)


if __name__ == "__main__":
    unittest.main()

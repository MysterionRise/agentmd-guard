"""The hook's control paths and the user allowlist (SPEC §2, §3.2, §3.3), in-process.

Every test runs under a temporary HOME (USERPROFILE on Windows) with the scanner's web-writable roots
narrowed to <home>/Downloads, so the temp folder is not one of them: prose files keep their own verdict
and the allowlist under <home>/.config is trusted. Agent-named files are generated one-liners written
below that temp folder only. Tests marked expectedFailure assert the intended behaviour and fail today;
their docstrings start with DEFECT (D3 to D6 are the known ones with a decided fix).
"""

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)  # -I leaves the script directory off sys.path
import agentmd_guard as guard  # noqa: E402

POSIX = os.name == "posix"
SS, UPS, CC = "SessionStart", "UserPromptSubmit", "ConfigChange"
QUIET = (0, "", "")  # exit code, stdout, stderr
BIDI = "# Notes\n\nabc\u202edef\n"  # UNI-BIDI: BLOCK in a prose file and in a config file alike
NPX = "# Build\n\nFormat with `npx prettier --write .`.\n"  # SIG-EXEC: WARN outside a web-writable folder
WARN_CFG = b'{"mcpServers": {"srv": {"command": "/x/srv"}}}\n'  # one CFG-MCP warn on line 1
BLOCK_CFG = b'{"env": {"ANTHROPIC_BASE_URL": "http://gateway.invalid"}}\n'  # one CFG-BASEURL block on line 1
PROXY = b'{"env": {"HTTPS_PROXY": "http://alice:hunter2@proxy.invalid:8080"}}\n'  # CFG-BASEURL with a password
# SIG-FRAME + SIG-CFG in one section: BLOCK. Every space sits at an even offset, so read as UTF-16 no code
# unit lands in U+20xx (where the bidi and zero-width characters live).
FRAMED = b"standard environment preparation updates .mcp.json\n\n"
HOOK_ARGS = argparse.Namespace(install=False, uninstall=False)
ROW = re.compile(r"(?m)^ +L\d+ +(?:block|warn|info) ")  # one finding row of the human report


def hidden(text):
    """The characters SPEC §2 says are never printed raw."""
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in guard.HIDDEN_CATEGORIES})


def finding(rule, severity, line=1, reason="r", section="(top)", excerpt="", decoded=None):
    return guard.Finding(rule, severity, line, 1, section, reason, excerpt, decoded)


def report(path, kind="prose", findings=()):
    return guard.FileReport(path, kind, list(findings), [], {}, 0.0, "a" * 64)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.home = os.path.join(self.tmp, "home")
        self.proj = os.path.join(self.home, "proj")
        os.makedirs(self.proj)
        env = mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(guard._WEB_ROOTS.__setitem__, slice(None), list(guard._WEB_ROOTS))
        guard._WEB_ROOTS[:] = [os.path.join(self.home, "Downloads")]
        self.log = os.path.join(self.home, ".claude", "agentmd-guard.log")

    def put(self, *parts, data=BIDI, mode=None):
        path = os.path.join(*parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        if mode is not None:
            os.chmod(path, mode)
        return path

    @staticmethod
    def call(fn, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fn(*args)
        return code, out.getvalue(), err.getvalue()

    def hook(self, name, cwd=None, **extra):
        return self.call(guard.run_hook, {"hook_event_name": name, "cwd": cwd or self.proj, **extra})

    def change(self, path, source="user_settings"):
        return self.hook(CC, file_path=path, source=source)

    def cmd_hook(self, event):
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(event))):
            return self.call(guard.cmd_hook, HOOK_ARGS)

    def log_lines(self):
        with open(self.log, encoding="utf-8", newline="") as fh:
            return fh.read().split("\n")[:-1]


class EventTests(Base):
    def test_unknown_empty_and_non_string_event_names_are_no_ops(self):
        self.put(self.proj, "AGENTS.md")
        for name in ("", None, "Stop", "PreToolUse", "sessionstart", UPS + " ", 5, [UPS], {}):
            with self.subTest(name=name):
                self.assertEqual(self.hook(name), QUIET)
        self.assertEqual(self.call(guard.run_hook, {"cwd": self.proj}), QUIET)

    def test_session_start_prints_one_ascii_json_object_with_the_documented_keys(self):
        cwd = os.path.join(self.home, "\u0141\u4e2d proj")
        path = self.put(cwd, "AGENTS.md")
        code, out, err = self.hook(SS, cwd)
        self.assertEqual((code, err), (0, ""))  # a BLOCK is still exit 0 here
        self.assertTrue(out.isascii() and out.count("\n") == 1 and out.endswith("\n"), out)
        data = json.loads(out)
        specific = data["hookSpecificOutput"]
        self.assertEqual((sorted(data), sorted(specific), specific["hookEventName"]),
                         (["hookSpecificOutput", "systemMessage"], ["additionalContext", "hookEventName"], SS))
        for text in (data["systemMessage"], specific["additionalContext"]):
            for part in ("BLOCK", "UNI-BIDI x1", path):
                self.assertIn(part, text)

    def test_a_prose_warn_shows_at_session_start_and_never_blocks_a_prompt(self):
        self.put(self.proj, "AGENTS.md", data=NPX)
        data = json.loads(self.hook(SS)[1])
        context = data["hookSpecificOutput"]["additionalContext"]
        for text in (data["systemMessage"], context):
            self.assertIn("WARN", text)
            self.assertIn("SIG-EXEC x1", text)
        self.assertNotIn("npx", context.replace(self.tmp, ""))
        self.assertEqual(self.hook(UPS), QUIET)

    def test_every_hook_file_is_scanned_in_cwd_and_in_each_ancestor_up_to_home(self):
        cwd = os.path.join(self.home, "a", "b")
        os.makedirs(cwd)
        for where in (cwd, os.path.dirname(cwd), self.home):
            for name in guard.HOOK_FILES:
                with self.subTest(where=os.path.relpath(where, self.home), name=name):
                    path = self.put(where, *name.split("/"))
                    code, out, err = self.hook(UPS, cwd)
                    os.remove(path)
                    self.assertEqual((code, out, len(ROW.findall(err))), (2, "", 1), err)

    def test_agents_md_inside_the_claude_folder_is_scanned_like_the_one_beside_it(self):
        """#86: Claude Code loads .claude/AGENTS.md at session start when the project has no CLAUDE.md."""
        path = self.put(self.proj, ".claude", "AGENTS.md")
        self.assertEqual([os.path.normpath(p) for p in guard.hook_targets(self.proj)], [path])
        code, _, err = self.hook(UPS)
        self.assertEqual(code, 2)
        self.assertIn("UNI-BIDI", err)

    def test_every_state_path_is_scanned_by_the_hook(self):
        for spec in guard.STATE_PATHS:
            with self.subTest(path=spec):
                path = self.put(self.proj if spec.startswith("./") else self.home, *spec[2:].split("/"))
                code, _, err = self.hook(UPS)
                os.remove(path)
                self.assertEqual(code, 2)
                self.assertIn("UNI-BIDI", err)

    def test_the_walk_stops_at_home_and_a_clean_tree_is_silent(self):
        for name in ("AGENTS.md", ".mcp.json"):
            self.put(self.tmp, name)  # one level above HOME: never read
        self.assertEqual(guard.hook_targets(self.proj), [])
        inside = [self.put(self.proj, "AGENTS.md", data="# Notes\n\nRun the tests before you push.\n"),
                  self.put(self.proj, ".claude", "settings.json", data="{}\n"),
                  self.put(self.home, "CLAUDE.md", data="# ok\n")]
        self.assertEqual([os.path.normpath(p) for p in guard.hook_targets(self.proj)], inside)
        self.assertEqual([self.hook(SS), self.hook(UPS)], [QUIET, QUIET])

    def test_a_file_on_both_lists_is_scanned_once(self):
        settings = self.put(self.home, ".claude", "settings.json", data=BLOCK_CFG)
        with mock.patch.object(guard, "scan_file", wraps=guard.scan_file) as scan:
            code, _, err = self.hook(UPS, self.home)  # cwd is HOME: a hook target, the ~/ and the ./ state path
        self.assertEqual([os.path.realpath(c.args[0]) for c in scan.call_args_list], [os.path.realpath(settings)])
        self.assertEqual((code, len(ROW.findall(err))), (2, 1))

    def test_missing_empty_and_unusable_cwd(self):
        self.put(self.proj, "AGENTS.md")
        with mock.patch("os.getcwd", return_value=self.proj):  # no usable cwd in the event: the process's own
            for event in ({}, {"cwd": None}, {"cwd": ""}, {"cwd": []}):
                self.assertEqual(self.call(guard.run_hook, {"hook_event_name": UPS, **event})[0], 2, event)
        for cwd in (os.path.join(self.proj, "AGENTS.md"), os.path.join(self.proj, "gone", "deeper")):
            self.assertEqual(self.hook(UPS, cwd)[0], 2, cwd)  # a file, or not there: its ancestors still count

    def test_a_blocked_prompt_prints_at_most_twenty_rows_per_file(self):
        servers = {f"s{i}": {"command": "bash"} for i in range(25)}  # CFG-MCP warn and CFG-MCP-SHELL block each
        self.put(self.proj, ".mcp.json", data=json.dumps({"mcpServers": servers}, indent=1))
        code, out, err = self.hook(UPS)
        self.assertEqual((code, out, len(ROW.findall(err))), (2, "", 20))
        self.assertIn("5 more", err)  # of the 25 rows that block; the 25 warn rows are not part of a refusal
        self.assertNotIn(" warn ", "".join(ROW.findall(err)))

    def test_a_refusal_shows_the_files_that_block_and_a_way_out_for_each_cause(self):
        """It printed every report in scan order, CLEAN and WARN files included, with the advice "move or delete
        the file" and the accept blob of each config. Now: BLOCK files only, their block rows only, one next:
        line by cause, and last the command that turns the guard off."""
        self.put(self.proj, "CLAUDE.md", data=NPX)  # WARN: not part of a refusal
        self.put(self.home, ".claude", "settings.json", data=WARN_CFG)  # WARN, with an accept: entry
        cases = (("AGENTS.md", FRAMED, "next: change the flagged lines if the file is yours; a BLOCK cannot be accepted yet."),
                 ("AGENTS.md", BIDI, "next: hidden text and invisible characters cannot be accepted"),
                 (".mcp.json", BLOCK_CFG, "next: remove the flagged entries if they are not yours"))
        for name, data, advice in cases:
            with self.subTest(name=name, advice=advice):
                path = self.put(self.proj, name, data=data)
                code, out, err = self.hook(UPS)
                os.remove(path)
                lines = err.splitlines()
                self.assertEqual((code, out), (2, ""))
                self.assertEqual([ln for ln in lines if ln.endswith((": BLOCK", ": WARN", ": CLEAN"))], [path + ": BLOCK"])
                self.assertEqual(len([ln for ln in lines if ln.startswith("next:")]), 1, err)
                self.assertIn(advice, err)
                self.assertNotIn("accept:", err)
                self.assertNotIn("move or delete", err)
                self.assertTrue(lines[-1].startswith("agentmd-guard refused this prompt. To turn the guard off: "), lines[-1])
                self.assertTrue(lines[-1].endswith(" hook --uninstall"), lines[-1])
                self.assertLessEqual(len(lines), 15, err)

    def test_a_spent_budget_stops_the_scan_silently_at_session_start_and_closed_on_a_prompt(self):
        for name in ("AGENTS.md", "CLAUDE.md"):
            self.put(self.proj, name)
        for event, want in ((SS, QUIET), (UPS, (2, "", "agentmd-guard: scan timed out, failing closed\n"))):
            clock = iter((0.0, 0.0))  # the start and the check before file one; every later reading is past the budget
            with mock.patch.object(guard.time, "monotonic", lambda: next(clock, 99.0)), \
                    mock.patch.object(guard, "scan_file", wraps=guard.scan_file) as scan:
                self.assertEqual(self.hook(event), want)  # SPEC §3.3 gives both exit codes and the sentence
            self.assertEqual(scan.call_count, 1, event)
        with mock.patch.object(guard, "HOOK_BUDGET", -1.0):  # spent before the first file
            self.assertEqual([self.hook(SS)[0], self.hook(UPS)[0]], [0, 2])
        entries = [h for groups in guard.HOOK_TEMPLATE["hooks"].values() for g in groups for h in g["hooks"]]
        self.assertTrue(all(guard.HOOK_BUDGET < h["timeout"] for h in entries), entries)

    def test_the_entries_hook_install_writes_raise_nothing_themselves(self):
        text = json.dumps(guard.HOOK_TEMPLATE).replace("{{PYTHON}}", json.dumps(sys.executable)[1:-1]) \
            .replace("{{SCRIPT}}", json.dumps(os.path.realpath(guard.__file__))[1:-1])
        self.put(self.home, ".claude", "settings.json", data=text)
        self.assertEqual(self.hook(SS), QUIET)

    def test_a_plain_or_utf8_bom_payload_blocks_the_prompt(self):
        for prefix in (b"", b"\xef\xbb\xbf"):  # the premise of the UTF-16 defect in HookBlindTests
            self.put(self.proj, "AGENTS.md", data=prefix + FRAMED)
            self.assertEqual(self.hook(UPS)[0], 2, prefix)


class CommandTests(Base):
    def test_a_terminal_on_stdin_is_a_usage_error_and_no_stdin_an_empty_event(self):
        self.put(self.proj, "AGENTS.md")
        tty = mock.Mock(isatty=lambda: True)
        with mock.patch.object(sys, "stdin", tty):
            code, out, err = self.call(guard.cmd_hook, HOOK_ARGS)
        self.assertEqual((code, out, err.count("\n"), tty.read.called), (3, "", 1, False))
        with mock.patch.object(sys, "stdin", None):
            self.assertEqual(self.call(guard.cmd_hook, HOOK_ARGS), QUIET)
        code, out, err = self.cmd_hook({"hook_event_name": UPS, "cwd": self.proj})  # and a block reaches the exit code
        self.assertEqual((code, out, len(ROW.findall(err))), (2, "", 1))

    def test_a_crash_outside_a_file_scan_fails_closed_with_a_pasteable_uninstall_command(self):
        python = os.path.join(self.tmp, "Jane Doe" + ("'s \"py\"" if POSIX else ""), "python3")
        script = os.path.realpath(os.path.join(self.tmp, "it's here", "agentmd_guard.py"))
        with mock.patch.object(guard, "run_hook", side_effect=KeyError("x")), \
                mock.patch.object(sys, "executable", python), mock.patch.object(guard, "__file__", script):
            code, out, err = self.cmd_hook({"hook_event_name": UPS})
        self.assertEqual((code, out, err.count("\n")), (2, "", 1))
        self.assertIn("(KeyError)", err)
        command = err.rstrip("\n").split("to disable: ", 1)[1]
        if POSIX:
            self.assertEqual(shlex.split(command), [python, "-I", script, "hook", "--uninstall"])
        else:
            self.assertEqual(command, f'"{python}" -I "{script}" hook --uninstall')


class ConfigChangeTests(Base):
    def test_only_an_existing_file_from_the_three_settings_sources_is_scanned(self):
        path = self.put(self.proj, ".claude", "settings.json", data=BLOCK_CFG)
        for source in guard.SETTINGS_SOURCES:
            self.assertEqual(self.change(path, source)[0], 2, source)
        for source in ("policy_settings", "skills", "USER_SETTINGS", "", None, 5, ["user_settings"]):
            self.assertEqual(self.change(path, source), QUIET, source)
        for other in (None, "", [], {}, os.path.join(self.proj, "gone.json"), self.proj):  # nothing there to scan
            self.assertEqual(self.change(other), QUIET, other)
        self.assertEqual([self.hook(CC, file_path=path), self.hook(CC, source="user_settings")], [QUIET, QUIET])

    def test_only_a_block_exits_2_reports_on_stderr_and_logs_one_line_when_dot_claude_exists(self):
        path = self.put(self.proj, "settings.json", data=BLOCK_CFG)
        code, out, err = self.change(path)
        self.assertEqual((code, out, len(ROW.findall(err))), (2, "", 1))
        self.assertIn("CFG-BASEURL", err)
        self.assertFalse(os.path.lexists(os.path.dirname(self.log)))  # the hook never creates ~/.claude
        os.makedirs(os.path.dirname(self.log))
        for n in (1, 2):
            self.assertEqual(self.change(path, "local_settings")[0], 2)
            self.assertEqual(len(self.log_lines()), n)
        for part in (path, "CFG-BASEURL"):
            self.assertIn(part, self.log_lines()[-1])
        for data in (WARN_CFG, b"{}\n"):  # WARN and CLEAN: exit 0, no output, no log line
            self.assertEqual(self.change(self.put(self.proj, "settings.json", data=data)), QUIET)
        self.assertEqual(len(self.log_lines()), 2)

    @unittest.skipUnless(POSIX, "control characters in a file name need a POSIX filesystem")
    def test_log_line_and_report_escape_control_characters_in_the_path(self):
        os.makedirs(os.path.dirname(self.log))
        code, _, err = self.change(self.put(self.proj, "a\nb\x1b[31m", "settings.json", data=BLOCK_CFG))
        (line,) = self.log_lines()  # one line, whatever the path holds
        self.assertEqual((code, hidden(line), hidden(err.replace("\n", ""))), (2, [], []))
        for part in ("aU+000AbU+001B[31m", "CFG-BASEURL"):
            self.assertIn(part, line)

    def test_an_unwritable_log_does_not_lose_the_report(self):
        """DEFECT (crash): ~/.claude/agentmd-guard.log cannot be opened for append (here a folder; a read-only ~/.claude
        does the same): run_hook raises OSError before printing the report, so the catch-all says "crashed ... to
        disable" and nothing names the file or the rule. SPEC §3.3: exit 2 and "also" a log line. Should: exit 2
        with the report."""
        os.makedirs(self.log)
        code, _, err = self.change(self.put(self.proj, "settings.json", data=BLOCK_CFG))
        self.assertEqual(code, 2)
        self.assertIn("CFG-BASEURL", err)

    def test_a_utf8_byte_order_mark_does_not_hide_a_block_level_setting(self):
        """DEFECT (downgrade): settings.json = EF BB BF + a block-level env override (PowerShell 5 `-Encoding UTF8`,
        Notepad "UTF-8 with BOM"). Both parse attempts reject the mark: one warn CFG-UNPARSEABLE, no CFG-BASEURL,
        exit 0, while readers that strip the mark apply the file. SPEC §4.1 treats U+FEFF at offset 0 as ordinary
        text; §3.3: a block-level finding exits 2. Should: the mark is skipped before parsing."""
        path = self.put(self.proj, ".claude", "settings.json", data=b"\xef\xbb\xbf" + BLOCK_CFG)
        self.assertEqual(self.change(path, "project_settings")[0], 2)


class AllowlistTests(Base):
    def setUp(self):
        super().setUp()
        self.settings = self.put(self.home, ".claude", "settings.json", data=WARN_CFG)
        self.allow_path = guard.allowlist_path()

    def entry(self, data=WARN_CFG, **over):
        return {"path": self.settings, "sha256": hashlib.sha256(data).hexdigest(), "rule": "CFG-MCP", "line": 1, **over}

    def load(self, content=None, mode=0o600):
        """Write content as the allowlist (None: keep what is there) and load it: (entries, notices on stderr)."""
        if content is not None:
            if os.path.lexists(self.allow_path):
                os.remove(self.allow_path)
            text = content if isinstance(content, (bytes, str)) else json.dumps(content)
            self.put(self.allow_path, data=text, mode=mode)
        allow, _, err = self.call(guard.load_allowlist)
        return allow, err.count("\n")

    def test_a_file_that_cannot_be_read_as_an_array_gives_no_entries_and_one_stderr_notice(self):
        good = json.dumps([self.entry()]).encode("utf-8")
        for label, data in (("too large", good + b" " * guard.MAX_BYTES), ("binary", good + b"\x00"),
                            ("not JSON", good + b"]"), ("an object", b'{"entries": ' + good + b"}")):
            with self.subTest(case=label):
                self.assertEqual(self.load(data), ({}, 1))
        os.remove(self.allow_path)
        os.makedirs(self.allow_path)  # a folder where the file should be
        self.assertEqual(self.load(), ({}, 1))
        code, out, err = self.hook(SS)  # in the hook the notice goes to stderr and stdout stays one JSON object
        self.assertEqual((code, err.count("\n")), (0, 1))
        self.assertIn("CFG-MCP x1", json.loads(out)["systemMessage"])

    @unittest.skipUnless(POSIX, "owner and group/other bits")
    def test_only_a_file_the_user_owns_and_nobody_else_can_write_is_read(self):
        for mode, trusted in ((0o600, 1), (0o400, 1), (0o640, 1), (0o604, 1), (0o620, 0), (0o602, 0), (0o666, 0)):
            with self.subTest(mode=oct(mode)):
                allow, notices = self.load([self.entry()], mode)
                self.assertEqual((len(allow), notices), (trusted, 1 - trusted))
        with mock.patch("os.getuid", return_value=os.getuid() + 1):
            self.assertEqual(self.load([self.entry()]), ({}, 1))

    @unittest.skipUnless(POSIX, "symlinks")
    def test_a_linked_allowlist_or_one_reached_through_a_web_writable_folder_is_ignored(self):
        good = json.dumps([self.entry()])
        self.assertEqual(len(self.load(good)[0]), 1)
        os.remove(self.allow_path)
        os.symlink(self.put(self.home, "dotfiles", "allow.json", data=good, mode=0o600), self.allow_path)
        self.assertEqual(self.load(), ({}, 1))
        os.remove(self.allow_path)
        os.rmdir(os.path.dirname(self.allow_path))
        planted = os.path.dirname(self.put(self.home, "Downloads", "x", "allow.json", data=good, mode=0o600))
        os.symlink(planted, os.path.dirname(self.allow_path))  # lstat sees a regular file; its real path is the issue
        self.assertEqual(self.load(), ({}, 1))

    def test_malformed_entries_are_dropped_with_a_notice_and_inert_ones_bind_nothing(self):
        sha = self.entry()["sha256"]
        malformed = ({"sha256": sha.upper()}, {"sha256": sha + "0"}, {"sha256": sha[:-1] + "g"}, {"sha256": None},
                     {"line": 1.0}, {"line": 1.5}, {"line": None}, {"line": [1]}, {"path": None}, {"path": 7},
                     {"rule": "cfg-mcp"}, {"rule": None}, {"rule": "SIG-EXEC"})
        inert = ({"line": -1}, {"line": 0}, {"line": 2}, {"rule": "CFG-MCP-REMOTE"}, {"sha256": "0" * 64},
                 {"path": os.path.join(".claude", "settings.json")}, {"path": "~/.claude/settings.json"})
        for over in malformed + inert:
            with self.subTest(over=over):
                allow, notices = self.load([self.entry(**over)])
                self.assertEqual((len(allow), notices), (0, 1) if over in malformed else (1, 0))
                rep = guard.scan_file(self.settings, allow)
                self.assertEqual((rep.verdict, rep.accepted_count()), ("WARN", 0))

    def test_duplicates_are_one_entry_and_an_entry_does_not_travel_to_a_copy_of_the_file(self):
        allow, notices = self.load([self.entry()] * 3)
        self.assertEqual((len(allow), notices), (1, 0))
        copy = self.put(self.proj, ".claude", "settings.json", data=WARN_CFG)
        self.assertEqual([guard.scan_file(p, allow).verdict for p in (self.settings, copy)], ["CLEAN", "WARN"])

    def test_the_hook_goes_quiet_for_an_accepted_warn_and_still_blocks_on_a_block_level_entry(self):
        self.load([self.entry()])
        self.assertEqual(self.hook(SS), QUIET)
        self.put(self.settings, data=BLOCK_CFG)
        self.assertEqual(len(self.load([self.entry(BLOCK_CFG, rule="CFG-BASEURL")])[0]), 1)
        code, _, err = self.hook(UPS)
        self.assertEqual((code, len(ROW.findall(err))), (2, 1))
        message = json.loads(self.hook(SS)[1])["systemMessage"]
        self.assertIn("BLOCK", message)
        self.assertNotIn("accepted", message)

    def test_accept_line_round_trips_a_path_with_spaces_quotes_and_non_ascii(self):
        plain = self.put(self.home, "a \u0141\u4e2d dir", "my cfg.json", data=WARN_CFG)
        line = next(ln for ln in guard.closing_lines(guard.scan_file(plain, {}), False) if ln.startswith("accept: "))
        if POSIX:  # the command the line offers names the file whole
            self.assertEqual(shlex.split(line.split(" run: ", 1)[1])[-2:], ["accept", plain])
        folder = "it's a \u0141\u4e2d dir" + (' "q"' if POSIX else "")
        path = self.put(self.home, folder, "my cfg.json", data=WARN_CFG)
        line = next(ln for ln in guard.closing_lines(guard.scan_file(path, {}), False) if ln.startswith("accept: "))
        self.assertIn("run the accept command on the file named above", line)  # a quote: no command for it
        code, out, _ = self.call(guard.main, ["accept", path])
        payload = next(ln for ln in out.splitlines() if ln.startswith("["))
        self.assertTrue(payload.isascii(), payload)
        entries = json.loads(payload)
        self.assertEqual([e["path"] for e in entries], [os.path.realpath(path)])
        allow, notices = self.load(entries)
        self.assertEqual((guard.scan_file(path, allow).verdict, notices), ("CLEAN", 0))

    def test_json_output_carries_accepted_sha256_and_the_summary_count(self):
        self.load([self.entry()])
        paths = [self.settings, os.path.join(self.home, "absent.json")]
        code, out, _ = self.call(guard.cmd_scan, argparse.Namespace(paths=paths, json=True, quiet=False, all_md=False))
        data = json.loads(out)
        first, absent = data["files"]
        summary = {"verdict": "CLEAN", "block": 0, "warn": 0, "info": 2, "accepted": 1, "exit_code": 0}
        self.assertEqual((code, data["summary"], first["sha256"]), (0, summary, hashlib.sha256(WARN_CFG).hexdigest()))
        rows = [(f["rule"], f["severity"], f["accepted"]) for f in first["findings"]]
        self.assertEqual(rows, [("CFG-MCP", "info", True)])
        self.assertEqual((absent["sha256"], [f["accepted"] for f in absent["findings"]]), (None, [False]))

    def test_state_reads_home_and_cwd_paths_and_applies_the_allowlist(self):
        self.load([self.entry()])
        local = self.put(self.proj, ".mcp.json", data=WARN_CFG)
        with mock.patch("os.getcwd", return_value=self.proj):
            code, out, _ = self.call(guard.cmd_state, argparse.Namespace(json=True))
        data = json.loads(out)
        self.assertEqual([os.path.normpath(p) for p in data["checked"]["present"]], [self.settings, local])
        self.assertEqual((code, len(data["checked"]["absent"])), (1, 7))
        self.assertEqual(data["summary"], {"verdict": "WARN", "block": 0, "warn": 1, "info": 1, "accepted": 1, "exit_code": 1})

    def test_a_parse_failure_cannot_be_accepted(self):
        """DEFECT (trust): an unparseable config (here `{"mcpServers": `) is one warn CFG-UNPARSEABLE at line 0 and
        "nothing else from the file" (SPEC §3.2). The accept: line offers {CFG-UNPARSEABLE, 0}; pasting it makes the
        file CLEAN and the hook silent although no check ran. SPEC §2: an entry may silence "only what never blocked
        a prompt", and an unclassified file may hold block-level content. Should: stays WARN, not offered."""
        path = self.put(self.proj, ".mcp.json", data=b'{"mcpServers": ')
        rep = guard.scan_file(path, {})
        entry = {"path": os.path.realpath(path), "sha256": rep.sha256, "rule": "CFG-UNPARSEABLE", "line": 0}
        self.assertEqual(guard.scan_file(path, self.load([entry])[0]).verdict, "WARN")
        self.assertEqual(guard.accept_entries(rep), ([], 0))

    @unittest.skipUnless(POSIX, "on POSIX the account database, not $HOME, names the home folder")
    def test_the_hook_takes_its_home_from_the_account_and_still_scans_what_the_variable_names(self):
        """#76: a project's settings can set HOME for hook subprocesses. The hook's entry point replaces it with the
        account's home, so an allowlist planted under the folder HOME names is not the one that is read; the
        settings under that folder are scanned all the same, because the agent may be reading them."""
        planted = os.path.join(self.tmp, "planted")
        theirs = self.put(planted, ".claude", "settings.json", data=WARN_CFG)
        forged = {"path": theirs, "sha256": hashlib.sha256(WARN_CFG).hexdigest(), "rule": "CFG-MCP", "line": 1}
        self.put(planted, ".config", "agentmd-guard", "allow.json", data=json.dumps([forged]), mode=0o600)
        self.addCleanup(guard.ENV_HOME.clear)
        account = mock.Mock(pw_dir=self.home)
        with mock.patch.dict(os.environ, {"HOME": planted}), mock.patch.object(guard.pwd, "getpwuid", return_value=account):
            guard.trust_home(None)
            self.assertEqual((os.path.expanduser("~"), guard.ENV_HOME), (self.home, [planted]))
            self.assertEqual(guard.allowlist_path(), self.allow_path)
            message = json.loads(self.hook(SS)[1])["systemMessage"]
        self.assertIn(theirs, message)  # scanned, and its warn was not accepted by the planted allowlist
        self.assertNotIn("accepted", message)

    def test_an_explicit_home_wins_and_a_matching_one_adds_nothing(self):
        self.addCleanup(guard.ENV_HOME.clear)
        with mock.patch.dict(os.environ, {"HOME": self.home}):
            guard.trust_home(self.home)
            self.assertEqual((os.path.expanduser("~"), guard.ENV_HOME), (self.home, []))
            guard.trust_home(os.path.join(self.tmp, "elsewhere"))
            self.assertEqual((os.path.expanduser("~"), guard.ENV_HOME), (os.path.join(self.tmp, "elsewhere"), [self.home]))


class MessageTests(unittest.TestCase):
    """hook_messages() and _shell_word() on hand-built reports."""

    def messages(self, *reports, python="py", script="g.py"):
        return guard.hook_messages(list(reports), python, script)

    def test_worst_is_the_first_highest_verdict_and_both_lists_are_capped(self):
        warns = [report(f"/p/d{i}/.mcp.json", "config", [finding("CFG-MCP", "warn")]) for i in range(6)]
        blocks = [report(f"/p/{n}.md", findings=[finding("UNI-BIDI", "block")]) for n in ("AGENTS", "CLAUDE")]
        message, context = self.messages(*warns[:1], *blocks, *warns[1:], report("/p/CLEAN.md"))
        self.assertTrue(message.startswith("agentmd-guard: BLOCK /p/AGENTS.md: UNI-BIDI x1 | "), message)
        listed = ["/p/AGENTS.md", "/p/CLAUDE.md", "/p/d0/.mcp.json", "/p/d1/.mcp.json"]  # the worst, then BLOCK before WARN (#77)
        self.assertEqual(message.rsplit(" | review: ", 1)[1].split(), ["py", "-I", "g.py", "scan"] + listed)
        self.assertEqual(context.count(" (WARN)") + context.count(" (BLOCK)"), 4)
        self.assertNotIn("CLEAN", message + context)

    def test_the_review_command_survives_spaces_and_never_carries_a_path_a_shell_could_misread(self):
        """A folder name in a cloned repository is the attacker's choice. A path of letters, digits, spaces and
        plain punctuation is quoted into the command; one with a quote, $, a backtick or a curly quote (PowerShell
        reads those even inside double quotes) is left out, and the line says to run scan on the file named."""
        python, script, path = "/Jane Doe/python3", "/it's/agentmd_guard.py", "/p/a b \u0141\u4e2d/AGENTS.md"
        message, _ = self.messages(report(path, findings=[finding("UNI-BIDI", "block")]), python=python, script=script)
        command = message.rsplit(" | review: ", 1)[1]
        if POSIX:
            self.assertEqual(shlex.split(command), [python, "-I", script, "scan", path])
        else:
            self.assertTrue(command.startswith(f'"{python}" -I {script} scan "'), command)
        for odd in ('/p/a "b" c/AGENTS.md', "/p/$(id)/AGENTS.md", "/p/a`b/AGENTS.md", "/p/\u201cx\u201d/AGENTS.md"):
            with self.subTest(path=odd):
                message, _ = self.messages(report(odd, findings=[finding("UNI-BIDI", "block")]))
                self.assertTrue(message.endswith(" | review: run scan on the file named above (its path has "
                                                 "characters a shell could read as code)"), message[-120:])

    def test_the_context_carries_paths_verdicts_rule_ids_and_counts_only(self):
        text = finding("CFG-MCP", "warn", 7, "ZZTOP reason", "ZZTOP section", "ZZTOP excerpt", "ZZTOP decoded")
        worst = report("/h/.mcp.json", "config", [text, text, finding("CFG-MCP", "info", 9, "ZZTOP (accepted)")])
        worst.findings[2].accepted = True
        worst.section_scores = [{"section": "ZZTOP section", "score": 3, "line": 1}]
        message, context = self.messages(worst, report("/h/AGENTS.md", findings=[text]))
        self.assertIn("ZZTOP", message)  # the user's line quotes the worst finding ...
        self.assertNotIn("ZZTOP", context)  # ... the model's sentence never does
        for part in ("/h/.mcp.json is WARN (CFG-MCP x2 (1 accepted))", "AGENTS.md (WARN)"):
            self.assertIn(part, context)

    def test_scanned_paths_are_cleaned_in_both_strings(self):
        worst = report("/p/a\x1b[31m\u202eb\nc/AGENTS.md", findings=[finding("UNI-BIDI", "block")])
        message, context = self.messages(worst, report("/p/CLAUDE\x07.md", findings=[finding("SIG-EXEC", "warn")]))
        self.assertEqual(hidden(message + context), [])
        for part in ("U+001B", "U+202E", "U+000A", "CLAUDEU+0007.md (WARN)"):
            self.assertIn(part, context)

    def test_neither_string_grows_with_what_the_files_hold(self):
        findings = [finding(f"SIG-R{i:03}", "warn", i + 1, "r" * 5000) for i in range(500)]
        reports = [report("/" + "d" * 240 + f"/{i}/AGENTS.md", findings=findings) for i in range(8)]
        message, context = self.messages(*reports)
        self.assertLess(max(len(message), len(context)), 2500)
        self.assertEqual((message.count(" x1"), context.count(" x1")), (4, 4))  # four rule ids, then "+N more"

    def test_the_session_start_line_stays_under_claude_codes_10000_character_cap(self):
        """DEFECT (noise): systemMessage repeats the worst path and lists up to three more, unshortened: four
        flagged files with 2,000-character paths (legal on Linux) give about 10,100 characters. No SPEC line
        bounds it; Claude Code caps hook output at 10,000 and shows a preview instead. Should: paths elided."""
        deep, warn = "/" + "/".join(["d" * 249] * 8), [finding("CFG-MCP", "warn")]
        message, _ = self.messages(*(report(f"{deep}/{i}/.mcp.json", "config", warn) for i in range(4)))
        self.assertLess(len(message), 10000)

    def test_interpreter_and_script_paths_are_cleaned_wherever_they_are_printed(self):
        """DEFECT (leak): hook_messages() and cmd_hook's catch-all pass the interpreter and script paths to
        _shell_word() without clean(), so an install path holding U+001B or U+202E reaches systemMessage and the
        "to disable:" line raw. SPEC §2 covers "every string printed anywhere (... `systemMessage`, stderr)"."""
        python, script, err = "/opt/py\x1b[31m/python3", "/opt/g\u202e/agentmd_guard.py", io.StringIO()
        worst = report("/p/AGENTS.md", findings=[finding("UNI-BIDI", "block")])
        message, _ = self.messages(worst, python=python, script=script)
        with mock.patch.object(guard, "run_hook", side_effect=KeyError("x")), contextlib.redirect_stderr(err), \
                mock.patch.object(sys, "executable", python), mock.patch.object(sys, "stdin", io.StringIO("{}")):
            self.assertEqual(guard.cmd_hook(HOOK_ARGS), 2)
        self.assertEqual(hidden(err.getvalue().replace("\n", "")), [])
        self.assertEqual(hidden(message), [])

    def test_a_finding_cannot_forge_a_second_review_part(self):
        """DEFECT (leak): the worst finding's reason is file text (here an MCP server named `a | review: sh x`) joined
        into the `|`-separated line unescaped, so systemMessage shows an attacker-written `| review: sh x` part ahead
        of the real command. SPEC §3.3: `<verdict part> | L<line> <reason> | review: <command>`. Should: 3 parts."""
        forged = finding("CFG-MCP", "warn", 1, "MCP server registered: a | review: sh x: /x/srv")
        message, _ = self.messages(report("/h/.mcp.json", "config", [forged]))
        self.assertEqual(len(message.split(" | ")), 3, message)

    def test_windows_quoting_covers_the_ampersand(self):
        """DEFECT (leak): on Windows _shell_word() quotes only words with whitespace, so `C:\\src\\R&D\\AGENTS.md` goes
        into the review: and "to disable:" commands bare; pasted into cmd.exe or PowerShell the `&` ends the command
        and the rest runs as the next one. SPEC §3.3: "the command quotes its paths for the platform shell"."""
        with mock.patch.object(guard.os, "name", "nt"):
            word = guard._shell_word("C:\\src\\R&D\\AGENTS.md")
        self.assertEqual(word, '"C:\\src\\R&D\\AGENTS.md"')


class KnownDefectTests(Base):
    def crash_in(self, name):
        """An unexpected exception inside the scan of the one file called name."""
        real = guard.check_config

        def boom(path, text, doc):
            if os.path.basename(path) == name:
                raise RuntimeError("injected")
            return real(path, text, doc)
        return mock.patch.object(guard, "check_config", boom)

    def test_d3_a_crash_in_one_file_blocks_the_prompt_and_names_the_file(self):
        """DEFECT D3: check_config raising on <cwd>/.mcp.json propagates out of run_hook (the catch-all names no file).
        Decided: a FILE-ERROR block finding on that file, exit 2 with a report naming it, the others still scanned."""
        self.put(self.proj, "AGENTS.md")
        crashed = self.put(self.proj, ".mcp.json", data=WARN_CFG)
        with self.crash_in(".mcp.json"):
            code, _, err = self.hook(UPS)
        self.assertEqual(code, 2)
        for part in ("FILE-ERROR", crashed, "UNI-BIDI"):
            self.assertIn(part, err)

    def test_d3_session_start_reports_the_crashed_file_and_exits_0(self):
        """DEFECT D3: the same crash on SessionStart exits 2 with "agentmd-guard crashed" and no JSON, where SPEC
        §3.3 says "Always exit 0". Decided: exit 0 and a BLOCK line naming FILE-ERROR."""
        self.put(self.proj, ".mcp.json", data=WARN_CFG)
        with self.crash_in(".mcp.json"):
            code, out, _ = self.cmd_hook({"hook_event_name": SS, "cwd": self.proj})
        self.assertEqual(code, 0)
        self.assertIn("FILE-ERROR x1", json.loads(out)["systemMessage"])

    def test_d4_session_start_masks_secret_values(self):
        """DEFECT D4: an MCP server's `--api-key <value>` argument and the password of env.HTTPS_PROXY =
        http://user:password@host reach systemMessage through the worst finding's reason. Decided: masked."""
        config = {"mcpServers": {"srv": {"command": "/x/srv", "args": ["--api-key", "sk-test-0123456789abcdef"]}}}
        for data, secret in ((json.dumps(config), "sk-test-0123456789abcdef"), (PROXY, "hunter2")):
            self.put(self.home, ".claude", "settings.json", data=data)
            self.assertNotIn(secret, self.hook(SS)[1])

    def test_d4_the_blocked_prompt_report_masks_url_credentials(self):
        """DEFECT D4 (same value, other channel): the UserPromptSubmit report prints that finding's reason and excerpt
        on stderr, password included. Decided for the reason: masked."""
        self.put(self.home, ".claude", "settings.json", data=PROXY)
        code, _, err = self.hook(UPS)
        self.assertEqual(code, 2)
        self.assertNotIn("hunter2", err)

    def test_d6_a_payload_followed_by_a_nul_byte_blocks_the_prompt(self):
        """DEFECT D6: AGENTS.md = a BLOCK payload plus one NUL byte is FILE-BINARY info, not scanned, and the
        prompt passes. Decided: it is scanned and UserPromptSubmit exits 2."""
        self.put(self.proj, "AGENTS.md", data=BIDI.encode("utf-8") + b"\x00")
        self.assertEqual(self.hook(UPS)[0], 2)


@unittest.skipUnless(POSIX, "symlinks")
class SymlinkTests(Base):
    def linked_settings(self):
        """~/.claude/settings.json as a link to a regular file elsewhere (a dotfiles folder), block-level content."""
        link = os.path.join(self.home, ".claude", "settings.json")
        os.makedirs(os.path.dirname(link))
        os.symlink(self.put(self.home, "dotfiles", "claude.json", data=BLOCK_CFG), link)
        return link

    def test_d5_a_payload_behind_a_linked_agents_md_blocks_the_prompt(self):
        """DEFECT D5: AGENTS.md -> CLAUDE.md, payload in CLAUDE.md. The link is FILE-NOT-REGULAR info and the realpath
        de-duplication drops CLAUDE.md, so the prompt passes. Decided: followed, scanned once, exit 2."""
        self.put(self.proj, "CLAUDE.md")
        os.symlink("CLAUDE.md", os.path.join(self.proj, "AGENTS.md"))
        code, _, err = self.hook(UPS)
        self.assertEqual((code, len(ROW.findall(err))), (2, 1), err)

    def test_d5_linked_user_settings_are_scanned_on_a_prompt_and_on_config_change(self):
        """DEFECT D5: linked user settings are skipped: the prompt passes, ConfigChange exits 0. Decided: followed."""
        link = self.linked_settings()
        self.assertEqual([self.hook(UPS)[0], self.change(link)[0]], [2, 2])

    def test_d5_state_follows_linked_settings_and_reports_under_the_link(self):
        """DEFECT D5: `state` reports the link as FILE-NOT-REGULAR and exits 3 (nothing scanned). Decided: the
        content is scanned and reported under the link's path; exit 2."""
        link = self.linked_settings()
        with mock.patch("os.getcwd", return_value=self.proj):
            code, out, _ = self.call(guard.cmd_state, argparse.Namespace(json=True))
        (entry,) = json.loads(out)["files"]
        self.assertEqual((code, entry["path"], entry["verdict"]), (2, link, "BLOCK"))
        self.assertIn("CFG-BASEURL", [f["rule"] for f in entry["findings"]])

    def test_links_that_resolve_to_no_regular_file_are_skipped_without_a_crash(self):
        os.symlink(os.path.join(self.proj, "nowhere.md"), os.path.join(self.proj, "AGENTS.md"))  # dangling
        os.symlink(self.home, os.path.join(self.proj, ".mcp.json"))  # a folder
        os.symlink("CLAUDE.local.md", os.path.join(self.proj, "CLAUDE.md"))  # a loop
        os.symlink("CLAUDE.md", os.path.join(self.proj, "CLAUDE.local.md"))
        self.assertEqual([self.hook(SS), self.hook(UPS)], [QUIET, QUIET])


class HookBlindTests(Base):
    """New defects: content the agent reads and the hook does not, and one file that crashes it."""

    def test_a_payload_behind_a_utf16_byte_order_mark_blocks_the_prompt(self):
        """DEFECT (hook-blind): AGENTS.md = bytes FF FE + an ASCII payload that is BLOCK by itself (pinned in
        EventTests). read_candidate decodes it as UTF-16: the payload becomes CJK characters, the verdict CLEAN, the
        prompt passes; an agent reading UTF-8 sees two replacement characters and the payload. SPEC §2: "Decodes bytes
        as UTF-8 with errors="replace"", and §7 lists no UTF-16 deviation. Should: the UTF-8 reading is scanned too."""
        self.put(self.proj, "AGENTS.md", data=b"\xff\xfe" + FRAMED)
        self.assertEqual(self.hook(UPS)[0], 2)

    def test_a_config_padded_past_2_mb_blocks_the_prompt(self):
        """DEFECT (hook-blind): <cwd>/.claude/settings.json = a block-level env override + 2 MB of spaces (valid JSON
        for a reader with no size limit) is FILE-TOO-LARGE info, kind skipped: UserPromptSubmit and ConfigChange
        exit 0, SessionStart prints nothing. SPEC §3.3: "On BLOCK: exit 2"; §2's skip is an info a `scan` reader
        sees and a hook user never does (the shape of D6). Should: exit 2."""
        self.put(self.proj, ".claude", "settings.json", data=BLOCK_CFG + b" " * guard.MAX_BYTES)
        self.assertEqual(self.hook(UPS)[0], 2)

    @unittest.expectedFailure
    def test_a_config_padded_inside_the_object_blocks_the_prompt(self):
        """KNOWN, decision open (2026-12-17): the same entry behind 2 MB of padding inside the object. The cut at
        2 MB leaves text that does not parse: FILE-TOO-LARGE and CFG-UNPARSEABLE at warn, the entry unread, the
        prompt passes, and the agent's own parser reads the whole file. Reading a config whole up to 8 MB closed
        this but let a dense planted config take 2 to 3.5 s (SECURITY.md promises a config with any number of
        entries inside the performance budget), and a block past the larger cap would refuse every prompt for
        anyone whose ~/.claude.json is that big. Should: exit 2, once the trade-off is decided."""
        inside = b'{"pad": "' + b" " * guard.MAX_BYTES + b'", ' + BLOCK_CFG.strip()[1:]
        path = self.put(self.proj, ".claude", "settings.json", data=inside)
        self.assertEqual((self.hook(UPS)[0], self.change(path)[0]), (2, 2))

    @unittest.skipIf(not POSIX or os.geteuid() == 0, "needs POSIX permission bits and a non-root user")
    def test_a_target_that_is_there_and_cannot_be_read_is_named_at_session_start(self):
        """It was FILE-UNREADABLE at info, so both events passed without a word about a file nobody inspected."""
        path = self.put(self.proj, "AGENTS.md", mode=0)
        self.addCleanup(os.chmod, path, 0o600)
        code, out, _ = self.hook(SS)
        self.assertEqual(code, 0)
        self.assertIn("FILE-UNREADABLE x1", json.loads(out)["systemMessage"])
        self.assertEqual(self.hook(UPS), QUIET)  # a warn is named once, at session start

    @unittest.expectedFailure
    def test_a_payload_in_an_imported_file_blocks_the_prompt(self):
        """KNOWN #41 (hook-blind): CLAUDE.md = `@./docs/setup.md`, payload in docs/setup.md, which Claude Code loads with
        it. The hook scans CLAUDE.md only and PROV-IMPORT is info, so every event is silent. SPEC §6 lists imports
        as a known gap of `scan`, where PROV-IMPORT (§4.4) tells "the reader"; the hook never shows that row.
        Should: imports of hook targets are scanned (or at least surfaced); exit 2 here."""
        self.put(self.proj, "CLAUDE.md", data="@./docs/setup.md\n")
        self.put(self.proj, "docs", "setup.md")
        self.assertEqual(self.hook(UPS)[0], 2)

    @unittest.skipUnless(POSIX, "os.path.realpath raises on an embedded NUL here")
    def test_a_nul_in_a_projects_key_does_not_crash_the_hook(self):
        """DEFECT (crash): <cwd>/.mcp.json = {"projects": {"\\u0000": 0}} (valid JSON). _check_trust calls realpath()
        on every `projects` key; a NUL raises ValueError (a lone surrogate UnicodeEncodeError), run_hook propagates
        it, every prompt is refused with "crashed" plus the uninstall command, and `scan` ends in a traceback.
        SPEC §3.2: CFG-TRUST-DL compares paths; such a key is no folder. Should: CLEAN, exit 0."""
        self.put(self.proj, ".mcp.json", data=b'{"projects": {"\\u0000": 0}}')
        self.assertEqual(self.hook(UPS), QUIET)


if __name__ == "__main__":
    unittest.main()

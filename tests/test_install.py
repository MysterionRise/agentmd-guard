"""hook --install / --uninstall against a temporary HOME: what reaches settings.json, the backup and
the terminal (SPEC 3.3 "hook --install" steps 1-6, SPEC 2 output hygiene, README "Claude Code hooks").

Every run is a subprocess whose HOME and USERPROFILE are a tempfile.TemporaryDirectory, or the same
function in-process with both patched and restored; the real ~/.claude is never read or written. All
settings content is generated here; no fixture is read. Plain tests pin promised behaviour;
@expectedFailure tests assert the correct behaviour for a defect ("DEFECT: <class>") or for a decided,
unbuilt change ("DECIDED:").
"""

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "agentmd_guard.py")
REAL = os.path.realpath(SCRIPT)
sys.path.insert(0, REPO)  # -I leaves the script directory off sys.path; the in-process tests import the module
import agentmd_guard as guard  # noqa: E402

EVENTS = ("SessionStart", "UserPromptSubmit", "ConfigChange")
POSIX = os.name == "posix"
OTHER = {"type": "command", "command": "/opt/other-tool/check.sh"}  # some other tool's hook entry
TOKEN = "sk-ant-api03-CANARY-0123456789"  # generated here; not a credential


def canon(obj) -> bytes:
    """The installer's own layout: two-space indent, raw UTF-8, LF, one trailing newline."""
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)  # resolved, so a path built under it is its own realpath
        self.home = os.path.join(self.tmp, "home")
        self.claude = os.path.join(self.home, ".claude")
        self.settings = os.path.join(self.claude, "settings.json")
        os.makedirs(self.claude)

    def fresh(self):
        shutil.rmtree(self.claude)
        os.makedirs(self.claude)

    def seed(self, content, mode=None) -> bytes:
        data = content if isinstance(content, bytes) else canon(content)
        with open(self.settings, "wb") as fh:
            fh.write(data)
        if mode is not None:
            os.chmod(self.settings, mode)
        return data

    def raw(self, name="settings.json") -> bytes:
        with open(os.path.join(self.claude, name), "rb") as fh:
            return fh.read()

    def data(self):
        return json.loads(self.raw().decode("utf-8"))

    def names(self):
        return sorted(os.listdir(self.claude))

    def backups(self):
        return [n for n in self.names() if n.startswith("settings.json.bak-")]

    def cli(self, *args, stdin="y\n"):
        env = dict(os.environ, HOME=self.home, USERPROFILE=self.home)
        return subprocess.run([sys.executable, "-I", SCRIPT, *args], input=stdin, env=env, cwd=self.home,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=60)

    def install(self, answer="y\n"):
        return self.cli("hook", "--install", stdin=answer)

    def uninstall(self, answer="y\n"):
        return self.cli("hook", "--uninstall", stdin=answer)

    def ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc

    def refused(self, proc, original):
        """Exit 3, the file byte-identical, nothing else in ~/.claude."""
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertEqual((self.raw(), self.names()), (original, ["settings.json"]))

    def counts(self):
        """How many hook entries naming this script each of the three events holds."""
        hooks = self.data().get("hooks", {})
        return [sum(1 for m in hooks.get(e, []) if isinstance(m, dict) for h in m.get("hooks") or []
                    if isinstance(h, dict) and REAL in h.get("args", [])) for e in EVENTS]

    def in_process(self, remove, answer="y", **module_patches):
        """hook_install() here under the temp HOME, web-writable roots narrowed as in test_allowlist.py.
        Returns (exit code, output); every patched global is restored."""
        saved_roots, out = list(guard._WEB_ROOTS), io.StringIO()
        try:
            with mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home}), \
                    mock.patch.multiple(guard, **module_patches), \
                    mock.patch("builtins.input", return_value=answer), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self.assertEqual(os.path.expanduser("~"), self.home)
                guard._WEB_ROOTS[:] = [os.path.join(self.home, "Downloads")]
                return guard.hook_install(remove), out.getvalue()
        finally:
            guard._WEB_ROOTS[:] = saved_roots


class ConfirmationTests(Base):
    def test_anything_but_y_writes_nothing_and_makes_no_backup(self):
        self.ok(self.install("n\n"))
        self.assertEqual(self.names(), [])  # no settings file yet: declining creates none
        original = self.seed({"theme": "dark"})
        for answer in ("n\n", "N\n", "\n", "", "no\n", "yes\n"):  # "" is end of input; SPEC: write only on y
            with self.subTest(install=answer):
                self.ok(self.install(answer))
                self.assertEqual((self.raw(), self.names()), (original, ["settings.json"]))
        self.ok(self.install())
        installed, names = self.raw(), self.names()
        for answer in ("n\n", ""):
            with self.subTest(uninstall=answer):
                self.ok(self.uninstall(answer))
                self.assertEqual((self.raw(), self.names()), (installed, names))

    def test_y_in_either_case_with_or_without_a_newline_applies(self):
        for answer in ("y\n", "Y\n", " y \n", "y"):
            with self.subTest(answer=answer):
                self.fresh()
                self.seed({"theme": "dark"})
                self.ok(self.install(answer))
                self.assertEqual(self.counts(), [1, 1, 1])


class StartingStateTests(Base):
    def test_missing_file_is_created_private_with_only_the_hook_entries(self):
        self.ok(self.install())
        self.assertEqual(self.names(), ["settings.json"])  # nothing to back up, no temporary file left
        data, raw = self.data(), self.raw()
        self.assertEqual((list(data), list(data["hooks"]), self.counts()), (["hooks"], list(EVENTS), [1, 1, 1]))
        self.assertTrue(raw.endswith(b"}\n") and b"\r" not in raw)
        if POSIX:
            self.assertEqual(stat.S_IMODE(os.lstat(self.settings).st_mode), 0o600)

    def test_missing_claude_directory_is_never_created(self):
        os.rmdir(self.claude)
        self.assertEqual(self.install().returncode, 3)
        self.ok(self.uninstall())
        self.assertEqual(os.listdir(self.home), [])

    def test_unparseable_or_unexpected_files_are_refused_untouched_and_never_quoted(self):
        cases = {"truncated": b'{"env": {"ANTHROPIC_AUTH_TOKEN": "%s"}',
                 "line comment": b'{\n  // mine\n  "x": "%s"\n}\n',
                 "block comment": b'{"x": /* mine */ "%s"}\n',
                 "trailing comma": b'{"x": "%s",}\n',
                 "single quotes": b"{'x': '%s'}\n",
                 "byte-order mark": b'\xef\xbb\xbf{"x": "%s"}\n',
                 "raw escape character": b'{"x": "\x1b[31m%s"}\n',
                 "nul byte": b'{"x": "\x00%s"}\n',
                 "two documents": b'{}\n{"x": "%s"}\n',
                 "over the 2 MB read cap": b'{"x": "%s", "pad": "' + b"x" * (3 * 1024 * 1024) + b'"}\n',
                 "not an object": b'["%s"]\n', "a bare string": b'"%s"\n', "hooks is a string": b'{"hooks": "%s"}\n',
                 "hooks is a list": b'{"hooks": ["%s"]}\n', "hooks is null": b'{"x": "%s", "hooks": null}\n'}
        for name, template in cases.items():
            for run in (self.install, self.uninstall):
                with self.subTest(case=name, run=run.__name__):
                    original = self.seed(template % TOKEN.encode("ascii"))
                    proc = run()
                    self.refused(proc, original)
                    self.assertNotIn(TOKEN, proc.stdout + proc.stderr)  # SPEC 2: line and column only
                    self.assertNotIn("\x1b", proc.stdout + proc.stderr)

    def test_event_whose_value_is_not_a_list_is_refused_without_a_traceback(self):
        """DEFECT: crash. Input {"hooks": {"SessionStart": {"matcher": "startup"}}}, install. Now: AttributeError
        traceback ('dict' object has no attribute 'extend'), exit 1. Should: abort with exit 3 like any other
        unexpected layout (SPEC 3.3 step 2: abort and write nothing)."""
        original = self.seed(b'{"hooks": {"SessionStart": {"matcher": "startup"}}}\n')
        self.refused(self.install(), original)

    def test_matcher_whose_hooks_is_null_does_not_crash_install(self):
        """DEFECT: crash. Input {"hooks": {"SessionStart": [{"matcher": "startup", "hooks": null}]}}, install.
        Now: TypeError traceback ('NoneType' object is not iterable), exit 1. Should: install beside it or abort
        with exit 3, the entry kept either way (SPEC 3.3 step 3: never remove or reorder existing entries)."""
        self.seed(b'{"hooks": {"SessionStart": [{"matcher": "startup", "hooks": null}]}}\n')
        proc = self.install()
        self.assertIn(proc.returncode, (0, 3), proc.stderr)
        self.assertEqual(self.data()["hooks"]["SessionStart"][0], {"matcher": "startup", "hooks": None})

    def test_uninstall_keeps_an_event_value_that_is_not_a_list(self):
        """DEFECT: data-loss. Input {"hooks": {"PreToolUse": {"matcher": "Bash"}}}, uninstall, y. Now: the
        user's PreToolUse value, then "hooks", is deleted and the file rewritten as {}. Should: nothing to change,
        or abort (SPEC 3.3 step 5: removes only entries whose args or command contain this script's realpath)."""
        original = self.seed(b'{"hooks": {"PreToolUse": {"matcher": "Bash"}}}\n')
        self.uninstall()
        self.assertEqual(self.raw(), original)

    def test_uninstall_with_nothing_installed_keeps_empty_hook_groups(self):
        """DEFECT: data-loss. Input {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": []}]}}, none of it
        ours, uninstall, y. Now: the group, the event and "hooks" are removed, the file is rewritten as {} and a
        backup is made. Should: nothing to change (SPEC 3.3 step 5: removes only entries naming this script)."""
        original = self.seed({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": []}]}})
        self.uninstall()
        self.assertEqual((self.raw(), self.backups()), (original, []))


class PreservationTests(Base):
    RICH = {"zeta": "first on purpose", "model": "opus",
            "numbers": [0, -2, 3.5, 1e-07, 12345678901234567890, True, False, None],
            "text": "caf\u00e9 \u4e2d\u6587 \U0001f600 tab\there \"quoted\" back\\slash </script>",
            "hooks": {"SessionStart": [{"matcher": "startup", "hooks": [OTHER]}],
                      "PreToolUse": [{"matcher": "Bash", "hooks": [OTHER]}],
                      "ConfigChange": ["not an object", 5, None, {"matcher": "x"}],  # odd entries are the user's too
                      "UserPromptSubmit": [{"hooks": [OTHER]}]},
            "nested": {"b": {"z": 1, "a": [{}, [], ""]}, "a": {"permissions": {"allow": ["Bash(ls:*)"], "deny": []}}}}

    def test_other_keys_and_other_tools_hooks_survive_and_the_round_trip_is_byte_identical(self):
        original = self.seed(self.RICH)
        self.ok(self.install())
        data, installed = self.data(), self.raw()
        self.assertEqual((list(data), list(data["hooks"])), (list(self.RICH), list(self.RICH["hooks"])))
        for key in self.RICH:
            if key != "hooks":
                self.assertEqual(json.dumps(data[key]), json.dumps(self.RICH[key]), key)  # dumps: key order too
        self.assertEqual(data["hooks"]["PreToolUse"], self.RICH["hooks"]["PreToolUse"])
        for event in EVENTS:  # appended after what is there, never before it or in its place
            self.assertEqual(data["hooks"][event][:-1], self.RICH["hooks"][event], event)
        self.assertEqual(self.counts(), [1, 1, 1])
        self.assertIn("caf\u00e9 \u4e2d\u6587 \U0001f600".encode("utf-8"), installed)  # raw UTF-8, not \u escapes
        self.ok(self.uninstall())
        self.assertEqual(self.raw(), original)
        self.assertEqual(sorted(self.raw(n) for n in self.backups()), sorted([original, installed]))

    def test_hand_formatted_file_round_trips_as_parsed_json(self):
        original = self.seed(b'{\r\n    "theme": "caf\\u00e9",\r\n\t"list": [1,2,\r\n 3], "last": {"b": 1, "a": 2}}')
        self.ok(self.install())
        self.assertEqual(self.counts(), [1, 1, 1])
        self.ok(self.uninstall())
        self.assertEqual(json.dumps(self.data()), json.dumps(json.loads(original)))

    def test_uninstall_removes_a_hand_merged_entry_alone_and_lists_another_copy(self):
        mine = {"type": "command", "command": f"python3 -I '{REAL}' hook"}  # shell form, merged in by hand
        foreign = {"type": "command", "command": "/opt/elsewhere/agentmd_guard.py", "args": ["hook", "\x1b[2J"]}
        group = {"matcher": "startup", "hooks": [OTHER, mine]}
        doc = {"hooks": {"SessionStart": [group], "Stop": [{"hooks": [foreign]}]}}
        self.seed(doc)
        self.ok(self.install())  # SessionStart already names this script: nothing is added there
        self.assertEqual((self.data()["hooks"]["SessionStart"], self.counts()), ([group], [0, 1, 1]))
        proc = self.ok(self.uninstall())  # SPEC 3.3 step 5: only entries naming this script go; others are listed
        group["hooks"] = [OTHER]
        self.assertEqual(self.data(), doc)
        self.assertIn("/opt/elsewhere/agentmd_guard.py", proc.stdout)
        self.assertNotIn("\x1b", proc.stdout + proc.stderr)

    def test_escaped_bidi_character_is_not_rewritten_raw_into_a_blocking_file(self):
        """DEFECT: lockout. Input {"note": "a\\u202eb"} (the six-character escape; the file scans CLEAN), install,
        y. Now: the whole file is re-serialised with ensure_ascii=False, a raw U+202E lands in settings.json, the
        scanner calls it UNI-BIDI BLOCK and the hook just installed refuses every prompt. Should: the user's text
        is not altered beyond the three entries (SPEC 3.3 step 3: merge means append); the hook still exits 0."""
        self.seed(b'{\n  "note": "a\\u202eb"\n}\n')
        event = json.dumps({"hook_event_name": "UserPromptSubmit", "cwd": self.home})
        before = self.cli("hook", "--home", self.home, stdin=event).returncode  # the hook ignores $HOME (#76)
        self.ok(self.install())
        self.assertEqual((before, self.cli("hook", "--home", self.home, stdin=event).returncode), (0, 0))


class IdempotenceTests(Base):
    def test_three_installs_leave_one_entry_per_event_and_one_backup(self):
        original, first = self.seed({"theme": "dark"}), None
        for attempt in range(3):
            self.ok(self.install())
            first = first or self.raw()
            self.assertEqual((self.raw(), self.counts()), (first, [1, 1, 1]), attempt)
            self.assertEqual(len(self.names()), 2, self.names())  # the file and one backup; no temporary file
        self.assertEqual(self.raw(self.backups()[0]), original)

    def test_uninstall_with_nothing_installed_and_uninstall_twice_change_nothing(self):
        self.ok(self.uninstall())
        self.assertEqual(self.names(), [])  # no settings file: none is created
        original = self.seed({"theme": "dark", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [OTHER]}]}})
        self.ok(self.uninstall())
        self.assertEqual((self.raw(), self.names()), (original, ["settings.json"]))
        self.ok(self.install())
        self.ok(self.uninstall())
        state = (self.raw(), self.names())
        self.ok(self.uninstall())
        self.assertEqual((self.raw(), self.names()), state)
        self.assertEqual((state[0], len(self.backups())), (original, 2))

    def test_backup_name_that_is_already_taken_is_never_overwritten(self):
        original, stamp = self.seed({"theme": "dark"}), "20200102-030405"
        taken = {f"settings.json.bak-{stamp}": b"an earlier backup", f"settings.json.bak-{stamp}.1": b"and another"}
        for name, content in taken.items():
            with open(os.path.join(self.claude, name), "wb") as fh:
                fh.write(content)
        clock = mock.Mock(wraps=guard.time, strftime=lambda fmt: stamp)  # every backup lands in the same second
        code, out = self.in_process(False, time=clock)
        self.assertEqual((code, self.counts()), (0, [1, 1, 1]), out)
        new = [n for n in self.backups() if n not in taken]
        self.assertEqual(({n: self.raw(n) for n in taken}, [self.raw(n) for n in new]), (taken, [original]))


class BackupTests(Base):
    def test_backup_has_the_original_bytes_and_both_files_keep_the_mode(self):
        hand = b'{"theme":"dark",\n\t"list": [1,2,\n 3]}'  # LF, hand-formatted, no trailing newline
        for content, mode in ((b"", 0o600), (b" \n\t\n", 0o640), (hand, 0o644), (hand, 0o400)):  # empty counts as {}
            with self.subTest(content=content, mode=mode):
                self.fresh()
                self.seed(content, mode if POSIX else None)
                self.ok(self.install())
                self.assertEqual(([self.raw(n) for n in self.backups()], self.counts()), ([content], [1, 1, 1]))
                if POSIX:  # SPEC 3.3 step 4: preserve the original file mode
                    modes = [stat.S_IMODE(os.lstat(os.path.join(self.claude, n)).st_mode) for n in self.names()]
                    self.assertEqual(modes, [mode, mode])

    def test_backup_of_a_crlf_file_is_byte_identical(self):
        """DEFECT: data-loss. Input b'{\\r\\n  "theme": "dark"\\r\\n}\\r\\n', install, y. Now: the backup is written
        from the decoded, newline-normalised text, so it has LF where the original had CRLF. Should: the backup
        is the original byte for byte (SPEC 3.3 step 4: write the backup; README: restore from it)."""
        original = self.seed(b'{\r\n  "theme": "dark"\r\n}\r\n')
        self.ok(self.install())
        self.assertEqual([self.raw(n) for n in self.backups()], [original])

    def test_invalid_utf8_bytes_can_be_recovered_after_install(self):
        """DEFECT: data-loss. Input b'{"statusLine": "caf\\xe9"}' (Latin-1, not UTF-8), install, y. Now: the byte
        is decoded as U+FFFD and both the new file and the backup are written from that text, so the original
        byte is on disk nowhere. Should: abort untouched, or keep a byte-identical backup (SPEC 3.3 step 4)."""
        original = self.seed(b'{"statusLine": "caf\xe9"}\n')
        self.install()
        self.assertIn(original, [self.raw(n) for n in self.names()])

    @unittest.skipUnless(POSIX and os.geteuid() != 0, "needs a directory its owner cannot write to")
    def test_unwritable_directory_is_reported_without_a_traceback(self):
        """DEFECT: crash. Input: a valid settings.json inside a ~/.claude of mode 0555, install, y. Now:
        PermissionError traceback from the backup's os.open, exit 1. Should: an abort line and exit 3 like
        every other refusal (SPEC 3.3 step 2: abort and write nothing)."""
        original = self.seed({"theme": "dark"})
        os.chmod(self.claude, 0o555)
        self.addCleanup(os.chmod, self.claude, 0o755)
        self.refused(self.install(), original)


class TerminalTests(Base):
    def test_values_under_secret_keys_are_never_printed(self):
        doc = {"env": {"ANTHROPIC_AUTH_TOKEN": TOKEN, "DB_PASSWORD": TOKEN}, "apiKeyHelper": "/opt/bin/" + TOKEN}
        for layout in (canon(doc), json.dumps(doc).encode("utf-8")):  # on one line the diff shows all of it
            with self.subTest(layout=layout[:3]):
                self.fresh()
                self.seed(layout)
                for proc in (self.ok(self.install()), self.ok(self.uninstall())):
                    self.assertNotIn(TOKEN, proc.stdout + proc.stderr)
                self.assertEqual(self.data(), doc)  # hidden on screen only, never changed in the file

    def test_helper_command_containing_quotes_is_redacted_whole(self):
        """DEFECT: leak. Input {"apiKeyHelper": "sh -c \\"echo <token>\\""}, install. Now: the diff's redaction
        stops at the first escaped quote, so the rest of the value, token included, is printed. Should: the
        whole value is hidden (SPEC 2 output hygiene: values of keys matching token|key|secret|password|
        authorization|helper are shown redacted)."""
        self.seed({"apiKeyHelper": 'sh -c "echo %s"' % TOKEN})
        proc = self.install("n\n")
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)

    def test_api_key_argument_of_an_mcp_server_is_not_printed(self):
        """DEFECT: leak. Input {"mcpServers": {"srv": {"command": "/opt/srv", "args": ["--api-key", "<token>"]}}},
        install. Now: the token is an array element on its own line, three lines above the change, and the diff
        prints it as context. Should: not printed (SPEC 2 output hygiene hides values by key name only; a value
        that follows a secret-named flag needs the same)."""
        self.seed({"mcpServers": {"srv": {"command": "/opt/srv", "args": ["--api-key", TOKEN]}}})
        proc = self.install("n\n")
        self.assertNotIn(TOKEN, proc.stdout + proc.stderr)

    def test_control_and_bidi_characters_never_reach_the_terminal_raw(self):
        text = '{"k\\u001b[31m": "v\u202e\u009b\u200b", "title": "\\u001b]0;x\\u0007"}'  # one line: all in the diff
        self.seed(text.encode("utf-8"))
        shown = self.ok(self.install())
        self.assertIn("U+202E", shown.stdout)  # SPEC 2: rendered as U+XXXX
        for proc in (shown, self.ok(self.uninstall())):
            for ch in "\x1b\x07\x9b\u202e\u200b":
                self.assertNotIn(ch, proc.stdout + proc.stderr, hex(ord(ch)))


class HostileContentTests(Base):
    def test_lone_surrogate_escape_does_not_crash_between_backup_and_write(self):
        """DEFECT: crash. Input {"note": "\\ud800"}, install, y. Now: the backup is written, then encoding the
        new text raises UnicodeEncodeError: traceback, exit 1, and a .settings.json.tmp-* file stays in
        ~/.claude. Should: exit 0, or a clean exit-3 abort, and no temporary file (SPEC 3.3 step 4)."""
        self.seed(b'{"note": "\\ud800"}\n')
        proc = self.install()
        stray = [n for n in self.names() if n != "settings.json" and n not in self.backups()]
        self.assertEqual((proc.returncode in (0, 3), stray), (True, []), proc.stderr)

    def test_deeply_nested_json_is_refused_without_a_traceback(self):
        """DEFECT: crash. Input {"deep": [[[ ... ]]]} nested 500,000 levels (1 MB), install. Now: RecursionError
        traceback, exit 1 (scan reports the same shape as CFG-UNPARSEABLE). Should: exit 3 and nothing written,
        or a normal install (SPEC 3.3 step 2: on failure abort and write nothing)."""
        depth = 500_000
        self.seed(b'{"deep": ' + b"[" * depth + b"]" * depth + b"}\n")
        proc = self.install()
        self.assertIn(proc.returncode, (0, 3), proc.stderr[-600:])

    def test_number_beyond_float_range_does_not_turn_the_file_into_invalid_json(self):
        """DEFECT: data-loss. Input {"n": 1e400} (valid JSON), install, y. Now: the number is read as infinity
        and written back as the bare word Infinity, which no strict JSON parser accepts, so the whole settings
        file stops loading. Should: abort, or write the number as it was (SPEC 3.3 step 3: never alter)."""
        self.seed(b'{"n": 1e400}\n')
        self.install()
        json.loads(self.raw().decode("utf-8"), parse_constant=lambda name: self.fail(f"{name} is not JSON"))


class InstalledCommandTests(Base):
    def installed_entry(self):
        self.ok(self.install())
        entry = self.data()["hooks"]["UserPromptSubmit"][0]["hooks"][0]
        self.assertEqual((entry["command"], entry["args"]), (guard.stable_python(), ["-I", REAL, "hook"]))
        return entry

    def test_fresh_install_is_the_template_file_with_the_two_paths_filled_in(self):
        python = self.installed_entry()["command"]
        with open(os.path.join(REPO, "hooks", "claude-settings.hooks.json"), encoding="utf-8") as fh:
            template = fh.read()
        for mark, path in (("{{PYTHON}}", python), ("{{SCRIPT}}", REAL)):
            template = template.replace(mark, json.dumps(path)[1:-1])
        self.assertEqual(self.data(), json.loads(template))

    def test_installed_command_runs_and_does_not_block_or_warn_about_itself(self):
        entry = self.installed_entry()  # asserted there: the recorded interpreter, -I, this script, hook
        env = dict(os.environ, HOME=self.home, USERPROFILE=self.home)
        for event in EVENTS[:2]:
            proc = subprocess.run([entry["command"], *entry["args"], "--home", self.home], env=env, cwd=self.home,
                                  input=json.dumps({"hook_event_name": event, "cwd": self.home}),
                                  capture_output=True, encoding="utf-8", errors="replace", timeout=60)
            self.assertEqual((proc.returncode, proc.stdout), (0, ""), event + proc.stderr)

    def test_paths_with_spaces_and_json_specials_stay_one_argument_each(self):
        script = os.path.join(self.tmp, "my tools", "caf\u00e9", "agentmd_guard.py")
        python = os.path.join(self.tmp, "Program Files", 'q"uote\\back' if POSIX else "plain", "python3")
        patches = {"__file__": script, "stable_python": lambda: python}
        code, out = self.in_process(False, **patches)
        self.assertEqual(code, 0, out)
        for event in EVENTS:  # exec form (SPEC 3.3 step 3): no shell, so nothing to quote and nothing to split
            (group,) = self.data()["hooks"][event]
            self.assertEqual([(h["command"], h["args"]) for h in group["hooks"]],
                             [(python, ["-I", os.path.realpath(script), "hook"])])
        code, out = self.in_process(True, **patches)
        self.assertEqual((code, self.data()), (0, {}), out)

    def test_stable_python_is_a_real_interpreter_outside_the_venv_and_web_writable_folders(self):
        saved = list(guard._WEB_ROOTS)
        try:
            python = guard.stable_python()
            self.assertTrue(os.path.isabs(python) and os.path.isfile(python), python)
            self.assertFalse(guard.in_download_dir(python), python)
        finally:
            guard._WEB_ROOTS[:] = saved
        if POSIX and sys.prefix != sys.base_prefix:  # README: the hook keeps working if .venv is deleted
            self.assertFalse(os.path.realpath(python).startswith(os.path.realpath(sys.prefix) + os.sep), python)

    def test_venv_over_a_base_that_only_has_python_exe_is_not_recorded_from_inside_the_venv(self):
        """DEFECT: lockout (the Windows venv layout, simulated). Input: pyvenv.cfg whose home holds python.exe and
        no pythonX.Y, sys.executable = <venv>/Scripts/python.exe. Now: stable_python() finds no home/pythonX.Y
        and returns the venv's own interpreter, so deleting .venv blocks every prompt. Should: the base one
        (README: "the real one behind .venv/bin/python, so the hook keeps working if .venv is deleted")."""
        base, venv = os.path.join(self.tmp, "base"), os.path.join(self.tmp, "venv")
        exe = os.path.join(venv, "Scripts", "python.exe")
        for path in (os.path.join(base, "python.exe"), exe):
            os.makedirs(os.path.dirname(path))
            open(path, "wb").close()
        with open(os.path.join(venv, "pyvenv.cfg"), "w", encoding="utf-8") as fh:
            fh.write(f"home = {base}\n")
        with mock.patch.object(sys, "prefix", venv), mock.patch.object(sys, "executable", exe):
            python = guard.stable_python()
        self.assertFalse(os.path.realpath(python).startswith(venv + os.sep), python)


class RefusalTests(Base):
    def link_settings(self):
        """~/.claude/settings.json as a symlink to a file in a dotfiles folder; returns (target, its bytes)."""
        target = os.path.join(self.tmp, "dotfiles", "settings.json")
        os.makedirs(os.path.dirname(target))
        with open(target, "wb") as fh:
            fh.write(canon({"theme": "dark"}))
        os.symlink(target, self.settings)
        return target, canon({"theme": "dark"})

    def test_install_and_uninstall_together_is_a_usage_error(self):
        original = self.seed({"theme": "dark"})
        self.refused(self.cli("hook", "--install", "--uninstall"), original)

    @unittest.skipUnless(POSIX, "symlinks need no privilege on POSIX only")
    def test_symlinked_settings_file_is_refused_and_neither_link_nor_target_changes(self):
        target, original = self.link_settings()
        for run in (self.install, self.uninstall):
            with self.subTest(run=run.__name__):
                self.assertEqual(run().returncode, 3)
                self.assertEqual((os.readlink(self.settings), self.raw(), self.names()),
                                 (target, original, ["settings.json"]))
                self.assertEqual(os.listdir(os.path.dirname(target)), ["settings.json"])
        os.remove(target)  # a dangling link: still refused, and the missing target is not created
        self.assertEqual(self.install().returncode, 3)
        self.assertEqual((os.readlink(self.settings), os.listdir(os.path.dirname(target))), (target, []))

    @unittest.skipUnless(POSIX, "symlinks need no privilege on POSIX only")
    def test_symlink_refusal_names_the_target_and_prints_the_entries_to_paste(self):
        """DECIDED: a symlinked ~/.claude/settings.json stays refused, and the refusal names the file the link
        resolves to and prints the hook entries so the user can paste them there. Now: one line, "not a
        regular file", with neither."""
        target, _ = self.link_settings()
        proc = self.install()
        self.assertEqual(proc.returncode, 3)
        for needle in (target, REAL) + EVENTS:
            self.assertIn(needle, proc.stdout + proc.stderr)

    @unittest.skipUnless(POSIX, "symlinks need no privilege on POSIX only")
    def test_symlinked_claude_directory_is_not_written_through(self):
        """DEFECT: wrong-write. Input: ~/.claude is a symlink to a dotfiles folder holding a regular
        settings.json, install, y. Now: the backup and the new file are created inside the link's target.
        Should: refused like the symlinked file (decided rule: nothing is ever written through a link); only
        the last path component is checked today."""
        os.rmdir(self.claude)
        target = os.path.join(self.tmp, "dotfiles")
        os.makedirs(target)
        os.symlink(target, self.claude)
        original = self.seed({"theme": "dark"})
        self.install()
        self.assertEqual((self.raw(), os.listdir(target)), (original, ["settings.json"]))

    def test_install_reports_block_level_state_before_asking(self):
        """DECIDED: before asking for confirmation, install scans the user's state files and prints the report
        when one is BLOCK, so the user learns that installing would refuse every prompt. Input {"permissions":
        {"defaultMode": "bypassPermissions"}}. Now: only the diff is shown."""
        self.seed({"permissions": {"defaultMode": "bypassPermissions"}})
        proc = self.install("n\n")
        self.assertIn("CFG-BYPASS", proc.stdout + proc.stderr)


class RepairTests(Base):
    """#38: an installed entry can outlive its interpreter (a Homebrew upgrade), its script (a moved or deleted
    clone) or sit beside a second copy's. Claude Code then refuses every prompt, the documented uninstall from the
    new path changed nothing, and --install said "nothing to change". Now --install replaces entries of its own
    exact shape that are not what it would write, --uninstall removes them whatever path they name, and
    hook --check says which it is. Anything not of that exact shape is the user's and is never touched."""

    def setUp(self):
        super().setUp()
        self.dead = os.path.join(self.tmp, "gone", "bin", "python3")  # absolute on every platform, never created

    def own(self, python, script, event="UserPromptSubmit"):
        entry = guard._own_hooks(python, script)["hooks"][event][0]["hooks"][0]
        self.assertIsNotNone(guard._own_shape(entry))
        return entry

    def seeded(self, python, script):
        return self.seed(guard._own_hooks(python, script))

    def scripts(self):
        hooks = self.data().get("hooks", {})
        return sorted({h["args"][1] for ms in hooks.values() for m in ms for h in m["hooks"] if "args" in h})

    def test_install_replaces_entries_whose_interpreter_is_gone(self):
        self.seeded(self.dead, REAL)
        proc = self.ok(self.install())
        self.assertIn("replacing an entry of this tool (its interpreter differs)", proc.stdout)
        self.assertEqual(self.counts(), [1, 1, 1])
        self.assertEqual({h["command"] for ms in self.data()["hooks"].values() for m in ms for h in m["hooks"]},
                         {guard.stable_python()})

    def test_install_replaces_a_moved_clone_and_a_second_copy(self):
        moved = os.path.join(self.tmp, "old-clone", "agentmd_guard.py")
        self.seeded(guard.stable_python(), moved)
        self.ok(self.install())
        self.assertEqual((self.scripts(), self.counts()), ([REAL], [1, 1, 1]))
        doc = self.data()
        doc["hooks"]["SessionStart"].append({"hooks": [self.own(guard.stable_python(), moved, "SessionStart")]})
        self.seed(doc)
        self.ok(self.install())
        self.assertEqual((self.scripts(), self.counts()), ([REAL], [1, 1, 1]))

    def test_uninstall_from_a_new_path_removes_the_old_entries_and_nothing_else(self):
        moved = os.path.join(self.tmp, "old-clone", "agentmd_guard.py")
        doc = guard._own_hooks(self.dead, moved)
        doc["hooks"]["PreToolUse"] = [{"matcher": "Bash", "hooks": [OTHER]}]
        self.seed(doc)
        self.ok(self.uninstall())
        self.assertEqual(self.data(), {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [OTHER]}]}})

    def test_entries_not_of_the_installers_exact_shape_are_never_touched(self):
        moved = os.path.join(self.tmp, "old-clone", "agentmd_guard.py")
        base = self.own(guard.stable_python(), moved)
        lookalikes = [dict(base, statusMessage="mine"), dict(base, command="python3"),
                      dict(base, args=["-I", moved, "hook", "--home", "/x"]), dict(base, args=["-I", moved + ";id", "hook"]),
                      dict(base, args=["-I", os.path.join(self.tmp, "guard.py"), "hook"]), dict(base, type="http")]
        doc = {"hooks": {"Stop": [{"hooks": lookalikes}]}}
        self.seed(doc)
        proc = self.ok(self.uninstall())
        self.assertEqual(self.data(), doc)
        self.assertIn("left in place", proc.stdout)
        self.ok(self.install())
        self.assertEqual(self.data()["hooks"]["Stop"], doc["hooks"]["Stop"])

    def check(self):
        proc = self.cli("hook", "--check", "--home", self.home, stdin="")
        self.assertEqual(proc.stderr, "")
        return proc.returncode, proc.stdout

    def test_check_is_ok_after_an_install_and_names_each_problem_otherwise(self):
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertEqual(out.count(": not wired"), 3)
        self.ok(self.install())
        before = self.raw()
        code, out = self.check()
        self.assertEqual((code, out.splitlines()[0].split()[:2]), (0, ["hook:", "OK"]), out)
        self.assertIn("allowlist: none", out)
        self.assertTrue(out.splitlines()[-1].startswith("repair: "), out)
        self.assertEqual(self.raw(), before)  # read-only
        self.seeded(self.dead, REAL)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertEqual(out.count(f"the interpreter {self.dead} does not exist or cannot run"), 3)

    def test_install_judges_each_entry_by_its_event_and_matcher(self):
        """Red-team round: entries were compared with the current entries of every event at once, so the
        SessionStart entry (no onFailure) placed under UserPromptSubmit made that event fail open and --install
        said "nothing to change"; a changed matcher switched the guard off for an event the same way."""
        python = guard.stable_python()
        wanted = guard._own_hooks(python, REAL)["hooks"]
        doc = {"hooks": {"UserPromptSubmit": [{"hooks": [wanted["SessionStart"][0]["hooks"][0]]}],
                         "SessionStart": [dict(wanted["SessionStart"][0], matcher="compact")],
                         "ConfigChange": wanted["ConfigChange"] + wanted["ConfigChange"],
                         "PreToolUse": [{"hooks": [wanted["UserPromptSubmit"][0]["hooks"][0]]}]}}
        self.seed(doc)
        proc = self.ok(self.install())
        for reason in ("its timeout or onFailure differ", "its matcher is 'compact'", "repeats an entry already there",
                       "an event this version does not use"):
            self.assertIn(reason, proc.stdout)
        self.assertEqual(self.data(), guard._own_hooks(python, REAL))

    def test_check_names_a_planted_interpreter_a_link_a_matcher_and_hooks_switched_off(self):
        planted = os.path.join(self.tmp, "cache", "python3")
        os.makedirs(os.path.dirname(planted))
        shutil.copyfile(sys.executable, planted)
        os.chmod(planted, 0o755)
        self.seeded(planted, REAL)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn(f"runs the interpreter {planted}, not the one this check runs on", out)
        if POSIX:
            link = os.path.join(self.tmp, "link", "agentmd_guard.py")
            os.makedirs(os.path.dirname(link))
            os.symlink(REAL, link)
            self.seeded(guard.stable_python(), link)
            self.assertIn(f"runs this copy through a link, {link}", self.check()[1])
        doc = guard._own_hooks(guard.stable_python(), REAL)
        doc["hooks"]["ConfigChange"][0]["matcher"] = "policy_settings"
        doc["disableAllHooks"] = True
        self.seed(doc)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("ConfigChange: the matcher is 'policy_settings'", out)
        self.assertIn("disableAllHooks is true in this file: no hook runs", out)

    def test_check_names_another_copy_a_changed_copy_and_a_duplicate(self):
        other = os.path.join(self.tmp, "copy", "agentmd_guard.py")
        os.makedirs(os.path.dirname(other))
        shutil.copyfile(REAL, other)
        self.seeded(guard.stable_python(), other)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn(f"runs another copy, {other}\n", out)
        with open(other, "ab") as fh:
            fh.write(b"# edited\n")
        self.assertIn(f"runs another copy, {other}, which differs from this one", self.check()[1])
        doc = guard._own_hooks(guard.stable_python(), REAL)
        doc["hooks"]["UserPromptSubmit"].append({"hooks": [self.own(guard.stable_python(), REAL)]})
        self.seed(doc)
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("UserPromptSubmit: 2 entries, one is enough", out)


if __name__ == "__main__":
    unittest.main()

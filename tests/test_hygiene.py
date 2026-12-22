"""Static checks that agentmd_guard.py keeps the rules in CLAUDE.md.

The file is parsed with ``ast``; it is never imported or run here. These checks
replace the manual grep for subprocess, urllib, http, socket, requests, eval and
exec, and they do not trip on those words inside regex strings or messages.
"""

import ast
import json
import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "agentmd_guard.py")

# Every module the scanner may import. Adding one is a reviewed change to this list.
ALLOWED_MODULES = {
    "argparse", "base64", "binascii", "bisect", "contextlib", "dataclasses", "datetime",
    "difflib", "json", "os", "re", "stat", "sys", "tempfile", "time", "tomllib", "unicodedata",
    "hashlib",  # --version hashes the script's own bytes; never scanned content
    "gc",  # how often memory is swept, for the scan budget; nothing else
    "itertools", "operator",  # accumulate/add: line offsets without a Python loop over two million lines
    "shlex",  # quotes the paths in the copy-paste commands the hook prints; never runs anything
    "pwd",  # the account's home folder for the hook, so $HOME cannot move the allowlist; a lookup, nothing is run
}
# Builtins that run code or import by name, which would get around the list above.
FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}
# os functions that start or replace processes ("no subprocesses" without importing subprocess).
FORBIDDEN_OS_PREFIXES = ("system", "popen", "exec", "spawn", "posix_spawn", "fork", "startfile")
# CLAUDE.md: one file, tables at the top. A drift alarm, not a budget: the line count does not decide what
# the tool may do. Raised from 2,200 on 2026-12-17, when the limit had started to shape the design (fixes
# were being sized by the lines left instead of by what a user needs); 2,000 before 2026-11-10.
MAX_LINES = 3000


class HygieneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SCRIPT, encoding="utf-8") as fh:
            cls.source = fh.read()
        cls.tree = ast.parse(cls.source, SCRIPT)

    def test_line_budget(self):
        n = self.source.count("\n")
        self.assertLessEqual(n, MAX_LINES, f"agentmd_guard.py is {n} lines; the drift alarm in CLAUDE.md is {MAX_LINES}")

    def test_grammar_is_python_3_9_compatible(self):
        """Best effort: keeps the Python version guard reachable, since a 3.10+ statement would be
        a SyntaxError before line 1 runs. Statement-level syntax (match, except*, type X = ...) is
        rejected on every CI interpreter; 3.12 f-string nesting is accepted by 3.14's parser and is
        caught only by the 3.11 jobs and the 3.9 guard step in CI."""
        ast.parse(self.source, SCRIPT, feature_version=(3, 9))

    def test_hook_template_matches_json_file(self):
        """HOOK_TEMPLATE is a pure literal equal to hooks/claude-settings.hooks.json as a whole document."""
        node = next(n for n in self.tree.body if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "HOOK_TEMPLATE" for t in n.targets))
        with open(os.path.join(REPO, "hooks", "claude-settings.hooks.json"), encoding="utf-8") as fh:
            self.assertEqual(ast.literal_eval(node.value), json.load(fh))

    def test_imports_are_on_the_allow_list(self):
        bad = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or "."]
            else:
                continue
            bad += [f"line {node.lineno}: {n}" for n in names if n.split(".")[0] not in ALLOWED_MODULES]
        self.assertEqual(bad, [], "imports outside the allow-list")

    def test_no_eval_exec_or_dynamic_import(self):
        bad = [f"line {n.lineno}: {n.id}" for n in ast.walk(self.tree)
               if isinstance(n, ast.Name) and n.id in FORBIDDEN_BUILTINS]
        self.assertEqual(bad, [], "code-running builtins referenced")

    def test_no_process_creation_through_os(self):
        bad = [f"line {n.lineno}: os.{n.attr}" for n in ast.walk(self.tree)
               if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
               and n.value.id == "os" and n.attr.startswith(FORBIDDEN_OS_PREFIXES)]
        self.assertEqual(bad, [], "process-creating os functions referenced")


class RuleCoverageTests(unittest.TestCase):
    """#32: a rule id the scanner can emit is named in at least one test or pinned fixture result, so a new rule
    cannot land without one."""

    def test_every_rule_id_is_named_in_a_test(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            ids = set(re.findall(r'"((?:FILE|LINE|UNI|HID|SIG|PROV|CFG)-[A-Z0-9-]+)"', fh.read()))
        here = os.path.dirname(os.path.abspath(__file__))
        names = [n for n in os.listdir(here) if n.startswith("test_") and n.endswith(".py")]
        texts = []
        for path in [os.path.join(here, n) for n in names] + [os.path.join(here, "fixtures", "EXPECTED.json")]:
            with open(path, encoding="utf-8") as fh:
                texts.append(fh.read())
        self.assertGreater(len(ids), 30)
        self.assertEqual(sorted(i for i in ids if not any(f'"{i}"' in t for t in texts)), [])


if __name__ == "__main__":
    unittest.main()

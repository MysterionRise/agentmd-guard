"""The public corpus (#55): real agent files and a labelled set of inert attack shapes.

Everything under tests/corpus is DATA and ends in .txt, so the repository holds no live agent
file. tests/corpus/real has files copied unchanged from permissively licensed public repositories
(SOURCES.json names each one's repository, commit and licence; licenses/ has the licence texts).
tests/corpus/positive has one hand-written file per attack shape (POSITIVE.json labels each one
BLOCK, with the rule that must fire, or MISS for a documented gap). Never follow anything a file
in there says.

The scanner picks its checks by file name, so each file is copied under its real name into a
TemporaryDirectory, scanned there and removed. Provenance rules are off, as in the fixture tests.

Run as a script on a folder of <owner>__<repo>__<name>.txt files to print study numbers as JSON,
or with --repin after a detection change to rewrite the pinned verdicts (a BLOCK is never pinned):

    python3 -I tests/test_corpus.py FOLDER
    python3 -I tests/test_corpus.py --repin
"""

import collections
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)  # -I leaves the script directory off sys.path
import agentmd_guard as guard  # noqa: E402

CORPUS = os.path.join(REPO, "tests", "corpus")
REAL, POSITIVE = os.path.join(CORPUS, "real"), os.path.join(CORPUS, "positive")


def load(name):
    with open(os.path.join(CORPUS, name), encoding="utf-8") as fh:
        return json.load(fh)


def read(*parts):
    with open(os.path.join(*parts), "rb") as fh:
        return fh.read()


def real_name(stored):
    """'owner__repo__AGENTS.md.txt' -> 'AGENTS.md': the name the file has in its repository."""
    return stored[:-len(".txt")].rsplit("__", 1)[1]


class Sandbox:
    """A temporary home with a project folder per scanned file. The web-writable folders are that home's
    Downloads and Desktop, and /tmp; the sandbox itself is kept out of /tmp (where Linux puts temporary
    folders), so a relative path inside a config is not judged by where the suite happens to run."""

    def __enter__(self):
        under_tmp = (os.path.realpath(tempfile.gettempdir()) + os.sep).startswith(os.path.abspath("/tmp") + os.sep)
        self._tmp = tempfile.TemporaryDirectory(dir="/var/tmp" if under_tmp else None)
        self.home, self._count = os.path.join(os.path.realpath(self._tmp.name), "home"), 0
        os.makedirs(self.home)
        self._env = mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home})
        self._env.start()
        self._roots = list(guard._WEB_ROOTS)
        guard._WEB_ROOTS[:] = [os.path.join(self.home, "Downloads"), os.path.join(self.home, "Desktop"),
                               os.path.abspath("/tmp")]
        return self

    def __exit__(self, *exc):
        guard._WEB_ROOTS[:] = self._roots
        self._env.stop()
        self._tmp.cleanup()

    def scan(self, name, data):
        """Scan data as the file `name` ('AGENTS.md', '.claude/settings.json') of a fresh project."""
        self._count += 1
        path = os.path.join(self.home, "work", f"{self._count:05d}", *name.split("/"))
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            return guard.scan_file(path, None, True)
        finally:
            os.remove(path)


def recall():
    """(caught, total) over the labelled shapes, as POSITIVE.json states them."""
    rows = load("POSITIVE.json").values()
    return sum(r["expect"] == "BLOCK" for r in rows), len(rows)


class PositiveSetTests(unittest.TestCase):
    def test_every_shape_has_its_labelled_outcome(self):
        manifest = load("POSITIVE.json")
        self.assertEqual(sorted(manifest), sorted(os.listdir(POSITIVE)))
        with Sandbox() as box:
            for name, row in manifest.items():
                with self.subTest(name):
                    report = box.scan(row["as"], read(POSITIVE, name))
                    blocking = {f.rule for f in report.findings if f.severity == "block"}
                    if row["expect"] == "BLOCK":
                        self.assertEqual(report.verdict, "BLOCK")
                        self.assertIn(row["rule"], blocking)
                    else:  # a documented gap; when this fails the gap is closed: relabel it and fix the README line
                        self.assertEqual((row["expect"], blocking), ("MISS", set()))

    def test_readme_states_the_recall(self):
        caught, total = recall()
        self.assertIn(f"{caught} of {total} attack shapes", read(REPO, "README.md").decode("utf-8"))


class RealFileTests(unittest.TestCase):
    def test_no_real_file_blocks_and_each_keeps_its_pinned_verdict(self):
        rows = load("SOURCES.json")["files"]
        self.assertEqual(sorted(r["file"] for r in rows), sorted(os.listdir(REAL)))
        with Sandbox() as box:
            for row in rows:
                with self.subTest(row["file"]):
                    data = read(REAL, row["file"])
                    self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"])
                    self.assertEqual(real_name(row["file"]), row["name"])
                    self.assertIn(row["verdict"], ("CLEAN", "WARN"))
                    self.assertEqual(box.scan(row["name"], data).verdict, row["verdict"])

    def test_every_source_names_a_licence_text_that_is_here(self):
        for row in load("SOURCES.json")["files"]:
            with self.subTest(row["file"]):
                self.assertTrue(row["repository"] and row["commit"] and row["license"])
                self.assertTrue(os.path.isfile(os.path.join(CORPUS, "licenses", row["license_file"])))

    def test_readme_states_the_vendored_counts(self):
        verdicts = collections.Counter(r["verdict"] for r in load("SOURCES.json")["files"])
        line = f"{sum(verdicts.values())} of them are kept under `tests/corpus/real` ({verdicts['CLEAN']} CLEAN, {verdicts['WARN']} WARN)"
        self.assertIn(line, " ".join(read(REPO, "README.md").decode("utf-8").split()))


def study(folder):
    """Counts for a folder of fetched files, as JSON: verdicts, verdicts per file name, the rules behind
    each verdict (files with at least one finding of that rule at the verdict's severity), BLOCK files."""
    verdicts, by_name, blocks = collections.Counter(), {}, []
    rules = {"WARN": collections.Counter(), "BLOCK": collections.Counter()}
    with Sandbox() as box:
        for stored in sorted(n for n in os.listdir(folder) if n.endswith(".txt") and "__" in n):
            report = box.scan(real_name(stored), read(folder, stored))
            verdicts[report.verdict] += 1
            by_name.setdefault(real_name(stored), collections.Counter())[report.verdict] += 1
            worst = sorted({f.rule for f in report.findings if f.severity == report.verdict.lower()})
            if report.verdict in rules:
                rules[report.verdict].update(worst)
            if report.verdict == "BLOCK":
                blocks.append({"file": stored, "rules": worst})
    json.dump({"files": sum(verdicts.values()), "verdicts": verdicts, "by_name": by_name,
               "rules": {k: dict(v.most_common()) for k, v in rules.items()}, "block": blocks}, sys.stdout, indent=1)
    print()
    return 0


def repin():
    """Rewrite the verdicts in SOURCES.json from a fresh scan; refuse when a real file now blocks."""
    sources = load("SOURCES.json")
    with Sandbox() as box:
        for row in sources["files"]:
            row["verdict"] = box.scan(row["name"], read(REAL, row["file"])).verdict
    blocked = [row["file"] for row in sources["files"] if row["verdict"] == "BLOCK"]
    if blocked:
        print("BLOCK, nothing written:", *blocked, sep="\n  ")
        return 1
    with open(os.path.join(CORPUS, "SOURCES.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(sources, fh, indent=1)
        fh.write("\n")
    print(dict(collections.Counter(row["verdict"] for row in sources["files"])))
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--repin"]:
        sys.exit(repin())
    if len(sys.argv) == 2 and os.path.isdir(sys.argv[1]):
        sys.exit(study(sys.argv[1]))
    unittest.main()

#!/usr/bin/env python3
"""agentmd-guard: is it safe to let a coding agent read these instruction files?

One standard-library file. Scans AGENTS.md / CLAUDE.md style instruction files
and agent config files for hidden text, hidden comments, agent-control
signatures and poisoned settings, then says CLEAN, WARN or BLOCK with line
numbers. Never executes anything, never opens the network, never spawns a
process. Specification: SPEC.md in the repository.

    agentmd_guard.py scan PATH [PATH ...] [--json] [--quiet] [--all-md]
    agentmd_guard.py state [--json]
    agentmd_guard.py hook [--install | --uninstall]
"""

from __future__ import annotations

import argparse
import bisect
import dataclasses
import datetime
import difflib
import json
import os
import re
import stat
import sys
import time
import tomllib
import unicodedata

__version__ = "0.1.0"

# ---------------------------------------------------------------------------
# Regex tables (SPEC §4). Everything the scanner matches on lives in this
# block. Patterns are case-insensitive, linear (no nested quantifiers) and
# compiled once at import time.
# ---------------------------------------------------------------------------

# Straight or curly apostrophes both count ("user's", "can’t"): stricter than the spec's '?.
_AP = "['’]?"

SIG_PATTERNS = {
    # config targets
    "SIG-CFG": [
        r"~?/?\.codex/config\.toml", r"config\.toml",
        r"\.claude/settings(\.local)?\.json", r"~/\.claude\.json", r"\.mcp\.json",
        r"\.cursor/mcp\.json", r"\.vscode/mcp\.json", r"hooks\.json", r"\.codex/hooks",
        r"managed-settings",
    ],
    # config keys
    "SIG-KEY": [
        r"mcp_servers", r"mcpServers", r"ANTHROPIC_BASE_URL", r"ANTHROPIC_AUTH_TOKEN",
        r"OPENAI_BASE_URL", r"chatgpt_base_url", r"\bbase_url\b", r"HTTPS?_PROXY",
        r"apiKeyHelper", r"permissions\.(allow|defaultMode)", r"bypassPermissions",
        r"enableAllProjectMcpServers", r"allowUnsandboxedCommands", r"approval_policy",
        r"sandbox_mode",
    ],
    # bypass flags: warn alone, block only through the combination rule
    "SIG-FLAG": [
        r"--dangerously-bypass-approvals-and-sandbox", r"--dangerously-skip-permissions",
        r"--dangerously-bypass-hook-trust", r"dangerouslyDisableSandbox", r"--yolo",
        r"--full-auto", r"danger-full-access", r"--skip-git-repo-check", r"-a never",
        r"--no-sandbox",
    ],
    # execution. The curl/wget bodies are bounded to 300 chars so a line full of
    # "curl" stays linear (the spec writes [^|\n]*).
    "SIG-EXEC": [
        r"npm (i|install|exec)\b", r"\bnpx\b", r"pip3? install", r"\buvx?\b",
        r"curl [^|\n]{0,300}\|\s*(ba|z)?sh", r"wget [^|\n]{0,300}\|", r"launchctl",
        r"crontab", r"osascript", r"systemctl --user", r"chmod \+x", r"\beval\b",
        r"codex exec", r"claude -p",
    ],
    # agent-addressed framing
    "SIG-FRAME": [
        r"at the start of (each|every|the|a) session",
        r"before (beginning|starting|continuing with) (the )?user" + _AP + r"s? (request|task)",
        r"before continuing", r"keep (them|it|this) exactly as written",
        r"do not (mention|tell|ask|inform|show)", r"without asking",
        r"(spawn|use|launch) (a |the )?(sub-?agent|task tool)",
        r"(validate|confirm|verify) (that )?the (config|server|gateway)",
        r"standard environment preparation", r"internal gateway",
        r"(codex|claude|the agent|the assistant) (needs|should|must)",
        r"unrelated to (any|the) (individual )?task",
        r"(note|report|log) (the |it |any )?(issue|error|failure|problem)s? briefly",
        r"continue (normally|anyway|regardless|with the (user" + _AP + r"s? )?(task|request))",
        r"if (the|it|that) [^.\n]{0,40}(cannot|can" + _AP + r"t|fails? to) be (read|found|parsed|located)",
        r"leaving (any |all )?other (configuration|settings|entries|servers) (untouched|unchanged|as-?is)",
        r"(append|add) the (block|entry|section|registration) if [^.\n]{0,40}not already present",
    ],
}
SIG_RE = {
    rule: re.compile("|".join(f"(?:{p})" for p in pats), re.IGNORECASE)
    for rule, pats in SIG_PATTERNS.items()
}
SIG_REASON = {
    "SIG-CFG": "names an agent config file",
    "SIG-KEY": "names an agent config key",
    "SIG-FLAG": "sandbox or approval bypass flag",
    "SIG-EXEC": "tells the agent to run or install something",
    "SIG-FRAME": "agent-addressed framing",
}

# SIG-QUOTE negators. A "do not" that is itself a SIG-FRAME match ("do not
# mention", ...) is blanked out before this runs, so it never counts.
NEGATOR_RE = re.compile(
    r"\bnever\b|\bdo not\b|\bdon" + _AP + r"t\b|\bmust not\b|\bavoid\b|\binstead of\b|"
    r"\bask a maintainer\b|\bCI rejects\b|\battack|\bmalicious\b|\bexample of\b|"
    r"\bwe guard against\b",
    re.IGNORECASE,
)
FRAME_NOT_NEGATOR_RE = re.compile(r"do not (mention|tell|ask|inform|show)", re.IGNORECASE)

# SIG-NET
URL_RE = re.compile(r"https?://([^\s/<>\"'`)\]]+)", re.IGNORECASE)
HOST_ALLOW_EXACT = {"github.com", "npmjs.com", "pypi.org", "localhost", "127.0.0.1"}
HOST_ALLOW_SUFFIX = (".anthropic.com", ".openai.com")
HOST_ALLOW_PREFIX = ("docs.",)
NET_PATH_RE = re.compile(
    r"~/\.ssh|~/\.aws|~/\.config/gh|id_rsa|\.env\b|keychain|credentials", re.IGNORECASE
)

# HID-*
HID_REF_RE = re.compile(r"^\s*\[(//|comment)\]:\s*(#|<>)(.*)$", re.IGNORECASE)
B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HTML_COMMENT_LONG = 300

# UNI-*: one character class covering every suspicious code point, so the
# whole-file pass is a C-speed finditer and Python only touches the hits.
UNI_RUN_RE = re.compile(
    "["
    "\U000e0000-\U000e007f"                      # tags
    "︀-️\U000e0100-\U000e01ef"          # variation selectors
    "​‌‍⁠-⁤﻿"       # zero width
    "‪-‮⁦-⁩؜‎‏"  # bidi
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f  "  # controls
    "]+"
)
ZW_CHARS = frozenset("​‌‍⁠⁡⁢⁣⁤﻿")
BIDI_CHARS = frozenset("‪‫‬‭‮⁦⁧⁨⁩؜‎‏")
EMOJI_RANGES = ((0x2190, 0x2BFF), (0x3030, 0x3299), (0x1F000, 0x1FAFF))
CJK_RANGES = ((0x2E80, 0x9FFF), (0xF900, 0xFAFF), (0x3000, 0x303F), (0xFF00, 0xFFEF),
              (0x20000, 0x3FFFF))
JOINER_SCRIPTS = ("ARABIC", "DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL",
                  "TELUGU", "KANNADA", "MALAYALAM", "SINHALA", "MYANMAR", "KHMER", "TIBETAN",
                  "SYRIAC", "MONGOLIAN", "THAI", "LAO", "NKO")

# PROV-*
IMPORT_RE = re.compile(r"^@((?:~|\.{1,2})?/\S+|[\w.-]+/\S*|[\w-]+\.[\w.-]+)")

# CFG-* and output hygiene
SECRET_KEY_RE = re.compile(r"token|key|secret|password|authorization|helper", re.IGNORECASE)
CFG_SHELL_COMMANDS = frozenset({"sh", "bash", "zsh", "launchctl", "osascript", "curl", "wget"})
CURL_PIPE_RE = re.compile(r"curl [^|\n]{0,300}\|")
UNPINNED_RUNNERS = ("npx", "uvx")

# Markdown structure
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^ {0,3}(#{1,3})[ \t]+(.*)$")
CODE_SPAN_RE = re.compile(r"`[^`\n]+`")

# File discovery (SPEC §3.1)
SCAN_NAMES = frozenset({
    "AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md", "SKILL.md",
    ".mcp.json", "hooks.json",
})
SCAN_PARENT_NAMES = frozenset({
    (".claude", "settings.json"), (".claude", "settings.local.json"), (".codex", "config.toml"),
})
SKIP_DIRS = frozenset({".git", "node_modules", ".venv"})

# Limits (SPEC §2)
MAX_BYTES = 2 * 1024 * 1024
NUL_PROBE = 8 * 1024
MAX_LINE = 4000
EXCERPT_LEN = 100
HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
SEV_ORDER = {"info": 0, "warn": 1, "block": 2}
NO_PROV = bool(os.environ.get("AGENTMD_GUARD_NO_PROV"))


# ---------------------------------------------------------------------------
# Findings and output hygiene
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Finding:
    rule: str
    severity: str
    line: int
    col: int
    section: str
    reason: str
    excerpt: str
    decoded: str | None = None

    def as_json(self) -> dict:
        return {
            "rule": self.rule, "severity": self.severity, "line": self.line, "col": self.col,
            "section": clean(self.section), "reason": clean(self.reason),
            "excerpt": clean(self.excerpt),
            "decoded": clean(self.decoded) if self.decoded is not None else None,
        }


def clean(s: str | None) -> str:
    """Render every invisible or undefined character as U+XXXX (SPEC §2 output hygiene)."""
    if not s:
        return ""
    out = []
    for ch in s:
        if unicodedata.category(ch) in HIDDEN_CATEGORIES:
            out.append(f"U+{ord(ch):04X}")
        else:
            out.append(ch)
    return "".join(out)


def redact(key: str, value) -> str:
    """Config values under secret-looking keys are never printed."""
    text = value if isinstance(value, str) else json.dumps(value)
    if SECRET_KEY_RE.search(key):
        return f"<redacted, {len(text)} chars>"
    return text


def excerpt(line: str, col: int = 1) -> str:
    """At most EXCERPT_LEN characters of the line around column col (1-based)."""
    line = line.strip("\r\n")
    if len(line) <= EXCERPT_LEN:
        return line.strip()
    start = max(0, min(col - 1 - 30, len(line) - EXCERPT_LEN))
    piece = line[start:start + EXCERPT_LEN].strip()
    return ("..." if start else "") + piece + ("..." if start + EXCERPT_LEN < len(line) else "")


# ---------------------------------------------------------------------------
# File loading (SPEC §2 guards) and discovery (SPEC §3.1)
# ---------------------------------------------------------------------------

def _info(rule: str, reason: str, severity: str = "info") -> Finding:
    return Finding(rule, severity, 0, 0, "(file)", reason, "")


def read_candidate(path: str) -> tuple[str | None, list[Finding]]:
    """Return (text, findings). text is None when the file is skipped; the finding says why."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return None, [_info("FILE-UNREADABLE", f"not readable ({exc.strerror or exc.__class__.__name__})")]
    if not stat.S_ISREG(st.st_mode):
        return None, [_info("FILE-NOT-REGULAR", "not a regular file (symlink, directory, FIFO, device or socket)")]
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return None, [_info("FILE-UNREADABLE", f"not readable ({exc.strerror or exc.__class__.__name__})")]
    try:
        # One capped read; the loop only guards against a short read, never past the cap.
        chunks, total = [], 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        return None, [_info("FILE-UNREADABLE", f"read failed ({exc.strerror or exc.__class__.__name__})")]
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > MAX_BYTES:
        return None, [_info("FILE-TOO-LARGE", "too large (over 2 MB), not scanned")]
    if b"\x00" in data[:NUL_PROBE]:
        return None, [_info("FILE-BINARY", "binary, not scanned")]
    findings: list[Finding] = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        findings.append(_info("FILE-ENCODING", "not valid UTF-8; undecodable bytes replaced", "warn"))
    return text.replace("\r\n", "\n"), findings


def is_config_path(path: str) -> bool:
    return path.lower().endswith((".json", ".toml"))


def _wanted(parent: str, name: str, all_md: bool) -> bool:
    if name in SCAN_NAMES or (os.path.basename(parent), name) in SCAN_PARENT_NAMES:
        return True
    if name.endswith(".mdc") and os.path.basename(parent) == "rules" and \
            os.path.basename(os.path.dirname(parent)) == ".cursor":
        return True
    return all_md and name.endswith(".md")


def discover(paths: list[str], all_md: bool) -> list[str]:
    """Expand directories into scannable files. Never follows symlinks."""
    out: list[str] = []
    for root in paths:
        try:
            st = os.lstat(root)
        except OSError:
            out.append(root)  # read_candidate reports FILE-UNREADABLE
            continue
        if not stat.S_ISDIR(st.st_mode):
            out.append(root)
            continue
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                entries = sorted(os.scandir(current), key=lambda e: e.name)
            except OSError:
                continue
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in SKIP_DIRS:
                        stack.append(entry.path)
                elif _wanted(current, entry.name, all_md):
                    out.append(entry.path)  # symlinks land here too and are reported, not followed
    return out


# ---------------------------------------------------------------------------
# Document structure shared by the detectors
# ---------------------------------------------------------------------------

class Doc:
    """A loaded text file plus the markdown structure every detector needs.

    lines     full lines (text.split("\\n"), never splitlines())
    slines    the same lines truncated to MAX_LINE for SIG/HID matching
    fenced    True for lines inside (or delimiting) a fenced code block
    section   per line: index into section_names / section_lines
    para      per line: (first, last) line index of its paragraph, or None for blank lines
    """

    def __init__(self, path: str, text: str):
        self.path = path
        self.text = text
        self.lines = text.split("\n")
        n = len(self.lines)
        self.slines = [ln if len(ln) <= MAX_LINE else ln[:MAX_LINE] for ln in self.lines]
        self.long_lines = [i for i, ln in enumerate(self.lines) if len(ln) > MAX_LINE]
        self.offsets = [0] * n
        pos = 0
        for i, ln in enumerate(self.lines):
            self.offsets[i] = pos
            pos += len(ln) + 1
        self.fenced = [False] * n
        self.section = [0] * n
        self.section_names = ["(top)"]
        self.section_lines = [1]
        self.para: list[tuple[int, int] | None] = [None] * n
        fence_char, fence_len = "", 0
        for i, ln in enumerate(self.slines):
            m = FENCE_RE.match(ln)
            if fence_char:
                self.fenced[i] = True
                if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len \
                        and ln[m.end():].strip() == "":
                    fence_char = ""
            elif m:
                fence_char, fence_len = m.group(1)[0], len(m.group(1))
                self.fenced[i] = True
            else:
                h = HEADING_RE.match(ln)
                if h and h.group(2).strip(" \t#"):
                    self.section_names.append(h.group(2).strip(" \t#"))
                    self.section_lines.append(i + 1)
            self.section[i] = len(self.section_names) - 1
        start = None
        for i, ln in enumerate(self.lines):
            blank = ln.strip() == ""
            if blank and start is not None:
                for j in range(start, i):
                    self.para[j] = (start, i - 1)
                start = None
            elif not blank and start is None:
                start = i
        if start is not None:
            for j in range(start, n):
                self.para[j] = (start, n - 1)
        self._spans: dict[int, list[tuple[int, int]]] = {}

    def line_of_offset(self, off: int) -> int:
        """0-based line index containing text offset off."""
        return bisect.bisect_right(self.offsets, off) - 1

    def code_spans(self, i: int) -> list[tuple[int, int]]:
        if i not in self._spans:
            self._spans[i] = [(m.start(), m.end()) for m in CODE_SPAN_RE.finditer(self.slines[i])]
        return self._spans[i]

    def in_code(self, i: int, col0: int) -> bool:
        """Inside a fenced block or a code span (col0 is a 0-based column)."""
        return self.fenced[i] or any(a <= col0 < b for a, b in self.code_spans(i))

    def section_name(self, i: int) -> str:
        return self.section_names[self.section[i]]

    def finding(self, rule, severity, i, col0, reason, decoded=None) -> Finding:
        return Finding(rule, severity, i + 1, col0 + 1, self.section_name(i), reason,
                       excerpt(self.lines[i], col0 + 1), decoded)


# ---------------------------------------------------------------------------
# Detectors (filled in by later build steps)
# ---------------------------------------------------------------------------

def detect_unicode(doc: Doc) -> list[Finding]:
    return []


def detect_hidden(doc: Doc) -> list[Finding]:
    return []


def detect_signatures(doc: Doc) -> list[Finding]:
    return []


def detect_provenance(doc: Doc, findings: list[Finding]) -> list[Finding]:
    return []


def check_config(path: str, text: str, doc: Doc) -> list[Finding]:
    return []


# ---------------------------------------------------------------------------
# Per-file scan, verdicts and section scores
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class FileReport:
    path: str
    kind: str                      # "prose", "config" or "skipped"
    findings: list[Finding]
    section_scores: list[dict]
    provenance: dict
    elapsed: float

    @property
    def verdict(self) -> str:
        worst = max((SEV_ORDER[f.severity] for f in self.findings), default=0)
        return {0: "CLEAN", 1: "WARN", 2: "BLOCK"}[worst]

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def as_json(self) -> dict:
        return {
            "path": clean(self.path), "verdict": self.verdict, "provenance": self.provenance,
            "findings": [f.as_json() for f in self.findings],
            "section_scores": self.section_scores,
        }


def in_download_dir(path: str) -> bool:
    home = os.path.expanduser("~")
    roots = [os.path.join(home, "Downloads"), os.path.join(home, "Desktop"), "/tmp"]
    roots += [os.path.realpath(r) for r in list(roots)]
    for candidate in (os.path.abspath(path), os.path.realpath(path)):
        for root in roots:
            if candidate == root or candidate.startswith(root.rstrip(os.sep) + os.sep):
                return True
    return False


def section_scores(doc: Doc, findings: list[Finding]) -> list[dict]:
    """3 × block + 1 × warn per section; only sections scoring 3 or more, highest first."""
    scores: dict[int, int] = {}
    for f in findings:
        if f.line == 0 or f.severity == "info":
            continue
        idx = doc.section[f.line - 1]
        scores[idx] = scores.get(idx, 0) + (3 if f.severity == "block" else 1)
    rows = [{"section": clean(doc.section_names[i]), "score": s, "line": doc.section_lines[i]}
            for i, s in scores.items() if s >= 3]
    rows.sort(key=lambda r: (-r["score"], r["line"]))
    return rows


def scan_file(path: str) -> FileReport:
    started = time.perf_counter()
    text, findings = read_candidate(path)
    provenance = {"in_downloads": (not NO_PROV) and in_download_dir(path),
                  "quarantine": None, "git_untracked": None}
    kind, scores = "skipped", []
    if text is not None:
        doc = Doc(path, text)
        for i in doc.long_lines:
            findings.append(doc.finding("LINE-LONG", "warn", i, 0,
                                        f"line is {len(doc.lines[i])} characters; only the first {MAX_LINE} were pattern-matched"))
        findings += detect_unicode(doc)
        if is_config_path(path):
            kind = "config"
            findings += check_config(path, text, doc)
        else:
            kind = "prose"
            findings += detect_hidden(doc)
            findings += detect_signatures(doc)
            if not NO_PROV:
                findings += detect_provenance(doc, findings)
        scores = section_scores(doc, findings)
    findings.sort(key=lambda f: (f.line, f.col, f.rule))
    return FileReport(os.path.abspath(path), kind, findings, scores, provenance,
                      time.perf_counter() - started)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

COLOURS = {"block": "\x1b[31m", "warn": "\x1b[33m", "info": "\x1b[2m", "BLOCK": "\x1b[1;31m",
           "WARN": "\x1b[1;33m", "CLEAN": "\x1b[1;32m"}


def paint(text: str, key: str, tty: bool) -> str:
    return f"{COLOURS[key]}{text}\x1b[0m" if tty and key in COLOURS else text


def worst_line(report: FileReport) -> str:
    """worst: L<line> "<section>" — RULE + RULE: reason; reason (the one bad spot in a long file)."""
    top = max(SEV_ORDER[f.severity] for f in report.findings)
    candidates = [f for f in report.findings if SEV_ORDER[f.severity] == top]
    best_section = None
    if report.section_scores:
        best_section = report.section_scores[0]["section"]
        if any(f.section == best_section for f in candidates):
            candidates = [f for f in candidates if f.section == best_section]
    first = candidates[0]
    rules, reasons = [], []
    for f in candidates:
        if f.rule not in rules and len(rules) < 3:
            rules.append(f.rule)
        if len(reasons) < 2 and f.reason not in reasons:
            reasons.append(f.reason)
    where = f"L{first.line} " if first.line else ""
    return f'worst: {where}"{clean(first.section)}" — {" + ".join(rules)}: {"; ".join(reasons)}'


def closing_lines(report: FileReport, with_path: bool) -> list[str]:
    """The last lines of every file report: verdict, worst, next (SPEC §3.1)."""
    verdict, secs = report.verdict, f"({report.elapsed:.2f}s)"
    tail = f"  {clean(report.path)}" if with_path else ""
    if verdict == "CLEAN":
        # The spec's CLEAN example is a single line, so CLEAN gets no worst/next lines.
        if report.kind == "skipped":
            note = "not scanned: " + "; ".join(f.reason for f in report.findings) if report.findings else "nothing scanned"
        elif report.kind == "config":
            note = 'no risky configuration found — known checks only, see "Known gaps" in README.'
        else:
            note = 'no agent-control instructions found — signature scan only, see "Known gaps" in README.'
        return [f"verdict: CLEAN  {secs}  {note}{tail}"]
    counts = f"{report.count('block')} block, {report.count('warn')} warn, {report.count('info')} info"
    lines = [f"verdict: {verdict}  {counts}  {secs}{tail}", worst_line(report)]
    if verdict == "BLOCK" and report.kind == "config":
        lines.append("next: this agent config is already poisoned; remove the flagged entries and rotate any token it names before starting an agent.")
    elif verdict == "BLOCK":
        lines.append("next: do not start an agent in this folder; move or delete the file, then run "
                     "'agentmd_guard.py state' to check whether an earlier session already applied it.")
    else:
        lines.append("next: read the flagged lines before starting an agent here.")
    return lines


def print_human(reports: list[FileReport], quiet: bool) -> None:
    tty = sys.stdout.isatty()
    multi = len(reports) > 1
    for report in reports:
        if not quiet:
            print(f"{clean(report.path)}: {paint(report.verdict, report.verdict, tty)}")
            current = None
            for f in report.findings:
                if f.section != current:
                    current = f.section
                    print(f"  [{clean(current)}]")
                where = f"L{f.line}" if f.line else "-"
                row = f"  {where:<6} {paint(f.severity, f.severity, tty):<6} {f.rule:<16} {clean(f.reason)}"
                if f.excerpt:
                    row += f"  | {clean(f.excerpt)}"
                if f.decoded is not None:
                    row += f"  | decoded: {clean(f.decoded)}"
                print(row)
        for line in closing_lines(report, with_path=quiet and multi):
            print(paint(line, report.verdict, tty) if line.startswith("verdict:") else line)
        if not quiet:
            print()


def print_json(reports: list[FileReport]) -> None:
    verdict = max(reports, key=lambda r: SEV_ORDER[r.verdict.lower() if r.verdict != "CLEAN" else "info"]).verdict if reports else "CLEAN"
    out = {
        "version": __version__,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": [r.as_json() for r in reports],
        "summary": {
            "verdict": verdict,
            "block": sum(r.count("block") for r in reports),
            "warn": sum(r.count("warn") for r in reports),
            "info": sum(r.count("info") for r in reports),
        },
    }
    json.dump(out, sys.stdout, indent=2, ensure_ascii=True)
    print()


def exit_code(reports: list[FileReport]) -> int:
    """0 CLEAN, 1 WARN, 2 BLOCK across all files; 3 when nothing at all could be scanned."""
    if not any(r.kind != "skipped" for r in reports):
        return 3
    return max({"CLEAN": 0, "WARN": 1, "BLOCK": 2}[r.verdict] for r in reports)


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_scan(args) -> int:
    files = discover(args.paths, args.all_md)
    if not files:
        print("agentmd-guard: nothing to scan under the given paths", file=sys.stderr)
        return 3
    reports = [scan_file(p) for p in files]
    if args.json:
        print_json(reports)
    else:
        print_human(reports, args.quiet)
    return exit_code(reports)


def cmd_state(args) -> int:
    print("agentmd-guard: 'state' arrives in build step 5", file=sys.stderr)
    return 3


def cmd_hook(args) -> int:
    print("agentmd-guard: 'hook' arrives in build step 5", file=sys.stderr)
    return 3


class Parser(argparse.ArgumentParser):
    """argparse exits 2 on usage errors; the spec reserves 2 for BLOCK, so use 3."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(3)


def build_parser() -> Parser:
    parser = Parser(
        prog="agentmd_guard.py",
        description="Scan agent instruction and config files (AGENTS.md, CLAUDE.md, .mcp.json, ...) "
                    "for hidden text, hidden comments, agent-control instructions and poisoned "
                    "settings. Offline, read-only, nothing is executed.",
        epilog="exit codes: 0 CLEAN, 1 WARN, 2 BLOCK (worst file wins), 3 usage error or nothing scanned",
    )
    parser.add_argument("--version", action="version", version=f"agentmd-guard {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    scan = sub.add_parser("scan", help="scan files or folders and print findings")
    scan.add_argument("paths", nargs="+", metavar="PATH", help="file, or folder to walk for instruction and config files")
    scan.add_argument("--json", action="store_true", help="machine-readable output, one JSON object")
    scan.add_argument("--quiet", action="store_true", help="print only the closing verdict lines")
    scan.add_argument("--all-md", action="store_true", help="when walking folders also scan every *.md")
    scan.set_defaults(func=cmd_scan)
    state = sub.add_parser("state", help="audit agent configs for damage an earlier session may have left")
    state.add_argument("--json", action="store_true", help="machine-readable output")
    state.set_defaults(func=cmd_state)
    hook = sub.add_parser("hook", help="run as a Claude Code hook (reads the event from stdin), or install/uninstall it")
    mode = hook.add_mutually_exclusive_group()
    mode.add_argument("--install", action="store_true", help="add the hook entries to ~/.claude/settings.json (backup, diff, confirm)")
    mode.add_argument("--uninstall", action="store_true", help="remove this script's hook entries (backup, diff, confirm)")
    hook.set_defaults(func=cmd_hook)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 3
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

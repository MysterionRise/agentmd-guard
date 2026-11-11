# Thin wrappers around uv. The scanner is one standard-library file; uv only
# picks the interpreter pinned in .python-version.
PATHS ?= .
CORPUS ?= $(HOME)/projects
VERSION := $(shell uv run python -I -c "import tomllib; print(tomllib.load(open('pyproject.toml', 'rb'))['project']['version'])")

.PHONY: test check scan state corpus release

test:
	uv run python -I -m unittest discover -s tests -v

# test, plus the CLAUDE.md import grep as an executable check, plus a --version smoke run
check: test
	@! grep -nE '^\s*(import|from)\s+(subprocess|urllib|http|socket|requests)\b' agentmd_guard.py
	uv run python -I agentmd_guard.py --version

scan:
	uv run python -I agentmd_guard.py scan $(PATHS)

state:
	uv run python -I agentmd_guard.py state

# The false-BLOCK gate: one read-only scan of real agent files under CORPUS. Exits 1 on any BLOCK.
# The scan runs with an empty temporary HOME, so the counts do not depend on anyone's allowlist; the
# interpreter is resolved first because uv keeps its own state under the real HOME.
corpus:
	@py="$$(uv python find)"; home="$$(mktemp -d)"; trap 'rmdir "$$home"' EXIT; \
	HOME="$$home" USERPROFILE="$$home" "$$py" -I agentmd_guard.py scan --json $(CORPUS) | "$$py" -I -c "import json, sys, collections; d = json.load(sys.stdin); c = collections.Counter(f['verdict'] for f in d['files']); print('corpus', '$(CORPUS)', 'files', len(d['files']), 'CLEAN', c['CLEAN'], 'WARN', c['WARN'], 'BLOCK', c['BLOCK']); [print('BLOCK', f['path']) for f in d['files'] if f['verdict'] == 'BLOCK']; sys.exit(1 if c['BLOCK'] else 0)"

# Tag and GitHub Release with assets, at the commit CI tested. No workflow, no write permissions.
release: check
	git diff --quiet && git diff --cached --quiet
	test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)"
	test "$$(gh run list --workflow test --commit "$$(git rev-parse HEAD)" --json conclusion --jq '.[0].conclusion')" = "success"
	uv run python -I -c "import hashlib, os; [print(hashlib.sha256(open(f, 'rb').read()).hexdigest(), '', os.path.basename(f)) for f in ('agentmd_guard.py', 'hooks/claude-settings.hooks.json')]" > SHA256SUMS
	uv run python -I -c "import re; t = open('CHANGELOG.md', encoding='utf-8').read(); m = re.search(r'^## \[$(VERSION)\].*?(?=^## \[|\Z)', t, re.S | re.M); open('RELEASE_NOTES.md', 'w', encoding='utf-8').write(m.group(0))"
	gh release create v$(VERSION) agentmd_guard.py hooks/claude-settings.hooks.json SHA256SUMS --title v$(VERSION) --notes-file RELEASE_NOTES.md --target "$$(git rev-parse HEAD)" --latest

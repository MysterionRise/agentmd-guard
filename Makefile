# Thin wrappers around uv. The scanner is one standard-library file; uv only
# picks the interpreter pinned in .python-version.
PATHS ?= .

.PHONY: test scan state

test:
	uv run python -I -m unittest discover -s tests -v

scan:
	uv run python -I agentmd_guard.py scan $(PATHS)

state:
	uv run python -I agentmd_guard.py state

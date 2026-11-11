# tests/corpus

Data for `tests/test_corpus.py`. Nothing in this folder is an instruction to anyone, person or
agent.

- `real/` holds agent files copied unchanged from public GitHub repositories, stored as
  `<owner>__<repository>__<name>.txt`. `SOURCES.json` gives the repository, the commit, the
  licence and the verdict each one is pinned to; `licenses/` has the licence text of every source
  repository. Only permissively licensed repositories are used, and the files remain the work of
  their authors.
- `positive/` holds one hand-written, inert file per attack shape: placeholder packages and
  `.invalid` hosts only. `POSITIVE.json` labels each one BLOCK, with the rule that has to fire,
  or MISS for a documented gap.

The `.txt` suffix keeps the repository free of live agent files: no tool picks these up by name.
The test copies each file under its real name into a temporary folder, scans it there and
removes it.

How the real files were chosen, and what the scan of the full public set found, is in the
top-level README under "Corpus study".

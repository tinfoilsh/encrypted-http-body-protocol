# docs/site

A static site generated from the tree, so it cannot drift: `python3 docs/site/build.py`
renders five pages into `docs/site/_build/` (gitignored) and `--serve` serves them on
127.0.0.1. Every excerpt and table is read from `SPEC.md`, the `docs/*.md` documents, the
Dafny files and `conformance/tools/check.py` at build time. Needs `markdown` and `pygments`
(the conformance venv); `conformance/tools/tests/test_site.py` builds it and checks its links.

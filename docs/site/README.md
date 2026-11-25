# docs/site

A static site generated from the tree, so it cannot drift: `python3 docs/site/build.py`
renders into `docs/site/_build/` (gitignored) and `--serve` serves it on 127.0.0.1. Plain
HTML, `site.css`, `site.js` (no framework): the search box reads `search.json`, a deep link
(`#rule-5.3.2`, `#decl-EHBPEvents.Step`) opens its collapsed ancestors, `j`/`k` move between
rule panels, `/` focuses the search.

Pages: the home page with the bill of trust (every layer, who wrote it, how it is verified,
what checks it; computed at build time); one page per component (`std`, every `Kit.*`
module, every core: a core whose Dafny files do not exist yet is listed as spec-only); one
rules page per specification, with a panel per numbered rule: the rule text, the Dafny the
lemma references (resolved with `conformance/tools/gen/prune.py`'s parser), the lemma with
its body collapsed, the residual (the fixture the rule table names, plus native lines that
the `RESIDUAL` patterns in `build.py` locate) and the fixtures citing the rule number; one
page per port; conformance. EHBP's rules are the rows of `docs/core.md`'s rule table,
numbered `section.k` in table order (`SPEC.md` numbers sections, not rules); the Sigstore
and verifier rules are the `S.T.N` paragraphs of their specifications. A rule with no lemma,
test or fixture says "not yet proved". Source links pin the commit the site was built from.

Needs `markdown` and `pygments` (the conformance venv: `conformance/.venv/bin/python
docs/site/build.py`); `conformance/tools/tests/test_site.py` builds it and checks that no
template leaks, every local link and anchor resolves, every rule has a panel and the search
index is valid. `build.py` also writes `report.json` with the per-spec link counts.

GitHub Pages: `.github/workflows/pages.yml` builds and deploys the site on every push to
`main` and `feat/dafny-core`. Enable it once in the repository settings, Pages, with
"GitHub Actions" as the source; the site is then at `https://<owner>.github.io/<repo>/`.

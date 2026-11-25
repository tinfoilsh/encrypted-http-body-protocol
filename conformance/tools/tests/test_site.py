"""docs/site/build.py renders the site from the tree: nothing leaks from the
templates (a `None`, a stray brace outside code), every local link and anchor
resolves, every numbered rule of every specification has a panel, and the
search index is valid JSON whose every URL resolves."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPECS = {"ehbp": "SPEC.md", "sigstore": "sigstore/SPEC.md", "verifier": "verifier/SPEC.md"}


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    subprocess.run([sys.executable, str(ROOT / "docs/site/build.py"), "--out", str(out)], check=True, cwd=ROOT)
    return {p.stem: p.read_text() for p in out.glob("*.html")} | {"search.json": (out / "search.json").read_text()}


def ids_of(site):
    return {p: set(re.findall(r'id="([^"]+)"', t)) for p, t in site.items() if p != "search.json"}


def test_no_template_leaks(site):
    for name, text in site.items():
        if name == "search.json":
            continue
        outside_code = re.sub(r'<div class="ruletext">.*?</div>', "", text, flags=re.S)  # a rule's own text: spec prose, braces and all
        outside_code = re.sub(r"<(pre|code|blockquote|q)\b.*?</\1>", "", outside_code, flags=re.S)  # quoted spec or source text
        assert not re.search(r"\bNone\b|[{}]", outside_code), name


def test_local_links_resolve(site):
    ids = ids_of(site)
    for name, text in site.items():
        if name == "search.json":
            continue
        for href in re.findall(r'href="([^"]+)"', text):
            if href.startswith(("http", "file:")):
                continue
            target, _, anchor = href.partition("#")
            page = target.removesuffix(".html") or name
            assert page in ids or target in ("site.css", "site.js"), f"{name}: {href}"
            assert not anchor or anchor in ids[page], f"{name}: {href}"


def test_every_rule_has_a_panel(site):
    ids = ids_of(site)
    core = (ROOT / "docs/core.md").read_text()
    rows = core[core.index("| SPEC | Rule | Proof |"):].split("\n\n")[0].splitlines()[2:]
    assert len(rows) == len([i for i in ids["spec-ehbp"] if i.startswith("rule-")])
    for key, spec in SPECS.items():
        if key == "ehbp":
            continue
        numbers = re.findall(r"(?:^|\n\n)(\d+\.\d+\.\d+(?:\.\d+)?) ", (ROOT / spec).read_text())
        missing = [n for n in numbers if f"rule-{n}" not in ids[f"spec-{key}"]]
        assert not missing, f"{key}: {missing[:10]}"


def test_search_index(site):
    ids = ids_of(site)
    index = json.loads(site["search.json"])
    assert index and all({"kind", "id", "title", "text", "url"} <= set(e) for e in index)
    for e in index:
        page, _, anchor = e["url"].partition("#")
        assert anchor in ids[page.removesuffix(".html")], e["url"]

"""docs/site/build.py renders the five pages from the tree: nothing leaks from the
templates (a `None`, a stray brace outside code) and every local link and anchor resolves."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PAGES = ["index", "spec", "core", "bridge", "conformance"]


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    subprocess.run([sys.executable, str(ROOT / "docs/site/build.py"), "--out", str(out)], check=True, cwd=ROOT)
    return {p: (out / f"{p}.html").read_text() for p in PAGES}


def test_no_template_leaks(site):
    for name, text in site.items():
        outside_code = re.sub(r"<(pre|code)\b.*?</\1>", "", text, flags=re.S)
        assert not re.search(r"\bNone\b|[{}]", outside_code), name


def test_local_links_resolve(site):
    ids = {p: set(re.findall(r'id="([^"]+)"', t)) for p, t in site.items()}
    for name, text in site.items():
        for href in re.findall(r'href="([^"]+)"', text):
            if href.startswith(("http", "file:")):
                continue
            target, _, anchor = href.partition("#")
            page = target.removesuffix(".html") or name
            assert page in site or target == "site.css", f"{name}: {href}"
            assert not anchor or anchor in ids[page], f"{name}: {href}"

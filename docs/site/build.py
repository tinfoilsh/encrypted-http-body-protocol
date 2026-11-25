#!/usr/bin/env python3
"""Render the EHBP documentation site from the tree, so it cannot drift:

    build.py [--out DIR] [--serve]      default DIR docs/site/_build

Every excerpt is copied from the source files at build time; every table comes
from SPEC.md, the documents under docs/ or conformance/tools/check.py."""
from __future__ import annotations

import functools
import html
import http.server
import json
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import markdown
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexer import RegexLexer
from pygments.lexers import get_lexer_by_name
from pygments.token import Comment, Keyword, Name, Number, String, Text

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "conformance/tools"))
import check  # noqa: E402  (RESIDUES, ROLES, SECTIONS, LANGS, spec_rows: the gate's own tables)

# Source links pin the commit the site was built from, so they never go stale.
GH = "https://github.com/tinfoilsh/encrypted-http-body-protocol/blob/" + subprocess.run(
    ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
PAGES = [("index", "Overview"), ("spec", "Specification to Dafny"), ("core", "The core"),
         ("bridge", "The bridge"), ("conformance", "Conformance")]
LEXER_OF = {"go": "go", "python": "python", "js": "typescript", "rust": "rust", "kotlin": "kotlin", "swift": "swift"}
NORMATIVE = re.compile(r"\b(MUST NOT|MUST|SHOULD NOT|SHOULD|SHALL|MAY)\b")


class DafnyLexer(RegexLexer):
    """Pygments has no Dafny lexer; keywords, comments, strings and attributes suffice here."""
    name = "dafny"
    tokens = {"root": [
        (r"//.*", Comment), (r"/\*[\s\S]*?\*/", Comment), (r'"(?:\\.|[^"\\])*"', String),
        (r"\{:\w+[^}]*\}", Name.Decorator),
        (r"\b(lemma|predicate|function|method|datatype|trait|module|import|opened|ensures|requires|decreases|reads|"
         r"ghost|match|case|if|then|else|forall|exists|var|const|type|returns|assert|while|return|true|false)\b", Keyword),
        (r"\d+", Number), (r"[A-Za-z_]\w*", Name), (r"\s+", Text), (r".", Text)]}


# --- readers ------------------------------------------------------------------

@functools.cache
def read(rel: str) -> str:
    return (ROOT / rel).read_text()


def lines(rel: str) -> list[str]:
    return read(rel).split("\n")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def table(text: str, header: str) -> list[list[str]]:
    """The rows (cells, pipe-split) of the markdown table whose header line starts with `header`."""
    block = text[text.index(header):].split("\n\n")[0].splitlines()[2:]
    return [[c.strip() for c in re.split(r"(?<!\\)\|", row)[1:-1]] for row in block]


def section(text: str, heading: str) -> str:
    """The body of a markdown section up to the next heading of the same or a higher level."""
    level = heading.split(" ")[0]
    m = re.search(rf"^{re.escape(heading)}[^\n]*\n(.*?)(?=^#{{1,{len(level)}}} |\Z)", text, re.M | re.S)
    return m.group(1).strip()


def fenced(text: str) -> list[str]:
    return re.findall(r"^```\w*\n(.*?)^```", text, re.M | re.S)


def paragraphs(text: str) -> list[str]:
    """Blank-line separated paragraphs; a list item is a paragraph of its own."""
    return [p.strip() for p in re.split(r"\n\s*\n|\n(?=\s*(?:[-*]|\d+\.)\s)", text) if p.strip()]


def links(md: str) -> str:
    """Relative links of the documents under docs/ point at the GitHub tree."""
    return re.sub(r"\]\((?!https?:)(\.\./)?([^)]+)\)", lambda m: f"]({GH}/{'' if m.group(1) else 'docs/'}{m.group(2)})", md)


def prose(md: str) -> str:
    return markdown.markdown(links(md), extensions=["fenced_code"])


def inline(md: str) -> str:
    return re.sub(r"^<p>|</p>$", "", prose(md.replace("\\|", "|")).strip())


def rows(cells: list[list[str]], head: list[str] | None = None, cell=inline) -> str:
    h = "".join(f"<th>{c}</th>" for c in head or [])
    body = "".join("<tr>" + "".join(f"<td>{cell(c)}</td>" for c in r) + "</tr>" for r in cells)
    return f"<table>{'<tr>' + h + '</tr>' if h else ''}{body}</table>"


# --- excerpts -----------------------------------------------------------------

def span(rel: str, start: int) -> tuple[int, int, int]:
    """1-based (start, head_end, end) of the declaration at 0-based line `start`: a datatype
    ends at the blank line; a braced declaration ends at its matching brace, its head on the
    line before the opening one (the whole line for a one-liner)."""
    ls = lines(rel)
    if ls[start].lstrip().startswith("datatype"):
        end = next(i for i in range(start, len(ls)) if not ls[i].strip())
        return start + 1, end, end
    depth, opened = 0, None
    for i in range(start, len(ls)):
        code = re.sub(r"\{:[^}]*\}", "", ls[i].split("//")[0])
        if "{" in code and opened is None:
            opened = i
        depth += code.count("{") - code.count("}")
        if opened is not None and depth == 0:
            return start + 1, (opened if opened > start else i) + 1, i + 1
    raise ValueError(f"{rel}:{start + 1}: unterminated declaration")


def decl(rel: str, name: str) -> tuple[int, int, int]:
    pat = re.compile(rf"^\s*(?:ghost )?(?:lemma|predicate|function|method|datatype|trait)\s+(?:\{{:[^}}]*\}}\s*)*{re.escape(name)}\b")
    return span(rel, next(i for i, l in enumerate(lines(rel)) if pat.match(l)))


def code(rel: str, start: int, end: int, lang: str = "dafny") -> str:
    lexer = DafnyLexer() if lang == "dafny" else get_lexer_by_name(lang)
    text = "\n".join(lines(rel)[start - 1:end])
    return highlight(text, lexer, HtmlFormatter(linenos="inline", linenostart=start, cssclass="hl"))


def excerpt(rel: str, start: int, end: int, lang: str = "dafny", body: tuple[int, int] | None = None, open_: bool = True) -> str:
    """A source excerpt with line numbers and links; `body` (start, end) is collapsed under <details>."""
    where = f"{rel}#L{start}-L{end}"
    head = f'<div class="src"><a href="{GH}/{rel}#L{start}-L{end}">{where}</a> <a class="local" href="file://{ROOT}/{rel}">local</a></div>'
    main = code(rel, start, body[0] - 1 if body else end, lang)
    if body and body[0] <= body[1]:
        main += f"<details><summary>body, L{body[0]}-L{body[1]}</summary>{code(rel, body[0], body[1], lang)}</details>"
    if not open_:
        return f'<details class="excerpt"><summary>{where}</summary>{head}{main}</details>'
    return f'<div class="excerpt">{head}{main}</div>'


def declaration(rel: str, name: str, body: bool = True, **kw) -> str:
    start, head_end, end = decl(rel, name)
    if head_end == end or not body:
        return excerpt(rel, start, head_end, **kw)
    return excerpt(rel, start, end, body=(head_end + 1, end), **kw)


# --- parsers --------------------------------------------------------------------

def spec_sections() -> list[dict]:
    """SPEC.md's numbered sections in order: number, title, level and the normative sentences."""
    out, text = [], read("SPEC.md")
    for m in re.finditer(r"^(#{2,4}) (\d[\d.]*?)\.?\s+(.+?)$\n(.*?)(?=^#{2,4} |\Z)", text, re.M | re.S):
        body = re.sub(r"^```.*?^```", "", m.group(4), flags=re.M | re.S)
        sentences = [s.strip() for p in paragraphs(body) for s in re.split(r"(?<=[.;])\s+(?=[A-Z`(])", " ".join(l.strip() for l in p.splitlines()))]
        out.append({"number": m.group(2), "title": m.group(3), "level": len(m.group(1)), "line": text[:m.start()].count("\n") + 1,
                    "normative": [re.sub(r"^(?:[-*]|\d+\.)\s+", "", s) for s in sentences if NORMATIVE.search(s)]})
    return out


def spec_lemmas() -> list[dict]:
    """Every `Spec_*` lemma of spec_rules.dfy with the rule it quotes (the comment above it)."""
    rel, out, ls = "dafny/spec_rules.dfy", [], lines("dafny/spec_rules.dfy")
    for i, l in enumerate(ls):
        m = re.match(r"\s*lemma\s+(?:\{:[^}]*\}\s*)*(Spec_(\d+(?:_\d+)*)_\w+)", l)
        if not m:
            continue
        j = i
        while j > 0 and ls[j - 1].strip().startswith("//"):
            j -= 1
        quote = " ".join(x.strip()[2:].strip() for x in ls[j:i])
        start, head_end, end = span(rel, i)
        out.append({"name": m.group(1), "number": m.group(2).replace("_", "."), "quote": quote,
                    "html": excerpt(rel, start, end, body=(head_end + 1, end)) if head_end < end else excerpt(rel, start, head_end)})
    return out


def residue_sections(lang: str) -> list[tuple[str, int, int]]:
    """(section, first line, last line) of the six residue sections, from the header comments."""
    rel = check.RESIDUES[lang][0]
    starts = {}
    for i, l in enumerate(lines(rel), 1):
        if (m := re.match(r"\s*(?://|#)\s*(%s):" % "|".join(check.SECTIONS), l)) and m.group(1) not in starts:
            starts[m.group(1)] = i
    ends = list(starts.values())[1:] + [len(lines(rel))]
    return [(s, starts[s], e - 1 if e != ends[-1] else e) for s, e in zip(starts, ends)]


def fixtures() -> dict[str, list[str]]:
    return {p.stem: [f["id"] for f in json.loads(p.read_text())] for p in sorted((ROOT / "test-vectors/conformance").glob("*.json"))}


def proof_cell(cell: str, family_of: dict[str, str]) -> str:
    out = re.sub(r"<code>(Spec_\w+)</code>", r'<a href="#\1"><code>\1</code></a>', inline(cell))
    return re.sub(r"<code>([\w-]+)</code>", lambda m: f'<a href="{GH}/test-vectors/conformance/{family_of[m.group(1)]}.json"><code>{m.group(1)}</code></a>'
                  if m.group(1) in family_of else m.group(0), out)


# --- pages ------------------------------------------------------------------------

def page(name: str, title: str, body: str) -> str:
    nav = "".join(f'<a href="{p}.html"{" class=active" if p == name else ""}>{t}</a>' for p, t in PAGES)
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<title>EHBP: {title}</title><link rel="stylesheet" href="site.css"></head><body><nav><b>EHBP</b>{nav}</nav>'
            f'<main><p class="stamp">generated from the tree at {SHA} on {TODAY}; <code>python3 docs/site/build.py</code></p>'
            f'<h1>{title}</h1>{body}<footer>The long form is <a href="{GH}/docs/WALKTHROUGH.md">docs/WALKTHROUGH.md</a>.</footer></main></body></html>')


def index() -> str:
    walk, core = read("docs/WALKTHROUGH.md"), read("docs/core.md")
    fam = fixtures()
    tests = len(re.findall(r"\{:test\}", read("dafny/ehbp_tests.dfy")))
    lemmas = len(re.findall(r"^\s*lemma\s+(?:\{:[^}]*\}\s*)*Spec_", read("dafny/spec_rules.dfy"), re.M))
    props = re.findall(r"^(\d+)\.\s+(.*?)(?=^\d+\.\s|\Z)", section(walk, "## 3. The proofs").split("The ten properties")[1].split("\n\n")[1], re.M | re.S)
    langs = "".join(f"<span>{l}</span>" for l in check.LANGS)
    diagram = f"""<div class="diagram">
<div class="box"><b>SPEC.md</b><small>{len(check.spec_rows())} normative rules</small></div><span class="arrow">&rarr;</span>
<div class="box"><b>verified core</b><small>Dafny: <code>Step</code> / <code>ServerStep</code><br>every rule a <code>Spec_*</code> lemma</small></div><span class="arrow">&harr;</span>
<div class="box"><b>actions / events</b><small>tags, ints, bytes, strings, header lists</small></div><span class="arrow">&harr;</span>
<div class="box"><b>residue, per language</b><small>five crypto primitives<br>one HTTP transaction<br>a mutex around the session</small><div class="langs">{langs}</div></div>
</div>"""
    numbers = (f"<ul class=numbers><li>{len(check.LANGS)} ports, one residue each</li><li>{len(check.spec_rows())} rule rows, {lemmas} <code>Spec_*</code> lemmas</li>"
               f"<li>{tests} Dafny <code>{{:test}}</code> drivers</li><li>{sum(map(len, fam.values()))} fixtures in {len(fam)} families</li></ul>")
    plist = "".join(f'<li><a href="core.html#prop-{n}">{re.sub(r"</?a\b[^>]*>", "", inline(t))}</a></li>' for n, t in props)
    return (prose(section(walk, "## 1. What EHBP is")) + diagram + "<h2>Trust boundary</h2>" + prose(section(core, "### What is not proven"))
            + "<h2>The ten properties</h2><ol>" + plist + "</ol><h2>Numbers, counted from the tree</h2>" + numbers)


def spec() -> str:
    walk, core = read("docs/WALKTHROUGH.md"), read("docs/core.md")
    dafny_of = {r[0].split(" ")[0]: r[1] for r in table(walk, "| SPEC | Dafny |")}
    rules = table(core, "| SPEC | Rule | Proof |")
    lemmas, family_of = spec_lemmas(), {f: fam for fam, ids in fixtures().items() for f in ids}
    findings = {m.group(1): m.group(0) for m in re.finditer(r"^Finding \((\d[\d.]*)\).*?(?=\n\n)", core, re.M | re.S)}
    out, numbers = [], [s["number"] for s in spec_sections()]
    for s in spec_sections():
        n = s["number"]
        out.append(f'<h{s["level"]} id="s-{n}"><a href="{GH}/SPEC.md#L{s["line"]}">{n}</a> {html.escape(s["title"])}</h{s["level"]}>')
        out.append("<ul class=normative>" + "".join(f"<li>{inline(x)}</li>" for x in s["normative"]) + "</ul>" if s["normative"] else "<p class=muted>No normative sentence.</p>")
        mine = [r for r in rules if r[0] == n]
        if n in dafny_of:
            out.append(f"<p><b>Dafny:</b> {inline(dafny_of[n])}</p>")
        if mine:
            out.append("<p><b>Rules:</b></p>" + rows([[r[1], r[2]] for r in mine], ["Rule", "Proof"], cell=lambda c: proof_cell(c, family_of)))
        for lm in (l for l in lemmas if l["number"] == n):
            out.append(f'<div class="lemma" id="{lm["name"]}"><p><code>{lm["name"]}</code> <q>{html.escape(lm["quote"])}</q></p>{lm["html"]}</div>')
        if n in findings:
            out.append(f'<p class="finding">{inline(findings[n])}</p>')
        if not mine and n not in dafny_of:
            out.append("<p class=muted>" + ("Covered by its subsections." if any(k != n and k.startswith(n + ".") for k in numbers if k in dafny_of or any(r[0] == k for r in rules))
                                            else "No mapping: not decidable in the core; see conformance.") + "</p>")
    return "".join(out)


def core() -> str:
    doc, ev, sv = read("docs/core.md"), "dafny/ehbp_events.dfy", "dafny/ehbp_server.dfy"
    out = [rows(table(doc, "| File | Role | Translated into |"), ["File", "Role", "Translated into"])]
    out.append("<h2>Events and actions</h2>" + excerpt(ev, decl(ev, "Stream")[0], decl(ev, "Action")[2]))
    out.append("<h2>Step and ServerStep</h2>" + declaration(ev, "Step", body=False) + declaration(sv, "ServerStep", body=False))
    out.append("<h2>The contracts</h2>" + excerpt(ev, decl(ev, "Terminal")[0], decl(ev, "NoEmit")[2]) + declaration(ev, "Contract") + declaration(ev, "Ending")
               + excerpt(sv, decl(sv, "Inv")[0], decl(sv, "TerminalLast")[2]) + declaration(sv, "Contract"))
    out.append("<h2>The ten properties</h2>")
    for p in paragraphs(section(doc, "### The ten properties, in plain words")):
        if not (m := re.match(r"\*\*(\d+)\. (.+?)\*\*\s*(.*)", p, re.S)):
            continue
        n, title, rest = m.groups()
        names = [x for x in dict.fromkeys(re.findall(r"`(\w+)`", rest)) if not x.startswith("Spec_")]
        shown, files = [], (sv,) if "ehbp_server" in rest and "ehbp_events" not in rest else (ev, sv)
        for rel in files:
            for x in names:
                if re.search(rf"^\s*(?:ghost )?(?:lemma|predicate)\s+(?:\{{:[^}}]*\}}\s*)*{x}\b", read(rel), re.M):
                    shown.append(declaration(rel, x, open_=rel == files[0] and x == names[0]))
        rest = re.sub(r"<code>(Spec_\w+)</code>", r'<a href="spec.html#\1"><code>\1</code></a>', inline(rest))
        out.append(f'<div class="prop" id="prop-{n}"><h3>{n}. {inline(title)}</h3><p>{rest}</p>{"".join(shown)}</div>')
    out.append("<h2>What is not proven</h2>" + prose(section(doc, "### What is not proven")))
    return "".join(out)


def bridge() -> str:
    ports, gen, ev = read("docs/ports.md"), read("docs/generated.md"), "dafny/ehbp_events.dfy"
    loop, dispatch = fenced(section(ports, "## 2. The pump"))[:2]
    out = [f"<h2>The pump</h2><pre>{html.escape(loop)}</pre>", declaration(ev, "Performer"),
           f"<p><code>Perform</code> dispatches:</p><pre>{html.escape(dispatch)}</pre>",
           f"<p>On <code>Perform</code>: {', '.join(sorted(check.ON_PERFORM))}; a hand-written <code>perform</code>: {', '.join(sorted(set(check.LANGS) - check.ON_PERFORM))}.</p>"]
    secs = {lang: {s: (a, b) for s, a, b in residue_sections(lang)} for lang in check.LANGS}
    cells = "".join("<tr><th>" + s + "</th>" + "".join(f"<td>{excerpt(check.RESIDUES[l][0], *secs[l][s], LEXER_OF[l], open_=s == 'http')}</td>" for l in check.LANGS) + "</tr>" for s in check.SECTIONS)
    out.append("<h2>The six residues, section by section</h2><table class=residues><tr><th></th>" + "".join(f"<th>{l}<br><small>{check.RESIDUES[l][0]}</small></th>" for l in check.LANGS) + f"</tr>{cells}</table>")
    out.append("<h2>The API surface</h2>" + rows(table(ports, "| Entry point | Contract |"), ["Entry point", "Contract"]))
    head = [c.strip() for c in re.split(r"(?<!\\)\|", ports[ports.index("| Member |"):].splitlines()[0])[1:-1]]
    out.append(rows(table(ports, "| Member |"), head))
    out.append(f'<h2>Generated regions</h2><p>What <code>gen.py</code> renders per port (<a href="{GH}/docs/generated.md">generated.md</a>):</p>'
               + rows([[r[0], r[2], r[3]] for r in table(gen, "| Target | Source |")], ["Target", "Output", "Languages"]))
    return "".join(out)


def conformance() -> str:
    walk, conf = read("docs/WALKTHROUGH.md"), read("docs/conformance.md")
    fam = fixtures()
    sections = re.findall(r"^(\w+)\s{2,}(.+?)(?=^\w+\s{2,}|\Z)", check.__doc__.split("\n\n", 1)[1], re.M | re.S)
    return ("<h2>The oracle and the harness</h2>" + prose(section(walk, "## 7. Conformance"))
            + "<h2>Fixture families</h2>" + rows([[f"[`{f}.json`]({GH}/test-vectors/conformance/{f}.json)", str(len(ids))] for f, ids in fam.items()], ["Family", "Fixtures"])
            + f"<h2>The harness</h2><pre>{html.escape(fenced(section(conf, '## Running'))[0])}</pre>"
            + "<h2>check.py</h2>" + rows([[f"`{n}`", " ".join(d.split())] for n, d in sections], ["Section", "Checks"])
            + "<h2>How to review a change</h2>" + prose(section(walk, "## 8. How to review a change")))


def build(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy(Path(__file__).with_name("site.css"), out / "site.css")
    for name, title in PAGES:
        (out / f"{name}.html").write_text(page(name, title, globals()[name]()))


SHA, TODAY = git("rev-parse", "--short", "HEAD"), date.today().isoformat()

if __name__ == "__main__":
    argv = sys.argv[1:]
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else Path(__file__).with_name("_build")
    build(out)
    print(f"built {len(PAGES)} pages into {out}")
    if "--serve" in argv:
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(out))
        try:
            server = http.server.HTTPServer(("127.0.0.1", 8765), handler)
        except OSError:
            server = http.server.HTTPServer(("127.0.0.1", 0), handler)
        print(f"serving on http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()

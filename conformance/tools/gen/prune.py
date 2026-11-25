"""Reachability over the Dafny sources (dafny/*.dfy, the kit under dafny/kit
and the vendored dafny/std): which compiled declarations the translated
bundles need.

Every source is cut into declarations (module, name, kind, ghost or
compiled, the lines it spans with its doc comment, the identifiers its text
references: plain names resolved through the module's opened imports,
`Alias.Name` through its imports, `value.Name` to datatype members of that
name). The closure from the roots (`ROOTS`: what the ports call on the
bundles, ports.md section 3, plus every `{:test}` method and `Main` for
the test and fixture programs) through compiled declarations is what a
translation needs; a compiled declaration outside it is dead code the
bundles still carry. `dafny/std/KEEP` is the closure through every
declaration (lemmas and ghost functions a kept proof names included) of
everything our sources reference, and `--std` rewrites the vendored copies
to that list (dafny/std/sync.sh runs it after copying from the tag).

    dafny/prune.py          the reachability report per file (exit 1 on dead code or a stale KEEP)
    dafny/prune.py --keep   write dafny/std/KEEP
    dafny/prune.py --std    prune dafny/std to KEEP (idempotent)"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import ROOT, ffi

KIT = ["dafny/kit/Bytes.dfy", "dafny/kit/Hex.dfy", "dafny/kit/Utf8.dfy", "dafny/kit/Json.dfy", "dafny/kit/Hkdf.dfy",
       "dafny/kit/Base64.dfy", "dafny/kit/Utf8Strict.dfy", "dafny/kit/Jcs.dfy", "dafny/kit/Der.dfy", "dafny/kit/Merkle.dfy", "dafny/kit/Time.dfy", "dafny/kit/Pattern.dfy"]
OURS = KIT + ["dafny/ehbp.dfy", "dafny/ehbp_events.dfy", "dafny/ehbp_server.dfy", "dafny/sigstore.dfy"]
PROGRAMS = ["dafny/ehbp_tests.dfy", "dafny/kit_tests.dfy", "dafny/fixtures.dfy", "dafny/spec_rules.dfy",
            "dafny/sigstore_tests.dfy", "dafny/sigstore_rules.dfy", "dafny/sigstore_main.dfy"]
STD = ["dafny/std/Wrappers.dfy", "dafny/std/BoundedInts.dfy", "dafny/std/Math.dfy", "dafny/std/Relations.dfy", "dafny/std/Collections/Seq.dfy", "dafny/std/Base64.dfy"]
KEEP = ROOT / "dafny/std/KEEP"

# What the ports call on the bundles besides the C ABI ops (ffi.OPS) and the
# types that cross it (ffi.ROOTS): the entry points of core.md section 2, the
# pump (Perform whole, or KindOf with PerformCrypto and PerformSession where
# the HTTP cases are hand-written), what the native files and shims construct
# or inspect, and what the port tests drive (Go's native_test steps HpkeStep
# directly).
ENTRY = {
    "Kit.Bytes": ["Ascii"],
    "Kit.Hkdf": ["Extract", "Expand", "JobStep"],
    "EHBP": ["RequestFrameBytes", "ComputeNonce", "ValidToken", "Codes", "ValidateRequest", "OriginUrl",
             "KeyLength", "NonceLength", "ResponseKeyLabel", "ResponseNonceLabel", "ResponseNonceLength", "ExportLabel", "HpkeRequestInfo"],
    "EHBPEvents": ["Step", "Perform", "KindOf", "PerformCrypto", "PerformSession", "Initial", "ResponseOnly", "DecryptStart", "DeriveStart", "KeysOf", "NoOrigin",
                   "JobAction", "Push", "Finish",
                   "HpkeStep", "SenderStart", "SealAction", "OpenAction"],
    "EHBPServer": ["ServerInitial", "ServerStep", "SPerform"],
    # The Sigstore core (docs/sigstore.md): the entry point, the codes and what a caller builds or reads.
    "Sigstore": ["Verify", "CodeString", "Codes", "Policy", "ArtifactInput", "Verified", "SigFault", "Crypto"],
}
COMPILED = {"function", "predicate", "method", "const", "datatype", "newtype", "trait", "class"}
HEADER = re.compile(r"^\s*((?:(?:ghost|opaque|static|twostate|least|greatest|abstract)\s+)*)"
                    r"(datatype|codatatype|type|newtype|const|function|predicate|lemma|method|trait|class|iterator|export)\b(?:\s+method\b)?\s*(.*)$")  # an export set is a declaration nothing references: --std drops it and the kit imports the module whole
IMPORT = re.compile(r"^\s*import\s+(opened\s+)?(?:(\w+)\s*=\s*)?([\w.]+)")
NAME = re.compile(r"[A-Za-z_][\w']*")
CHAIN = re.compile(r"(\.?)([A-Za-z_][\w']*(?:\.[A-Za-z_][\w']*)*)")  # a leading dot: `x[i].Name`, a member access
FAILURE_MEMBERS = ["IsFailure", "PropagateFailure", "Extract"]  # what `:-` elaborates to


@dataclass
class Decl:
    module: str
    name: str
    kind: str
    ghost: bool
    file: str
    start: int  # first line (its doc comment included), 0-based
    end: int = 0  # last line, inclusive
    parent: str | None = None  # the datatype, trait or class of a member
    ctors: list[str] = field(default_factory=list)
    test: bool = False
    text: str = ""  # the scrubbed declaration, without the comment

    @property
    def key(self) -> str:
        return f"{self.module}.{self.parent + '.' if self.parent else ''}{self.name}"

    @property
    def compiled(self) -> bool:
        return self.kind in COMPILED and not self.ghost


@dataclass
class Module:
    name: str
    imports: dict[str, str] = field(default_factory=dict)  # alias -> full name
    opened: list[str] = field(default_factory=list)


def scrub(text: str, blocks: list[tuple[int, int]] | None = None) -> str:
    """The text with comments, string and character literals and attributes
    blanked (newlines kept), so braces and names are structural; `blocks`
    collects the (first, last) line of every block comment."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            if blocks is not None:
                blocks.append((text.count("\n", 0, i), text.count("\n", 0, j)))
        elif c == '"' or text.startswith('@"', i):
            j = i + (2 if c == "@" else 1)
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" and c != "@" else 1
            j += 1
        elif c == "'" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_'")) and (m := re.match(r"'(\\u[0-9a-fA-F]{4}|\\U\{[0-9a-fA-F]+\}|\\.|[^\\'\n])'", text[i:])):
            j = i + m.end()
        elif text.startswith("{:", i):
            j = text.find("}", i)
            j = n if j < 0 else j + 1
        else:
            out.append(c)
            i += 1
            continue
        out.append(re.sub(r"[^\n]", " ", text[i:j]))
        i = j
    return "".join(out)


def comment_lines(raw: list[str], clean: list[str], blocks: list[tuple[int, int]]) -> list[bool]:
    """Which lines are comment only (a blank line inside a block comment included)."""
    inside = {i for a, b in blocks for i in range(a + 1, b)}
    return [i in inside or (bool(raw[i].strip()) and not clean[i].strip()) for i in range(len(raw))]


def parse(path: Path, rel: str, modules: dict[str, Module]) -> list[Decl]:
    """The declarations of one file; `modules` collects its modules' imports."""
    raw = path.read_text().split("\n")
    blocks: list[tuple[int, int]] = []
    clean = scrub("\n".join(raw), blocks).split("\n")
    comment = comment_lines(raw, clean, blocks)
    decls: list[Decl] = []
    stack: list[tuple[str, str, int]] = []  # (kind, name, body depth) of the open module or member block
    depth, i = 0, 0

    def comment_above(line: int) -> int:
        """The first line of the doc comment and `@Attribute` lines above a declaration."""
        while line > 0 and (comment[line - 1] or clean[line - 1].lstrip().startswith("@")):
            line -= 1
        return line

    braces: list[bool] = []  # one entry per open brace: True for a set or map display, which is not structure

    def read(line: int) -> int:
        """Processes one line's braces; closes containers; returns the deepest structural depth the line reached."""
        nonlocal depth
        s, deepest = clean[line], depth
        for k, ch in enumerate(s):
            if ch == "{":
                prev = s[:k].rstrip()  # shortcut: a display is told by the token before it; a `{` opening a line is taken as a body
                display = bool(prev) and (prev[-1] in "-+*=:([,|!&~" or re.search(r"\b(in|multiset|map|imap|iset|set|then|else)$", prev) is not None)
                braces.append(display)
                depth += not display
                deepest = max(deepest, depth)
            elif ch == "}" and not (braces and braces.pop()):
                depth -= 1
                if stack and depth < stack[-1][2]:
                    kind, name, _ = stack.pop()
                    if kind != "module":
                        decls[[d.key for d in decls].index(f"{stack[-1][1]}.{name}")].end = line
        return deepest

    while i < len(raw):
        at = depth
        m = HEADER.match(clean[i]) if stack and depth == stack[-1][2] else None
        if not m:
            if not stack and (mm := re.match(r"\s*module\s+([\w.]+)", clean[i])):
                modules.setdefault(mm.group(1), Module(mm.group(1)))
                read(i)
                stack.append(("module", mm.group(1), depth))
            elif stack and (im := IMPORT.match(clean[i])):
                mod = modules[stack[-1][1]]
                alias = im.group(2) or im.group(3).split(".")[-1]
                mod.imports[alias] = im.group(3)
                if im.group(1):
                    mod.opened.append(alias)
                read(i)
            else:
                read(i)
            i += 1
            continue
        mods, kind, rest = m.groups()
        module = stack[0][1]
        parent = stack[-1][1] if stack[-1][0] != "module" else None
        start = i
        while not (nm := NAME.match(rest.lstrip())):  # `lemma {:attr}` with the name on the next line
            i += 1
            rest = clean[i]
        d = Decl(module, nm.group(), kind, kind == "lemma" or "ghost" in mods, rel, comment_above(start), parent=parent, test="{:test}" in raw[start])
        decls.append(d)
        body = False
        while True:
            before = depth
            opened = read(i) > at and before == at  # a structural brace opened at this declaration's depth
            if kind in ("datatype", "codatatype", "trait", "class") and opened:  # a member block
                d.text = "\n".join(clean[start:i + 1]).split("{")[0]
                d.ctors = re.findall(r"(?:=|\|)\s*([A-Za-z_][\w']*)", d.text) if kind != "trait" else []
                stack.append((kind, d.name, at + 1))
                i += 1
                break
            body |= opened
            if body and depth == at:  # the body closed (or a one-line body)
                nxt = next((j for j in range(i + 1, len(clean)) if clean[j].strip()), None)
                if nxt is not None and re.match(r"\s*by\s+method\b", clean[nxt]) and not d.text:
                    d.text, body = "\n".join(clean[start:i + 1]), False  # continue into the `by method` block
                    i += 1
                    continue
                d.end = i
                d.text += "\n".join(clean[start:i + 1])
                i += 1
                break
            if not body and depth == at:  # bodiless: ends before the next declaration (a comment line in between is its doc)
                nxt = next((j for j in range(i + 1, len(clean)) if clean[j].strip()), None)
                if nxt is None or HEADER.match(clean[nxt]) or IMPORT.match(clean[nxt]) or clean[nxt].strip() == "}":
                    d.end = i
                    d.text = "\n".join(clean[start:i + 1])
                    if kind in ("datatype", "codatatype"):
                        d.ctors = re.findall(r"(?:=|\|)\s*([A-Za-z_][\w']*)", d.text)
                    i += 1
                    break
            i += 1
        while d.end > d.start and not raw[d.end].strip():
            d.end -= 1
    return decls


@dataclass
class Program:
    decls: list[Decl]
    modules: dict[str, Module]

    def __post_init__(self):
        self.by_key = {d.key: d for d in self.decls}
        self.named: dict[tuple[str, str], list[Decl]] = {}  # (module, name) -> module-level decls (constructors name their datatype)
        self.members: dict[str, list[Decl]] = {}  # shortcut: `x.Name` is untyped, so it names every datatype member called Name
        for d in self.decls:
            if d.parent:
                self.members.setdefault(d.name, []).append(d)
            else:
                self.named.setdefault((d.module, d.name), []).append(d)
                for c in d.ctors:
                    self.named.setdefault((d.module, c), []).append(d)

    def module_of(self, module: str, segments: list[str]) -> tuple[str | None, int]:
        """The module the longest prefix of `segments` names (a full name or an import alias of `module`), and how many segments it took."""
        for k in range(len(segments), 0, -1):
            full = ".".join(segments[:k])
            if full in self.modules:
                return full, k
        alias = segments[0]
        target = self.modules[module].imports.get(alias)
        if target is not None:
            return self.resolve_import(module, target), 1
        return None, 0

    def resolve_import(self, module: str, target: str) -> str:
        """`import Wrappers` inside Std.Collections.Seq names Std.Wrappers: the enclosing namespaces are tried."""
        parts = module.split(".")
        for k in range(len(parts), -1, -1):
            full = ".".join(parts[:k] + [target])
            if full in self.modules:
                return full
        return target

    def plain(self, d: Decl, name: str) -> list[Decl]:
        if d.parent and (hits := [m for m in self.members.get(name, []) if m.parent == d.parent and m.module == d.module]):
            return hits
        if hits := self.named.get((d.module, name)):
            return hits
        out = []
        for alias in self.modules[d.module].opened:
            out += self.named.get((self.resolve_import(d.module, self.modules[d.module].imports[alias]), name), [])
        return out

    def refs(self, d: Decl) -> list[Decl]:
        out: list[Decl] = []
        for dot, chain in CHAIN.findall(d.text):
            segs = chain.split(".")
            mod, k = self.module_of(d.module, segs) if len(segs) > 1 and not dot else (None, 0)
            if dot:
                rest = segs
            elif mod is not None and k < len(segs):
                out += self.named.get((mod, segs[k]), [])
                rest = segs[k + 1:]
            else:
                out += self.plain(d, segs[0])
                rest = segs[1:]
            for name in rest:
                out += self.members.get(name, [])
        if ":-" in d.text:
            for name in FAILURE_MEMBERS:
                out += self.members.get(name, [])
        return out

    def closure(self, roots: list[Decl], through_ghost: bool) -> set[str]:
        """The keys reachable from `roots`; references are followed out of every reached declaration, or only out of the compiled ones."""
        seen, todo = set(), list(roots)
        while todo:
            d = todo.pop()
            if d.key in seen:
                continue
            seen.add(d.key)
            if through_ghost or d.compiled:
                todo += self.refs(d)
        return seen


def load(files: list[str] | None = None) -> Program:
    modules: dict[str, Module] = {}
    decls: list[Decl] = []
    for rel in files or STD + OURS + PROGRAMS:
        decls += parse(ROOT / rel, rel, modules)
    return Program(decls, modules)


def port_roots(p: Program) -> list[Decl]:
    names = {(module, name) for module, names in ENTRY.items() for name in names}
    names |= {(module, name) for name, module, _, _ in ffi.OPS}
    missing = sorted(f"{m}.{n}" for m, n in names if not p.named.get((m, n)))
    if missing:
        raise SystemExit(f"prune: no such declaration: {', '.join(missing)}")
    for t in ffi.ROOTS:  # the datatypes the coders render; their field types follow by reference
        for name in re.findall(r"[A-Za-z_]\w*", t):
            names |= {(m, name) for m in ffi.MODULES if p.named.get((m, name))}
    return [d for key in names for d in p.named.get(key, [])]


def program_roots(p: Program) -> list[Decl]:
    return [d for d in p.decls if d.test or (d.name == "Main" and d.kind == "method")]


def report(p: Program, files: list[str]) -> tuple[list[str], list[str]]:
    """(table lines, dead keys of `files`): compiled declarations reachable from the ports, from the test and fixture programs, or from neither."""
    ports = p.closure(port_roots(p), through_ghost=False)
    programs = p.closure(program_roots(p), through_ghost=False)
    lines, dead = [f"{'file':32} {'compiled':>8} {'ports':>6} {'tests':>6} {'dead':>5}  unreachable from the ports"], []
    for rel in files:
        ds = [d for d in p.decls if d.file == rel and d.compiled]
        out = [d for d in ds if d.key not in ports]
        dead_here = [d.key for d in out if d.key not in programs]
        dead += dead_here
        names = ", ".join(d.key.split(".", 1)[1] + ("" if d.key in programs else " (dead)") for d in out)
        lines.append(f"{rel:32} {len(ds):8} {len(ds) - len(out):6} {len([d for d in ds if d.key in programs]):6} {len(dead_here):5}  {names}")
    return lines, dead


def keep_list(p: Program) -> list[str]:
    """Every Std declaration our sources reach, lemmas and ghost functions a kept proof names included."""
    ours = [d for d in p.decls if not d.file.startswith("dafny/std/")]
    keep = p.closure(ours, through_ghost=True)
    return sorted(d.key for d in p.decls if d.file.startswith("dafny/std/") and d.key in keep
                  and (not d.parent or f"{d.module}.{d.parent}" in keep))


def prune_std(p: Program, keep: set[str]) -> dict[str, str]:
    """rel path -> the Std file with every declaration outside `keep` removed (a member goes with its datatype)."""
    out = {}
    for rel in STD:
        raw = (ROOT / rel).read_text().split("\n")
        blocks: list[tuple[int, int]] = []
        clean = scrub("\n".join(raw), blocks).split("\n")
        comment = comment_lines(raw, clean, blocks)
        drop = set()
        for d in p.decls:
            if d.file == rel and d.key not in keep:
                drop.update(range(d.start, d.end + 1))
        kept = [i for i in range(len(raw)) if i not in drop and (raw[i].strip() or comment[i])]
        runs, k = [], 0  # maximal runs of consecutive comment lines, as (first, last) indices into kept
        while k < len(kept):
            j = k
            while comment[kept[k]] and j + 1 < len(kept) and comment[kept[j + 1]] and kept[j + 1] == kept[j] + 1:
                j += 1
            if comment[kept[k]]:
                runs.append((k, j))
            k = j + 1

        def attached(run: tuple[int, int]) -> bool:  # a doc comment: the line below it is code
            return run[1] + 1 < len(kept) and not comment[kept[run[1] + 1]] and kept[run[1] + 1] == kept[run[1]] + 1

        for n, (k, j) in enumerate(runs):  # a banner over an empty section (what follows is another banner or the end) goes too
            nxt = kept[j + 1] if j + 1 < len(kept) else None
            another = n + 1 < len(runs) and runs[n + 1][0] == j + 1 and not attached(runs[n + 1])
            if not attached((k, j)) and (nxt is None or raw[nxt].strip() == "}" or another):
                drop.update(kept[k:j + 1])
        lines, blank = [], False
        for i, line in enumerate(raw):
            if i in drop:
                continue
            if not line.strip() and blank:
                continue
            blank = not line.strip()
            lines.append(line)
        out[rel] = "\n".join(lines)
    return out


def main(argv: list[str]) -> int:
    p = load()
    if "--keep" in argv:
        KEEP.write_text("\n".join(keep_list(p)) + "\n")
        return 0
    if "--std" in argv:
        keep = set(KEEP.read_text().split())
        for rel, text in prune_std(p, keep).items():
            (ROOT / rel).write_text(text)
        return 0
    lines, dead = report(p, OURS + STD)
    print("\n".join(lines))
    want = keep_list(p)
    have = KEEP.read_text().split() if KEEP.exists() else []
    if want != have:
        print(f"dafny/std/KEEP is stale: +{sorted(set(want) - set(have))} -{sorted(set(have) - set(want))}; run dafny/prune.py --keep")
    return 1 if dead or want != have else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

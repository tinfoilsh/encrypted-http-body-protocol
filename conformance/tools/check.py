#!/usr/bin/env python3
"""The gate over every port's committed code, one section per rule of
docs/ports.md, docs/generated.md and docs/conformance.md:

    check.py [section ...]        every section by default; exit 1 on any failure

layout      the role files of every port (ROLES) and its four native files
            (NATIVE: crypto, http, session, pump) exist
bindings    each native file declares the canonical names of ports.md section 1
            in order (names up to case and underscores)
budgets     each native file within its line budget
actions     every action tag handled: by a method of the port's Crypto, Http
            or Session (the core's traits) or by a case of `perform` or `run`
operations  every operation of the conformance.md table named in every
            adapter's dispatch
api         every member of the ports.md section 3 table spelled in the port's
            shim files
generated   `gen.py --check` of errors, core and ffi (what is still rendered)
docs        every path the documents under docs/ name exists
rules       the SPEC tables of core.md section 3 and sigstore.md section 3
            name lemmas, fixtures and tests that exist, and list every
            `Spec_*` / `Sig_*` lemma
dead        every compiled declaration of the core is reachable from what the
            ports call or from the test and fixture programs (gen/prune.py),
            and dafny/std/KEEP is current"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from gen import core, errors, ffi, operations_md, prune

ROOT = Path(__file__).resolve().parents[2]
DOCS_DIR = ROOT / "docs"
LANGS = ["go", "python", "kotlin", "rust", "js", "swift"]

FILES = ["crypto", "http", "session", "pump"]
CANONICAL = {
    "crypto": ["x25519", "hmacSha256", "aeadSeal", "aeadOpen", "randomBytes"],
    "http": ["send", "write", "read", "close"],
    "session": ["beginSession", "publishToken", "clearToken", "token"],
    "pump": ["perform", "run", "seq", "bytes", "str", "string", "headerSeq", "headerPairs", "code", "error"],
}
ACTION_TAGS = ["BeginSession", "PublishToken", "ClearToken", "RandomBytes", "X25519", "HmacSha256",
               "AeadSeal", "AeadOpen", "Send", "Write", "Read", "Close", "EmitPlaintext"]
ON_PERFORM = {"go", "python", "kotlin"}  # the loop calls the core's Perform over the three trait objects

# declaration regex per language (group 1 = name)
PATTERNS = {
    "go": r"^(?:type|func(?: \([^)]*\))?) (\w+)",
    "python": r"^\s*(?:class|def) (\w+)",
    "kotlin": r"^\s*(?:internal |private |override |open )*(?:class|object|fun) (?:\w+\.)?(\w+)",
    "rust": r"^\s*(?:pub(?:\(\w+\))? )?(?:struct|enum|trait|fn|impl(?: [\w:]+ for)?) (\w+)",
    "js": r"^\s*(?:export )?(?:(?:class|function|async function|const) (\w+)|(?:async |static |private |readonly )*(\w+)\([^)]*\)(?:: [^{]+)? \{)",
    "swift": r"^\s*(?:public |private |internal |fileprivate |static |final |mutating |override )*(?:func|class|struct|enum|typealias) (\w+)",
}
# The native directory of every port (its file names are `FILES`, cased as
# the language does), the line budget per file, and the canonical names the
# port has no need for (Swift's bytes and strings cross the FFI as they are; a
# port on Perform has no perform of its own).
NATIVE = {
    "go": ("internal/native/{}.go", {"crypto": 120, "http": 170, "session": 60, "pump": 225}, set()),
    "python": ("python/src/ehbp/native/{}.py", {"crypto": 90, "http": 125, "session": 60, "pump": 155}, set()),
    "kotlin": ("kotlin/src/main/kotlin/sh/tinfoil/ehbp/native/{}.kt", {"crypto": 75, "http": 165, "session": 50, "pump": 160}, set()),
    "rust": ("rust/src/native/{}.rs", {"crypto": 90, "http": 165, "session": 90, "pump": 280}, set()),
    "js": ("js/src/native/{}.ts", {"crypto": 60, "http": 150, "session": 50, "pump": 195}, set()),
    "swift": ("swift/Sources/EHBP/Native/{}.swift", {"crypto": 50, "http": 170, "session": 40, "pump": 185}, {"seq", "bytes", "str", "string"}),
}
CAPITALIZED = {"kotlin", "swift"}  # Crypto.kt, Crypto.swift


def native_path(lang: str, file: str) -> str:
    return NATIVE[lang][0].format(file.capitalize() if lang in CAPITALIZED else file)


# The role files of every port besides the native ones (ports.md section 4):
# client (the shim), core (the test accessor), errors and protocol
# (generated). Go adds the server. `layout` fails on a missing one.
ROLES = {
    "go": {"client": "client/client.go", "core": "client/core.go",
           "errors": "protocol/errors.go", "protocol": "protocol/protocol.go",
           "server": "internal/native/server.go"},
    "python": {"client": "python/src/ehbp/client.py", "core": "python/src/ehbp/core.py",
               "errors": "python/src/ehbp/errors.py", "protocol": "python/src/ehbp/protocol.py"},
    "js": {"client": "js/src/client.ts", "core": "js/src/core.ts",
           "errors": "js/src/errors.ts", "protocol": "js/src/protocol.ts"},
    "rust": {"client": "rust/src/client.rs", "core": "rust/src/core.rs",
             "errors": "rust/src/error.rs", "protocol": "rust/src/protocol.rs"},
    "kotlin": {"client": "kotlin/src/main/kotlin/sh/tinfoil/ehbp/client/Client.kt",
               "core": "kotlin/src/main/kotlin/sh/tinfoil/ehbp/Core.kt", "errors": "kotlin/src/main/kotlin/sh/tinfoil/ehbp/protocol/Errors.kt",
               "protocol": "kotlin/src/main/kotlin/sh/tinfoil/ehbp/protocol/Protocol.kt"},
    "swift": {"client": "swift/Sources/EHBP/Client.swift", "core": "swift/Sources/EHBP/Core.swift",
              "errors": "swift/Sources/EHBP/Errors.swift", "protocol": "swift/Sources/EHBP/Protocol.swift"},
}
# the files of the ports.md section 3 table's column per port, in column order
SHIMS = {lang: [r["client"], r["core"]] + (["rust/src/lib.rs"] if lang == "rust" else []) for lang, r in ROLES.items()}
ADAPTERS = {
    "go": "conformance/adapters/go/main.go",
    "python": "conformance/adapters/python/adapter.py",
    "js": "conformance/adapters/js/adapter.mjs",
    "rust": "conformance/adapters/rust/src/main.rs",
    "kotlin": "conformance/adapters/kotlin/src/main/kotlin/Adapter.kt",
    "swift": "conformance/adapters/swift/Sources/ehbp-adapter/main.swift",
}
SERVER_OPS = {"decrypt_request", "middleware_request"}  # Go only: the other SDKs have no server


def norm(name: str) -> str:
    return name.replace("_", "").lower()


def declarations(path: Path, pattern: str) -> list[str]:
    names = []
    for line in path.read_text().splitlines():
        m = re.match(pattern, line)
        if m:
            name = next((g for g in m.groups() if g), None)
            if name:
                names.append(name)
    return names


def bodies(path: Path, pattern: str) -> dict[str, str]:
    """Normalised declaration name -> its text up to the next declaration (first occurrence)."""
    out, current = {}, None
    for line in path.read_text().splitlines():
        m = re.match(pattern, line)
        if m and (name := next((g for g in m.groups() if g), None)) and norm(name) not in out:
            current = norm(name)
            out[current] = ""
        if current:
            out[current] += line + "\n"
    return out


def report(section: str, lang: str, problems: list[str], note: str = "") -> bool:
    print(f"{section:11}{lang:13}{'ok  ' if not problems else 'FAIL'}  {note}{'; '.join(problems)}")
    return not problems


# --- sections ---------------------------------------------------------------

def layout() -> bool:
    ok = True
    for lang in LANGS:
        files = {**{f: native_path(lang, f) for f in FILES}, **ROLES[lang]}
        problems = [f"no {role} file {path}" for role, path in files.items() if not (ROOT / path).is_file()]
        ok &= report("layout", lang, problems, f"{len(files)} files; ")
    return ok


def bindings() -> bool:
    ok = True
    for lang in LANGS:
        _, _, absent = NATIVE[lang]
        missing = []
        for file, names in CANONICAL.items():
            found = [norm(n) for n in declarations(ROOT / native_path(lang, file), PATTERNS[lang])]
            cursor = 0
            for want in names:
                if want in absent or (want == "perform" and lang in ON_PERFORM):
                    continue
                try:
                    cursor = found.index(norm(want), cursor) + 1
                except ValueError:
                    missing.append(f"{file}.{want}")
        ok &= report("bindings", lang, [f"missing or misordered {missing}"] if missing else [])
    return ok


def budgets() -> bool:
    ok = True
    for lang in LANGS:
        _, budget, _ = NATIVE[lang]
        counts = {f: sum(1 for _ in (ROOT / native_path(lang, f)).open()) for f in FILES}
        over = [f for f in FILES if counts[f] > budget[f]]
        ok &= report("budgets", lang, [f"over budget {over}"] if over else [], " ".join(f"{f} {counts[f]}/{budget[f]}" for f in FILES) + " lines")
    return ok


def actions() -> bool:
    ok = True
    for lang in LANGS:
        methods = {n for f in ("crypto", "http", "session") for n in declarations(ROOT / native_path(lang, f), PATTERNS[lang])}
        b = bodies(ROOT / native_path(lang, "pump"), PATTERNS[lang])
        text = (b.get("perform", "") + b.get("run", "")).lower()  # Swift's cases are lowerCamel
        missing = [t for t in ACTION_TAGS if t not in methods and t.lower() not in text]
        ok &= report("actions", lang, [f"unhandled {missing}"] if missing else [], f"{len(ACTION_TAGS) - len(missing)} by trait methods or perform and run; ")
    return ok


def operations_table() -> dict[str, list[str]]:
    return operations_md.parse((DOCS_DIR / "conformance.md").read_text())


def operations() -> bool:
    ok = True
    ops = operations_table()
    for lang, rel in ADAPTERS.items():
        text = (ROOT / rel).read_text()
        missing = [op for op in ops if op not in text and (lang == "go" or op not in SERVER_OPS)]
        ok &= report("operations", lang, [f"not dispatched {missing}"] if missing else [], f"{len(ops) - len(missing)} operations; ")
    return ok


def api_table() -> dict[str, dict[str, list[str]]]:
    """port -> {member row: spelled names}, from the ports.md section 3 table (column order = SHIMS order)."""
    doc = (DOCS_DIR / "ports.md").read_text()
    table = doc[doc.index("| Member |"):].split("\n\n")[0].splitlines()
    out = {lang: {} for lang in SHIMS}
    for row in table[2:]:
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", row)[1:-1]]
        for lang, cell in zip(SHIMS, cells[1:]):
            names = []
            for span in re.findall(r"`([^`]+)`", cell):
                span = re.sub(r"\([^()]*\)", "", span).replace(".await", "")
                names += re.findall(r"[A-Za-z_]\w*", span)
            out[lang][cells[0]] = names
    return out


def api() -> bool:
    ok = True
    for lang, rows in api_table().items():
        text = "".join((ROOT / rel).read_text() for rel in SHIMS[lang])
        missing = [f"{row}: {n}" for row, names in rows.items() for n in names if n not in text]
        ok &= report("api", lang, [f"not spelled {missing}"] if missing else [], f"{sum(map(len, rows.values()))} names; ")
    return ok


def generated() -> bool:
    ok = True
    for target in (errors, core, ffi):
        ok &= report("generated", target.__name__.split(".")[-1], [] if target.main(["--check"]) == 0 else ["drift: python3 conformance/tools/gen.py " + target.__name__.split(".")[-1]])
    return ok


DOCS = ["WALKTHROUGH.md", "core.md", "ports.md", "generated.md", "swift-ffi.md", "conformance.md", "errors.md", "sigstore.md"]
BASES = ["", "conformance/tools", "conformance", "dafny", "docs"]
EXT = re.compile(r"\.(dfy|py|go|rs|swift|kt|ts|j2|sh|yml|md|json|js|mjs|h|toml)$")
SKIP = {"swift/EHBPCore.xcframework", "js/dist", "conformance/.venv/bin/python", "application/problem+json"}


def tracked() -> set[str]:
    return set(subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split())


def missing_paths(doc: str, files: set[str]) -> list[str]:
    """The backticked path-like names of a spec document that are not tracked files or directories."""
    basenames = {p.rsplit("/", 1)[-1] for p in files}

    def pathlike(token: str) -> bool:
        if token in SKIP or any(c in token for c in " <>{}*") or "..." in token or token.startswith(("/", ".")):
            return False
        return "/" in token or bool(EXT.search(token))

    def exists(token: str) -> bool:
        for base in BASES:
            path = f"{base}/{token}" if base else token
            if path in files or any(p.startswith(path.rstrip("/") + "/") for p in files):
                return True
        return token.rsplit("/", 1)[-1] in basenames

    tokens = {t for t in re.findall(r"`([^`\n]+)`", (DOCS_DIR / doc).read_text()) if pathlike(t)}
    return sorted(t for t in tokens if not exists(t))


ANCHOR = re.compile(r"\[([^\]]*)\]\(([^)#\s]+)#L(\d+)\)")
IDENT = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*)`")


def stale_anchors(doc: str) -> list[str]:
    """Line links of a document whose target line (plus or minus two) does not mention an identifier named near the link."""
    text = (DOCS_DIR / doc).read_text()
    out = []
    for m in ANCHOR.finditer(text):
        label, path, line = m.group(1), m.group(2), int(m.group(3))
        target = (DOCS_DIR / path).resolve()
        if not target.is_file():
            out.append(f"{path}#L{line}: no such file")
            continue
        lines = target.read_text().split("\n")
        if line > len(lines):
            out.append(f"{path}#L{line}: past the end of the file")
            continue
        near = text[max(0, m.start() - 160):m.end() + 160] + "`" + label + "`"
        idents = set()
        for span in re.findall(r"`([^`\n]+)`", near):
            if span.startswith("#") or span.endswith((".dfy", ".md")):
                continue
            idents |= {t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", span) if len(t) > 2}
        words = {w.lower() for w in re.findall(r"[A-Za-z]{4,}", text[max(0, m.start() - 60):m.end() + 60])}
        window = "\n".join(lines[max(0, line - 3):line + 2])
        if not any(i in window for i in idents) and not any(w in window.lower() for w in words):
            out.append(f"{path}#L{line}: none of {sorted(idents)[:6]} within two lines")
    return out


def docs() -> bool:
    files = tracked()
    ok = True
    for doc in DOCS:
        problems = [f"names files that do not exist: {m}"] if (m := missing_paths(doc, files)) else []
        problems += [f"stale line link {a}" for a in stale_anchors(doc)]
        ok = report("docs", doc, problems) and ok
    return ok


# (document, lemma file and prefix, fixture directory): the EHBP table and the Sigstore table.
TABLES = [("core.md", "dafny/spec_rules.dfy", "Spec_", "test-vectors/conformance"),
          ("sigstore.md", "dafny/sigstore_rules.dfy", "Sig_", "test-vectors/sigstore")]


def spec_rows(doc: str = "core.md") -> list[str]:
    text = (DOCS_DIR / doc).read_text()
    return text[text.index("| SPEC | Rule | Proof |"):].split("\n\n")[0].splitlines()[2:]


def rule_problems(doc: str = "core.md") -> list[str]:
    _, lemma_file, prefix, vectors = next(t for t in TABLES if t[0] == doc)
    lemmas = set(re.findall(rf"^\s*lemma\s+(?:\{{:[^}}]*\}}\s*)*({prefix}\w+)", (ROOT / lemma_file).read_text(), re.M))
    fixtures = {f["id"] for path in (ROOT / vectors).glob("*.json") for f in json.loads(path.read_text())}
    tests = set(re.findall(r"method \{:test\}(?: \{:[^}]*\})* (\w+)", "".join(p.read_text() for p in (ROOT / "dafny").glob("*.dfy"))))
    problems, listed = [], set()
    for row in spec_rows(doc):
        proof = row.split("|")[3].strip()
        if proof.startswith(("deployment:", "informative:", "not yet proved:")):
            listed |= {n for n in re.findall(r"`([^`]+)`", proof) if n.startswith(prefix)}
            continue
        names = re.findall(r"`([^`]+)`", proof)
        for name in names:
            if name.startswith(prefix):
                listed.add(name)
                if name not in lemmas:
                    problems.append(f"no lemma {name}")
            elif "/" in name:
                if not (ROOT / name).exists():
                    problems.append(f"no file {name}")
            elif proof.startswith("test:") and name not in fixtures:
                if name not in tests:
                    problems.append(f"no Dafny test {name}")
            elif name not in fixtures and name not in tests:
                problems.append(f"no fixture {name}")
        if "native:" in proof and not any(n in fixtures for n in names):
            problems.append(f"no fixture in {proof!r}")
    problems += [f"lemma {name} not in the table" for name in sorted(lemmas - listed)]
    return problems


def rules() -> bool:
    ok = True
    for doc, *_ in TABLES:
        ok &= report("rules", doc, rule_problems(doc), f"{len(spec_rows(doc))} rows; ")
    return ok


def dead() -> bool:
    p = prune.load()
    lines, unreachable = prune.report(p, prune.OURS)
    ok = report("dead", "core", [f"unreachable from the ports and the tests: {unreachable}"] if unreachable else [],
                "; ".join(line.split()[0].split("/")[-1] + " " + line.split()[1] for line in lines[1:]) + " compiled; ")
    want, have = prune.keep_list(p), prune.KEEP.read_text().split()
    return report("dead", "std/KEEP", [] if want == have else [f"stale (+{sorted(set(want) - set(have))} -{sorted(set(have) - set(want))}): run dafny/prune.py --keep && dafny/std/sync.sh"], f"{len(have)} kept; ") and ok


CHECKS = {"layout": layout, "bindings": bindings, "budgets": budgets, "actions": actions, "operations": operations,
          "api": api, "generated": generated, "docs": docs, "rules": rules, "dead": dead}


def main(argv: list[str]) -> int:
    names = argv or list(CHECKS)
    unknown = [n for n in names if n not in CHECKS]
    if unknown:
        print(f"check.py: unknown section {', '.join(unknown)}; one of {', '.join(CHECKS)}", file=sys.stderr)
        return 2
    results = [CHECKS[n]() for n in names]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

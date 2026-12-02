#!/usr/bin/env python3
"""Consistency self-check of verifier/SPEC.md (NOTES.md section 8).

A copy of conformance/tools/sigstore_spec_check.py adapted to the
attestation spec: rules are `S.T.N` or sub-rules `S.T.N.M`; a paragraph that
follows a rule without a number (bullets, tables, code) belongs to it. A code
is a backticked UPPER_SNAKE token of the 6.1.4 table. A rule *assigns* a code
when it names it other than as a cross-reference `N.N.N: \\`CODE\\``.

Checks: rule numbers unique and monotonic within sections; every code of 6.1.4
is assigned by at least one rule; the rules assigning a code are exactly the
rules its 6.1.4 row lists; every rule assigns at most one code (a parent whose
sub-rules assign codes assigns none itself); a rule containing MUST assigns a
code unless another rule covers it (COVERED); every term defined in section 2
is used later.

    python3 verifier/spec_check.py [verifier/SPEC.md]
"""
import re
import sys
from pathlib import Path

RULE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))? ")
CODE = re.compile(r"`([A-Z][A-Z_]+)`")
XREF = re.compile(r"\d+(?:\.\d+){2,3}(?:, \d+(?:\.\d+){2,3})*:\s+`[A-Z_]+`")
NUM = r"\d+(?:\.\d+){2,3}"

# MUST-rules whose code is assigned elsewhere: rule -> where.
COVERED = {
    "1.1.6": "BCP 14",
    "3.1.1": "the rule that parses the document", "3.1.4": "the rule listing the member",
    "3.2.3": "3.2.3.1, 3.2.3.2", "3.3.7": "3.3.7.1, 3.3.7.2",
    "3.3.4": "5.6.1, 5.6.2 (which items MUST be present)",
    "4.1.2": "7.1.3", "4.2.3": "7.1.3", "4.3.2": "7.1.3", "4.5.7": "5.2.9, 5.2.12.3, 5.2.31.2",
    "5.0.1": "procedure", "5.0.4": "INTERNAL named", "5.2.5": "5.2.5.1, 5.2.5.2",
    "5.2.12": "sub-rules", "5.2.13": "sub-rules", "5.2.18": "sub-rules", "5.2.19": "5.7.2",
    "5.2.23": "5.7.3", "5.2.24": "sub-rules", "5.2.26": "sub-rules", "5.2.29": "sub-rules",
    "5.2.30": "sub-rules", "5.2.31": "sub-rules", "5.2.32": "sub-rules", "5.2.34": "sub-rules",
    "5.3.1": "sub-rules", "5.3.5": "sub-rules", "5.3.11": "sub-rules", "5.3.13": "sub-rules",
    "5.3.17": "QUOTE_INVALID named", "5.4.3": "sub-rules", "5.4.7": "sub-rules", "5.4.8": "sub-rules",
    "5.4.12": "sub-rules", "5.4.13": "sub-rules", "5.5.2": "sub-rules", "5.5.13": "sub-rules",
    "5.5.10": "procedure (a port MUST NOT)", "5.6.3": "procedure (MUST NOT consult)",
    "5.7.2": "sub-rules", "5.7.3": "sub-rules", "5.8.2": "caller obligation",
    "6.1.1": "section 6", "7.2.8": "caller obligation",
}


def parse(text: str):
    rules, cur, section, dups = {}, None, 0, []
    for para in re.split(r"\n\s*\n", text):
        if para.startswith("## "):
            section = int(re.match(r"## (\d+)", para).group(1)); cur = None
            continue
        m = RULE.match(para)
        if m:
            cur = ".".join(g for g in m.groups() if g)
            if cur in rules:
                dups.append(cur)
            rules[cur] = (section, para)
        elif cur and not para.startswith("#"):
            rules[cur] = (section, rules[cur][1] + "\n\n" + para)
    return rules, dups


def row_rules(cell: str) -> set[str]:
    cell = re.sub(r"\([^)]*\)", "", cell)
    out = set()
    for a, b in re.findall(rf"({NUM}) to ({NUM})", cell):
        pa, pb = a.rsplit(".", 1), b.rsplit(".", 1)
        assert pa[0] == pb[0], cell
        out |= {f"{pa[0]}.{n}" for n in range(int(pa[1]), int(pb[1]) + 1)}
    out |= set(re.findall(NUM, cell))
    return out


def key(r: str):
    return tuple(map(int, r.split(".")))


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent / "SPEC.md")
    text = path.read_text()
    rules, dups = parse(text)
    errors = [f"rule {r} is numbered twice" for r in dups]

    order = [key(r) for r in rules]
    for a, b in zip(order, order[1:]):
        if b <= a:
            errors.append(f"rule {'.'.join(map(str, b))} does not follow {'.'.join(map(str, a))}")

    table = {m.group(1): row_rules(m.group(2)) for m in re.finditer(r"^\| `([A-Z_]+)` \| (.*) \| [a-z]", text, re.M)}
    assigned = {}
    for r, (section, body) in rules.items():
        if section not in (3, 4, 5) or body.split(" ", 1)[1].startswith("Deleted"):
            continue
        codes = set(CODE.findall(XREF.sub("", body))) & set(table)
        if codes:
            assigned[r] = codes
    for code, listed in table.items():
        naming = {r for r, cs in assigned.items() if code in cs}
        if naming != listed:
            errors.append(f"{code}: rules assigning {sorted(naming, key=key)} != 6.1.4 row {sorted(listed, key=key)}")
    for r, cs in assigned.items():
        if len(cs) > 1:
            errors.append(f"{r} assigns several codes {sorted(cs)}")
    for r, (section, body) in rules.items():
        if re.search(r"\bMUST\b", body) and r not in assigned and r not in COVERED and section in (3, 4, 5):
            errors.append(f"{r} contains MUST but assigns no code")
    for r in COVERED:
        if r not in rules:
            errors.append(f"{r} in COVERED is not a rule")

    later = "\n".join(body for r, (section, body) in rules.items() if section >= 3).lower()
    for r, (section, body) in rules.items():
        if section != 2:
            continue
        for term in re.findall(r"\*([^*]+)\*", body):
            term = " ".join(term.split())
            variants = [v.strip("() ").lower() for v in re.split(r"[()]", term) if v.strip()]
            if not any(v in later for v in variants):
                errors.append(f"term *{term}* of {r} is unused after section 2")

    live = sum(1 for r, (s, b) in rules.items() if not b.split(" ", 1)[1].startswith("Deleted"))
    print(f"{len(rules)} rule numbers ({live} live), {len(table)} codes, {len(assigned)} rules assign a code; {len(errors)} errors")
    for e in errors:
        print("  " + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

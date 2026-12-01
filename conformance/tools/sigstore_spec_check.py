#!/usr/bin/env python3
"""Consistency self-check of sigstore/SPEC.md (NOTES.md section 10).

A rule is a paragraph starting with `S.T.N`; paragraphs that follow it without
a number (bullets, tables, code) belong to it. A code is a backticked
UPPER_SNAKE token of the 6.1.2 table. A rule *assigns* a code when it names
it other than as a cross-reference of the form `N.N.N: \\`CODE\\``.

Checks: rule numbers unique and monotonic within sections; every code of 6.1.2
is assigned by at least one rule (a backticked token outside 6.1.2 is not a
code); the rules assigning a code are exactly the rules its 6.1.2 row lists; a rule
assigns one code unless listed in MULTI; a rule containing MUST assigns a
code unless another rule covers it (COVERED); every term defined in section 2
is used later.

    python3 conformance/tools/sigstore_spec_check.py [sigstore/SPEC.md]
"""
import re
import sys
from pathlib import Path

RULE = re.compile(r"^(\d+)\.(\d+)\.(\d+) ")
CODE = re.compile(r"`([A-Z][A-Z_]+)`")
XREF = re.compile(r"\d+\.\d+\.\d+(?:, \d+\.\d+\.\d+)*:\s+`[A-Z_]+`")

# Rules assigning more than one code, each for a distinct failure (NOTES section 10).
MULTI = {"3.1.1", "3.1.11", "5.1.5", "5.2.1", "5.7.2"}
# MUST-rules whose code is assigned elsewhere: rule -> the rule that assigns it.
COVERED = {
    **{f"3.1.{n}": "3.1.1" for n in range(2, 13)},  # the document's code
    **{f"5.4.{n}": "5.4.1" for n in range(2, 10)},  # 5.4.1 "covering 5.4.2 to 5.4.9"
    "3.5.6": "5.3.12, 5.7.8", "3.7.2": "4.1.5, 3.5.4, 5.2.1", "3.7.5": "the failing rule's code",
    "5.0.1": "procedure", "5.3.2": "5.3.3 to 5.3.11", "5.6.5": "5.6.6",
    "5.7.6": "5.7.5", "5.7.7": "5.7.5", "1.1.9": "BCP 14", "6.1.1": "section 6",
}


def parse(text: str):
    rules, cur, section, dups = {}, None, 0, []
    for para in re.split(r"\n\s*\n", text):
        if para.startswith("## "):
            section = int(re.match(r"## (\d+)", para).group(1)); cur = None
            continue
        m = RULE.match(para)
        if m:
            cur = ".".join(m.groups())
            if cur in rules:
                dups.append(cur)
            rules[cur] = (section, para)
        elif cur and not para.startswith("#"):
            rules[cur] = (section, rules[cur][1] + "\n\n" + para)
    return rules, dups


def row_rules(cell: str) -> set[str]:
    cell = re.sub(r"\(covering [^)]*\)", "", cell)
    cell = re.sub(r"3\.1 \(as [^)]*\)", "3.1.1", cell)
    out = set()
    for a, b in re.findall(r"(\d+\.\d+\.\d+) to (\d+\.\d+\.\d+)", cell):
        pa, pb = a.rsplit(".", 1), b.rsplit(".", 1)
        assert pa[0] == pb[0], cell
        out |= {f"{pa[0]}.{n}" for n in range(int(pa[1]), int(pb[1]) + 1)}
    out |= set(re.findall(r"\d+\.\d+\.\d+", cell))
    return out


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "sigstore" / "SPEC.md")
    text = path.read_text()
    rules, dups = parse(text)
    errors = [f"rule {r} is numbered twice" for r in dups]

    # Numbering: unique (dict keys) and monotonic.
    order = [tuple(map(int, r.split("."))) for r in rules]
    for a, b in zip(order, order[1:]):
        if b <= a:
            errors.append(f"rule {'.'.join(map(str, b))} does not follow {'.'.join(map(str, a))}")

    # Codes of 6.1.2 and the rules each row lists.
    table = {m.group(1): row_rules(m.group(2)) for m in re.finditer(r"^\| `([A-Z_]+)` \| (.*) \|$", text, re.M)}
    assigned = {}
    for r, (section, body) in rules.items():
        if section == 6:
            continue
        codes = set(CODE.findall(XREF.sub("", body))) & set(table)
        if codes:
            assigned[r] = codes
    for code, listed in table.items():
        naming = {r for r, cs in assigned.items() if code in cs}
        if naming != listed:
            errors.append(f"{code}: rules assigning {sorted(naming)} != 6.1.2 row {sorted(listed)}")
    for r, cs in assigned.items():
        if len(cs) > 1 and r not in MULTI:
            errors.append(f"{r} assigns several codes {sorted(cs)} and is not in MULTI")
    for r, (section, body) in rules.items():
        if re.search(r"\bMUST\b", body) and r not in assigned and r not in COVERED and section in (3, 4, 5):
            errors.append(f"{r} contains MUST but assigns no code")
    for r in list(MULTI) + list(COVERED):
        if r not in rules:
            errors.append(f"{r} in MULTI/COVERED is not a rule")

    # Terms of section 2 used later (lowercase substring; a "(SET)"-style alias counts).
    later = "\n".join(body for r, (section, body) in rules.items() if section >= 3).lower()
    for r, (section, body) in rules.items():
        if section != 2:
            continue
        for term in re.findall(r"\*([^*]+)\*", body):
            term = " ".join(term.split())
            variants = [v.strip("() ").lower() for v in re.split(r"[()]", term) if v.strip()]
            if not any(v in later for v in variants):
                errors.append(f"term *{term}* of {r} is unused after section 2")

    print(f"{len(rules)} rules, {len(table)} codes, {len(assigned)} rules assign a code; {len(errors)} errors")
    for e in errors:
        print("  " + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

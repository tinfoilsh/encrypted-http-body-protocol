#!/usr/bin/env python3
"""Materialize the `verifier` fixture family (test-vectors/verifier/).

Source: the v3 stages of tinfoil-conformance (vectors/v3), one fixture of
`conformance/schema/verifier-fixture.schema.json` per case, keeping the
stage name as `operation`, the exact document bytes, the nonce, the pinned
repository, the pinned clock and the trust anchors of the case. The four cases
that leave every anchor to the verifier's embedded production roots name them
instead; those roots are read from tinfoil-go, which embeds them.

Anchors used by several fixtures (and every production root) live once under
trust/<name>.json; the rest are inline. `tinfoil_code` is the layer code the
source expects; `error_code` stays null until verifier/SPEC.md pins its codes.

    conformance/.venv/bin/python verifier/fixtures.py \
        --tinfoil-conformance ~/tinfoil/tinfoil-conformance \
        --tinfoil-go ~/tinfoil/tinfoil-go [--tinfoil-go-ref origin/main] [--check]
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test-vectors" / "verifier"
SCHEMA = ROOT / "conformance" / "schema" / "verifier-fixture.schema.json"

STAGE_TAG = {"v3-check-envelope": "envelope", "v3-authenticate-provenance": "provenance", "v3-assemble-policy": "policy",
             "v3-authenticate-quote": "quote", "verify-attestation-v3": "full"}
COLLATERAL_TAGS = {b"collateral/amd-vcek/": "amd-vcek", b"collateral/amd-crl/": "amd-crl", b"collateral/intel-pcs/": "intel-pcs",
                   b"collateral/sigstore-code/": "sigstore-code", b"collateral/sigstore-platform/": "sigstore-platform",
                   b"collateral/sigstore-freshness/": "sigstore-freshness"}
# Synthetic validity windows (fixturegen/v3/sev_synth.py, fixturegen/lib/tdx_synth.py) for cases without a pinned clock.
WINDOW = {"sev": "2024-12-31 to 2034-12-30", "tdx": "2023-01-01 to 2030-01-01"}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n?", re.S)
RULE_RE = re.compile(r"^(e|p|s|t|i|pl|st|fr|u)(\d+)$")
# Layer-level citations for cases whose id names no catalog rule, by source directory.
LAYER_REF = {
    "envelope": "E1-E17: SPEC_V3.md section 2-4 (envelope strict parse and binding)",
    "provenance": "P1-P16: VERIFICATION_ARCHITECTURE.md section 3.2 (code provenance)",
    "policy": "I1-I7, PL1-PL12: POLICY_VALIDATION.md section 5.3, PLATFORM_ENDORSEMENTS.md section 1-4 (platform endorsements artifact)",
    "quote-sev": "S1-S26: SPEC_V3.md section 5 lines 215-223, POLICY_VALIDATION.md section 2 (SEV-SNP quote authentication)",
    "quote-tdx": "T1-T25: SPEC_V3.md section 5 lines 215-223, POLICY_VALIDATION.md section 3 (TDX quote authentication)",
    "golden": "SPEC_V3.md section 2-5 end to end (verify-attestation-v3)",
    "golden-tdx": "SPEC_V3.md section 2-5 end to end (verify-attestation-v3, TDX)",
    "freshness": "FR1-FR3: SPEC_V3.md section 10",
    "frozen-time": "S25: POLICY_VALIDATION.md section 2 Table 23 offset 2A0h, VERIFICATION_ARCHITECTURE.md section 3.3 (CRL window at verification_time_unix)",
    "embedded-roots": "S26, T25, P5: SPEC_V3.md section 5 lines 215-223, VERIFICATION_ARCHITECTURE.md section 3.2-3.3 (embedded production roots reject synthetic material)",
    "real-frozen": "SPEC_V3.md section 2-5 end to end (verify-attestation-v3, a production document)",
}
ID_REF = {  # cases whose id names no rule but whose generator comment does (fixturegen/v3/gen_*.py)
    "struct-crl-expired": "S25", "struct-crl-not-yet-valid": "S25", "struct-crl-at-this-update": "S25",
    "pos-tcb-above-floor": "S19", "pos-tcb-at-floor": "S19", "pos-guest-svn-at-floor": "S2", "pos-debug": "S3",
    "pos-iommu-false-present": "S11", "pl-iommu-required": "S11", "pos-collateral-reordered": "E13", "pos-extra-collateral": "E13",
    "tdx-pos-tcb-eval-above": "T23",
}


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def catalog(repo: Path) -> dict[str, str]:
    """RULE_ID -> 'Doc: Section/Line' from docs/SPEC_COVERAGE_V3.md."""
    rows = re.findall(r"^\| \*\*([A-Z]+\d+)\*\* \| ([^|]+) \|", (repo / "docs" / "SPEC_COVERAGE_V3.md").read_text(), re.M)
    return {rule: ref.strip() for rule, ref in rows}


def spec_ref(fid: str, family: str, rules: dict[str, str]) -> str:
    ids = []
    for tok in fid.split("-"):
        m = RULE_RE.match(tok)
        if not m or (ids and tok[:1] != ids[-1][:1].lower()):  # s8-s25-signature names two rules; p13-no-tdx names one
            break
        ids.append(m.group(1).upper() + m.group(2))
    if fid in ID_REF:
        ids = [ID_REF[fid]]
    if not ids:
        return LAYER_REF[family]
    return "; ".join(f"{r}: {rules[r]}" for r in ids)


class Trust:
    """Dedup anchors: production roots and anchors shared by several fixtures go to trust/<name>.json."""

    def __init__(self):
        self.items: dict[str, dict] = {}
        self.uses = collections.Counter()
        self.names: dict[str, str] = {}

    def add(self, kind: str, item: dict, name: str | None = None) -> str:
        h = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
        self.items[h] = item
        self.uses[h] += 1
        if name:
            self.names[h] = name
        return f"{kind}:{h}"

    def resolve(self, key: str) -> dict:
        kind, h = key.split(":")
        if h in self.names or self.uses[h] > 1:
            return {"ref": self.names.setdefault(h, f"{kind}-{h[:12]}")}
        return self.items[h]

    def write(self, out: Path) -> dict[str, str]:
        (out / "trust").mkdir(parents=True, exist_ok=True)
        for h, name in self.names.items():
            (out / "trust" / f"{name}.json").write_text(json.dumps(self.items[h], indent=2, sort_keys=True) + "\n")
        return {name: h for h, name in sorted(self.names.items(), key=lambda kv: kv[1])}


def git_show(repo: Path, ref: str, path: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), "show", f"{ref}:{path}"], capture_output=True, check=True).stdout


def production_roots(go: Path, ref: str, trust: Trust) -> dict:
    """The roots tinfoil-go embeds at `ref`, as the anchors of the embedded-roots cases."""
    amd = []
    for product in ("genoa", "turin"):
        ask, ark = PEM_RE.findall(git_show(go, ref, f"verify/internal/quote/sev/{product}_cert_chain.pem").decode())
        amd.append(trust.add("amd", {"ask_pem": ask, "ark_pem": ark}, f"amd-{product}"))
    intel = trust.add("intel", {"root_pem": git_show(go, ref, "verify/internal/quote/tdx/sgx_root_ca.pem").decode()}, "intel-sgx-root")
    sigstore = trust.add("sigstore", {"trusted_root_json": b64(git_show(go, ref, "verify/internal/endorsement/trusted_root.json"))}, "sigstore-production")
    return {"amd": amd, "intel": intel, "sigstore": sigstore}


def convert(path: Path, family: str, rules: dict[str, str], trust: Trust, embedded: dict) -> dict:
    src = json.loads(path.read_text())
    inp, exp, stage = src["input"], src["expected"], src["stage"]
    raw = base64.b64decode(inp["document_b64"])
    platform = "sev" if b"format/sev-snp-report/" in raw else "tdx" if b"format/tdx-quote/" in raw else None
    assert platform, src["id"]

    anchors = {}
    if "amd_root_ca_pem" in inp:
        anchors["amd"] = [trust.add("amd", {"ask_pem": inp["ask_pem"], "ark_pem": inp["amd_root_ca_pem"]})]
    if "intel_sgx_root_pem" in inp:
        anchors["intel"] = trust.add("intel", {"root_pem": inp["intel_sgx_root_pem"]})
    if "sigstore_trusted_root_json_b64" in inp:
        anchors["sigstore"] = trust.add("sigstore", {"trusted_root_json": inp["sigstore_trusted_root_json_b64"]})
    uses_embedded = not anchors and stage != "v3-check-envelope"  # the envelope stage takes no anchor
    if uses_embedded:  # the source leaves every anchor to the verifier's embedded production roots
        anchors = dict(embedded)

    tags = [STAGE_TAG[stage], platform, "real-frozen" if family == "real-frozen" else "synthetic", family,
            "tinfoil-reject" if "code" in exp else "tinfoil-accept"]
    tags += [t for marker, t in COLLATERAL_TAGS.items() if marker in raw]
    notes = ["tinfoil-conformance expects " + (f"rejection {exp['code']}" if "code" in exp else "acceptance") + f" at {stage}",
             "error_code to be pinned by the verifier spec"]
    if uses_embedded:
        tags.append("embedded-roots")
        notes.append("the source supplies no anchor: the production roots tinfoil-go embeds are named under trust/")
    if "verification_time_unix" not in inp and STAGE_TAG[stage] in ("quote", "full"):
        tags.append("needs-clock")
        notes.append("no pinned clock: the source verifies at the current time; " + (
            "the synthetic chain, CRL and collateral are valid " + WINDOW[platform] if not uses_embedded
            else "rejects at any time, the material does not chain to the production roots"))

    inputs = {"document_json": inp["document_b64"], "nonce_hex": inp["nonce_hex"], "repo": inp["repo"], "trust": anchors}
    if "verification_time_unix" in inp:
        inputs["verification_time_unix"] = inp["verification_time_unix"]
    expect = {"outcome": "error" if "code" in exp else "ok", "error_code": None, "tinfoil_code": exp.get("code"), "note": "; ".join(notes)}
    outputs = {k: v for k, v in exp.items() if k not in ("accepted", "code")}
    if outputs:
        expect["outputs"] = outputs
    return {"id": src["id"], "source": f"tinfoil-conformance:{path.relative_to(path.parents[3])}", "operation": stage,
            "spec_ref": spec_ref(src["id"], family, rules), "inputs": inputs, "expect": expect, "tags": sorted(set(tags))}


def dump(items) -> str:
    return json.dumps(items, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def validate(fixtures: list[dict], trust_names: set[str]) -> None:
    import jsonschema  # conformance/.venv: pip install jsonschema
    schema = json.loads(SCHEMA.read_text())
    dup = [i for i, n in collections.Counter(f["id"] for f in fixtures).items() if n > 1]
    assert not dup, f"duplicate ids: {dup}"
    for f in fixtures:
        jsonschema.validate(f, schema)
        anchors = f["inputs"]["trust"]
        for a in anchors.get("amd", []) + [anchors[k] for k in ("intel", "sigstore") if k in anchors]:
            assert "ref" not in a or a["ref"] in trust_names, (f["id"], a)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tinfoil-conformance", type=Path, required=True)
    ap.add_argument("--tinfoil-go", type=Path, required=True, help="clone whose --tinfoil-go-ref embeds the production roots")
    ap.add_argument("--tinfoil-go-ref", default="origin/main")
    ap.add_argument("--check", action="store_true", help="fail if the committed files differ")
    a = ap.parse_args()

    rules = catalog(a.tinfoil_conformance)
    trust = Trust()
    embedded = production_roots(a.tinfoil_go, a.tinfoil_go_ref, trust)
    base = a.tinfoil_conformance / "vectors" / "v3"
    families = {d.name: [convert(p, d.name, rules, trust, embedded) for p in sorted(d.glob("*.json"))] for d in sorted(base.iterdir()) if d.is_dir()}
    for fxs in families.values():
        for fx in fxs:
            t = fx["inputs"]["trust"]
            if "amd" in t:
                t["amd"] = [trust.resolve(k) for k in t["amd"]]
            for k in ("intel", "sigstore"):
                if k in t:
                    t[k] = trust.resolve(t[k])
    all_fx = [f for v in families.values() for f in v]
    validate(all_fx, set(trust.names.values()))

    commits = {name: subprocess.run(["git", "-C", str(p), "rev-parse", ref], capture_output=True, text=True, check=True).stdout.strip()
               for name, p, ref in (("tinfoil-conformance", a.tinfoil_conformance, "HEAD"), ("tinfoil-go", a.tinfoil_go, a.tinfoil_go_ref))}
    files = {OUT / f"{k}.json": dump(v) for k, v in families.items()}
    if a.check:
        bad = [str(p) for p, text in files.items() if not p.exists() or p.read_text() != text]
        print("drift: " + ", ".join(bad) if bad else "verifier fixtures up to date")
        return 1 if bad else 0
    OUT.mkdir(parents=True, exist_ok=True)
    for p, text in files.items():
        p.write_text(text)
    written = trust.write(OUT)
    print(json.dumps({"commits": commits, "trust": written, "fixtures": len(all_fx),
                      "bytes": {k: len(v.encode()) for k, v in zip(families, files.values())},
                      "by_operation": collections.Counter(f["operation"] for f in all_fx),
                      "by_tag": collections.Counter(t for f in all_fx for t in f["tags"]),
                      "by_tinfoil_code": collections.Counter(str(f["expect"]["tinfoil_code"]) for f in all_fx)},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

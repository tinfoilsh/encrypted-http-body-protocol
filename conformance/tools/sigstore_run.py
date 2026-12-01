#!/usr/bin/env python3
"""Runs every Sigstore fixture (test-vectors/sigstore/*.json) through the Dafny
core: dafny/sigstore_main.dfy is translated to Python (cached under
dafny/sigstore_main-py, rebuilt when a source is newer), the Crypto trait is
implemented here with `cryptography` (NOTES section 5: SHA-256/384, ECDSA over
a digest, Ed25519 over the message), and RunFixture's outcome is compared with
the fixture's expectation. Exit 1 on any divergence.

    conformance/.venv/bin/python conformance/tools/sigstore_run.py [--only id-substring] [-v]
"""
from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

ROOT = Path(__file__).resolve().parents[2]
DAFNY = ROOT / "dafny"
OUT = DAFNY / "sigstore_main-py"
VECTORS = ROOT / "test-vectors" / "sigstore"


def translate() -> None:
    sources = [DAFNY / "sigstore_main.dfy", DAFNY / "sigstore.dfy", *DAFNY.glob("kit/*.dfy"), *DAFNY.glob("std/**/*.dfy")]
    stamp = OUT / "SigstoreMain.py"
    if stamp.exists() and stamp.stat().st_mtime > max(p.stat().st_mtime for p in sources):
        return
    subprocess.run(["dafny", "translate", "py", "--no-verify", "--include-runtime", "--output", str(DAFNY / "sigstore_main"), str(DAFNY / "sigstore_main.dfy")],
                   check=True, cwd=DAFNY, stdout=subprocess.DEVNULL)


def load():
    translate()
    sys.path.insert(0, str(OUT))
    sys.setrecursionlimit(100000)
    import _dafny  # noqa: E402
    import Sigstore  # noqa: E402
    import SigstoreMain  # noqa: E402
    import Std_Wrappers  # noqa: E402
    return _dafny, Sigstore, SigstoreMain, Std_Wrappers


def make_crypto(_dafny, Sigstore):
    def seq(b: bytes):
        return _dafny.Seq(b)

    class PyCrypto(Sigstore.Crypto):
        def Sha256(self, b):
            return seq(hashlib.sha256(bytes(b)).digest())

        def Sha384(self, b):
            return seq(hashlib.sha384(bytes(b)).digest())

        def VerifyEcdsa(self, spki, digest, sig):
            try:
                key = serialization.load_der_public_key(bytes(spki))
                if not isinstance(key, ec.EllipticCurvePublicKey):
                    return False
                h = {32: hashes.SHA256(), 48: hashes.SHA384()}[len(digest)]
                key.verify(bytes(sig), bytes(digest), ec.ECDSA(Prehashed(h)))
                return True
            except (InvalidSignature, ValueError, KeyError, TypeError):
                return False

        def VerifyEd25519(self, spki, msg, sig):
            try:
                key = serialization.load_der_public_key(bytes(spki))
                if not isinstance(key, ed25519.Ed25519PublicKey) or len(sig) != 64:
                    return False
                key.verify(bytes(sig), bytes(msg))
                return True
            except (InvalidSignature, ValueError, TypeError):
                return False

    return PyCrypto()


def fixtures() -> list[dict]:
    out = []
    for path in sorted(VECTORS.glob("*.json")):
        out += json.loads(path.read_text())
    return out


def run_one(fx: dict, crypto, _dafny, SigstoreMain, Std_Wrappers) -> str:
    inp = fx["inputs"]
    bundle = base64.b64decode(inp["bundle_json"])
    root = base64.b64decode(inp["trusted_root_json"]) if "trusted_root_json" in inp else (VECTORS / "roots" / f"{inp['trusted_root_ref']}.json").read_bytes()
    none = Std_Wrappers.Option_None()
    artifact = Std_Wrappers.Option_Some(_dafny.Seq(bytes.fromhex(inp["artifact_hex"]))) if "artifact_hex" in inp else none
    digest = Std_Wrappers.Option_Some(_dafny.Seq(bytes.fromhex(inp["digest_hex"]))) if "digest_hex" in inp else none
    policy = json.dumps(inp["policy"]).encode()
    out = SigstoreMain.default__.RunFixture(crypto, _dafny.Seq(bundle), _dafny.Seq(root), artifact, digest, _dafny.Seq(policy))
    return "".join(str(ch) for ch in out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    _dafny, Sigstore, SigstoreMain, Std_Wrappers = load()
    crypto = make_crypto(_dafny, Sigstore)
    counts, bad = collections.Counter(), []
    for fx in fixtures():
        if a.only not in fx["id"]:
            continue
        got = run_one(fx, crypto, _dafny, SigstoreMain, Std_Wrappers)
        code = got.split(":", 1)[0]
        want = "ok" if fx["expect"]["outcome"] == "ok" else fx["expect"]["error_code"]
        counts[code] += 1
        ok = code == want
        if not ok:
            bad.append(f"{fx['id']}: expected {want}, got {got}")
        if a.verbose or not ok:
            print(f"{'ok  ' if ok else 'FAIL'} {fx['id']}: {got}")
    print(json.dumps(dict(sorted(counts.items())), indent=1))
    print(f"{sum(counts.values())} fixtures, {len(bad)} divergences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

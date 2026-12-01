#!/usr/bin/env python3
"""Materialize the `sigstore` fixture family (test-vectors/sigstore/).

Sources: the sigstore-conformance suite (test/assets/bundle-verify), the
production trusted root as vendored by sigstore-go (examples/
trusted-root-public-good.json, byte-identical to the TUF target), and the
`verify-sigstore` stage of tinfoil-conformance (vectors/sigstore).

Every case becomes one fixture of `conformance/schema/sigstore-fixture.schema.json`.
The bundle and the trusted root are carried as the exact source bytes
(base64) so a strict parser sees the original; roots shared by several
fixtures live once under roots/ and are referenced by name.

The expected code is the one sigstore/SPEC.md determines (section 6, order of
5.0.1). Routing rejections (3.2.2 media type, section 4 on the root) are
derived here from the bytes; the case's own rule is in OWN_RULE and lands in
`note` when routing rejects first. A code this script cannot determine without
an implementation is null with a note.

    conformance/.venv/bin/python conformance/tools/sigstore_fixtures.py \
        --sigstore-conformance /tmp/sigstore-clones/sigstore-conformance \
        --sigstore-go /tmp/sigstore-clones/sigstore-go \
        --tinfoil-conformance ~/tinfoil/tinfoil-conformance [--check]

The `synthetic` family (pinned certificates, 3.5.9 and 5.2.9) is built here
from deterministic keys and needs no clone: run without the three paths to
regenerate it alone.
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

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "test-vectors" / "sigstore"
SCHEMA = ROOT / "conformance" / "schema" / "sigstore-fixture.schema.json"

V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
GH_ISSUER = "https://token.actions.githubusercontent.com"
BEACON = ("https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon"
          "/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main")
OID_REPO = "1.3.6.1.4.1.57264.1.5"
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
# 4.5.1: a log instance with any other keyDetails is an unsupported entry (skipped), not a root rejection.
SUPPORTED_KEY_DETAILS = {"tlogs": {"PKIX_ECDSA_P256_SHA_256", "PKIX_ED25519"}, "ctlogs": {"PKIX_ECDSA_P256_SHA_256"}}

ROOT_NAMES = {  # sha256 of the exact bytes -> roots/<name>.json
    "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66": "sigstore-production",
    "ed6a9cf4e7c2e3297a4b5974fce0d17132f03c63512029d7aa3a402b43acab49": "sigstore-staging",
    "1339f5912dbc7177439f0e4197ba0b7c4fbe46c4152f258925ef3de319d5eca3": "sigstore-staging-alpha3",
    "7d76b75f0a696b5f6cbddb1d16cf80ec66f8fc26cf876cbd6fae87196734e749": "conformance-intoto",
    "55bec31b437629ced314b71b2df07914fcbb3a5f24eb16ea28559d8c4cc911b5": "conformance-local-tsa",
}

# Upstream case -> (own-rule code | "ok", note). Pinned from the bytes (see docs/conformance.md).
OWN_RULE_UPSTREAM = {
    "bundle-empty-certificate-chain_fail": ("INVALID_BUNDLE", "3.2.3 x509CertificateChain"),
    "bundle-from-wrong-instance_fail": ("LOG_NOT_TRUSTED", "5.3.3 staging log under the production root"),
    "bundle-invalid-base64-signature_fail": ("INVALID_BUNDLE", "3.1.6"),
    "bundle-malformed-json_fail": ("INVALID_BUNDLE", "3.1.1"),
    "bundle-negative-log-index_fail": ("INVALID_BUNDLE", "3.2.6"),
    "bundle-unknown-version_fail": ("UNSUPPORTED_BUNDLE_VERSION", "3.2.2"),
    "bundle-with-root-cert_fail": ("INVALID_BUNDLE", "3.2.3 x509CertificateChain"),
    "bundle-with-sct-with-extensions": ("UNSUPPORTED_ALGORITHM", "5.2.1: the leaf is signed with sha256WithRSAEncryption, outside 3.7.3 (RSA is not implemented, NOTES section 9); the case's own rule (5.7.3, 5.7.6: SCT extensions are signed, not rejected) is not reached"),
    "checkpoint-bad-keyhint_fail": ("CHECKPOINT_INVALID", "5.3.7 no verifying line from the log"),
    "checkpoint-wrong-roothash_fail": ("CHECKPOINT_INVALID", "5.3.7 checkpoint root differs from the proof's"),
    "dsse-invalid-sig_fail": ("TLOG_ENTRY_INVALID", "5.3.6: the dsse 0.0.1 body records the original signature, so the entry mismatch precedes 5.9.2"),
    "dsse-mismatch-envelope_fail": ("TLOG_ENTRY_INVALID", "5.3.6 payloadHash and signature differ from the body"),
    "dsse-mismatch-sig_fail": ("TLOG_ENTRY_INVALID", "5.3.6 signature differs from the body"),
    "happy-path-intoto-in-dsse-v3": ("ok", "5.0.2"),
    "happy-path-v0.1": ("ok", "5.0.2"),
    "happy-path-v0.2": ("ok", "5.0.2"),
    "happy-path-v0.3": ("ok", "5.0.2"),
    "happy-path-v0.3-new-mediaType": ("ok", "5.0.2"),
    "inclusion-proof-corrupted-hash_fail": ("INCLUSION_PROOF_INVALID", "5.3.8"),
    "incorrect-public-key_fail": ("TLOG_ENTRY_INVALID", "5.3.6 verifier differs from the signer material"),
    "integrated-time-in-future_fail": ("CERTIFICATE_EXPIRED", "5.6.5: the SET verifies (5.3.10) and its integrated time 2026-05-07T15:34Z lies after the leaf's notAfter 15:28Z"),
    "intoto-expired-certificate_fail": ("CERTIFICATE_EXPIRED", "5.6.5 CA window"),
    "intoto-log-entry-mismatch_fail": ("TLOG_ENTRY_INVALID", "5.3.4: intoto 0.0.2 is not a supported kind"),
    "intoto-missing-inclusion-proof_fail": ("INVALID_BUNDLE", "3.2.7"),
    "intoto-set-outside-signing-cert-validity_fail": ("TLOG_ENTRY_INVALID", "5.3.4: intoto 0.0.2 is not a supported kind (the case's own rule is 5.6.5)"),
    "intoto-tsa-timestamp-outside-cert-validity_fail": ("TLOG_ENTRY_INVALID", "5.3.4: intoto 0.0.2 is not a supported kind (the case's own rule is 5.6.5)"),
    "intoto-with-custom-trust-root": ("TLOG_ENTRY_INVALID", "5.3.4: intoto 0.0.2 is not a supported kind"),
    "invalid-checkpoint-signature_fail": ("CHECKPOINT_INVALID", "5.3.7"),
    "invalid-ct-key_fail": ("SCT_MISSING", "5.7.8: the leaf's SCT names a log id that none of the root's three ctlogs carries, so 5.7.5 ignores it and no ctlog verifies"),
    "invalid-inclusion-proof_fail": ("INCLUSION_PROOF_INVALID", "5.3.8"),
    "managed-key-and-trusted-root": ("ok", "5.2.8, 5.6.1"),
    "managed-key-happy-path": ("ok", "5.2.8, 5.6.1"),
    "managed-key-no-key_fail": ("IDENTITY_MISMATCH", "3.5.2: key signer material under a certificate identity"),
    "managed-key-wrong-key_fail": ("INVALID_POLICY", "3.5.4, 3.7.2: the policy key is a 91-byte DER SPKI whose EC point is off the curve, malformed rather than unsupported, rejected when the key set is checked (5.0.1: before the bundle); pinned by the Dafny core"),
    "message-digest-mismatch_fail": ("DIGEST_MISMATCH", "5.10.1"),
    "rekor2-checkpoint-cosigned": ("ok", "5.3.7 other signature lines are ignored"),
    "rekor2-checkpoint-missing-log-signature_fail": ("CHECKPOINT_INVALID", "5.3.7 no log line"),
    "rekor2-checkpoint-missing-origin_fail": ("CHECKPOINT_INVALID", "5.3.7 two text lines"),
    "rekor2-checkpoint-missing-root-hash_fail": ("CHECKPOINT_INVALID", "5.3.7 two text lines"),
    "rekor2-checkpoint-missing-size_fail": ("CHECKPOINT_INVALID", "5.3.7 two text lines"),
    "rekor2-checkpoint-multiple-cosigs": ("ok", "5.3.7 other signature lines are ignored"),
    "rekor2-checkpoint-no-matching-signature_fail": ("CHECKPOINT_INVALID", "5.3.7 origin is not the log's host name"),
    "rekor2-checkpoint-origin-not-first": ("ok", "5.3.7 the log's line need not be first"),
    "rekor2-checkpoint-two-sigs-cosigned": ("ok", "5.3.7 other signature lines are ignored"),
    "rekor2-checkpoint-two-sigs-from-origin": ("ok", "5.3.7 a line with the origin's name but another key id is ignored"),
    "rekor2-dsse-happy-path": ("ok", "5.3.6 hashedrekord 0.0.2 over PAE, 5.3.9"),
    "rekor2-dsse-invalid-sig_fail": ("TLOG_ENTRY_INVALID", "5.3.6: the body records the original signature, so the entry mismatch precedes 5.9.2"),
    "rekor2-dsse-mismatch-envelope_fail": ("TLOG_ENTRY_INVALID", "5.3.6 digest and signature differ from the body"),
    "rekor2-dsse-mismatch-sig_fail": ("TLOG_ENTRY_INVALID", "5.3.6 signature differs from the body"),
    "rekor2-happy-path": ("ok", "5.3.6 hashedrekord 0.0.2, 5.3.9"),
    "rekor2-no-inclusion-proof_fail": ("INVALID_BUNDLE", "3.2.7"),
    "rekor2-no-timestamp_fail": ("NO_OBSERVER_TIME", "5.5.2"),
    "rekor2-timestamp-outside-trust-root-tsa-validity_fail": ("TIMESTAMP_INVALID", "5.4.9 genTime after the TSA window"),
    "rekor2-timestamp-outside-tsa-cert-validity_fail": ("TIMESTAMP_INVALID", "5.4.9 genTime after the TSA chain expired"),
    "rekor2-timestamp-payload-mismatch_fail": ("TIMESTAMP_INVALID", "5.4.4 imprint is not H(sig)"),
    "rekor2-timestamp-untrusted-tsa-with-embedded-cert_fail": ("TIMESTAMP_INVALID", "5.4.6 sid names no TSA of the root"),
    "rekor2-timestamp-untrusted-tsa-without-embedded-cert_fail": ("TIMESTAMP_INVALID", "5.4.6 sid names no TSA of the root"),
    "rekor2-timestamp-with-embedded-cert": ("ok", "5.4.6 embedded certificates are ignored"),
    "rekor2-timestamp-with-expired-cert-chain": ("ok", "5.4.9 chain judged at genTime"),
    "rekor2-timestamp-with-incorrect-time_fail": ("INVALID_BUNDLE", "3.1.6: the signedTimestamp base64 is line-wrapped, and whitespace is not canonical base64; the case's own rule (5.6.5: genTime 2025-07-15 outside the leaf's validity) is not reached"),
    "rekor2-timestamp-without-embedded-cert": ("ok", "5.4.6"),
    "set-invalid-signature_fail": ("SET_INVALID", "5.3.10"),
    "signature-mismatch_fail": ("TLOG_ENTRY_INVALID", "5.3.6 signature differs from the body"),
    "trust-root-tlog-missing-validity-start_fail": ("INVALID_TRUSTED_ROOT", "4.1.5"),
    "trust-root-tlog-validity-end-inclusive": ("ok", "5.3.10, 4.1.6 closed end"),
    "trust-root-tsa-validity-end-inclusive": ("ok", "5.4.9, 4.1.6 closed end"),
    "wrong-hashedrekord-artifact_fail": ("TLOG_ENTRY_INVALID", "5.3.6 body digest and signature are for another artifact"),
    "wrong-hashedrekord-cert-and-sig_fail": ("TLOG_ENTRY_INVALID", "5.3.6 verifier and signature differ"),
    "wrong-hashedrekord-entry_fail": ("TLOG_ENTRY_INVALID", "5.3.6 body is for another entry"),
    "wrong-material_fail": ("SIGNATURE_INVALID", "5.9.2 (5.3.6 compares the body against the bundle's own digest, which matches)"),
}

# tinfoil case id -> (code | "ok", note). Policy per NOTES section 7: SAN pattern (3.5.3) + issuer + repo
# extension, verification_time_unix as `now`, subject selector `first`.
OWN_RULE_TINFOIL = {
    "001-happy-path-snp-tdx-multiplatform": ("ok", "5.0.2"),
    "010-workflow-ref-prefix-mismatch": ("IDENTITY_MISMATCH", "5.8.3 SAN pattern"),
    "011-oidc-issuer-mismatch": ("IDENTITY_MISMATCH", "5.8.4"),
    "012-workflow-repository-mismatch": ("IDENTITY_MISMATCH", "5.8.3 SAN pattern (the repo is in the SAN before 5.8.5 reads the extension)"),
    "013-predicate-type-not-allowed": ("ok", "application: tinfoil rejects PREDICATE_TYPE_NOT_ALLOWED (5.10.6)"),
    "014-in-toto-statement-type-not-allowed": ("ok", "application: tinfoil rejects IN_TOTO_STATEMENT_TYPE_NOT_ALLOWED; the statement is v1 (5.10.2 holds)"),
    "015-payload-type-mismatch": ("ok", "the bundle's payloadType is application/vnd.in-toto+json (5.1.2 holds); tinfoil's policy pins another value, which this specification does not take as input"),
    "016-subject-digest-mismatch": ("DIGEST_MISMATCH", "5.10.5"),
    "017-subject-digest-uppercase-accepted": ("ok", "2.1.16: the caller's binding decodes the uppercase hex digest"),
    "018-predicate-types-allowed-null-accepts": ("ok", "5.0.2"),
    "019-in-toto-statement-types-allowed-null-accepts": ("ok", "5.0.2"),
    "020-trust-root-invalid-json": ("INVALID_TRUSTED_ROOT", "3.1.1"),
    "021-trust-root-no-rekor-keys": ("LOG_NOT_TRUSTED", "4.4.2, 5.3.3"),
    "022-trust-root-no-fulcio-cas": ("CERTIFICATE_INVALID", "4.4.2, 5.6.3"),
    "023-trust-root-no-ct-log-keys": ("SCT_MISSING", "5.7.5 unknown log ignored, 5.7.8"),
    "030-bundle-missing-dsse-envelope": ("INVALID_BUNDLE", "3.2.1 neither content member"),
    "031-bundle-empty-tlog-entries": ("TLOG_INSUFFICIENT", "5.3.12 (before 5.5.2)"),
    "032-dsse-signature-bit-flipped": ("TLOG_ENTRY_INVALID", "5.3.6: the body records the original signature, so the entry mismatch precedes 5.9.2"),
    "033-rekor-root-hash-mismatch": ("CHECKPOINT_INVALID", "5.3.7 checkpoint root differs from the proof's"),
    "034-rekor-inclusion-hashes-corrupted": ("INCLUSION_PROOF_INVALID", "5.3.8"),
    "035-bundle-empty-signatures-array": ("INVALID_BUNDLE", "3.2.10"),
    "036-bundle-missing-verification-material": ("INVALID_BUNDLE", "3.2.1"),
    "050-workflow-ref-prefix-more-specific-accepts": ("ok", "5.8.3"),
    "051-predicate-types-allowed-empty-rejects-all": ("ok", "application: tinfoil rejects PREDICATE_TYPE_NOT_ALLOWED (5.10.6)"),
    "052-in-toto-statement-types-allowed-empty-rejects-all": ("ok", "application: tinfoil rejects IN_TOTO_STATEMENT_TYPE_NOT_ALLOWED (5.10.6)"),
    "060-workflow-ref-heads-trojan": ("IDENTITY_MISMATCH", "5.8.3 full-match pattern"),
    "060b-cert-ext-mismatch-ref-vs-buildsigner": ("ok", "the SAN carries refs/tags/v1.0.0 and matches 5.8.3; tinfoil rejects WORKFLOW_REF_PREFIX_MISMATCH on the GitHubWorkflowRef extension, which the 8.3.1 identity does not pin"),
    "061-workflow-ref-bare-heads-branch": ("IDENTITY_MISMATCH", "5.8.3"),
    "062-predicate-missing-tdx-rtmr2": ("ok", "application: tinfoil rejects PREDICATE_MEASUREMENT_INVALID (5.10.6)"),
    "063-subject-missing": ("INVALID_STATEMENT", "5.10.3 empty subject"),
    "064-rekor-integrated-time-outside-cert-validity": ("TIME_IN_FUTURE", "5.5.3: now (2020-01-01T00:05Z) precedes the integrated time (2026-01-01); without `now` the code is CERTIFICATE_EXPIRED (5.6.5)"),
    "065-cert-no-scts": ("SCT_MISSING", "5.7.2 empty SCT list"),
    "066-cert-duplicate-sct-log": ("SCT_DUPLICATE_LOG", "5.7.4"),
    "067-bundle-two-tlog-entries": ("ok", "5.3.1 distinct indices, 5.3.12"),
    "068-cert-only-v1-oidc-issuer": ("ok", "5.2.7 fallback to .1.1"),
    "069-cert-v1-v2-oidc-disagree-v2-wins": ("ok", "5.2.7"),
    "069b-cert-v1-trusted-v2-untrusted": ("IDENTITY_MISMATCH", "5.2.7, 5.8.4"),
    "070-cert-missing-workflow-ref-ext": ("ok", "the SAN matches 5.8.3; tinfoil rejects WORKFLOW_REF_PREFIX_MISMATCH on the absent GitHubWorkflowRef extension, which the 8.3.1 identity does not pin"),
    "071-cert-missing-build-signer-uri": ("ok", "5.2.5 the SAN is the identity"),
    "072-dsse-duplicate-signatures": ("INVALID_BUNDLE", "3.2.10 two signatures"),
    "073-subject-array-only-first-checked": ("DIGEST_MISMATCH", "5.10.4 selector first"),
    "074-in-toto-statement-extra-field": ("INVALID_STATEMENT", "5.10.2 unknown member _spec_version"),
    "075-cert-no-oidc-issuer-extension": ("IDENTITY_MISMATCH", "5.8.4 undefined issuer"),
    "076-workflow-ref-prefix-empty-accepts-any": ("ok", "5.8.3"),
    "077-predicate-type-trailing-slash": ("ok", "application: tinfoil rejects PREDICATE_TYPE_NOT_ALLOWED (5.10.6)"),
    "078-in-toto-statement-type-case-variation": ("INVALID_STATEMENT", "5.10.2 _type is https://in-toto.io/Statement/V1"),
    "079-bundle-cert-in-x509-chain-format": ("INVALID_BUNDLE", "3.2.3"),
    "080-predicate-missing-snp-measurement": ("ok", "application: tinfoil rejects PREDICATE_MEASUREMENT_INVALID (5.10.6)"),
    "081-predicate-missing-tdx-rtmr1": ("ok", "application: tinfoil rejects PREDICATE_MEASUREMENT_INVALID (5.10.6)"),
    "090-observer-timestamp-missing": ("NO_OBSERVER_TIME", "5.3.11, 5.5.2"),
    "091-fulcio-cert-untrusted-root": ("CERTIFICATE_INVALID", "5.6.3"),
    "092-sct-signature-invalid": ("SCT_INVALID", "5.7.5"),
    "093-rekor-checkpoint-signature-tampered": ("CHECKPOINT_INVALID", "5.3.7"),
    "094-rekor-v2-hashedrekord-happy-path": ("ok", "5.3.6 hashedrekord 0.0.2, 5.4"),
    "095-rekor-v2-no-timestamp": ("NO_OBSERVER_TIME", "5.5.2"),
    "096-rekor-v2-tsa-untrusted": ("TIMESTAMP_INVALID", "5.4.6"),
    "097-rekor-v2-checkpoint-signature-tampered": ("CHECKPOINT_INVALID", "5.3.7"),
    "098-rekor-v2-pae-digest-mismatch": ("TLOG_ENTRY_INVALID", "5.3.6"),
    "099-rekor-v2-timestamp-outside-cert-validity": ("TIME_IN_FUTURE", "5.5.3: now (2026-10-29T10:33Z) precedes genTime (2026-10-30); without `now` the code is CERTIFICATE_EXPIRED (5.6.5)"),
    "100-rekor-v1-set-tampered": ("SET_INVALID", "5.3.10"),
}


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def nulls(o) -> bool:
    if isinstance(o, dict):
        return any(v is None or nulls(v) for v in o.values())
    return isinstance(o, list) and any(nulls(v) for v in o)


def root_rejection(raw: bytes) -> str | None:
    """Section 4 rejections this script can see in the bytes (3.1.1 syntax, 3.1.5 nulls)."""
    try:
        j = json.loads(raw)
    except ValueError:
        return "3.1.1: the root is not JSON"
    if nulls(j):
        return "3.1.5: the root carries null members"
    return None


def root_unsupported(raw: bytes) -> bool:
    """True when the root lists a log instance 4.5.1 skips (the staging root's legacy RSA ctlog)."""
    try:
        j = json.loads(raw)
    except ValueError:
        return False
    return any(i.get("publicKey", {}).get("keyDetails") not in ok for g, ok in SUPPORTED_KEY_DETAILS.items() for i in j.get(g, []))


def bundle_tags(raw: bytes) -> tuple[list[str], str | None]:
    """(tags, routing rejection) read from the bundle bytes."""
    try:
        b = json.loads(raw)
    except ValueError:
        return ["malformed-json"], "3.1.1: the bundle is not JSON"
    tags = []
    mt = b.get("mediaType", "")
    if mt == V03:
        tags.append("v0.3")
    else:
        m = re.search(r"version=([\d.]+)$", mt)
        tags.append(f"legacy-v{m.group(1)}" if m and m.group(1) in ("0.1", "0.2", "0.3") else "unknown-version")
    vm = b.get("verificationMaterial", {})
    tags.append("dsse" if "dsseEnvelope" in b else "msg" if "messageSignature" in b else "no-content")
    tags.append("cert" if "certificate" in vm else "key" if "publicKey" in vm
                else "chain" if "x509CertificateChain" in vm else "no-signer")
    for e in vm.get("tlogEntries", []):
        kv = e.get("kindVersion", {})
        tags.append("tlog_v2" if (kv.get("kind"), kv.get("version")) == ("hashedrekord", "0.0.2") else "tlog_v1")
        if kv.get("kind") == "intoto":
            tags.append("intoto-0.0.2")
    if vm.get("timestampVerificationData", {}).get("rfc3161Timestamps"):
        tags.append("tsa")
    if "certificate" in vm or "x509CertificateChain" in vm:
        tags.append("sct")
    rejection = None if mt == V03 else f"3.2.2: mediaType {mt!r}"
    return sorted(set(tags)), rejection


def expect(own: tuple, root_rej: str | None, bundle_rej: str | None, upstream_expects: str) -> dict:
    code, why = own
    if root_rej and code == "INVALID_TRUSTED_ROOT":
        return {"outcome": "error", "error_code": code, "note": f"{why}; {root_rej}"}
    if root_rej:
        return {"outcome": "error", "error_code": "INVALID_TRUSTED_ROOT",
                "note": f"rejected by design at the root ({root_rej}); {upstream_expects}; the case's own rule gives {code or 'an unpinned code'} ({why})"}
    if bundle_rej:
        routing = "INVALID_BUNDLE" if bundle_rej.startswith("3.1.1") else "UNSUPPORTED_BUNDLE_VERSION"
        if code == routing:
            return {"outcome": "error", "error_code": code, "note": why}
        return {"outcome": "error", "error_code": routing,
                "note": f"rejected by design at routing ({bundle_rej}); {upstream_expects}; the case's own rule gives {code or 'an unpinned code'} ({why})"}
    if code == "ok":
        return {"outcome": "ok", "note": why}
    return {"outcome": "error", "error_code": code, "note": why}


class Roots:
    """Dedup trusted roots: shared ones go to roots/<name>.json, single-use ones are inlined."""

    def __init__(self, prod_root: bytes):
        self.bytes: dict[str, bytes] = {}
        self.uses = collections.Counter()
        self.prod_root = prod_root

    def add(self, raw: bytes) -> str:
        try:  # tinfoil ships the production root re-indented; same document, one copy
            if json.loads(raw) == json.loads(self.prod_root):
                raw = self.prod_root
        except ValueError:
            pass
        h = hashlib.sha256(raw).hexdigest()
        self.bytes[h] = raw
        self.uses[h] += 1
        return h

    def name(self, h: str) -> str | None:
        if self.uses[h] < 2:
            return None
        return ROOT_NAMES.get(h, f"root-{h[:12]}")

    def resolve(self, fixture: dict) -> dict:
        h = fixture["inputs"].pop("_root")
        name = self.name(h)
        if name:
            fixture["inputs"]["trusted_root_ref"] = name
        else:
            fixture["inputs"]["trusted_root_json"] = b64(self.bytes[h])
        return fixture

    def write(self, out: Path) -> dict[str, str]:
        (out / "roots").mkdir(parents=True, exist_ok=True)
        written = {}
        for h, raw in self.bytes.items():
            if self.name(h):
                (out / "roots" / f"{self.name(h)}.json").write_bytes(raw)
                written[self.name(h)] = h
        return written


def spki_from_pem(pem: bytes) -> bytes:
    body = b"".join(l.strip() for l in pem.splitlines() if not l.startswith(b"-----"))
    return base64.b64decode(body)


def upstream_fixtures(suite: Path, prod_root: bytes, roots: Roots) -> list[dict]:
    base = suite / "test" / "assets" / "bundle-verify"
    a_txt = hashlib.sha256((base / "a.txt").read_bytes()).hexdigest()
    out = []
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        name = d.name
        bundle = (d / "bundle.sigstore.json").read_bytes()
        root = (d / "trusted_root.json").read_bytes() if (d / "trusted_root.json").exists() else prod_root
        digest = hashlib.sha256((d / "artifact").read_bytes()).hexdigest() if (d / "artifact").exists() else a_txt
        readme = (d / "README").read_text().strip() if (d / "README").exists() else ""
        tags, bundle_rej = bundle_tags(bundle)
        policy = {"tlog_threshold": 1, "sct_threshold": 1, "require_observer_time": True, "subject_selector": "any"}
        if (d / "key.pub").exists():
            spki = spki_from_pem((d / "key.pub").read_bytes())
            assert spki.startswith(P256_SPKI_PREFIX), name  # the suite only ships P-256 keys
            b = json.loads(bundle)
            policy["keys"] = [{"hint": b["verificationMaterial"]["publicKey"]["hint"], "spki_hex": spki.hex(),
                               "algorithm": "PKIX_ECDSA_P256_SHA_256"}]
            policy["sct_threshold"] = 0  # 5.7.1: a key signer with sctThreshold > 0 is SCT_MISSING; the suite's --key flow requires no SCT
        else:
            identity = (d / "identity").read_text().strip() if (d / "identity").exists() else BEACON
            issuer = (d / "issuer").read_text().strip() if (d / "issuer").exists() else GH_ISSUER
            san_type = "EMAIL" if "@" in identity and "://" not in identity else "URI"
            policy["identity"] = {"san": identity, "san_type": san_type, "issuer": issuer, "extensions": []}
            if name == "managed-key-no-key_fail":
                policy["sct_threshold"] = 0  # keep 3.5.2 the only failing rule (5.7.1 would otherwise also fire)
        own = OWN_RULE_UPSTREAM[name]
        upstream_expects = "upstream expects " + ("failure" if name.endswith("_fail") else "success")
        fx = {
            "id": "upstream-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"),
            "source": f"sigstore-conformance:test/assets/bundle-verify/{name}",
            "description": readme.splitlines()[0] if readme else name,
            "operation": "sigstore_verify",
            "inputs": {"bundle_json": b64(bundle), "_root": roots.add(root), "digest_hex": digest, "policy": policy},
            "expect": expect(own, root_rejection(root), bundle_rej, upstream_expects),
            "tags": tags + (["key-policy"] if "keys" in policy else ["identity-policy"]) + (["upstream-fail"] if name.endswith("_fail") else ["upstream-pass"])
            + (["root-unsupported-entry"] if root_unsupported(root) else []),
        }
        if fx["expect"]["note"].startswith("rejected by design"):
            fx["tags"].append("rejected-by-design")
        out.append(fx)
    return out


def tinfoil_fixtures(repo: Path, roots: Roots) -> list[dict]:
    base = repo / "vectors" / "sigstore"
    out = []
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        name = d.name
        inp = json.loads((d / "input.json").read_text())
        exp = json.loads((d / "expected.json").read_text())
        manifest = (d / "manifest.yaml").read_text()
        refs = re.search(r"spec_refs:\s*(\[.*?\])", manifest)
        title = re.search(r"title:\s*\|?\s*\n?\s*(.+)", manifest)
        bundle = base64.b64decode(inp["bundle_b64"])
        root = base64.b64decode(inp["trust_root_b64"])
        pol = inp["policy"]
        san_pattern = f"https://github.com/{inp['repo']}/.github/workflows/*@{pol['workflow_ref_prefix']}**"
        policy = {
            "identity": {"san_pattern": san_pattern, "san_type": "URI", "issuer": pol["oidc_issuer"],
                         "extensions": [{"oid": OID_REPO, "value": inp["repo"]}]},
            "tlog_threshold": pol.get("tlog_entries_min", 1),
            "sct_threshold": pol.get("sct_min", 1),
            "require_observer_time": True,
            "subject_selector": "first",
            "now": inp["verification_time_unix"],
        }
        tags, bundle_rej = bundle_tags(bundle)
        own = OWN_RULE_TINFOIL[name]
        rej = exp.get("rejection", {}).get("code")
        rej = "|".join(rej) if isinstance(rej, list) else rej  # a fixture may accept several codes
        tinfoil_expects = "tinfoil-conformance expects " + (f"rejection {rej}" if rej else "acceptance")
        fx = {
            "id": "tinfoil-" + name,
            "source": f"tinfoil-conformance:vectors/sigstore/{name}",
            "description": (title.group(1).strip() if title else name) + (f" [tinfoil SPEC {refs.group(1)}]" if refs else ""),
            "operation": "sigstore_verify",
            "inputs": {"bundle_json": b64(bundle), "_root": roots.add(root), "digest_hex": inp["expected_digest_sha256_hex"], "policy": policy},
            "expect": expect(own, root_rejection(root), bundle_rej, tinfoil_expects),
            "tags": tags + ["identity-policy", "tinfoil-" + ("reject" if rej else "accept")] + (["root-unsupported-entry"] if root_unsupported(root) else []),
        }
        fx["expect"]["note"] += f"; {tinfoil_expects}"
        if own[1].startswith("application"):
            fx["tags"].append("application")
        if fx["expect"]["note"].startswith("rejected by design"):
            fx["tags"].append("rejected-by-design")
        out.append(fx)
    return out


# --- synthetic: a self-signed P-256 certificate pinned by the policy (3.5.9, 5.2.9) ----

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SYNTH_SEED = b"ehbp sigstore synthetic "
SYNTH_NOW = 1767225600  # 2026-01-01T00:00:00Z


def synthetic_cert(n: int):
    """Deterministic key n and its self-signed certificate (no extensions: 5.2.2 to 5.2.7 never apply to a pinned certificate)."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.derive_private_key(int.from_bytes(hashlib.sha256(SYNTH_SEED + b"key %d" % n).digest(), "big") % (P256_ORDER - 1) + 1, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"ehbp synthetic registry {n}")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(n)
            .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)).not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc))
            .sign(key, hashes.SHA256(), ecdsa_deterministic=True))
    return key, cert.public_bytes(serialization.Encoding.DER)


def synthetic_bundle(key, der: bytes, digest: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    statement = json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "config", "digest": {"sha256": digest}}],
                            "predicateType": "https://tinfoil.sh/config/v1", "predicate": {}}, separators=(",", ":")).encode()
    ptype = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(ptype), ptype, len(statement), statement)  # 5.9.5
    sig = key.sign(pae, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return json.dumps({"mediaType": V03, "verificationMaterial": {"certificate": {"rawBytes": b64(der)}},
                       "dsseEnvelope": {"payload": b64(statement), "payloadType": ptype.decode(), "signatures": [{"sig": b64(sig)}]}},
                      separators=(",", ":")).encode()


def synthetic_fixtures() -> list[dict]:
    key, der = synthetic_cert(1)
    _, other = synthetic_cert(2)
    digest = hashlib.sha256(b"ehbp synthetic artifact").hexdigest()
    bundle = synthetic_bundle(key, der, digest)
    # No log entry and no timestamp: the policy waives both (3.5.8 with now, tlogThreshold 0, sctThreshold 0 as verifier/SPEC.md 5.2.3 sets them).
    policy = {"keys": [{"certificate_der_hex": der.hex()}], "tlog_threshold": 0, "sct_threshold": 0, "require_observer_time": False, "subject_selector": "any", "now": SYNTH_NOW}
    cases = [("accepts", policy, ("ok", "3.5.9, 5.2.9: the leaf equals the pinned certificate; verified under its SPKI as a trusted key")),
             ("other-cert-rejects", {**policy, "keys": [{"certificate_der_hex": other.hex()}]}, ("KEY_NOT_TRUSTED", "5.2.9: the leaf equals no pinned certificate")),
             ("needs-observer-time", {**policy, "require_observer_time": True, "now": None}, ("NO_OBSERVER_TIME", "5.5.2: a pinned certificate is a trusted key, so requireObserverTime decides"))]
    return [{"id": f"synthetic-pinned-certificate-{name}", "source": "synthetic:conformance/tools/sigstore_fixtures.py (synthetic_fixtures)",
             "description": f"self-signed P-256 certificate pinned by the policy, DSSE bundle signed by it: {name.replace('-', ' ')}",
             "operation": "sigstore_verify",
             "inputs": {"bundle_json": b64(bundle), "trusted_root_ref": "sigstore-production", "digest_hex": digest, "policy": {k: v for k, v in pol.items() if v is not None}},
             "expect": expect(own, None, None, ""), "tags": ["dsse", "key-policy", "pinned-certificate", "synthetic", "v0.3"]}
            for name, pol, own in cases]


def dump(items) -> str:
    return json.dumps(items, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def validate(fixtures: list[dict]) -> None:
    import jsonschema  # conformance/.venv: pip install jsonschema
    schema = json.loads(SCHEMA.read_text())
    ids = collections.Counter(f["id"] for f in fixtures)
    dup = [i for i, n in ids.items() if n > 1]
    assert not dup, f"duplicate ids: {dup}"
    for f in fixtures:
        jsonschema.validate(f, schema)
        assert ("trusted_root_ref" in f["inputs"]) != ("trusted_root_json" in f["inputs"]), f["id"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sigstore-conformance", type=Path)
    ap.add_argument("--sigstore-go", type=Path)
    ap.add_argument("--tinfoil-conformance", type=Path)
    ap.add_argument("--check", action="store_true", help="fail if the committed files differ")
    a = ap.parse_args()

    families, commits, roots = {"synthetic": synthetic_fixtures()}, {}, None
    if a.sigstore_conformance and a.sigstore_go and a.tinfoil_conformance:
        prod_root = (a.sigstore_go / "examples" / "trusted-root-public-good.json").read_bytes()
        roots = Roots(prod_root)
        families |= {"upstream": upstream_fixtures(a.sigstore_conformance, prod_root, roots),
                     "tinfoil": tinfoil_fixtures(a.tinfoil_conformance, roots)}
        for k in ("upstream", "tinfoil"):
            for fx in families[k]:
                roots.resolve(fx)
        commits = {name: subprocess.run(["git", "-C", str(p), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
                   for name, p in (("sigstore-conformance", a.sigstore_conformance), ("sigstore-go", a.sigstore_go), ("tinfoil-conformance", a.tinfoil_conformance))}
    for fxs in families.values():
        for fx in fxs:
            fx["tags"] = sorted(set(fx["tags"]))
    validate([fx for fxs in families.values() for fx in fxs])

    files = {OUT / f"{k}.json": dump(v) for k, v in families.items()}
    if a.check:
        bad = [str(p) for p, text in files.items() if not p.exists() or p.read_text() != text]
        print("drift: " + ", ".join(bad) if bad else "sigstore fixtures up to date")
        return 1 if bad else 0
    OUT.mkdir(parents=True, exist_ok=True)
    for p, text in files.items():
        p.write_text(text)
    written = roots.write(OUT) if roots else {}
    print(json.dumps({"commits": commits, "roots": written,
                      "counts": {k: collections.Counter(t for f in v for t in f["tags"]) for k, v in families.items()},
                      "unpinned": [f["id"] for v in families.values() for f in v if f["expect"].get("outcome") == "error" and f["expect"].get("error_code") is None]},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

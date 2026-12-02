# verifier/

Tinfoil v3 attestation verification as a third verified core beside EHBP and Sigstore.

- `SPEC.md`: the normative specification (the v3 document, both collateral profiles, SEV-SNP reports under the AMD Genoa and Turin roots, TDX v4 quotes under the Intel SGX root with replayed PCS collateral, every endorsement through `sigstore/SPEC.md`, policy assembly and strict validation, channel keys, freshness); every rule numbered for a lemma or fixture.
- `NOTES.md`: sources, what each reference verifier does behind every choice, the divergences between the Go and TypeScript verifiers, open questions, the native primitives each port must add (RSA-PSS SHA-384 and ECDSA P-384 for SEV-SNP, raw-point P-256 for TDX), the rule and code every one of the 192 tinfoil-conformance v3 fixtures reproduces, the fixture program and the revision self-check.
- `spec_check.py`: the numbering, code-table, one-code-per-rule, MUST-coverage and terminology self-check of `SPEC.md` (`python3 verifier/spec_check.py`); to be merged into `conformance/tools/`.
- `FIXTURES.md`, `fixtures.py` (sibling task): the collected v3 fixtures under `test-vectors/verifier/`.
- `dafny/` (planned): the sans-IO core (`attestation.dfy`, `spec_rules.dfy`, tests), translated into `generated/` like EHBP; it calls the Sigstore core for bundles.
- Ports (planned): a thin shim per language exposing `verify(document, nonce, pin, policy, now)` over the generated core and the port's `Crypto` glue.

Status: specification draft 0.2 (2026-12-02), config profile a provisional annex; no core or shims yet.

# sigstore/

Sigstore bundle verification as a second verified core beside EHBP.

- `SPEC.md`: the normative specification (v0.3 bundles, pinned trusted root, Rekor v1 and v2, SCTs, RFC 3161, DSSE/in-toto, message signatures; ECDSA P-256 and Ed25519 signers); every rule numbered for a lemma or fixture, rules only.
- `NOTES.md`: sources, the rationale for every choice made where upstream leaves options, divergences between Tinfoil's Go, TypeScript and Rust verifiers, open questions, the native crypto each port must supply, the sigstore-conformance and Tinfoil fixture mappings, the fixture program, and the revision self-check.
- `dafny/` (planned): the sans-IO core (`sigstore.dfy`, `spec_rules.dfy`, tests), translated into `generated/` like EHBP.
- `fixtures/` (planned): language-neutral fixtures in the EHBP fixture shape, one per rule, run by every port's adapter.
- Ports (planned): a thin shim per language exposing `verify(bundle, trustedRoot, artifact|digest, policy, now?)` over the generated core and the port's `Crypto` glue.

Status: specification draft 0.2 (2026-12-02, after adversarial review); no core, fixtures or shims yet.

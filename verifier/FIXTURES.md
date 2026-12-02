## The verifier family

`test-vectors/verifier/*.json` carry the v3 attestation verification cases of
tinfoil-conformance in the shape of
`conformance/schema/verifier-fixture.schema.json`: one fixture per source case
whose `operation` is the tinfoil-conformance stage (the names its adapters
implement; `verify-attestation-v3` is the end-to-end stage), whose `inputs`
carry the exact document bytes (`document_json`, base64, so a strict parser of
SPEC_V3 section 2 sees the original, including the two deliberately malformed
ones), the verifier's nonce (`nonce_hex`, empty for the block stages that do
not check it), the pinned repository (`repo`, the endorsement identity), the
pinned clock (`verification_time_unix`, when the source pins one) and the trust
anchors under `trust`: `amd` (a list of ASK+ARK product chains), `intel` (the
SGX root) and `sigstore` (the exact trusted-root bytes, base64). Anchors used by
several fixtures, and every production root, live once under
`test-vectors/verifier/trust/<name>.json` and are named by `{"ref": name}`;
the file holds the inline form of the same anchor, so resolving a reference is
a substitution. The adapter must not special-case ids.

`expect` carries `outcome`, the layer code tinfoil-conformance expects as
`tinfoil_code` (`ENVELOPE_REJECTED`, `PROVENANCE_REJECTED`, `QUOTE_REJECTED`,
`POLICY_REJECTED`; null on acceptance), `error_code` null for every fixture
(to be pinned by verifier/SPEC.md, whose codes are being written), and on
acceptance the verified facts the source pins under `outputs` (`code_digest`,
`code_measurement`, `enclave_measurement`, `tls_public_key_fp`,
`hpke_public_key`; 15 end-to-end accepts pin the channel keys, 13 of them the
measurements, 4 provenance accepts the code digest and measurement).
`spec_ref` names the rule ids of tinfoil-conformance
`docs/SPEC_COVERAGE_V3.md` the case exercises (read from the fixture id, or
from the generator comment for the dozen ids that name none) with the Tinfoil
specification sections the catalog cites; cases naming no rule carry a
layer-level citation.

Sources (`verifier/fixtures.py` records the commits):

- `tinfoil-conformance` at `81d1b81b501ebd2fbd4fd6772677735302e13052`,
  vectors/v3: 192 cases in 11 directories, all materialized, none skipped.
  Every case is self-contained: all collateral (VCEK, AMD CRL, Intel PCS
  responses, Sigstore bundles, freshness witnesses) is inside the document
  and no case needs the network.
- tinfoil-go at `e8992cf92edc5578bef8656c4e82b3382f9b8655` (`origin/main`),
  the production roots it embeds, which the four `embedded-roots` cases rely
  on without carrying: `trust/amd-genoa.json` and `trust/amd-turin.json`
  (verify/internal/quote/sev/*_cert_chain.pem, ASK then ARK in KDS order),
  `trust/intel-sgx-root.json` (verify/internal/quote/tdx/sgx_root_ca.pem) and
  `trust/sigstore-production.json` (verify/internal/endorsement/
  trusted_root.json, byte-identical to `test-vectors/sigstore/roots/
  sigstore-production.json`, SHA-256 `6494e21e...`).

Regenerate (and `--check` for drift) with the clones at hand:

```
conformance/.venv/bin/pip install jsonschema
conformance/.venv/bin/python verifier/fixtures.py \
  --tinfoil-conformance ~/tinfoil/tinfoil-conformance \
  --tinfoil-go ~/tinfoil/tinfoil-go [--tinfoil-go-ref origin/main] [--check]
```

Stages (`operation`), with accept / reject counts: `v3-check-envelope` 4 / 17,
`v3-authenticate-provenance` 4 / 30, `v3-assemble-policy` 3 / 26,
`v3-authenticate-quote` 6 / 30 (18 SEV-SNP, 18 TDX), `verify-attestation-v3`
15 / 57 (52 SEV-SNP, 20 TDX). The interface document also names
`v3-validate-quote` and `v3-bind-channel`; tinfoil-conformance has no fixtures
for them (the policy comparison and the channel binding are exercised through
`verify-attestation-v3`), so this family has none either.

Files, one per source directory: `envelope` 21, `provenance` 33, `policy` 29,
`quote-sev` 15, `quote-tdx` 17, `golden` 37, `golden-tdx` 20, `freshness` 14,
`frozen-time` 2, `embedded-roots` 3, `real-frozen` 1.

Counts by tag: stage `envelope` 21, `provenance` 34, `policy` 29, `quote` 36,
`full` 72; platform `sev` 154, `tdx` 38; `synthetic` 191, `real-frozen` 1;
`tinfoil-accept` 32, `tinfoil-reject` 160; collateral the document carries
`amd-vcek` 69, `amd-crl` 71, `intel-pcs` 37, `sigstore-code` 105,
`sigstore-platform` 100, `sigstore-freshness` 72; `embedded-roots` 4;
`needs-clock` 27. Expected `tinfoil_code`: `PROVENANCE_REJECTED` 68,
`POLICY_REJECTED` 42, `QUOTE_REJECTED` 30, `ENVELOPE_REJECTED` 20, null 32.

Sizes: 5,892,124 bytes of fixtures (`golden.json` 2.0 MB, `golden-tdx.json`
1.2 MB, `freshness.json` 0.7 MB, `policy.json` 0.5 MB, `provenance.json`
0.5 MB, `quote-tdx.json` 0.4 MB, `quote-sev.json` 0.3 MB, the rest under
0.1 MB each) plus 31,501 bytes under `trust/`. The largest single fixture is
the real-frozen document, 93 KB; none approaches 2 MiB, so no fixture is
stored under `large/`.

Trust material: the synthetic anchors are generated per case (fresh keys each
run of the tinfoil generators), so there is little to deduplicate: 64 AMD
chains, 37 Intel roots and 131 Sigstore roots are inline, and only three
synthetic anchors are shared, each by a pair of cases that differ in the clock
or the nonce alone (`trust/amd-8b214c2fa82b.json` and
`trust/sigstore-f8862cf91474.json` for `fr1-nonce-fresh`/`fr1-nonce-stale`,
`trust/amd-e51450ca33b0.json` for the two `frozen-time` cases). The four
production roots are referenced by the four `embedded-roots` cases.

What could not be captured as-is:

- `needs-clock` (27): the `v3-authenticate-quote` cases without
  `verification_time_unix` (13 SEV, 12 TDX, and `embedded-sev-rejects-synthetic`,
  `embedded-tdx-rejects-synthetic`) verify at the current time in the source.
  Their `note` records the window the synthetic material is valid in:
  2024-12-31 to 2034-12-30 for the SEV chain and CRL, 2023-01-01 to 2030-01-01
  for the TDX chain and PCS collateral; the two embedded cases reject at any
  time. A verifier without a clock can pin any instant inside the window. The
  nine clock-sensitive quote cases (`struct-crl-*`, `t24-*`, `frozen-time`)
  and all 72 end-to-end cases pin their clock in the source and need none.
- `embedded-roots` (4): the source supplies no anchor and relies on the
  verifier's embedded production roots; the fixtures name them under `trust/`
  instead, with both AMD product chains, since the source does not say which
  product a case needs.
- `real-sev-inference-tinfoil`, the only real document (captured from
  inference.tinfoil.sh, repo `tinfoilsh/confidential-model-router`, pinned at
  1786719630), expects `PROVENANCE_REJECTED`: tinfoil-conformance 4babd4e
  retired its platform-endorsements publisher, so the family holds no real
  acceptance until upstream captures a new document.
- The envelope-stage documents carry a zero SEV report (opaque to that stage),
  so their `sev` tag describes the document's declared format only.
- The two `v3-authenticate-provenance` cases of vectors/sigstore (bundle-level
  wrappers) are not in vectors/v3 and not materialized here.

# Research notes for `verifier/SPEC.md`

Working notes, not normative. Dated 2026-12-02 (revision 0.2 of the SPEC).
Go = tinfoil-go `origin/main` (go-sev-guest fork `tinfoilsh/go-sev-guest` at
`e9f4702`, go-tdx-guest v0.3.1, sigstore-go v1.2.2); TS = tinfoil-js
`packages/verifier` (native SEV/TDX, Sigstore through
`@freedomofpress/sigstore-browser` for certificate bundles and native code for
approvals). Paths are relative to each repository. The SPEC states decisions
only; every statement about what Go, TS or a vendor library does lives here.

## 1. Sources

Local:

- tinfoil-go `origin/main`: `verify/README.md`, `verify/{verifier,config,
  policy,artifacts,embedded,report,verification,errors,fingerprint}.go`,
  `verify/document/{document,collateral,config}.go`,
  `verify/document/collateral/*.go`, `verify/internal/endorsement/*.go`,
  `verify/internal/quote/{quote,config,legacy}.go`,
  `verify/internal/quote/sev/*.go` and `genoa_cert_chain.pem`,
  `turin_cert_chain.pem`, `verify/internal/quote/tdx/*.go` and
  `sgx_root_ca.pem`, `verify/internal/{crl,validity,runtime,policy}/*.go`,
  `verify/measurement/measurement.go`, `endorsement/config/*.go`,
  `endorsement/freshness/statement.go`, `internal/{statement,canonical}/*.go`,
  `verify/conformance/conformance.go` (the adapter), `mobile/verification.go`.
  No `docs/*.md`, `verify/SPEC.md` or V3 design document is carried by the
  repository (section 4, question 8).
- tinfoil-js `packages/verifier/src`: `document/document.ts`,
  `document/collateral/*.ts`, `internal/quote/sev/*.ts`,
  `internal/quote/tdx/*.ts`, `internal/quote/{quote,resolve,config,legacy}.ts`,
  `internal/policy/*.ts`, `internal/endorsement/*.ts`,
  `internal/sigstore/*.ts`, `internal/x509/*.ts`, `internal/runtime/*.ts`,
  `trust/`, `verifier.ts`, `verification.ts`, `errors.ts`;
  `packages/verifier/conformance/adapter.ts` (the adapter).
- tinfoil-conformance at `81d1b81`: `docs/V3_CONFORMANCE_INTERFACE.md`,
  `docs/SPEC_COVERAGE_V3.md`, `fixturegen/v3/*.py` (the generators, whose
  comments state each fixture's intent), `vectors/v3/*`.
- This repository: `sigstore/SPEC.md` (style, codes, the delegation
  surface), `SPEC.md` (EHBP), `test-vectors/verifier/*.json` (the 192
  fixtures, section 6).
- Embedded roots, read with openssl: Genoa ASK `SEV-Genoa` serial 020002 /
  ARK `ARK-Genoa` serial 020000 (RSA 4096, RSASSA-PSS SHA-384 MGF1 salt 48,
  CRL DP `https://kdsintf.amd.com/vcek/v1/Genoa/crl`); Turin ASK `SEV-Turin`
  030001 / ARK `ARK-Turin` 030000; Intel SGX Root CA serial
  `22650cd65a9d3489f383b49552bf501b392706ac`, P-256, pathlen 1, CRL DP
  `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der`. The
  AMD subject DN order is `OU, C, L, ST, O, CN`.
- The real-frozen document (`real-sev-inference-tinfoil`), decoded byte by
  byte: report 1184 B, VERSION 3, Genoa (0x19/0x11), SIGNER_INFO 0, POLICY
  0x30000, PLATFORM_INFO 0x27, all MBZ ranges zero, R/S bytes 48..71 zero,
  VCEK TCB (bl 0x0a, tee 0, snp 0x17, ucode 0x54) == REPORTED == CURRENT ==
  COMMITTED, hwID as 64 raw bytes equal to CHIP_ID, structVersion 0, **VCEK
  serial 0**, no AKI; the chain and the CRL (v2, revokes 020001) verify. The
  REPORT_DATA label is 33 bytes. It rejects at 5.2.12.2 (platform entry
  `repo` = `tinfoilsh/platform-endorsements`).

Upstream, fetched 2026-12-02: google/go-sev-guest `verify/verify.go`,
`validate/validate.go`, `abi/abi.go`, `kds/kds.go` (fork `e9f4702`);
google/go-tdx-guest `verify/verify.go`, `validate/validate.go`, `abi/abi.go`,
`pcs/pcs.go`. Not re-fetched: AMD 56860, AMD 57230, Intel DCAP A.3/A.4, the
Intel PCK and PCS specifications; offsets and OIDs were cross-checked against
both implementations and the decoded fixtures (`tdx-happy`, real-frozen).

## 2. Choices where the references leave options

Keyed by SPEC rule. The SPEC states the rule; what each reference does and
the rationale are here. "Both" means Go and TS agree.

| SPEC | Go | TS | Choice and why |
| --- | --- | --- | --- |
| 1.1.3 | both profiles | both profiles | both in scope; the config profile is a provisional annex until fixtured |
| 1.1.4, 7.2.6 | `EmbeddedConfig`/`EmbeddedArtifacts`/`ConfigAuthorizer` | `embeddedReferences`/`configAuthorizer` | out of scope: a callback cannot be modelled in Dafny |
| 3.1.1 | `json.Unmarshal` with `RejectUnknownMembers`, depth 10000, no size bound | strict `object(..., known)`, same bounds | the Sigstore reader's bounds (depth 64, strings 1 MiB) apply; neither reference bounds the document size and the SPEC no longer does either (rev 0.1's 16 MiB was dropped) |
| 3.1.2 | rejects unknown members everywhere except the runtime manifest and PCS bodies | same | same |
| 3.2.5 | unknown `cpu_evidence.format` rejected at the quote step (`quote.go:203`), after provenance | same (`quote.ts:121`) | envelope step, so the `v3-check-envelope` stage can decide it without collateral (question 6) |
| 3.2.7, 3.2.8 | `collateral` absent accepted; `collateral_format: ""` is the release profile | same | same |
| 3.3.4, 5.6.1, 5.6.2 | the core does not require `tls` or `hpke` (`TLSPublicKeyFP()` returns `ok=false`); the conformance adapter (`conformance.go:294-301`) requires **both** after all four layers pass, only in the full stage | same (`adapter.ts:303-307`) | the adapters' rule, as a binding step after the policy layer with envelope-layer codes; `envelope-pos-collateral` and `envelope-pos-device-item` carry no `tls` item and accept at the envelope stage |
| 3.3.7 | device items: `id` required, `kind`/`vendor`/`format`/`evidence` not required | same | relaxed to both |
| 3.4.3, 3.4.4 | known formats decoded at `document.Parse` (`collateral.Decode`): unknown data members rejected, listed members optional, emptiness checked at the quote step | same | same: shape at the envelope, presence at the reading step (`struct-empty-*` are `QUOTE_REJECTED`, `envelope-pos-collateral` accepts) |
| 3.4.4 `repo`/`tag` | `collateral/sigstore.go:58-61`: only `digest` required | `sigstore.ts:28-30` same | optional hints |
| 3.4.4 `container-provenance/v1`, 5.2.32 | Go only (`container.go`) | no container code | kept in the provisional annex |
| 3.6.1 | `Pin{Repo, Project}`, both set accepts either | one `repo` string | one typed pin |
| 3.6.4 | `FreshnessMaxAge` default 7 d, skew 5 min (`freshness.go`) | `freshnessMaxAgeMs`, `time.ts` | same |
| 3.7.2, 5.2.1 | no `now` to sigstore-go for certificate bundles | same | no `now` for certificate bundles; `now + 300 s` for approvals |
| 3.8.1 | whatever `crypto/x509` accepts | also `rsa-pkcs1-sha256` (registry helper paths) | the algorithms actually used |
| 3.8.4 serial 0 | `crypto/x509` accepts | `certificate.ts` accepts | accepted; the Sigstore core's parser (positive serial) is not reused for 5.3/5.4 |
| 3.8.6 | `pem.Decode` ignores RFC 7468 headers | rejects | rejected (strict) |
| 4.2.2 | pins the KDS `cert_chain` per product, ignores the document's copy beyond shape | same | same |
| 4.5.1 | `certificate.Extensions{RunnerEnvironment: "github-hosted"}` + issuer matcher | `WorkflowIdentityPolicy` | the Sigstore core's identity: SAN pattern, exact issuer, extension `.1.11` |
| 4.5.2, 5.2.9 | SAN regex `^https://github\.com/<repo>/\.github/workflows/[^/@]+@refs/tags/[^@]+$` | same | glob `*@refs/tags/**` plus the non-empty-tag post-check; question 2 |
| 4.5.3, 5.2.12.3 | regex `platform-release\.yml@refs/tags/platform-v[0-9][^@]*` | same | glob `platform-v**` plus post-checks |
| 5.2.1 | sigstore-go admits `hashedrekord 0.0.1`; does not compare `.1.1` with `.1.8` | library rejects 0.0.1; `certificate.ts:154` rejects `.1.1`/`.1.8` disagreement | the Sigstore core's rules (weaker than TS on both); question 13 |
| 5.2.3 | custom `TrustedMaterial` with the registry issuer as Fulcio CA, `NewShortCertificateIdentity("", "^$", registryID, "")` | native (`certified.ts:43-56`: body digest and signature equality, checkpoint and inclusion, subject digest) | plain delegation to a pinned-certificate key-set entry that the Sigstore core does not have yet; the path is unimplementable until it does (question 1) |
| 5.2.4 | `strings.ToLower` after `hex.DecodeString` (either case) | either case then lowercase | lowercase only |
| 5.2.6 | never reads `_type` for code/platform bundles (its in-toto decoder accepts v0.1) | same (`provenance.ts:187-198`) | no `_type` re-check: the Sigstore core already fixes `_type` to v1 or v0.1 |
| 5.2.10 | `shapeFromPredicate` reads the four members through `structpb` (float64), extras pass | `provenance.ts:242` presence of the four, extras pass | the four required, integral floats accepted, extras ignored |
| 5.2.19 | earliest `Tlog` timestamp over all entries (`freshness.go:101`) | first entry's promise only (`certificate.ts:103`) | earliest verified Rekor v1 integrated time |
| 5.2.20 | rebuilds the core from a struct and drops `"scope":""`/`"runtime":null` on `/v1` (`statement.go:61-63,222`) | same (`approval.ts:212-219`) | "remove `predicate.freshness`, JCS"; equal on every input 5.2.26.1 accepts (it rejects `scope`/`runtime` on `/v1`) |
| 5.2.21 `keyid` | empty or the hint | empty only (`keyed.ts:92`, `certified.ts:39`) | either |
| 5.2.21 `integratedTime` | `== 0` required (`endorsement.go:630`) | absent required (`keyed.ts:129`) | absent or 0 |
| 5.2.22 | TSA policy OID required | same | same |
| 5.2.25 | signature time `<= now + 300 s` only | also `>= now - maxAge` (`approval.ts:398`) and the TSA policy OID on the outer timestamp (`timestamp.ts:144`) | Go's; the outer timestamp is now the Sigstore core's (its `now + 300 s` bound) |
| 5.2.27 | `RuntimeFromConfig` is `json.Unmarshal` (`runtime.go:1003`) | YAML `parseAllDocuments(text, { uniqueKeys: true })` (`config.ts:369`) | JSON; divergence 1, question 4 |
| 5.3.3 | any version with a non-zero CPUID FMS | 2..5 at parse, 2 rejected at `productLine` | 3..5 |
| 5.3.4 | `ReportToAbiBytes(ReportToProto(b)) == b`; the fork reads and writes LAUNCH/CURRENT_MIT_VECTOR unconditionally (`abi.go:583-584,745-746`), so 0x1F8..0x208 is **not** MBZ-checked for v3/v4; the 368 trailing signature bytes **are** (`abi.go:590`); a CPUID_STEP high nibble fails the round trip | explicit MBZ ranges (`report.ts:215-233`) | the explicit list, mitigation vectors MBZ below v5, CPUID_STEP bits 7:4 MBZ |
| 5.3.5 | all-zero CHIP_ID rejected at authentication | at the policy layer (`expectations.ts:245`, after machine lookup) | quote layer (Go) |
| 5.3.6 PLATFORM_INFO 63:8 | policy layer (`expectations.go:84`) | policy layer (`expectations.ts:304`) | moved to 5.5.19 (policy layer) in rev 0.2 |
| 5.3.7 | `abi.go:138` `genoaModel = 0x11` exactly; Turin restricted to model 0x02 by tinfoil-go | exact (0x19, 0x11), (0x1A, 0x02) | exact pairs (both) |
| 5.3.11, 5.3.13 | one code for chain failures | same | `QUOTE_COLLATERAL_EXPIRED` split out because `frozen-time` tests the window alone |
| 5.3.13 | go-sev-guest `verifyCRL` (`verify.go:306-327`) checks **neither** bound of the CRL window (the `NextUpdate` test is on its cached path); tinfoil-go checks at `now` | both ends | both ends |
| 5.3.14 | ASK serial only | ASK and VCEK serial (`authenticate.ts:894`) | ASK only: every VCEK carries serial 0 (real-frozen), so a VCEK-serial check decides nothing |
| 5.3.15 | reads 72 bytes into `big.Int` | bytes 48..71 must be zero (`report.ts:288`) | `r`, `s` below the curve order (equivalent; the explicit zero check was redundant) |
| 5.3.17, 5.5.3 | the 0..127 bound comes from the KDS REST parameter table (`kds.go:292`), applied to the selected policy at assembly | same, at assembly | at assembly (5.5.3, policy layer); AMD's layouts give 8 bits per level and no bound is applied to report TCBs |
| 5.4.2 | PCE SVN at 8, QE SVN at 10 (`abi.go:99-103`) | same (`abi.ts:128`) | same (rev 0.1 had them swapped) |
| 5.4.7 | Platform or Processor CA | Platform only | Platform only (question 3) |
| 5.4.10 | `pcsCollateralKey` re-encodes with `url.Values.Encode()` (sorted) | `collateralKey` sorts | drop `tcbEvaluationDataNumber`, sort, lowercase |
| 5.4.10 root CRL | the QE identity issuer root's CDP (go-tdx-guest) | the trusted root's CDP (`authenticate.ts:1048`) | the trusted root's |
| 5.4.13.1 | `checkSignedCollateralBody` requires exactly two members | reads the member and `signature`, ignores others | exactly two (Go) |
| 5.4.14, 5.4.15 hex case | `hex.DecodeString` (either case) | `pcs.ts:384` either case | either case, compared as bytes; Intel emits uppercase (`tdx-happy` `attributesMask: "FFFFFFFFFFFFFFFF"`) |
| 5.4.14 `tcbType` | ignored | ignored | absent or 0 (fail closed on a future type) |
| 5.4.14 `tcbStatus` | — | validated against the seven strings at decode | same |
| 5.4.15 `isvsvn` | `uint32` (`pcs.go:121`) | 32-bit (`pcs.ts:356`) | 0..2^32-1 |
| 5.4.17 | `tcbEvaluationRecorder.checkIssueDates` (`authenticate.go:391`) | `verifyStatement` (`authenticate.ts:1148`) | both ends (go-tdx-guest alone checks `nextUpdate` only) |
| 5.4.19 FMSPC/PCEID | go-tdx-guest `verify.go:968` compares lowercase cert hex to the JSON string case-sensitively | same (`authenticate.ts:278-281`) | decoded bytes (more lenient than both; a PCS body with uppercase `fmspc` would fail both references) |
| 5.4.20 module identity | go-tdx-guest `verify.go:898-915` matches `id` and `isvsvn` only | also `mrsigner` and `attributes` | TS (a tightening, stated as a Choice) |
| 5.4.20 `TDX_` id | `fmt.Sprintf("TDX_%02X")` (uppercase) | uppercase two digits | uppercase, two digits |
| 5.4.21 | `UpToDate` only | same | same; `advisoryIDs` unread |
| 5.5.3, 5.5.6 | pin conflict reported before the product rules | same | the SPEC's written order (5.5.3 before 5.5.6) differs; same layer (question 14) |
| 5.5.7 | `ResolvePlatformMeasurement` | `resolvePlatformMeasurement` | same; `gpus` compared only when the measurement declares it |
| 5.5.8 | `copy(configID[:], hash)` (48-byte MRCONFIGID, first 32 the digest) | `configId.set(r.hash)` | same |
| 5.5.13 DEBUG | `sev/expectations.go:72` refuses DEBUG regardless of the policy | `sev/expectations.ts:281` equality only (`got.debug !== g.debug`) | equality (TS): `pos-debug` (report DEBUG set, policy `debug: true`) expects accept; Go's unconditional refusal fails that fixture |
| 5.5.13 other bits | go-sev-guest ceiling/floor then `gotPolicy != wantPolicy` | equality | equality |
| 5.5.17, 5.5.18 | go-sev-guest `validate.go:563-591` orders committed <= current as one number `major<<16\|minor<<8\|build`, no committed floor | floors the committed TCB and committed build/version under provisional firmware (`expectations.ts:1077-1082,1116-1133`) | TS; the committed level is the fallback |
| 5.5.19 | policy layer, equality | policy layer, equality | equality, bits 63:8 zero |
| 5.5.20 | reads the actual bytes (`validate.go:778,784`) | reads the bytes | reads the bytes (zero below v5 by 5.3.4) |
| 5.5.22 | the fork (`validate.go:451-452`) slices CHIP_ID to 8 bytes for Turin | HWID width (`expectations.ts:1151`) | HWID width (both) |
| 5.5.26, 5.5.27 TUD.DEBUG | `expectations.go` equality with `td_attributes` | equality; `authenticate.ts:61-62` allows bit 0 in FIXED0 | equality (both); `t11-td-debug` rejects because the golden policy pins bit 0 clear |
| 5.5.31 | go-tdx-guest `validate.go:33-45,326-331` enforces `xfamFixed0 = 0x0006DBE7`, `tdAttributesFixed0 = 0x1\|1<<28\|1<<30\|1<<63` | `authenticate.ts:975-978,1299-1305` same masks | same (both) |
| 6.1.3 | no error codes, a `Layer` and a message | a `layer` and a message | nest the Sigstore code under `PROVENANCE_BUNDLE` |
| 6.1.6 | four coarse codes in the adapter | same | every fine code maps to its layer's coarse code |

## 3. Divergences found between Tinfoil's verifiers

1. **Config file syntax.** Go `endorsement/config/runtime.go:1003`
   (`RuntimeFromConfig`) and `provenance.go:911` parse the config as JSON;
   TS `internal/runtime/config.ts:369` parses it as YAML. A YAML config (the
   `tinfoil-config.yml` of the registry) passes TS and fails Go unless it is
   also valid JSON. SPEC 5.2.27 chooses JSON (question 4).
2. **Collateral digest case.** Go `provenance.go:203,481` and TS
   `certificate.ts:131` accept either hex case; SPEC 5.2.4 requires lowercase.
3. **Witness log time.** Go `freshness.go:101` takes the earliest `Tlog`
   timestamp over every entry; TS `certificate.ts:103` uses only the first
   entry's promise and rejects when its log is unknown. SPEC 5.2.19 follows Go.
4. **Unknown-log entries and SCT handling** inherit the Sigstore divergences
   (`sigstore/NOTES.md` section 3, items 5 and 7). The SPEC delegates to the
   Sigstore core, which rejects.
5. **`integratedTime` on approvals.** Go requires 0; TS requires absent. SPEC
   5.2.21 accepts both.
6. **SEV report version.** TS rejects versions outside 2..5 and 2 at
   `productLine`; Go only requires a non-zero FMS. SPEC 5.3.3: 3..5.
7. **Reserved bytes.** TS checks each MBZ range; Go requires a canonical
   round trip, which does not cover the mitigation-vector bytes for v3/v4
   reports but does cover the 368 trailing signature bytes and rejects a
   CPUID_STEP high nibble. SPEC 5.3.4 lists every range and makes the high
   nibble MBZ.
8. **Product table.** Both accept exactly Genoa model 0x11 and Turin model
   0x02 (go-sev-guest's wider Genoa table is not reached: the fork pins
   `genoaModel = 0x11`). No divergence; rev 0.1 claimed one.
9. **VCEK revocation.** TS checks the VCEK serial; go-sev-guest only the ASK.
   SPEC 5.3.14 checks the ASK only (the VCEK serial is always 0).
10. **Signature component width.** TS rejects non-zero bytes 48..71 of R and
    S; Go relies on `big.Int`. SPEC 5.3.15 requires `r`, `s` below the order,
    which rejects the same inputs.
11. **Provisional firmware floors.** TS floors COMMITTED_TCB and the
    committed build/version; go-sev-guest only orders committed <= current.
    SPEC 5.5.17 and 5.5.18 follow TS (a Choice).
12. **HWID comparison.** Both compare on the HWID's width for Turin (the fork
    carries the fix); go-sev-guest upstream compares full width and skips
    the check when CHIP_ID is all zeros. SPEC 5.3.5.2 rejects an all-zero
    CHIP_ID at the quote layer (Go); TS does it at the policy layer.
13. **PCK CA.** TS only `platform`; go-tdx-guest `platform` or `processor`.
    SPEC 5.4.7.2: platform.
14. **Root CA CRL source.** TS the trusted root's CDP; go-tdx-guest the QE
    identity issuer root's. Same URL in practice.
15. **TDX fixed masks.** Both enforce the XFAM and TDATTRIBUTES masks (TS
    natively, Go through go-tdx-guest `validate.go`). No divergence; rev 0.1
    claimed one.
16. **TDX `issueDate`.** Go and TS agree; go-tdx-guest alone does not check it.
17. **TDX statement body shape.** Go requires exactly the two top-level
    members; TS ignores others. SPEC 5.4.13.1 follows Go.
18. **Guest policy semantics.** Go runs go-sev-guest's ceiling/floor
    comparison, then equality, and refuses DEBUG unconditionally; TS equality
    only. SPEC 5.5.13.2: equality on every bit, DEBUG included (`pos-debug`).
19. **PLATFORM_INFO reserved bits.** Both reject bits above 7 at the policy
    layer. SPEC 5.5.19.
20. **Collateral format and `cpu_evidence.format` ordering.** Both reject an
    unknown evidence format at the quote step after provenance; SPEC 3.2.5
    moves it to the envelope (choice).
21. **TLS/HPKE items.** Neither core requires them; both adapters require
    both, after all four layers, in the full stage only. SPEC 5.6.1 and 5.6.2
    do the same.
22. **Pin shape.** Go `Pin{Repo, Project}`; TS one `repo` string; SPEC a typed
    pin (3.6.1).
23. **Error identity.** Neither reference has error codes; the conformance
    suite's four coarse codes are the only shared vocabulary (6.1.6).
24. **Report JSON** and 25. **Mobile bridge**: out of scope (1.1.2).
26. **Evaluation order.** Both check VCEK/CRL emptiness, chain shape and the
    CRL window before report size/version (SEV), and `issueDate` last and
    CRL windows at fetch (TDX); go-tdx-guest combines body-field errors; both
    report a pin conflict before the product rules. SPEC 5.0.1 makes only the
    layer order normative and claims nothing about any reference's fine order.
27. **FMSPC/PCEID case.** Both compare the PCS strings case-sensitively
    against lowercase certificate hex; SPEC 5.4.19 compares bytes.
28. **Container provenance.** Go only; TS has no container code.
29. **Certified approval outer timestamp.** TS requires the Sigstore TSA
    policy OID on it and floors the signature time at `now - maxAge`; Go
    neither. SPEC 5.2.25 (provisional) follows Go.

## 4. Open questions

1. **Closed by `sigstore/SPEC.md` 3.5.9 and 5.2.9.** A key-set entry may be
   a pinned certificate (DER bytes, hint, `validFor`); certificate signer
   material whose leaf equals it byte for byte is verified as key-signed
   under its SPKI (5.3.6 compares the leaf DER, 5.6.1 the entry's `validFor`,
   5.7 and 5.8 as for a key, `requireObserverTime` applies). SPEC 5.2.3 can
   now pass the registry certificate's DER as that entry. The original
   question, for the record: SPEC 5.2.3 is
   a plain delegation that needs `sigstore/SPEC.md` to grow a key-set entry
   marked *pinned certificate*: 5.1.5 accepts certificate signer material
   whose leaf SPKI equals the entry's `spki`; 5.2.1 parses the leaf; 5.2.2 to
   5.2.7 and 5.6 to 5.8 are skipped; 5.3.6 compares the Rekor body's
   `x509Certificate` to the leaf DER; the DSSE signature, body digest,
   checkpoint, inclusion proof and subject digest are verified as for a
   key-signed bundle. Until that entry exists the certified path is
   unimplementable and 5.2.24.2 rejects every `/v2` endorsement under the
   default roots. TS `certified.ts` is the model implementation.
2. **Glob versus regex for workflow identities.** `*` matches `@`, so
   `.github/workflows/*@refs/tags/**` admits a SAN whose workflow file name
   contains `@`; the reference regex `[^/@]+` does not. Either add a
   `[^@]`-style class to the Sigstore pattern language or accept the gap;
   today no Tinfoil workflow file contains `@`.
3. **Processor CA.** Should a PCK chain through `Intel SGX PCK Processor CA`
   be accepted? TS rejects, Go accepts. The fleet uses Platform CA
   certificates.
4. **Config syntax.** JSON (Go) or YAML (TS)? The registry serves
   `tinfoil-config.yml`. If YAML is authoritative the Dafny core needs the
   YAML subset the configs use, or the registry must publish a JSON rendering
   whose digest is the endorsed one. The first question to settle before the
   config annex is fixtured.
5. **PLATFORM_INFO bit 6 on Turin.** Both references model bit 6 as
   `IOMMU_WRITE_SAFE` and require `iommu_write_safe` true on Turin, and SPEC
   5.5.3 follows them; the production Turin policy in the real-frozen
   artifact (`amd-turin-prod`) omits the member (absent = false) and would
   fail 5.5.3. AMD 56860 was not re-read for bits 6 and 7. Confirm both
   before Turin fixtures are frozen.
6. **Unknown `cpu_evidence.format` layer.** SPEC 3.2.5 rejects at the
   envelope; both references at the quote step. The `v3-check-envelope`
   stage emits `cpu_evidence_format` as an output. If a fixture ever carries
   an unknown format with `expected.accepted: true` at the envelope stage,
   move the check to 5.3/5.4.
7. **Where freshness lives.** The suite expects `PROVENANCE_REJECTED` for
   stale witnesses, so 5.7 stays inside the provenance layer.
8. **The V3 design documents.** `SPEC_V3.md`, `POLICY_VALIDATION.md`,
   `PLATFORM_ENDORSEMENTS.md`, `VERIFICATION_ARCHITECTURE.md`,
   `FORMAT_DECISIONS.md` are cited by the conformance catalog but are not in
   any local repository. A pass against the originals is needed before 0.3.
9. **Device evidence.** When a policy can require a device, a step between
   5.5 and 5.6 and a `DEVICE_*` code family are added.
10. **`now` for certificate bundles.** Passing `now + skew` to the Sigstore
    core would reject a future-dated Rekor time even where no witness rule
    applies. Not done, to match the references.
11. **Real-frozen document.** Rejects at the retired platform publisher. A
    fresh production capture is needed for an accepting real-world fixture.
12. **TDX quote v5.** Rejected by 5.4.3.1; a version-5 layout is future work.
13. **Delegated Sigstore policy weaker than TS.** The Sigstore core admits
    `hashedrekord 0.0.1` entries and does not compare Fulcio `.1.1` with
    `.1.8`; TS rejects both. Neither is a Tinfoil rule; if either should be,
    it belongs in `sigstore/SPEC.md`.
14. **Evaluation order inside the policy layer.** The references report a
    pin conflict (5.5.6) before the product rules (5.5.3); the SPEC's fine
    order is the written one. Only the layer is comparable today (6.1.6).

## 5. Native primitives the core will need, per port

The core is sans-IO Dafny; each port supplies these through its `Crypto`
glue. Beyond the Sigstore core's five (SHA-256, SHA-384, ECDSA P-256 and
P-384 verify over a message or a digest, Ed25519 verify), the attestation
verifier adds:

| Primitive | Where used | Go | JavaScript (Node 20+, browsers) | Python (`cryptography`) | Rust (RustCrypto) | Swift (CryptoKit / Security) | Kotlin / JVM |
| --- | --- | --- | --- | --- | --- | --- | --- |
| RSASSA-PSS verify, SHA-384, MGF1-SHA-384, salt 48 | 5.3.11 (VCEK<-ASK, ASK<-ARK), 5.3.13 (AMD CRL) | `rsa.VerifyPSS(pub, crypto.SHA384, digest, sig, &rsa.PSSOptions{SaltLength: 48})` | `subtle.importKey("spki", der, {name:"RSA-PSS", hash:"SHA-384"})`, `subtle.verify({name:"RSA-PSS", saltLength:48}, ...)`; an SPKI labelled `id-RSASSA-PSS` must be relabelled `rsaEncryption` before import | `pub.verify(sig, msg, padding.PSS(mgf=MGF1(SHA384()), salt_length=48), SHA384())` | `rsa::pss::VerifyingKey::<Sha384>::new(pub)`, `verify(msg, &Signature)`; fix salt 48 explicitly | `SecKeyVerifySignature(key, .rsaSignatureMessagePSSSHA384, ...)` (salt = hash length, 48) | `Signature.getInstance("SHA384withRSA/PSS")` + `PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1)`; Android API 23+ or BouncyCastle |
| ECDSA P-384 verify over a message with SHA-384, signature as raw `r \|\| s` | 5.3.15 | `ecdsa.Verify(pub, H384(msg), r, s)` | `subtle.verify({name:"ECDSA", hash:"SHA-384"}, key, raw96, msg)` | `pub.verify(der, msg, ec.ECDSA(SHA384()))` after raw->DER | `p384::ecdsa::Signature::from_slice(raw)` | `P384.Signing.ECDSASignature(rawRepresentation:)` | `Signature.getInstance("SHA384withECDSA")` after raw->DER |
| ECDSA P-256 verify, raw `r \|\| s`, key as an uncompressed point | 5.4.18 | `ecdsa.Verify` with point parsing | `subtle.importKey("raw", 0x04\|\|x\|\|y, {name:"ECDSA", namedCurve:"P-256"})` | `EllipticCurvePublicKey.from_encoded_point(SECP256R1(), bytes)` | `p256::ecdsa::VerifyingKey::from_sec1_bytes` | `P256.Signing.PublicKey(x963Representation:)` | `ECPublicKeySpec(ECPoint(x, y), params)` |

Everything else is in the core: the SEV report and TDX quote readers, the
TCB_VERSION layouts, the strict DER walker already needed by the Sigstore
core (reused for the X.509 subset of 3.8.4, VCEK and PCK extensions, CRLs,
RSA-PSS parameters), PEM block splitting, the PCS collateral key, the TCB
level matcher, the JSON member-bytes extractor (5.2.6, 5.4.13.1), JCS, the
PAE and the REPORT_DATA derivation. RSA re-enters only for the AMD chain
(PSS-SHA-384); a TDX-only port can reject SEV-SNP evidence with
`QUOTE_UNSUPPORTED`. X25519 is never exercised by verification.

## 6. Reproduction of the tinfoil-conformance v3 fixtures

Every one of the 192 fixtures of `test-vectors/verifier/*.json`, by stage,
with the SPEC rule that rejects it (the first failing rule in 5.0.1 order)
and the fine code, or `accepts`. For a Sigstore-core failure the cause is
given as `PROVENANCE_BUNDLE/<SIGSTORE_CODE>`. The last column was checked
against the fixture's expected coarse code through 6.1.6: **all 160 rejects
land in the expected layer and all 32 accepts accept; no mismatch**. Stage
semantics: a block stage runs the layers up to its own and, with an empty
`nonce_hex`, skips 5.1.3 to 5.1.6; `verify-attestation-v3` runs everything
including 5.6.

Needs-clock rule: the 27 fixtures tagged `needs-clock` (13 SEV and 12 TDX
`v3-authenticate-quote` cases plus the two embedded-roots quote cases) pin
no `verification_time_unix`; the implied rule is that `now` lies inside
every window of their synthetic collateral: `[2024-12-31, 2034-12-30]` for
the SEV chain and CRL, `[2023-01-01, 2030-01-01]` for the TDX chain and PCS
collateral (the two embedded cases reject at any `now`). One fixed instant,
`1768435200` (2026-01-15T00:00:00Z, the TDX `ISSUED_AT` the clocked TDX
cases use), satisfies all 27: `sev-happy` and `tdx-happy` accept,
`struct-crl-expired` (CRL `nextUpdate` 2025-01-01) and `t24-crl-expired`
(PCK CRL window 2023-01-01 to 2023-02-01) reject. Fixtures whose expected
Tinfoil coarse code the SPEC's layer assignment would not reproduce: none.

#### `v3-check-envelope` (21 fixtures: 4 accept, 17 reject)

| Fixture | Expected | Rule | Code |
| --- | --- | --- | --- |
| `envelope-happy` | accept | accepts | |
| `envelope-pos-collateral` | accept | accepts | |
| `envelope-pos-crypto-items` | accept | accepts | |
| `envelope-pos-device-item` | accept | accepts | |
| `e1` | `ENVELOPE_REJECTED` | 3.2.1 | `ENVELOPE_INVALID` |
| `e10` | `ENVELOPE_REJECTED` | 3.3.3 | `ENVELOPE_INVALID` |
| `e11` | `ENVELOPE_REJECTED` | 3.3.2 | `ENVELOPE_UNSUPPORTED_FORMAT` |
| `e12` | `ENVELOPE_REJECTED` | 3.3.7.1 | `ENVELOPE_INVALID` |
| `e13` | `ENVELOPE_REJECTED` | 3.4.1 | `COLLATERAL_INVALID` |
| `e14` | `ENVELOPE_REJECTED` | 5.1.3 | `ENVELOPE_NONCE_MISMATCH` |
| `e15` | `ENVELOPE_REJECTED` | 5.1.4 | `ENVELOPE_HASH_MISMATCH` |
| `e16` | `ENVELOPE_REJECTED` | 5.1.4 | `ENVELOPE_HASH_MISMATCH` |
| `e17` | `ENVELOPE_REJECTED` | 5.1.6 | `ENVELOPE_REPORT_DATA_MISMATCH` |
| `e2` | `ENVELOPE_REJECTED` | 3.2.1 | `ENVELOPE_INVALID` |
| `e3` | `ENVELOPE_REJECTED` | 3.2.1 | `ENVELOPE_INVALID` |
| `e4` | `ENVELOPE_REJECTED` | 3.2.6 | `ENVELOPE_INVALID` |
| `e5` | `ENVELOPE_REJECTED` | 3.2.3.1 | `ENVELOPE_INVALID` |
| `e6` | `ENVELOPE_REJECTED` | 3.2.10 | `ENVELOPE_INVALID` |
| `e7` | `ENVELOPE_REJECTED` | 3.2.1 | `ENVELOPE_INVALID` |
| `e8` | `ENVELOPE_REJECTED` | 3.2.3.2 | `ENVELOPE_UNSUPPORTED_FORMAT` |
| `e9` | `ENVELOPE_REJECTED` | 3.2.4 | `ENVELOPE_INVALID` |

#### `v3-authenticate-provenance` (34 fixtures: 4 accept, 30 reject)

| Fixture | Expected | Rule | Code |
| --- | --- | --- | --- |
| `provenance-happy` | accept | accepts | |
| `provenance-pos-multi-subject` | accept | accepts | |
| `provenance-pos-other-tag` | accept | accepts | |
| `provenance-pos-wildcard-workflow` | accept | accepts | |
| `embedded-sigstore-rejects-synthetic` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/CERTIFICATE_INVALID` |
| `p-code-bad-commit` | `PROVENANCE_REJECTED` | 5.2.5.1 | `PROVENANCE_IDENTITY` |
| `p-code-ref-not-tag` | `PROVENANCE_REJECTED` | 5.2.5.1 | `PROVENANCE_IDENTITY` |
| `p-code-tag-mismatch` | `PROVENANCE_REJECTED` | 5.2.9 | `PROVENANCE_IDENTITY` |
| `p-no-subject` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_STATEMENT` |
| `p1` | `PROVENANCE_REJECTED` | 5.2.7 | `PROVENANCE_COLLATERAL_MISSING` |
| `p10` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/DIGEST_MISMATCH` |
| `p11-issuer` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p11-runner` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p11-san` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p12` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/SCT_DUPLICATE_LOG` |
| `p13-missing-shape` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-no-rtmr1` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-no-snp` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-no-tdx` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-predicate-type` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-shape-missing-member` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-shape-negative` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-shape-not-object` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p13-tdx-not-struct` | `PROVENANCE_REJECTED` | 5.2.10 | `PROVENANCE_STATEMENT` |
| `p14-path` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p14-ref` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p3` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_BUNDLE` |
| `p4-two-sigs` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_BUNDLE` |
| `p4-zero-sigs` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_BUNDLE` |
| `p5` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/CERTIFICATE_INVALID` |
| `p6` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/SCT_MISSING` |
| `p7` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/TLOG_INSUFFICIENT` |
| `p8` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/CERTIFICATE_EXPIRED` |
| `p9` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/SIGNATURE_INVALID` |

#### `v3-assemble-policy` (29 fixtures: 3 accept, 26 reject)

| Fixture | Expected | Rule | Code |
| --- | --- | --- | --- |
| `policy-happy` | accept | accepts | |
| `policy-pos-fmc-spl` | accept | accepts | |
| `policy-pos-multi-machine` | accept | accepts | |
| `i-not-hex` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `i-plat-bad-commit` | `PROVENANCE_REJECTED` | 5.2.5.1 | `PROVENANCE_IDENTITY` |
| `i-plat-ref-not-tag` | `PROVENANCE_REJECTED` | 5.2.5.1 | `PROVENANCE_IDENTITY` |
| `i-plat-wrong-repo` | `PROVENANCE_REJECTED` | 5.2.12.2 | `PROVENANCE_ARTIFACT_MISMATCH` |
| `i-sev-len` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `i-tdx-len` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `i-unknown-policy` | `PROVENANCE_REJECTED` | 5.2.14 | `POLICY_ARTIFACT_INVALID` |
| `p15-tag` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p15-workflow` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `p16` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/CERTIFICATE_EXPIRED` |
| `p2` | `PROVENANCE_REJECTED` | 5.2.12.1 | `PROVENANCE_COLLATERAL_MISSING` |
| `pl-bad-format` | `PROVENANCE_REJECTED` | 5.2.13.2 | `POLICY_ARTIFACT_INVALID` |
| `pl-bad-launch-tcb` | `PROVENANCE_REJECTED` | 5.2.15 | `POLICY_ARTIFACT_INVALID` |
| `pl-bad-tcb` | `PROVENANCE_REJECTED` | 5.2.15 | `POLICY_ARTIFACT_INVALID` |
| `pl-block-mismatch` | `PROVENANCE_REJECTED` | 5.2.14 | `POLICY_ARTIFACT_INVALID` |
| `pl-dangling-measurement` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `pl-measurement-no-shape` | `PROVENANCE_REJECTED` | 5.2.14 | `POLICY_ARTIFACT_INVALID` |
| `pl-missing-required` | `PROVENANCE_REJECTED` | 5.2.15 | `POLICY_ARTIFACT_INVALID` |
| `pl-negative-tcb-eval` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `pl-require-author-key` | `PROVENANCE_REJECTED` | 5.2.15 | `POLICY_ARTIFACT_INVALID` |
| `pl-tdx-block-mismatch` | `PROVENANCE_REJECTED` | 5.2.14 | `POLICY_ARTIFACT_INVALID` |
| `pl-tdx-empty-measurements` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `pl-tdx-missing-required` | `PROVENANCE_REJECTED` | 5.2.16 | `POLICY_ARTIFACT_INVALID` |
| `pl-unknown-member` | `PROVENANCE_REJECTED` | 5.2.15 | `POLICY_ARTIFACT_INVALID` |
| `pl-unsupported-platform` | `PROVENANCE_REJECTED` | 5.2.14 | `POLICY_ARTIFACT_INVALID` |
| `pl-vmpl-range` | `PROVENANCE_REJECTED` | 5.2.15 | `POLICY_ARTIFACT_INVALID` |

#### `v3-authenticate-quote` (36 fixtures: 6 accept, 30 reject)

| Fixture | Expected | Rule | Code |
| --- | --- | --- | --- |
| `pos-frozen-time-replays-crl-window` | accept | accepts | |
| `sev-happy` | accept (needs-clock) | accepts | |
| `struct-crl-at-this-update` | accept | accepts | |
| `t24-crl-at-this-update` | accept | accepts | |
| `t24-issued-at-verification-time` | accept | accepts | |
| `tdx-happy` | accept (needs-clock) | accepts | |
| `embedded-sev-rejects-synthetic` | `QUOTE_REJECTED` (needs-clock) | 5.3.11.1 | `QUOTE_CHAIN_INVALID` |
| `embedded-tdx-rejects-synthetic` | `QUOTE_REJECTED` (needs-clock) | 5.4.8.1 | `QUOTE_CHAIN_INVALID` |
| `neg-frozen-time-outside-crl-window` | `QUOTE_REJECTED` | 5.3.13.2 | `QUOTE_COLLATERAL_EXPIRED` |
| `s1-report-version` | `QUOTE_REJECTED` (needs-clock) | 5.3.3 | `QUOTE_UNSUPPORTED` |
| `s12-signer-key` | `QUOTE_REJECTED` (needs-clock) | 5.3.5.1 | `QUOTE_UNSUPPORTED` |
| `s20-product` | `QUOTE_REJECTED` (needs-clock) | 5.3.7 | `QUOTE_UNSUPPORTED` |
| `s26-revoked-ask` | `QUOTE_REJECTED` (needs-clock) | 5.3.14 | `QUOTE_REVOKED` |
| `s26-wrong-root` | `QUOTE_REJECTED` (needs-clock) | 5.3.11.1 | `QUOTE_CHAIN_INVALID` |
| `s8-s25-signature` | `QUOTE_REJECTED` (needs-clock) | 5.3.15 | `QUOTE_SIGNATURE_INVALID` |
| `struct-bad-chain` | `QUOTE_REJECTED` (needs-clock) | 5.3.9 | `QUOTE_COLLATERAL_INVALID` |
| `struct-crl-expired` | `QUOTE_REJECTED` (needs-clock) | 5.3.13.2 | `QUOTE_COLLATERAL_EXPIRED` |
| `struct-crl-not-yet-valid` | `QUOTE_REJECTED` | 5.3.13.2 | `QUOTE_COLLATERAL_EXPIRED` |
| `struct-empty-crl` | `QUOTE_REJECTED` (needs-clock) | 5.3.1.2 | `QUOTE_COLLATERAL_INVALID` |
| `struct-empty-vcek` | `QUOTE_REJECTED` (needs-clock) | 5.3.1.2 | `QUOTE_COLLATERAL_INVALID` |
| `struct-no-crl` | `QUOTE_REJECTED` (needs-clock) | 5.3.1.1 | `QUOTE_COLLATERAL_MISSING` |
| `struct-no-vcek` | `QUOTE_REJECTED` (needs-clock) | 5.3.1.1 | `QUOTE_COLLATERAL_MISSING` |
| `t1-quote-version` | `QUOTE_REJECTED` (needs-clock) | 5.4.3.1 | `QUOTE_UNSUPPORTED` |
| `t21-qe-mrsigner` | `QUOTE_REJECTED` (needs-clock) | 5.4.22 | `QUOTE_TCB_STATUS` |
| `t21-signature` | `QUOTE_REJECTED` (needs-clock) | 5.4.18 | `QUOTE_SIGNATURE_INVALID` |
| `t22-pcesvn` | `QUOTE_REJECTED` (needs-clock) | 5.4.20 | `QUOTE_TCB_STATUS` |
| `t24-crl-expired` | `QUOTE_REJECTED` (needs-clock) | 5.4.12.2 | `QUOTE_COLLATERAL_EXPIRED` |
| `t24-crl-not-yet-valid` | `QUOTE_REJECTED` | 5.4.12.2 | `QUOTE_COLLATERAL_EXPIRED` |
| `t24-missing-pcs` | `QUOTE_REJECTED` (needs-clock) | 5.4.1 | `QUOTE_COLLATERAL_MISSING` |
| `t24-qe-identity-issued-later` | `QUOTE_REJECTED` | 5.4.17 | `QUOTE_COLLATERAL_EXPIRED` |
| `t24-tcb-info-issued-later` | `QUOTE_REJECTED` | 5.4.17 | `QUOTE_COLLATERAL_EXPIRED` |
| `t25-wrong-root` | `QUOTE_REJECTED` (needs-clock) | 5.4.8.1 | `QUOTE_CHAIN_INVALID` |
| `t3-extra-bytes` | `QUOTE_REJECTED` (needs-clock) | 5.4.3.2 | `QUOTE_INVALID` |
| `t3-reserved-bytes` | `QUOTE_REJECTED` (needs-clock) | 5.4.3.2 | `QUOTE_INVALID` |
| `t8-mr-signer-seam` | `QUOTE_REJECTED` (needs-clock) | 5.4.19 | `QUOTE_TCB_STATUS` |
| `t9-seam-attributes` | `QUOTE_REJECTED` (needs-clock) | 5.4.19 | `QUOTE_TCB_STATUS` |

#### `verify-attestation-v3` (72 fixtures: 15 accept, 57 reject)

| Fixture | Expected | Rule | Code |
| --- | --- | --- | --- |
| `fr1-nonce-fresh` | accept | accepts | |
| `fr2-pos-at-max-age` | accept | accepts | |
| `golden-happy` | accept | accepts | |
| `pos-collateral-reordered` | accept | accepts | |
| `pos-debug` | accept | accepts | |
| `pos-extra-collateral` | accept | accepts | |
| `pos-guest-svn-at-floor` | accept | accepts | |
| `pos-iommu-false-present` | accept | accepts | |
| `pos-tcb-above-floor` | accept | accepts | |
| `pos-tcb-at-floor` | accept | accepts | |
| `st2-multi-measurement` | accept | accepts | |
| `tdx-golden-happy` | accept | accepts | |
| `tdx-pos-tcb-eval-above` | accept | accepts | |
| `u1-report-id` | accept | accepts | |
| `u2-report-id-ma` | accept | accepts | |
| `e-hpke-wrong-format` | `ENVELOPE_REJECTED` | 5.6.2 | `ENVELOPE_KEY_INVALID` |
| `e-missing-tls-key` | `ENVELOPE_REJECTED` | 5.6.1 | `ENVELOPE_KEY_MISSING` |
| `fr1-nonce-stale` | `ENVELOPE_REJECTED` | 5.1.3 | `ENVELOPE_NONCE_MISMATCH` |
| `fr2-future-skew` | `PROVENANCE_REJECTED` | 5.7.2.1 | `FRESHNESS_FUTURE` |
| `fr2-mismatched-endorsement` | `PROVENANCE_REJECTED` | 5.2.18.2 | `PROVENANCE_ARTIFACT_MISMATCH` |
| `fr2-missing-code-freshness` | `PROVENANCE_REJECTED` | 5.2.17 | `PROVENANCE_COLLATERAL_MISSING` |
| `fr2-missing-platform-freshness` | `PROVENANCE_REJECTED` | 5.2.17 | `PROVENANCE_COLLATERAL_MISSING` |
| `fr2-stale` | `PROVENANCE_REJECTED` | 5.7.2.2 | `FRESHNESS_STALE` |
| `fr2-witness-garbage-payload` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_STATEMENT` |
| `fr2-witness-subject-mismatch` | `PROVENANCE_REJECTED` | 5.2.18.2 | `PROVENANCE_ARTIFACT_MISMATCH` |
| `fr2-witness-wrong-predicate` | `PROVENANCE_REJECTED` | 5.2.18.1 | `PROVENANCE_STATEMENT` |
| `fr2-witness-wrong-type` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_STATEMENT` |
| `fr2-witness-zero-subject` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/INVALID_STATEMENT` |
| `fr2-wrong-identity` | `PROVENANCE_REJECTED` | 5.2.1 | `PROVENANCE_BUNDLE/IDENTITY_MISMATCH` |
| `i5-not-endorsed` | `POLICY_REJECTED` | 5.5.2.1 | `POLICY_NOT_ENDORSED` |
| `pl-iommu-required` | `POLICY_REJECTED` | 5.5.3 | `POLICY_UNRESOLVED` |
| `real-sev-inference-tinfoil` | `PROVENANCE_REJECTED` | 5.2.12.2 | `PROVENANCE_ARTIFACT_MISMATCH` |
| `s10-platform-info` | `POLICY_REJECTED` | 5.5.19 | `POLICY_FIELD_MISMATCH` |
| `s11-ciphertext` | `POLICY_REJECTED` | 5.5.19 | `POLICY_FIELD_MISMATCH` |
| `s11-ecc` | `POLICY_REJECTED` | 5.5.19 | `POLICY_FIELD_MISMATCH` |
| `s11-rapl` | `POLICY_REJECTED` | 5.5.19 | `POLICY_FIELD_MISMATCH` |
| `s11-tsme` | `POLICY_REJECTED` | 5.5.19 | `POLICY_FIELD_MISMATCH` |
| `s13-report-data` | `POLICY_REJECTED` | 5.5.14 | `POLICY_REPORT_DATA_MISMATCH` |
| `s14-measurement` | `POLICY_REJECTED` | 5.5.16 | `POLICY_MEASUREMENT_MISMATCH` |
| `s15-host-data` | `POLICY_REJECTED` | 5.5.15 | `POLICY_FIELD_MISMATCH` |
| `s16-id-key-digest` | `POLICY_REJECTED` | 5.5.23 | `POLICY_SIGNER` |
| `s19-tcb-floor` | `POLICY_REJECTED` | 5.5.17 | `POLICY_FLOOR` |
| `s19-vcek-cert-tcb` | `POLICY_REJECTED` | 5.5.17 | `POLICY_FLOOR` |
| `s2-guest-svn` | `POLICY_REJECTED` | 5.5.12 | `POLICY_FLOOR` |
| `s22-committed-tcb` | `POLICY_REJECTED` | 5.5.17 | `POLICY_FLOOR` |
| `s23-launch-tcb` | `POLICY_REJECTED` | 5.5.17 | `POLICY_FLOOR` |
| `s24-mitigation` | `POLICY_REJECTED` | 5.5.20 | `POLICY_FLOOR` |
| `s3-guest-policy` | `POLICY_REJECTED` | 5.5.13.2 | `POLICY_FIELD_MISMATCH` |
| `s4-migrate-ma` | `POLICY_REJECTED` | 5.5.13.2 | `POLICY_FIELD_MISMATCH` |
| `s4-single-socket` | `POLICY_REJECTED` | 5.5.13.2 | `POLICY_FIELD_MISMATCH` |
| `s4-smt` | `POLICY_REJECTED` | 5.5.13.2 | `POLICY_FIELD_MISMATCH` |
| `s5-family-id` | `POLICY_REJECTED` | 5.5.15 | `POLICY_FIELD_MISMATCH` |
| `s6-image-id` | `POLICY_REJECTED` | 5.5.15 | `POLICY_FIELD_MISMATCH` |
| `s7-vmpl` | `POLICY_REJECTED` | 5.5.21 | `POLICY_FIELD_MISMATCH` |
| `s9-current-tcb` | `POLICY_REJECTED` | 5.5.17 | `POLICY_FLOOR` |
| `st1-shape-filter` | `POLICY_REJECTED` | 5.5.7 | `POLICY_UNRESOLVED` |
| `t10-td-attributes` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t11-td-debug` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t12-xfam` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t14-mrtd` | `POLICY_REJECTED` | 5.5.7 | `POLICY_UNRESOLVED` |
| `t15-mr-config-id` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t16-mr-owner` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t16-mr-owner-config` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t17-rtmr0` | `POLICY_REJECTED` | 5.5.7 | `POLICY_UNRESOLVED` |
| `t18-rtmr1` | `POLICY_REJECTED` | 5.5.28 | `POLICY_MEASUREMENT_MISMATCH` |
| `t18-rtmr2` | `POLICY_REJECTED` | 5.5.28 | `POLICY_MEASUREMENT_MISMATCH` |
| `t19-rtmr3` | `POLICY_REJECTED` | 5.5.28 | `POLICY_MEASUREMENT_MISMATCH` |
| `t20-report-data` | `POLICY_REJECTED` | 5.5.29 | `POLICY_REPORT_DATA_MISMATCH` |
| `t23-tcb-eval` | `POLICY_REJECTED` | 5.5.32 | `POLICY_FLOOR` |
| `t4-qe-vendor-id` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |
| `t6-tee-tcb-svn` | `POLICY_REJECTED` | 5.5.30 | `POLICY_FLOOR` |
| `t7-mr-seam` | `POLICY_REJECTED` | 5.5.27 | `POLICY_FIELD_MISMATCH` |

Not fixtured anywhere today: the config annex (5.2.20 to 5.2.35), the
certified registry path (5.2.25), container provenance (5.2.32), the runtime
manifest (5.2.30), `QUOTE_IDENTITY_INVALID` (masked CHIP_ID), `PROVENANCE_SUBJECT`
(a subject without a name; a zero-subject statement is the core's
`INVALID_STATEMENT`), 5.5.22 (HWID mismatch), 5.5.31 (fixed masks), the
`Processor CA` rejection, a VLEK report, 5.4.20 with no matching module
identity (`tdx-happy` carries TEE_TCB_SVN `00 03 05 ..` and a `TDX_03`
identity, so the versioned-module path itself is fixtured and live).

## 7. Fixture program

1. Run the 192 fixtures through a port's adapter with the mapping of 6.1.6;
   record per fixture the fine code reported and diff it against section 6.
2. Author the missing release-profile cases per SPEC rule: every
   `QUOTE_INVALID` MBZ range of 5.3.4 (one per range, the CPUID_STEP nibble
   included), 5.3.5 masked CHIP_ID and VLEK, 5.3.12 each required VCEK
   extension absent or of the wrong layout, 5.4.5 each length field, 5.4.9
   each PCK extension member, 5.4.11 header-name case and duplicate headers,
   5.4.14 `tcbType` non-zero and uppercase hex members, 5.4.20 an unmatched
   module identity, 5.5.22 HWID mismatch on both products, 5.5.31 each mask,
   5.6.2 a missing `hpke` item, a Turin document end to end (question 5).
3. Author the config-annex set once question 4 is settled and the Sigstore
   pinned-certificate entry (question 1) exists: key-signed and certified
   approvals (5.2.21 layout cases, 5.2.25 each profile rule), runtime manifest
   and SLSA bundle, container requirements, artifact freshness windows,
   registry id pins.
4. Author the Sigstore-nesting cases: one fixture per Sigstore code reachable
   through a Tinfoil bundle, asserting `PROVENANCE_BUNDLE` with that cause.
5. Capture a fresh production document (SEV-SNP Genoa, SEV-SNP Turin, TDX)
   with the current publisher and freeze each with its `now` as a real-frozen
   positive.
6. Property checks in Dafny: `Spec_6_1_5_CodesAreDistinct`; the report
   reader covers exactly 1184 bytes with no overlap; the TCB_VERSION
   compose/decompose round trip under both layouts; the REPORT_DATA derivation
   is a function of (nonce, section bytes) only.

## 8. Self-check of revision 0.2

`verifier/spec_check.py` (a copy of `conformance/tools/sigstore_spec_check.py`
adapted to `S.T.N.M` sub-rules; to be merged into the tools) passes: rule
numbers unique and monotonic; every code of 6.1.4 is named by at least one
rule and the rules naming it are exactly its row; every numbered rule or
sub-rule names at most one code; every MUST in sections 3 to 5 names a code
or is listed as covered by another rule; every term of section 2 is used
later. Deleted numbers (3.1.5, 3.3.5, 3.3.6, 3.4.8, 5.1.2, 5.1.7, 5.1.8,
5.4.16, 5.5.4, 5.5.26) are absent from the text, as SPEC 1.1.1 says; the code `POLICY_DEBUG` of revision 0.1 was removed before
publication (DEBUG is plain equality, 5.5.13.2), `COLLATERAL_MISSING` was
split into `PROVENANCE_COLLATERAL_MISSING` and `QUOTE_COLLATERAL_MISSING`,
and `COLLATERAL_CONFLICT` and `COLLATERAL_INVALID` are envelope-only.

Not verified in this revision: the vendor documents were not re-fetched
(section 1); the config annex has no fixtures (section 6); the Sigstore
pinned-certificate entry of question 1 is unspecified; whether the synthetic
Sigstore bundles of the fixtures satisfy every rule of `sigstore/SPEC.md`
(the delegated part of the reproduction in section 6 assumes they do, as the
two reference adapters accept them).

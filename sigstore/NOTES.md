# Research notes for `sigstore/SPEC.md`

Working notes, not normative. Dated 2026-12-02 (revision 0.2 of the SPEC);
upstream citations are the `main` branches on 2026-12-01 unless a tag is
given.

## 1. Sources

Upstream (fetched as raw text):

- Client spec: https://github.com/sigstore/architecture-docs/blob/main/client-spec.md
- Fulcio spec: https://github.com/sigstore/architecture-docs/blob/main/fulcio-spec.md
- Rekor v2 spec: https://github.com/sigstore/architecture-docs/blob/main/rekor-v2-spec.md
- Algorithm registry: https://github.com/sigstore/architecture-docs/blob/main/algorithm-registry.md
- Fulcio OIDs: https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md
- protobuf-specs: https://github.com/sigstore/protobuf-specs/tree/main/protos
  (`sigstore_bundle.proto`, `sigstore_common.proto`, `sigstore_rekor.proto`,
  `sigstore_trustroot.proto`, `sigstore_verification.proto`)
- proto3 JSON mapping: https://protobuf.dev/programming-guides/json/
- Rekor v1: https://github.com/sigstore/rekor (`pkg/types/hashedrekord/v0.0.1`,
  `pkg/types/dsse/v0.0.1`, `pkg/types/intoto/v0.0.2`, `pkg/verify/verify.go`,
  `pkg/api/entries.go`, `pkg/util/signed_note.go`, `pkg/util/checkpoint.go`)
- Rekor v2: https://github.com/sigstore/rekor-tiles (`CLIENTS.md`,
  `api/proto/rekor/v2/*.proto`, `pkg/note/note.go`, `pkg/verify/verify.go`,
  `pkg/types/hashedrekord/hashedrekord.go`, `internal/server/service.go`)
- C2SP: https://github.com/C2SP/C2SP (`signed-note.md`, `tlog-checkpoint.md`,
  `tlog-cosignature.md`, `tlog-tiles.md`)
- Merkle reference: https://github.com/transparency-dev/merkle (`proof/verify.go`, `rfc6962/rfc6962.go`)
- sigstore-go v1.2.2 (the version `tinfoil-go` pins): https://github.com/sigstore/sigstore-go
  (`pkg/verify/signed_entity.go`, `tlog.go`, `tsa.go`, `certificate.go`,
  `certificate_identity.go`, `sct.go`, `signature.go`, `statement.go`,
  `pkg/bundle/bundle.go`, `pkg/tlog/entry.go`, `pkg/fulcio/certificate/extensions.go`)
- timestamp-authority: https://github.com/sigstore/timestamp-authority (`pkg/verification/verify.go`);
  digitorus/timestamp (`timestamp.go`, the RFC 3161 parser both use)
- DSSE: https://github.com/secure-systems-lab/dsse (`protocol.md`, `envelope.proto`)
- in-toto Statement v1: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
- sigstore-conformance: https://github.com/sigstore/sigstore-conformance
  (`docs/cli_protocol.md`, `test/test_bundle.py`, `test/assets/bundle-verify/*/README`)
- RFC 6962, RFC 3161, RFC 5652, RFC 5280, RFC 7468, RFC 8032, RFC 8785, RFC 4648.
- The production `trusted_root.json` (TUF target, 2026-12-01): every CA, TSA
  and ctlog key is ECDSA (CAs and TSA P-384, ctlogs P-256); tlogs are
  `rekor.sigstore.dev` (P-256) and `log2025-1.rekor.sigstore.dev` (Ed25519).
  The TSA's P-384 signing certificate signs `SignerInfo` with
  `ecdsa-with-SHA256` and `digestAlgorithm` SHA-256 (seen in the
  sigstore-conformance `rekor2-*` tokens), which is why SPEC 3.7.3 does not
  pair curve with hash.

Local:

- `/Users/g/tinfoil/tinfoil-js/packages/verifier/src/internal/sigstore/`
  (`bundle.ts`, `certificate.ts`, `certified.ts`, `keyed.ts`, `timestamp.ts`,
  `trusted-root.ts`) and `src/internal/x509/` (`certificate.ts`, `der.ts`,
  `crl.ts`); the certificate path delegates chain, SCT, tlog and TSA checks to
  `@freedomofpress/sigstore-browser`.
- `/Users/g/tinfoil/sigstore-browser/src/` (`sigstore.ts`, `bundle.ts`,
  `policy.ts`, `x509/`, `tlog/`, `rfc3161/`, `timestamp/tsa.ts`).
- `/Users/g/tinfoil/tinfoil-rs/src/verifier/sigstore/` (`mod.rs`,
  `bundle.rs`, `certificate.rs`, `fulcio.rs`, `keyring.rs`, `trust.rs`,
  `rekor.rs`, `transparency.rs`, `checkpoint.rs`, `merkle/`, `tsa.rs`,
  `dsse.rs`).
- `tinfoil-go` `origin/main`: `verify/internal/endorsement/{provenance,endorsement,config,container,sct,bundle_format,endorsement_time,overrides_conformance,freshness,runtime}.go`.
- `/Users/g/tinfoil/tinfoil-conformance`: `vectors/sigstore/*` (61 entries),
  `schemas/verify-sigstore.{input,output}.schema.json`,
  `fixturegen/{lib,v3}/`, `vectors/v3/provenance/*`.

## 2. Choices where upstream leaves options

The SPEC states only the rule; the rationale lives here, keyed by rule
number.

| SPEC | Upstream latitude | Choice made and why |
| --- | --- | --- |
| 3.1.2, 3.1.5 | proto3 JSON: duplicate keys undefined; `null` means unset | reject both: `protojson` rejects duplicates; Sigstore producers never emit `null`, and rejecting it keeps "present" and "absent" the only two states a rule has to consider |
| 3.1.3 | proto3 JSON parsers reject unknown fields by default but every Sigstore client ignores them; [CS] section 5 says clients SHOULD NOT accept variants of the canonical serialization | **ignore unknown members in the bundle and the trusted root** (revision 0.2; 0.1 rejected them). proto evolution adds fields (`checkpointKeyId` and `operator` were added to `TransparencyLogInstance` in 2025); rejecting them would make every port fail on the next protobuf-specs release. Duplicates and `null` are still rejected: they are malformed, not new. Entry bodies and in-toto statements keep a closed member set: a body is the log's record of a fixed schema and a statement is signed, so an unknown member there is never a producer upgrade |
| 3.1.6 | proto3 JSON accepts URL-safe and unpadded base64; `protojson` (so the Go verifier) does too; the TypeScript verifier does not | canonical standard base64 only, so that one byte string has one JSON spelling, which the body canonicalization checks of 5.3.5 rely on |
| 3.1.7 | int64 as number or string, exponents allowed | plain decimal, number or string, no exponent |
| 3.1.9 | Timestamp accepts offsets | `Z` only; producers emit `Z` |
| 3.1.12 | no upstream bound | depth 64 and 1 MiB strings so that a recursive reader cannot be driven off its stack by a 4 MiB `[[[[...` payload (`predicate` is opaque but still parsed by the strict reader) |
| 3.2.2 | [BUNDLE] asks clients to accept the `;version=0.1`, `0.2` and `0.3` spellings as well and leaves 0.1 bundles to an option | `.v0.3+json` only, because every rule depends on the v0.3 layout (single certificate, inclusion proof required) and Tinfoil never produced earlier versions. Cost: three sigstore-conformance cases including `happy-path-v0.3` (section 6; open question 9) |
| 3.2.3 | `x509CertificateChain` allowed for v0.1/0.2, opt-in in sigstore-go for v0.3 | rejected; this specification never uses bundle-supplied intermediates (5.6.2), so the chain form carries nothing the single-certificate form does not |
| 3.2.7 | [BUNDLE] makes the proof required from v0.2 on; sigstore-go rejects a v0.3 entry without one | required; a promise alone proves nothing about inclusion |
| 3.2.9, 5.3.6 | `messageDigest` any HashAlgorithm; Rekor v1 accepts `sha384`/`sha512` | `SHA2_256`/`sha256` only: the caller supplies a SHA-256 digest (3.4), the digest is still compared (5.10.1), and the only signing-key hash left in 3.7.1 is SHA-256 (section 9, algorithms) |
| 3.5.3 | sigstore-go matches `regexp` unanchored | **anchored glob patterns, no regular expressions** (revision 0.2). A native regex engine per platform (RE2, JavaScript `RegExp`, `java.util.regex`, Swift `Regex`) is a divergence source in syntax and semantics, cannot be reasoned about in Dafny, and sigstore-conformance only needs exact identities. `*`/`**` cover Tinfoil's workflow patterns (section 7) |
| 3.5.4, 5.2.8 | [BUNDLE] calls the hint unauthenticated; sigstore-go tries the keyed verifier for the hint | exact hint match, no fallback: the key the hint selects is what is trusted, so a wrong hint is simply an untrusted signer. The sigstore-conformance managed-key bundles carry `hint = base64(SHA-256(SPKI))`, the 3.5.4 default |
| 3.5.6 | sigstore-go also exposes thresholds on signed timestamps, integrated timestamps and observer timestamps | tlog and SCT thresholds only; "at least one observer time" is fixed (5.5.2) because every Tinfoil verifier uses exactly that, with the single waiver of 3.5.8 |
| 3.5.7 | [CS] section 4.5 requires the digest "in the list of subjects"; Tinfoil's verifiers require subject 0 or a named subject | selector `any` / `first` / name expresses both |
| 3.5.8 | sigstore-go `WithNoObserverTimestamps()`; Tinfoil's Go Path B uses it for key-signed approval bundles | `requireObserverTime` (default `true`). **The switch exists for Tinfoil's key-signed approval bundles**, which carry Rekor v2 entries (no promise, so no integrated time) and may carry no RFC 3161 timestamp; their time comes from an inner statement timestamp the application checks. The default is the secure one: a caller must opt out, the opt-out applies only to pinned keys (a Fulcio certificate without an observer time is never acceptable), and it then requires `now` so the key's window is still checked somewhere |
| 3.6.1, 3.6.2 | `WithCurrentTime` opt-in | no clock; optional upper bound only. [CS] section 4.2 establishes the signature time from the timestamping service or the transparency log and never from the system clock |
| 3.7.1 to 3.7.4 | algorithm registry lists P-256/P-384/P-521, Ed25519, Ed25519ph, RSA 2048 to 4096 (PKCS#1 v1.5 and PSS), ML-DSA, LMS | section 9, algorithms |
| 4.1.2 | trusted root media types v0.1 (two spellings) and v0.2 | all three accepted; v0.2 members gated |
| 4.1.5 | `validFor` optional in the proto | required, start required: sigstore-go rejects a tlog without a start ("tlog missing public key validity period start time") and sigstore-conformance `trust-root-tlog-missing-validity-start_fail` expects the rejection |
| 4.1.7 | [TRUSTROOT] says `base_url` "SHOULD match the origin on the log checkpoint"; sigstore-go derives the v2 key name from `u.Hostname()` | host name of the URL is the origin and the signature-line name |
| 4.1.8 | log id = SHA-256(SPKI) vs stated value | stated value, never recomputed: [TRUSTROOT] says Rekor v2 instances set it to the non-truncated checkpoint key id, which for Ed25519 keys is not `H(rawBytes)` (verified against the staging root: `H(origin || 0x0A || 0x01 || rawKey)` equals the stated `logId` in full) |
| 4.2.2 | [TRUSTROOT] says the anchor "MAY be an intermediate CA certificate" | nothing required of the anchor beyond 4.2.3 |
| 4.2.4 | RFC 5280 says `nameConstraints` MUST be critical; Go enforces it in either criticality; some tooling emits it non-critical | rejected in either criticality: not implemented, and verifying a constrained PKI without its constraints would be worse than refusing to load it |
| 4.4 (former 4.4.1) | | the root is validated completely before use so that section 5 can assume every chain link of a supported authority verifies and every supported key is well-formed; a bundle never turns a root problem into a bundle error code |
| 4.5 | [TRUSTROOT] lets a root list a key of any `PublicKeyDetails`; sigstore-go loads the staging root's deprecated `PKCS1_RSA_PKCS1V5` ctlog (`pkg/root/trusted_root.go:219`, "This key format is deprecated, but currently in use for Sigstore staging instance") and errors only on a value it has no case for | **an entry whose key or signature algorithm this specification does not implement is skipped, not a root error** (revision 0.2, after the fixture pass). Verifier capability is not root validity: the root's author trusted the entry, and refusing the whole root for one legacy key (the staging root's `ctfe.sigstage.dev/test` ctlog, window closed 2022-07-31) rejected every Rekor v2, TSA and checkpoint case of sigstore-conformance (section 6). The entry is still parsed (ids, windows, duplicate ids), recorded as unsupported, and counts toward nothing; an entry, timestamp or SCT naming it is ignored for counting, so the thresholds and 5.5.2 still decide and a bundle that relies on it fails with `TLOG_INSUFFICIENT`, `SCT_MISSING` or `NO_OBSERVER_TIME`; material naming an id the root does not list at all still fails closed (5.3.3, 5.4.6) |
| 3.5.9, 5.2.9 | sigstore-go verifies a non-Fulcio leaf only as a Fulcio CA of a custom trusted root; sigstore-browser's `certified.ts` compares the leaf to the registry certificate natively | a *pinned certificate* key-set entry: the leaf must equal the pinned DER byte for byte and is then a trusted key (its SPKI). No chain, SCT or identity rule runs on it: the caller authenticated the certificate (`verifier/SPEC.md` 5.2.25) and `KEY_NOT_TRUSTED` is reused, so the code list stays append-only. Closes `verifier/NOTES.md` question 1 |
| 5.1.5 (former 3.5.2/3.5.4 cross-checks) | | the signer-material-vs-policy check sits in 5.1 so that it has a position in the 5.0.1 order; it runs after bundle parsing and before any certificate parsing |
| 5.2.3 | [FULCIO] prescribes KU/EKU; sigstore-browser checks neither; sigstore-go verifies with `KeyUsages: [CodeSigning]`, under which Go's `x509.Verify` treats an *absent* EKU as permitting any usage | KU `digitalSignature` when present, EKU required and including `codeSigning`: stricter than sigstore-go on the absent-EKU case, as a choice |
| 5.2.5 | [FULCIO] "exactly one GeneralName"; sigstore-go takes the first URI | exactly one |
| 5.2.6 | sigstore-go does `string(e.Value)` for `.1.1` to `.1.6` with no UTF-8 check | invalid UTF-8 is `CERTIFICATE_INVALID` so that "decoded value" is defined |
| 5.2.7 | `.1.8` SHOULD, `.1.1` MAY. sigstore-go `ParseExtensions` iterates `cert.Extensions` in order and both OIDs assign `out.Issuer`, so **the later extension in the certificate wins, whichever OID it is**; Fulcio orders `.1.1` before `.1.8`, which is why fixture 069 passes in Go | `.1.8` wins, `.1.1` fallback only; the TypeScript verifier additionally constrains `.1.1` (section 3.1) |
| 5.3.2, 5.4.1 | sigstore-go and sigstore-browser skip entries whose log the root does not list and count only the rest; sigstore-go counts the timestamps that verify and ignores the rest | fail closed: a bundle is an assertion about the logs and TSAs it names, and a verifier that silently drops one cannot be checked against a fixture for it. Cost stated in SPEC 7.1.2: a dual-logging signer (rekor-tiles signing configs, `EXACT`/`count: 2`) needs both logs in the root. The one exception is a log or TSA the root lists but 4.5 marks unsupported: its material is ignored for counting, because the root vouches for it and only the verifier lacks the algorithm (4.5.3) |
| 5.3.4 | [CS] "at minimum" hashedrekord v1/v2 and dsse v1 | exactly those three; `intoto 0.0.2` and `dsse 0.0.2` are not supported (open question 1) |
| 5.3.6 `envelopeHash` | unverifiable: it hashes the envelope serialization the submitter sent | read, not compared; sigstore-go does not check it either |
| 5.3.6 PEM | RFC 7468 strictness (LF vs CRLF, 64-column wrapping, headers) | PEM read leniently, DER compared |
| 5.3.7 lines | C2SP: a verifier must accept at least 16 signature lines and may skip lines of unknown shape | strict line shape, at most 32 lines; a line a lenient parser would skip is rejected |
| 5.3.7 name | C2SP: key names contain no Unicode spaces; Rekor and rekor-tiles use `unicode.IsSpace` | same (a U+00A0 in a cosigner name makes Go reject the note, so it must here too) |
| 5.3.7 origin vs name | Rekor v1 signs under the bare hostname while its origin is `<host> - <treeID>` (`rekor/pkg/util/checkpoint.go:168,175`); Rekor v2 signs under the origin | the log's lines are matched by host name, both origin forms accepted for either entry version (revision 0.2; 0.1 matched by origin and rejected every v1 checkpoint) |
| 5.3.7 size/root | v2: [TILES] says the proof's copies "should be ignored" in favour of the checkpoint | require equal: makes the bundle self-consistent and lets the proof be checked against either (open question 4) |
| 5.3.10 | [REKORPB] says the promise "SHOULD be verified otherwise"; Rekor v1 key scheme "retrieved out-of-band" | verified whenever present; ECDSA P-256 only (Rekor v1 has only ever signed SETs with ECDSA) |
| 5.4.2 | RFC 3161 statuses 0 and 1 both carry a token | **status 0 only** (revision 0.2): digitorus `timestamp.go:268` rejects `Status > 0`, so sigstore-go, timestamp-authority and the TypeScript verifier all accept 0 only; 0.1 was laxer than every upstream verifier |
| 5.4.4 | policy OID | ignored; Tinfoil's TypeScript approval path pins `1.3.6.1.4.1.57264.2`, which a profile may add |
| 5.4.5 | ESSCertID | not evaluated; the signer is bound by `sid` to the root's leaf, as sigstore-go does in effect |
| 5.7.4 | sigstore-go deduplicates SCT logs silently | duplicate log id rejected; Tinfoil's Go verifier rejects and fixture `066-cert-duplicate-sct-log` expects it |
| 5.7.5 | sigstore-go skips an SCT that fails to verify and counts the rest | an SCT of a known, supported log must verify, as 5.3.2; one naming an unsupported ctlog is ignored like one naming no ctlog (4.5.3) |
| 5.9.3 | `PKIX_ED25519_PH` would cover digest-only Ed25519 | not supported; digest-only verification is P-256 only |
| 5.10.1 | [COMMON] says the digest is identification only and "MUST NOT" be used to verify | still compared; sigstore-go and sigstore-conformance `message-digest-mismatch_fail` reject a mismatch |
| 5.10.2 | `_type` not checked by sigstore-go | v1 or v0.1 required |

Upstream wording the SPEC used to quote (kept here for the lemma authors):
[BUNDLE] "a client MUST reject an envelope if the number of signatures is not
equal to one" (3.2.10); "the key hints MUST be exactly the same in the
verification material and in the DSSE envelope" (5.1.3); [TILES] CLIENTS
"integrated_time will always be 0. It MUST be ignored" (5.3.9); [REKORPB] "The
integration time MUST NOT be trusted if inclusion_promise is omitted" (5.3.11)
and a promise "MUST be verified if no other suitable source of time is
present" (5.5.2); sigstore-go "DO NOT use timestamp with only an inclusion
proof, because it is not signed metadata" (5.5.2); [CS] 4.6 "the Verifier MUST
remove certificates from the certificate chain that are not also found in the
out-of-band list" (5.6.2); [CS] 4.3 "If both are available, the Verifier
performs path validation twice" and [TRUSTROOT] "Clients MUST check timestamps
against *both* the `valid_for` time range *and* the entire certificate chain"
(5.6.5); [CS] 4.6 "multiple entries in the same log do not both count towards
the threshold" (5.7.8); [CS] 4.3 "SHOULD check the Issuer X.509 extension (OID
1.3.6.1.4.1.57264.1.8) at a minimum" and [FULCIO] 2.2 "a verifier MUST check
both the identifier and issuer" (5.8.4); [CS] 4.5 "the artifact's
digest/algorithm tuple is present in the list of subjects" (5.10.5); [CS] 4.4
"signing algorithms with no externalized prehash (e.g. pure ed25519) cannot be
used for HashedRekord entries" (3.7.1, 5.3.6); RFC 6962 3.3 the list is
"encoded as an ASN.1 OCTET STRING" before it becomes the extension value
(5.7.2); C2SP signed-note "If no signature from a known key verifies
successfully, clients MUST reject the note" and "If a signature from a known
key fails to verify, clients SHOULD reject the whole note" (5.3.7, made a
MUST).

## 3. Divergences found between Tinfoil's verifiers

Go = `tinfoil-go` `origin/main` on sigstore-go v1.2.2; TS = `tinfoil-js`
`packages/verifier` on `@freedomofpress/sigstore-browser`; Rust =
`tinfoil-rs` (hand-written). Paths are relative to each repo.

1. **OIDC issuer precedence.** Go: sigstore-go `ParseExtensions`
   (`pkg/fulcio/certificate/extensions.go:141`) walks the extensions in
   certificate order and both `.1.1` and `.1.8` assign `Issuer`, so the later
   extension wins; Fulcio emits `.1.1` before `.1.8`, so in practice `.1.8`
   wins. TS: `src/internal/sigstore/certificate.ts` `WorkflowIdentityPolicy.verify`
   takes `issuerV2 ?? issuerV1` **and** requires `issuerV1`, when present, to
   equal GitHub. Fixture `069-cert-v1-v2-oidc-disagree-v2-wins` (V1 GitLab, V2
   GitHub) accepts under Go and rejects under TS. SPEC 5.2.7 reads `.1.8`
   first by OID, not by position, which agrees with Go on every Fulcio-issued
   certificate.
2. **Base64 and int64 leniency.** Go: `protojson.Unmarshal`
   (`verify/internal/endorsement/provenance.go:162`, `endorsement.go:74`)
   accepts URL-safe and unpadded base64 and exponent integers. TS:
   `src/internal/canonical.ts` `decodeBase64` requires canonical padded
   standard base64; `bundle.ts` `unsigned64` rejects exponents. SPEC 3.1.6,
   3.1.7 follow TS.
3. **Media type.** Go Path A (`provenance.go`) accepts v0.1/v0.2/v0.3 in both
   spellings (sigstore-go `bundle.validate`) and only then rejects
   `x509CertificateChain` (`bundle_format.go:17`); Go Path B
   (`endorsement.go:107`) and TS (`bundle.ts` `BUNDLE_MEDIA_TYPE`) require
   `.v0.3+json` exactly. SPEC 3.2.2 follows Path B and TS.
4. **Bundle size.** Go Path A has no bound; Go Path B and TS bound at 4 MiB
   (`statement.MaxBundleSize`, `bundle.ts` `MAX_BUNDLE_SIZE`). SPEC 3.1.11: 4 MiB.
5. **Unknown-log entries.** Go (sigstore-go `VerifyTlogEntry`) skips entries
   whose log id is not in the root and counts the rest; TS keyed/certified
   path (`keyed.ts` `verifyEntry`) rejects; TS certificate path
   (sigstore-browser `sigstore.ts:345`) skips, then `promisedLogTime` rejects
   if the *first* entry's log is unknown. SPEC 5.3.2 rejects.
6. **Which entry supplies the verified log time.** Go freshness
   (`freshness.go:102`) takes the earliest `Tlog` timestamp of any entry;
   TS (`certificate.ts` `promisedLogTime`) verifies and uses the first
   entry's promise only. Not a SPEC matter (freshness is 5.10.6) but the two
   can differ on multi-entry bundles.
7. **SCT counting.** Go: sigstore-go counts verifying SCTs, skips the rest,
   dedups logs; Tinfoil adds `checkDuplicateSCTLogs` (`sct.go:71`), which
   swallows parse errors. TS (sigstore-browser `sigstore.ts:298`) requires
   every SCT to verify, rejects duplicates, and strips only the *first* SCT
   extension when rebuilding the precert TBS (`sigstore.ts:226`). SPEC 5.7.4,
   5.7.5 reject duplicates and require every SCT of a known log to verify;
   5.2.1 rejects a repeated extension OID outright.
8. **RFC 3161 counting and status.** Go (sigstore-go `VerifyTimestampAuthority`)
   counts verifying timestamps; TS `timestamp.ts` `verifyTimestamp` and
   sigstore-browser `tsa.ts:183` require all. Status: Go (digitorus
   `timestamp.go:268`, `Status > 0` is an error) and TS `parseResponse` both
   accept 0 only; TS additionally requires policy `1.3.6.1.4.1.57264.2`, Go
   ignores the policy. SPEC 5.4.1 follows TS on counting; 5.4.2 follows both
   on status; 5.4.4 follows Go on the policy.
9. **Leaf key usage.** Go: `x509.Verify` with `KeyUsages: [CodeSigning]`
   enforces EKU when present; TS (sigstore-browser) checks neither KU nor EKU
   on the leaf. SPEC 5.2.3 requires EKU.
10. **DSSE `keyid` on key-signed bundles.** Go Path B requires `keyid` empty
    or equal to the hint (`endorsement.go:107-137`); TS `keyed.ts` requires
    it empty. SPEC 5.1.3 follows Go.
11. **Integrated time on `hashedrekord 0.0.2` entries.** TS `keyed.ts`
    `checkLayout` rejects any non-zero `integratedTime`; Go Path B
    `validateLogMaterial` requires `integratedTime == 0`; sigstore-go and
    rekor-tiles say ignore. SPEC 5.3.9 ignores it (so a Go/TS approval
    bundle with a stray time would pass here and fail there; the Tinfoil
    approval profile can keep its stricter layout rule on top).
12. **Rust-only.** `tinfoil-rs` never reads the SAN (identity comes from
    `.1.9` build-signer URI and `.1.5`/`.1.12` repository extensions,
    `mod.rs:186`, `certificate.rs:149`); does not check `mediaType`
    (`bundle.rs:47`); requires exactly one tlog entry (`rekor.rs:53`); checks
    the CA `validFor` against the leaf's `notBefore` rather than an observer
    time (`fulcio.rs:74`); does not compare the checkpoint's tree size with
    the proof (`rekor.rs:230`); parses the hashedrekord 0.0.1 `publicKey.content`
    as PEM text without base64-decoding it first (`rekor.rs:377`); skips
    unverifiable timestamps (`tsa.rs:118`); and the only SCT must be ECDSA
    P-256 with the SCT's own algorithm bytes ignored (`keyring.rs:196`).
13. **sigstore-browser-only.** Duplicate JSON keys are rejected only on the
    `parseBundle(text)` path, not on `verifyDsse(object)` (`bundle.ts:214`);
    the Rekor key `validFor` is never checked for promise-less entries;
    the checkpoint signer name is not checked (`checkpoint.ts:137`);
    `TimeStampResp.status` is never checked (`rfc3161/timestamp.ts:164`);
    ECDSA artifact signatures always use SHA-256 even for P-384 keys
    (`sigstore.ts:483`, `crypto.js:164`).
14. **sigstore-go compatibility verifier.** `signature.go:184-207`
    (`enableCompat`) accepts P-384 signatures made over SHA-256 for all
    v0.1 to v0.3 bundles. Moot here: P-384 signing keys are not supported
    (section 9).

## 4. Open questions

1. **Closed.** `intoto 0.0.2` (and the deprecated `dsse 0.0.2`) entries are
   rejected (SPEC 5.3.4). The sigstore-conformance case
   `happy-path-intoto-in-dsse-v3` is `dsse 0.0.1` and passes; the seven
   `intoto-*` cases and `intoto-with-custom-trust-root` are v0.2 bundles with
   `intoto 0.0.2` entries and are rejected at 3.2.2 before 5.3.4 is reached.
   If intoto support is ever needed, the `sig` field there is base64 of the
   base64 text (double encoding, per sigstore-go `tlog/entry.go` and
   sigstore-browser `tlog/intoto.ts:78`).
2. **Closed by 3.5.8.** The Tinfoil approval profile (Go Path B, TS
   `keyed.ts`: 1 to 8 `hashedrekord 0.0.2` entries, no promise, zero or
   exactly one RFC 3161 timestamp, `keyid` empty, non-expiring pinned key,
   time taken from an inner statement timestamp) runs with
   `requireObserverTime = false` and `now` set. Whether the rest of the
   profile (entry count, `integratedTime == 0`, `keyid` empty) should be a
   named profile in the SPEC or stay in the application is still open.
3. **Corrected.** [TRUSTROOT] says `checkpoint_key_id` "SHOULD be 4 bytes
   long, as a truncated hash"; only `log_id` is the non-truncated value.
   SPEC 4.1.9 (first 4 bytes) is right. Confirm against a production v0.2
   trusted root once one is published.
4. SPEC 5.3.7 requires the proof's `treeSize`/`rootHash` to equal the
   checkpoint's; rekor-tiles fills them identically today but [TILES] CLIENTS
   says clients "should ignore" them. If a producer ever leaves them zero,
   relax to "use the checkpoint's".
5. The sigstore-conformance suite runs every case twice (artifact and
   `sha256:` digest input). Under SPEC 5.9.3 an Ed25519 message-signature
   bundle fails the digest run with `UNSUPPORTED_ALGORITHM`; the suite's
   assets are P-256, so this is latent. (P-384 is no longer a case: section
   9.)
6. RFC 3161 `genTime` fractional seconds: SPEC compares instants exactly
   (2.1.13). sigstore-go truncates nothing either. Confirm the TypeScript
   `time()` parser keeps the fraction.
7. The `tinfoil-conformance` input has no SAN; its `workflow_ref_prefix` is
   matched against extension `.1.6` (deprecated raw ref), not the SAN.
   Section 7 expresses it as a SAN pattern plus a `.1.5` extension pin, which
   is stricter (the SAN's `@<ref>` and `.1.6` can disagree: fixture
   `060b-cert-ext-mismatch-ref-vs-buildsigner`). Decide whether the mapping
   should instead pin `.1.6` as a policy extension with a prefix, which the
   SPEC's exact-match extensions cannot express today.
8. **Closed.** RSA is dropped everywhere (section 9). The staging root's
   legacy RSA ctlog (`ctfe.sigstage.dev/test`, `PKCS1_RSA_PKCS1V5`, window
   closed 2022-07-31) loads as an unsupported entry (SPEC 4.5.1) instead of
   rejecting the root.
9. 3.2.2 could accept the `application/vnd.dev.sigstore.bundle+json;version=0.3`
   spelling at no cost (same layout); it would bring `happy-path-v0.3`,
   `message-digest-mismatch_fail` and `inclusion-proof-corrupted-hash_fail`
   into the runnable set (section 6). Not done in 0.2 because it is a
   relaxation, not a correction.
10. 3.5.3 patterns: `*` may match `@`, so
    `https://github.com/acme/app/.github/workflows/*@refs/heads/main` also
    matches a SAN whose workflow path contains `@`. Harmless (GitHub rejects
    such paths) but a `[^@]`-style class does not exist; add one only if a
    real policy needs it.

## 5. Native primitives the core will need, per port

The core is sans-IO Dafny; each port supplies these through its `Crypto`
glue (as EHBP's `docs/ports.md` describes). Inputs the core hands over are
always: SPKI DER for keys (plus the parsed algorithm), raw message bytes or
a digest, and the signature in the wire form of SPEC 3.7.1 (DER
`Ecdsa-Sig-Value` for ECDSA, 64 bytes for Ed25519). The glue converts to
what the library wants.

| Primitive | Go | JavaScript (Node 20+, browsers) | Python (`cryptography`) | Rust (RustCrypto) | Swift (CryptoKit) | Kotlin / JVM |
| --- | --- | --- | --- | --- | --- | --- |
| SHA-256, SHA-384 | `crypto/sha256`, `crypto/sha512.New384` | `subtle.digest("SHA-256"/"SHA-384")` | `hashes.Hash(SHA256()/SHA384())` | `sha2::{Sha256,Sha384}` | `SHA256`, `SHA384` | `MessageDigest.getInstance("SHA-256"/"SHA-384")` |
| ECDSA P-256 / P-384 verify over a message (signing keys are P-256; P-384 appears only in CA and TSA chains, 3.7.3) | `x509.ParsePKIXPublicKey(spki)`, `ecdsa.VerifyASN1(pub, digest, derSig)` (caller hashes) | `subtle.importKey("spki", der, {name:"ECDSA", namedCurve})`, `subtle.verify({name:"ECDSA", hash}, key, rawRS, msg)`; **signature must be converted DER to fixed-width `r||s`** (32/48 bytes each) | `load_der_public_key(spki).verify(derSig, msg, ec.ECDSA(SHA256()))` | `p256::ecdsa::VerifyingKey::from_public_key_der(spki)`, `Signature::from_der`, `Verifier::verify(msg, &sig)` | `P256.Signing.PublicKey(derRepresentation:)`, `P256.Signing.ECDSASignature(derRepresentation:)`, `isValidSignature(sig, for: data)` | `KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))`, `Signature.getInstance("SHA256withECDSA"/"SHA384withECDSA")` (DER signature, hashes internally) |
| ECDSA P-256 verify over a digest (5.9.3) | same `VerifyASN1` | **not in WebCrypto**; needs `@noble/curves` (`p256.verify(sig, hash, pub, {prehash:false})`) or the artifact bytes | `ec.ECDSA(Prehashed(SHA256()))` | `PrehashVerifier::verify_prehash(digest, &sig)` | `isValidSignature(sig, for: SHA256Digest)` (digest overload) | `Signature.getInstance("NONEwithECDSA")` over the 32-byte digest |
| Ed25519 verify | `ed25519.Verify(pub32, msg, sig64)` (`x509.ParsePKIXPublicKey` yields `ed25519.PublicKey`) | `subtle.importKey("spki"/"raw", ..., {name:"Ed25519"})`, `subtle.verify("Ed25519", key, sig64, msg)`; Node 20+, Chrome 113+/Safari 17+/Firefox 130+; fallback `@noble/ed25519` | `Ed25519PublicKey.from_public_bytes(raw32).verify(sig, msg)` | `ed25519_dalek::VerifyingKey::from_bytes(&raw32)`, `verify_strict(msg, &Signature::from_bytes(&sig64))` | `Curve25519.Signing.PublicKey(rawRepresentation:)`, `isValidSignature(sig, for: data)` | `KeyFactory.getInstance("Ed25519")` + `Signature.getInstance("Ed25519")` (JDK 15+); **Android needs BouncyCastle or Tink** |

Everything else (strict DER, X.509 field extraction, TLS SCT framing, CMS
attribute re-tagging, JCS, base64, hex, the signed-note parser, the Merkle
path, PAE, and the 3.5.3 pattern matcher) is in the core and needs no native
support. Dropping regular expressions removed the one primitive whose
semantics differed per platform.

## 6. Mapping to sigstore-conformance

The suite ([CONF]) drives a client through
`verify-bundle --bundle F --certificate-identity I --certificate-oidc-issuer U [--trusted-root R] FILE_OR_DIGEST`
(or `--key K`) and expects exit 0 or non-zero. A port's adapter maps that
invocation to SPEC section 3: `I` is an exact `san` whose `sanType` the
adapter picks by syntax (`EMAIL` when it contains `@` and no scheme, else
`URI`; the suite's cpython cases use e-mail identities), `U` the issuer, `R`
the root (the production root when absent), the file the artifact bytes or
`sha256:<hex>` the digest, `--key` a one-element key set with the default
hint, thresholds at their defaults, selector `any`, `requireObserverTime`
true, no `now`.

Media types of the 72 assets (fetched 2026-12-01): 15 are
`;version=0.1` (with `x509CertificateChain`), 8 are `;version=0.2` (7 of them
with `intoto 0.0.2` entries), 3 are `;version=0.3`, 1 is `;version=99.9`, 1 is
unparseable, and 44 are `.v0.3+json`. Everything not `.v0.3+json` fails at
3.2.2 (after 3.1.1 for the unparseable one), so the rules named for those
cases never run.

Rejected by design although the suite expects success (5 cases):
`happy-path-v0.1`, `happy-path-v0.2`, `happy-path-v0.3`,
`intoto-with-custom-trust-root`, `trust-root-tlog-validity-end-inclusive`.
Rejected for 3.2.2 although the suite's reason is another rule (`_fail` cases
that still exit non-zero): `bundle-empty-certificate-chain_fail`,
`bundle-from-wrong-instance_fail`, `bundle-invalid-base64-signature_fail`,
`bundle-negative-log-index_fail`, `bundle-with-root-cert_fail`,
`checkpoint-bad-keyhint_fail`, `checkpoint-wrong-roothash_fail`,
`incorrect-public-key_fail`, `invalid-checkpoint-signature_fail`,
`invalid-ct-key_fail`, `set-invalid-signature_fail`, `signature-mismatch_fail`,
`wrong-material_fail` (v0.1); `intoto-expired-certificate_fail`,
`intoto-log-entry-mismatch_fail`, `intoto-missing-inclusion-proof_fail`,
`intoto-set-outside-signing-cert-validity_fail`,
`intoto-tsa-timestamp-outside-cert-validity_fail`,
`invalid-inclusion-proof_fail` (v0.2); `inclusion-proof-corrupted-hash_fail`,
`message-digest-mismatch_fail` (`;version=0.3`). These are not fixtures for
the rules they are named after.

The staging roots the `rekor2-*` cases ship (and the roots of
`managed-key-and-trusted-root`, `trust-root-tsa-validity-end-inclusive` and
`invalid-ct-key_fail`) list the legacy RSA ctlog `ctfe.sigstage.dev/test`.
Under 4.5 such a root loads with that entry unsupported; every SCT of those
cases names a P-256 log (`ctfe.sigstage.dev/2022-2` or
`log2026-1.ctfe.sigstage.dev`) and every entry a P-256 or Ed25519 tlog, so
the family runs on its own rules. Before 4.5 (fixture pass of 2026-12-02)
all 29 were `INVALID_TRUSTED_ROOT`.

Runnable cases, to rule (`.v0.3+json` only; "first of" lists candidates in
5.0.1 order where the asset was not decoded to confirm which fails first):

| Case | Rule(s) |
| --- | --- |
| `bundle-malformed-json_fail` | 3.1.1 |
| `bundle-unknown-version_fail` | 3.2.2 |
| `happy-path-v0.3-new-mediaType` (v1 hashedrekord, the fixture for 5.3.7's host-name rule), `happy-path-intoto-in-dsse-v3` (`dsse 0.0.1`) | 5.0.2 |
| `managed-key-happy-path`, `managed-key-and-trusted-root` | 5.0.2 via 5.2.8, 5.6.1 (hint = default of 3.5.4, verified) |
| `managed-key-no-key_fail` | 5.1.5 (`IDENTITY_MISMATCH`: key bundle under the certificate identity the adapter builds when `--key` is absent) |
| `managed-key-wrong-key_fail` | 3.5.4 (`INVALID_POLICY`: the suite's key is an SPKI whose P-256 point is off the curve, malformed under 3.7.2 and rejected when the policy is checked, before the bundle; pinned by the Dafny core) |
| `bundle-with-sct-with-extensions` | 5.2.1 (`UNSUPPORTED_ALGORITHM`: the leaf is signed with `sha256WithRSAEncryption`, outside 3.7.3; its own rule, 5.7.3 and 5.7.6 with extensions signed rather than rejected, is not reached) |
| `integrated-time-in-future_fail` | 5.6.5, 5.6.6 (`CERTIFICATE_EXPIRED`: chain validity at the SET time) |
| `wrong-hashedrekord-artifact_fail`, `wrong-hashedrekord-entry_fail`, `wrong-hashedrekord-cert-and-sig_fail`, `dsse-mismatch-envelope_fail`, `dsse-mismatch-sig_fail`, `rekor2-dsse-mismatch-envelope_fail`, `rekor2-dsse-mismatch-sig_fail` | 5.3.6 |
| `dsse-invalid-sig_fail`, `rekor2-dsse-invalid-sig_fail` | first of 5.3.6, 5.9.2 |
| `rekor2-happy-path`, `rekor2-dsse-happy-path`, `rekor2-checkpoint-cosigned`, `-multiple-cosigs`, `-origin-not-first`, `-two-sigs-cosigned`, `-two-sigs-from-origin`, `rekor2-timestamp-with-embedded-cert`, `-without-embedded-cert`, `-with-expired-cert-chain`, `trust-root-tsa-validity-end-inclusive` | 5.0.2 (5.3.6 v2, 5.3.7 other lines ignored, 5.3.9, 5.4.6, 5.4.9) |
| `rekor2-no-inclusion-proof_fail` | 3.2.7 |
| `rekor2-checkpoint-missing-origin_fail`, `-missing-root-hash_fail`, `-missing-size_fail` | 5.3.7 (text lines) |
| `rekor2-checkpoint-missing-log-signature_fail`, `-no-matching-signature_fail` | 5.3.7 (log's lines) |
| `rekor2-no-timestamp_fail` | 5.5.2 |
| `rekor2-timestamp-payload-mismatch_fail` | 5.4.4 |
| `rekor2-timestamp-untrusted-tsa-with-embedded-cert_fail`, `-without-embedded-cert_fail` | 5.4.6 |
| `rekor2-timestamp-outside-trust-root-tsa-validity_fail`, `rekor2-timestamp-outside-tsa-cert-validity_fail` | 5.4.9 |
| `rekor2-timestamp-with-incorrect-time_fail` | 3.1.6 (`INVALID_BUNDLE`: its `signedTimestamp` base64 is line-wrapped; the case's own rule, 5.6.5 and 5.6.6, is not reached) |
| `trust-root-tlog-missing-validity-start_fail` | 4.1.5 |

## 7. Mapping to Tinfoil's fixtures

The `verify-sigstore` stage of `tinfoil-conformance` (61 entries under
`vectors/sigstore`, input schema `verify-sigstore.input.schema.json`) feeds a
v0.3 bundle, a trusted root, a SHA-256 digest, a GitHub identity (`repo`,
`oidc_issuer`, `workflow_ref_prefix`), payload and predicate allow-lists and a
`verification_time_unix`. Its identity is expressed as a certificate identity
with `sanType` `URI`, the `san` pattern
`https://github.com/<repo>/.github/workflows/*@<prefix>**` (3.5.3; the former
regex was `^https://github\.com/<repo>/\.github/workflows/[^@]+@<prefix>.*$`),
the issuer, and `extensions` `[(1.3.6.1.4.1.57264.1.5, repo)]`; its
`verification_time_unix` is `now` (3.6.2); the adapter uses selector `first`
(fixture 073 `subject-array-only-first-checked` expects rejection); its
predicate and statement-type checks are the application's (5.10.6).

Its rejection codes map onto SPEC section 6 as follows. A fixture that lists
several acceptable codes accepts any of the mapped codes.

| tinfoil-conformance | SPEC |
| --- | --- |
| `BUNDLE_MALFORMED` | `INVALID_BUNDLE`, `UNSUPPORTED_BUNDLE_VERSION`, `INVALID_STATEMENT` |
| `TRUST_ROOT_INVALID` | `INVALID_TRUSTED_ROOT` |
| `FULCIO_CHAIN_INVALID` | `CERTIFICATE_INVALID`, `UNSUPPORTED_ALGORITHM` |
| `CERT_EXPIRED` | `CERTIFICATE_EXPIRED` |
| `OIDC_ISSUER_MISMATCH`, `WORKFLOW_REPOSITORY_MISMATCH`, `WORKFLOW_REF_PREFIX_MISMATCH` | `IDENTITY_MISMATCH` |
| `SCT_INSUFFICIENT` | `SCT_MISSING`, `SCT_INVALID` |
| `SCT_DUPLICATE_LOG` | `SCT_DUPLICATE_LOG` |
| `REKOR_KEY_NOT_TRUSTED` | `LOG_NOT_TRUSTED` |
| `REKOR_INCLUSION_INVALID` | `TLOG_ENTRY_INVALID`, `INCLUSION_PROOF_INVALID`, `SET_INVALID`, `CHECKPOINT_INVALID` |
| `CHECKPOINT_ROOT_MISMATCH` | `CHECKPOINT_INVALID` |
| `TLOG_COUNT_OUT_OF_RANGE` | `TLOG_INSUFFICIENT`, `INVALID_BUNDLE` |
| `OBSERVER_TIMESTAMP_INSUFFICIENT` | `NO_OBSERVER_TIME`, `TIMESTAMP_INVALID` |
| `DSSE_SIGNATURE_INVALID` | `SIGNATURE_INVALID` |
| `PAYLOAD_TYPE_MISMATCH` | `PAYLOAD_TYPE_UNSUPPORTED` |
| `SUBJECT_DIGEST_MISMATCH`, `SUBJECT_MISSING` | `DIGEST_MISMATCH`, `INVALID_STATEMENT` |
| `IN_TOTO_STATEMENT_TYPE_NOT_ALLOWED`, `PREDICATE_TYPE_NOT_ALLOWED`, `PREDICATE_MEASUREMENT_INVALID` | application (5.10.6) |

Fixture to rule, by group (ids are directory prefixes under
`vectors/sigstore`): 001, 017, 018, 019, 050, 067, 068, 069, 071, 076,
094: 5.0.2 (069 pins 5.2.7); 020, 021, 022, 023: 4.1.1, 4.4.2; 030, 031, 035,
036, 079: 3.2.1, 3.2.5, 3.2.10, 3.2.3; 072: 3.2.10; 074: 5.10.2 (unknown
statement member) or 5.9.2; 064, 099: 5.6.5; 091: 5.6.3; 070, 075: 5.8.5,
5.8.4; 010, 011, 012, 060, 060b, 061, 069b: 5.8.3, 5.8.4, 5.8.5; 015: 5.1.2;
065: 5.7.2; 066: 5.7.4; 092: 5.7.5; 033: 5.3.7 (size and root); 034: 5.3.8;
093, 097: 5.3.7 (log's lines); 100: 5.3.10; 098: 5.3.6; 090, 095: 5.5.2; 096:
5.4.6; 032: 5.9.2; 016, 063, 073: 5.10.5, 5.10.3, 5.10.4; 013, 014, 051, 052,
062, 077, 078, 080, 081: application (5.10.6).

## 8. Fixture program

`sigstore/fixtures/*.json` will hold this directory's own fixtures in the
EHBP fixture shape (`conformance/schema/fixture.schema.json`): `id`,
`description`, `category` `sigstore`, `operation` `verify_bundle`, `inputs`
(`bundle`, `trusted_root`, `artifact` or `digest`, `policy`, optional `now`)
and `expect` (`outcome` `ok` with the result fields of 5.0.2, or `error` with
one `error_code` of section 6).

Sources, in order of preference: (1) the runnable sigstore-conformance assets
of section 6, vendored with their README and licence, as the bundle and root
bytes of a fixture each (`happy-path-v0.3-new-mediaType` is the fixture for
5.3.7's v1 host-name rule); (2) the 61 `tinfoil-conformance` cases,
re-expressed per section 7; (3) a deterministic generator in the style of
`tinfoil-conformance/fixturegen/v3/sigstore_synth.py` (fixed private scalars,
fixed times) for every rule of section 5 that neither suite reaches: one
fixture per code of section 6 at minimum, plus the closed-window endpoints
(4.1.6), every checkpoint line shape of 5.3.7, `now` equal to and one
nanosecond before an observer time (5.5.3), the three subject selectors
(5.10.4), each pattern example of 3.5.3, `requireObserverTime` false with and
without `now` (3.5.8), an Ed25519 signer with `tlogThreshold` 0 and with an
entry (3.7.1, 5.3.6), and the double OCTET STRING of 5.7.2.

Every port runs every fixture through its adapter and the harness asserts
the code of 5.0.1; a divergence between ports is a bug in a port or in this
document, never grounds to relax a fixture (as `docs/conformance.md`).

## 9. Decisions taken in revision 0.2

- **Algorithms.** Signing keys (signer material, trusted keys): ECDSA P-256
  and Ed25519 only. P-384 signing keys are dropped rather than given
  digest rules keyed on the key's hash: that would have changed 3.2.9,
  3.4, 5.1.4 and all three body formats of 5.3.6 for a key no Tinfoil flow
  and no conformance asset uses. Pure Ed25519 verifies only with
  `tlogThreshold` 0 and an empty `tlogEntries` (Rekor records no entry for
  it; sigstore-go reconstructs such entries as `PKIX_ED25519_PH`, which is
  not supported) and never from a digest. Chain links and TSA `SignerInfo`:
  `ecdsa-with-SHA256` or `ecdsa-with-SHA384` under P-256 or P-384, no
  curve/hash pairing (the production TSA is P-384 signing with SHA-256).
  tlog keys P-256 or Ed25519; SET P-256 only; ctlog and SCT P-256 only.
- **RSA.** Dropped everywhere (signing keys, chain links, CMS, ctlog keys,
  SCT signature algorithm 1, RSA-PSS). No Tinfoil flow and no key in the
  production root is RSA, and the staging root's one RSA ctlog is a legacy
  entry (window closed 2022-07-31) that 4.5 loads as unsupported; dropping
  RSA removes the
  Swift `Security.framework` glue and the PSS parameter parsing. Re-adding
  `sha256WithRSAEncryption` for chain links is a one-row change if a
  public RSA TSA is ever pinned.
- **Unknown JSON members.** Ignored in the bundle and the trusted root;
  rejected in entry bodies and in-toto statements; duplicates and `null`
  rejected everywhere (section 2, 3.1.3).
- **Observer-time switch.** `requireObserverTime`, default `true`, effective
  only for trusted keys, requires `now` when `false` (section 2, 3.5.8).
- **Patterns.** `*` and `**` globs, full match, no regular expressions
  (section 2, 3.5.3).
- **Name constraints.** Rejected in either criticality (section 2, 4.2.4).
- **TSA status.** 0 only (section 2, 5.4.2).
- **Unsupported root entries.** A log instance, CA or TSA whose key or
  signature algorithm the specification does not implement is skipped
  (2.1.19, 4.5.1 to 4.5.3), not a root error; 4.1.10 no longer names a code,
  4.1.5 and 4.2.2 parse the entry and defer to 4.5, and 5.3.3, 5.4.6, 5.6.3
  and 5.7.5 ignore material that names such an entry (section 2, 4.5).
- **Deleted rule numbers** (absent from the SPEC, never reused): 1.1.3 to
  1.1.8, 3.5.5, 4.4.1, 5.4.10, 5.6.4, 5.6.7, 5.9.4, 7.3.1 to 7.3.6, 8.2.x,
  8.3.x, 8.4.x. New numbers: 2.1.18, 2.1.19, 3.1.12, 3.5.8, 4.5.1 to 4.5.3,
  5.1.5, 7.1.2.
- **Review items not applied.** M4's suggestion to accept the
  `;version=0.3` spelling (open question 9) and to loosen 3.1.6 base64,
  5.3.7 size/root equality and 5.2.3 EKU presence: each is a relaxation the
  review itself called defensible; the strict-subset cost is now stated in
  SPEC 7.1.2 instead. P12's "which is authoritative" is answered by 2.1.8
  (kind version) with both origin forms accepted, rather than by deciding
  by origin as sigstore-go does.

## 10. Self-check of revision 0.2

Run with `conformance/tools/sigstore_spec_check.py` over `SPEC.md` (rule =
paragraph starting with `N.N.N`, with the unnumbered paragraphs that follow
it; code = backticked token of the 6.1.2 table; a mention of the form
`N.N.N: CODE` is a cross-reference, not an assignment). The script exits
non-zero on any finding; the state after the 4.5 revision:

- 160 numbered rules, 1035 lines; 74 rules assign a code.
- Every one of the 26 codes in 6.1.2 is assigned by at least one rule
  outside section 6, and the rules assigning a code are exactly the rules
  its 6.1.2 row lists (ranges expanded, "3.1 (as the document's code)" read
  as 3.1.1, "5.4.1 (covering 5.4.2 to 5.4.9)" read as 5.4.1).
- Rules assigning more than one code, each for a distinct failure: 3.1.1 and
  3.1.11 (one code per document kind), 5.1.5 (one per policy kind), 5.2.1
  (structure vs algorithm, in that order), 5.7.2 (absent or empty vs
  malformed). 3.7.2 to 3.7.4 and 4.5.3 mention codes only as
  cross-references to the rule that assigns them and are not listed in
  6.1.2. No failure is assigned a code by two sections: the 0.1 double
  assignments (3.2.4 vs 5.2.1, 3.2.8 vs 5.4.2, 3.7.2 vs 5.2.1, 3.5.2/3.5.4
  vs 5.2.8/5.8.1, 3.4.1 ordering) are resolved by 3.2.4, 3.2.8, 3.7.2, 5.1.5
  and 5.0.1.
- Rules that contain a MUST but whose code another rule assigns (the
  script's `COVERED` list): 3.1.2 to 3.1.12 (the document's code of 3.1.1),
  3.5.6 (5.3.12, 5.7.8), 3.7.2 and 3.7.5 (the rule that reads the key or
  signature), 5.0.1 and 5.3.2 (procedure), 5.4.2 to 5.4.9 (5.4.1), 5.6.5
  (5.6.6), 5.7.6 and 5.7.7 (5.7.5). 4.1.10 and 4.5.1 to 4.5.3 contain no
  MUST: an unsupported entry is never a failure.
- Rule numbers are unique and increase within every section and subsection.
- Every italicised term of section 2 occurs in a later section (checked by
  lowercase substring; the terms are bundle, signer material, trusted key,
  signing key, content, signature bytes, signed message, trusted root,
  trust anchor, observer time, entry, body, v1 entry, v2 entry, SET, log id,
  checkpoint key id, checkpoint, SCT, PAE, instant, strict DER, canonical
  base64, hex, issuing certificate, OIDC issuer, unsupported, supported).
- Every section-3 strictness rule states its position in the 5.0.1 order:
  3.1.1 (where each document is parsed), 3.1.11 (before parsing), 3.1.12
  (as the reader descends), 3.2 (5.0.1 lists the member order), 3.3.1
  (before any bundle), 3.4 and 3.5 (5.0.1: after the root, before the
  bundle), 3.7.2 to 3.7.4 (at the rule that reads the key or algorithm),
  4.5.1 and 4.5.2 (at the member or chain that decides support).
- Not checked by the script: that every lemma-citable rule is actually
  decidable by the core (that is the Dafny step), and the "first of"
  entries of section 6 for assets not decoded locally.

## 11. The Dafny core (`dafny/sigstore.dfy`)

The core of `docs/sigstore.md` runs every fixture of `test-vectors/sigstore`
through the Python backend (`conformance/tools/sigstore_run.py`): 130
fixtures, no divergence, after three expectations of the fixture tables
were corrected to what the SPEC decides in the 5.0.1 order:
`bundle-with-sct-with-extensions` (an RSA-signed leaf: 5.2.1,
`UNSUPPORTED_ALGORITHM`), `rekor2-timestamp-with-incorrect-time_fail`
(line-wrapped base64: 3.1.6, `INVALID_BUNDLE`) and the formerly unpinned
`managed-key-wrong-key_fail` (an off-curve policy key: 3.5.4,
`INVALID_POLICY`). The tinfoil identities are expressed as the 3.5.3 pattern
`https://github.com/<repo>/.github/workflows/*@<prefix>**` (`san_pattern`
in the fixture schema), which decides every tinfoil case as the regex did.
One SPEC addition came out of the core: a pattern with more than 16 `*`
(the bound of `Kit.Pattern`) is `INVALID_POLICY` (3.5.3), so that a pattern
the core cannot decide is refused rather than silently matching nothing.

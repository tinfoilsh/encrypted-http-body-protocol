# The Sigstore core

The Sigstore bundle verifier of `sigstore/SPEC.md` is Dafny, in the shape of
the EHBP core ([core.md](core.md)): `dafny/sigstore.dfy` (module `Sigstore`)
holds the datatypes, the parsers and the verification machine over the kit
(`Kit.Json`, `Kit.Jcs`, `Kit.Base64`, `Kit.Utf8Strict`, `Kit.Der`,
`Kit.Merkle`, `Kit.Time`, `Kit.Pattern`; `dafny/kit/README.md`);
`dafny/sigstore_rules.dfy` (module `SigstoreRules`) holds one lemma per
rule the core decides; `dafny/sigstore_tests.dfy` the `{:test}` drivers;
`dafny/sigstore_main.dfy` the fixture driver that
`conformance/tools/sigstore_run.py` translates to Python and runs over
every fixture of `test-vectors/sigstore`. Rules, tests and the driver are
never translated into a port.

| File | Role |
|---|---|
| `dafny/sigstore.dfy` | Module `Sigstore`: the 26 codes (`SigCode`, `CodeString`, `Codes`), `SigFault`, the strict JSON reader of 3.1, the bundle (3.2), the policy and artifact (3.4, 3.5), the trusted root with its unsupported entries (section 4), X.509 over `Kit.Der`, the Rekor bodies over `Kit.Jcs`, checkpoints, `Kit.Merkle` inclusion, signed entry timestamps, RFC 3161 tokens, SCTs with the precert TBS, DSSE, in-toto statements, the identity match over `Kit.Pattern`, and `Verify` with its ghost postcondition `Proves`. |
| `dafny/sigstore_rules.dfy` | One lemma per SPEC rule, named `Sig_<section>_<slug>`, quoting the rule. |
| `dafny/sigstore_tests.dfy` | Nine `{:test}` drivers on real fixture material with reference SHA-256, SHA-384 and ECDSA P-256 / P-384 written in Dafny for the tests only. |
| `dafny/sigstore_main.dfy` | `RunFixture`: the fixture inputs in, `ok` or `<CODE>: <detail>` out; translated to Python by the runner only. |

The gate: `cd dafny && dafny verify --verification-time-limit 120 sigstore.dfy
sigstore_rules.dfy sigstore_tests.dfy`, `dafny test sigstore_tests.dfy`,
`python3 conformance/tools/sigstore_run.py` (every fixture matches its
expected code), `python3 conformance/tools/sigstore_spec_check.py` and
`conformance/tools/check.py` (`rules` for the table below, `dead` for the
compiled declarations).

## 1. The native surface

One trait, `Sigstore.Crypto`, so that the single per-language crypto class
can implement both `EHBPEvents.Crypto` and this one:

```
method Sha256(b: bytes) returns (h: bytes)
method Sha384(b: bytes) returns (h: bytes)
method VerifyEcdsa(spki: bytes, digest: bytes, sig: bytes) returns (ok: bool)
method VerifyEd25519(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool)
```

Keys are SPKI DER everywhere, so a port converts once. ECDSA verifies a
*digest*: the core hashes first (SHA-256 or SHA-384, as the algorithm of
SPEC 3.7.3 says), the curve is the SPKI's (P-256 or P-384), the signature is
a DER `Ecdsa-Sig-Value`. The digest form is the one every library has in a
single call (Go `ecdsa.VerifyASN1`, Python `Prehashed`, Rust
`verify_prehash`, Swift's digest overload, JDK `NONEwithECDSA`, noble's
`prehash: false` for JavaScript) and the only form SPEC 5.9.3 allows, so one
method serves the chain links, the SCT, the checkpoint, the SET, the TSA
`SignerInfo` and the artifact signature alike. Ed25519 verifies the message
(PureEdDSA, a 64-byte signature). A malformed signature or key is `false`
(SPEC 3.7.5). The trait's ghost members (`Sha256Of`, `Sha384Of`, `EcdsaOk`,
`Ed25519Ok`) are the model the proofs speak about; a port's object is
trusted to agree with them, as EHBP trusts its primitives.

## 2. What `Verify` proves

`Verify(c, bundle, root, policy, artifact)` returns `Result<Verified,
SigFault>` and is total. On `Success`, the ghost predicate `Proves`
(`dafny/sigstore.dfy`) holds for the trusted keys as `CheckPolicy` resolved
them and the artifact digest (`H(artifact)` or the supplied digest):

- (a) the signature verified under the signing key over the signed message:
  `SignatureVerified(c, spki, M, DM, sig)` where `spki` is the leaf's key
  (`ParseLeaf(rawBytes)`) under a certificate identity, the trusted key the
  hint names (`FindTrusted`) or, under a key set, the pinned certificate the
  leaf equals byte for byte (`FindPinned`, 5.2.9), `M` the artifact or the
  PAE and `DM` its SHA-256 or the supplied digest (ECDSA P-256 over `DM`,
  Ed25519 over `M`);
- (b) every observer time lies inside the chain's and the authority's
  windows: for certificate material under a certificate identity some CA of
  the root is a `Candidate` (supported, `issuer` equal to its
  `certChain[0].subject`, the leaf's signature verified under that key) and
  `TimesInChain` holds for every reported observer time; for a trusted key
  (`TrustedOf`: a hint or a pinned certificate) every instant of `T` (the
  observer times, or `now` under 3.5.8) lies in its `validFor`;
- (c) the identity matched the policy: `IdentityMatches(policy.identity,
  leaf)` (SAN type, SAN exact or pattern, OIDC issuer, every policy
  extension), under a certificate identity; a pinned certificate has no
  identity, chain or SCT rule (5.2.9);
- (d) the thresholds were met: `logs >= tlogThreshold` and `ctlogs >=
  sctThreshold`, where `VerifyEntries` and `VerifyScts` ensure the counts
  are the sizes of sets of `LogKey`s (4.4.3) each backed by an `EntryCounted`
  / `SctCounted` witness on a *supported* instance, and every entry or SCT
  was counted or `EntrySkipped` / `SctIgnored`;
- (e) at least one observer time unless 3.5.8 waives it, every one at or
  before `now` when supplied, each from a counted entry's promise or a
  `TimestampOk` token of a supported TSA (`VerifyEntries`, `VerifyTimestamps`);
- the artifact is bound: `messageDigest.digest` equals the digest, or the
  statement parsed and a selected subject carries its `sha256`; and 5.1.2,
  5.1.3 held.

A `Success` therefore never results from material that names only
unsupported entries: `Sig_4_5_3_UnsupportedEntriesAreInert` shows an
unsupported log, TSA or CA satisfies none of `EntryCounted`, `TimestampOk`,
`Candidate`, `SctCounted`, so with a threshold above zero (or
`requireObserverTime`) the witnesses of (d) and (e) must come from supported
entries. `VerifyChk` also ensures the 5.0.1 order of the first three steps:
a root that fails section 4 fails with its fault, then the policy, then the
bundle.

Not proven: the native primitives and the Dafny backends (as for EHBP); that
the ports agree with the Python run is the harness's job once the ports
exist. `Kit.Jcs`'s parser inversion and `Kit.Der`'s OID uniqueness are the
kit's open proofs (`dafny/kit/README.md`).

## 3. SPEC rule to lemma, test or fixture

Every numbered rule of `sigstore/SPEC.md`. A lemma is in
`dafny/sigstore_rules.dfy`; `test:` names a `{:test}` of
`dafny/sigstore_tests.dfy`; `native:` names a fixture of
`test-vectors/sigstore` that the Python run decides through the real
primitives; `informative:` rows define terms or state scope and decide
nothing. `conformance/tools/check.py` (`rules`) checks every name exists
and every `Sig_*` lemma is listed. A `not yet proved:` row names a TODO
lemma that was written but does not close yet (its statement and the
obstacle follow), with the test or fixture that pins the rule meanwhile;
`HappyPathPieces` and `SctsAndKeys` are long chains of `expect` over the
parsed vectors; they verify with `{:isolate_assertions}` and a 300 s
`{:timeLimit}` of their own.

| SPEC | Rule | Proof |
| --- | --- | --- |
| 1.1.1 | scope: offline verification against pinned trust material | informative: not checked |
| 1.1.2 | verification only | informative: not checked |
| 1.1.9 | BCP 14 key words | informative: not checked |
| 1.1.10 | choices recorded in NOTES; rule numbers stable | informative: `conformance/tools/sigstore_spec_check.py` |
| 2.1.1 | bundle | informative: `Bundle` in `dafny/sigstore.dfy` |
| 2.1.2 | signer material, trusted key, signing key | informative: `Material`, `Trusted`, `Signer` |
| 2.1.3 | content and signature bytes | informative: `Content`, `SigOf` |
| 2.1.4 | signed message | informative: `MessageOf` |
| 2.1.5 | trusted root | informative: `Root` |
| 2.1.6 | trust anchor | informative: the last of `Authority.chain` |
| 2.1.7 | observer time | informative: `Verified.observerTimes` |
| 2.1.8 | entry, body, v1 and v2 entries | informative: `Entry`, `IsV1Hashed`, `IsV1Dsse`, `IsV2` |
| 2.1.9 | SET, log id, checkpoint key id | informative: `Entry.promise`, `LogInstance.logId`, `LogInstance.ckid` |
| 2.1.10 | checkpoint | informative: `Checkpoint` |
| 2.1.11 | SCT | informative: `Sct` |
| 2.1.12 | PAE | informative: `Pae` |
| 2.1.13 | instants compared as (seconds, nanoseconds); windows closed | `Sig_4_1_6_WindowsAreClosed` |
| 2.1.14 | strict DER | informative: `Kit.Der` (`dafny/kit/README.md`) |
| 2.1.15 | canonical base64 | `Sig_3_1_6_BytesAreCanonicalBase64` |
| 2.1.16 | hex, compared after lowercasing | `Sig_5_10_5_Sha256Subject` |
| 2.1.17 | H and H384 | informative: `Crypto.Sha256`, `Crypto.Sha384` |
| 2.1.18 | issuing certificate, OIDC issuer | informative: `ChooseChain`, `OidcIssuer` |
| 2.1.19 | unsupported entries | `Sig_4_5_3_UnsupportedEntriesAreInert` |
| 3.1.1 | one strict reader, the document's code | `Sig_3_1_1_OneReaderPerDocument`; native: `upstream-bundle-malformed-json-fail`, `tinfoil-020-trust-root-invalid-json` |
| 3.1.2 | duplicate members rejected | `Sig_3_1_2_DuplicateMembersRejected`; test: `JsonReaderIsStrict` |
| 3.1.3 | unknown members ignored in the bundle and root, rejected in bodies and statements | `Sig_3_1_3_UnknownMembersIgnoredOrRejected`; native: `tinfoil-074-in-toto-statement-extra-field` |
| 3.1.4 | lowerCamelCase names only | not yet proved: TODO `Sig_3_1_4_LowerCamelNamesOnly` (a `snake_case` member never satisfies a required `lowerCamelCase` one); obstacle: `Member` over a literal list does not evaluate in the lemma |
| 3.1.5 | null members rejected | `Sig_3_1_5_NullMembersRejected`; test: `JsonReaderIsStrict` |
| 3.1.6 | bytes are canonical base64 | `Sig_3_1_6_BytesAreCanonicalBase64`; native: `upstream-rekor2-timestamp-with-incorrect-time-fail` |
| 3.1.7 | int64 as plain decimal, number or string, in range | `Sig_3_1_7_Int64Forms`; test: `JsonReaderIsStrict` |
| 3.1.8 | enums as strings | `Sig_3_1_8_EnumsAreStrings` |
| 3.1.9 | timestamps as RFC 3339 with `Z` | `Sig_3_1_9_TimestampForm`; test: `TimestampsAndWindows` |
| 3.1.10 | strings are UTF-8, compared byte-wise | `Sig_3_1_10_StringsAreUtf8`; test: `JsonReaderIsStrict` |
| 3.1.11 | size bounds | `Sig_3_1_11_SizeBounds` |
| 3.1.12 | depth 64, strings 1 MiB | `Sig_3_1_12_DepthAndStringBounds`; test: `JsonReaderIsStrict` |
| 3.2.1 | bundle members, exactly one content | `Sig_3_2_1_BundleShape`; native: `tinfoil-030-bundle-missing-dsse-envelope`, `tinfoil-036-bundle-missing-verification-material` |
| 3.2.2 | media type `.v0.3+json` only | `Sig_3_2_2_MediaTypeV03Only`; native: `upstream-bundle-unknown-version-fail`, `upstream-happy-path-v0-3` |
| 3.2.3 | one signer material, no `x509CertificateChain` | `Sig_3_2_3_OneSignerMaterialNoChain`; native: `tinfoil-079-bundle-cert-in-x509-chain-format` |
| 3.2.4 | non-empty `rawBytes` or hint | `Sig_3_2_4_MaterialNonEmpty` |
| 3.2.5 | at most 32 entries, absent means empty | `Sig_3_2_5_AtMost32Entries` |
| 3.2.6 | entry members | `Sig_3_2_6_EntryShape` |
| 3.2.7 | inclusion proof members | `Sig_3_2_7_ProofShape`; native: `upstream-rekor2-no-inclusion-proof-fail` |
| 3.2.8 | timestamps, at most 32, each non-empty | `Sig_3_2_8_TimestampsShape` |
| 3.2.9 | message signature members | `Sig_3_2_9_MessageSignatureShape` |
| 3.2.10 | DSSE envelope, exactly one signature | `Sig_3_2_10_DsseShape`; native: `tinfoil-035-bundle-empty-signatures-array`, `tinfoil-072-dsse-duplicate-signatures` |
| 3.3.1 | the root first | `Sig_5_0_1_RootThenPolicyThenBundle`; test: `FailurePathsPinTheOrder` |
| 3.4.1 | exactly one of artifact bytes and digest | `Sig_3_4_1_ExactlyOneArtifactInput`; test: `FailurePathsPinTheOrder` |
| 3.4.2 | the artifact digest | test: `HappyPathMessageSignature` |
| 3.5.1 | identity or key set | `Sig_3_5_1_IdentityOrKeySet` |
| 3.5.2 | certificate identity shape | `Sig_3_5_2_IdentityShape` |
| 3.5.3 | anchored `*` / `**` patterns | `Sig_3_5_3_PatternsAreAnchoredGlobs`; test: `PureHelpersPinTheSpec`; native: `tinfoil-050-workflow-ref-prefix-more-specific-accepts`, `tinfoil-060-workflow-ref-heads-trojan` |
| 3.5.4 | trusted keys: strict SPKI of 3.7.2, agreeing `keyDetails`, distinct hints | `Sig_3_5_4_TrustedKeys`; native: `upstream-managed-key-wrong-key-fail` |
| 3.5.9 | pinned certificate entry: a strict certificate with a signing key, nothing else checked | `Sig_3_5_9_PinnedCertificateEntry`; test: `PinnedCertificate`; native: `synthetic-pinned-certificate-accepts` |
| 3.5.6 | thresholds, 0 disables | `Sig_3_5_6_ThresholdsAreMet`; test: `FailurePathsPinTheOrder` |
| 3.5.7 | subject selector | `Sig_3_5_7_SelectorShape`; test: `FailurePathsPinTheOrder` |
| 3.5.8 | `requireObserverTime` needs `now`; key material only | not yet proved: TODO `Sig_3_5_8_ObserverTimeSwitch` (`requireObserverTime` false needs `now`; a key's window is then checked at `now`, a certificate still needs an observer time); obstacle: the `FindTrusted(...).value` guard under the opaque `Proves`; test: `FailurePathsPinTheOrder` |
| 3.6.1 | no clock | informative: `Verify` takes no clock |
| 3.6.2 | `now` as an upper bound | `Sig_3_6_2_NowBoundsObserverTimes`; native: `tinfoil-064-rekor-integrated-time-outside-cert-validity` |
| 3.7.1 | signing algorithms | `Sig_3_7_1_SigningAlgorithms` |
| 3.7.2 | keys by role, points on the curve | `Sig_3_7_2_KeysByRole`; test: `PureHelpersPinTheSpec` |
| 3.7.3 | chain and CMS signature algorithms | `Sig_3_7_3_ChainSignatureAlgorithms`; native: `upstream-bundle-with-sct-with-extensions` |
| 3.7.4 | digest algorithms | `Sig_3_7_4_DigestAlgorithms` |
| 3.7.5 | a malformed signature does not verify | native: `tinfoil-100-rekor-v1-set-tampered`, `tinfoil-092-sct-signature-invalid` |
| 4.1.1 | root members | `Sig_4_1_1_RootShape` |
| 4.1.2 | root media types; v0.2 members gated | `Sig_4_1_2_RootMediaTypes` |
| 4.1.3 | log instance members | `Sig_4_1_3_InstanceShape` |
| 4.1.4 | `SHA2_256` only | `Sig_4_1_4_Sha256Only` |
| 4.1.5 | instance key and window | `Sig_4_1_5_InstanceKey`; native: `upstream-trust-root-tlog-missing-validity-start-fail` |
| 4.1.6 | windows closed, `end` not before `start` | `Sig_4_1_6_WindowsAreClosed`; test: `TimestampsAndWindows`; native: `upstream-trust-root-tsa-validity-end-inclusive` |
| 4.1.7 | host name of `baseUrl` | `Sig_4_1_7_HostName`; test: `PureHelpersPinTheSpec` |
| 4.1.8 | log id as stated, distinct | `Sig_4_1_8_LogIdsDistinct` |
| 4.1.9 | checkpoint key id | `Sig_4_1_9_CheckpointKeyIdPrefix`; test: `HappyPathPieces` |
| 4.1.10 | ctlog P-256 only, otherwise unsupported | `Sig_4_1_10_CtlogP256Only`; test: `TimestampOnTheStagingRoot` |
| 4.2.1 | authority members | `Sig_4_2_1_AuthorityShape` |
| 4.2.2 | chain certificates parse, keys of 3.7.2, links verify | `Sig_4_2_2_ChainLinks`; test: `HappyPathPieces` |
| 4.2.3 | CA flags; the TSA leaf is not a CA | `Sig_4_2_3_CaFlags` |
| 4.2.4 | duplicate OIDs, unknown critical, name constraints, path length | `Sig_4_2_4_ChainExtensions` |
| 4.3.1 | validity read, not compared at load | informative: `ParseCert` reads `notBefore`, `notAfter`; `ChooseChain`, `VerifyTimestamp` compare |
| 4.4.2 | empty lists valid | `Sig_4_4_2_EmptyListsAreValid`; native: `tinfoil-021-trust-root-no-rekor-keys`, `tinfoil-022-trust-root-no-fulcio-cas` |
| 4.4.3 | distinct by log id or operator | `Sig_4_4_3_DistinctByIdOrOperator` |
| 4.5.1 | unsupported log instance by `keyDetails` | `Sig_4_5_1_UnsupportedByKeyDetails`; native: `upstream-rekor2-happy-path` |
| 4.5.2 | unsupported authority | `Sig_4_5_2_UnsupportedAuthority` |
| 4.5.3 | unsupported entries are inert; unknown ids fail closed | `Sig_4_5_3_UnsupportedEntriesAreInert`; native: `upstream-invalid-ct-key-fail`, `tinfoil-023-trust-root-no-ct-log-keys` |
| 5.0.1 | the order of the steps | `Sig_5_0_1_RootThenPolicyThenBundle`; test: `FailurePathsPinTheOrder` |
| 5.0.2 | the result | `Sig_5_0_2_ResultCarriesTheStatement`; test: `HappyPathMessageSignature`, `HappyPathDsse` |
| 5.1.1 | parse the bundle | `Sig_3_2_1_BundleShape` |
| 5.1.2 | in-toto payload type | `Sig_5_1_2_InTotoPayloadType`; test: `HappyPathDsse` |
| 5.1.3 | DSSE `keyid` names the hint | `Sig_5_1_3_KeyidNamesTheHint` |
| 5.1.4 | the signed message and its digest | `Sig_5_1_4_SignedMessage` |
| 5.1.5 | signer material matches the policy's kind | `Sig_5_1_5_MaterialMatchesPolicyKind`; test: `FailurePathsPinTheOrder`; native: `upstream-managed-key-no-key-fail` |
| 5.2.1 | strict leaf, then its algorithms | not yet proved: TODO `Sig_5_2_1_LeafStrict` (a leaf parses strictly, then its key and algorithm are of 3.7.2 and 3.7.3); obstacle: the serial indexing under `ParseCertStrict`'s postcondition; the facts are `ParseLeaf`'s and `ParseCertStrict`'s postconditions in `dafny/sigstore.dfy`; native: `upstream-bundle-with-sct-with-extensions` |
| 5.2.2 | the leaf is not a CA | `Sig_5_2_2_LeafNotCa` |
| 5.2.3 | key usage and code signing | `Sig_5_2_3_LeafUsage` |
| 5.2.4 | critical extensions of the leaf | `Sig_5_2_4_LeafCriticalExtensions` |
| 5.2.5 | exactly one SAN | `Sig_5_2_5_ExactlyOneSan`; test: `HappyPathPieces` |
| 5.2.6 | Fulcio extension values | `Sig_5_2_6_FulcioValues`; test: `HappyPathPieces` |
| 5.2.7 | OIDC issuer precedence | `Sig_5_2_7_IssuerPrecedence`; native: `tinfoil-068-cert-only-v1-oidc-issuer`, `tinfoil-069-cert-v1-v2-oidc-disagree-v2-wins` |
| 5.2.8 | the hint names a trusted key | `Sig_5_2_8_HintNamesTheKey`; native: `upstream-managed-key-happy-path` |
| 5.2.9 | the leaf equals a pinned certificate byte for byte, then verified as a trusted key | `Sig_5_2_9_PinnedCertificate`; test: `PinnedCertificate`; native: `synthetic-pinned-certificate-other-cert-rejects`, `synthetic-pinned-certificate-needs-observer-time` |
| 5.3.1 | distinct `(logId, logIndex)` | test: `FailurePathsPinTheOrder`; native: `tinfoil-067-bundle-two-tlog-entries` |
| 5.3.2 | every entry verifies or is skipped | `Sig_4_5_3_UnsupportedEntriesAreInert`; native: `tinfoil-021-trust-root-no-rekor-keys` |
| 5.3.3 | the entry's log | `Sig_5_3_3_EntryNamesALog`; native: `tinfoil-021-trust-root-no-rekor-keys` |
| 5.3.4 | three kinds | `Sig_5_3_4_ThreeKinds` |
| 5.3.5 | the body is its own JCS | `Sig_5_3_5_BodyIsCanonical`; test: `HappyPathPieces` |
| 5.3.6 | P-256 signer; the body describes the bundle | `Sig_5_3_6_BodyDescribesTheBundle`; native: `upstream-wrong-hashedrekord-artifact-fail`, `upstream-dsse-mismatch-sig-fail`, `upstream-rekor2-dsse-mismatch-envelope-fail`, `tinfoil-098-rekor-v2-pae-digest-mismatch` |
| 5.3.7 | the checkpoint | not yet proved: TODO `Sig_5_3_7_Checkpoint` (origin, the log's lines present and verified, size and root equal to the proof's); obstacle: `CheckCheckpointPure`'s `ckid` precondition in the lemma statement; the facts are `ParseCheckpoint`'s and `ParseSigLine`'s postconditions and `VerifyCheckpoint`'s; test: `HappyPathPieces`; native: `upstream-rekor2-checkpoint-missing-origin-fail`, `upstream-rekor2-checkpoint-no-matching-signature-fail`, `upstream-rekor2-checkpoint-two-sigs-from-origin`, `tinfoil-033-rekor-root-hash-mismatch`, `tinfoil-093-rekor-checkpoint-signature-tampered` |
| 5.3.8 | the inclusion proof | `Sig_5_3_8_InclusionProof`; test: `HappyPathPieces`; native: `tinfoil-034-rekor-inclusion-hashes-corrupted` |
| 5.3.9 | v2 entries | `Sig_5_3_9_V2Entries`; native: `upstream-rekor2-happy-path` |
| 5.3.10 | the signed entry timestamp | `Sig_5_3_10_SignedEntryTimestamp`; test: `ReferencePrimitives`; native: `tinfoil-100-rekor-v1-set-tampered`, `upstream-trust-root-tlog-validity-end-inclusive` |
| 5.3.11 | no promise, no time | `Sig_5_3_11_NoPromiseNoTime`; native: `tinfoil-090-observer-timestamp-missing` |
| 5.3.12 | the log threshold | `Sig_5_3_12_LogThreshold`; test: `FailurePathsPinTheOrder`; native: `tinfoil-031-bundle-empty-tlog-entries` |
| 5.4.1 | every timestamp verifies or is ignored | `Sig_4_5_3_UnsupportedEntriesAreInert`; native: `upstream-rekor2-timestamp-untrusted-tsa-without-embedded-cert-fail` |
| 5.4.2 | granted response with a token | `Sig_5_4_2_GrantedTokenOnly`; test: `TimestampOnTheStagingRoot` |
| 5.4.3 | CMS SignedData over TSTInfo, one SignerInfo | `Sig_5_4_3_SignedDataShape`; test: `TimestampOnTheStagingRoot` |
| 5.4.4 | TSTInfo: version, imprint, genTime | `Sig_5_4_4_TstInfo`; native: `upstream-rekor2-timestamp-payload-mismatch-fail` |
| 5.4.5 | signed attributes | `Sig_5_4_5_SignedAttributes`; test: `TimestampOnTheStagingRoot` |
| 5.4.6 | the sid binds the TSA; unsupported TSAs ignored | not yet proved: TODO `Sig_5_4_6_SidBindsTheTsa` (`TimestampOk` implies a supported TSA whose signing certificate the sid identifies; `TimestampIgnored` implies no supported one does); obstacle: `chain[0]` indexing under the opaque predicates; native: `upstream-rekor2-timestamp-with-embedded-cert`, `upstream-rekor2-timestamp-untrusted-tsa-with-embedded-cert-fail`, `tinfoil-096-rekor-v2-tsa-untrusted` |
| 5.4.7 | the SignerInfo signature | not yet proved: TODO `Sig_5_4_7_SignerInfoSignature` (`TimestampOk` implies the SignerInfo signature verified over the re-tagged signedAttrs with the digest algorithm's hash); obstacle: `chain[0]` indexing under the opaque `TimestampOk`; test: `TimestampOnTheStagingRoot` |
| 5.4.8 | TSA key usage | `Sig_5_4_8_TsaUsage` |
| 5.4.9 | genTime inside the windows | `Sig_5_4_9_GenTimeInWindows`; native: `upstream-rekor2-timestamp-outside-trust-root-tsa-validity-fail`, `upstream-rekor2-timestamp-outside-tsa-cert-validity-fail`, `upstream-rekor2-timestamp-with-expired-cert-chain` |
| 5.5.1 | the observer times | test: `HappyPathMessageSignature`, `TimestampOnTheStagingRoot` |
| 5.5.2 | at least one observer time | `Sig_5_5_2_AtLeastOneObserverTime`; native: `upstream-rekor2-no-timestamp-fail`, `tinfoil-095-rekor-v2-no-timestamp` |
| 5.5.3 | none after `now` | `Sig_5_5_3_NotAfterNow`; test: `FailurePathsPinTheOrder`; native: `tinfoil-099-rekor-v2-timestamp-outside-cert-validity` |
| 5.6.1 | the trusted key's window | not yet proved: TODO `Sig_5_6_1_TrustedKeyWindow` (every instant of `T` lies in the trusted key's window); obstacle: the `FindTrusted(...).value` guard under the opaque `Proves`; native: `upstream-managed-key-and-trusted-root` |
| 5.6.2 | the chain is the leaf and the CA's chain | `Sig_5_6_2_ChainIsLeafThenCertChain` |
| 5.6.3 | candidates | `Sig_5_6_3_Candidates`; native: `tinfoil-091-fulcio-cert-untrusted-root` |
| 5.6.5 | every observer time inside the chain and the CA window | `Sig_5_6_5_TimesInsideTheChain` |
| 5.6.6 | the first candidate that holds every time | not yet proved: TODO `Sig_5_6_6_AChainHoldsEveryObserverTime` (some candidate CA holds every observer time); obstacle: `ParseLeaf(...).value` and `ParseRoot(...).value` guards under the opaque `Proves`; native: `upstream-integrated-time-in-future-fail` |
| 5.7.1 | SCTs for certificates; key material with a threshold is `SCT_MISSING` | `Sig_5_7_1_SctsForCertificatesOnly`; test: `FailurePathsPinTheOrder` |
| 5.7.2 | the SCT list extension | `Sig_5_7_2_SctList`; native: `tinfoil-065-cert-no-scts` |
| 5.7.3 | SCT framing | `Sig_5_7_3_SctFraming`; test: `HappyPathPieces` |
| 5.7.4 | distinct SCT logs | `Sig_5_7_4_DistinctSctLogs`; native: `tinfoil-066-cert-duplicate-sct-log` |
| 5.7.5 | SCTs of supported logs verify, others are ignored | `Sig_5_7_5_SctsOfKnownLogsVerify`; native: `tinfoil-092-sct-signature-invalid`, `upstream-invalid-ct-key-fail` |
| 5.7.6 | the signed input and the precert TBS | `Sig_5_7_6_SctSignedInput`; test: `HappyPathPieces` |
| 5.7.7 | the SCT timestamp in the ctlog window | `Sig_5_7_7_SctTimestampInWindow` |
| 5.7.8 | the SCT threshold | `Sig_5_7_8_SctThreshold`; test: `FailurePathsPinTheOrder`; native: `tinfoil-023-trust-root-no-ct-log-keys` |
| 5.8.1 | identity for certificates only | `Sig_5_8_1_IdentityForCertificatesOnly` |
| 5.8.2 | SAN type | `Sig_5_8_2_SanTypeEqual`; test: `FailurePathsPinTheOrder` |
| 5.8.3 | SAN exact or pattern | `Sig_5_8_3_SanMatches`; native: `tinfoil-010-workflow-ref-prefix-mismatch`, `tinfoil-061-workflow-ref-bare-heads-branch` |
| 5.8.4 | OIDC issuer | `Sig_5_8_4_IssuerEqual`; native: `tinfoil-011-oidc-issuer-mismatch`, `tinfoil-075-cert-no-oidc-issuer-extension` |
| 5.8.5 | policy extensions | `Sig_5_8_5_PolicyExtensionsPresent`; test: `FailurePathsPinTheOrder` |
| 5.8.6 | the signer identity | test: `HappyPathMessageSignature` |
| 5.9.1 | the signing key | `Sig_5_9_1_SigningKey` |
| 5.9.2 | the signature verifies | `Sig_5_9_2_SignatureVerifies`; native: `upstream-wrong-material-fail`, `tinfoil-032-dsse-signature-bit-flipped` |
| 5.9.3 | digest-only verification is P-256 | `Sig_5_9_3_DigestOnlyIsP256` |
| 5.9.5 | PAE | `Sig_5_9_5_Pae`; test: `PureHelpersPinTheSpec` |
| 5.10.1 | the message digest equals the artifact digest | `Sig_5_10_1_MessageDigestEqualsD` |
| 5.10.2 | the statement | `Sig_5_10_2_StatementShape`; native: `tinfoil-074-in-toto-statement-extra-field`, `tinfoil-078-in-toto-statement-type-case-variation` |
| 5.10.3 | subjects | `Sig_5_10_3_Subjects`; native: `tinfoil-063-subject-missing` |
| 5.10.4 | the selector | `Sig_5_10_4_Selection`; native: `tinfoil-073-subject-array-only-first-checked` |
| 5.10.5 | a selected subject carries the sha256 | `Sig_5_10_5_Sha256Subject`; native: `tinfoil-016-subject-digest-mismatch`, `tinfoil-017-subject-digest-uppercase-accepted` |
| 5.10.6 | predicate, name not evaluated | informative: not checked (the application's) |
| 6.1.1 | one code per failure, typed, `<CODE>: <detail>` | `Sig_6_1_1_EveryCodeHasAName` |
| 6.1.2 | append-only list | `Sig_6_1_2_TwentySixCodesInOrder` |
| 6.1.3 | codes distinct | `Sig_6_1_3_CodesAreDistinct` |
| 7.1.1 | what a success proves | informative: `Proves` (section 2) |
| 7.1.2 | fail-closed costs | informative: `Sig_4_5_3_UnsupportedEntriesAreInert` |
| 7.2.1 | root freshness not verified | informative: not checked |
| 7.2.2 | log consistency not verified | informative: not checked |
| 7.2.3 | revocation not verified | informative: not checked |
| 7.2.4 | predicate not verified | informative: not checked |
| 8.1.1 | this table | informative: `conformance/tools/check.py` |

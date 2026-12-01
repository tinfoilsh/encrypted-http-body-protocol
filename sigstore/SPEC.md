# Sigstore Bundle Verification

Status: draft 0.2, 2026-12-02. Companion to `SPEC.md` (EHBP) in the style of
that document: numbered sections, MUST rules, one error code per failure, every
rule later pinned by a Dafny lemma or a fixture (`docs/core.md` section 3).
Every normative sentence carries a stable number `S.T.N`; a lemma or fixture
cites the number, so numbers are never reused once published.

## 1. Introduction and scope

1.1.1 This document specifies how a verifier decides whether a Sigstore bundle
proves that a named signer signed a given artifact, offline, against trust
material the caller pins. It is the behaviour the Dafny core under this
directory implements and the ports (Go, JavaScript, Python, Rust, Swift,
Kotlin) expose; `sigstore/README.md` states the layout.

1.1.2 Verification only. Signing, bundle production, Fulcio enrolment, Rekor
submission and TUF root fetching are out of scope.

1.1.9 The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in
BCP 14. Every MUST that can fail names the error code of section 6 in
parentheses.

1.1.10 Where the upstream client specification (section 9, [CS]) leaves a
choice, this document makes one; `sigstore/NOTES.md` section 2 records the
rationale for each. Rule numbers are stable: a number absent from this
document (for example 1.1.3 to 1.1.8, 3.5.5, 5.4.10, 5.6.4) was deleted in
revision and is never reused.

## 2. Terminology

2.1.1 *Bundle*: the JSON document of [BUNDLE], a `dev.sigstore.bundle.v1.Bundle`
in proto3 JSON form.

2.1.2 *Signer material*: the leaf certificate (`verificationMaterial.certificate`)
or the public-key hint (`verificationMaterial.publicKey`) of the bundle. A
*trusted key* is an element of the policy's key set (3.5.4, 3.5.9). The *signing key*
is the leaf certificate's subject public key or the trusted key the hint
names.

2.1.3 *Content*: the bundle's `messageSignature` or `dsseEnvelope`. The
*signature bytes* are `messageSignature.signature` or
`dsseEnvelope.signatures[0].sig` decoded.

2.1.4 *Signed message*: the bytes the signature bytes are verified over: the
artifact for a message signature, the PAE (2.1.12) for a DSSE envelope.

2.1.5 *Trusted root*: the `dev.sigstore.trustroot.v1.TrustedRoot` document of
section 4, with its certificate authorities (CAs), transparency logs (tlogs),
certificate transparency logs (ctlogs) and timestamp authorities (TSAs).

2.1.6 *Trust anchor*: the last certificate of a CA's or TSA's `certChain`.

2.1.7 *Observer time*: an instant some trusted party attests the signature
existed at: the `genTime` of a verified RFC 3161 timestamp, or the
`integratedTime` of a Rekor v1 entry whose signed entry timestamp verified
(section 5.5).

2.1.8 *Entry*: an element of `verificationMaterial.tlogEntries`. Its *body* is
`canonicalizedBody` decoded. A *v1 entry* has kind version `hashedrekord 0.0.1`
or `dsse 0.0.1`; a *v2 entry* has `hashedrekord 0.0.2`. The kind version alone
decides which rules of 5.3 apply; the checkpoint origin form (5.3.7) does not.

2.1.9 *Signed entry timestamp (SET)*: `inclusionPromise.signedEntryTimestamp`,
the Rekor v1 log's signature over the entry, its index, log id and
integration time (5.3.10). *Log id*: the 32-byte `logId.keyId` of an entry,
an SCT's `log_id`, or a log instance's stated id (4.1.8). *Checkpoint key
id*: the 4-byte id of a signature line (4.1.9, 5.3.7).

2.1.10 *Checkpoint*: `inclusionProof.checkpoint.envelope`, a C2SP signed note
whose text is a C2SP tlog checkpoint (5.3.7).

2.1.11 *SCT*: a signed certificate timestamp of RFC 6962 embedded in the leaf
certificate under extension OID `1.3.6.1.4.1.11129.2.4.2` (5.7).

2.1.12 *PAE*: the DSSE pre-authentication encoding (5.9.5).

2.1.13 *Instant*: a point in time with nanosecond resolution, compared as
(seconds since 1970-01-01T00:00:00Z, nanoseconds), where equality is exact.
Every validity window in this document is closed: an instant equal to either
endpoint is inside it.

2.1.14 *Strict DER*: BER with the DER restrictions of X.690 section 10 and
11: definite lengths in their shortest form, minimal INTEGER encodings, BOOLEAN
as `0x00` or `0xFF`, SET OF in sorted order, DEFAULT values absent (so an
`Extension.critical` of FALSE is never encoded), no bytes after the outermost
element.

2.1.15 *Canonical base64*: RFC 4648 section 4 alphabet, padding to a multiple
of four characters, no whitespace or other characters, and the padding bits
zero, so that encoding the decoded bytes yields the input string. The URL-safe
alphabet and unpadded strings are not canonical base64.

2.1.16 *Hex*: an even number of characters from `0-9a-fA-F`. Hex values are
compared after lowercasing; outputs are lowercase.

2.1.17 `H(x)` is SHA-256 of `x`; `H384(x)` is SHA-384. `||` is concatenation.

2.1.18 *Issuing certificate*: `certChain[0]` of the CA chosen in 5.6.6, the
certificate that signed the leaf. *OIDC issuer*: the identity-provider string
of 5.2.7. The X.509 `issuer` field is always written in code font.

2.1.19 *Unsupported*: a trusted-root entry (a log instance, a CA or a TSA)
whose key algorithm or signature algorithm this specification does not
implement, as 4.5.1 and 4.5.2 decide; every other entry is *supported*. An
unsupported entry is part of a valid root and contributes nothing to
verification (4.5.3).

## 3. Inputs

### 3.1 JSON documents

3.1.1 The bundle, the trusted root, an entry body (5.3.5) and an in-toto
statement (5.10.2) are parsed with the same strict JSON reader: RFC 8259 text,
UTF-8, at most one top-level value, no bytes after it. A document that does
not satisfy 3.1 fails with the *document's code*: `INVALID_BUNDLE`,
`INVALID_TRUSTED_ROOT`, `TLOG_ENTRY_INVALID` or `INVALID_STATEMENT`
respectively. The rules of 3.1 are checked when the document is parsed: the
root in section 4, the bundle at 5.1.1, a body at 5.3.5, a statement at
5.10.2.

3.1.2 An object with two members of the same name (compared after unescaping)
is invalid.

3.1.3 In the bundle and the trusted root, a member this specification does
not list for an object is ignored, unless a rule names it (3.2.3, 4.1.2). In
an entry body and an in-toto statement a member not listed is invalid: the
body is the log's record of a closed schema (5.3.6) and the statement is a
closed layout (5.10.2).

3.1.4 Member names are the `lowerCamelCase` names of the proto3 JSON mapping
only (`mediaType`, `verificationMaterial`, `tlogEntries`, ...). The
`snake_case` original field names are unknown members (3.1.3) and never
satisfy a "required".

3.1.5 A member whose value is JSON `null` is invalid, listed or not.

3.1.6 A member typed `bytes` is a string of canonical base64 (2.1.15); any other
string is invalid.

3.1.7 A member typed `int64` is either a JSON number consisting of an optional
`-` and decimal digits with no fraction, no exponent and no leading zero, or a
JSON string of the same form. Its value MUST lie in [-2^63, 2^63-1]. Each rule
that reads such a member states the sign it accepts.

3.1.8 A member typed as an enum is the enum value's name as a string
(`SHA2_256`, `PKIX_ECDSA_P256_SHA_256`); integers are invalid.

3.1.9 A member typed `google.protobuf.Timestamp` is an RFC 3339 string of the
form `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z`; any other form, including a numeric UTC
offset, is invalid.

3.1.10 A string member is valid UTF-8 after unescaping. Where a rule says a
string "equals" another, the comparison is byte-wise on the UTF-8 encoding,
case-sensitive unless the rule says otherwise.

3.1.11 Size bounds, checked on the encoded input before parsing: a bundle is at
most 4 MiB (`INVALID_BUNDLE`), a trusted root at most 4 MiB
(`INVALID_TRUSTED_ROOT`). Bounds on the decoded parts, checked where the part
is decoded: a certificate at most 16 KiB, an entry body at most 64 KiB, a
checkpoint at most 16 KiB, an RFC 3161 timestamp at most 64 KiB, a DSSE payload
at most 4 MiB (`INVALID_BUNDLE`).

3.1.12 A document nests at most 64 levels of arrays and objects (the top-level
value is level 1) and no string exceeds 1 MiB after unescaping, except a member
typed `bytes`, which is bounded by its decoded size in 3.1.11. A deeper
document or a longer string fails with the document's code, before the reader
descends or allocates further.

### 3.2 The bundle

3.2.1 The bundle is a JSON object with the members `mediaType` (string,
required), `verificationMaterial` (object, required) and exactly one of
`messageSignature` (object) and `dsseEnvelope` (object). Both content members
present, or neither, is `INVALID_BUNDLE`.

3.2.2 `mediaType` MUST equal `application/vnd.dev.sigstore.bundle.v0.3+json`;
any other value, including
`application/vnd.dev.sigstore.bundle+json;version=0.3`, is
`UNSUPPORTED_BUNDLE_VERSION`.

3.2.3 `verificationMaterial` has members from `certificate` (object),
`publicKey` (object), `x509CertificateChain` (object), `tlogEntries` (array)
and `timestampVerificationData` (object). Exactly one of `certificate` and
`publicKey` MUST be present; `x509CertificateChain` MUST be absent
(`INVALID_BUNDLE`).

3.2.4 `certificate` is `{ "rawBytes": bytes }` with non-empty bytes; whether
they are a certificate is decided in 5.2.1. `publicKey` is `{ "hint": string }`
with a non-empty hint (`INVALID_BUNDLE`).

3.2.5 `tlogEntries` is an array of entry objects; absent means empty. It MUST
contain at most 32 entries (`INVALID_BUNDLE`). Fewer entries than the policy's
log threshold is decided in 5.3.12, not here.

3.2.6 An entry object has the members `logIndex` (int64, required, MUST be
>= 0), `logId` (`{ "keyId": bytes }`, required, 32 bytes), `kindVersion`
(`{ "kind": string, "version": string }`, required, both non-empty),
`integratedTime` (int64, optional, MUST be >= 0), `inclusionPromise`
(`{ "signedEntryTimestamp": bytes }`, optional, non-empty), `inclusionProof`
(object, required) and `canonicalizedBody` (bytes, required, non-empty). A
violation is `INVALID_BUNDLE`. An absent `integratedTime` is read as 0 (Rekor
v2 emits 0; a port does not require it).

3.2.7 `inclusionProof` has the members `logIndex` (int64, >= 0), `rootHash`
(bytes, 32 bytes), `treeSize` (int64, >= 1), `hashes` (array of bytes, each 32
bytes, at most 64 elements) and `checkpoint` (`{ "envelope": string }`,
non-empty), all required (`INVALID_BUNDLE`).

3.2.8 `timestampVerificationData` is `{ "rfc3161Timestamps": [ { "signedTimestamp": bytes }, ... ] }`;
absent, or with an absent array, means no timestamps. At most 32 timestamps,
each non-empty (`INVALID_BUNDLE`); whether one is a `TimeStampResp` is decided
in 5.4.2.

3.2.9 `messageSignature` is `{ "messageDigest": { "algorithm": enum, "digest": bytes }, "signature": bytes }`.
`signature` is required and non-empty. `messageDigest` is required;
`algorithm` MUST be `SHA2_256` and `digest` 32 bytes (`INVALID_BUNDLE`).

3.2.10 `dsseEnvelope` is `{ "payload": bytes, "payloadType": string, "signatures": [ { "sig": bytes, "keyid": string }, ... ] }`.
`payload` is required and non-empty, `payloadType` required and non-empty,
`signatures` required with exactly one element whose `sig` is non-empty;
`keyid` is optional. Zero or two or more signatures is `INVALID_BUNDLE`
([BUNDLE]).

### 3.3 The trusted root

3.3.1 The trusted root is parsed by section 4 before any bundle; a root that
fails section 4 is `INVALID_TRUSTED_ROOT` and no bundle is verified against
it.

### 3.4 The artifact

3.4.1 The caller supplies exactly one of: the artifact bytes, or the artifact
digest as 32 bytes (hex input is decoded by the caller's binding, 2.1.16).
Neither, or both, is `INVALID_POLICY`.

3.4.2 The *artifact digest* `D` is `H(artifact)` when bytes were supplied and
the supplied digest otherwise. The *artifact bytes* are available only in the
first case; rules that need them say so.

### 3.5 The policy

3.5.1 The policy is exactly one of a *certificate identity* or a *key set*
(`INVALID_POLICY` otherwise), plus the thresholds of 3.5.6, the subject
selector of 3.5.7 and the observer-time switch of 3.5.8.

3.5.2 A certificate identity is: `san`, exactly one of an exact value (string,
non-empty) or a pattern (string, 3.5.3); `sanType`, one of `URI`, `EMAIL`,
`OTHER_NAME`; `issuer`, an exact string (non-empty); and `extensions`, a list
of (OID in dotted-decimal, expected string) pairs, possibly empty, each OID
within `1.3.6.1.4.1.57264.1.1` to `.1.6` or `.1.8` to `.1.24` (`.1.7` is the
otherName type-id and has no extension value). A violation is
`INVALID_POLICY`.

3.5.3 A `san` pattern is a non-empty string in which `**` matches any run of
zero or more characters, a single `*` matches any run of zero or more
characters none of which is `/`, and every other character matches itself
byte-wise. There are no other metacharacters and no escapes; a run of three or
more `*`, or more than 16 `*` in the pattern, is `INVALID_POLICY`. A pattern matches a SAN only in full: the SAN
MUST be exactly the concatenation of one match per pattern element. For
example, `https://github.com/acme/*/.github/workflows/*@refs/heads/main`
matches `https://github.com/acme/app/.github/workflows/ci.yml@refs/heads/main`
and not `https://github.com/acme/app/sub/.github/workflows/ci.yml@refs/heads/main`;
`https://github.com/acme/**` matches both; `*@acme.example` matches
`alice@acme.example` and not `alice/bob@acme.example`; `*` alone matches
`alice` and not `a/b`; the empty string is matched only by a pattern
consisting of `*` or `**`.

3.5.4 A key set is a non-empty list of trusted keys, each: `spki` (strict DER
`SubjectPublicKeyInfo`), `keyDetails` (an algorithm of 3.7.1), `hint` (string,
optional; default `base64(H(spki))`, the RFC 6962 section 3.2 key id as
canonical base64) and `validFor` (a window as in 4.1.6, optional). Two keys
with the same hint, an `spki` that is not strict DER, or an `spki` outside
3.7.2 for a signing key, are `INVALID_POLICY`.

3.5.6 Thresholds: `tlogThreshold` (non-negative integer, default 1): the number
of distinct logs (4.4.3) an entry MUST verify from; `sctThreshold`
(non-negative integer, default 1): the number of distinct ctlogs an SCT MUST
verify from; a threshold of 0 disables the check.

3.5.7 Subject selector, used only for DSSE content (5.10.4): `any` (default),
`first`, or a subject name (non-empty string).

3.5.8 `requireObserverTime` (boolean, default `true`). When `false` and the
signer material is a trusted key (a public-key hint, or a pinned certificate
under 5.2.9), 5.5.2 is waived and the trusted key's window is checked at
`now` instead of at the observer times (5.6.1); `now` (3.6.2) MUST then be
supplied (`INVALID_POLICY`). The switch has no effect on certificate signer
material under a certificate identity.

3.5.9 A key-set entry MAY instead be a *pinned certificate*: `certificate`
(DER bytes), `hint` (string, optional; default as in 3.5.4 over the
certificate's SPKI) and `validFor` (optional, as in 3.5.4). The certificate
MUST parse under the structural rules of 5.2.1 (a strict DER X.509 v3
`Certificate`) with an SPKI that is a signing key of 3.7.2
(`INVALID_POLICY`); that SPKI, with the `keyDetails` 3.7.2 determines, is
the entry's key. The rest of 5.2 is not applied to it and no chain, SCT or
identity is ever checked for it. It is a trusted key in every other respect
(the hint uniqueness of 3.5.4, 5.2.8, 5.6.1); its purpose is 5.2.9.

### 3.6 Time

3.6.1 The verifier takes no clock. Observer times come from the bundle
(section 5.5).

3.6.2 The caller MAY supply a bound `now` (an instant); 5.5.3 and 5.6.1 use it.
Any clock skew allowance is the caller's: it passes `now + skew`. Freshness
("not older than") is an application rule outside this specification.

### 3.7 Algorithms

3.7.1 Signing-key algorithms (the signer material's key or a trusted key) and
the signature verification each implies:

| `keyDetails` | Key | Signature verified as |
| --- | --- | --- |
| `PKIX_ECDSA_P256_SHA_256` | ECDSA P-256 | ECDSA, DER `Ecdsa-Sig-Value`, over `H(message)` |
| `PKIX_ED25519` | Ed25519 | PureEdDSA (RFC 8032 section 5.1.7), 64-byte signature over the message |

A pure Ed25519 signature has no prehash form, so Rekor records no entry for
it (5.3.6) and no digest-only verification exists (5.9.3): an Ed25519 signer
verifies only with `tlogThreshold` 0, an empty `tlogEntries` and the artifact
bytes or a DSSE envelope.

3.7.2 A `SubjectPublicKeyInfo` is accepted by role; any other is handled by
the rule that reads the key: a trusted-root entry carrying one is unsupported
(4.5.1, 4.5.2), the other roles reject (3.5.4: `INVALID_POLICY`; 5.2.1:
`UNSUPPORTED_ALGORITHM`):

| Role | Accepted algorithms |
| --- | --- |
| signing key (3.7.1), tlog key (4.1.3) | `id-ecPublicKey` (`1.2.840.10045.2.1`) with named curve `secp256r1` (`1.2.840.10045.3.1.7`); `id-Ed25519` (`1.3.101.112`) |
| ctlog key (4.1.10) | `secp256r1` only |
| CA and TSA chain certificate (4.2.2) | `secp256r1` or `secp384r1` (`1.3.132.0.34`) |

An EC point MUST be uncompressed (`0x04` prefix) and on the curve; an Ed25519
key MUST be 32 bytes; a `keyDetails` MUST agree with the SPKI it accompanies.
A violation is malformed, not unsupported, and is rejected by the rule that
reads the key (4.1.5: `INVALID_TRUSTED_ROOT`; 3.5.4: `INVALID_POLICY`; 5.2.1:
`UNSUPPORTED_ALGORITHM`). Every other `PublicKeyDetails` value
(`PKIX_ED25519_PH`, P-384 and P-521 signing keys, every RSA, ML-DSA, LMS and
deprecated value) and every other SPKI algorithm is unsupported: a log
instance carrying one is an unsupported entry (4.5.1); a trusted key or a
signing key carrying one is rejected (3.5.4: `INVALID_POLICY`; 5.2.1:
`UNSUPPORTED_ALGORITHM`).

3.7.3 X.509 and CMS signature algorithms (chain links, the leaf's signature,
TSA `SignerInfo`): `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`, no parameters),
verified over `H(data)`, and `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`, no
parameters), verified over `H384(data)`, each under a P-256 or P-384 key of
3.7.2 (the production Sigstore TSA holds a P-384 key and signs with
`ecdsa-with-SHA256`). Anything else is handled by the rule that reads the
algorithm: in a CA or TSA chain it makes the authority unsupported (4.5.2);
elsewhere it is rejected (5.2.1: `UNSUPPORTED_ALGORITHM`; 5.4.7:
`TIMESTAMP_INVALID`).

3.7.4 Digest algorithms: SHA-256 (`2.16.840.1.101.3.4.2.1`) and SHA-384
(`2.16.840.1.101.3.4.2.2`). SHA-1, SHA-512 and the SHA-3 family are rejected
by the rule that reads the identifier (5.4.4, 5.4.5: `TIMESTAMP_INVALID`).

3.7.5 A malformed signature (a DER `Ecdsa-Sig-Value` that is not a SEQUENCE of
two positive INTEGERs each less than the curve order, an Ed25519 signature not
64 bytes or with a non-canonical `S`) does not verify; the failing rule's code
applies.

## 4. The trusted root and validity windows

4.1.1 The trusted root is a JSON object with the members `mediaType` (string,
required), `tlogs`, `certificateAuthorities`, `ctlogs` and
`timestampAuthorities` (arrays, each optional, absent meaning empty)
(`INVALID_TRUSTED_ROOT`).

4.1.2 `mediaType` MUST be one of
`application/vnd.dev.sigstore.trustedroot+json;version=0.1`,
`application/vnd.dev.sigstore.trustedroot.v0.1+json` or
`application/vnd.dev.sigstore.trustedroot.v0.2+json`
(`INVALID_TRUSTED_ROOT`). The members `checkpointKeyId` and `operator` are
read only under the v0.2 media type and ignored under v0.1.

4.1.3 A log instance (an element of `tlogs` or `ctlogs`) has the members
`baseUrl` (string, required, non-empty), `hashAlgorithm` (enum, required),
`publicKey` (object, required), `logId` (`{ "keyId": bytes }`, required, 32
bytes), `checkpointKeyId` (`{ "keyId": bytes }`, optional, at least 4 bytes)
and `operator` (string, optional) (`INVALID_TRUSTED_ROOT`).

4.1.4 `hashAlgorithm` MUST be `SHA2_256` (`INVALID_TRUSTED_ROOT`).

4.1.5 `publicKey` is `{ "rawBytes": bytes, "keyDetails": enum, "validFor": window }`.
`rawBytes` is non-empty and `keyDetails` an enum for every instance; for a
supported instance (4.5.1) `rawBytes` is a strict DER `SubjectPublicKeyInfo`
of the instance's role in 3.7.2 with `keyDetails` agreeing; `validFor` is
required and its `start` required, for every instance
(`INVALID_TRUSTED_ROOT`; sigstore-conformance
`trust-root-tlog-missing-validity-start_fail`).

4.1.6 A window is `{ "start": Timestamp, "end": Timestamp }` with `start`
required and `end` optional. An absent `end` means the window has no upper
bound. `end` MUST NOT precede `start` (`INVALID_TRUSTED_ROOT`). Windows are
closed (2.1.13; [COMMON] `TimeRange`).

4.1.7 `baseUrl` MUST parse as a URL with a non-empty host, or be a scheme-less
host name (`INVALID_TRUSTED_ROOT`); its *host name* (lowercased, without port)
is the log's expected checkpoint origin and signature-line name (5.3.7).

4.1.8 The *log id* of an instance is `logId.keyId`, never recomputed. Two
instances in the same list with the same log id are `INVALID_TRUSTED_ROOT`.

4.1.9 The *checkpoint key id* of a supported tlog instance is the first 4 bytes of
`checkpointKeyId.keyId` when present; otherwise, for an ECDSA key,
`H(rawBytes)[0..4]`; for an Ed25519 key, `H(origin || 0x0A || 0x01 || rawKey)[0..4]`
where `origin` is the host name of 4.1.7 and `rawKey` the 32-byte
`subjectPublicKey` of the SPKI (C2SP signed-note key ids; [TRUSTROOT]
`checkpoint_key_id`).

4.1.10 A ctlog instance is supported only with an ECDSA P-256 key (3.7.2);
with any other `keyDetails` it is an unsupported entry (4.5.1), never a
reason to reject the root.

4.2.1 A certificate authority (an element of `certificateAuthorities` or
`timestampAuthorities`) has the members `subject` (object, optional, ignored),
`uri` (string, optional, ignored), `certChain` (`{ "certificates": [ { "rawBytes": bytes }, ... ] }`,
required, at least one certificate), `validFor` (window, required, `start`
required) and `operator` (string, optional) (`INVALID_TRUSTED_ROOT`).

4.2.2 Every certificate of a chain MUST parse as a strict DER `Certificate` of
version 3 with a structurally valid SPKI (`INVALID_TRUSTED_ROOT`); whether
the authority is supported is then decided by 4.5.2, and the rest of 4.2.2 to
4.2.4 applies to supported authorities only. Every key of a supported chain
is one of 3.7.2 (`INVALID_TRUSTED_ROOT`). The chain is ordered
issuing certificate first, trust anchor last: `certificates[i].issuer` MUST
equal `certificates[i+1].subject` byte-wise and `certificates[i].signature`
MUST verify under `certificates[i+1]`'s key with the algorithm of 3.7.3 named
in `certificates[i].signatureAlgorithm`, which MUST equal
`tbsCertificate.signature` (`INVALID_TRUSTED_ROOT`). The anchor's own
signature is not verified and nothing beyond 4.2.3 is required of it.

4.2.3 Every certificate of a `certificateAuthorities` chain, and every
certificate but the first of a `timestampAuthorities` chain, MUST carry
`basicConstraints` with `cA` TRUE and, when `keyUsage` is present, the
`keyCertSign` bit (`INVALID_TRUSTED_ROOT`). The first certificate of a
`timestampAuthorities` chain is the TSA's signing certificate and MUST NOT be a
CA (`basicConstraints` absent or `cA` FALSE).

4.2.4 Duplicate extension OIDs in one certificate, a critical extension not in
{ `keyUsage` 2.5.29.15, `basicConstraints` 2.5.29.19, `subjectAltName` 2.5.29.17,
`extKeyUsage` 2.5.29.37 }, a `nameConstraints` extension (2.5.29.30) of
either criticality, or a `pathLenConstraint` exceeded by the chain below it,
are `INVALID_TRUSTED_ROOT`. Name constraints are not implemented; a root that
carries them is rejected rather than verified without them.

4.3.1 Certificate validity periods in the root are read but not compared at
load time; the comparisons are at observer times (5.6, 5.4).

4.4.2 An empty `tlogs` list is valid; a bundle with entries then fails 5.3.3.
An empty `certificateAuthorities` list is valid; a certificate bundle then
fails 5.6.3.

4.4.3 Two instances or authorities are *distinct* when their log ids (or, for
CAs and TSAs, their chains' anchors) differ and, under the v0.2 media type,
their `operator` strings are absent or differ. Thresholds (3.5.6) count
distinct supported instances ([TRUSTROOT] `operator`); an unsupported entry
is never counted (4.5.3).

4.5.1 A log instance is *unsupported* when its `keyDetails` is not a value
its role accepts in 3.7.2: `PKIX_ECDSA_P256_SHA_256` or `PKIX_ED25519` for a
tlog, `PKIX_ECDSA_P256_SHA_256` for a ctlog. The decision reads `keyDetails`
alone; the `rawBytes` of an unsupported instance are not parsed, because
their format follows `keyDetails` (a `PKCS1_RSA_PKCS1V5` instance carries a
PKCS#1 `RSAPublicKey`, not an SPKI). Every other member of the instance is
checked as 4.1.3 to 4.1.8 require, so its log id, host name and window are
known and a duplicate log id (4.1.8) still rejects the root.

4.5.2 A CA or TSA is *unsupported* when some certificate of its chain carries
an SPKI algorithm outside the chain row of 3.7.2 or a `signatureAlgorithm`
outside 3.7.3 (an RSA chain, say). The decision is taken after every
certificate of the chain has parsed under the first sentence of 4.2.2 and
before any link is verified; the members of 4.2.1, `validFor` included, are
checked for every authority.

4.5.3 An unsupported entry is recorded as such and is otherwise inert: it is
never the log of an entry (5.3.3), never tried for a timestamp (5.4.6), never
a candidate (5.6.3), never verifies an SCT (5.7.5), yields no observer time
and counts toward no threshold (3.5.6, 4.4.3). Material that names an
unsupported entry is ignored by those rules, neither verified nor rejected,
and the thresholds and 5.5.2 are evaluated over what remains, so a bundle
that relies only on unsupported entries fails there (5.3.12:
`TLOG_INSUFFICIENT`; 5.7.8: `SCT_MISSING`; 5.5.2: `NO_OBSERVER_TIME`) and
never passes. Material that names an id or a signer the root does not list
at all is unchanged and fails closed (5.3.3: `LOG_NOT_TRUSTED`; 5.4.6:
`TIMESTAMP_INVALID`), except an SCT, which 5.7.5 ignores either way. Which
entries are unsupported is a property of the root and the verifier, never of
the bundle; a port SHOULD make the list available to the caller.

## 5. Verification procedure

5.0.1 The steps run in this order: section 4 on the trusted root; 3.4 and 3.5
on the artifact and policy; then 5.1 to 5.10, which begin by parsing the
bundle under 3.1 and 3.2 (3.1.11, then 3.1.1 with 3.1.2 to 3.1.12 as the
reader meets each member, then 3.2.1 to 3.2.10 in that order). Within a step
the rules are checked in the order written. The first rule that fails
determines the result: its code is the result's code and no later step runs.
Implementations MAY check more than one rule before reporting, but MUST report
the code of the earliest failing rule in this order, so that every port reports
the same code for the same inputs.

5.0.2 Verification succeeds only when every applicable rule of 5.1 to 5.10
holds. The result then carries: the signer identity (5.8.6) or the trusted
key's hint, the set of observer times, the number of distinct logs and ctlogs
verified, and, for DSSE content, the statement bytes.

### 5.1 Decoding and routing

5.1.1 Parse the bundle under sections 3.1 and 3.2. Let `sig` be the signature
bytes (2.1.3).

5.1.2 If the content is a DSSE envelope, `payloadType` MUST equal
`application/vnd.in-toto+json` (`PAYLOAD_TYPE_UNSUPPORTED`). ([CS] section
4.5.)

5.1.3 If the signer material is a public-key hint and the DSSE `keyid` is
present and non-empty, `keyid` MUST equal the hint (`INVALID_BUNDLE`;
[BUNDLE]). For certificate signer material `keyid` is ignored.

5.1.4 Let `M` be the signed message: the artifact bytes for a message
signature, `PAE(payloadType, payload)` for a DSSE envelope (5.9.5). Let `DM`
be `H(M)` when `M` is available and otherwise (message signature with a digest
input) the artifact digest `D`.

5.1.5 The signer material MUST match the policy's kind: certificate signer
material under a key set is `KEY_NOT_TRUSTED`, unless the key set contains a
pinned certificate (3.5.9), in which case 5.2.9 decides; a public-key hint
under a certificate identity is `IDENTITY_MISMATCH`.

### 5.2 Signer material

5.2.1 Certificate signer material: `rawBytes` MUST parse as a strict DER X.509
`Certificate` (RFC 5280) of version 3 with a positive `serialNumber`, a
`signatureAlgorithm` equal to `tbsCertificate.signature`, validity times in
UTCTime or GeneralizedTime as RFC 5280 section 4.1.2.5 restricts them, a
structurally valid SPKI and no duplicate extension OIDs
(`CERTIFICATE_INVALID`); then its SPKI MUST be a signing key of 3.7.2 and its
`signatureAlgorithm` one of 3.7.3 (`UNSUPPORTED_ALGORITHM`). This is the
*leaf*.

5.2.2 The leaf MUST NOT be a CA: `basicConstraints` absent, or present with
`cA` FALSE (`CERTIFICATE_INVALID`).

5.2.3 When `keyUsage` is present it MUST include `digitalSignature` (bit 0)
(`CERTIFICATE_INVALID`). `extKeyUsage` MUST be present and include
`id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`) (`CERTIFICATE_INVALID`). ([FULCIO]
section 7.3.)

5.2.4 Every critical extension of the leaf MUST be one of `keyUsage`,
`basicConstraints`, `subjectAltName`, `extKeyUsage` (`CERTIFICATE_INVALID`).
The SCT list extension and the Fulcio extensions are non-critical.

5.2.5 `subjectAltName` MUST be present and contain exactly one `GeneralName`,
of type `rfc822Name` (tag 1), `uniformResourceIdentifier` (tag 6), or
`otherName` (tag 0) with `type-id` `1.3.6.1.4.1.57264.1.7` and a `value`
`[0] EXPLICIT` containing a DER UTF8String (`CERTIFICATE_INVALID`). Its
decoded value is the *SAN*, its type `EMAIL`, `URI` or `OTHER_NAME` ([FULCIO]
section 7.3).

5.2.6 Each Fulcio extension present is decoded: OIDs `1.3.6.1.4.1.57264.1.1`
through `.1.6` as the raw `extnValue` bytes, which MUST be valid UTF-8; OIDs
`1.3.6.1.4.1.57264.1.8` through `.1.24` as a DER UTF8String (tag `0x0C`)
filling the whole `extnValue`. An extension of these OIDs that does not decode
so is `CERTIFICATE_INVALID`. ([OID] "Extension values".)

5.2.7 The *OIDC issuer* of the leaf is the value of extension `.1.8` when
present, else of `.1.1` when present, else undefined. When both are present
`.1.1` is not consulted.

5.2.8 Key signer material: the hint MUST name a trusted key
(`KEY_NOT_TRUSTED`). The signing key is that key's SPKI with its
`keyDetails`; no other key is tried.

5.2.9 Certificate signer material under a key set (5.1.5): `rawBytes` MUST
equal, byte for byte, the `certificate` of a pinned certificate (3.5.9) of
the key set (`KEY_NOT_TRUSTED`); the first such entry in list order is the
trusted key of this bundle, the leaf is its certificate as 3.5.9 parsed it,
and 5.2.1 to 5.2.7 are not applied. From here on the bundle is verified as
key signer material with that trusted key, except that the signer material
stays a certificate for 5.3.6 (the body's `x509Certificate` or `CERTIFICATE`
block is compared with the leaf DER). So: 3.5.8 and 5.5.2 apply as to a
public-key hint, and with `requireObserverTime` `false` the entry's
`validFor` is checked at `now`; 5.6.1 checks the entry's `validFor` and the
rest of 5.6 is skipped (the certificate's own validity period and issuer are
not consulted: the caller pinned it and supplies `validFor` when it wants a
window); 5.7.1 applies, so a caller that wants no SCT sets `sctThreshold` to
0; 5.8 is skipped; 5.9.1 verifies under the certificate's SPKI with the
algorithm of 3.7.2; 5.0.2 reports the entry's hint.

### 5.3 Transparency log entries

5.3.1 Entries are processed in array order. Two entries with the same
`(logId, logIndex)` pair are `TLOG_ENTRY_INVALID`.

5.3.2 Every entry MUST verify under 5.3.3 to 5.3.11; an entry that does not is
a failure of the bundle, not an entry to skip. The only entries not verified
are those 5.3.3 ignores for naming an unsupported log (4.5.3).

5.3.3 `logId.keyId` MUST equal the log id (4.1.8) of a `tlogs` instance of the
root (`LOG_NOT_TRUSTED`). That instance is *the log* of the entry. When the
log is unsupported (4.5.1) the entry is ignored: 5.3.4 to 5.3.11 are not
applied to it, it yields no observer time and it is not counted in 5.3.12.

5.3.4 `kindVersion` MUST be one of (`hashedrekord`, `0.0.1`), (`dsse`,
`0.0.1`) or (`hashedrekord`, `0.0.2`) (`TLOG_ENTRY_INVALID`; [CS] section
4.4).

5.3.5 The body MUST parse under section 3.1 as a JSON object with exactly the
members `apiVersion` (string), `kind` (string) and `spec` (object), with
`kind` equal to `kindVersion.kind` and `apiVersion` equal to
`kindVersion.version`, and re-serializing the parsed body with RFC 8785 (JCS)
MUST yield the body bytes exactly (`TLOG_ENTRY_INVALID`; Rekor stores the JCS
form: [REKOR] `CanonicalizeEntry`, [TILES] `jsoncanonicalizer`).

5.3.6 The signing key MUST be ECDSA P-256 (`TLOG_ENTRY_INVALID`): Rekor
records only prehashed signatures ([CS] section 4.4; rekor-tiles rejects
`PKIX_ED25519` and sigstore-go reconstructs such entries as `PKIX_ED25519_PH`,
which 3.7.2 does not accept). The body's `spec` MUST describe this bundle, per
kind. Every
listed member is required, no other member is allowed, and every comparison is
byte-wise after decoding (`TLOG_ENTRY_INVALID`):

- `hashedrekord 0.0.1`: `spec` is `{ "data": { "hash": { "algorithm", "value" } }, "signature": { "content", "publicKey": { "content" } } }`.
  `data.hash.algorithm` MUST equal `sha256` and `data.hash.value` MUST be the
  lowercase hex of `DM` (5.1.4); `signature.content` (canonical base64) MUST
  decode to `sig`; `signature.publicKey.content` MUST decode (canonical
  base64) to a single PEM block of type `CERTIFICATE` or `PUBLIC KEY` whose
  base64 body, read leniently (any line breaks, RFC 7468 headers ignored),
  decodes to the leaf certificate DER or the signing key's SPKI, whichever the
  signer material is; the DER is what is compared.
- `dsse 0.0.1`: `spec` is `{ "envelopeHash": { "algorithm", "value" }, "payloadHash": { "algorithm", "value" }, "signatures": [ { "signature", "verifier" } ] }`.
  The content MUST be a DSSE envelope; `payloadHash.algorithm` MUST equal
  `sha256` and `payloadHash.value` the lowercase hex of `H(payload)`;
  `signatures` MUST have exactly one element whose `signature` decodes to
  `sig` and whose `verifier` decodes to a PEM block as above.
  `envelopeHash` is read but not compared: it is the hash of the envelope
  serialization the submitter sent, which the bundle does not preserve.
- `hashedrekord 0.0.2`: `spec` is `{ "hashedRekordV002": { "data": { "algorithm", "digest" }, "signature": { "content", "verifier": { ... } } } }`.
  `data.algorithm` MUST equal `SHA2_256` and `data.digest` (canonical base64)
  MUST decode to `DM`; `signature.content` MUST decode to `sig`; `verifier`
  is `{ "x509Certificate": { "rawBytes" }, "keyDetails" }` whose `rawBytes`
  decodes to the leaf DER, or `{ "publicKey": { "rawBytes" }, "keyDetails" }`
  whose `rawBytes` decodes to the signing key's SPKI, matching the signer
  material; `keyDetails` MUST equal `PKIX_ECDSA_P256_SHA_256`.

5.3.7 Checkpoint. `inclusionProof.checkpoint.envelope` MUST be a signed note
(C2SP signed-note) whose text is a checkpoint (C2SP tlog-checkpoint), parsed
as follows (`CHECKPOINT_INVALID` on any violation):

- The envelope's UTF-8 bytes MUST contain no byte below `0x20` other than
  `0x0A`. Let `k` be the position of the last `0x0A 0x0A`; the *text* is the
  bytes up to and including the first of those two newlines; the *signature
  section* is everything after the second and MUST be non-empty and end with
  `0x0A`.
- The text MUST consist of at least three lines, each non-empty: the
  *origin*; the *size*, decimal digits with no leading zero (or exactly `0`)
  and value < 2^63; the *root hash*, canonical base64 of 32 bytes; then zero
  or more non-empty extension lines, which are ignored.
- The signature section is at most 32 lines, each exactly
  `0xE2 0x80 0x94 0x20` (em dash, space) || *name* || `0x20` || canonical
  base64 || `0x0A`, where *name* is non-empty, contains no Unicode white
  space character (Unicode `White_Space`, which includes `0x20`, U+00A0,
  U+2028 and U+3000) and no `0x2B`, and the decoded base64 is at least 5
  bytes: a 4-byte *key id* followed by the *signature*. A line of any other
  shape, which a lenient parser would skip, is rejected.
- The origin MUST equal the log's host name (4.1.7) or the host name
  followed by `0x20 0x2D 0x20` (space, hyphen, space) and decimal digits (the
  Rekor v1 origin form `<host> - <treeID>`). Either form is accepted for
  either entry version.
- Let `K` be the log's checkpoint key id (4.1.9). The lines whose name equals
  the log's host name (4.1.7; Rekor v1 signs under the bare host name while
  its origin carries the tree id, Rekor v2 signs under the origin) and whose
  key id equals `K` are the *log's lines*. There MUST be at least one, and
  every one MUST verify under the log's key over the text: ECDSA P-256 over
  `H(text)` with a DER signature, or Ed25519 over the text. Lines with any
  other name or key id are ignored (C2SP signed-note, verification).
- The checkpoint's size MUST equal `inclusionProof.treeSize` and its root hash
  `inclusionProof.rootHash`.

5.3.8 Inclusion proof. Let `leaf = H(0x00 || body)`, `index = inclusionProof.logIndex`,
`size = inclusionProof.treeSize`, `hashes = inclusionProof.hashes`. `index`
MUST be < `size`. Let `inner = bitlen(index XOR (size - 1))` (the number of
bits needed to write the value, 0 for 0) and `border = popcount(index >> inner)`.
`len(hashes)` MUST equal `inner + border`. Compute `node = leaf`; for `i` in
`0 .. inner-1`: if bit `i` of `index` is 0 then `node = H(0x01 || node || hashes[i])`
else `node = H(0x01 || hashes[i] || node)`; then for `i` in `inner .. len-1`:
`node = H(0x01 || hashes[i] || node)`. `node` MUST equal the checkpoint's root
hash (`INCLUSION_PROOF_INVALID`). (RFC 6962 section 2.1; transparency-dev
`merkle/proof.RootFromInclusionProof`.)

5.3.9 For a v2 entry, `logIndex` MUST equal `inclusionProof.logIndex`
(`TLOG_ENTRY_INVALID`); a v2 entry MUST NOT carry an `inclusionPromise`
(`TLOG_ENTRY_INVALID`) and its `integratedTime` is ignored ([TILES]
CLIENTS). For a v1 entry the
two indices are unrelated (the entry's is the global index, the proof's the
shard index) and no equality is required.

5.3.10 Signed entry timestamp. For a v1 entry with an `inclusionPromise`:
let `bytes` be exactly

    {"body":"<B>","integratedTime":<T>,"logID":"<L>","logIndex":<I>}

with `<B>` the canonical base64 of the body, `<T>` the decimal
`integratedTime`, `<L>` the lowercase hex of `logId.keyId` and `<I>` the
decimal entry `logIndex`, no whitespace (this is the JCS form of the Rekor
`LogEntryAnon` without `verification`). The log's key MUST be ECDSA P-256 and
`signedEntryTimestamp` MUST verify under it over `H(bytes)` as a DER signature
(`SET_INVALID`; Rekor v1 signs SETs with ECDSA only). `integratedTime` MUST be
>= 1 and lie inside the log key's `validFor` window (`SET_INVALID`). The
entry's integrated time is then an observer time (5.5.1).

5.3.11 For a v1 entry without an `inclusionPromise`, `integratedTime` is
ignored and contributes no observer time ([REKORPB]). The entry still counts
toward the log threshold.

5.3.12 After all entries: the number of distinct logs (4.4.3) with a verified
entry MUST be >= `tlogThreshold` (`TLOG_INSUFFICIENT`). With
`tlogThreshold` 0 an empty `tlogEntries` is acceptable.

### 5.4 RFC 3161 timestamps

5.4.1 Timestamps are processed in array order and every one MUST verify
under 5.4.2 to 5.4.9; every MUST of those rules carries this code
(`TIMESTAMP_INVALID`). A bundle that carries a timestamp it cannot prove is
rejected, as in 5.3.2; a timestamp signed by an unsupported TSA is ignored by
5.4.6, not rejected here.

5.4.2 `signedTimestamp` MUST parse as a strict DER `TimeStampResp` (RFC 3161
section 2.4.2): `status.status` MUST be 0 (granted) and `timeStampToken`
MUST be present.

5.4.3 The token is a CMS `ContentInfo` of type `id-signedData`
(`1.2.840.113549.1.7.2`) whose `SignedData` has
`encapContentInfo.eContentType` `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`)
and an `eContent` OCTET STRING holding a strict DER `TSTInfo`; `certificates`
and `crls` are ignored (trust comes only from the root); `signerInfos` MUST
contain exactly one `SignerInfo`.

5.4.4 `TSTInfo`: `version` MUST be 1; `messageImprint.hashAlgorithm` MUST be
SHA-256 or SHA-384 (3.7.4) and `hashedMessage` MUST equal that hash of `sig`
(the signature bytes, 2.1.3; [CS] section 4.2.1); `genTime` MUST be a
GeneralizedTime in
UTC (`Z`), fractional seconds allowed; `policy`, `serialNumber`, `accuracy`,
`ordering`, `nonce`, `tsa` and `extensions` are ignored.

5.4.5 `SignerInfo`: `digestAlgorithm` MUST be SHA-256 or SHA-384 (3.7.4);
`signedAttrs` MUST be present and contain exactly one `contentType`
attribute (`1.2.840.113549.1.9.3`) whose single value is `id-ct-TSTInfo` and
exactly one `messageDigest` attribute (`1.2.840.113549.1.9.4`) whose single
OCTET STRING value equals `digestAlgorithm` applied to the `eContent` bytes
(the TSTInfo DER). The signing-certificate attributes (ESSCertID,
ESSCertIDv2) are not evaluated; 5.4.6 binds the signer instead.

5.4.6 Each supported TSA of the root (4.5.2) is tried in order; the timestamp
verifies when some TSA satisfies 5.4.7 to 5.4.9. The TSA's *signing certificate* is
`certChain[0]` (4.2.3). `SignerInfo.sid` MUST identify it: as
`issuerAndSerialNumber` with `issuer` byte-equal to the certificate's
`issuer` and an equal `serialNumber`, or as `subjectKeyIdentifier` equal to
the certificate's `subjectKeyIdentifier` extension value. Embedded
certificates in the token are never used, so a token that carries a
different leaf verifies only if the root's leaf signed it. A timestamp whose
`sid` identifies, in this sense, the signing certificate of an unsupported
TSA and of no supported one is ignored: 5.4.7 to 5.4.9 are not applied to it
and it yields no observer time (4.5.3).

5.4.7 `SignerInfo.signatureAlgorithm` MUST be an algorithm of 3.7.3 whose hash
equals `digestAlgorithm`, and the signature MUST verify under the signing
certificate's key over the DER encoding of `signedAttrs` with its tag
replaced by `SET OF` (`0x31`) (RFC 5652 section 5.4).

5.4.8 The signing certificate MUST carry `keyUsage` absent or including
`digitalSignature` or `nonRepudiation`, and `extKeyUsage` present, critical,
and containing exactly `id-kp-timeStamping` (`1.3.6.1.5.5.7.3.8`) (RFC 3161
section 2.3). Every other certificate of the chain that carries `extKeyUsage`
MUST include `id-kp-timeStamping` or `anyExtendedKeyUsage` (`2.5.29.37.0`).

5.4.9 `genTime` MUST lie inside the TSA's `validFor` window and inside the
validity period of every certificate of the TSA chain, judged at `genTime`,
not now. `genTime` is then an observer time.

### 5.5 Observer times

5.5.1 The *observer times* are the `genTime` of every timestamp (5.4.9) and the
`integratedTime` of every v1 entry whose SET verified (5.3.10), as instants.

5.5.2 There MUST be at least one observer time (`NO_OBSERVER_TIME`), unless
the signer material is a trusted key (a public-key hint, or a pinned
certificate under 5.2.9) and `requireObserverTime` is `false` (3.5.8). An inclusion proof alone yields no time ([CS] section 4.2;
[REKORPB]).

5.5.3 When the caller supplied `now` (3.6.2), every observer time MUST be
<= `now` (`TIME_IN_FUTURE`).

### 5.6 Certificate validity at the observer times

5.6.1 This step applies to certificate signer material. For key signer
material, let `T` be the observer times, or `{ now }` when 3.5.8 waives them;
every instant of `T` MUST lie inside the trusted key's `validFor` when the key
has one (`KEY_EXPIRED`), and 5.6 is otherwise skipped.

5.6.2 The chain is the leaf followed by the `certChain` of one CA of the root;
bundle-supplied intermediates do not exist in v0.3 (3.2.3) and would not be
used ([CS] section 4.6).

5.6.3 A CA is a *candidate* when the leaf's `issuer` field equals the CA's
`certChain[0].subject` byte-wise and the leaf's signature verifies under
`certChain[0]`'s key with the leaf's `signatureAlgorithm` (3.7.3); an
unsupported CA (4.5.2) is never a candidate. There MUST be at least one
candidate (`CERTIFICATE_INVALID`).

5.6.5 For a candidate and every observer time `t`: `t` MUST lie inside
`[notBefore, notAfter]` of every certificate of the chain, and inside the
CA's `validFor` window ([CS] section 4.3; [TRUSTROOT] `valid_for`).

5.6.6 Verification continues with the first candidate (in root order) that
satisfies 5.6.5; if no candidate does, the result is `CERTIFICATE_EXPIRED`.
The chosen chain is *the chain*; its `certChain[0]` is the *issuing
certificate* (2.1.18).

### 5.7 Signed certificate timestamps

5.7.1 This step applies when `sctThreshold` > 0. For key signer material
with `sctThreshold` > 0 the result is `SCT_MISSING`.

5.7.2 The leaf MUST carry the extension `1.3.6.1.4.1.11129.2.4.2`
(`SCT_MISSING` when absent; 5.2.1 already rejected a repeated OID). Its
`extnValue` is an OCTET STRING whose content is a second DER OCTET STRING
whose content is a TLS `SignedCertificateTimestampList`: a 2-byte big-endian
length, then that many bytes of 2-byte-length-prefixed serialized SCTs, with
no bytes left over at either level and at least one SCT (`SCT_INVALID` for a
malformed list, `SCT_MISSING` for an empty one). (RFC 6962 section 3.3; a
production Fulcio `extnValue` begins `04 7a 00 78`.)

5.7.3 A serialized SCT is `version (1 byte, MUST be 0) || log_id (32 bytes) || timestamp (8 bytes big-endian, milliseconds since the epoch) || extensions (2-byte length || bytes) || hash_algorithm (1 byte) || signature_algorithm (1 byte) || signature (2-byte length || bytes)`
with no bytes left over (`SCT_INVALID`). `hash_algorithm` MUST be 4 (SHA-256)
and `signature_algorithm` 3 (ECDSA) (`SCT_INVALID`).

5.7.4 Two SCTs with the same `log_id` are `SCT_DUPLICATE_LOG`.

5.7.5 An SCT whose `log_id` equals the log id (4.1.8) of no `ctlogs` instance,
or names an unsupported instance (4.5.1), is ignored and counts toward
nothing. An SCT whose `log_id` names a supported instance MUST verify under
5.7.6 and 5.7.7 (`SCT_INVALID`).

5.7.6 The signed input is
`0x00 || 0x00 || timestamp (8 bytes) || 0x00 0x01 || H(issuerSPKI) || len24(tbs) || tbs || len16(extensions) || extensions`
where `0x00 0x00` are `sct_version` v1 and `signature_type`
`certificate_timestamp`, `0x00 0x01` is `entry_type` `precert_entry`,
`issuerSPKI` is the DER `subjectPublicKeyInfo` of the issuing certificate
(5.6.6), `len24` and `len16` are big-endian lengths, and `tbs` is the leaf's
`tbsCertificate` DER re-encoded with the extension `1.3.6.1.4.1.11129.2.4.2`
removed from its `extensions` sequence (and the `[3] extensions` field
omitted if it becomes empty); nothing else in the TBS changes (RFC 6962
section 3.2; certificate-transparency-go `ctutil`). The signature MUST verify
under the ctlog key as ECDSA P-256 over `H(input)` with a DER signature.

5.7.7 The SCT `timestamp`, as the instant `timestamp / 1000` seconds plus
`(timestamp mod 1000)` milliseconds, MUST lie inside the ctlog key's
`validFor` window.

5.7.8 The number of distinct ctlogs (4.4.3) with a verified SCT MUST be >=
`sctThreshold` (`SCT_MISSING`; [CS] section 4.6).

### 5.8 Identity policy

5.8.1 This step applies to certificate signer material (which 5.1.5 bound to a
certificate identity); for key signer material 5.8 is skipped.

5.8.2 The leaf's SAN type (5.2.5) MUST equal the policy's `sanType`
(`IDENTITY_MISMATCH`).

5.8.3 The SAN MUST equal the policy's exact `san` value, or match the
policy's `san` pattern in full (3.5.3) (`IDENTITY_MISMATCH`).

5.8.4 The leaf's OIDC issuer (5.2.7) MUST be defined and equal the policy's
`issuer` (`IDENTITY_MISMATCH`; [CS] section 4.3, [FULCIO] section 2.2).

5.8.5 For every (OID, value) pair of the policy's `extensions`, the leaf MUST
carry an extension of that OID whose decoded value (5.2.6) equals `value`
(`IDENTITY_MISMATCH`; [VERIFY] `CertificateIdentity.oids`).

5.8.6 The *signer identity* reported on success is the SAN, its type, the
OIDC issuer, and every Fulcio extension of the leaf with its decoded value.

### 5.9 Signature

5.9.1 The signing key is the leaf's SPKI (certificate signer material) or the
trusted key (5.2.8). Its algorithm is determined by 3.7.2 for a certificate
and by `keyDetails` for a trusted key.

5.9.2 `sig` MUST verify under the signing key over the signed message `M`
with the algorithm of 3.7.1 (`SIGNATURE_INVALID`): ECDSA P-256 over `H(M)`,
or PureEdDSA over `M` ([CS] section 4.5).

5.9.3 When the content is a message signature and only the artifact digest was
supplied (3.4.2), `M` is unavailable: an ECDSA P-256 signature is verified
over the digest `D` directly (its hash is SHA-256, which `D` already is); for
Ed25519 the result is `UNSUPPORTED_ALGORITHM` (no prehash form exists;
[VERIFY] `artifact_digest`).

5.9.5 `PAE(type, body) = "DSSEv1" || 0x20 || LEN(type) || 0x20 || type || 0x20 || LEN(body) || 0x20 || body`
where `"DSSEv1"` is the six ASCII bytes `44 53 53 45 76 31`, `type` is the
UTF-8 encoding of `payloadType`, `body` is the decoded `payload`, and
`LEN(x)` is the ASCII decimal byte length of `x` with no leading zeros.
([DSSE] protocol.md.) A DSSE signature under an Ed25519 key is PureEdDSA over
the PAE.

### 5.10 Artifact binding

5.10.1 For a message signature, `messageDigest.digest` MUST equal `D`
(`DIGEST_MISMATCH`). The signature itself was bound to the artifact in 5.9.

5.10.2 For a DSSE envelope, `payload` MUST parse under 3.1 as an in-toto
statement: a JSON object with exactly the members `_type` (string, required),
`subject` (array, required), `predicateType` (string, required) and
`predicate` (any JSON value, optional; its contents are not inspected beyond
3.1). `_type` MUST equal `https://in-toto.io/Statement/v1` or
`https://in-toto.io/Statement/v0.1` (`INVALID_STATEMENT`).

5.10.3 Each element of `subject` MUST be an object with members from `name`
(string) and `digest` (object, required) whose members map algorithm names to
hex strings (2.1.16); `subject` MUST have at least one element and at most
1024, and each `digest` at most 32 members (`INVALID_STATEMENT`).

5.10.4 The *selected subjects* are, per the policy's subject selector (3.5.7):
`any`: every subject; `first`: `subject[0]`; a name: every subject whose
`name` equals it, of which there MUST be exactly one (`DIGEST_MISMATCH`).

5.10.5 Some selected subject MUST carry a `digest` member named `sha256` whose
value, lowercased, equals the lowercase hex of `D` (`DIGEST_MISMATCH`; [CS]
section 4.5). Other algorithm names are ignored.

5.10.6 `predicateType`, `predicate` and `name` are not evaluated by this
specification; the result carries the statement bytes for the application
(Tinfoil's predicate rules, repository pins and freshness windows live
there).

## 6. Error classes

6.1.1 Every failure of a rule in sections 3 to 5 is assigned exactly one of
the following codes, the one named by the failing rule, with 5.0.1 selecting
the rule. Implementations MUST expose the code programmatically as a typed
value named after it in the language's casing (as EHBP `SPEC.md` 5.5
prescribes) and format the message as `<CODE>: <detail>`. The detail is
diagnostic and never asserted.

6.1.2 The list is append-only: codes are never renamed or removed. The second
column lists the rules that name the code.

| Code | Rules |
| --- | --- |
| `INVALID_BUNDLE` | 3.1 (as the bundle's code), 3.1.11, 3.2.1, 3.2.3 to 3.2.10, 5.1.3 |
| `UNSUPPORTED_BUNDLE_VERSION` | 3.2.2 |
| `INVALID_TRUSTED_ROOT` | 3.1 (as the root's code), 3.1.11, 3.3.1, 4.1.1 to 4.1.8, 4.2.1 to 4.2.4 |
| `INVALID_POLICY` | 3.4.1, 3.5.1 to 3.5.4, 3.5.8, 3.5.9 |
| `UNSUPPORTED_ALGORITHM` | 5.2.1, 5.9.3 |
| `CERTIFICATE_INVALID` | 5.2.1 to 5.2.6, 5.6.3 |
| `CERTIFICATE_EXPIRED` | 5.6.6 |
| `IDENTITY_MISMATCH` | 5.1.5, 5.8.2 to 5.8.5 |
| `KEY_NOT_TRUSTED` | 5.1.5, 5.2.8, 5.2.9 |
| `KEY_EXPIRED` | 5.6.1 |
| `SCT_MISSING` | 5.7.1, 5.7.2, 5.7.8 |
| `SCT_INVALID` | 5.7.2, 5.7.3, 5.7.5 |
| `SCT_DUPLICATE_LOG` | 5.7.4 |
| `LOG_NOT_TRUSTED` | 5.3.3 |
| `TLOG_ENTRY_INVALID` | 3.1 (as a body's code), 5.3.1, 5.3.4, 5.3.5, 5.3.6, 5.3.9 |
| `CHECKPOINT_INVALID` | 5.3.7 |
| `INCLUSION_PROOF_INVALID` | 5.3.8 |
| `SET_INVALID` | 5.3.10 |
| `TLOG_INSUFFICIENT` | 5.3.12 |
| `TIMESTAMP_INVALID` | 5.4.1 (covering 5.4.2 to 5.4.9) |
| `NO_OBSERVER_TIME` | 5.5.2 |
| `TIME_IN_FUTURE` | 5.5.3 |
| `PAYLOAD_TYPE_UNSUPPORTED` | 5.1.2 |
| `SIGNATURE_INVALID` | 5.9.2 |
| `INVALID_STATEMENT` | 3.1 (as a statement's code), 5.10.2, 5.10.3 |
| `DIGEST_MISMATCH` | 5.10.1, 5.10.4, 5.10.5 |

6.1.3 Codes are distinct strings; a Dafny lemma (`Spec_6_1_3_CodesAreDistinct`)
pins the list as EHBP's `Spec_5_5_CodesAreDistinct` does.

## 7. Security considerations and limitations

7.1.1 What a successful verification proves: the signature bytes verify under
a key that (a) a CA of the pinned root certified for the stated identity, with
at least `sctThreshold` CT logs attesting the certificate's issuance, or (b)
the caller pinned directly; the signature was observed by at least one party
the root trusts (a TSA or a Rekor v1 log signing an integration time) at an
observer time inside every validity window that applies, or, under 3.5.8 for
a pinned key, the key was valid at the caller's `now`; at least
`tlogThreshold` distinct logs include a record of exactly this signature,
signer and message digest under a checkpoint the log signed; and the message
is the artifact or an in-toto statement naming the artifact's SHA-256.

7.1.2 Fail-closed costs. Because every entry and every timestamp MUST verify
(5.3.2, 5.4.1), a bundle that carries an entry from a log, or a timestamp from
a TSA, that the root does not list is rejected even when the listed ones would
meet the thresholds; a signer that dual-logs (rekor-tiles signing configs with
`EXACT`/`count: 2`) or uses several TSAs therefore needs every one of them in
the root. A log or TSA the root lists but this specification cannot verify
(an unsupported entry, 4.5) is the one exception: material naming it is
ignored rather than rejected, since the root's author trusted it and only the
verifier's capability is missing, and the thresholds still have to be met by
supported material (4.5.3). Together with the strictness of 3.1, 3.2.2, 3.2.9 and 5.3.7, the
set of bundles this specification accepts is a strict subset of the set
sigstore-go accepts.

7.2.1 Not verified: trust-root freshness. The caller pins the root; a root
whose keys were rotated or revoked upstream verifies as the pinned root says.
TUF (the mechanism Sigstore uses to distribute `trusted_root.json`) is outside
this specification and the application that supplies the root is responsible
for refreshing it.

7.2.2 Not verified: log consistency. An inclusion proof against a signed
checkpoint proves inclusion in some tree the log signed; it does not prove the
log presents one tree to everyone. Witness cosignatures on checkpoints (C2SP
tlog-cosignature) are ignored (5.3.7). Online lookups are never made ([CS]
section 4.6; [TILES]: "Clients should NOT be querying the log").

7.2.3 Not verified: revocation. Fulcio certificates are minutes-lived and the
observer time is what binds them; CRLs and OCSP are not consulted. A TSA or
CA key compromise after an observer time cannot be detected by this
specification; the root's `validFor` windows are the only revocation-like
input.

7.2.4 Not verified: the predicate, the subject name, the artifact's provenance
claims, freshness relative to now (beyond 3.6.2), and anything the Fulcio
extensions say beyond the exact matches the policy requests. These are the
application's.

## 8. Conformance

8.1.1 As `docs/core.md` section 3 does for EHBP, every numbered rule that the
Dafny core decides is pinned by a lemma `Sig_<section>_<slug>` of
`sigstore/dafny/spec_rules.dfy` (to be written), and every rule about native
glue (DER parsing, the crypto primitives of NOTES section 5) by a fixture of
`sigstore/fixtures/`. A test checks that each rule number names an existing
lemma or fixture. The mapping of the sigstore-conformance suite and of
Tinfoil's fixtures onto these rules, and the fixture program, are NOTES
sections 6 to 8.

## 9. References

- [CS] Sigstore Client Specification, `sigstore/architecture-docs`, `client-spec.md` (sections 4.1 to 4.6, 5).
- [FULCIO] Fulcio Specification, `sigstore/architecture-docs`, `fulcio-spec.md` (sections 2.2, 4, 7.3).
- [OID] Fulcio OID information, `sigstore/fulcio`, `docs/oid-info.md`.
- [BUNDLE] `sigstore/protobuf-specs`, `protos/sigstore_bundle.proto` (Bundle, VerificationMaterial, TimestampVerificationData).
- [COMMON] `sigstore/protobuf-specs`, `protos/sigstore_common.proto` (HashAlgorithm, PublicKeyDetails, MessageSignature, TimeRange, SubjectAlternativeName).
- [REKORPB] `sigstore/protobuf-specs`, `protos/sigstore_rekor.proto` (TransparencyLogEntry, InclusionProof, Checkpoint).
- [TRUSTROOT] `sigstore/protobuf-specs`, `protos/sigstore_trustroot.proto` (TrustedRoot, TransparencyLogInstance, CertificateAuthority).
- [VERIFY] `sigstore/protobuf-specs`, `protos/sigstore_verification.proto` (ArtifactVerificationOptions, CertificateIdentity).
- [REKOR] `sigstore/rekor`: `pkg/types/{hashedrekord,dsse}/v0.0.1/*_schema.json`, `pkg/verify/verify.go`, `pkg/api/entries.go`, `pkg/util/{checkpoint,signed_note}.go`.
- [TILES] `sigstore/rekor-tiles`: `CLIENTS.md`, `api/proto/rekor/v2/{entry,hashedrekord,verifier}.proto`, `pkg/note/note.go`, `pkg/verify/verify.go`, `pkg/types/hashedrekord/hashedrekord.go`; and `sigstore/architecture-docs`, `rekor-v2-spec.md` (sections 4.1, 4.2, 6.1.4).
- [C2SP] `C2SP/C2SP`: `signed-note.md`, `tlog-checkpoint.md`, `tlog-cosignature.md`.
- [MERKLE] `transparency-dev/merkle`: `proof/verify.go`, `rfc6962/rfc6962.go`; RFC 6962 sections 2.1, 3.2, 3.3, 4.5.
- [DSSE] `secure-systems-lab/dsse`: `protocol.md`, `envelope.proto`; `in-toto/attestation`, `spec/v1/statement.md`.
- RFC 3161 (Time-Stamp Protocol), RFC 5652 (CMS), RFC 5280 (X.509), RFC 7468 (PEM), RFC 8032 (EdDSA), RFC 8785 (JCS), RFC 4648 (base64), RFC 3339.
- [GO] `sigstore/sigstore-go` v1.2.2, `pkg/verify/{signed_entity,tlog,tsa,certificate,certificate_identity,sct,signature,statement}.go`, `pkg/bundle/bundle.go`, `pkg/tlog/entry.go`, `pkg/fulcio/certificate/extensions.go`; `sigstore/timestamp-authority`, `pkg/verification/verify.go`; `digitorus/timestamp`.
- [CONF] `sigstore/sigstore-conformance`: `docs/cli_protocol.md`, `test/test_bundle.py`, `test/assets/bundle-verify/*`.

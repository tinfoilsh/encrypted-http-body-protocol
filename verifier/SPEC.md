# Tinfoil v3 Attestation Verification

Status: draft 0.2, 2026-12-02. Companion to `SPEC.md` (EHBP) and
`sigstore/SPEC.md` (Sigstore bundle verification) in the style of those
documents: numbered sections, MUST rules, one error code per numbered rule,
every rule later pinned by a Dafny lemma or a fixture (`docs/core.md` section
3). Every normative sentence carries a stable number `S.T.N` or `S.T.N.M`; a
lemma or fixture cites the number, so numbers are never reused once published.

## 1. Introduction and scope

1.1.1 This document specifies how a verifier decides whether a Tinfoil v3
attestation document proves that a specific, endorsed workload is running on
specific, endorsed confidential-computing hardware (AMD SEV-SNP or Intel TDX)
and that the document's channel keys belong to that workload. Verification is
offline: every piece of collateral travels inside the document, and the only
other inputs are the trust material of section 4, the caller's nonce, the
caller's policy and the verification time. Rule numbers are stable: a number
absent from this document was deleted in revision and is never reused.

1.1.2 Verification only. Fetching the document, generating the nonce,
caching a result, enforcing the freshness deadline on later requests, binding
a TLS connection or an EHBP session to the returned keys, the report JSON
form, the mobile bridges and inference receipts are out of scope.

1.1.3 In scope are both collateral profiles of the v3 document: the *release
profile* (collateral format `attestation-collaterals/v2`, absent or explicit:
a GitHub release of a workload repository plus the platform endorsements and
two freshness witnesses) and the *config profile* (collateral format
`attestation-collaterals/v3`: a registry-approved config pinning a runtime
release, plus the platform endorsements, two artifact-freshness approvals and
the container build attestations the config requires). The config profile
(5.2.20 to 5.2.35) is a *provisional annex*: it has no fixtures, its config
syntax question is open (NOTES section 4, question 4), and its rules may
change without the stability promise of 1.1.1 until both are settled.

1.1.4 Out of scope, by choice: device evidence appraisal (NVIDIA GPU
evidence is parsed for shape and carried, never verified, 7.2.5); v2 and
earlier documents; TDX quote version 5; VLEK-signed SEV-SNP reports; ID-block
launches; caller-embedded reference values and caller callbacks that replace
an endorsement (7.2.6); the key-set override of the Tinfoil signing keys
(3.6.6 names the inputs a port MAY expose for it).

1.1.5 Sigstore bundles inside the document are verified by `sigstore/SPEC.md`
(the *Sigstore core*). This document says exactly what it hands the Sigstore
core for each bundle kind (5.2.1 to 5.2.3) and what it checks on top; it never
re-specifies bundle rules. A failure of the Sigstore core is reported under
one code of this document with the Sigstore code nested (6.1.3).

1.1.6 The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in
BCP 14. Every MUST that can fail names the error code of section 6 in
parentheses.

1.1.7 Where the two reference verifiers (tinfoil-go `verify/`, tinfoil-js
`packages/verifier`) differ or leave options, this document makes a choice
marked "Choice:" in the rule; `verifier/NOTES.md` section 2 records what each
reference does and why the choice was made, and section 3 the divergences.
This document states decisions only and attributes nothing to an
implementation.

1.1.8 Byte layouts, offsets and OIDs in sections 5.3 and 5.4 are normative
and are cited to the vendor documents of section 9.

## 2. Terminology

2.1.1 *Document*: the v3 attestation document, a JSON object of format
`https://tinfoil.sh/predicate/attestation/v3` (3.2).

2.1.2 *Endorsed section*: `crypto_material` or `device_evidence`, each a
base64 string whose decoded bytes are hashed into the quote's REPORT_DATA
(5.1.5). Those decoded bytes are the *section bytes*; they are hashed exactly
as decoded and never re-serialized.

2.1.3 *Quote*: the CPU evidence of the document, decoded from
`cpu_evidence.report_base64`: a 1184-byte SEV-SNP attestation report (5.3) or
a version 4 TDX quote (5.4). *Report* is used for the SEV-SNP form.

2.1.4 *Collateral entry*: an element of the document's `collateral` array
(3.4). An *endorsement entry* (role `endorsement`) carries vendor material
that authenticates the quote; a *reference-values entry* (role
`reference-values`) carries Tinfoil-signed material the quote is appraised
against. Collateral is untrusted transport: a decoded entry proves nothing
until its own signature chain is verified.

2.1.5 *Profile*: the release profile or the config profile (1.1.3), selected
by `collateral_format` (3.2.9).

2.1.6 *Pin*: the caller's statement of the workload it trusts: a GitHub
repository reference `owner/name[@tag][@sha256:digest]` (release profile) or a
config registry project `org/project[@revision][@sha256:digest]` (config
profile) (3.6.1).

2.1.7 *Platform identity*: the 64-byte CHIP_ID of an SEV-SNP report or the
16-byte PPID of a TDX PCK certificate, as lowercase hex; the key of the
machines map (5.5.2).

2.1.8 *Platform endorsements artifact*: the signed JSON of predicate type
`https://tinfoil.sh/predicate/platform-endorsements/v1` (release profile) or
`.../v2` (config profile): named policies, the machines map and, in v1, named
TDX platform measurements (5.2.14).

2.1.9 *Code measurement*: the registers the workload release fixes: for
SEV-SNP the launch MEASUREMENT; for TDX RTMR1 and RTMR2 (release profile) or
MRTD, RTMR0, RTMR1, RTMR2 and RTMR3 (config profile) (5.5.5).

2.1.10 *Register*: a 48-byte measurement value; its text form is lowercase
hex of 96 characters.

2.1.11 *Expected measurement*: a register set with every register fixed, the
quote must equal register for register (5.5.9).

2.1.12 *Observer time* and *statement*: as `sigstore/SPEC.md` 2.1.7 and
5.10.2. *Approval*: a key-signed or certificate-signed Sigstore bundle over a
statement whose predicate carries an RFC 3161 timestamp of the statement's
canonical core (5.2.20).

2.1.13 *Witness*: the freshness-witness bundle of the release profile, a
certificate-signed bundle whose log time dates a release (5.2.17).

2.1.14 *Verification time* `now`: the instant every window of 4.6 is judged
at (3.7.1).

2.1.15 *Instant*, *strict DER*, *canonical base64*, *hex*: as
`sigstore/SPEC.md` 2.1.13 to 2.1.16, except that where this document says
*lowercase hex* only `0-9a-f` is accepted, uppercase being invalid.

2.1.16 `H(x)` is SHA-256 of `x`; `H384(x)` is SHA-384. `||` is
concatenation. `LE16`, `LE32`, `LE64` are little-endian unsigned integers of
that width; `u8` a byte. `zeros(n)` is `n` zero bytes.

2.1.17 *Product line*: `Genoa` or `Turin`, the AMD processor family a report
comes from (5.3.7). *TCB layout*: the bit layout of a TCB_VERSION, 0 for
Genoa and 1 for Turin (5.3.17).

2.1.18 *Trusted root*: the Sigstore trusted root of 4.1. *AMD roots*: the
ASK and ARK of a product line (4.2). *Intel root*: the Intel SGX Root CA
(4.3). *Signing key*: the Tinfoil ECDSA P-256 key of 4.4.

2.1.19 *Window*: a closed interval of instants; an instant equal to either
endpoint is inside it.

2.1.20 *Layer*: one of `envelope`, `provenance`, `quote`, `policy`, the stage
at which a document is rejected (5.0.3). Every error code of section 6
belongs to exactly one layer.

2.1.21 *Channel keys*: the TLS key fingerprint and the HPKE public key of
5.6; they exist only in a successful result (5.8.1).

2.1.22 *VCEK TCB*: the TCB_VERSION composed from the VCEK's extension levels
(5.3.12); *VCEK HWID*: the VCEK's hardware id extension bytes.

## 3. Inputs

### 3.1 JSON documents

3.1.1 The document, each endorsed section, each collateral entry's `data`,
every statement payload this document reads, the platform endorsements
artifact, the runtime manifest, the config (5.2.27) and each Intel PCS JSON
body are parsed with the strict JSON reader of `sigstore/SPEC.md` 3.1.1,
3.1.2 (duplicate member names invalid), 3.1.5 (`null` invalid where a member
is listed), 3.1.10 (UTF-8) and 3.1.12 (depth and string bounds). A document
that does not satisfy 3.1 fails the rule that parses it, with that rule's
code.

3.1.2 Unknown members. In the document (3.2), its endorsed sections (3.3), a
collateral entry and its `data` (3.4), every statement payload of 5.2, the
platform endorsements artifact (5.2.14) and the SEV-SNP and TDX policy blocks
a member this document does not list is invalid, case-sensitively. Choice: in
a runtime manifest (5.2.30) and an Intel PCS body (5.4.14, 5.4.15) unlisted
members are ignored, because both are produced by parties that add members
over time and both are authenticated by a signature over their exact bytes.

3.1.3 Base64 members are canonical base64 (2.1.15). Hex members are
lowercase hex of the stated byte length unless the rule says *hex of either
case*; a variable-length hex member is non-empty and of even length.

3.1.4 Unless a rule says otherwise, a string member listed as required MUST
be present and non-empty, and a member typed as an object MUST be a JSON
object, with the code of the rule listing the member.

3.1.6 Where a rule says a string "equals" another the comparison is
byte-wise on the UTF-8 encoding, case-sensitive unless the rule says
otherwise. Hex is compared as bytes after decoding.

### 3.2 The document

3.2.1 The document is a JSON object with exactly the members `format`
(string), `challenge` (object), `cpu_evidence` (object), `crypto_material`
(string), `device_evidence` (string) and, optionally, `collateral` (array)
and `collateral_format` (string). Any other member, a missing required
member, or a document that fails 3.1 is `ENVELOPE_INVALID`.

3.2.2 `format` MUST equal `https://tinfoil.sh/predicate/attestation/v3`
(`ENVELOPE_UNSUPPORTED_FORMAT`).

3.2.3 `challenge`.

3.2.3.1 `challenge` is `{ "nonce": hex(32), "report_data": hex(64), "report_data_algorithm": string }`,
all required (`ENVELOPE_INVALID`).

3.2.3.2 `report_data_algorithm` MUST equal `https://tinfoil.sh/report-data/v1`
(`ENVELOPE_UNSUPPORTED_FORMAT`).

3.2.4 `cpu_evidence` is `{ "format": string, "report_base64": base64, "endorsed": { "crypto_material_hash": hex(32), "device_evidence_hash": hex(32) } }`,
all required and non-empty (`ENVELOPE_INVALID`).

3.2.5 `cpu_evidence.format` MUST be `https://tinfoil.sh/format/sev-snp-report/v1`
or `https://tinfoil.sh/format/tdx-quote/v1` (`ENVELOPE_UNSUPPORTED_FORMAT`).
Choice: checked at the envelope step, before any collateral is read. The
decoded `report_base64` bytes are the quote (2.1.3); their length and layout
are decided in 5.3 or 5.4.

3.2.6 `crypto_material` and `device_evidence` are required, non-empty,
canonical base64 (`ENVELOPE_INVALID`); their decoded bytes are the section
bytes (2.1.2), parsed in 3.3.

3.2.7 `collateral`, when present, is an array, possibly empty, of entry
objects (3.4) (`ENVELOPE_INVALID`); absent reads as empty.

3.2.8 `collateral_format`, when present and non-empty, MUST equal
`https://tinfoil.sh/predicate/attestation-collaterals/v2` or
`https://tinfoil.sh/predicate/attestation-collaterals/v3`
(`ENVELOPE_UNSUPPORTED_FORMAT`).

3.2.9 The *profile* is the config profile when `collateral_format` equals the
`/v3` value and the release profile otherwise (absent, empty, or the `/v2`
value).

3.2.10 A document with no bytes after its top-level value and valid UTF-8
throughout is the only accepted input encoding (`ENVELOPE_INVALID`).

### 3.3 The endorsed sections

3.3.1 The `crypto_material` section bytes parse as
`{ "format": string, "items": [ { "id": string, "format": string, "data": string }, ... ] }`
with exactly those members at each level, `format` and `items` required
(`items` MAY be empty; an absent or `null` `items` is invalid)
(`ENVELOPE_INVALID`).

3.3.2 The section `format` MUST equal `https://tinfoil.sh/crypto-material/v1`
(`ENVELOPE_UNSUPPORTED_FORMAT`).

3.3.3 Every item has non-empty `id` and `format`; two items with the same
`id` are invalid (`ENVELOPE_INVALID`).

3.3.4 An item of format `https://tinfoil.sh/key/spki-fp-sha256/v1` or
`https://tinfoil.sh/key/x25519-hpke/v1` has `data` of lowercase hex of exactly
32 bytes; an item of any other format has `data` of non-empty, even-length
lowercase hex (`ENVELOPE_INVALID`). Unknown item formats are retained and
never interpreted. Which items MUST be present is decided in 5.6, after the
quote is verified.

3.3.7 The `device_evidence` section.

3.3.7.1 The section bytes parse as
`{ "format": string, "items": [ { "id": string, "kind"?: any, "vendor"?: any, "format"?: any, "evidence"?: any }, ... ] }`
with no other members, `format` and `items` required (`items` MAY be
empty), every item with non-empty `id`, no two items with the same `id`;
the optional members are not inspected beyond 3.1 (`ENVELOPE_INVALID`).

3.3.7.2 The section `format` MUST equal `https://tinfoil.sh/device-evidence/v1`
(`ENVELOPE_UNSUPPORTED_FORMAT`).

3.3.8 The *crypto material hash* is `H(crypto_material section bytes)` and
the *device evidence hash* is `H(device_evidence section bytes)`, computed
over the decoded bytes of 3.2.6 exactly.

### 3.4 Collateral entries

3.4.1 An entry is a JSON object with exactly the members `id` (string,
required, non-empty), `role` (string, required), `format` (string, required,
non-empty), `subjects` (array of strings, optional) and `data` (object,
required) (`COLLATERAL_INVALID`). Two entries with the same `id` are
`COLLATERAL_INVALID`.

3.4.2 `role` MUST be `endorsement` or `reference-values`
(`COLLATERAL_INVALID`). An endorsement entry *serves the CPU* when `subjects`
contains the string `cpu`.

3.4.3 Every entry's `data` is parsed under 3.1 whether or not its format is
known (`COLLATERAL_INVALID`). An entry whose (role, format) pair has no row in
3.4.4 is shape-checked and otherwise ignored; it is never an error and never
read again.

3.4.4 Entries of a known (role, format) are decoded at the envelope step as
follows: every listed member is optional here, a present member MUST have the
listed type (a base64 member canonical base64, possibly empty), and no other
member is allowed (`COLLATERAL_INVALID`). Whether a member is present,
non-empty and well-formed is decided by the step of section 5 that reads it,
with that step's code.

| Role | Format | `data` |
| --- | --- | --- |
| `endorsement` | `https://tinfoil.sh/collateral/amd-vcek/v1` | `{ "vcek_der_base64": base64, "cert_chain_pem": string }` |
| `endorsement` | `https://tinfoil.sh/collateral/amd-crl/v1` | `{ "crl_der_base64": base64 }` |
| `endorsement` | `https://tinfoil.sh/collateral/intel-pcs/v1` | `{ "responses": [ { "url": string, "headers": object of string arrays, "body_base64": base64 }, ... ] }` |
| `reference-values` | `https://tinfoil.sh/collateral/sigstore-code/v1` | `{ "repo": string, "tag": string, "digest": string, "sigstore_bundle": object }` |
| `reference-values` | `https://tinfoil.sh/collateral/sigstore-platform/v1` | same as `sigstore-code` |
| `reference-values` | `https://tinfoil.sh/collateral/sigstore-freshness/v1` | `{ "sigstore_bundle": object }` |
| `reference-values` | `https://tinfoil.sh/collateral/artifact-freshness/v1` | `{ "sigstore_bundle": object }` |
| `reference-values` | `https://tinfoil.sh/collateral/config-endorsement/v1` | `{ "endorsement_ref": string, "config_base64": base64, "sigstore_bundle": object }` |
| `reference-values` | `https://tinfoil.sh/collateral/config-endorsement/v2` | `{ "endorsement_ref": string, "config_base64": base64, "sigstore_bundle": object, "issuer_certificate_der": base64 }` |
| `reference-values` | `https://tinfoil.sh/collateral/config/v1` | `{ "config_base64": base64 }` |
| `reference-values` | `https://tinfoil.sh/collateral/igvm-runtime/v1` | `{ "repo": string, "tag": string, "digest": string, "manifest_base64": base64, "sigstore_bundle": object }` |
| `reference-values` | `https://tinfoil.sh/collateral/container-provenance/v1` | `{ "digest": string, "sigstore_bundle": object }` |

A `sigstore_bundle` member is passed to the Sigstore core as its serialized
bytes (5.2.1) and not inspected here. `repo` and `tag` of a `sigstore-*` or
runtime entry are hints, read only where a rule says so.

3.4.5 Reserved ids. An entry with `id` `tinfoil-config`, or of any
`config-endorsement/*` or `config/v1` format, MUST have exactly that id, one
of those formats and role `reference-values` (`COLLATERAL_CONFLICT`). An entry
with `id` `runtime` or of format `igvm-runtime/v1` MUST have both and role
`reference-values` (`COLLATERAL_CONFLICT`). An entry of format
`artifact-freshness/v1`, or with `id` `runtime-freshness`, MUST have that
format, role `reference-values` and `id` `platform-freshness` or
`runtime-freshness` (`COLLATERAL_CONFLICT`). An entry with `id` `platform`
MUST have format `sigstore-platform/v1` and role `reference-values`
(`COLLATERAL_CONFLICT`).

3.4.6 Profile rules. Under the config profile a `sigstore-code/v1` entry is
`COLLATERAL_CONFLICT`; under the release profile a `tinfoil-config` or
`runtime` entry is `COLLATERAL_CONFLICT`. A freshness entry MUST be of format
`artifact-freshness/v1` under the config profile and `sigstore-freshness/v1`
under the release profile (`COLLATERAL_CONFLICT`).

3.4.7 Selection. For each purpose the verifier reads *the first* entry in
array order that serves it: the AMD VCEK, AMD CRL and Intel PCS entries that
serve the CPU (3.4.2; an endorsement entry that does not serve the CPU is
decoded and ignored); the first `sigstore-code/v1`; the first
`sigstore-platform/v1` (release profile) or the entry with `id` `platform`
(config profile, 5.2.33); the first `container-provenance/v1` per `digest`;
freshness entries by `id`. The config and runtime entries are unique by 3.4.5.

3.4.9 A missing entry that a step of section 5 requires is reported by that
step with its layer's missing-collateral code (6.1.4): the provenance layer
for a reference-values entry, the quote layer for an endorsement entry.

### 3.5 The nonce

3.5.1 The caller supplies the 32-byte nonce it sent with its request. A nonce
of any other length is a caller error (`INVALID_INPUT`, a usage error, not a
verification result). The document's `challenge.nonce` is an echo and is
never the source of truth (5.1.3).

### 3.6 Policy inputs

3.6.1 The *pin* (2.1.6) is exactly one of: a *repository reference* matching
`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:@([^@\s~^:?*\[\\]+))??(?:@sha256:([0-9a-f]{64}))?$`
(groups: repo, tag, digest; the tag group is lazy so `@sha256:` alone is a
digest), or a *project reference* of the same syntax whose repo part is a
config identity `org/project` with each component a lowercase slug
`^[a-z0-9]+(?:-[a-z0-9]+)*$` of at most 63 characters and whose tag part,
when present, is a revision `^[A-Za-z0-9][A-Za-z0-9._-]*$` of at most 128
characters. A pin that matches neither is `INVALID_INPUT`. Choice: the pin
carries a *kind* (`repo` or `project`).

3.6.2 The pin kind MUST agree with the profile: a `repo` pin with the config
profile, or a `project` pin with the release profile, is
`PROVENANCE_PIN_MISMATCH`.

3.6.3 *Pinned registers* (optional): an expected measurement for one
platform with any subset of registers set: `{ launch? }` for SEV-SNP or
`{ mrtd?, rtmr0?, rtmr1?, rtmr2?, rtmr3? }` for TDX, each a register (2.1.10).
Malformed pins are `INVALID_INPUT`.

3.6.4 *Freshness maximum age* `maxAge`: a non-negative duration; 0 or absent
selects 7 days (604800 s). *Future skew* is fixed at 5 minutes (300 s)
(5.7.1).

3.6.5 *Registry ids* (config profile, optional): a non-empty list of distinct
registry ids, each `https://registry.tinfoil.sh/scopes/public` or
`https://registry.tinfoil.sh/scopes/` followed by 32 lowercase hex
characters (`INVALID_INPUT` otherwise). Absent means
`[ "https://registry.tinfoil.sh/scopes/public" ]`.

3.6.6 *Trusted keys*. The *config keys*, *freshness keys* and *registry
roots* are each a non-empty set of ECDSA P-256 SPKIs; by default each is
`{ the signing key of 4.4 }`. A port MAY let the caller replace a set
(`INVALID_INPUT` for an empty set or a key that is not P-256); when the
config keys are replaced, the registry roots are empty and 5.2.24 applies.

3.6.7 Every policy input is validated before the document is read (5.0.1);
a policy failure is a usage error and no layer is reported.

### 3.7 Time

3.7.1 The caller supplies the verification time `now`, an instant. The
verifier reads no clock. A port's convenience entry point MAY sample the
system clock once and pass it as `now`.

3.7.2 `now` is the instant every certificate validity period, CRL window,
collateral window and freshness window of 4.6 is judged at. The Sigstore core
is called without a `now` bound for certificate-signed bundles and with the
bound `now + 300 s` for approvals (5.2.2, 5.2.3).

### 3.8 Algorithms

3.8.1 Digests: SHA-256 and SHA-384. Signatures: ECDSA P-256 over SHA-256
(TDX chain, PCS statements, QE report, quote body, Tinfoil approvals, registry
certificates), ECDSA P-384 over SHA-384 (SEV-SNP report under the VCEK),
RSASSA-PSS with SHA-384, MGF1-SHA-384, salt length 48, trailer field 1 (VCEK,
ASK, ARK and AMD CRL signatures). No other algorithm is accepted anywhere in
sections 5.3 and 5.4; a certificate or CRL naming another algorithm fails the
rule that reads it.

3.8.2 X.509 `AlgorithmIdentifier`s accepted: `ecdsa-with-SHA256`
(`1.2.840.10045.4.3.2`, no parameters), `ecdsa-with-SHA384`
(`1.2.840.10045.4.3.3`, no parameters), `id-RSASSA-PSS`
(`1.2.840.113549.1.1.10`) with parameters exactly `hashAlgorithm` SHA-384
(`2.16.840.1.101.3.4.2.2`), `maskGenAlgorithm` MGF1 (`1.2.840.113549.1.1.8`)
with SHA-384, `saltLength` 48 and `trailerField` 1 or absent. Public keys
accepted: `id-ecPublicKey` with `secp256r1` (`1.2.840.10045.3.1.7`) or
`secp384r1` (`1.3.132.0.34`), uncompressed points; `rsaEncryption`
(`1.2.840.113549.1.1.1`, parameters NULL or absent) and `id-RSASSA-PSS`
without parameters. An EC `AlgorithmIdentifier` whose curve does not match
the signature algorithm's hash width does not verify.

3.8.3 An ECDSA signature in DER form is a `SEQUENCE` of two positive
INTEGERs each below the curve order; in raw form it is `r || s` with each
component zero-padded to the coordinate width (32 or 48 bytes). Where this
document says a signature "verifies" the form is stated by the rule.

3.8.4 X.509 certificates of sections 4 and 5.3 to 5.4 are parsed by this
document's own X.509 subset, not by the Sigstore core's certificate parser
(`sigstore/SPEC.md` 5.2.1, whose positive-serial rule an AMD VCEK does not
meet); the two share the strict DER walker. The subset: strict DER version 3;
`serialNumber` any INTEGER of at most 20 content bytes, zero accepted;
`signatureAlgorithm` equal to `tbsCertificate.signature`; validity in UTCTime
or GeneralizedTime as RFC 5280 section 4.1.2.5 restricts them; `subject` and
`issuer` as DER byte strings plus their attribute values where a rule reads
one; no duplicate extension OIDs; no `critical` encoded as FALSE; extension
values decoded only where a rule names the extension. *Chain verification*
of a list `c[0] .. c[n]` against a trust anchor at instant `t` means: `c[n]`
byte-equals the anchor; every `c[i]` is valid at `t`
(`notBefore <= t <= notAfter`); every `c[i]` carries no critical extension
outside { `basicConstraints`, `keyUsage`, `extKeyUsage`, `subjectAltName` };
for `i >= 1`, `c[i]` has `basicConstraints` with `cA` TRUE and, when
`keyUsage` is present, the `keyCertSign` bit, and its `pathLenConstraint`,
when present, is at least `i - 1`; for `i < n`, `c[i].issuer` byte-equals
`c[i+1].subject` and `c[i].signature` verifies under `c[i+1]`'s key with
`c[i].signatureAlgorithm` (3.8.2) over `c[i].tbsCertificate`. The anchor's
own signature is not verified.

3.8.5 A CRL is a strict DER `CertificateList` of version 2 (INTEGER 1) or
version 1 (absent), with `signatureAlgorithm` equal to `tbsCertList.signature`,
`nextUpdate` present, `thisUpdate <= nextUpdate`, and no CRL or entry
extension that is critical or has OID `2.5.29.27` (delta CRL indicator),
`2.5.29.28` (issuing distribution point) or `2.5.29.29` (certificate issuer).
*CRL verification* against an issuer certificate at instant `t` means: the
CRL `issuer` byte-equals the certificate's `subject`; the certificate has
`basicConstraints` `cA` TRUE and, when `keyUsage` is present, the `cRLSign`
bit; the signature verifies under the certificate's key over
`tbsCertList`; and `thisUpdate <= t <= nextUpdate`. A serial is *revoked* by
a CRL when it equals the `userCertificate` of some entry.

3.8.6 PEM: a `CERTIFICATE` block is `-----BEGIN CERTIFICATE-----`, base64
lines, `-----END CERTIFICATE-----`; the base64 body is read leniently (any
line breaks) and the decoded DER is what is used. Where a rule says "exactly
`k` blocks" any text outside the blocks other than whitespace, any block of
another label, a non-base64 line inside a block (an RFC 7468 header), an
empty block or an unterminated block is a violation of that rule.

## 4. Trusted material and windows

### 4.1 The Sigstore trusted root

4.1.1 The verifier embeds the Sigstore public-good `trusted_root.json`
(`sigstore/SPEC.md` section 4). It is parsed by the Sigstore core before any
document; a root that fails there is `INVALID_TRUSTED_ROOT` of the Sigstore
core, a usage error here.

4.1.2 Conformance builds MAY replace the root with a supplied one
(`sigstore_trusted_root_json_b64`); a production build MUST NOT expose that
input (7.1.3).

4.1.3 The root MUST list at least one tlog instance (the approval bundles
require Rekor inclusion, 5.2.21); a root without one is `INVALID_INPUT`.

### 4.2 AMD root certificates

4.2.1 The verifier embeds, per product line, the AMD KDS `cert_chain`
(`https://kdsintf.amd.com/vcek/v1/<product>/cert_chain`): exactly two PEM
`CERTIFICATE` blocks, the ASK (subject CN `SEV-<product>`) then the ARK
(subject CN `ARK-<product>`), both with the subject and issuer attribute set
{ `C=US`, `ST=CA`, `L=Santa Clara`, `O=Advanced Micro Devices`,
`OU=Engineering` } and RSASSA-PSS SHA-384 signatures (3.8.2).

4.2.2 The embedded chains are those of `Genoa` (ASK serial `020002`, ARK
serial `020000`, ARK SHA-256 fingerprint
`4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1`) and
`Turin` (ASK serial `030001`, ARK serial `030000`, ARK fingerprint
`1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a`). Choice:
the ARK is the trust anchor and the pinned ASK the issuing certificate; the
document's own `cert_chain_pem` is never used for verification (5.3.9).

4.2.3 Conformance builds MAY replace a product line's chain with a supplied
one (`ask_pem`, `amd_root_ca_pem`); a production build MUST NOT expose that
input (7.1.3).

### 4.3 The Intel SGX root

4.3.1 The verifier embeds the Intel SGX Provisioning Certification Root CA
(`https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem`):
subject `CN=Intel SGX Root CA, O=Intel Corporation, L=Santa Clara, ST=CA, C=US`,
self-signed `ecdsa-with-SHA256` under a P-256 key, serial
`22650cd65a9d3489f383b49552bf501b392706ac`, SHA-256 fingerprint
`44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`,
`basicConstraints` `cA` TRUE `pathLenConstraint` 1, CRL distribution point
`https://certificates.trustedservices.intel.com/IntelSGXRootCA.der`.

4.3.2 Conformance builds MAY replace it (`intel_sgx_root_pem`); a production
build MUST NOT expose that input (7.1.3).

### 4.4 Tinfoil signing keys

4.4.1 The *signing key* is the ECDSA P-256 public key whose PEM is

    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcadRPBdmNf1LPWYcY9AZ2Crrqxsy
    nqzLE7k3kahjPxIM42bgZbze0GnT/EmGqe1w6So5AhmXci8By8Azt8gAhw==
    -----END PUBLIC KEY-----

Its *hint* is `base64(H(spki DER))` (`sigstore/SPEC.md` 3.5.4 default).

4.4.2 By default the key is the only config key, the only freshness key and
the only registry root (3.6.6). It never expires (the Sigstore key set is
given without `validFor`).

### 4.5 Endorsement identities

4.5.1 Every certificate-signed bundle of 5.2 is verified under the Sigstore
certificate identity: `sanType` `URI`; `issuer`
`https://token.actions.githubusercontent.com`; `extensions`
`[ ("1.3.6.1.4.1.57264.1.11", "github-hosted") ]` (the Fulcio runner
environment: a workflow retargeted to self-hosted infrastructure cannot
claim it); and a `san` per bundle kind below. Patterns are `sigstore/SPEC.md`
3.5.3 patterns (`*` matches a run without `/`, `**` any run).

4.5.2 Code release (release profile), for the pinned repository `R`:
`https://github.com/R/.github/workflows/*@refs/tags/**`, with `R` taken
literally (it matched 3.6.1 and so contains no pattern character), plus the
post-checks of 5.2.9.

4.5.3 Platform endorsements (both profiles): the exact repository
`tinfoilsh/cvmimage` and the pattern
`https://github.com/tinfoilsh/cvmimage/.github/workflows/platform-release.yml@refs/tags/platform-v**`,
plus 5.2.12.3 (the character after `platform-v` is a decimal digit and the
tag contains no `@`).

4.5.4 Freshness witness (release profile): the exact value
`https://github.com/tinfoilsh/freshness-witness/.github/workflows/freshness.yml@refs/heads/main`.

4.5.5 Runtime release (config profile), for the canonical runtime tag `T`:
the exact value
`https://github.com/tinfoilsh/cvmimage/.github/workflows/release.yml@refs/tags/T`.

4.5.6 Container build (config profile), for the config's requirement
(`repository`, `workflow`, `ref`): the exact value
`https://github.com/<repository>/.github/workflows/<workflow>@<ref>`.

4.5.7 Repository ids: a bundle from `tinfoilsh/cvmimage` MUST carry Fulcio
extension `.1.15` (source repository identifier) equal to `902195777` and
`.1.17` (source repository owner identifier) equal to `168487856`, checked
by 5.2.9, 5.2.12.3 and 5.2.31.2.

### 4.6 Windows

4.6.1 Judged at `now`: the VCEK, pinned ASK and ARK validity periods and the
AMD CRL window (5.3.11, 5.3.13); the PCK chain validity, the Intel CRL
windows, the TCB info and QE identity `issueDate .. nextUpdate` windows and
the statement issuer-chain validity (5.4.8 to 5.4.17); the freshness windows
(5.7). The registry signing certificate is judged at the approval's signature
time (5.2.25).

4.6.2 Judged by the Sigstore core at the bundle's observer times, not at
`now`: Fulcio certificate validity, CT log and Rekor key windows, TSA
validity (`sigstore/SPEC.md` 5.4 to 5.7).

4.6.3 The *collateral deadline* is the earliest of: the VCEK, pinned ASK and
ARK `notAfter` and the AMD CRL `nextUpdate` (SEV-SNP), or every PCK chain and
statement issuer-chain certificate `notAfter`, the Intel CRL `nextUpdate`s
and the TCB info and QE identity `nextUpdate`s (TDX). It is reported in
5.8.2 and never compared against `now` beyond the rules of 4.6.1.

## 5. Verification procedure

5.0.1 The steps run in this order: policy inputs (3.5 to 3.7, usage errors);
section 4 material (usage errors); 5.1 (envelope layer); 5.2 with 5.7
(provenance layer); 5.3 or 5.4 (quote layer); 5.5 (policy layer); 5.6
(channel binding, whose codes belong to the envelope layer); 5.8. The layer
order is normative: the layer of a rejection is the layer of the first step
in this order that has a failing rule, and a rejection MUST report a code of
that layer. Within a layer, implementations MUST report the code of the
first failing rule in the written order of this document (sub-rules in
their numeric order); that fine order is a property of this specification
only and no claim is made that any other verifier follows it.

5.0.2 Verification succeeds only when every applicable rule holds. The result
is the record of 5.8.

5.0.3 Every code of section 6 belongs to one layer; a rejection reports the
code, the layer and a diagnostic detail. The facts established before the
failing layer MAY be reported alongside; they are never the channel keys
(2.1.21).

5.0.4 A failure inside a step that is not a rule of this document (a bug, an
exhausted resource) MUST be reported as a rejection at that layer, never as
success (`INTERNAL`, 6.1.2).

### 5.1 Document envelope

5.1.1 Parse the document under 3.1 and 3.2 (3.2.1 to 3.2.10 in order), then
the endorsed sections under 3.3, then the collateral under 3.4 (3.4.1 to
3.4.6 for every entry in array order; 3.4.7 when read). Decode
`cpu_evidence.report_base64` to the quote bytes.

5.1.3 `challenge.nonce` MUST equal the lowercase hex of the caller's nonce
(`ENVELOPE_NONCE_MISMATCH`).

5.1.4 `cpu_evidence.endorsed.crypto_material_hash` MUST equal the crypto
material hash and `cpu_evidence.endorsed.device_evidence_hash` the device
evidence hash of 3.3.8 (`ENVELOPE_HASH_MISMATCH`).

5.1.5 The *expected REPORT_DATA* is the 64 bytes
`H("https://tinfoil.sh/report-data/v1" || nonce || crypto_material_hash || device_evidence_hash) || zeros(32)`
where the label is its 33 ASCII bytes with no terminator and `nonce` is the
caller's 32-byte nonce.

5.1.6 `challenge.report_data` MUST equal the expected REPORT_DATA
(`ENVELOPE_REPORT_DATA_MISMATCH`). The quote's own REPORT_DATA is compared in
5.5.14 or 5.5.29; a document whose challenge is consistent proves nothing
until then.

### 5.2 Provenance

#### Delegation to the Sigstore core

5.2.1 A *certificate-signed bundle* is verified by calling the Sigstore core
with: the bundle's serialized JSON bytes (3.4.4); the trusted root (4.1); the
policy: the certificate identity of 4.5.1 with the `san` of the bundle's kind,
`tlogThreshold` 1, `sctThreshold` 1, `requireObserverTime` `true`, subject
selector `first` unless the kind says otherwise; the artifact digest `D`, the
32 bytes the kind names; no `now`. The result's signer identity (SAN, Fulcio
extension values) and statement bytes are what the kind's rules then read.
Any failure of the core is `PROVENANCE_BUNDLE` with the core's code nested
(6.1.3). Choice: the core sees no `now`; 5.7 bounds time.

5.2.2 A *key-signed approval* is verified by calling the Sigstore core with:
the bundle bytes; the trusted root; the policy: the key set of the
approval's kind (config keys or freshness keys, 3.6.6), each key with its
default hint and no `validFor`, `tlogThreshold` 1, `sctThreshold` 0,
`requireObserverTime` `false`, subject selector `first`; the artifact digest
`D`; `now + 300 s`. Before the call the approval layout of 5.2.21 is checked
here. The result's trusted key hint is the approval's *signing key hint*.

5.2.3 A *certificate-signed approval* (the certified config approval,
5.2.25) is verified by calling the Sigstore core as in 5.2.2 with the key set
`{ the registry signing certificate's SPKI, marked pinned-certificate }`
after 5.2.25 authenticated that certificate. Choice: this is a plain
delegation; it requires the Sigstore core to accept a key-set entry marked
*pinned certificate* under which certificate signer material whose leaf SPKI
equals the entry's key verifies as a key-signed bundle (the Fulcio, SCT and
identity rules skipped, the Rekor body's `x509Certificate` verifier compared
to the leaf). That entry does not exist in `sigstore/SPEC.md` yet (NOTES
section 4, question 1); until it does, the certified path is unimplementable
and a `/v2` config endorsement under the default roots is rejected by
5.2.24.2.

5.2.4 Every digest `D` handed to the core comes from the document (a
collateral entry's `digest`, a config subject, a container `digest`) or from
the pin; it MUST be lowercase hex of 32 bytes (`PROVENANCE_STATEMENT`).
Choice: lowercase only, as 2.1.15.

5.2.5 On success of 5.2.1 the *authenticated artifact* of a bundle is read
from the signer identity and the statement.

5.2.5.1 A Fulcio extension a rule of this document reads MUST be present in
the leaf (`PROVENANCE_IDENTITY`); an absent extension never reads as a
value. `ref` = extension `.1.14` (source repository ref), which MUST begin
with `refs/tags/` (`PROVENANCE_IDENTITY`); `tag` = `ref` without that prefix,
which MUST be non-empty (`PROVENANCE_IDENTITY`); `commit` = extension `.1.13`
(source repository digest), which MUST match `^[0-9a-f]{40}$`
(`PROVENANCE_IDENTITY`).

5.2.5.2 `subjectName` = `subject[0].name`, which MUST be present and
non-empty (`PROVENANCE_SUBJECT`); `digest` = `D` as lowercase hex.

5.2.6 The statement bytes of a successful 5.2.1 are parsed again here under
3.1; the Sigstore core already fixed their shape and `_type`
(`sigstore/SPEC.md` 5.10.2). The `predicate` member MUST be present
(`PROVENANCE_STATEMENT`). The *signed predicate bytes* are the exact bytes
of the `predicate` member's value inside the statement bytes (member order
and number literals preserved); a strict parser of a predicate reads those
bytes, never a re-serialization.

#### Release profile

5.2.7 Under the release profile the document MUST carry a `sigstore-code/v1`
entry (`PROVENANCE_COLLATERAL_MISSING`). Let `pin` be the repository
reference; `repo` = `pin.repo`; `tag` = `pin.tag` if set, else the entry's
`tag` (empty when absent); `D` = `pin.digest` if set, else the entry's
`digest` (5.2.4). The entry's `repo` is informational and not compared.

5.2.8 Verify the code bundle under 5.2.1 with the SAN pattern of 4.5.2 for
`repo` and selector `first`.

5.2.9 Post-checks on the signer identity: the authenticated artifact (5.2.5)
with `tag` MUST equal the pinned or hinted `tag` when one is non-empty
(`PROVENANCE_IDENTITY`); and when `repo` equals `tinfoilsh/cvmimage` the ids
of 4.5.7 MUST hold (`PROVENANCE_IDENTITY`). Choice: the glob of 4.5.2 admits
a workflow file name containing `@` (NOTES section 4, question 2).

5.2.10 The code statement's `predicateType` MUST equal
`https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1`
(`PROVENANCE_STATEMENT`). Its `predicate` MUST be an object with members
`snp_measurement` (string: a register, hex of either case, 96 characters),
`tdx_measurement` (object with members `rtmr1` and `rtmr2`, each such a
register) and `vm_shape` (object with members `cpus`, `memory_mb`, `gpus`,
`disks`, each a JSON number whose value is an integer in `[0, 2^63)`; a
fractional literal with an integral value is that integer); other members of
`predicate`, `tdx_measurement` and `vm_shape` are ignored
(`PROVENANCE_STATEMENT`).

5.2.11 The *code measurement* of the release profile is `{ launch }` for
SEV-SNP and `{ rtmr1, rtmr2 }` for TDX (2.1.9); its *shape* is `vm_shape`.

5.2.12 The platform bundle.

5.2.12.1 The document MUST carry a `sigstore-platform/v1` entry
(`PROVENANCE_COLLATERAL_MISSING`).

5.2.12.2 The entry's `repo` MUST equal `tinfoilsh/cvmimage`
(`PROVENANCE_ARTIFACT_MISMATCH`).

5.2.12.3 Verify it under 5.2.1 with the SAN pattern of 4.5.3, `D` = the
entry's `digest`, selector `first`; then the SAN's text after
`refs/tags/platform-v` MUST begin with a decimal digit and contain no `@`
(`PROVENANCE_IDENTITY`); then 5.2.5 and 4.5.7 (`PROVENANCE_IDENTITY`); the
entry's `tag`, when non-empty, MUST equal the authenticated tag
(`PROVENANCE_IDENTITY`).

5.2.13 The platform statement.

5.2.13.1 Its `predicateType` MUST equal the *artifact format* of the
profile: `https://tinfoil.sh/predicate/platform-endorsements/v1` (release)
or `/v2` (config) (`PROVENANCE_STATEMENT`).

5.2.13.2 The signed predicate bytes (5.2.6) are the *platform endorsements
artifact*, parsed under 3.1 and 5.2.14 to 5.2.16; its `format` MUST equal
the same value (`POLICY_ARTIFACT_INVALID`).

5.2.14 The artifact is an object with exactly the members `format`
(string), `measurements` (object, optional; absent reads as empty),
`machines` (object, required), `policies` (object, required)
(`POLICY_ARTIFACT_INVALID`). Each `measurements` value is
`{ "mrtd": hex(48), "rtmr0": hex(48), "shape": { "cpus", "memory_mb", "disks", "gpus"? }, "stack"?: { "qemu"?, "ovmf"? } }`
with `shape` required, `cpus`, `memory_mb`, `disks` positive integers, `gpus`
a non-negative integer when present, `mrtd` and `rtmr0` lowercase hex of 48
bytes, and `stack` ignored. Under `/v2` `measurements` MUST be empty. Each
`machines` value is a string naming a key of `policies`. Each `policies`
value is `{ "platform": "sev-snp" | "tdx", "sev_snp"?: object, "tdx"?: object }`
with exactly the block its `platform` names present and the other absent.

5.2.15 An `sev_snp` block has exactly the members, all required unless
marked: `minimum_build` (integer 0..255), `minimum_api_version` (string
`<maj>.<min>`, decimal digits, each 0..255), `minimum_abi_version` (same
form), `minimum_guest_svn` (integer 0..2^32-1), `minimum_tcb` and
`minimum_launch_tcb` (each `{ "fmc_spl"?, "bl_spl", "tee_spl", "snp_spl", "ucode_spl" }`,
integers 0..255), `guest_policy`
(`{ "debug", "smt", "migrate_ma", "single_socket", "cxl_allowed"?, "mem_aes256_xts"?, "rapl_dis"?, "ciphertext_hiding_dram"?, "page_swap_disable"? }`,
booleans, absent means false), `platform_info`
(`{ "smt_enabled", "tsme_enabled", "ecc_enabled", "rapl_disabled", "ciphertext_hiding_dram", "alias_check_complete"?, "iommu_write_safe"?, "tio_enabled"? }`,
booleans, absent means false), `permit_provisional_firmware` (boolean),
`vmpl` (integer 0..3), `host_data` (lowercase hex of 32 bytes; required
under `/v1`, MUST be absent or empty under `/v2`), `image_id` and `family_id`
(lowercase hex of 16 bytes), `require_author_key` and `require_id_block`
(booleans, optional, MUST be false), `minimum_launch_mitigation_vector` and
`minimum_current_mitigation_vector` (integers 0..2^64-1)
(`POLICY_ARTIFACT_INVALID`).

5.2.16 A `tdx` block has exactly the members `qe_vendor_id` (lowercase hex
of 16 bytes), `minimum_tee_tcb_svn` (16 bytes), `mr_seam` (48 bytes),
`td_attributes` (8 bytes), `xfam` (8 bytes),
`minimum_tcb_evaluation_data_number` (integer, non-negative) and
`platform_measurements` (array of strings, optional; required and non-empty
under `/v1`, absent or empty under `/v2`), every element naming a key of
`measurements` (`POLICY_ARTIFACT_INVALID`). A `machines` key MUST be
lowercase hex, not all zeros, of 128 characters when its policy is `sev-snp`
and 32 when `tdx` (`POLICY_ARTIFACT_INVALID`).

5.2.17 Freshness witnesses (release profile). The document MUST carry
freshness entries with ids `code-freshness` and `platform-freshness`
(`PROVENANCE_COLLATERAL_MISSING`), each of format `sigstore-freshness/v1`
(3.4.6). For each, with the authenticated artifact `A` of the code bundle or
of the platform bundle respectively: verify the witness bundle under 5.2.1
with the exact SAN of 4.5.4, `D` = `A.digest`, selector `first`.

5.2.18 The witness statement (5.2.6).

5.2.18.1 It MUST have `predicateType`
`https://tinfoil.sh/predicate/freshness-witness/v1`; exactly one subject
with members `name` (string) and `digest` (`{ "sha256": string }`); a
`predicate` with exactly the members `format` (string) and `endorses`
(`{ "repo", "tag", "commit", "subject": { "name", "digest" } }`, exactly, all
strings) (`PROVENANCE_STATEMENT`).

5.2.18.2 `format` MUST equal the predicate type; `subject[0].name` MUST
equal `A.subjectName` and `subject[0].digest.sha256` `A.digest`;
`endorses.repo` MUST equal `A.repo` (the pinned `repo` of 5.2.7, or
`tinfoilsh/cvmimage` for the platform bundle), `endorses.tag` `A.tag`,
`endorses.commit` `A.commit`, `endorses.subject.name` `A.subjectName` and
`endorses.subject.digest` `"sha256:" || A.digest`
(`PROVENANCE_ARTIFACT_MISMATCH`).

5.2.19 The witness's *log time* is the earliest Rekor v1 integrated time
among the bundle's verified signed entry timestamps (`sigstore/SPEC.md`
5.3.10); there MUST be one (`FRESHNESS_MISSING`). Choice: the earliest
verified log time of any entry; a TSA time never substitutes. The log time
MUST satisfy 5.7.2. The *witnessed time* of the artifact is that log time.

#### Approvals (both profiles; provisional annex, 1.1.3)

5.2.20 An approval statement's *canonical core* is the statement with the
`predicate.freshness` member removed, serialized with RFC 8785 (JCS). Its
*timestamp input* is `domain || core` where `domain` is
`tinfoil-config-freshness/v1` || `0x00` for a config endorsement of
predicate type `.../config-endorsement/v1`, `tinfoil-config-freshness/v2` ||
`0x00` for `/v2`, and `tinfoil-artifact-freshness/v1` || `0x00` for an
artifact freshness statement. The *inner timestamp* is the DER
`TimeStampResp` carried in `predicate.freshness.rfc3161Timestamp` (canonical
base64).

5.2.21 Approval bundle layout, checked before 5.2.2 or 5.2.3
(`PROVENANCE_APPROVAL`): media type exactly
`application/vnd.dev.sigstore.bundle.v0.3+json`; a `dsseEnvelope` with
`payloadType` `application/vnd.in-toto+json` and exactly one signature; a
`keyid` that is empty or equal to the signing key's hint; between 1 and 8
`tlogEntries`, each of kind version `hashedrekord 0.0.2`, each with an
`inclusionProof`, no `inclusionPromise` and `integratedTime` absent or 0;
for a key-signed approval exactly a `publicKey` hint and no
`rfc3161Timestamps`; for a certificate-signed approval exactly a
`certificate` and exactly one `rfc3161Timestamps` element.

5.2.22 Inner timestamp verification. The inner timestamp MUST be a granted
`TimeStampResp` whose `TSTInfo.messageImprint` is SHA-256 of the timestamp
input (5.2.20), whose `TSTInfo.policy` equals `1.3.6.1.4.1.57264.2`, and
which verifies under a timestamp authority of the trusted root by
`sigstore/SPEC.md` 5.4.2 to 5.4.9 with the signature bytes replaced by the
timestamp input (`PROVENANCE_TIMESTAMP`). Its `genTime` is the *approval
time*.

5.2.23 The approval time MUST satisfy 5.7.3.

#### Config profile (provisional annex, 1.1.3)

5.2.24 The config entry. The rules of this subsection run in the order
5.2.24, 5.2.21, 5.2.26, 5.2.25 (certified path), 5.2.2 or 5.2.3, 5.2.27 to
5.2.29, 5.2.30 to 5.2.31, 5.2.32, 5.2.33, 5.2.34.

5.2.24.1 Under the config profile the document MUST carry the
`tinfoil-config` entry (`PROVENANCE_COLLATERAL_MISSING`). Let `pins` be the
project reference: `identity` = `"/" || pin.repo` (the `/org/project` form),
`revision` = `pin.tag`, `digest` = `pin.digest`, each empty when unset;
`registryIDs` = 3.6.5. The config bytes `C` are the decoded `config_base64`
when present and non-empty.

5.2.24.2 `C` MUST be at most 1 MiB (`PROVENANCE_APPROVAL`). A `config/v1`
entry (no bundle) is `PROVENANCE_APPROVAL`: an
unsigned config needs a caller authorizer, which is out of scope (1.1.4).
Choice: when the config keys were replaced (3.6.6) an `issuer_certificate_der`
is ignored and the bundle is verified as key-signed; otherwise an issuer
certificate selects the certified path (5.2.25) and a `/v2` predicate without
one, or a `/v2` predicate under the default registry roots while 5.2.3 is
unimplementable, is `PROVENANCE_APPROVAL`. An `endorsement_ref` MUST be
`sha256:` followed by lowercase hex of 32 bytes (`PROVENANCE_APPROVAL`).

5.2.25 Certified path. Decode the `issuer_certificate_der` (`I`) and the
bundle's `certificate` (`L`) as certificates (3.8.4)
(`PROVENANCE_REGISTRY_CERTIFICATE`). `H(I.spki)`'s hint MUST be a registry
root (3.6.6); `I` MUST be self-signed (its signature verifies under its own
key); `I` MUST have `basicConstraints` `cA` TRUE and, when `keyUsage` is
present, `keyCertSign`, and, when `extKeyUsage` is present, include
`id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`) or `anyExtendedKeyUsage`
(`2.5.29.37.0`). `L` MUST: have `basicConstraints` present with `cA` FALSE;
have `keyUsage` present with exactly the `digitalSignature` bit; have
`extKeyUsage` present with exactly `id-kp-codeSigning`; be signed
`ecdsa-with-SHA256`; have `notAfter - notBefore <= 600 s`; lie inside `I`'s
validity; have an empty `subject` (DER `30 00`); carry neither Fulcio issuer
extension (`1.3.6.1.4.1.57264.1.1`, `.1.8`); carry a critical
`subjectAltName` with exactly one `GeneralName` of type URI (tag 6) whose
IA5String value is a registry id (3.6.5), the *registry id* of `L`; have no
other critical extension; and have an SPKI whose hint is not a registry root.
Chain verification (3.8.4) of `[L, I]` against `I` at the *signature time*
MUST succeed (`PROVENANCE_REGISTRY_CERTIFICATE`). The signature time is the
`genTime` of the bundle's single RFC 3161 timestamp as the Sigstore core
verifies it in 5.2.3 (the core's `now + 300 s` bound rejects a future
signature time). Then 5.2.3 verifies the bundle with `D` = the config
subject digest (5.2.26).

5.2.26 The config statement (5.2.6, parsed from the bundle payload before
5.2.2 or 5.2.3 so that `D` is known).

5.2.26.1 It MUST have `predicateType`
`https://tinfoil.sh/predicate/config-endorsement/v1` or `/v2`; exactly one
subject with exactly the members `name` and `digest`, `digest` an object
with exactly one member `sha256` of lowercase hex of 32 bytes; `name` of the
form `<identity>/<revision>` split at the last `/` with `identity` a config
identity and `revision` a revision (3.6.1) and no NUL; a `predicate` with
members from `scope` (string), `runtime` (`{ "repo", "tag", "digest" }`
exactly) and `freshness` (`{ "rfc3161Timestamp" }` exactly, required
non-empty). Under `/v2` `scope` MUST be a registry id and `runtime` present
and valid under 5.2.28; under `/v1` both MUST be absent
(`PROVENANCE_STATEMENT`).

5.2.26.2 `identity` MUST equal `pins.identity` when set, `revision`
`pins.revision` when set, and the subject digest `pins.digest` when set
(`PROVENANCE_PIN_MISMATCH`).

5.2.26.3 When `C` is absent the predicate MUST be `/v2`; when present `H(C)`
MUST equal the subject digest (`PROVENANCE_APPROVAL`).

5.2.27 Config runtime pin. When `C` is present it MUST parse under 3.1 as a
JSON object (unlisted members ignored) whose `cvm-version` member, a string,
is `<version>@sha256:<hex64>`; the *config runtime* is
`{ repo: "tinfoilsh/cvmimage", tag: "v" || version without a leading "v", digest }`
and MUST be valid under 5.2.28 (`PROVENANCE_APPROVAL`). Choice: the config is
JSON (NOTES section 4, question 4). When the predicate carries `runtime` and
`C` is present the two MUST be equal member for member
(`PROVENANCE_APPROVAL`). The *expected runtime* is the predicate's `runtime`
when present, else the config runtime.

5.2.28 A runtime reference is valid when `repo` equals `tinfoilsh/cvmimage`,
`tag` is a *canonical semver tag*: `v<major>.<minor>.<patch>[-pre][+build]`
with each of `major`, `minor`, `patch` decimal digits without leading zeros
and `canonical(tag) || build(tag) == tag` (`canonical` strips `+build`), and
`digest` is lowercase hex of 32 bytes.

5.2.29 Registry id and signing key, after 5.2.2 or 5.2.3.

5.2.29.1 The approval's *registry id* is: the certificate's registry id
(certified path), which MUST equal the predicate's `scope`
(`PROVENANCE_APPROVAL`); `https://registry.tinfoil.sh/scopes/public` for a
key-signed approval under the default registry roots; the empty string under
replaced config keys. The registry id MUST be in `pins.registryIDs` when
that list applies (3.6.5; it never applies under replaced config keys)
(`PROVENANCE_APPROVAL`).

5.2.29.2 Then 5.2.22 and 5.2.23 apply to the inner timestamp; on the
certified path the approval time MUST be at most the signature time plus
60 s (`PROVENANCE_TIMESTAMP`).

5.2.29.3 The entry's `endorsement_ref` MUST equal
`"sha256:" || hex(H(PAE("application/vnd.in-toto+json", payload)))`
(`PROVENANCE_ARTIFACT_MISMATCH`; PAE as `sigstore/SPEC.md` 5.9.5).

5.2.30 Runtime.

5.2.30.1 The document MUST carry the `runtime` entry
(`PROVENANCE_COLLATERAL_MISSING`).

5.2.30.2 Its `repo`, `tag`, `digest` MUST equal the expected runtime
(`PROVENANCE_ARTIFACT_MISMATCH`). The decoded `manifest_base64` `M` MUST be
non-empty, at most 1 MiB and satisfy `H(M)` = `digest`
(`PROVENANCE_ARTIFACT_MISMATCH`), then parse under 3.1 (unlisted members
ignored at every level, 3.1.2) as an object with `version` (string equal to
the expected `tag`) and `igvm`
(`{ "format_version": 1, "snp_launch": { "measurement": hex(48) }, "tdx_launch": { "mrtd": hex(48), "rtmr0", "rtmr1", "rtmr2", "rtmr3" } }`
with `rtmr0` to `rtmr3` each exactly 96 `0` characters)
(`PROVENANCE_ARTIFACT_MISMATCH`). Its *runtime measurements* are
`snp_launch.measurement` and the five TDX registers.

5.2.31 The runtime bundle.

5.2.31.1 Verify it under 5.2.1 with the exact SAN of 4.5.5 for
`T` = `canonical(tag)`, `D` = `digest`, and subject selector the name
`tinfoil-inference-<tag>-manifest.json`, which the statement MUST name
exactly once with that digest (the core's `DIGEST_MISMATCH` under 5.2.1).
The statement's `predicateType` MUST equal `https://slsa.dev/provenance/v1`
and its `predicate` be an object (`PROVENANCE_STATEMENT`).

5.2.31.2 Then 5.2.5 with `tag` = `T` and 4.5.7 (`PROVENANCE_IDENTITY`); the
authenticated artifact's `subjectName` is set to the selector name.

5.2.32 Container builds, when `C` is present.

5.2.32.1 `C`'s `containers` member, when present, MUST be an array of
objects; for each element whose `provenance` member is present (not `null`,
not an empty object), `provenance` MUST be exactly
`{ "github": { "repository", "repository_id", "workflow", "ref", "commit" } }`
with string values, `repository` matching `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`,
`repository_id` matching `^[0-9]+$`, `commit` matching `^[0-9a-f]{40}$`,
`workflow` and `ref` non-empty, and `image` MUST be a string ending in
`@sha256:` plus lowercase hex of 32 bytes (`PROVENANCE_APPROVAL`). Elements
without `provenance` need no entry.

5.2.32.2 For each such requirement the document MUST carry a
`container-provenance/v1` entry whose `digest` (lowercase hex of 32 bytes,
5.2.4) equals the image digest (`PROVENANCE_COLLATERAL_MISSING`).

5.2.32.3 Verify it under 5.2.1 with the exact SAN of 4.5.6 and `D` =
`digest`; the statement's `predicateType` MUST equal
`https://slsa.dev/provenance/v1` (`PROVENANCE_STATEMENT`).

5.2.32.4 Fulcio extensions `.1.12` (source repository URI) MUST equal
`"https://github.com/" || repository`, `.1.15` MUST equal `repository_id`,
`.1.14` `ref` and `.1.13` `commit` (`PROVENANCE_IDENTITY`; absent extensions
fail by 5.2.5.1).

5.2.33 Platform endorsements (config profile).

5.2.33.1 The entry with `id` `platform` MUST exist
(`PROVENANCE_COLLATERAL_MISSING`); it is verified by 5.2.12.2, 5.2.12.3 and
5.2.13 with the `/v2` artifact format.

5.2.33.2 The authenticated artifact's `subjectName` MUST equal
`platform-endorsements.json` (`PROVENANCE_ARTIFACT_MISMATCH`).

5.2.34 Artifact freshness approvals (config profile), for `kind` `runtime`
with the runtime's authenticated artifact `A` (5.2.31) and the entry
`runtime-freshness`, and for `kind` `platform` with the platform artifact `A`
(5.2.33.1) and the entry `platform-freshness`.

5.2.34.1 The entry MUST exist (`PROVENANCE_COLLATERAL_MISSING`).

5.2.34.2 The statement (5.2.6) MUST have `predicateType`
`https://tinfoil.sh/predicate/artifact-freshness/v1`; exactly one subject as
in 5.2.26.1; a `predicate` with exactly the members `kind`, `repo`, `tag`
(strings) and `freshness`. For `platform`, `tag` MUST be `platform-<v>` with
`<v>` a canonical semver tag (5.2.28) without its `v` prefix and without
build metadata; for `runtime`, `subject[0].name` MUST be
`tinfoil-inference-<tag>-manifest.json` where `<tag>` is a canonical semver
tag (`PROVENANCE_STATEMENT`).

5.2.34.3 `{ kind, repo, tag, subject[0].name, subject[0].digest.sha256 }`
MUST equal `{ kind, A.repo, A.tag, A.subjectName, A.digest }` with `A.repo` =
`tinfoilsh/cvmimage` (`PROVENANCE_ARTIFACT_MISMATCH`). Verify the bundle
under 5.2.2 with the freshness keys and `D` = `A.digest`; then 5.2.22 and
5.2.23. The approval time is the artifact's *witnessed time*.

5.2.35 Freshness expiry. Let `W` be the set of witnessed times (release
profile: code and platform; config profile: config approval time, platform
and runtime witnessed times). The *freshness deadline* is `min(W) + maxAge`.

#### Reference values

5.2.36 On passing 5.2 the *reference values* are: the platform endorsements
artifact; the code measurement and shape (release, 5.2.11) or the runtime
measurements and the config digest `H(C)` or subject digest (config); and the
authenticated artifacts of 5.8.3.

### 5.3 SEV-SNP quote

5.3.1 This step applies when `cpu_evidence.format` is the SEV-SNP format.

5.3.1.1 The document MUST carry an `amd-vcek/v1` entry and an `amd-crl/v1`
entry serving the CPU (`QUOTE_COLLATERAL_MISSING`).

5.3.1.2 The VCEK DER (`vcek_der_base64`) and the CRL DER (`crl_der_base64`)
MUST be present and non-empty (`QUOTE_COLLATERAL_INVALID`).

5.3.2 The report MUST be exactly 1184 (0x4A0) bytes (`QUOTE_INVALID`). It is
read little-endian at these offsets ([AMD-ABI] Table 23):

| Offset | Size | Field |
| --- | --- | --- |
| 0x000 | 4 | VERSION |
| 0x004 | 4 | GUEST_SVN |
| 0x008 | 8 | POLICY |
| 0x010 | 16 | FAMILY_ID |
| 0x020 | 16 | IMAGE_ID |
| 0x030 | 4 | VMPL |
| 0x034 | 4 | SIGNATURE_ALGO |
| 0x038 | 8 | CURRENT_TCB |
| 0x040 | 8 | PLATFORM_INFO |
| 0x048 | 4 | SIGNER_INFO |
| 0x04C | 4 | reserved, MBZ |
| 0x050 | 64 | REPORT_DATA |
| 0x090 | 48 | MEASUREMENT |
| 0x0C0 | 32 | HOST_DATA |
| 0x0E0 | 48 | ID_KEY_DIGEST |
| 0x110 | 48 | AUTHOR_KEY_DIGEST |
| 0x140 | 32 | REPORT_ID |
| 0x160 | 32 | REPORT_ID_MA |
| 0x180 | 8 | REPORTED_TCB |
| 0x188 | 1 | CPUID_FAM_ID (version >= 3) |
| 0x189 | 1 | CPUID_MOD_ID (version >= 3) |
| 0x18A | 1 | CPUID_STEP (version >= 3; bits 7:4 MBZ) |
| 0x18B | 21 | reserved, MBZ (0x188..0x19F when version < 3) |
| 0x1A0 | 64 | CHIP_ID |
| 0x1E0 | 8 | COMMITTED_TCB |
| 0x1E8 | 1 | CURRENT_BUILD |
| 0x1E9 | 1 | CURRENT_MINOR |
| 0x1EA | 1 | CURRENT_MAJOR |
| 0x1EB | 1 | reserved, MBZ |
| 0x1EC | 1 | COMMITTED_BUILD |
| 0x1ED | 1 | COMMITTED_MINOR |
| 0x1EE | 1 | COMMITTED_MAJOR |
| 0x1EF | 1 | reserved, MBZ |
| 0x1F0 | 8 | LAUNCH_TCB |
| 0x1F8 | 8 | LAUNCH_MIT_VECTOR (version >= 5; MBZ before) |
| 0x200 | 8 | CURRENT_MIT_VECTOR (version >= 5; MBZ before) |
| 0x208 | 152 | reserved, MBZ |
| 0x2A0 | 512 | SIGNATURE: R (72 bytes, little-endian), S (72 bytes, little-endian), 368 bytes MBZ |

5.3.3 VERSION MUST be 3, 4 or 5 (`QUOTE_UNSUPPORTED`). Choice: version 2
carries no CPUID product identity; versions above 5 have an unknown layout.

5.3.4 Every range and bit marked MBZ for the report's version MUST be zero
(`QUOTE_INVALID`). Choice: the high nibble of CPUID_STEP is MBZ rather than
masked.

5.3.5 SIGNATURE_ALGO and SIGNER_INFO.

5.3.5.1 SIGNATURE_ALGO MUST be 1 (ECDSA P-384 with SHA-384)
(`QUOTE_UNSUPPORTED`). SIGNER_INFO: bits 31:5 MUST be zero; bits 4:2
(SIGNING_KEY) MUST be 0 (VCEK): the value 1 (VLEK), 7 (none) and the reserved
values 2 to 6 are `QUOTE_UNSUPPORTED`.

5.3.5.2 Bit 1 (MASK_CHIP_KEY) MUST be clear and CHIP_ID MUST NOT be all zeros
(`QUOTE_IDENTITY_INVALID`). Bit 0 (AUTHOR_KEY_EN) is read for 5.5.23.

5.3.6 POLICY: bit 17 MUST be 1 and bits 63:26 MUST be zero (`QUOTE_INVALID`).
Bits 7:0 are ABI_MINOR, 15:8 ABI_MAJOR, 16 SMT, 18 MIGRATE_MA, 19 DEBUG, 20
SINGLE_SOCKET, 21 CXL_ALLOW, 22 MEM_AES_256_XTS, 23 RAPL_DIS, 24
CIPHERTEXT_HIDING_DRAM, 25 PAGE_SWAP_DISABLE. PLATFORM_INFO bits: 0 SMT_EN, 1
TSME_EN, 2 ECC_EN, 3 RAPL_DIS, 4 CIPHERTEXT_HIDING_DRAM_EN, 5
ALIAS_CHECK_COMPLETE, 6 IOMMU_WRITE_SAFE, 7 TIO_EN; bits 63:8 are compared in
5.5.19. Choice: the names of bits 6 and 7 follow the policy members of
5.2.15; NOTES section 4 question 5 records the open AMD question on bit 6.

5.3.7 Product line. Let `eax` be `CPUID_FAM_ID`, `CPUID_MOD_ID`,
`CPUID_STEP` recomposed as CPUID(1).EAX: with `family = CPUID_FAM_ID`, if
`family >= 0xF` then `extFamily = family - 0xF`, `baseFamily = 0xF`, else
`extFamily = 0`, `baseFamily = family`; `extModel = CPUID_MOD_ID >> 4`,
`baseModel = CPUID_MOD_ID & 0xF`;
`eax = (extFamily << 20) | (extModel << 16) | (baseFamily << 8) | (baseModel << 4) | CPUID_STEP`.
`eax` MUST be non-zero (`QUOTE_UNSUPPORTED`). The product line is `Genoa`
when `family` is 0x19 and `CPUID_MOD_ID` is 0x11, `Turin` when `family` is
0x1A and `CPUID_MOD_ID` is 0x02, and `QUOTE_UNSUPPORTED` otherwise. Choice:
exactly these two family/model pairs, the fleet's.

5.3.8 The AMD roots of the product line are the pinned ASK and ARK (4.2).

5.3.9 `cert_chain_pem` of the `amd-vcek` entry MUST contain exactly two
`CERTIFICATE` blocks and nothing else (3.8.6) (`QUOTE_COLLATERAL_INVALID`).
Its contents are not used. Choice: shape only, since the ASK is pinned.

5.3.10 The VCEK DER MUST parse as a certificate (3.8.4) with:
`signatureAlgorithm` RSASSA-PSS as 3.8.2; SPKI `id-ecPublicKey` with
`secp384r1`; subject attributes exactly one each of `C=US`, `ST=CA`,
`L=Santa Clara`, `O=Advanced Micro Devices`, `OU=Engineering`, `CN=SEV-VCEK`
in any order (attribute values as UTF8String, PrintableString or IA5String,
compared after UTF-8 decoding) (`QUOTE_COLLATERAL_INVALID`).

5.3.11 Chain verification (3.8.4) of `[VCEK, ASK, ARK]` against the ARK at
`now`.

5.3.11.1 It MUST succeed (`QUOTE_CHAIN_INVALID`), except as 5.3.11.2 says.

5.3.11.2 When the only failing condition is a validity period the code is
`QUOTE_COLLATERAL_EXPIRED`. Choice: the window gets its own code.

5.3.12 VCEK extensions ([AMD-KDS] section 3). Every extension other than
`authorityKeyIdentifier` (`2.5.29.35`) MUST have an OID under
`1.3.6.1.4.1.3704.1` from the table below (`QUOTE_COLLATERAL_INVALID`):

| OID suffix | Extension | Encoding |
| --- | --- | --- |
| `.1` | structVersion | INTEGER 0 or 1 |
| `.2` | productName | IA5String |
| `.3.1` | blSPL | INTEGER |
| `.3.2` | teeSPL | INTEGER |
| `.3.3` | snpSPL | INTEGER |
| `.3.4` | spl4 | INTEGER (layout 0 only) |
| `.3.5` `.3.6` `.3.7` | spl5, spl6, spl7 | INTEGER |
| `.3.8` | ucodeSPL | INTEGER |
| `.3.9` | fmcSPL | INTEGER (layout 1 only) |
| `.4` | hwID | 64 bytes (layout 0) or 8 bytes (layout 1), as the raw `extnValue` or as a DER OCTET STRING of that length |
| `.5` | cspID | MUST be absent |

`structVersion` selects the TCB layout (0: Genoa, 1: Turin) and MUST equal
the product line's layout (5.3.17); `.3.1`, `.3.2`, `.3.3`, `.3.5`, `.3.6`,
`.3.7`, `.3.8` are required; `.3.4` is required under layout 0 and MUST be
absent under layout 1; `.3.9` the reverse; `.2` and `.4` are required; every
INTEGER MUST be in 0..255 (`QUOTE_COLLATERAL_INVALID`). The *VCEK TCB* is the
TCB_VERSION composed from the levels under 5.3.17, and the *VCEK HWID* the
`.4` bytes.

5.3.13 The CRL.

5.3.13.1 The CRL DER MUST parse under 3.8.5 and verify against the ARK at
`now` in every condition of 3.8.5 other than the window
(`QUOTE_COLLATERAL_INVALID`).

5.3.13.2 `now` MUST lie inside `[thisUpdate, nextUpdate]`
(`QUOTE_COLLATERAL_EXPIRED`).

5.3.14 The ASK serial MUST NOT be revoked by the CRL (`QUOTE_REVOKED`).
Choice: the VCEK serial is not checked (every VCEK carries serial 0).

5.3.15 The report signature MUST verify under the VCEK key as ECDSA P-384
over `H384(report[0x000 .. 0x2A0))` with `r` = R read as a 72-byte
little-endian integer and `s` = S likewise, each non-zero and below the curve
order (`QUOTE_SIGNATURE_INVALID`).

5.3.16 The report's *platform identity* is the lowercase hex of CHIP_ID (128
characters); its *measurement* is MEASUREMENT.

5.3.17 TCB_VERSION layouts ([AMD-ABI] section 2.2, Turin addendum). A
64-bit TCB value `t` decomposes, under layout 0, as `blSPL = t[7:0]`,
`teeSPL = t[15:8]`, `spl4 = t[23:16]`, `spl5 = t[31:24]`, `spl6 = t[39:32]`,
`spl7 = t[47:40]`, `snpSPL = t[55:48]`, `ucodeSPL = t[63:56]`; under layout
1 as `fmcSPL = t[7:0]`, `blSPL = t[15:8]`, `teeSPL = t[23:16]`,
`snpSPL = t[31:24]`, reserved `t[55:32]` which MUST be zero, `ucodeSPL =
t[63:56]`. Composition is the inverse; layout 0 has no `fmcSPL` and layout 1
has `spl4..7` zero. REPORTED_TCB, CURRENT_TCB, COMMITTED_TCB and LAUNCH_TCB
MUST each decompose under the product line's layout (`QUOTE_INVALID`).
`A <= B` for two decomposed TCBs of the same layout means every level of `A`
is at most the same level of `B`; `A == B` means equal as 64-bit values.

5.3.18 On passing 5.3 the quote is *authenticated*: its platform is
`sev-snp`, its identity 5.3.16, its measurement MEASUREMENT, its product
line and VCEK TCB and HWID known, and its collateral deadline 4.6.3 set.

### 5.4 TDX quote

5.4.1 This step applies when `cpu_evidence.format` is the TDX format. The
document MUST carry an `intel-pcs/v1` entry serving the CPU
(`QUOTE_COLLATERAL_MISSING`).

5.4.2 Quote layout ([TDX-DCAP] Appendix A.3, version 4). The quote MUST be at
least 1020 (0x3FC) bytes (`QUOTE_INVALID`). It is read little-endian:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 2 | version |
| 2 | 2 | attestation key type |
| 4 | 4 | TEE type |
| 8 | 2 | reserved (PCE SVN slot) |
| 10 | 2 | reserved (QE SVN slot) |
| 12 | 16 | QE vendor id |
| 28 | 20 | user data |
| 48 | 584 | TD report body |
| 632 | 4 | signature data length `n` |
| 636 | `n` | signature data |
| 636 + `n` | rest | extra bytes |

5.4.3 Header.

5.4.3.1 `version` MUST be 4, `attestation key type` 2 (ECDSA P-256) and
`TEE type` 0x00000081 (`QUOTE_UNSUPPORTED`).

5.4.3.2 Bytes 8..11 MUST be zero and every extra byte MUST be zero
(`QUOTE_INVALID`).

5.4.4 TD report body, at offset 48 + the offsets below:

| Offset | Size | Field |
| --- | --- | --- |
| 0x000 | 16 | TEE_TCB_SVN |
| 0x010 | 48 | MRSEAM |
| 0x040 | 48 | MRSIGNERSEAM |
| 0x070 | 8 | SEAMATTRIBUTES |
| 0x078 | 8 | TDATTRIBUTES |
| 0x080 | 8 | XFAM |
| 0x088 | 48 | MRTD |
| 0x0B8 | 48 | MRCONFIGID |
| 0x0E8 | 48 | MROWNER |
| 0x118 | 48 | MROWNERCONFIG |
| 0x148 | 48 | RTMR0 |
| 0x178 | 48 | RTMR1 |
| 0x1A8 | 48 | RTMR2 |
| 0x1D8 | 48 | RTMR3 |
| 0x208 | 64 | REPORTDATA |

5.4.5 Signature data (`n` bytes at 636; a declared length past the end of
the quote is `QUOTE_INVALID`): 64 bytes quote signature (`r || s`); 64 bytes
attestation key (`x || y`); 2 bytes certification data type, which MUST be 6;
4 bytes certification data size, which MUST equal the remaining length; then
the *QE report certification data*: 384 bytes QE report; 64 bytes QE report
signature (`r || s`); 2 bytes authentication data size `a`; `a` bytes QE
authentication data; 2 bytes certification data type, which MUST be 5; 4
bytes size, which MUST equal the remaining length; the *PCK chain bytes*
(`QUOTE_INVALID` on any length or type violation).

5.4.6 QE report ([TDX-DCAP] A.4, the SGX REPORT body), read at its own
offsets: CPUSVN 16 at 0x000; MISCSELECT `LE32` at 0x010; ATTRIBUTES 16 at
0x030; MRENCLAVE 32 at 0x040; MRSIGNER 32 at 0x080; ISVPRODID `LE16` at
0x100; ISVSVN `LE16` at 0x102; REPORTDATA 64 at 0x140.

5.4.7 The PCK chain.

5.4.7.1 The PCK chain bytes, after dropping one trailing NUL byte if
present, MUST contain exactly three `CERTIFICATE` blocks (3.8.6): the PCK
leaf, the PCK CA and the root (`QUOTE_INVALID`).

5.4.7.2 Each MUST parse (3.8.4) with `signatureAlgorithm`
`ecdsa-with-SHA256` and subject CN respectively `Intel SGX PCK Certificate`,
`Intel SGX PCK Platform CA`, `Intel SGX Root CA` (`QUOTE_COLLATERAL_INVALID`).
Choice: Platform CA only (NOTES section 4, question 3).

5.4.8 Chain verification (3.8.4) of `[leaf, PCK CA, root]` against the
Intel root (4.3) at `now`.

5.4.8.1 It MUST succeed (`QUOTE_CHAIN_INVALID`), except as 5.4.8.2 says.

5.4.8.2 When the only failing condition is a validity period the code is
`QUOTE_COLLATERAL_EXPIRED`.

5.4.8.3 The leaf's `keyUsage`, when present, MUST include `digitalSignature`
or `nonRepudiation` (`QUOTE_COLLATERAL_INVALID`).

5.4.9 PCK extensions ([PCK] section 3). The leaf's SGX extension
`1.2.840.113741.1.13.1` MUST be present and be a DER `SEQUENCE` of
`SEQUENCE { OID, value }` pairs with no repeated OID, from which: `.1` PPID
is an OCTET STRING of 16 bytes (required); `.3` PCEID an OCTET STRING of 2
bytes (required); `.4` FMSPC an OCTET STRING of 6 bytes (required); `.2` TCB
a `SEQUENCE` of exactly 18 pairs with no repeats: `.2.1` to `.2.16` INTEGER
0..255 (the sixteen CPU SVN components, by position), `.2.17` PCESVN INTEGER
0..65535, `.2.18` CPUSVN OCTET STRING of 16 bytes; pairs with other OIDs
(`.5` SGX type, `.6`, `.7`) are ignored (`QUOTE_COLLATERAL_INVALID`). The
quote's *platform identity* is the lowercase hex of PPID (32 characters).

5.4.10 PCS collateral lookup. The *collateral key* of a URL is the URL with
the query parameter `tcbEvaluationDataNumber` removed, the remaining
parameters sorted by name, and the whole string lowercased; responses are
indexed by key, a later response for the same key replacing an earlier
one. A required response that is absent, or whose `body_base64` is absent or
empty, is `QUOTE_COLLATERAL_INVALID`. The required responses are: the TCB
info at
`https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=<fmspc hex>`;
the QE identity at
`https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity`;
the PCK CRL at
`https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der`;
and the root CA CRL at the first `cRLDistributionPoints` URI of the Intel
root (4.3) that has a response. Choice: the root CRL URL is the trusted
root's own distribution point.

5.4.11 Issuer chains. The TCB info response MUST carry exactly one header
named `Tcb-Info-Issuer-Chain`, the QE identity one `Sgx-Enclave-Identity-Issuer-Chain`,
the PCK CRL one `Sgx-Pck-Crl-Issuer-Chain` (names compared
case-insensitively; a name present more than once, more than one value, or an
empty value is a violation), whose value is URL-percent-decoded (`+` read as
space) PEM text of exactly two `CERTIFICATE` blocks that parse under 3.8.4
(`QUOTE_COLLATERAL_INVALID`). For the two *statement issuer chains* (TCB
info, QE identity) the first block is the *statement signing certificate*,
which MUST have subject CN `Intel SGX TCB Signing`, and the second the
*statement root*, which MUST have subject CN `Intel SGX Root CA`, both
`ecdsa-with-SHA256` (`QUOTE_COLLATERAL_INVALID`). The PCK CRL issuer chain
is not used beyond this rule: the PCK CRL is verified against the PCK CA of
the quote's own chain (5.4.12).

5.4.12 The CRLs.

5.4.12.1 Both CRL bodies MUST parse under 3.8.5; the root CA CRL MUST verify
(3.8.5) against the Intel root and the PCK CRL against the PCK CA in every
condition of 3.8.5 other than the window (`QUOTE_COLLATERAL_INVALID`).

5.4.12.2 `now` MUST lie inside each CRL's `[thisUpdate, nextUpdate]`
(`QUOTE_COLLATERAL_EXPIRED`).

5.4.12.3 The PCK CA's serial MUST NOT be revoked by the root CA CRL and the
leaf's serial MUST NOT be revoked by the PCK CRL (`QUOTE_REVOKED`).

5.4.13 Statement signatures.

5.4.13.1 A statement response body MUST parse under 3.1 as an object with
exactly two members, `tcbInfo` (TCB info) or `enclaveIdentity` (QE identity)
and `signature`, the latter hex of either case of 64 bytes
(`QUOTE_COLLATERAL_INVALID`). The *signed bytes* are the exact bytes of the
statement member's value inside the body (as 5.2.6).

5.4.13.2 For each statement, chain verification (3.8.4) of `[signing, root]`
against the Intel root at `now` MUST succeed (`QUOTE_CHAIN_INVALID`), except
as 5.4.13.3 says; the signing certificate's `keyUsage`, when present, MUST
include `digitalSignature` or `nonRepudiation` (`QUOTE_CHAIN_INVALID`).

5.4.13.3 When the only failing condition of 5.4.13.2's chain verification is
a validity period the code is `QUOTE_COLLATERAL_EXPIRED`.

5.4.13.4 The signing certificate's serial MUST NOT be revoked by the root CA
CRL (`QUOTE_REVOKED`).

5.4.13.5 The `signature`, as raw `r || s`, MUST verify under the signing
certificate's key as ECDSA P-256 over `H(signed bytes)`
(`QUOTE_SIGNATURE_INVALID`).

5.4.14 TCB info ([PCS] TCB info v3): members read from `tcbInfo`, unlisted
members ignored, every listed member required unless marked optional
(`QUOTE_COLLATERAL_INVALID`): `id` (string) MUST equal `TDX`; `version`
(integer) 3; `issueDate` and `nextUpdate` RFC 3339 instants; `fmspc` and
`pceId` hex of either case of 6 and 2 bytes; `tcbType` (integer, optional)
MUST be 0 when present; `tcbEvaluationDataNumber` a non-negative integer;
`tdxModule` `{ "mrsigner": hex(48), "attributes": hex(8), "attributesMask": hex(8) }`
(hex of either case); `tdxModuleIdentities` (array, optional; absent reads as
empty) of `{ "id": string, "mrsigner": hex(48), "attributes": hex(8), "attributesMask": hex(8), "tcbLevels": array }`
whose `tcbLevels` elements are
`{ "tcb": { "isvsvn": integer 0..2^32-1 }, "tcbDate": string, "tcbStatus": string, "advisoryIDs"?: array }`;
`tcbLevels` a non-empty array of
`{ "tcb": { "sgxtcbcomponents": [ { "svn": 0..255, "category"?: string, "type"?: string } ... ], "tdxtcbcomponents": [ same ], "pcesvn": 0..65535 }, "tcbDate": string, "tcbStatus": string, "advisoryIDs"?: array of strings }`.
Every `tcbStatus` MUST be one of `UpToDate`, `SWHardeningNeeded`,
`ConfigurationNeeded`, `ConfigurationAndSWHardeningNeeded`, `OutOfDate`,
`OutOfDateConfigurationNeeded`, `Revoked` (`QUOTE_COLLATERAL_INVALID`). Every
hex member of a PCS body is compared as decoded bytes.

5.4.15 QE identity ([PCS] enclave identity v2): members read from
`enclaveIdentity`, unlisted members ignored, every listed member required
(`QUOTE_COLLATERAL_INVALID`): `id` (string) MUST equal `TD_QE`; `version`
(integer) 2; `issueDate`, `nextUpdate`, `tcbEvaluationDataNumber` as 5.4.14;
`miscselect` and `miscselectMask` hex of either case of 4 bytes;
`attributes` and `attributesMask` hex of 16 bytes; `mrsigner` hex of 32
bytes; `isvprodid` integer 0..65535; `tcbLevels` a non-empty array of
`{ "tcb": { "isvsvn": integer 0..2^32-1 }, "tcbDate": string, "tcbStatus": string, "advisoryIDs"?: array }`
with `tcbStatus` as 5.4.14.

5.4.17 For each statement `now` MUST lie inside `[issueDate, nextUpdate]`
(`QUOTE_COLLATERAL_EXPIRED`).

5.4.18 The QE report signature (5.4.5), as raw `r || s`, MUST verify under
the PCK leaf's key as ECDSA P-256 over `H(QE report bytes)`
(`QUOTE_SIGNATURE_INVALID`). The QE report's REPORTDATA MUST equal
`H(attestation key || QE authentication data) || zeros(32)`
(`QUOTE_SIGNATURE_INVALID`). The quote signature, as raw `r || s`, MUST
verify under the attestation key (the uncompressed point `0x04 || x || y`,
which MUST be on P-256) as ECDSA P-256 over `H(quote[0 .. 632))`
(`QUOTE_SIGNATURE_INVALID`).

5.4.19 TD body against the TCB info: the PCK FMSPC bytes MUST equal the
decoded `tcbInfo.fmspc` and PCEID likewise `pceId` (`QUOTE_TCB_STATUS`);
MRSIGNERSEAM MUST equal `tdxModule.mrsigner` and
`SEAMATTRIBUTES AND attributesMask` MUST equal `tdxModule.attributes`
(`QUOTE_TCB_STATUS`).

5.4.20 TCB level. Let `cpu` be the sixteen PCK TCB components (5.4.9),
`pce` the PCK PCESVN and `tee` TEE_TCB_SVN. A level *matches* when
`sgxtcbcomponents` has exactly 16 elements and `cpu[i] >= svn[i]` for every
`i`; `pce >= pcesvn`; `tdxtcbcomponents` has exactly 16 elements and
`tee[i] >= svn[i]` for every `i >= from`, where `from` is 2 when `tee[1] > 0`
and 0 otherwise. The *platform level* is the first matching element of
`tcbLevels` in array order; none is `QUOTE_TCB_STATUS`. When `tee[1] > 0`
the *module identity* is the element of `tdxModuleIdentities` whose `id`
equals `"TDX_" || hex(tee[1])` (exactly two uppercase hex digits, so
`TDX_03`, `TDX_0A`), which MUST exist; its `mrsigner` MUST equal
MRSIGNERSEAM and `SEAMATTRIBUTES AND attributesMask` equal its `attributes`;
the *module level* is the first of its `tcbLevels` with `isvsvn <= tee[0]`,
which MUST exist (`QUOTE_TCB_STATUS`).

5.4.21 The platform level's `tcbStatus` MUST equal `UpToDate`, and so MUST
the module level's when one applies (`QUOTE_TCB_STATUS`). Choice: only
`UpToDate`; `advisoryIDs` are never read.

5.4.22 QE report against the QE identity: `MISCSELECT AND miscselectMask`
MUST equal `miscselect` (as `LE32` values); `ATTRIBUTES AND attributesMask`
MUST equal `attributes` (16 bytes); MRSIGNER MUST equal `mrsigner`; ISVPRODID
MUST equal `isvprodid`; the *QE level* is the first element of `tcbLevels`
with `isvsvn <= ISVSVN`, which MUST exist and whose `tcbStatus` MUST equal
`UpToDate` (`QUOTE_TCB_STATUS`).

5.4.23 The quote's *evaluation number* is
`min(tcbInfo.tcbEvaluationDataNumber, enclaveIdentity.tcbEvaluationDataNumber)`.

5.4.24 On passing 5.4 the quote is authenticated: platform `tdx`, identity
5.4.9, measurement `{ MRTD, RTMR0, RTMR1, RTMR2, RTMR3 }`, the evaluation
number, and the collateral deadline 4.6.3.

### 5.5 Policy assembly and validation

5.5.1 Assembly resolves every value the quote must attest before any
comparison; a value that cannot be resolved rejects and no partial policy is
ever applied.

5.5.2 Machine lookup.

5.5.2.1 The platform identity (5.3.16 or 5.4.9) MUST be a key of the
artifact's `machines` (`POLICY_NOT_ENDORSED`).

5.5.2.2 The named policy's `platform` MUST equal the quote's platform
(`POLICY_PLATFORM_MISMATCH`). The *policy* is that entry's `sev_snp` or
`tdx` block.

5.5.3 SEV-SNP product rules. For a Genoa quote the policy MUST have no
`fmc_spl` in either TCB and `iommu_write_safe` false; for a Turin quote both
`fmc_spl` MUST be present and `iommu_write_safe` MUST be true; in both TCBs
every level other than `ucode_spl` MUST be at most 127
(`POLICY_UNRESOLVED`). The policy's `minimum_tcb` and `minimum_launch_tcb`
compose under the product line's layout (5.3.17) with `fmc_spl` as `fmcSPL`
and absent levels 0.

5.5.5 Code measurement. Release profile: 5.2.11 (SEV-SNP: `launch`; TDX:
`rtmr1`, `rtmr2`). Config profile: SEV-SNP `launch` = `snp_launch.measurement`;
TDX all five registers of `tdx_launch` (5.2.30). Each register string decodes
to 48 bytes (`POLICY_UNRESOLVED`).

5.5.6 Pins. When pinned registers (3.6.3) are given their platform MUST equal
the quote's (`POLICY_PIN_CONFLICT`); for each pinned register: when the code
measurement fixes it the two MUST be equal (`POLICY_PIN_CONFLICT`), otherwise
the pin fixes it.

5.5.7 Release-profile TDX platform registers. Let `shape` be the code
shape (5.2.11), `mrtd` and `rtmr0` the quote's registers as lowercase hex.
Among the `platform_measurements` of the policy, in array order, a
measurement `m` is a *candidate* when `m.shape` satisfies `shape`:
`m.shape.cpus == shape.cpus`, `memory_mb` equal, `disks` equal, and `gpus`
equal whenever `m.shape.gpus` is present (a measurement without `gpus`
matches any count). There MUST be at least one candidate
(`POLICY_UNRESOLVED`). The *resolved measurement* is the first candidate with
`m.mrtd == mrtd` and `m.rtmr0 == rtmr0`; none is `POLICY_UNRESOLVED`. Then
`MRTD` = `m.mrtd` and `RTMR0` = `m.rtmr0` unless a pin fixed them, and
`RTMR3` = `zeros(48)` unless a pin fixed it.

5.5.8 HOST_DATA and MRCONFIGID. Release profile: the SEV-SNP expected
HOST_DATA is the policy's `host_data`; the TDX expected MRCONFIGID is
`zeros(48)`. Config profile: the SEV-SNP expected HOST_DATA is the config
digest (5.2.36) and the TDX expected MRCONFIGID is the config digest
followed by `zeros(16)`.

5.5.9 Completeness. Every register of the platform (SEV-SNP: `launch`; TDX:
MRTD, RTMR0, RTMR1, RTMR2, RTMR3) MUST now be fixed (`POLICY_UNRESOLVED`);
the result is the *expected measurement* (2.1.11).

5.5.10 The *expected REPORT_DATA* is 5.1.5. Assembly uses the quote
authenticated from this document's own `cpu_evidence` and no other (a port
MUST NOT expose an entry point that pairs a document with another quote).

#### SEV-SNP validation

5.5.11 The rules 5.5.12 to 5.5.24 apply to an SEV-SNP quote, in this order.

5.5.12 GUEST_SVN MUST be >= `minimum_guest_svn` (`POLICY_FLOOR`).

5.5.13 Guest policy.

5.5.13.1 `(ABI_MAJOR << 8) | ABI_MINOR` of POLICY MUST be >= the same of
`minimum_abi_version` (`POLICY_FLOOR`).

5.5.13.2 The bits SMT, MIGRATE_MA, DEBUG, SINGLE_SOCKET, CXL_ALLOW,
MEM_AES_256_XTS, RAPL_DIS, CIPHERTEXT_HIDING_DRAM, PAGE_SWAP_DISABLE MUST each
equal the corresponding `guest_policy` member (`POLICY_FIELD_MISMATCH`).
Choice: equality on every bit, DEBUG included.

5.5.14 REPORT_DATA MUST equal the expected REPORT_DATA
(`POLICY_REPORT_DATA_MISMATCH`).

5.5.15 HOST_DATA, FAMILY_ID and IMAGE_ID MUST equal the expected HOST_DATA
(5.5.8), `family_id` and `image_id` (`POLICY_FIELD_MISMATCH`).

5.5.16 MEASUREMENT MUST equal the expected `launch`
(`POLICY_MEASUREMENT_MISMATCH`).

5.5.17 TCB. With REPORTED_TCB, CURRENT_TCB, COMMITTED_TCB and LAUNCH_TCB
decomposed under the product line's layout (5.3.17) and `cert` the VCEK TCB
(5.3.12) (`POLICY_FLOOR`): if `permit_provisional_firmware` is false,
`COMMITTED_TCB == CURRENT_TCB`; otherwise `COMMITTED_TCB <= CURRENT_TCB` and
`minimum_tcb <= COMMITTED_TCB`; `minimum_launch_tcb <= LAUNCH_TCB`;
`REPORTED_TCB == cert`; `cert <= CURRENT_TCB`; `minimum_tcb <= REPORTED_TCB`.
Choice: under provisional firmware the committed level is also floored.

5.5.18 Versions (`POLICY_FLOOR`): CURRENT_BUILD >= `minimum_build`;
`(CURRENT_MAJOR << 8) | CURRENT_MINOR` >= the same of `minimum_api_version`.
If `permit_provisional_firmware` is false: COMMITTED_BUILD == CURRENT_BUILD
and `(COMMITTED_MAJOR, COMMITTED_MINOR) == (CURRENT_MAJOR, CURRENT_MINOR)`;
otherwise COMMITTED_BUILD <= CURRENT_BUILD, the committed version <= the
current version, COMMITTED_BUILD >= `minimum_build` and the committed version
>= the minimum. Choice: as 5.5.17.

5.5.19 PLATFORM_INFO bits 0..7 (5.3.6) MUST each equal the corresponding
`platform_info` member, and bits 63:8 MUST be zero (`POLICY_FIELD_MISMATCH`).

5.5.20 Mitigation vectors: `LAUNCH_MIT_VECTOR AND minimum_launch_mitigation_vector`
MUST equal `minimum_launch_mitigation_vector`, and likewise for
CURRENT_MIT_VECTOR and `minimum_current_mitigation_vector` (`POLICY_FLOOR`).
Both vectors are read from their bytes for every version (zero below
version 5 by 5.3.4, so a non-zero minimum rejects such a report).

5.5.21 VMPL MUST equal `vmpl` (`POLICY_FIELD_MISMATCH`).

5.5.22 CHIP_ID MUST equal the VCEK HWID when it is 64 bytes, or its first 8
bytes MUST equal the HWID when it is 8 bytes (`POLICY_SIGNER`). Choice: the
comparison is on the HWID's width.

5.5.23 Signer: AUTHOR_KEY_EN MUST be 0, ID_KEY_DIGEST and AUTHOR_KEY_DIGEST
MUST be all zeros (`POLICY_SIGNER`); ID-block launches are unsupported
(5.2.15 already rejects a policy requiring them).

5.5.24 REPORT_ID and REPORT_ID_MA are not compared (7.2.4).

#### TDX validation

5.5.25 The rules 5.5.27 to 5.5.32 apply to a TDX quote, in this order.

5.5.27 The quote's QE vendor id MUST equal `qe_vendor_id`; MRSEAM
`mr_seam`; TDATTRIBUTES `td_attributes`; XFAM `xfam`; MRCONFIGID the
expected MRCONFIGID (5.5.8); MROWNER and MROWNERCONFIG `zeros(48)`
(`POLICY_FIELD_MISMATCH`).

5.5.28 MRTD, RTMR0, RTMR1, RTMR2 and RTMR3 MUST equal the expected
measurement (`POLICY_MEASUREMENT_MISMATCH`).

5.5.29 REPORTDATA MUST equal the expected REPORT_DATA
(`POLICY_REPORT_DATA_MISMATCH`).

5.5.30 Every byte `i` of TEE_TCB_SVN MUST be >= byte `i` of
`minimum_tee_tcb_svn` (`POLICY_FLOOR`).

5.5.31 Fixed masks, with XFAM and TDATTRIBUTES read as `LE64`: XFAM MUST have
bits 0 and 1 set and no bit outside `0x0006DBE7`; TDATTRIBUTES MUST have no
bit outside `{ 0, 28, 30, 63 }` (`POLICY_FIELD_MISMATCH`).

5.5.32 The evaluation number (5.4.23) MUST be >=
`minimum_tcb_evaluation_data_number` (`POLICY_FLOOR`).

### 5.6 Channel binding

5.6.1 There MUST be a `crypto_material` item with `id` `tls` and format
`https://tinfoil.sh/key/spki-fp-sha256/v1` (`ENVELOPE_KEY_MISSING`). Its
`data` is the *TLS key fingerprint*: the lowercase hex SHA-256 of the DER
`SubjectPublicKeyInfo` of the enclave's TLS certificate (EHBP `SPEC.md` binds
its session to the same SPKI); comparing it to a presented certificate is the
caller's (1.1.2). Choice: both keys are required, after the policy layer and
only in a full verification, under envelope-layer codes.

5.6.2 There MUST be an item with `id` `hpke` and format
`https://tinfoil.sh/key/x25519-hpke/v1` (`ENVELOPE_KEY_INVALID`). Its `data`
is the *HPKE public key*: 32 bytes, the raw X25519 public key of RFC 7748
used as the EHBP server key (EHBP `SPEC.md` section 3); whether the bytes
are a valid X25519 point is not checked (every 32-byte string is one).

5.6.3 Both are bound to the hardware only through 5.1.4, 5.1.5 and 5.5.14 or
5.5.29: the section bytes carrying them hash into the REPORT_DATA the
authenticated quote signed. No other binding (DNS names, certificate
extensions, `/.well-known/tinfoil-certificate`) exists in v3 and a verifier
MUST NOT consult one.

5.6.4 Every other `crypto_material` item is reported as sent and never
interpreted (3.3.4).

### 5.7 Freshness

5.7.1 Let `maxAge` be 3.6.4 and `skew` 300 s.

5.7.2 A witness log time `t` (5.2.19).

5.7.2.1 `t` MUST satisfy `t <= now + skew` (`FRESHNESS_FUTURE`).

5.7.2.2 `t` MUST satisfy `now - t <= maxAge` (`FRESHNESS_STALE`). A time
exactly `maxAge` old is accepted.

5.7.3 An approval time `t` (5.2.22).

5.7.3.1 `t` MUST satisfy `t <= now + skew` (`FRESHNESS_FUTURE`).

5.7.3.2 `t` MUST satisfy `t >= now - maxAge` (`FRESHNESS_STALE`).

5.7.4 The freshness deadline is 5.2.35; it is derived from authenticated
times only and never from `now`. Re-verifying the same document later does
not move it.

5.7.5 The *expiry* reported in 5.8.2 is `min(freshness deadline, collateral deadline)`.

5.7.6 The document's nonce binding (5.1.3, 5.5.14, 5.5.29) is what proves
the quote was produced for this request; no timestamp inside the document is
trusted for that.

### 5.8 Outputs

5.8.1 A successful verification returns: the platform (`sev-snp` or `tdx`);
the *enclave measurement* (every register the quote attested, 5.3.18 or
5.4.24); the expected measurement (5.5.9) and the code measurement (5.5.5,
with unfixed registers marked); the `crypto_material` items as sent, with
the TLS key fingerprint and the HPKE public key selected by 5.6.1 and 5.6.2;
the expiry (5.7.5) and the verification time `now`.

5.8.2 The expiry is an instant; a caller MUST stop authorizing new requests
at or after it and verify again.

5.8.3 The identities: release profile: the code artifact `{ repo, tag, commit, subjectName, digest }`
(5.2.5); config profile: the config `{ name, digest, endorsement reference, signing key hint, registry id, approval time }`
and the runtime artifact. The release profile's *code digest* and *code tag*
are the code artifact's; the config profile's are the runtime artifact's.

5.8.4 Nothing in a result is derived from the document's unverified members:
`repo` and `tag` hints of collateral entries, `challenge` values and
`device_evidence` items are never reported as facts.

## 6. Error classes

6.1.1 Every failure of a rule in sections 3 to 5 is assigned exactly one of
the following codes, the one named by the failing rule, with 5.0.1 selecting
the rule; a numbered rule or sub-rule names exactly one code.
Implementations MUST expose the code programmatically as a typed value named
after it in the language's casing (as EHBP `SPEC.md` 5.5 prescribes) and
format the message as `<CODE>: <detail>`. The detail is diagnostic and never
asserted.

6.1.2 The list is append-only once published: codes are never renamed or
removed. The usage errors `INVALID_INPUT` (a malformed caller input, 3.5 to
3.7, 4.1.3, or a malformed embedded root) and `INTERNAL` (5.0.4) are not
verification results and carry no layer.

6.1.3 Sigstore nesting. Choice: a failure of the Sigstore core is
`PROVENANCE_BUNDLE`, one code, whose message is
`PROVENANCE_BUNDLE: <bundle kind>: <SIGSTORE_CODE>: <detail>` and whose
typed value carries the Sigstore code as its *cause*. The bundle kinds are `code`, `platform`, `witness`, `config`, `runtime`, `container`,
`freshness`.

6.1.4 The layer of a code is given in the third column; the second column
lists every rule that names the code.

| Code | Rules | Layer |
| --- | --- | --- |
| `ENVELOPE_INVALID` | 3.2.1, 3.2.3.1, 3.2.4, 3.2.6, 3.2.7, 3.2.10, 3.3.1, 3.3.3, 3.3.4, 3.3.7.1 | envelope |
| `ENVELOPE_UNSUPPORTED_FORMAT` | 3.2.2, 3.2.3.2, 3.2.5, 3.2.8, 3.3.2, 3.3.7.2 | envelope |
| `ENVELOPE_NONCE_MISMATCH` | 5.1.3 | envelope |
| `ENVELOPE_HASH_MISMATCH` | 5.1.4 | envelope |
| `ENVELOPE_REPORT_DATA_MISMATCH` | 5.1.6 | envelope |
| `ENVELOPE_KEY_MISSING` | 5.6.1 | envelope |
| `ENVELOPE_KEY_INVALID` | 5.6.2 | envelope |
| `COLLATERAL_INVALID` | 3.4.1 to 3.4.4 | envelope |
| `COLLATERAL_CONFLICT` | 3.4.5, 3.4.6 | envelope |
| `PROVENANCE_COLLATERAL_MISSING` | 5.2.7, 5.2.12.1, 5.2.17, 5.2.24.1, 5.2.30.1, 5.2.32.2, 5.2.33.1, 5.2.34.1 | provenance |
| `PROVENANCE_PIN_MISMATCH` | 3.6.2, 5.2.26.2 | provenance |
| `PROVENANCE_BUNDLE` | 5.2.1 (named there for the calls of 5.2.2 and 5.2.3 too; nested, 6.1.3) | provenance |
| `PROVENANCE_IDENTITY` | 5.2.5.1, 5.2.9, 5.2.12.3, 5.2.31.2, 5.2.32.4 | provenance |
| `PROVENANCE_SUBJECT` | 5.2.5.2 | provenance |
| `PROVENANCE_STATEMENT` | 5.2.4, 5.2.6, 5.2.10, 5.2.13.1, 5.2.18.1, 5.2.26.1, 5.2.31.1, 5.2.32.3, 5.2.34.2 | provenance |
| `POLICY_ARTIFACT_INVALID` | 5.2.13.2, 5.2.14 to 5.2.16 | provenance |
| `PROVENANCE_ARTIFACT_MISMATCH` | 5.2.12.2, 5.2.18.2, 5.2.29.3, 5.2.30.2, 5.2.33.2, 5.2.34.3 | provenance |
| `PROVENANCE_APPROVAL` | 5.2.21, 5.2.24.2, 5.2.26.3, 5.2.27, 5.2.29.1, 5.2.32.1 | provenance |
| `PROVENANCE_TIMESTAMP` | 5.2.22, 5.2.29.2 | provenance |
| `PROVENANCE_REGISTRY_CERTIFICATE` | 5.2.25 | provenance |
| `FRESHNESS_MISSING` | 5.2.19 | provenance |
| `FRESHNESS_FUTURE` | 5.7.2.1, 5.7.3.1 | provenance |
| `FRESHNESS_STALE` | 5.7.2.2, 5.7.3.2 | provenance |
| `QUOTE_COLLATERAL_MISSING` | 5.3.1.1, 5.4.1 | quote |
| `QUOTE_INVALID` | 5.3.2, 5.3.4, 5.3.6, 5.3.17, 5.4.2, 5.4.3.2, 5.4.5, 5.4.7.1 | quote |
| `QUOTE_UNSUPPORTED` | 5.3.3, 5.3.5.1, 5.3.7, 5.4.3.1 | quote |
| `QUOTE_COLLATERAL_INVALID` | 5.3.1.2, 5.3.9, 5.3.10, 5.3.12, 5.3.13.1, 5.4.7.2, 5.4.8.3, 5.4.9 to 5.4.11, 5.4.12.1, 5.4.13.1, 5.4.14, 5.4.15 | quote |
| `QUOTE_CHAIN_INVALID` | 5.3.11.1, 5.4.8.1, 5.4.13.2 | quote |
| `QUOTE_COLLATERAL_EXPIRED` | 5.3.11.2, 5.3.13.2, 5.4.8.2, 5.4.12.2, 5.4.13.3, 5.4.17 | quote |
| `QUOTE_REVOKED` | 5.3.14, 5.4.12.3, 5.4.13.4 | quote |
| `QUOTE_SIGNATURE_INVALID` | 5.3.15, 5.4.13.5, 5.4.18 | quote |
| `QUOTE_IDENTITY_INVALID` | 5.3.5.2 | quote |
| `QUOTE_TCB_STATUS` | 5.4.19 to 5.4.22 | quote |
| `POLICY_NOT_ENDORSED` | 5.5.2.1 | policy |
| `POLICY_PLATFORM_MISMATCH` | 5.5.2.2 | policy |
| `POLICY_UNRESOLVED` | 5.5.3, 5.5.5, 5.5.7, 5.5.9 | policy |
| `POLICY_PIN_CONFLICT` | 5.5.6 | policy |
| `POLICY_REPORT_DATA_MISMATCH` | 5.5.14, 5.5.29 | policy |
| `POLICY_MEASUREMENT_MISMATCH` | 5.5.16, 5.5.28 | policy |
| `POLICY_FIELD_MISMATCH` | 5.5.13.2, 5.5.15, 5.5.19, 5.5.21, 5.5.27, 5.5.31 | policy |
| `POLICY_FLOOR` | 5.5.12, 5.5.13.1, 5.5.17, 5.5.18, 5.5.20, 5.5.30, 5.5.32 | policy |
| `POLICY_SIGNER` | 5.5.22, 5.5.23 | policy |
| `INVALID_INPUT` | 3.5.1, 3.6.1, 3.6.3, 3.6.5, 3.6.6, 4.1.3 | none (usage error) |
| `INTERNAL` | 5.0.4 | none (usage error) |

6.1.5 Codes are distinct strings; a Dafny lemma
(`Spec_6_1_5_CodesAreDistinct`) pins the list as the Sigstore and EHBP cores
do.

6.1.6 Conformance mapping. The tinfoil-conformance v3 adapters report one
coarse code per layer; a port's adapter maps every code of this list to the
coarse code of its layer: `ENVELOPE_REJECTED` (envelope),
`PROVENANCE_REJECTED` (provenance), `QUOTE_REJECTED` (quote),
`POLICY_REJECTED` (policy).

## 7. Security considerations and limitations

7.1.1 What a successful verification proves: a report or quote signed by a
key that chains to the pinned AMD or Intel root, for a machine whose identity
the Tinfoil-signed platform endorsements list, running firmware and a TD or
guest configuration that machine's policy allows, whose launch measurement
(and, for TDX, every runtime register) equals what a Tinfoil-endorsed
release or runtime fixes, and whose REPORT_DATA commits to the caller's nonce
and to the exact bytes of the sections that carry the channel keys; every
endorsement was signed by the stated GitHub workflow identity (or Tinfoil
key) and logged, and was witnessed or approved within `maxAge` of `now`.

7.1.2 Fail-closed costs. A reserved bit set, an unknown policy member, a
collateral statement with a status other than `UpToDate`, an extra SCT from
a known log, a dual-logged bundle with a log the root does not list, or a
Processor-CA PCK chain is rejected even where a vendor library would accept
it. NOTES section 3 lists where this specification accepts more or less than
each reference verifier.

7.1.3 Trust anchors are embedded and a production build exposes no input
that replaces them (4.1.2, 4.2.3, 4.3.2); the conformance inputs
(`sigstore_trusted_root_json_b64`, `amd_root_ca_pem`, `ask_pem`,
`intel_sgx_root_pem`) exist only in conformance builds.

7.2.1 Not verified: revocation beyond the included lists. The AMD CRL and
the two Intel CRLs are checked at `now` and only against the serials they
list; AMD revokes by TCB, not by VCEK serial, so a compromised VCEK is caught
by the TCB floors, not by the CRL. OCSP is not consulted. The Sigstore
root's `validFor` windows are the only revocation-like input for Fulcio,
Rekor and TSA keys (`sigstore/SPEC.md` 7.2.3).

7.2.2 Not verified: trust-material freshness. The Sigstore root, the AMD
chains, the Intel root and the Tinfoil signing key are pinned at build time;
TUF, the AMD KDS and Intel's certificate service are never contacted
(`sigstore/SPEC.md` 7.2.1). A rotated or compromised anchor is handled by a
release of the verifier.

7.2.3 Not verified: Intel advisories. `advisoryIDs` of a TCB level are not
read; a platform whose level is `UpToDate` is accepted regardless. A TDX
module whose `tdxModuleIdentities` entry is absent fails closed.

7.2.4 Not verified: REPORT_ID, REPORT_ID_MA (random per guest; MIGRATE_MA is
policy-fixed to the endorsed value), the TDX header user data (a QE-written
platform identifier), MRENCLAVE of the QE (the QE identity binds MRSIGNER and
ISVPRODID instead), the `stack` member of a platform measurement, and every
`crypto_material` item other than `tls` and `hpke`.

7.2.5 Not verified: device evidence. NVIDIA GPU evidence items and
`nvidia-gpu/v1` collateral are parsed for shape (3.3.7, 3.4.3) and never
appraised; a policy cannot yet require a device, so none is checked. A
future revision adds a device step between 5.5 and 5.6.

7.2.6 Not supported: caller-embedded reference values (an embedded config,
runtime manifest or platform artifact that replaces an endorsement) and
caller authorizer callbacks. A port that offers them does so in its shim and
reports the provenance step as skipped; the Dafny core only verifies
endorsements.

7.2.7 Rollback. Several platform measurements, and several policies over
time, are legitimately endorsed during upgrades; this specification enforces
no high-water mark beyond the TCB floors. The freshness windows bound how
long an endorsement can be replayed after it is withdrawn.

7.2.8 The verification time is the caller's. An earlier `now` accepts
collateral that has since expired or been revoked; a caller that appraises an
archived document MUST authenticate the instant it supplies.

## 8. Conformance

8.1.1 As `docs/core.md` section 3 does for EHBP, every numbered rule that
the Dafny core decides is pinned by a lemma `Att_<section>_<slug>` of
`verifier/dafny/spec_rules.dfy` (to be written), and every rule about native
glue (DER parsing beyond the core, the primitives of NOTES section 5) by a
fixture of `verifier/fixtures/`. A test checks that each rule number names an
existing lemma or fixture.

8.1.2 Rules decided entirely inside the Sigstore core (`PROVENANCE_BUNDLE`
failures) are pinned there; this core's lemmas cover what it hands over
(5.2.1 to 5.2.3) and what it checks on top.

8.1.3 The tinfoil-conformance v3 groups map onto this document as follows;
NOTES section 6 lists every fixture with the rule that decides it.

| Group | Stage | Rules |
| --- | --- | --- |
| `envelope` | `v3-check-envelope` | 3.1 to 3.4, 5.1 |
| `provenance` | `v3-authenticate-provenance` (code) | 5.2.1, 5.2.4 to 5.2.11 |
| `policy` | `v3-assemble-policy` (platform artifact) | 5.2.12 to 5.2.16 |
| `quote-sev` | `v3-authenticate-quote` | 5.3 |
| `quote-tdx` | `v3-authenticate-quote` | 5.4 |
| `frozen-time` | `v3-authenticate-quote` | 5.3.13 |
| `freshness` | `verify-attestation-v3` | 5.1.3, 5.2.17 to 5.2.19, 5.7 |
| `golden`, `golden-tdx` | `verify-attestation-v3` | 5.5, 5.6 |
| `embedded-roots` | both | 7.1.3 |
| `real-frozen` | `verify-attestation-v3` | the production document; rejects today at 5.2.12.2 (retired publisher) |

8.1.4 The fixture program: `verifier/FIXTURES.md` and `verifier/fixtures.py`
record which v3 fixtures run unchanged and which need the capability inputs
of 7.1.3; NOTES section 7 lists what is not yet fixtured.

## 9. References

- [AMD-ABI] AMD, *SEV Secure Nested Paging Firmware ABI Specification*, publication 56860: Table 23 (ATTESTATION_REPORT), Table 10 (GUEST_POLICY), Table 24 (PLATFORM_INFO), section 2.2 (TCB_VERSION), SIGNER_INFO, VERSION 5 fields (LAUNCH_MIT_VECTOR, CURRENT_MIT_VECTOR).
- [AMD-KDS] AMD, *Versioned Chip Endorsement Key (VCEK) Certificate and KDS Interface Specification*, publication 57230: VCEK certificate profile, the `1.3.6.1.4.1.3704.1.*` extensions, `cert_chain` and `crl` endpoints.
- [TDX-DCAP] Intel, *Intel TDX DCAP: Quote Generation Library and Quote Verification Library*, Appendix A.3 (quote format v4: header, TD report body, signature data, QE report certification data types 6 and 5), A.4 (SGX REPORT).
- [PCK] Intel, *PCK Certificate and CRL Specification*: the SGX extension `1.2.840.113741.1.13.1` and its PPID, TCB, PCEID, FMSPC entries; the Platform and Processor CA profiles.
- [PCS] Intel, *Provisioning Certification Service API* v4: `/tdx/certification/v4/tcb`, `/tdx/certification/v4/qe/identity`, `/sgx/certification/v4/pckcrl`, the TCB info v3 and enclave identity v2 JSON, the issuer-chain response headers.
- [SIGSTORE] `sigstore/SPEC.md` of this repository.
- [EHBP] `SPEC.md` of this repository (HPKE server key, X25519).
- [DSSE], [IN-TOTO], RFC 3161, RFC 5280, RFC 5652, RFC 7748, RFC 8785 as cited by [SIGSTORE].
- [GO] tinfoil-go `origin/main`: `verify/document/`, `verify/internal/{endorsement,policy,quote/sev,quote/tdx,crl,runtime}`, `endorsement/{config,freshness}`, `internal/statement`; go-sev-guest `verify/verify.go`, `validate/validate.go`; go-tdx-guest `verify/verify.go`.
- [JS] tinfoil-js `packages/verifier/src`: `document/`, `internal/{endorsement,policy,quote/sev,quote/tdx,sigstore,x509}`, `trust/`.
- [CONF] tinfoil-conformance: `docs/V3_CONFORMANCE_INTERFACE.md`, `docs/SPEC_COVERAGE_V3.md`, `vectors/v3/*`.

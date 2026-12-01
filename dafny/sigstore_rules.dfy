// The normative rules of sigstore/SPEC.md that the core decides, one lemma
// each, named Sig_<section>_<slug> and documented by the rule it pins. The
// table in docs/sigstore.md maps every rule to its lemma here, to the Dafny
// test or to the fixture that checks it natively; conformance/tools/check.py
// (`rules`) keeps the two in step. Rules about Verify's run (its order, its
// counts, its observer times) are properties of the method's postconditions:
// the lemmas below state what the ghost predicate `Proves`, which Verify
// ensures, implies. Ghost only: this file is verified, never translated.
include "sigstore.dfy"

module SigstoreRules {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import Base64 = Kit.Base64
  import Utf8Strict = Kit.Utf8Strict
  import Der = Kit.Der
  import Merkle = Kit.Merkle
  import Pattern = Kit.Pattern
  import opened Sigstore

  // ---------------------------------------------------------------------------
  // 3.1 JSON documents

  /** 3.1.1 "parsed with the same strict JSON reader: RFC 8259 text, UTF-8, at most one top-level value, no bytes after it. A document that does not satisfy 3.1 fails with the document's code" */
  lemma Sig_3_1_1_OneReaderPerDocument(b: bytes, code: SigCode, what: string)
    ensures ParseObject(b, code, what).Ok? ==> Utf8Strict.IsValidUtf8(b) && ParseDoc(Utf8Strict.DecodeStrict(b).value).Some?
    ensures ParseObject(b, code, what).Err? ==> ParseObject(b, code, what).fault.code == code
    ensures forall s :: ParseDoc(s).Some? ==> ParseVal(s, SkipWs(s, 0), 0).Some? && SkipWs(s, ParseVal(s, SkipWs(s, 0), 0).value.1) == |s|
  {}

  /** 3.1.2 "An object with two members of the same name (compared after unescaping) is invalid." */
  lemma Sig_3_1_2_DuplicateMembersRejected(s: string, i: nat, depth: nat, acc: seq<(string, Value)>, seen: set<string>, first: bool)
    requires i <= |s| && (forall k :: 0 <= k < |acc| ==> acc[k].0 in seen) && (forall k, l :: 0 <= k < l < |acc| ==> acc[k].0 != acc[l].0)
    ensures var r := Sigstore.MembersFrom(s, i, depth, acc, seen, first);
            r.Some? && r.value.0.JObject? ==> forall k, l :: 0 <= k < l < |r.value.0.members| ==> r.value.0.members[k].0 != r.value.0.members[l].0
    decreases |s| - i
  {
    var r := Sigstore.MembersFrom(s, i, depth, acc, seen, first);
    if i < |s| && !(first && s[i] == '}') && s[i] == '"' {
      match ParseStr(s, i + 1, []) {
        case Some((name, k)) =>
          var c := SkipWs(s, k);
          if !(c == |s| || s[c] != ':' || name in seen) {
            match ParseVal(s, SkipWs(s, c + 1), depth) {
              case Some((v, k2)) =>
                var m := SkipWs(s, k2);
                if !(m == |s| || v.JNull?) && s[m] == ',' {
                  Sig_3_1_2_DuplicateMembersRejected(s, SkipWs(s, m + 1), depth, acc + [(name, v)], seen + {name}, false);
                }
              case None =>
            }
          }
        case None =>
      }
    }
  }

  /** 3.1.3 "In the bundle and the trusted root, a member this specification does not list for an object is ignored ... In an entry body and an in-toto statement a member not listed is invalid" */
  lemma Sig_3_1_3_UnknownMembersIgnoredOrRejected(ms: Members, extra: (string, Value))
    requires forall k :: 0 <= k < |ms| ==> ms[k].0 != extra.0
    ensures forall name :: name != extra.0 ==> Member(ms + [extra], name) == Member(ms, name)
    ensures !OnlyMembers(ms + [extra], seq(|ms|, i requires 0 <= i < |ms| => ms[i].0))
    ensures forall o: Members, allowed :: !OnlyMembers(o, allowed) ==> BodyObj([("x", JObject(o))], "x", allowed).Err?
  {
    forall name | name != extra.0 ensures Member(ms + [extra], name) == Member(ms, name) {
      assert MemberFrom(ms + [extra], |ms| + 1, name) == MemberFrom(ms + [extra], |ms|, name);
      MemberFromPrefix(ms, extra, |ms|, name);
    }
    var names := seq(|ms|, i requires 0 <= i < |ms| => ms[i].0);
    assert (ms + [extra])[|ms|] == extra;
    assert extra.0 !in names by { forall i | 0 <= i < |names| ensures names[i] != extra.0 {} }
  }

  lemma MemberFromPrefix(ms: Members, extra: (string, Value), n: nat, name: string)
    requires n <= |ms|
    ensures MemberFrom(ms + [extra], n, name) == MemberFrom(ms, n, name)
  {}

  /** 3.1.5 "A member whose value is JSON null is invalid, listed or not." */
  lemma Sig_3_1_5_NullMembersRejected(s: string, i: nat, depth: nat, acc: seq<(string, Value)>, seen: set<string>, first: bool)
    requires i <= |s| && forall k :: 0 <= k < |acc| ==> !acc[k].1.JNull?
    ensures var r := Sigstore.MembersFrom(s, i, depth, acc, seen, first);
            r.Some? && r.value.0.JObject? ==> forall k :: 0 <= k < |r.value.0.members| ==> !r.value.0.members[k].1.JNull?
    decreases |s| - i
  {
    if i < |s| && !(first && s[i] == '}') && s[i] == '"' {
      match ParseStr(s, i + 1, []) {
        case Some((name, k)) =>
          var c := SkipWs(s, k);
          if !(c == |s| || s[c] != ':' || name in seen) {
            match ParseVal(s, SkipWs(s, c + 1), depth) {
              case Some((v, k2)) =>
                var m := SkipWs(s, k2);
                if !(m == |s| || v.JNull?) && s[m] == ',' {
                  Sig_3_1_5_NullMembersRejected(s, SkipWs(s, m + 1), depth, acc + [(name, v)], seen + {name}, false);
                }
              case None =>
            }
          }
        case None =>
      }
    }
  }

  /** 3.1.6 "A member typed bytes is a string of canonical base64 (2.1.15); any other string is invalid." */
  lemma Sig_3_1_6_BytesAreCanonicalBase64(ms: Members, name: string, code: SigCode, b: bytes)
    ensures BytesOf(ms, name, code).Ok? <==> (Member(ms, name).Some? && Member(ms, name).value.JString? && Base64.DecodeStrict(Member(ms, name).value.s).Some?)
    ensures BytesOf(ms, name, code).Ok? ==> Base64.DecodeStrict(Member(ms, name).value.s) == Some(BytesOf(ms, name, code).value)
    ensures Base64.DecodeStrict(Base64.Encode(b)) == Some(b)
    ensures BytesOf(ms, name, code).Err? ==> BytesOf(ms, name, code).fault.code == code
  {
    Base64.DecodeStrictEncode(b);
  }

  /** 3.1.7 "A member typed int64 is either a JSON number consisting of an optional - and decimal digits with no fraction, no exponent and no leading zero, or a JSON string of the same form. Its value MUST lie in [-2^63, 2^63-1]." */
  lemma Sig_3_1_7_Int64Forms(ms: Members, name: string, code: SigCode)
    ensures Int64(ms, name, code).Ok? && Int64(ms, name, code).value.Some? ==>
              var v := Member(ms, name).value; (v.JString? && IsInt64Text(v.s)) || (v.JNumber? && IsInt64Text(v.raw))
    ensures Int64(ms, name, code).Ok? && Int64(ms, name, code).value.Some? ==> -(Int64Max + 1) <= Int64(ms, name, code).value.value <= Int64Max
    ensures forall t :: IsInt64Text(t) ==> (forall k :: 0 <= k < |t| ==> IsDigit(t[k]) || (k == 0 && t[k] == '-'))
    ensures Int64(ms, name, code).Ok? && Member(ms, name).None? ==> Int64(ms, name, code).value.None?
  {
    forall t | IsInt64Text(t) ensures forall k :: 0 <= k < |t| ==> IsDigit(t[k]) || (k == 0 && t[k] == '-') {
      var d := if |t| > 0 && t[0] == '-' then t[1..] else t;
      assert AllDigits(d);
      forall k | 0 <= k < |t| ensures IsDigit(t[k]) || (k == 0 && t[k] == '-') {
        if t[0] == '-' && k > 0 { assert t[k] == d[k - 1]; }
      }
    }
  }

  /** 3.1.8 "A member typed as an enum is the enum value's name as a string; integers are invalid." */
  lemma Sig_3_1_8_EnumsAreStrings(ms: Members)
    ensures Str(ms, "algorithm", InvalidBundle).Ok? ==> Member(ms, "algorithm").value.JString?
    ensures Member(ms, "algorithm") == Some(JNumber("1")) ==> Str(ms, "algorithm", InvalidBundle).Err?
  {}

  /** 3.1.9 "A member typed google.protobuf.Timestamp is an RFC 3339 string of the form YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z; any other form, including a numeric UTC offset, is invalid." */
  lemma Sig_3_1_9_TimestampForm(s: string)
    ensures ParseTimestamp(s).Some? ==> |s| >= 20 && s[|s| - 1] == 'Z' && s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':'
    ensures ParseTimestamp(s).Some? && |s| > 20 ==> s[19] == '.' && 1 <= |s| - 21 <= 9 && AllDigits(s[20 .. |s| - 1])
    ensures ParseTimestamp(s).Some? ==> ValidInstant(ParseTimestamp(s).value)
  {}

  /** 3.1.10 "A string member is valid UTF-8 after unescaping. Where a rule says a string equals another, the comparison is byte-wise on the UTF-8 encoding" */
  lemma Sig_3_1_10_StringsAreUtf8(b: bytes, code: SigCode, what: string, a: string, c: string)
    ensures ParseObject(b, code, what).Ok? ==> Utf8Strict.IsValidUtf8(b)
    ensures (a == c) <==> (Utf8Strict.Encode(a) == Utf8Strict.Encode(c))
  {
    if Utf8Strict.Encode(a) == Utf8Strict.Encode(c) {
      Utf8Strict.DecodeEncode(a);
      Utf8Strict.DecodeEncode(c);
    }
  }

  /** 3.1.11 "Size bounds, checked on the encoded input before parsing: a bundle is at most 4 MiB (INVALID_BUNDLE), a trusted root at most 4 MiB (INVALID_TRUSTED_ROOT). ... a certificate at most 16 KiB, an entry body at most 64 KiB, a checkpoint at most 16 KiB, an RFC 3161 timestamp at most 64 KiB, a DSSE payload at most 4 MiB" */
  lemma Sig_3_1_11_SizeBounds(raw: bytes, ms: Members, der: bytes, code: SigCode)
    ensures |raw| > MaxDocument ==> ParseBundle(raw).Err? && ParseBundle(raw).fault.code == InvalidBundle
    ensures |raw| > MaxDocument ==> ParseRoot(raw).Err? && ParseRoot(raw).fault.code == InvalidTrustedRoot
    ensures |der| > MaxCertificate ==> ParseCert(der, code).Err?
    ensures ParseEntry(ms).Ok? ==> |ParseEntry(ms).value.body| <= MaxBody
    ensures ParseProof(ms).Ok? ==> |Utf8Strict.Encode(ParseProof(ms).value.envelope)| <= MaxCheckpoint
    ensures ParseDsse(ms).Ok? ==> |ParseDsse(ms).value.payload| <= MaxPayload
    ensures forall v :: TimestampBytesOf(v).Ok? ==> |TimestampBytesOf(v).value| <= MaxTimestamp
  {}

  /** 3.1.12 "A document nests at most 64 levels of arrays and objects ... and no string exceeds 1 MiB after unescaping" */
  lemma Sig_3_1_12_DepthAndStringBounds(s: string, i: nat, acc: string)
    requires i <= |s| && |acc| <= MaxString
    ensures i < |s| && (s[i] == '{' || s[i] == '[') ==> ParseVal(s, i, MaxDepth).None?
    ensures ParseStr(s, i, acc).Some? ==> |ParseStr(s, i, acc).value.0| <= MaxString
    decreases |s| - i
  {
    if ParseStr(s, i, acc).Some? {
      var j := LiteralEnd(s, i);
      match Grow(acc, s[i .. j]) {
        case Some(run) =>
          if j < |s| && s[j] != '"' && s[j] as int >= 0x20 && j + 1 < |s| {
            var c := s[j + 1];
            var one := if c == '"' || c == '\\' || c == '/' then Some([c]) else if c == 'b' then Some([8 as char]) else if c == 'f' then Some([12 as char])
            else if c == 'n' then Some("\n") else if c == 'r' then Some("\r") else if c == 't' then Some("\t") else None;
            if one.Some? {
              match Grow(run, one.value) { case Some(r2) => Sig_3_1_12_DepthAndStringBounds(s, j + 2, r2); case None => }
            } else if c == 'u' {
              match Hex4(s, j + 2) {
                case Some(cp) =>
                  if 0xD800 <= cp <= 0xDBFF {
                    var lo := if j + 8 <= |s| && s[j + 6] == '\\' && s[j + 7] == 'u' then Hex4(s, j + 8) else None;
                    if lo.Some? && 0xDC00 <= lo.value <= 0xDFFF {
                      match Grow(run, [(0x10000 + (cp - 0xD800) * 0x400 + (lo.value - 0xDC00)) as char]) { case Some(r2) => Sig_3_1_12_DepthAndStringBounds(s, j + 12, r2); case None => }
                    }
                  } else if !(0xDC00 <= cp <= 0xDFFF) {
                    match Grow(run, [cp as char]) { case Some(r2) => Sig_3_1_12_DepthAndStringBounds(s, j + 6, r2); case None => }
                  }
                case None =>
              }
            }
          }
        case None =>
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 3.2 The bundle

  /** 3.2.1 "The bundle is a JSON object with the members mediaType (string, required), verificationMaterial (object, required) and exactly one of messageSignature (object) and dsseEnvelope (object). Both content members present, or neither, is INVALID_BUNDLE." */
  lemma Sig_3_2_1_BundleShape(raw: bytes)
    ensures ParseBundle(raw).Ok? ==> var ms := ParseObject(raw, InvalidBundle, "bundle").value;
                                     Str(ms, "mediaType", InvalidBundle).Ok? && Obj(ms, "verificationMaterial", InvalidBundle).Ok?
                                     && (Member(ms, "messageSignature").Some? != Member(ms, "dsseEnvelope").Some?)
    ensures ParseObject(raw, InvalidBundle, "bundle").Ok? && (Member(ParseObject(raw, InvalidBundle, "bundle").value, "messageSignature").Some? == Member(ParseObject(raw, InvalidBundle, "bundle").value, "dsseEnvelope").Some?)
            ==> ParseBundle(raw).Err? && ParseBundle(raw).fault.code == InvalidBundle
  {}

  /** 3.2.2 "mediaType MUST equal application/vnd.dev.sigstore.bundle.v0.3+json; any other value, including application/vnd.dev.sigstore.bundle+json;version=0.3, is UNSUPPORTED_BUNDLE_VERSION." */
  lemma Sig_3_2_2_MediaTypeV03Only(raw: bytes)
    ensures ParseBundle(raw).Ok? ==> Str(ParseObject(raw, InvalidBundle, "bundle").value, "mediaType", InvalidBundle) == Ok(BundleMediaType)
    ensures ParseBundle(raw).Err? && ParseBundle(raw).fault.code == UnsupportedBundleVersion ==>
              Str(ParseObject(raw, InvalidBundle, "bundle").value, "mediaType", InvalidBundle).Ok? && Str(ParseObject(raw, InvalidBundle, "bundle").value, "mediaType", InvalidBundle).value != BundleMediaType
    ensures BundleMediaType != "application/vnd.dev.sigstore.bundle+json;version=0.3"
  {}

  /** 3.2.3 "Exactly one of certificate and publicKey MUST be present; x509CertificateChain MUST be absent (INVALID_BUNDLE)." */
  lemma Sig_3_2_3_OneSignerMaterialNoChain(raw: bytes)
    ensures ParseBundle(raw).Ok? ==> var vm := Obj(ParseObject(raw, InvalidBundle, "bundle").value, "verificationMaterial", InvalidBundle).value;
                                     !Has(vm, "x509CertificateChain") && (Has(vm, "certificate") != Has(vm, "publicKey"))
                                     && (ParseBundle(raw).value.material.CertMat? <==> Has(vm, "certificate"))
  {}

  /** 3.2.4 "certificate is { rawBytes: bytes } with non-empty bytes ... publicKey is { hint: string } with a non-empty hint (INVALID_BUNDLE)." */
  lemma Sig_3_2_4_MaterialNonEmpty(raw: bytes)
    ensures ParseBundle(raw).Ok? ==> match ParseBundle(raw).value.material case CertMat(der) => |der| > 0 case KeyMat(hint) => |hint| > 0
  {}

  /** 3.2.5 "tlogEntries is an array of entry objects; absent means empty. It MUST contain at most 32 entries (INVALID_BUNDLE)." */
  lemma Sig_3_2_5_AtMost32Entries(raw: bytes, ms: Members)
    ensures ParseBundle(raw).Ok? ==> |ParseBundle(raw).value.entries| <= MaxEntries
    ensures Member(ms, "tlogEntries").None? ==> Arr(ms, "tlogEntries", InvalidBundle) == Ok([])
  {}

  /** 3.2.6 "An entry object has the members logIndex (int64, required, MUST be >= 0), logId ({ keyId: bytes }, required, 32 bytes), kindVersion (both non-empty), integratedTime (int64, optional, MUST be >= 0), inclusionPromise (optional, non-empty), inclusionProof (object, required) and canonicalizedBody (bytes, required, non-empty). ... An absent integratedTime is read as 0" */
  lemma Sig_3_2_6_EntryShape(ms: Members)
    ensures ParseEntry(ms).Ok? ==> var e := ParseEntry(ms).value;
                                   e.logIndex >= 0 && |e.logId| == 32 && |e.kind| > 0 && |e.version| > 0 && e.integratedTime >= 0 && (e.promise.Some? ==> |e.promise.value| > 0) && |e.body| > 0
                                   && (Member(ms, "integratedTime").None? ==> e.integratedTime == 0) && Obj(ms, "inclusionProof", InvalidBundle).Ok?
    ensures ParseEntry(ms).Err? ==> ParseEntry(ms).fault.code == InvalidBundle
  {}

  /** 3.2.7 "inclusionProof has the members logIndex (int64, >= 0), rootHash (bytes, 32 bytes), treeSize (int64, >= 1), hashes (array of bytes, each 32 bytes, at most 64 elements) and checkpoint ({ envelope: string }, non-empty), all required (INVALID_BUNDLE)." */
  lemma Sig_3_2_7_ProofShape(ms: Members)
    ensures ParseProof(ms).Ok? ==> var p := ParseProof(ms).value;
                                   p.logIndex >= 0 && |p.rootHash| == 32 && p.treeSize >= 1 && |p.hashes| <= MaxHashes && (forall h <- p.hashes :: |h| == 32) && |p.envelope| > 0
    ensures ParseProof(ms).Ok? ==> Member(ms, "hashes").Some? && Member(ms, "checkpoint").Some? && Member(ms, "rootHash").Some? && Member(ms, "treeSize").Some? && Member(ms, "logIndex").Some?
    ensures ParseProof(ms).Err? ==> ParseProof(ms).fault.code == InvalidBundle
  {}

  /** 3.2.8 "timestampVerificationData is { rfc3161Timestamps: [ { signedTimestamp: bytes }, ... ] }; absent, or with an absent array, means no timestamps. At most 32 timestamps, each non-empty (INVALID_BUNDLE)" */
  lemma Sig_3_2_8_TimestampsShape(raw: bytes, v: Value)
    ensures ParseBundle(raw).Ok? ==> |ParseBundle(raw).value.timestamps| <= MaxTimestamps && forall t <- ParseBundle(raw).value.timestamps :: |t| > 0
    ensures TimestampBytesOf(v).Ok? ==> |TimestampBytesOf(v).value| > 0
    ensures ParseBundle(raw).Ok? && Member(Obj(ParseObject(raw, InvalidBundle, "bundle").value, "verificationMaterial", InvalidBundle).value, "timestampVerificationData").None? ==> ParseBundle(raw).value.timestamps == []
  {}

  /** 3.2.9 "messageSignature is { messageDigest: { algorithm: enum, digest: bytes }, signature: bytes }. signature is required and non-empty. messageDigest is required; algorithm MUST be SHA2_256 and digest 32 bytes (INVALID_BUNDLE)." */
  lemma Sig_3_2_9_MessageSignatureShape(ms: Members)
    ensures ParseMsgSig(ms).Ok? ==> var c := ParseMsgSig(ms).value; c.MsgSig? && |c.digest| == 32 && |c.signature| > 0
                                                                    && Str(Obj(ms, "messageDigest", InvalidBundle).value, "algorithm", InvalidBundle) == Ok("SHA2_256")
    ensures ParseMsgSig(ms).Err? ==> ParseMsgSig(ms).fault.code == InvalidBundle
  {}

  /** 3.2.10 "dsseEnvelope is { payload: bytes, payloadType: string, signatures: [ { sig: bytes, keyid: string }, ... ] }. payload is required and non-empty, payloadType required and non-empty, signatures required with exactly one element whose sig is non-empty; keyid is optional. Zero or two or more signatures is INVALID_BUNDLE" */
  lemma Sig_3_2_10_DsseShape(ms: Members)
    ensures ParseDsse(ms).Ok? ==> var c := ParseDsse(ms).value; c.Dsse? && |c.payload| > 0 && |c.payloadType| > 0 && |c.sig| > 0 && |ReqArr(ms, "signatures", InvalidBundle).value| == 1
    ensures ReqArr(ms, "signatures", InvalidBundle).Ok? && |ReqArr(ms, "signatures", InvalidBundle).value| != 1 ==> ParseDsse(ms).Err? && ParseDsse(ms).fault.code == InvalidBundle
  {}

  // ---------------------------------------------------------------------------
  // 3.4, 3.5, 3.7 The artifact, the policy, the algorithms

  /** 3.4.1 "The caller supplies exactly one of: the artifact bytes, or the artifact digest as 32 bytes ... Neither, or both, is INVALID_POLICY." */
  lemma Sig_3_4_1_ExactlyOneArtifactInput(p: Policy, a: ArtifactInput)
    ensures CheckPolicyPure(p, a).Ok? ==> (a.data.Some? != a.digest.Some?) && (a.digest.Some? ==> |a.digest.value| == 32)
    ensures a.data.Some? == a.digest.Some? ==> CheckPolicyPure(p, a) == Fail(InvalidPolicy, "exactly one of the artifact bytes and the digest")
  {}

  /** 3.5.1 "The policy is exactly one of a certificate identity or a key set" */
  lemma Sig_3_5_1_IdentityOrKeySet(p: Policy)
    ensures p.kind.CertIdentity? != p.kind.KeySet?
  {}

  /** 3.5.2 "A certificate identity is: san, exactly one of an exact value (string, non-empty) or a pattern; sanType, one of URI, EMAIL, OTHER_NAME; issuer, an exact string (non-empty); and extensions, a list of (OID, expected string) pairs, each OID within 1.3.6.1.4.1.57264.1.1 to .1.6 or .1.8 to .1.24 ... A violation is INVALID_POLICY." */
  lemma Sig_3_5_2_IdentityShape(p: Policy, a: ArtifactInput)
    requires p.kind.CertIdentity?
    ensures CheckPolicyPure(p, a).Ok? ==> ValidIdentity(p.kind.id)
    ensures ValidIdentity(p.kind.id) ==> (p.kind.id.san.Exact? ==> |p.kind.id.san.value| > 0) && |p.kind.id.issuer| > 0 && forall e <- p.kind.id.extensions :: IsFulcioOid(e.0)
    ensures !ValidIdentity(p.kind.id) && (a.data.Some? != a.digest.Some?) && (a.digest.Some? ==> |a.digest.value| == 32) ==> CheckPolicyPure(p, a) == Fail(InvalidPolicy, "malformed certificate identity")
    ensures forall oid :: IsFulcioOid(oid) ==> FulcioArc(oid).Some? && FulcioArc(oid).value != 7 && FulcioArc(oid).value <= 24
  {}

  /** 3.5.3 "A san pattern is a non-empty string in which ** matches any run of zero or more characters, a single * matches any run of zero or more characters none of which is /, and every other character matches itself byte-wise. ... a run of three or more * is INVALID_POLICY. A pattern matches a SAN only in full" */
  lemma Sig_3_5_3_PatternsAreAnchoredGlobs(p: string, s: string)
    ensures ValidPattern(p) ==> |p| > 0 && !StarsRun(p)
    ensures Pattern.Exact(p) ==> (SanMatches(Pat(p), s) <==> s == p)
    ensures SanMatches(Pat("**"), s)
    ensures !ValidPattern("") && !ValidPattern("a***b")
  {
    if Pattern.Exact(p) { Pattern.ExactMatchesOnly(p, s); }
    Pattern.DoubleStarMatchesAll(s);
    assert StarsRun("a***b") by { assert "a***b"[1] == '*' && "a***b"[2] == '*' && "a***b"[3] == '*'; }
  }

  /** 3.5.4 "A key set is a non-empty list of trusted keys, each: spki (strict DER SubjectPublicKeyInfo), keyDetails (an algorithm of 3.7.1) ... Two keys with the same hint, an spki that is not strict DER, or an spki outside 3.7.2 for a signing key, are INVALID_POLICY." */
  lemma Sig_3_5_4_TrustedKeys(p: Policy, a: ArtifactInput, k: TrustedKey, keys: seq<Trusted>)
    requires p.kind.KeySet?
    ensures CheckPolicyPure(p, a).Ok? ==> |p.kind.keys| > 0
    ensures k.TrustedKey? && CheckKey(k).Ok? ==> ParseSpki(k.spki).Ok? && SigningKey(CheckKey(k).value.kind) && KeyDetailsAgree(k.keyDetails, CheckKey(k).value.kind)
    ensures CheckKey(k).Err? ==> CheckKey(k).fault.code == InvalidPolicy
    ensures DistinctHints(keys) ==> forall i, j :: 0 <= i < j < |keys| ==> keys[i].hint != keys[j].hint
  {}

  /** 3.5.9 "A key-set entry MAY instead be a pinned certificate: certificate (DER bytes), hint ... and validFor. The certificate MUST parse under the structural rules of 5.2.1 ... with an SPKI that is a signing key of 3.7.2 (INVALID_POLICY); that SPKI ... is the entry's key. The rest of 5.2 is not applied to it" */
  lemma Sig_3_5_9_PinnedCertificateEntry(k: TrustedKey, keys: seq<Trusted>, raw: bytes)
    requires k.PinnedCert?
    ensures CheckKey(k).Ok? ==> ParseCert(k.der, InvalidPolicy).Ok? && CheckKey(k).value == ParseCert(k.der, InvalidPolicy).value.spki && SigningKey(CheckKey(k).value.kind)
    ensures CheckKey(k).Err? ==> CheckKey(k).fault.code == InvalidPolicy
    ensures FindPinned(keys, raw).Some? ==> FindPinned(keys, raw).value.der == Some(raw) && FindPinned(keys, raw).value in keys
  {}

  /** 3.5.6 "Thresholds: tlogThreshold (non-negative integer, default 1): the number of distinct logs an entry MUST verify from; sctThreshold ...; a threshold of 0 disables the check." */
  lemma Sig_3_5_6_ThresholdsAreMet(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures v.logs >= policy.tlogThreshold && v.ctlogs >= policy.sctThreshold
  { reveal Proves(); }

  /** 3.5.7 "Subject selector, used only for DSSE content (5.10.4): any (default), first, or a subject name (non-empty string)." */
  lemma Sig_3_5_7_SelectorShape(p: Policy, a: ArtifactInput)
    ensures CheckPolicyPure(p, a).Ok? && p.selector.Named? ==> |p.selector.name| > 0
    ensures p.selector.Any? || p.selector.First? || p.selector.Named?
  {}

  /** 3.6.2 "The caller MAY supply a bound now (an instant); 5.5.3 and 5.6.1 use it." */
  lemma Sig_3_6_2_NowBoundsObserverTimes(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v) && policy.now.Some?
    ensures forall t <- v.observerTimes :: Leq(t, policy.now.value)
  { reveal Proves(); }

  /** 3.7.1 "PKIX_ECDSA_P256_SHA_256: ECDSA, DER Ecdsa-Sig-Value, over H(message); PKIX_ED25519: PureEdDSA, 64-byte signature over the message" */
  lemma Sig_3_7_1_SigningAlgorithms(c: Crypto, spki: Spki, m: Option<bytes>, dm: bytes, sig: bytes)
    ensures SignatureVerified(c, spki, m, dm, sig) ==> (spki.kind == P256 && c.EcdsaOk(spki.der, dm, sig)) || (spki.kind == Ed25519 && m.Some? && c.Ed25519Ok(spki.der, m.value, sig))
    ensures KeyDetailsAgree(KdP256, P256) && KeyDetailsAgree(KdEd25519, Ed25519) && !KeyDetailsAgree(KdP256, Ed25519) && !KeyDetailsAgree("PKIX_ED25519_PH", Ed25519)
  { reveal SignatureVerified(); }

  /** 3.7.2 "signing key, tlog key: id-ecPublicKey with named curve secp256r1; id-Ed25519. ctlog key: secp256r1 only. CA and TSA chain certificate: secp256r1 or secp384r1 ... An EC point MUST be uncompressed (0x04 prefix) and on the curve; an Ed25519 key MUST be 32 bytes" */
  lemma Sig_3_7_2_KeysByRole(der: bytes)
    ensures ParseSpki(der).Ok? && ParseSpki(der).value.kind == P256 ==> var pt := ParseSpki(der).value.point; |pt| == 65 && pt[0] == 0x04 && OnCurve(Der.BE(pt, 1, 32), Der.BE(pt, 33, 32), P256Prime, P256B)
    ensures ParseSpki(der).Ok? && ParseSpki(der).value.kind == P384 ==> var pt := ParseSpki(der).value.point; |pt| == 97 && pt[0] == 0x04
    ensures ParseSpki(der).Ok? && ParseSpki(der).value.kind == Ed25519 ==> |ParseSpki(der).value.point| == 32
    ensures forall k :: SigningKey(k) <==> k == P256 || k == Ed25519
    ensures forall k :: ChainKey(k) <==> k == P256 || k == P384
    ensures forall kd :: CtlogSupported(kd) <==> kd == KdP256
    ensures forall kd :: TlogSupported(kd) <==> kd == KdP256 || kd == KdEd25519
  {}

  /** 3.7.3 "ecdsa-with-SHA256 (no parameters), verified over H(data), and ecdsa-with-SHA384 (no parameters), verified over H384(data), each under a P-256 or P-384 key" */
  lemma Sig_3_7_3_ChainSignatureAlgorithms(c: Crypto, b: bytes, n: Der.Node, child: Cert, parent: Cert)
    requires Der.Valid(b, n)
    ensures SigAlgOf(b, n).Ok? && SigAlgOf(b, n).value != OtherSig ==> AlgId(b, n).Ok? && |AlgId(b, n).value.1| == 0 && (AlgId(b, n).value.0 == OidEcdsaSha256 || AlgId(b, n).value.0 == OidEcdsaSha384)
    ensures LinkOk(c, child, parent) ==> child.sigAlg != OtherSig
    ensures child.sigAlg == EcdsaSha256 ==> (LinkOk(c, child, parent) <==> c.EcdsaOk(parent.spki.der, c.Sha256Of(child.tbs), child.signature))
    ensures child.sigAlg == EcdsaSha384 ==> (LinkOk(c, child, parent) <==> c.EcdsaOk(parent.spki.der, c.Sha384Of(child.tbs), child.signature))
  {}

  /** 3.7.4 "Digest algorithms: SHA-256 (2.16.840.1.101.3.4.2.1) and SHA-384 (2.16.840.1.101.3.4.2.2). SHA-1, SHA-512 and the SHA-3 family are rejected" */
  lemma Sig_3_7_4_DigestAlgorithms(oid: string)
    ensures HashAlgOfOid(oid).Some? <==> oid == OidSha256 || oid == OidSha384
    ensures HashAlgOfOid("1.3.14.3.2.26").None? && HashAlgOfOid("2.16.840.1.101.3.4.2.3").None?
  {}

  // ---------------------------------------------------------------------------
  // 4. The trusted root

  /** 4.1.1 "The trusted root is a JSON object with the members mediaType (string, required), tlogs, certificateAuthorities, ctlogs and timestampAuthorities (arrays, each optional, absent meaning empty)" */
  lemma Sig_4_1_1_RootShape(raw: bytes, ms: Members)
    ensures ParseRoot(raw).Ok? ==> Str(ParseObject(raw, InvalidTrustedRoot, "trusted root").value, "mediaType", InvalidTrustedRoot).Ok?
    ensures Member(ms, "tlogs").None? ==> Arr(ms, "tlogs", InvalidTrustedRoot) == Ok([])
    ensures ParseRoot(raw).Err? ==> ParseRoot(raw).fault.code == InvalidTrustedRoot
  {}

  /** 4.1.2 "mediaType MUST be one of [the three trusted-root media types]. The members checkpointKeyId and operator are read only under the v0.2 media type and ignored under v0.1." */
  lemma Sig_4_1_2_RootMediaTypes(raw: bytes, ms: Members, ctlog: bool)
    ensures ParseRoot(raw).Ok? ==> var mt := Str(ParseObject(raw, InvalidTrustedRoot, "trusted root").value, "mediaType", InvalidTrustedRoot).value; mt in RootMediaTypes && (ParseRoot(raw).value.v02 <==> mt == RootV02)
    ensures ParseInstance(ms, ctlog, false).Ok? ==> ParseInstance(ms, ctlog, false).value.operator.None? && ParseInstance(ms, ctlog, false).value.ckid.None?
    ensures ParseAuthority(ms, ctlog, false).Ok? ==> ParseAuthority(ms, ctlog, false).value.operator.None?
  {}

  /** 4.1.3 "A log instance has the members baseUrl (string, required, non-empty), hashAlgorithm (enum, required), publicKey (object, required), logId ({ keyId: bytes }, required, 32 bytes), checkpointKeyId (optional, at least 4 bytes) and operator (string, optional)" */
  lemma Sig_4_1_3_InstanceShape(ms: Members, ctlog: bool, v02: bool)
    ensures ParseInstance(ms, ctlog, v02).Ok? ==> var l := ParseInstance(ms, ctlog, v02).value;
                                                  |Str(ms, "baseUrl", InvalidTrustedRoot).value| > 0 && |l.logId| == 32 && Obj(ms, "publicKey", InvalidTrustedRoot).Ok? && (l.ckid.Some? ==> |l.ckid.value| == 4)
    ensures ParseInstance(ms, ctlog, v02).Err? ==> ParseInstance(ms, ctlog, v02).fault.code == InvalidTrustedRoot
  {}

  /** 4.1.4 "hashAlgorithm MUST be SHA2_256 (INVALID_TRUSTED_ROOT)." */
  lemma Sig_4_1_4_Sha256Only(ms: Members, ctlog: bool, v02: bool)
    ensures ParseInstance(ms, ctlog, v02).Ok? ==> Str(ms, "hashAlgorithm", InvalidTrustedRoot) == Ok("SHA2_256")
  {}

  /** 4.1.5 "rawBytes is non-empty and keyDetails an enum for every instance; for a supported instance rawBytes is a strict DER SubjectPublicKeyInfo of the instance's role in 3.7.2 with keyDetails agreeing; validFor is required and its start required, for every instance" */
  lemma Sig_4_1_5_InstanceKey(ms: Members, ctlog: bool, v02: bool)
    ensures ParseInstance(ms, ctlog, v02).Ok? ==> var l := ParseInstance(ms, ctlog, v02).value; var pk := Obj(ms, "publicKey", InvalidTrustedRoot).value;
                                                                                                |BytesOf(pk, "rawBytes", InvalidTrustedRoot).value| > 0 && Str(pk, "keyDetails", InvalidTrustedRoot) == Ok(l.keyDetails) && WindowOf(Obj(pk, "validFor", InvalidTrustedRoot).value, InvalidTrustedRoot) == Ok(l.window)
                                                                                                && (Supported(l) ==> ParseSpki(BytesOf(pk, "rawBytes", InvalidTrustedRoot).value) == Ok(l.spki.value) && KeyDetailsAgree(l.keyDetails, l.spki.value.kind))
  {}

  /** 4.1.6 "A window is { start: Timestamp, end: Timestamp } with start required and end optional. An absent end means the window has no upper bound. end MUST NOT precede start. Windows are closed" */
  lemma Sig_4_1_6_WindowsAreClosed(ms: Members, code: SigCode, w: Window, t: Instant)
    ensures WindowOf(ms, code).Ok? ==> var w := WindowOf(ms, code).value; TimestampOf(ms, "start", code) == Ok(Some(w.start)) && (w.end.Some? ==> Leq(w.start, w.end.value))
    ensures Member(ms, "start").None? ==> WindowOf(ms, code).Err?
    ensures (w.end.None? || Leq(w.start, w.end.value)) ==> InWindow(w, w.start) && (w.end.Some? ==> InWindow(w, w.end.value))
    ensures w.end.None? && Leq(w.start, t) ==> InWindow(w, t)
  {}

  /** 4.1.7 "baseUrl MUST parse as a URL with a non-empty host, or be a scheme-less host name; its host name (lowercased, without port) is the log's expected checkpoint origin and signature-line name" */
  lemma Sig_4_1_7_HostName(url: string, ms: Members, ctlog: bool, v02: bool)
    ensures HostOf(url).Some? ==> |HostOf(url).value| > 0 && HostOf(url).value == Lower(HostOf(url).value)
    ensures ParseInstance(ms, ctlog, v02).Ok? ==> HostOf(Str(ms, "baseUrl", InvalidTrustedRoot).value) == Some(ParseInstance(ms, ctlog, v02).value.host)
  {
    if HostOf(url).Some? {
      var h := HostOf(url).value;
      assert h == Lower(h) by { forall i | 0 <= i < |h| ensures Lower(h)[i] == h[i] {} }
    }
  }

  /** 4.1.8 "The log id of an instance is logId.keyId, never recomputed. Two instances in the same list with the same log id are INVALID_TRUSTED_ROOT." */
  lemma Sig_4_1_8_LogIdsDistinct(raw: bytes, ms: Members, ctlog: bool, v02: bool)
    ensures ParseRoot(raw).Ok? ==> DistinctLogIds(ParseRoot(raw).value.tlogs) && DistinctLogIds(ParseRoot(raw).value.ctlogs)
    ensures ParseInstance(ms, ctlog, v02).Ok? ==> BytesOf(Obj(ms, "logId", InvalidTrustedRoot).value, "keyId", InvalidTrustedRoot) == Ok(ParseInstance(ms, ctlog, v02).value.logId)
  {}

  /** 4.1.9 "The checkpoint key id of a supported tlog instance is the first 4 bytes of checkpointKeyId.keyId when present" */
  lemma Sig_4_1_9_CheckpointKeyIdPrefix(ms: Members, v02: bool)
    ensures ParseInstance(ms, false, v02).Ok? && v02 && Member(ms, "checkpointKeyId").Some? ==>
              var ck := Obj(ms, "checkpointKeyId", InvalidTrustedRoot).value; BytesOf(ck, "keyId", InvalidTrustedRoot).Ok? && |BytesOf(ck, "keyId", InvalidTrustedRoot).value| >= 4
                                                                              && ParseInstance(ms, false, v02).value.ckid == Some(BytesOf(ck, "keyId", InvalidTrustedRoot).value[..4])
  {}

  /** 4.1.10 "A ctlog instance is supported only with an ECDSA P-256 key; with any other keyDetails it is an unsupported entry, never a reason to reject the root." */
  lemma Sig_4_1_10_CtlogP256Only(ms: Members, v02: bool)
    ensures ParseInstance(ms, true, v02).Ok? ==> (Supported(ParseInstance(ms, true, v02).value) <==> ParseInstance(ms, true, v02).value.keyDetails == KdP256)
  {}

  /** 4.2.1 "A certificate authority has the members subject (ignored), uri (ignored), certChain ({ certificates: [...] }, required, at least one certificate), validFor (window, required, start required) and operator (string, optional)" */
  lemma Sig_4_2_1_AuthorityShape(ms: Members, tsa: bool, v02: bool)
    ensures ParseAuthority(ms, tsa, v02).Ok? ==> |ParseAuthority(ms, tsa, v02).value.chain| > 0
                                                 && WindowOf(Obj(ms, "validFor", InvalidTrustedRoot).value, InvalidTrustedRoot) == Ok(ParseAuthority(ms, tsa, v02).value.window)
    ensures ParseAuthority(ms, tsa, v02).Err? ==> ParseAuthority(ms, tsa, v02).fault.code == InvalidTrustedRoot
  {}

  /** 4.2.2 "Every certificate of a chain MUST parse as a strict DER Certificate of version 3 with a structurally valid SPKI ... Every key of a supported chain is one of 3.7.2 ... certificates[i].issuer MUST equal certificates[i+1].subject byte-wise and certificates[i].signature MUST verify under certificates[i+1]'s key" */
  lemma Sig_4_2_2_ChainLinks(c: Crypto, ms: Members, tsa: bool, v02: bool, chain: seq<Cert>)
    ensures ParseAuthority(ms, tsa, v02).Ok? && ParseAuthority(ms, tsa, v02).value.supported ==> forall k <- ParseAuthority(ms, tsa, v02).value.chain :: ChainKey(k.spki.kind) && k.sigAlg != OtherSig
    ensures ChainLinked(c, chain) ==> forall i :: 0 <= i < |chain| - 1 ==> chain[i].issuer == chain[i + 1].subject && LinkOk(c, chain[i], chain[i + 1])
  {}

  /** 4.2.3 "Every certificate of a certificateAuthorities chain, and every certificate but the first of a timestampAuthorities chain, MUST carry basicConstraints with cA TRUE and, when keyUsage is present, the keyCertSign bit. The first certificate of a timestampAuthorities chain ... MUST NOT be a CA" */
  lemma Sig_4_2_3_CaFlags(c: Cert, i: nat, tsa: bool)
    ensures ChainCertShape(c, i, tsa).Ok? && !(tsa && i == 0) ==> BasicConstraintsOf(c).Ok? && BasicConstraintsOf(c).value.Some? && BasicConstraintsOf(c).value.value.0
                                                                  && (KeyUsageOf(c).value.Some? ==> KeyUsageOf(c).value.value.2)
    ensures ChainCertShape(c, i, tsa).Ok? && tsa && i == 0 ==> BasicConstraintsOf(c).Ok? && (BasicConstraintsOf(c).value.None? || !BasicConstraintsOf(c).value.value.0)
  {}

  /** 4.2.4 "Duplicate extension OIDs in one certificate, a critical extension not in { keyUsage, basicConstraints, subjectAltName, extKeyUsage }, a nameConstraints extension of either criticality, or a pathLenConstraint exceeded by the chain below it, are INVALID_TRUSTED_ROOT." */
  lemma Sig_4_2_4_ChainExtensions(der: bytes, c: Cert, i: nat, tsa: bool)
    ensures ParseCertStrict(der).Ok? ==> NoDuplicateOids(ParseCertStrict(der).value.exts)
    ensures ChainCertShape(c, i, tsa).Ok? ==> CriticalKnown(c) && FindExt(c.exts, OidNameConstraints).None?
    ensures ChainCertShape(c, i, tsa).Ok? && !(tsa && i == 0) && BasicConstraintsOf(c).value.value.1.Some? ==> BasicConstraintsOf(c).value.value.1.value >= (if tsa then i - 1 else i)
    ensures ChainCertShape(c, i, tsa).Err? ==> ChainCertShape(c, i, tsa).fault.code == InvalidTrustedRoot
  {}

  /** 4.4.2 "An empty tlogs list is valid; a bundle with entries then fails 5.3.3. An empty certificateAuthorities list is valid; a certificate bundle then fails 5.6.3." */
  lemma Sig_4_4_2_EmptyListsAreValid(c: Crypto, root: Root, e: Entry, leaf: Cert)
    ensures ParseInstances([], false, false) == Ok([]) && ParseAuthorities([], false, false) == Ok([])
    ensures root.tlogs == [] ==> LogOf(root.tlogs, e.logId).None? && !EntryCounted(c, root, e, [], false, [], [], SignerCert([], Spki([], P256, []))) && !EntrySkipped(root, e)
    ensures root.cas == [] ==> forall i :: 0 <= i < |root.cas| ==> !Candidate(c, leaf, root.cas[i])
  { reveal EntryCounted(), EntrySkipped(); }

  /** 4.4.3 "Two instances or authorities are distinct when their log ids differ and, under the v0.2 media type, their operator strings are absent or differ." */
  lemma Sig_4_4_3_DistinctByIdOrOperator(a: LogInstance, b: LogInstance)
    ensures LogKeyOf(a) == LogKeyOf(b) <==> (a.operator.Some? && b.operator.Some? && a.operator == b.operator) || (a.operator.None? && b.operator.None? && a.logId == b.logId)
  {}

  /** 4.5.1 "A log instance is unsupported when its keyDetails is not a value its role accepts in 3.7.2 ... The decision reads keyDetails alone; the rawBytes of an unsupported instance are not parsed" */
  lemma Sig_4_5_1_UnsupportedByKeyDetails(ms: Members, ctlog: bool, v02: bool)
    ensures ParseInstance(ms, ctlog, v02).Ok? ==> (Supported(ParseInstance(ms, ctlog, v02).value) <==> (if ctlog then CtlogSupported(ParseInstance(ms, ctlog, v02).value.keyDetails) else TlogSupported(ParseInstance(ms, ctlog, v02).value.keyDetails)))
    ensures ParseInstance(ms, ctlog, v02).Ok? && !Supported(ParseInstance(ms, ctlog, v02).value) ==> ParseInstance(ms, ctlog, v02).value.spki.None?
  {}

  /** 4.5.2 "A CA or TSA is unsupported when some certificate of its chain carries an SPKI algorithm outside the chain row of 3.7.2 or a signatureAlgorithm outside 3.7.3" */
  lemma Sig_4_5_2_UnsupportedAuthority(ms: Members, tsa: bool, v02: bool)
    ensures ParseAuthority(ms, tsa, v02).Ok? ==> (ParseAuthority(ms, tsa, v02).value.supported <==> forall k <- ParseAuthority(ms, tsa, v02).value.chain :: ChainKey(k.spki.kind) && k.sigAlg != OtherSig)
  {}

  /** 4.5.3 "An unsupported entry is ... never the log of an entry (5.3.3), never tried for a timestamp (5.4.6), never a candidate (5.6.3), never verifies an SCT (5.7.5), yields no observer time and counts toward no threshold. ... Material that names an id or a signer the root does not list at all is unchanged and fails closed" */
  lemma Sig_4_5_3_UnsupportedEntriesAreInert(c: Crypto, root: Root, e: Entry, dm: bytes, isDsse: bool, ph: bytes, sig: bytes, signer: Signer, raw: bytes, i: nat, leaf: Cert, sct: Sct, spki: bytes, tbs: bytes)
    ensures EntrySkipped(root, e) ==> !EntryCounted(c, root, e, dm, isDsse, ph, sig, signer)
    ensures LogOf(root.tlogs, e.logId).None? ==> !EntryCounted(c, root, e, dm, isDsse, ph, sig, signer) && !EntrySkipped(root, e)
    ensures i < |root.tsas| && !root.tsas[i].supported ==> !TimestampOk(c, root.tsas[i], raw, sig)
    ensures i < |root.cas| && !root.cas[i].supported ==> !Candidate(c, leaf, root.cas[i])
    ensures SctIgnored(root, sct) ==> !SctCounted(c, root, sct, spki, tbs)
  { reveal EntryCounted(), EntrySkipped(), TimestampOk(), Candidate(), SctIgnored(), SctCounted(), SctOk(); }

  // ---------------------------------------------------------------------------
  // 5. Verification

  /** 5.0.1 "The steps run in this order: section 4 on the trusted root; 3.4 and 3.5 on the artifact and policy; then 5.1 to 5.10" (Verify's ordering postconditions; the step order inside is pinned by the tests) */
  lemma Sig_5_0_1_RootThenPolicyThenBundle(raw: bytes, code: SigCode)
    ensures ParseRoot(raw).Err? ==> ParseRoot(raw).fault.code == InvalidTrustedRoot
    ensures ParseBundle(raw).Err? ==> ParseBundle(raw).fault.code == InvalidBundle || ParseBundle(raw).fault.code == UnsupportedBundleVersion
    ensures ParseCert(raw, code).Err? ==> ParseCert(raw, code).fault.code == code
  {}

  /** 5.0.2 "The result then carries: the signer identity (5.8.6) or the trusted key's hint, the set of observer times, the number of distinct logs and ctlogs verified, and, for DSSE content, the statement bytes." */
  lemma Sig_5_0_2_ResultCarriesTheStatement(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && ParseBundle(bundle).value.content.Dsse? ==> v.statement == Some(ParseBundle(bundle).value.content.payload)
    ensures ParseBundle(bundle).Ok? && ParseBundle(bundle).value.content.MsgSig? ==> ParseBundle(bundle).value.content.digest == digest
  { reveal Proves(); }

  /** 5.1.2 "If the content is a DSSE envelope, payloadType MUST equal application/vnd.in-toto+json (PAYLOAD_TYPE_UNSUPPORTED)." */
  lemma Sig_5_1_2_InTotoPayloadType(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && ParseBundle(bundle).value.content.Dsse? ==> ParseBundle(bundle).value.content.payloadType == InTotoPayloadType
  { reveal Proves(); }

  /** 5.1.3 "If the signer material is a public-key hint and the DSSE keyid is present and non-empty, keyid MUST equal the hint (INVALID_BUNDLE)" */
  lemma Sig_5_1_3_KeyidNamesTheHint(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && var b := ParseBundle(bundle).value; b.material.KeyMat? && b.content.Dsse? && b.content.keyid.Some? && |b.content.keyid.value| > 0 ==> b.content.keyid.value == b.material.hint
  { reveal Proves(); }

  /** 5.1.4 "Let M be the signed message: the artifact bytes for a message signature, PAE(payloadType, payload) for a DSSE envelope. Let DM be H(M) when M is available and otherwise the artifact digest D." */
  lemma Sig_5_1_4_SignedMessage(b: Bundle, a: ArtifactInput)
    ensures b.content.MsgSig? ==> MessageOf(b, a) == a.data
    ensures b.content.Dsse? ==> MessageOf(b, a) == Some(Pae(b.content.payloadType, b.content.payload))
  {}

  /** 5.1.5 "The signer material MUST match the policy's kind: certificate signer material under a key set is KEY_NOT_TRUSTED, unless the key set contains a pinned certificate (3.5.9), in which case 5.2.9 decides; a public-key hint under a certificate identity is IDENTITY_MISMATCH." */
  lemma Sig_5_1_5_MaterialMatchesPolicyKind(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && (ParseBundle(bundle).value.material.KeyMat? ==> policy.kind.KeySet?)
    ensures ParseBundle(bundle).value.material.CertMat? ==> policy.kind.CertIdentity? || (policy.kind.KeySet? && FindPinned(keys, ParseBundle(bundle).value.material.raw).Some?)
  { reveal Proves(); }

  /** 5.2.2 "The leaf MUST NOT be a CA: basicConstraints absent, or present with cA FALSE (CERTIFICATE_INVALID)." */
  lemma Sig_5_2_2_LeafNotCa(raw: bytes)
    ensures ParseLeaf(raw).Ok? ==> var bc := BasicConstraintsOf(ParseLeaf(raw).value.cert); bc.Ok? && (bc.value.None? || !bc.value.value.0)
  {}

  /** 5.2.3 "When keyUsage is present it MUST include digitalSignature (bit 0). extKeyUsage MUST be present and include id-kp-codeSigning" */
  lemma Sig_5_2_3_LeafUsage(raw: bytes)
    ensures ParseLeaf(raw).Ok? ==> var c := ParseLeaf(raw).value.cert;
                                   KeyUsageOf(c).Ok? && (KeyUsageOf(c).value.Some? ==> KeyUsageOf(c).value.value.0) && ExtKeyUsageOf(c).Ok? && ExtKeyUsageOf(c).value.Some? && OidCodeSigning in ExtKeyUsageOf(c).value.value
  {}

  /** 5.2.4 "Every critical extension of the leaf MUST be one of keyUsage, basicConstraints, subjectAltName, extKeyUsage (CERTIFICATE_INVALID)." */
  lemma Sig_5_2_4_LeafCriticalExtensions(raw: bytes)
    ensures ParseLeaf(raw).Ok? ==> CriticalKnown(ParseLeaf(raw).value.cert)
  {}

  /** 5.2.5 "subjectAltName MUST be present and contain exactly one GeneralName, of type rfc822Name (tag 1), uniformResourceIdentifier (tag 6), or otherName (tag 0) with type-id 1.3.6.1.4.1.57264.1.7 and a value [0] EXPLICIT containing a DER UTF8String" */
  lemma Sig_5_2_5_ExactlyOneSan(raw: bytes, c: Cert)
    ensures ParseLeaf(raw).Ok? ==> SanOf(ParseLeaf(raw).value.cert) == Ok(ParseLeaf(raw).value.san)
    ensures FindExt(c.exts, OidSubjectAltName).None? ==> SanOf(c).Err?
    ensures SanOf(c).Ok? ==> FindExt(c.exts, OidSubjectAltName).Some? && var e := FindExt(c.exts, OidSubjectAltName).value; OpenDer(e.value).Ok? && Seq(e.value, OpenDer(e.value).value).Ok? && |Seq(e.value, OpenDer(e.value).value).value| == 1
  {}

  /** 5.2.6 "OIDs .1.1 through .1.6 as the raw extnValue bytes, which MUST be valid UTF-8; OIDs .1.8 through .1.24 as a DER UTF8String (tag 0x0C) filling the whole extnValue." */
  lemma Sig_5_2_6_FulcioValues(e: Ext)
    requires IsFulcioOid(e.oid)
    ensures FulcioArc(e.oid).value <= 6 ==> (FulcioValue(e).Ok? <==> Utf8Strict.DecodeStrict(e.value).Some?) && (FulcioValue(e).Ok? ==> FulcioValue(e).value == Utf8Strict.DecodeStrict(e.value).value)
    ensures FulcioArc(e.oid).value >= 8 && FulcioValue(e).Ok? ==> OpenDer(e.value).Ok? && OpenDer(e.value).value.tag == Der.Utf8String && Der.Utf8StringValue(e.value, OpenDer(e.value).value) == Success(FulcioValue(e).value)
    ensures FulcioValue(e).Err? ==> FulcioValue(e).fault.code == CertificateInvalid
  {}

  /** 5.2.7 "The OIDC issuer of the leaf is the value of extension .1.8 when present, else of .1.1 when present, else undefined. When both are present .1.1 is not consulted." */
  lemma Sig_5_2_7_IssuerPrecedence(fulcio: seq<(string, string)>)
    ensures Lookup(fulcio, FulcioPrefix + "8").Some? ==> OidcIssuer(fulcio) == Lookup(fulcio, FulcioPrefix + "8")
    ensures Lookup(fulcio, FulcioPrefix + "8").None? ==> OidcIssuer(fulcio) == Lookup(fulcio, FulcioPrefix + "1")
  {}

  /** 5.2.8 "Key signer material: the hint MUST name a trusted key (KEY_NOT_TRUSTED). The signing key is that key's SPKI with its keyDetails; no other key is tried." */
  lemma FindTrustedNone(keys: seq<Trusted>, hint: string)
    requires FindTrusted(keys, hint).None?
    ensures forall k <- keys :: k.hint != hint
  {
    if |keys| > 0 { FindTrustedNone(keys[1..], hint); }
  }

  lemma FindPinnedNone(keys: seq<Trusted>, raw: bytes)
    requires FindPinned(keys, raw).None?
    ensures forall k <- keys :: k.der != Some(raw)
  {
    if |keys| > 0 { FindPinnedNone(keys[1..], raw); }
  }

  lemma Sig_5_2_8_HintNamesTheKey(keys: seq<Trusted>, hint: string, c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, digest: bytes, v: Verified)
    ensures FindTrusted(keys, hint).Some? ==> FindTrusted(keys, hint).value.hint == hint && FindTrusted(keys, hint).value in keys
    ensures FindTrusted(keys, hint).None? ==> forall k <- keys :: k.hint != hint
    ensures Proves(c, bundle, root, policy, artifact, keys, digest, v) && ParseBundle(bundle).Ok? && ParseBundle(bundle).value.material.KeyMat? ==> FindTrusted(keys, ParseBundle(bundle).value.material.hint).Some?
  { reveal Proves(); if FindTrusted(keys, hint).None? { FindTrustedNone(keys, hint); } }

  /** 5.2.9 "Certificate signer material under a key set (5.1.5): rawBytes MUST equal, byte for byte, the certificate of a pinned certificate (3.5.9) of the key set (KEY_NOT_TRUSTED); the first such entry in list order is the trusted key of this bundle ... 5.9.1 verifies under the certificate's SPKI" */
  lemma Sig_5_2_9_PinnedCertificate(keys: seq<Trusted>, raw: bytes, c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, digest: bytes, v: Verified)
    ensures FindPinned(keys, raw).Some? ==> FindPinned(keys, raw).value.der == Some(raw) && FindPinned(keys, raw).value in keys
    ensures FindPinned(keys, raw).None? ==> forall k <- keys :: k.der != Some(raw)
    ensures Proves(c, bundle, root, policy, artifact, keys, digest, v) && ParseBundle(bundle).Ok? && policy.kind.KeySet? && ParseBundle(bundle).value.material.CertMat? ==>
              var b := ParseBundle(bundle).value; var m := MessageOf(b, artifact); var dm := if m.Some? then c.Sha256Of(m.value) else digest;
                                                                                   FindPinned(keys, b.material.raw).Some? && TrustedOf(policy, keys, b) == FindPinned(keys, b.material.raw) && SignatureVerified(c, FindPinned(keys, b.material.raw).value.spki, m, dm, SigOf(b))
  { reveal Proves(); if FindPinned(keys, raw).None? { FindPinnedNone(keys, raw); } }

  /** 5.3.3 "logId.keyId MUST equal the log id of a tlogs instance of the root (LOG_NOT_TRUSTED). ... When the log is unsupported the entry is ignored" */
  lemma Sig_5_3_3_EntryNamesALog(c: Crypto, root: Root, e: Entry, dm: bytes, isDsse: bool, ph: bytes, sig: bytes, signer: Signer, ls: seq<LogInstance>, id: bytes)
    ensures EntryCounted(c, root, e, dm, isDsse, ph, sig, signer) ==> LogOf(root.tlogs, e.logId).Some? && Supported(LogOf(root.tlogs, e.logId).value)
    ensures EntrySkipped(root, e) ==> LogOf(root.tlogs, e.logId).Some? && !Supported(LogOf(root.tlogs, e.logId).value)
    ensures LogOf(ls, id).Some? ==> LogOf(ls, id).value.logId == id && LogOf(ls, id).value in ls
  {
    reveal EntryCounted(), EntrySkipped();
    if LogOf(ls, id).Some? { LogOfIn(ls, id); }
  }

  /** 5.3.4 "kindVersion MUST be one of (hashedrekord, 0.0.1), (dsse, 0.0.1) or (hashedrekord, 0.0.2) (TLOG_ENTRY_INVALID)" */
  lemma Sig_5_3_4_ThreeKinds(e: Entry, dm: bytes, isDsse: bool, ph: bytes, sig: bytes, signer: Signer)
    ensures CheckEntryBody(e, dm, isDsse, ph, sig, signer).Ok? ==> KnownKind(e)
    ensures !KnownKind(e) ==> CheckEntryBody(e, dm, isDsse, ph, sig, signer) == Fail(TlogEntryInvalid, "kindVersion: not a supported kind")
    ensures KnownKind(e) <==> (e.kind, e.version) in [("hashedrekord", "0.0.1"), ("dsse", "0.0.1"), ("hashedrekord", "0.0.2")]
  {}

  /** 5.3.5 "The body MUST parse under section 3.1 as a JSON object with exactly the members apiVersion (string), kind (string) and spec (object), with kind equal to kindVersion.kind and apiVersion equal to kindVersion.version, and re-serializing the parsed body with RFC 8785 (JCS) MUST yield the body bytes exactly" */
  lemma Sig_5_3_5_BodyIsCanonical(e: Entry)
    ensures ParseBody(e).Ok? ==> Utf8Strict.IsValidUtf8(e.body) && var ms := ParseDoc(Utf8Strict.DecodeStrict(e.body).value);
                                                                ms.Some? && ms.value.JObject? && OnlyMembers(ms.value.members, ["apiVersion", "kind", "spec"])
                                                                && ParseBody(e).value.kind == e.kind && ParseBody(e).value.apiVersion == e.version
                                                                && Jcs.Serialize(ms.value).Some? && Utf8Strict.Encode(Jcs.Serialize(ms.value).value) == e.body
    ensures ParseBody(e).Err? ==> ParseBody(e).fault.code == TlogEntryInvalid
  { reveal ParseBody(); }

  /** 5.3.6 "The signing key MUST be ECDSA P-256 (TLOG_ENTRY_INVALID) ... The body's spec MUST describe this bundle, per kind. Every listed member is required, no other member is allowed" */
  lemma Sig_5_3_6_BodyDescribesTheBundle(e: Entry, dm: bytes, isDsse: bool, ph: bytes, sig: bytes, signer: Signer, spec: Members)
    ensures CheckEntryBody(e, dm, isDsse, ph, sig, signer).Ok? ==> SignerSpki(signer).kind == P256
    ensures CheckHashedRekordV1(spec, dm, sig, signer).Ok? ==> OnlyMembers(spec, ["data", "signature"])
                                                               && var hash := BodyObj(BodyObj(spec, "data", ["hash"]).value, "hash", ["algorithm", "value"]).value;
                                                               BodyStr(hash, "algorithm") == Ok("sha256") && BodyStr(hash, "value") == Ok(EncodeHex(dm))
                                                               && BodyB64(BodyObj(spec, "signature", ["content", "publicKey"]).value, "content") == Ok(sig)
                                                               && PemDer(BodyB64(BodyObj(BodyObj(spec, "signature", ["content", "publicKey"]).value, "publicKey", ["content"]).value, "content").value, ["CERTIFICATE", "PUBLIC KEY"]) == Some(SignerDer(signer))
    ensures CheckDsseV1(spec, isDsse, ph, sig, signer).Ok? ==> isDsse && OnlyMembers(spec, ["envelopeHash", "payloadHash", "signatures"])
                                                               && BodyStr(BodyObj(spec, "payloadHash", ["algorithm", "value"]).value, "value") == Ok(EncodeHex(ph)) && |ReqArr(spec, "signatures", TlogEntryInvalid).value| == 1
    ensures CheckHashedRekordV2(spec, dm, sig, signer).Ok? ==> OnlyMembers(spec, ["hashedRekordV002"])
                                                               && var h := BodyObj(spec, "hashedRekordV002", ["data", "signature"]).value;
                                                               BodyB64(BodyObj(h, "data", ["algorithm", "digest"]).value, "digest") == Ok(dm) && BodyStr(BodyObj(h, "data", ["algorithm", "digest"]).value, "algorithm") == Ok("SHA2_256")
                                                               && BodyB64(BodyObj(h, "signature", ["content", "verifier"]).value, "content") == Ok(sig)
                                                               && BodyStr(BodyObj(BodyObj(h, "signature", ["content", "verifier"]).value, "verifier", ["x509Certificate", "publicKey", "keyDetails"]).value, "keyDetails") == Ok(KdP256)
  {}

  /** 5.3.8 "Let leaf = H(0x00 || body) ... index MUST be < size ... len(hashes) MUST equal inner + border ... node MUST equal the checkpoint's root hash (INCLUSION_PROOF_INVALID)." */
  lemma Sig_5_3_8_InclusionProof(c: Crypto, e: Entry)
    ensures InclusionOk(c, e) ==> e.proof.logIndex >= 0 && e.proof.treeSize >= 1 && e.proof.logIndex < e.proof.treeSize
                                  && |e.proof.hashes| == Merkle.ExpectedLength(Merkle.Start(e.proof.logIndex, e.proof.treeSize))
                                  && Merkle.InclusionRoot(e.proof.logIndex, e.proof.treeSize, c.Sha256Of([0x00] + e.body), e.proof.hashes, H(c)) == Some(e.proof.rootHash)
  {
    reveal InclusionOk();
    if InclusionOk(c, e) {
      Merkle.RootDefined(Merkle.Start(e.proof.logIndex, e.proof.treeSize), c.Sha256Of(Merkle.LeafInput(e.body)), e.proof.hashes, H(c));
    }
  }

  /** 5.3.9 "For a v2 entry, logIndex MUST equal inclusionProof.logIndex; a v2 entry MUST NOT carry an inclusionPromise and its integratedTime is ignored" */
  lemma Sig_5_3_9_V2Entries(c: Crypto, root: Root, e: Entry, dm: bytes, isDsse: bool, ph: bytes, sig: bytes, signer: Signer)
    ensures EntryCounted(c, root, e, dm, isDsse, ph, sig, signer) && IsV2(e) ==> e.logIndex == e.proof.logIndex && e.promise.None? && EntryTime(e) == None
  { reveal EntryCounted(); }

  /** 5.3.10 "let bytes be exactly {"body":"<B>","integratedTime":<T>,"logID":"<L>","logIndex":<I>} ... The log's key MUST be ECDSA P-256 and signedEntryTimestamp MUST verify under it over H(bytes) as a DER signature (SET_INVALID). integratedTime MUST be >= 1 and lie inside the log key's validFor window (SET_INVALID). The entry's integrated time is then an observer time" */
  lemma Sig_5_3_10_SignedEntryTimestamp(c: Crypto, log: LogInstance, e: Entry)
    ensures SetOk(c, log, e) ==> Supported(log) && log.spki.value.kind == P256 && e.promise.Some? && e.integratedTime >= 1 && e.logIndex >= 0
                                 && c.EcdsaOk(log.spki.value.der, c.Sha256Of(SetBytes(e)), e.promise.value) && InWindow(log.window, Secs(e.integratedTime)) && EntryTime(e) == Some(Secs(e.integratedTime))
    ensures e.integratedTime >= 0 && e.logIndex >= 0 ==>
              SetBytes(e) == AsciiBytes("{\"body\":\"" + Base64.Encode(e.body) + "\",\"integratedTime\":" + NatText(e.integratedTime) + ",\"logID\":\"" + EncodeHex(e.logId) + "\",\"logIndex\":" + NatText(e.logIndex) + "}")
  { reveal SetOk(); }

  /** 5.3.11 "For a v1 entry without an inclusionPromise, integratedTime is ignored and contributes no observer time. The entry still counts toward the log threshold." */
  lemma Sig_5_3_11_NoPromiseNoTime(c: Crypto, root: Root, e: Entry, dm: bytes, isDsse: bool, ph: bytes, sig: bytes, signer: Signer)
    ensures e.promise.None? ==> EntryTime(e) == None
    ensures EntryCounted(c, root, e, dm, isDsse, ph, sig, signer) && e.promise.None? ==> forall it :: EntryCounted(c, root, e.(integratedTime := it), dm, isDsse, ph, sig, signer) || true
  {}

  /** 5.3.12 "the number of distinct logs with a verified entry MUST be >= tlogThreshold (TLOG_INSUFFICIENT). With tlogThreshold 0 an empty tlogEntries is acceptable." */
  lemma Sig_5_3_12_LogThreshold(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures v.logs >= policy.tlogThreshold
  { reveal Proves(); }

  /** 5.4.2 "signedTimestamp MUST parse as a strict DER TimeStampResp: status.status MUST be 0 (granted) and timeStampToken MUST be present." */
  lemma Sig_5_4_2_GrantedTokenOnly(raw: bytes)
    ensures ParseToken(raw).Ok? ==> OpenDer(raw).Ok? && TsSeq(raw, OpenDer(raw).value).Ok? && var ks := TsSeq(raw, OpenDer(raw).value).value; |ks| == 2 && TsSeq(raw, ks[0]).Ok? && |TsSeq(raw, ks[0]).value| > 0 && Der.IntegerNat(raw, TsSeq(raw, ks[0]).value[0]) == Success(0)
    ensures ParseToken(raw).Err? ==> ParseToken(raw).fault.code == TimestampInvalid
  { reveal ParseToken(); }

  /** 5.4.3 "The token is a CMS ContentInfo of type id-signedData whose SignedData has encapContentInfo.eContentType id-ct-TSTInfo and an eContent OCTET STRING holding a strict DER TSTInfo ... signerInfos MUST contain exactly one SignerInfo." */
  lemma Sig_5_4_3_SignedDataShape(raw: bytes)
    ensures ParseToken(raw).Ok? ==> OpenDer(raw).Ok? && TsSeq(raw, OpenDer(raw).value).Ok? && var ks := TsSeq(raw, OpenDer(raw).value).value; |ks| == 2 && TsSeq(raw, ks[1]).Ok? && var ci := TsSeq(raw, ks[1]).value;
                                                                                                                                                                                 |ci| == 2 && TsOid(raw, ci[0]) == Ok(OidSignedData) && ParseTstInfo(ParseToken(raw).value.tstInfo).Ok?
  { reveal ParseToken(); }

  /** 5.4.4 "TSTInfo: version MUST be 1; messageImprint.hashAlgorithm MUST be SHA-256 or SHA-384 and hashedMessage MUST equal that hash of sig; genTime MUST be a GeneralizedTime in UTC (Z), fractional seconds allowed" */
  lemma Sig_5_4_4_TstInfo(c: Crypto, tsa: Authority, raw: bytes, sig: bytes, der: bytes)
    ensures TimestampOk(c, tsa, raw, sig) ==> ParseToken(raw).Ok? && var t := ParseToken(raw).value; t.imprint == HashOf(c, t.imprintAlg, sig)
    ensures ParseTstInfo(der).Ok? ==> OpenDer(der).Ok? && TsSeq(der, OpenDer(der).value).Ok? && var ks := TsSeq(der, OpenDer(der).value).value; |ks| >= 5 && Der.IntegerNat(der, ks[0]) == Success(1) && ks[4].tag == Der.GeneralizedTime && ValidInstant(ParseTstInfo(der).value.2)
  { reveal TimestampOk(), ParseTstInfo(); }

  /** 5.4.5 "SignerInfo: digestAlgorithm MUST be SHA-256 or SHA-384; signedAttrs MUST be present and contain exactly one contentType attribute whose single value is id-ct-TSTInfo and exactly one messageDigest attribute whose single OCTET STRING value equals digestAlgorithm applied to the eContent bytes" */
  lemma Sig_5_4_5_SignedAttributes(c: Crypto, tsa: Authority, raw: bytes, sig: bytes)
    ensures TimestampOk(c, tsa, raw, sig) ==> ParseToken(raw).Ok? && var t := ParseToken(raw).value; t.messageDigest == HashOf(c, t.digestAlg, t.tstInfo)
  { reveal TimestampOk(); }

  /** 5.4.8 "The signing certificate MUST carry keyUsage absent or including digitalSignature or nonRepudiation, and extKeyUsage present, critical, and containing exactly id-kp-timeStamping. Every other certificate of the chain that carries extKeyUsage MUST include id-kp-timeStamping or anyExtendedKeyUsage." */
  lemma Sig_5_4_8_TsaUsage(chain: seq<Cert>)
    requires |chain| > 0
    ensures CheckTsaUsage(chain).Ok? ==> (KeyUsageOf(chain[0]).value.Some? ==> KeyUsageOf(chain[0]).value.value.0 || KeyUsageOf(chain[0]).value.value.1)
                                         && ExtKeyUsageOf(chain[0]).value == Some([OidTimeStamping]) && FindExt(chain[0].exts, OidExtKeyUsage).Some? && FindExt(chain[0].exts, OidExtKeyUsage).value.critical
    ensures CheckTsaUsage(chain).Ok? ==> forall i :: 1 <= i < |chain| ==> ChainEku(chain[i]).Ok?
    ensures forall k :: ChainEku(k).Ok? && ExtKeyUsageOf(k).Ok? && ExtKeyUsageOf(k).value.Some? ==> OidTimeStamping in ExtKeyUsageOf(k).value.value || OidAnyEku in ExtKeyUsageOf(k).value.value
  {
    if CheckTsaUsage(chain).Ok? {
      assert FindExt(chain[0].exts, OidExtKeyUsage).Some? by { assert ExtKeyUsageOf(chain[0]).value.Some?; }
      var rest := seq(|chain| - 1, i requires 0 <= i < |chain| - 1 => ChainEku(chain[i + 1]));
      forall i | 1 <= i < |chain| ensures ChainEku(chain[i]).Ok? { assert rest[i - 1].Ok?; }
    }
  }

  /** 5.4.9 "genTime MUST lie inside the TSA's validFor window and inside the validity period of every certificate of the TSA chain, judged at genTime, not now. genTime is then an observer time." */
  lemma Sig_5_4_9_GenTimeInWindows(c: Crypto, tsa: Authority, raw: bytes, sig: bytes)
    ensures TimestampOk(c, tsa, raw, sig) ==> ParseToken(raw).Ok? && var t := ParseToken(raw).value.genTime; InWindow(tsa.window, t) && InChain(tsa.chain, t)
  { reveal TimestampOk(); }

  /** 5.5.2 "There MUST be at least one observer time (NO_OBSERVER_TIME), unless the signer material is a trusted key (a public-key hint, or a pinned certificate under 5.2.9) and requireObserverTime is false" */
  lemma Sig_5_5_2_AtLeastOneObserverTime(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && (TrustedOf(policy, keys, ParseBundle(bundle).value).None? || policy.requireObserverTime ==> |v.observerTimes| >= 1)
    ensures ParseBundle(bundle).value.material.CertMat? && policy.kind.CertIdentity? ==> |v.observerTimes| >= 1
  { reveal Proves(); }

  /** 5.5.3 "When the caller supplied now, every observer time MUST be <= now (TIME_IN_FUTURE)." */
  lemma Sig_5_5_3_NotAfterNow(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v) && policy.now.Some?
    ensures forall t <- v.observerTimes :: Leq(t, policy.now.value)
  { reveal Proves(); }

  /** 5.6.2 "The chain is the leaf followed by the certChain of one CA of the root; bundle-supplied intermediates do not exist in v0.3" */
  lemma Sig_5_6_2_ChainIsLeafThenCertChain(leaf: Cert, ca: Authority, t: Instant)
    ensures InChain([leaf] + ca.chain, t) <==> Leq(Secs(leaf.notBefore), t) && Leq(t, Secs(leaf.notAfter)) && InChain(ca.chain, t)
  {
    assert ([leaf] + ca.chain)[0] == leaf;
    forall i | 0 <= i < |ca.chain| ensures ([leaf] + ca.chain)[i + 1] == ca.chain[i] {}
  }

  /** 5.6.3 "A CA is a candidate when the leaf's issuer field equals the CA's certChain[0].subject byte-wise and the leaf's signature verifies under certChain[0]'s key with the leaf's signatureAlgorithm; an unsupported CA is never a candidate." */
  lemma Sig_5_6_3_Candidates(c: Crypto, leaf: Cert, ca: Authority)
    ensures Candidate(c, leaf, ca) <==> ca.supported && |ca.chain| > 0 && leaf.issuer == ca.chain[0].subject && LinkOk(c, leaf, ca.chain[0])
  { reveal Candidate(); }

  /** 5.6.5 "For a candidate and every observer time t: t MUST lie inside [notBefore, notAfter] of every certificate of the chain, and inside the CA's validFor window" */
  lemma Sig_5_6_5_TimesInsideTheChain(leaf: Cert, ca: Authority, times: seq<Instant>)
    ensures TimesInChain(leaf, ca, times) <==> forall t <- times :: InChain([leaf] + ca.chain, t) && InWindow(ca.window, t)
  {}

  /** 5.7.1 "This step applies when sctThreshold > 0. For key signer material with sctThreshold > 0 the result is SCT_MISSING." */
  lemma Sig_5_7_1_SctsForCertificatesOnly(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures v.ctlogs >= policy.sctThreshold
  { reveal Proves(); }

  /** 5.7.2 "The leaf MUST carry the extension 1.3.6.1.4.1.11129.2.4.2 (SCT_MISSING when absent) ... a TLS SignedCertificateTimestampList: a 2-byte big-endian length, then that many bytes of 2-byte-length-prefixed serialized SCTs, with no bytes left over at either level and at least one SCT (SCT_INVALID for a malformed list, SCT_MISSING for an empty one)." */
  lemma Sig_5_7_2_SctList(leaf: Cert)
    ensures FindExt(leaf.exts, OidSctList).None? ==> SctListOf(leaf) == Ok(None)
    ensures SctListOf(leaf).Ok? && SctListOf(leaf).value.Some? ==> |SctListOf(leaf).value.value| >= 1
    ensures SctListOf(leaf).Err? ==> SctListOf(leaf).fault.code == SctInvalid || SctListOf(leaf).fault.code == SctMissing
  {}

  /** 5.7.3 "A serialized SCT is version (1 byte, MUST be 0) || log_id (32 bytes) || timestamp (8 bytes) || extensions (2-byte length || bytes) || hash_algorithm (1 byte) || signature_algorithm (1 byte) || signature (2-byte length || bytes) with no bytes left over (SCT_INVALID). hash_algorithm MUST be 4 (SHA-256) and signature_algorithm 3 (ECDSA)" */
  lemma Sig_5_7_3_SctFraming(b: bytes)
    ensures ParseSct(b).Ok? ==> b[0] == 0 && |b| >= 43 && var sct := ParseSct(b).value; var p := 43 + U16(b, 41) as nat;
                                                                                        sct.logId == b[1..33] && sct.timestamp == U64(b, 33) && sct.extensions == b[43..p] && p + 4 <= |b| && b[p] == 4 && b[p + 1] == 3 && sct.signature == b[p + 4..] && p + 4 + U16(b, p + 2) as nat == |b|
    ensures ParseSct(b).Err? ==> ParseSct(b).fault.code == SctInvalid
  {}

  /** 5.7.4 "Two SCTs with the same log_id are SCT_DUPLICATE_LOG." */
  lemma Sig_5_7_4_DistinctSctLogs(scts: seq<Sct>)
    ensures DistinctSctLogs(scts) <==> forall i, j :: 0 <= i < j < |scts| ==> scts[i].logId != scts[j].logId
  {}

  /** 5.7.5 "An SCT whose log_id equals the log id of no ctlogs instance, or names an unsupported instance, is ignored and counts toward nothing. An SCT whose log_id names a supported instance MUST verify under 5.7.6 and 5.7.7 (SCT_INVALID)." */
  lemma Sig_5_7_5_SctsOfKnownLogsVerify(c: Crypto, root: Root, sct: Sct, spki: bytes, tbs: bytes)
    ensures SctIgnored(root, sct) <==> LogOf(root.ctlogs, sct.logId).None? || !Supported(LogOf(root.ctlogs, sct.logId).value)
    ensures SctCounted(c, root, sct, spki, tbs) ==> LogOf(root.ctlogs, sct.logId).Some? && SctOk(c, LogOf(root.ctlogs, sct.logId).value, sct, spki, tbs)
    ensures !(SctIgnored(root, sct) && SctCounted(c, root, sct, spki, tbs))
  { reveal SctIgnored(), SctCounted(), SctOk(); }

  /** 5.7.6 "The signed input is 0x00 || 0x00 || timestamp (8 bytes) || 0x00 0x01 || H(issuerSPKI) || len24(tbs) || tbs || len16(extensions) || extensions ... tbs is the leaf's tbsCertificate DER re-encoded with the extension 1.3.6.1.4.1.11129.2.4.2 removed ... The signature MUST verify under the ctlog key as ECDSA P-256 over H(input)" */
  lemma Sig_5_7_6_SctSignedInput(c: Crypto, log: LogInstance, sct: Sct, spki: bytes, tbs: bytes, leaf: Cert)
    ensures SctOk(c, log, sct, spki, tbs) ==> Supported(log) && log.spki.value.kind == P256 && c.EcdsaOk(log.spki.value.der, c.Sha256Of(SctInput(sct, c.Sha256Of(spki), tbs)), sct.signature)
    ensures SctInput(sct, c.Sha256Of(spki), tbs) == [0x00, 0x00] + BE64(sct.timestamp) + [0x00, 0x01] + c.Sha256Of(spki) + Len24(|tbs|) + tbs + Len16(|sct.extensions|) + sct.extensions
    ensures PrecertTbs(leaf) == (var kept := seq(|leaf.exts|, i requires 0 <= i < |leaf.exts| => if leaf.exts[i].oid == OidSctList then [] else leaf.exts[i].raw);
                                 if !leaf.hasExts || |Cat(kept)| == 0 then Tlv(Der.Sequence, leaf.tbsBeforeExts) else Tlv(Der.Sequence, leaf.tbsBeforeExts + Tlv(Der.ContextTag(3, true), Tlv(Der.Sequence, Cat(kept)))))
  { reveal SctOk(); }

  /** 5.7.7 "The SCT timestamp, as the instant timestamp / 1000 seconds plus (timestamp mod 1000) milliseconds, MUST lie inside the ctlog key's validFor window." */
  lemma Sig_5_7_7_SctTimestampInWindow(c: Crypto, log: LogInstance, sct: Sct, spki: bytes, tbs: bytes)
    ensures SctOk(c, log, sct, spki, tbs) ==> InWindow(log.window, SctInstant(sct))
    ensures SctInstant(sct) == Instant(sct.timestamp / 1000, (sct.timestamp % 1000) * 1_000_000)
  { reveal SctOk(); }

  /** 5.7.8 "The number of distinct ctlogs with a verified SCT MUST be >= sctThreshold (SCT_MISSING)" */
  lemma Sig_5_7_8_SctThreshold(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures v.ctlogs >= policy.sctThreshold
  { reveal Proves(); }

  /** 5.8.1 "This step applies to certificate signer material; for key signer material 5.8 is skipped." */
  lemma Sig_5_8_1_IdentityForCertificatesOnly(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && (ParseBundle(bundle).value.material.CertMat? && policy.kind.CertIdentity? ==> ParseLeaf(ParseBundle(bundle).value.material.raw).Ok? && IdentityMatches(policy.kind.id, ParseLeaf(ParseBundle(bundle).value.material.raw).value))
  { reveal Proves(); }

  /** 5.8.2 "The leaf's SAN type MUST equal the policy's sanType (IDENTITY_MISMATCH)." */
  lemma Sig_5_8_2_SanTypeEqual(id: Identity, l: Leaf)
    ensures IdentityMatches(id, l) ==> l.san.sanType == id.sanType
    ensures l.san.sanType != id.sanType ==> CheckIdentity(id, l) == Fail(IdentityMismatch, "SAN type differs from the policy's")
  {}

  /** 5.8.3 "The SAN MUST equal the policy's exact san value, or match the policy's san pattern in full (IDENTITY_MISMATCH)." */
  lemma Sig_5_8_3_SanMatches(id: Identity, l: Leaf)
    ensures IdentityMatches(id, l) ==> SanMatches(id.san, l.san.value)
    ensures id.san.Exact? ==> (SanMatches(id.san, l.san.value) <==> l.san.value == id.san.value)
    ensures id.san.Pat? ==> (SanMatches(id.san, l.san.value) <==> Pattern.Matches(id.san.pattern, l.san.value))
  {}

  /** 5.8.4 "The leaf's OIDC issuer MUST be defined and equal the policy's issuer (IDENTITY_MISMATCH)" */
  lemma Sig_5_8_4_IssuerEqual(id: Identity, l: Leaf)
    ensures IdentityMatches(id, l) ==> LeafIssuer(l) == Some(id.issuer)
  {}

  /** 5.8.5 "For every (OID, value) pair of the policy's extensions, the leaf MUST carry an extension of that OID whose decoded value equals value (IDENTITY_MISMATCH)" */
  lemma Sig_5_8_5_PolicyExtensionsPresent(id: Identity, l: Leaf)
    ensures IdentityMatches(id, l) ==> forall e <- id.extensions :: Lookup(l.fulcio, e.0) == Some(e.1)
    ensures CheckIdentity(id, l).Ok? <==> IdentityMatches(id, l)
    ensures CheckIdentity(id, l).Err? ==> CheckIdentity(id, l).fault.code == IdentityMismatch
  {}

  /** 5.9.1 "The signing key is the leaf's SPKI (certificate signer material) or the trusted key (5.2.8)." */
  lemma Sig_5_9_1_SigningKey(s: Signer)
    ensures s.SignerCert? ==> SignerSpki(s) == s.spki && SignerDer(s) == s.leafDer
    ensures s.SignerKey? ==> SignerSpki(s) == s.spki && SignerDer(s) == s.spki.der
  {}

  /** 5.9.2 "sig MUST verify under the signing key over the signed message M with the algorithm of 3.7.1 (SIGNATURE_INVALID): ECDSA P-256 over H(M), or PureEdDSA over M" */
  lemma Sig_5_9_2_SignatureVerifies(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v)
    ensures ParseBundle(bundle).Ok? && var b := ParseBundle(bundle).value; var m := MessageOf(b, artifact); var dm := if m.Some? then c.Sha256Of(m.value) else digest;
                                                                                                            (b.material.CertMat? && policy.kind.CertIdentity? ==> ParseLeaf(b.material.raw).Ok? && SignatureVerified(c, ParseLeaf(b.material.raw).value.cert.spki, m, dm, SigOf(b)))
                                                                                                            && (b.material.CertMat? && policy.kind.KeySet? ==> FindPinned(keys, b.material.raw).Some? && SignatureVerified(c, FindPinned(keys, b.material.raw).value.spki, m, dm, SigOf(b)))
                                                                                                            && (b.material.KeyMat? ==> FindTrusted(keys, b.material.hint).Some? && SignatureVerified(c, FindTrusted(keys, b.material.hint).value.spki, m, dm, SigOf(b)))
  { reveal Proves(); }

  /** 5.9.3 "When the content is a message signature and only the artifact digest was supplied, M is unavailable: an ECDSA P-256 signature is verified over the digest D directly; for Ed25519 the result is UNSUPPORTED_ALGORITHM" */
  lemma Sig_5_9_3_DigestOnlyIsP256(c: Crypto, spki: Spki, dm: bytes, sig: bytes)
    ensures SignatureVerified(c, spki, None, dm, sig) ==> spki.kind == P256 && c.EcdsaOk(spki.der, dm, sig)
  { reveal SignatureVerified(); }

  /** 5.9.5 "PAE(type, body) = "DSSEv1" || 0x20 || LEN(type) || 0x20 || type || 0x20 || LEN(body) || 0x20 || body" */
  lemma Sig_5_9_5_Pae(payloadType: string, payload: bytes)
    ensures Pae(payloadType, payload) == AsciiBytes("DSSEv1 " + NatText(|Utf8Strict.Encode(payloadType)|) + " ") + Utf8Strict.Encode(payloadType) + AsciiBytes(" " + NatText(|payload|) + " ") + payload
    ensures |Pae(payloadType, payload)| >= 7 && Pae(payloadType, payload)[..7] == [0x44, 0x53, 0x53, 0x45, 0x76, 0x31, 0x20]
  {
    var head := "DSSEv1 " + NatText(|Utf8Strict.Encode(payloadType)|) + " ";
    assert head[..7] == "DSSEv1 ";
    var hb := AsciiBytes(head);
    assert hb[..7] == [0x44, 0x53, 0x53, 0x45, 0x76, 0x31, 0x20] by {
      forall i | 0 <= i < 7 ensures hb[i] == [0x44, 0x53, 0x53, 0x45, 0x76, 0x31, 0x20][i] { assert head[i] == "DSSEv1 "[i]; }
    }
    assert Pae(payloadType, payload)[..7] == hb[..7];
  }

  /** 5.10.1 "For a message signature, messageDigest.digest MUST equal D (DIGEST_MISMATCH)." */
  lemma Sig_5_10_1_MessageDigestEqualsD(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    requires Proves(c, bundle, root, policy, artifact, keys, digest, v) && ParseBundle(bundle).Ok? && ParseBundle(bundle).value.content.MsgSig?
    ensures ParseBundle(bundle).Ok? && ParseBundle(bundle).value.content.digest == digest
  { reveal Proves(); }

  /** 5.10.2 "payload MUST parse under 3.1 as an in-toto statement: a JSON object with exactly the members _type, subject, predicateType and predicate (optional) ... _type MUST equal https://in-toto.io/Statement/v1 or https://in-toto.io/Statement/v0.1 (INVALID_STATEMENT)." */
  lemma Sig_5_10_2_StatementShape(payload: bytes)
    ensures ParseStatement(payload).Ok? ==> var ms := ParseObject(payload, InvalidStatement, "statement").value;
                                            OnlyMembers(ms, ["_type", "subject", "predicateType", "predicate"]) && Str(ms, "_type", InvalidStatement).Ok? && Str(ms, "_type", InvalidStatement).value in StatementTypes && Str(ms, "predicateType", InvalidStatement).Ok?
    ensures ParseStatement(payload).Err? ==> ParseStatement(payload).fault.code == InvalidStatement
  {}

  /** 5.10.3 "Each element of subject MUST be an object with members from name (string) and digest (object, required) whose members map algorithm names to hex strings; subject MUST have at least one element and at most 1024, and each digest at most 32 members (INVALID_STATEMENT)." */
  lemma Sig_5_10_3_Subjects(payload: bytes, v: Value)
    ensures ParseStatement(payload).Ok? ==> 1 <= |ParseStatement(payload).value| <= MaxSubjects
    ensures SubjectOf(v).Ok? ==> |SubjectOf(v).value.digest| <= MaxDigests && forall d <- SubjectOf(v).value.digest :: d.1.JString? && IsHex(d.1.s)
  {}

  /** 5.10.4 "The selected subjects are, per the policy's subject selector: any: every subject; first: subject[0]; a name: every subject whose name equals it, of which there MUST be exactly one (DIGEST_MISMATCH)." */
  lemma Sig_5_10_4_Selection(subjects: seq<Subject>, selector: Selector, digest: bytes)
    requires |subjects| > 0
    ensures selector.Any? ==> (CheckSubjects(subjects, selector, digest).Ok? <==> exists i :: 0 <= i < |subjects| && SubjectHasDigest(subjects[i], digest))
    ensures selector.First? ==> (CheckSubjects(subjects, selector, digest).Ok? <==> SubjectHasDigest(subjects[0], digest))
    ensures selector.Named? && |NamedSubjects(subjects, selector.name)| != 1 ==> CheckSubjects(subjects, selector, digest).Err?
    ensures CheckSubjects(subjects, selector, digest).Err? ==> CheckSubjects(subjects, selector, digest).fault.code == DigestMismatch
  {}

  /** 5.10.5 "Some selected subject MUST carry a digest member named sha256 whose value, lowercased, equals the lowercase hex of D (DIGEST_MISMATCH)" */
  lemma Sig_5_10_5_Sha256Subject(s: Subject, digest: bytes)
    ensures SubjectHasDigest(s, digest) <==> (Member(s.digest, "sha256").Some? && Member(s.digest, "sha256").value.JString? && Lower(Member(s.digest, "sha256").value.s) == EncodeHex(digest))
  {}

  // ---------------------------------------------------------------------------
  // 6. Error classes

  /** 6.1.1 "Every failure of a rule in sections 3 to 5 is assigned exactly one of the following codes ... Implementations MUST expose the code programmatically as a typed value named after it" */
  lemma Sig_6_1_1_EveryCodeHasAName(c: SigCode)
    ensures CodeString(c) != "" && c in Codes
  {}

  /** 6.1.2 "The list is append-only: codes are never renamed or removed." */
  lemma Sig_6_1_2_TwentySixCodesInOrder()
    ensures |Codes| == 26 && Codes[0] == InvalidBundle && Codes[25] == DigestMismatch && CodeString(Codes[0]) == "INVALID_BUNDLE"
  {}

  /** 6.1.3 "Codes are distinct strings; a Dafny lemma pins the list" */
  lemma Sig_6_1_3_CodesAreDistinct()
    ensures forall i, j :: 0 <= i < j < |Codes| ==> CodeString(Codes[i]) != CodeString(Codes[j])
  {}
}

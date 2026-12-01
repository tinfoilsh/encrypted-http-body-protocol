// Sigstore bundle verification core: sigstore/SPEC.md as Dafny, in the shape
// of the EHBP core (ehbp_events.dfy). Everything the specification decides
// is here: the strict JSON reader of 3.1, the bundle (3.2), the policy (3.5),
// the trusted root (section 4) with its unsupported entries (4.5), X.509 over
// Kit.Der, the Rekor entry bodies over Kit.Jcs, checkpoints, the Merkle path
// over Kit.Merkle, signed entry timestamps, RFC 3161 tokens, SCTs with the
// precert TBS, DSSE, in-toto statements, the identity patterns over
// Kit.Pattern, the observer times and the evaluation order of 5.0.1. The
// native surface is the Crypto trait: two hashes and two signature checks,
// every input as the port's library wants it (SPKI DER keys, a digest for
// ECDSA, the message for Ed25519, DER Ecdsa-Sig-Value / 64-byte signatures).
// Verify is the entry point; its postconditions (section "Proofs") state what
// a Success proves. sigstore_rules.dfy pins the rules, sigstore_tests.dfy
// drives the vectors; neither is translated.
include "std/Wrappers.dfy"
include "std/BoundedInts.dfy"
include "std/Math.dfy"
include "kit/Bytes.dfy"
include "kit/Hex.dfy"
include "kit/Json.dfy"
include "kit/Jcs.dfy"
include "kit/Base64.dfy"
include "kit/Utf8Strict.dfy"
include "kit/Der.dfy"
include "kit/Merkle.dfy"
include "kit/Time.dfy"
include "kit/Pattern.dfy"

module Sigstore {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import Jcs = Kit.Jcs
  import Base64 = Kit.Base64
  import Utf8Strict = Kit.Utf8Strict
  import Der = Kit.Der
  import Merkle = Kit.Merkle
  import Time = Kit.Time
  import Pattern = Kit.Pattern

  // ---------------------------------------------------------------------------
  // SPEC 6: the error classes, in the order of the 6.1.2 table.

  datatype SigCode =
    | InvalidBundle
    | UnsupportedBundleVersion
    | InvalidTrustedRoot
    | InvalidPolicy
    | UnsupportedAlgorithm
    | CertificateInvalid
    | CertificateExpired
    | IdentityMismatch
    | KeyNotTrusted
    | KeyExpired
    | SctMissing
    | SctInvalid
    | SctDuplicateLog
    | LogNotTrusted
    | TlogEntryInvalid
    | CheckpointInvalid
    | InclusionProofInvalid
    | SetInvalid
    | TlogInsufficient
    | TimestampInvalid
    | NoObserverTime
    | TimeInFuture
    | PayloadTypeUnsupported
    | SignatureInvalid
    | InvalidStatement
    | DigestMismatch

  function CodeString(c: SigCode): string
  {
    match c
    case InvalidBundle => "INVALID_BUNDLE"
    case UnsupportedBundleVersion => "UNSUPPORTED_BUNDLE_VERSION"
    case InvalidTrustedRoot => "INVALID_TRUSTED_ROOT"
    case InvalidPolicy => "INVALID_POLICY"
    case UnsupportedAlgorithm => "UNSUPPORTED_ALGORITHM"
    case CertificateInvalid => "CERTIFICATE_INVALID"
    case CertificateExpired => "CERTIFICATE_EXPIRED"
    case IdentityMismatch => "IDENTITY_MISMATCH"
    case KeyNotTrusted => "KEY_NOT_TRUSTED"
    case KeyExpired => "KEY_EXPIRED"
    case SctMissing => "SCT_MISSING"
    case SctInvalid => "SCT_INVALID"
    case SctDuplicateLog => "SCT_DUPLICATE_LOG"
    case LogNotTrusted => "LOG_NOT_TRUSTED"
    case TlogEntryInvalid => "TLOG_ENTRY_INVALID"
    case CheckpointInvalid => "CHECKPOINT_INVALID"
    case InclusionProofInvalid => "INCLUSION_PROOF_INVALID"
    case SetInvalid => "SET_INVALID"
    case TlogInsufficient => "TLOG_INSUFFICIENT"
    case TimestampInvalid => "TIMESTAMP_INVALID"
    case NoObserverTime => "NO_OBSERVER_TIME"
    case TimeInFuture => "TIME_IN_FUTURE"
    case PayloadTypeUnsupported => "PAYLOAD_TYPE_UNSUPPORTED"
    case SignatureInvalid => "SIGNATURE_INVALID"
    case InvalidStatement => "INVALID_STATEMENT"
    case DigestMismatch => "DIGEST_MISMATCH"
  }

  const Codes: seq<SigCode> := [InvalidBundle, UnsupportedBundleVersion, InvalidTrustedRoot, InvalidPolicy, UnsupportedAlgorithm,
                                CertificateInvalid, CertificateExpired, IdentityMismatch, KeyNotTrusted, KeyExpired, SctMissing, SctInvalid, SctDuplicateLog,
                                LogNotTrusted, TlogEntryInvalid, CheckpointInvalid, InclusionProofInvalid, SetInvalid, TlogInsufficient, TimestampInvalid,
                                NoObserverTime, TimeInFuture, PayloadTypeUnsupported, SignatureInvalid, InvalidStatement, DigestMismatch]

  // What a failed Verify carries, as EHBP's Fault: Result<Verified, SigFault>.
  datatype SigFault = SigFault(code: SigCode, message: string)

  // The failure-compatible result the core threads with `:-` (Std.Wrappers.Result
  // is vendored without its members); Verify converts to Result at its boundary.
  datatype Chk<+T> = Ok(value: T) | Err(fault: SigFault) {
    predicate IsFailure() { Err? }
    function PropagateFailure<U>(): Chk<U> requires Err? { Err(fault) }
    function Extract(): T requires Ok? { value }
  }

  function Fail<T>(code: SigCode, message: string): Chk<T> { Err(SigFault(code, message)) }

  // ---------------------------------------------------------------------------
  // SPEC 3.1.11, 3.1.12, 3.2: bounds.

  const MaxDocument: nat := 4 * 1024 * 1024      // a bundle or a root, encoded
  const MaxCertificate: nat := 16 * 1024
  const MaxBody: nat := 64 * 1024
  const MaxCheckpoint: nat := 16 * 1024
  const MaxTimestamp: nat := 64 * 1024
  const MaxPayload: nat := 4 * 1024 * 1024
  const MaxDepth: nat := 64
  const MaxString: nat := 1024 * 1024            // characters after unescaping
  const MaxEntries: nat := 32
  const MaxTimestamps: nat := 32
  const MaxHashes: nat := 64
  const MaxSignatureLines: nat := 32
  const MaxSubjects: nat := 1024
  const MaxDigests: nat := 32
  const Int64Max: int := 0x7FFF_FFFF_FFFF_FFFF

  // ---------------------------------------------------------------------------
  // SPEC 2.1.13: instants, (seconds since the epoch, nanoseconds), closed windows.

  datatype Instant = Instant(sec: int, nanos: int)

  predicate ValidInstant(t: Instant) { 0 <= t.nanos < 1_000_000_000 }
  predicate Before(a: Instant, b: Instant) { a.sec < b.sec || (a.sec == b.sec && a.nanos < b.nanos) }
  predicate Leq(a: Instant, b: Instant) { !Before(b, a) }
  function Secs(s: int): Instant { Instant(s, 0) }

  datatype Window = Window(start: Instant, end: Option<Instant>)

  predicate InWindow(w: Window, t: Instant) { Leq(w.start, t) && (w.end.None? || Leq(t, w.end.value)) }

  // The decimal value of digit characters.
  function DigitsValue(s: string): nat
    requires forall i :: 0 <= i < |s| ==> IsDigit(s[i])
  {
    if |s| == 0 then 0 else assert IsDigit(s[|s| - 1]); DigitsValue(s[..|s| - 1]) * 10 + (s[|s| - 1] as int - '0' as int)
  }

  predicate AllDigits(s: string) { forall i :: 0 <= i < |s| ==> IsDigit(s[i]) }

  // SPEC 3.1.9: YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z, 'Z' only.
  function ParseTimestamp(s: string): Option<Instant>
    ensures ParseTimestamp(s).Some? ==> ValidInstant(ParseTimestamp(s).value)
  {
    if |s| < 20 then None
    else
      var frac := if s[19] == '.' && |s| >= 21 then s[20 .. |s| - 1] else "";
      if !(|frac| <= 9 && AllDigits(frac)) || (s[19] == '.' && |frac| == 0) then None
      else match Time.FromRfc3339(s) {
             case None => None
             case Some(sec) => FracNanos(frac); Some(Instant(sec, DigitsValue(frac) * Pow10(9 - |frac|)))
           }
  }

  function Pow10(k: nat): nat ensures Pow10(k) > 0 { if k == 0 then 1 else 10 * Pow10(k - 1) }

  lemma DigitsValueBound(s: string)
    requires AllDigits(s)
    ensures DigitsValue(s) < Pow10(|s|)
  { if |s| > 0 { DigitsValueBound(s[..|s| - 1]); } }

  lemma Pow10Mul(a: nat, b: nat) ensures Pow10(a) * Pow10(b) == Pow10(a + b) { if a > 0 { Pow10Mul(a - 1, b); } }

  lemma FracNanos(frac: string)
    requires AllDigits(frac) && |frac| <= 9
    ensures DigitsValue(frac) * Pow10(9 - |frac|) < 1_000_000_000
  {
    DigitsValueBound(frac);
    Pow10Mul(|frac|, 9 - |frac|);
    assert Pow10(9) == 1_000_000_000;
    assert DigitsValue(frac) * Pow10(9 - |frac|) < Pow10(|frac|) * Pow10(9 - |frac|);
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.1: the strict JSON reader over Kit.Json's value and lexer. Kit.Json's
  // parser truncates strings to 1,024 characters (right for EHBP's four
  // fields, wrong for a base64 certificate) and resolves duplicates to the
  // last member; this reader fails instead: a string above MaxString, a
  // duplicate member name (3.1.2), a null member (3.1.5), a lone surrogate
  // escape (3.1.10) and nesting past MaxDepth (3.1.12) are rejected. The
  // recursive ItemsFrom / MembersFrom are the spec; ParseItems / ParseMembers
  // are compiled as loops, as Kit.Json does.

  function Grow(acc: string, add: string): Option<string>
    ensures Grow(acc, add).Some? ==> |Grow(acc, add).value| <= MaxString
  {
    if |acc| + |add| > MaxString then None else Some(acc + add)
  }

  function ParseStr(s: string, i: nat, acc: string): (r: Option<(string, nat)>)
    requires i <= |s| && |acc| <= MaxString
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i
  {
    var j := LiteralEnd(s, i);
    match Grow(acc, s[i .. j]) {
      case None => None
      case Some(run) =>
        if j == |s| then None
        else if s[j] == '"' then Some((run, j + 1))
        else if s[j] as int < 0x20 then None
        else if j + 1 == |s| then None
        else
          var c := s[j + 1];
          var one := if c == '"' || c == '\\' || c == '/' then Some([c]) else if c == 'b' then Some([8 as char]) else if c == 'f' then Some([12 as char])
                     else if c == 'n' then Some("\n") else if c == 'r' then Some("\r") else if c == 't' then Some("\t") else None;
          if one.Some? then (match Grow(run, one.value) { case None => None case Some(r2) => ParseStr(s, j + 2, r2) })
          else if c != 'u' then None
          else match Hex4(s, j + 2) {
                 case None => None
                 case Some(cp) =>
                   if 0xD800 <= cp <= 0xDBFF then
                     var lo := if j + 8 <= |s| && s[j + 6] == '\\' && s[j + 7] == 'u' then Hex4(s, j + 8) else None;
                     if lo.Some? && 0xDC00 <= lo.value <= 0xDFFF then
                       match Grow(run, [(0x10000 + (cp - 0xD800) * 0x400 + (lo.value - 0xDC00)) as char]) { case None => None case Some(r2) => ParseStr(s, j + 12, r2) }
                     else None
                   else if 0xDC00 <= cp <= 0xDFFF then None
                   else match Grow(run, [cp as char]) { case None => None case Some(r2) => ParseStr(s, j + 6, r2) }
               }
    }
  }

  function ParseVal(s: string, i: nat, depth: nat): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 0
  {
    if i == |s| then None
    else if (s[i] == '{' || s[i] == '[') && depth >= MaxDepth then None
    else if s[i] == '{' then ParseMembers(s, SkipWs(s, i + 1), depth + 1, [], {}, true)
    else if s[i] == '[' then ParseItems(s, SkipWs(s, i + 1), depth + 1, [], true)
    else if s[i] == '"' then
      match ParseStr(s, i + 1, []) { case None => None case Some((str, j)) => Some((JString(str), j)) }
    else if s[i] == 't' then Literal(s, i, "true", JBool(true))
    else if s[i] == 'f' then Literal(s, i, "false", JBool(false))
    else if s[i] == 'n' then Literal(s, i, "null", JNull)
    else ParseNumber(s, i)
  }

  function ItemsFrom(s: string, i: nat, depth: nat, acc: seq<Value>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 1
  {
    if i == |s| then None
    else if first && s[i] == ']' then Some((JArray(acc), i + 1))
    else match ParseVal(s, i, depth) {
           case None => None
           case Some((v, k)) =>
             var m := SkipWs(s, k);
             if m == |s| then None
             else if s[m] == ',' then ItemsFrom(s, SkipWs(s, m + 1), depth, acc + [v], false)
             else if s[m] == ']' then Some((JArray(acc + [v]), m + 1))
             else None
         }
  }

  function ParseItems(s: string, i: nat, depth: nat, acc: seq<Value>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 2
  {
    ItemsFrom(s, i, depth, acc, first)
  }
  by method {
    var a := new Value[0](_ => JNull);
    var n, j, f := 0, i, first;
    assert acc + a[..0] == acc;
    while true
      invariant fresh(a) && i <= j <= |s| && n <= a.Length
      invariant ItemsFrom(s, i, depth, acc, first) == ItemsFrom(s, j, depth, acc + a[..n], f)
      decreases |s| - j
    {
      if j == |s| { return None; }
      if f && s[j] == ']' { return Some((JArray(acc + a[..n]), j + 1)); }
      var r := ParseVal(s, j, depth);
      if r.None? { return None; }
      var (v, k) := r.value;
      var m := SkipWs(s, k);
      if m == |s| { return None; }
      if s[m] == ']' { return Some((JArray(acc + a[..n] + [v]), m + 1)); }
      if s[m] != ',' { return None; }
      ghost var pre := acc + a[..n];
      a := Append(a, n, v);
      assert acc + a[..n + 1] == pre + [v];
      n, j, f := n + 1, SkipWs(s, m + 1), false;
    }
  }

  // `seen` holds the names read so far: a repeated name (3.1.2) or a null value (3.1.5) fails the document.
  function MembersFrom(s: string, i: nat, depth: nat, acc: seq<(string, Value)>, seen: set<string>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 1
  {
    if i == |s| then None
    else if first && s[i] == '}' then Some((JObject(acc), i + 1))
    else if s[i] != '"' then None
    else match ParseStr(s, i + 1, []) {
           case None => None
           case Some((name, k)) =>
             var c := SkipWs(s, k);
             if c == |s| || s[c] != ':' || name in seen then None
             else match ParseVal(s, SkipWs(s, c + 1), depth) {
                    case None => None
                    case Some((v, k2)) =>
                      var m := SkipWs(s, k2);
                      if m == |s| || v.JNull? then None
                      else if s[m] == ',' then MembersFrom(s, SkipWs(s, m + 1), depth, acc + [(name, v)], seen + {name}, false)
                      else if s[m] == '}' then Some((JObject(acc + [(name, v)]), m + 1))
                      else None
                  }
         }
  }

  function ParseMembers(s: string, i: nat, depth: nat, acc: seq<(string, Value)>, seen: set<string>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 2
  {
    MembersFrom(s, i, depth, acc, seen, first)
  }
  by method {
    var a := new (string, Value)[0](_ => ("", JNull));
    var n, j, f, names := 0, i, first, seen;
    assert acc + a[..0] == acc;
    while true
      invariant fresh(a) && i <= j <= |s| && n <= a.Length
      invariant MembersFrom(s, i, depth, acc, seen, first) == MembersFrom(s, j, depth, acc + a[..n], names, f)
      decreases |s| - j
    {
      if j == |s| { return None; }
      if f && s[j] == '}' { return Some((JObject(acc + a[..n]), j + 1)); }
      if s[j] != '"' { return None; }
      var rn := ParseStr(s, j + 1, []);
      if rn.None? { return None; }
      var (name, k) := rn.value;
      var c := SkipWs(s, k);
      if c == |s| || s[c] != ':' || name in names { return None; }
      var r := ParseVal(s, SkipWs(s, c + 1), depth);
      if r.None? { return None; }
      var (v, k2) := r.value;
      var m := SkipWs(s, k2);
      if m == |s| || v.JNull? { return None; }
      if s[m] == '}' { return Some((JObject(acc + a[..n] + [(name, v)]), m + 1)); }
      if s[m] != ',' { return None; }
      ghost var pre := acc + a[..n];
      a := Append(a, n, (name, v));
      assert acc + a[..n + 1] == pre + [(name, v)];
      n, j, f, names := n + 1, SkipWs(s, m + 1), false, names + {name};
    }
  }

  // One value, whitespace around it only (RFC 8259 text).
  function ParseDoc(s: string): Option<Value>
  {
    match ParseVal(s, SkipWs(s, 0), 0) {
      case None => None
      case Some((v, j)) => if SkipWs(s, j) == |s| then Some(v) else None
    }
  }

  // A document's bytes to its object: UTF-8 (3.1.10), the reader above, an object at the top.
  function ParseObject(b: bytes, code: SigCode, what: string): (r: Chk<seq<(string, Value)>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Utf8Strict.DecodeStrict(b) {
      case None => Fail(code, what + ": not UTF-8")
      case Some(text) =>
        match ParseDoc(text) {
          case Some(JObject(ms)) => Ok(ms)
          case Some(_) => Fail(code, what + ": not a JSON object")
          case None => Fail(code, what + ": not JSON")
        }
    }
  }

  // --- Typed members (3.1.4 to 3.1.9) ----------------------------------------

  type Members = seq<(string, Value)>

  function Has(ms: Members, name: string): bool { Member(ms, name).Some? }

  function Str(ms: Members, name: string, code: SigCode): (r: Chk<string>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JString(v)) => Ok(v) case Some(_) => Fail(code, name + ": not a string") case None => Fail(code, name + ": missing") }
  }

  function OptStr(ms: Members, name: string, code: SigCode): (r: Chk<Option<string>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JString(v)) => Ok(Some(v)) case Some(_) => Fail(code, name + ": not a string") case None => Ok(None) }
  }

  function Obj(ms: Members, name: string, code: SigCode): (r: Chk<Members>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JObject(v)) => Ok(v) case Some(_) => Fail(code, name + ": not an object") case None => Fail(code, name + ": missing") }
  }

  function OptObj(ms: Members, name: string, code: SigCode): (r: Chk<Option<Members>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JObject(v)) => Ok(Some(v)) case Some(_) => Fail(code, name + ": not an object") case None => Ok(None) }
  }

  // An absent array is empty (3.2.5, 4.1.1).
  function Arr(ms: Members, name: string, code: SigCode): (r: Chk<seq<Value>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JArray(v)) => Ok(v) case Some(_) => Fail(code, name + ": not an array") case None => Ok([]) }
  }

  function ReqArr(ms: Members, name: string, code: SigCode): (r: Chk<seq<Value>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) { case Some(JArray(v)) => Ok(v) case Some(_) => Fail(code, name + ": not an array") case None => Fail(code, name + ": missing") }
  }

  // 3.1.6: canonical base64.
  function BytesOf(ms: Members, name: string, code: SigCode): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) {
      case Some(JString(v)) => (match Base64.DecodeStrict(v) { case Some(b) => Ok(b) case None => Fail(code, name + ": not canonical base64") })
      case Some(_) => Fail(code, name + ": not a string")
      case None => Fail(code, name + ": missing")
    }
  }

  // 3.1.7: an optional '-' and digits, no leading zero, as a number or a string, within int64.
  predicate IsInt64Text(t: string)
  {
    var d := if |t| > 0 && t[0] == '-' then t[1..] else t;
    |d| > 0 && AllDigits(d) && (d[0] != '0' || |d| == 1) && |d| <= 19
    && (if |t| > 0 && t[0] == '-' then DigitsValue(d) <= Int64Max + 1 else DigitsValue(d) <= Int64Max)
  }

  function Int64Value(t: string): int
    requires IsInt64Text(t)
  {
    if t[0] == '-' then -(DigitsValue(t[1..]) as int) else DigitsValue(t)
  }

  function Int64(ms: Members, name: string, code: SigCode): (r: Chk<Option<int>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) {
      case Some(JString(v)) => if IsInt64Text(v) then Ok(Some(Int64Value(v))) else Fail(code, name + ": not an int64")
      case Some(JNumber(v)) => if IsInt64Text(v) then Ok(Some(Int64Value(v))) else Fail(code, name + ": not an int64")
      case Some(_) => Fail(code, name + ": not an int64")
      case None => Ok(None)
    }
  }

  function ReqInt64(ms: Members, name: string, code: SigCode): (r: Chk<int>)
    ensures r.Err? ==> r.fault.code == code
  {
    var v :- Int64(ms, name, code);
    if v.None? then Fail(code, name + ": missing") else Ok(v.value)
  }

  // 3.1.9
  function TimestampOf(ms: Members, name: string, code: SigCode): (r: Chk<Option<Instant>>)
    ensures r.Err? ==> r.fault.code == code
  {
    match Member(ms, name) {
      case Some(JString(v)) => (match ParseTimestamp(v) { case Some(t) => Ok(Some(t)) case None => Fail(code, name + ": not an RFC 3339 timestamp") })
      case Some(_) => Fail(code, name + ": not a string")
      case None => Ok(None)
    }
  }

  // 4.1.6: a window with start required and end not before start.
  function WindowOf(ms: Members, code: SigCode): (r: Chk<Window>)
    ensures r.Err? ==> r.fault.code == code
    ensures r.Ok? ==> TimestampOf(ms, "start", code) == Ok(Some(r.value.start)) && (r.value.end.Some? ==> Leq(r.value.start, r.value.end.value))
  {
    var start :- TimestampOf(ms, "start", code);
    var end :- TimestampOf(ms, "end", code);
    if start.None? then Fail(code, "validFor.start: missing")
    else if end.Some? && Before(end.value, start.value) then Fail(code, "validFor.end precedes start")
    else Ok(Window(start.value, end))
  }

  // 3.1.3 for the closed documents: every member name is listed.
  predicate OnlyMembers(ms: Members, allowed: seq<string>) { forall i :: 0 <= i < |ms| ==> ms[i].0 in allowed }

  // ---------------------------------------------------------------------------
  // DER helpers over Kit.Der: byte concatenation as a loop, TLV encoding in the
  // shortest form (for the precert TBS of 5.7.6), OIDs as dotted strings.

  function Cat(parts: seq<bytes>): bytes
    decreases |parts|
  {
    if |parts| == 0 then [] else Cat(parts[..|parts| - 1]) + parts[|parts| - 1]
  }
  by method {
    var total, k := 0, 0;
    while k < |parts|
      invariant 0 <= k <= |parts| && total == |Cat(parts[..k])|
    {
      assert parts[..k + 1][..k] == parts[..k];
      total, k := total + |parts[k]|, k + 1;
    }
    assert parts[..|parts|] == parts;
    var a := new uint8[total](_ => 0);
    var n := 0;
    k := 0;
    CatPrefix(parts, 0);
    while k < |parts|
      invariant 0 <= k <= |parts| && a.Length == total && 0 <= n <= total && n == |Cat(parts[..k])| && a[..n] == Cat(parts[..k])
    {
      CatPrefix(parts, k + 1);
      assert parts[..k + 1][..k] == parts[..k];
      var p := parts[k];
      var j := 0;
      while j < |p|
        invariant 0 <= j <= |p| && n + |p| <= total && a[..n + j] == Cat(parts[..k]) + p[..j]
      {
        a[n + j] := p[j];
        assert p[..j + 1] == p[..j] + [p[j]];
        j := j + 1;
      }
      assert p[..|p|] == p;
      n, k := n + |p|, k + 1;
    }
    return a[..n];
  }

  lemma CatPrefix(parts: seq<bytes>, k: nat)
    requires k <= |parts|
    ensures |Cat(parts[..k])| <= |Cat(parts)|
    decreases |parts| - k
  {
    if k < |parts| { assert parts[..k + 1][..k] == parts[..k]; CatPrefix(parts, k + 1); }
    else { assert parts[..k] == parts; }
  }

  // The big-endian bytes of n without leading zeros (n > 0), at most four of them here.
  function BEBytes(n: nat): bytes
    decreases n
  {
    if n == 0 then [] else BEBytes(n / 256) + [(n % 256) as uint8]
  }

  // Shortest-form length octets (X.690 10.1). A content above 2^32 - 1 bytes cannot
  // occur (every input is bounded by 3.1.11); the branch keeps the function total.
  function LenBytes(n: nat): bytes
  {
    if n < 0x80 then [n as uint8]
    else var b := BEBytes(n); if |b| > 4 then [0x84, 0, 0, 0, 0] else [(0x80 + |b|) as uint8] + b
  }

  function Tlv(tag: uint8, content: bytes): bytes { [tag] + LenBytes(|content|) + content }

  function Raw(b: bytes, n: Der.Node): bytes
    requires Der.Valid(b, n)
  {
    b[n.start .. n.end]
  }

  function OidOf(b: bytes, n: Der.Node): Chk<string>
    requires Der.Valid(b, n)
  {
    match Der.OidArcs(b, n) { case Success(arcs) => Ok(Der.OidString(arcs)) case Failure(e) => Fail(CertificateInvalid, e) }
  }

  function Kids(b: bytes, n: Der.Node): Chk<seq<Der.Node>>
    requires Der.Valid(b, n)
    ensures Kids(b, n).Ok? ==> forall k :: 0 <= k < |Kids(b, n).value| ==> Der.Valid(b, Kids(b, n).value[k]) && n.contentStart <= Kids(b, n).value[k].start && Kids(b, n).value[k].end <= n.end
  {
    match Der.Children(b, n) { case Success(ks) => Ok(ks) case Failure(e) => Fail(CertificateInvalid, e) }
  }

  function Seq(b: bytes, n: Der.Node): Chk<seq<Der.Node>>
    requires Der.Valid(b, n)
    ensures Seq(b, n).Ok? ==> forall k :: 0 <= k < |Seq(b, n).value| ==> Der.Valid(b, Seq(b, n).value[k]) && n.contentStart <= Seq(b, n).value[k].start && Seq(b, n).value[k].end <= n.end
  {
    if n.tag != Der.Sequence then Fail(CertificateInvalid, "DER: expected SEQUENCE") else Kids(b, n)
  }

  function OpenDer(b: bytes): Chk<Der.Node>
    ensures OpenDer(b).Ok? ==> Der.Valid(b, OpenDer(b).value) && OpenDer(b).value.start == 0 && OpenDer(b).value.end == |b|
  {
    match Der.Open(b) { case Success(n) => Ok(n) case Failure(e) => Fail(CertificateInvalid, e) }
  }

  // X.690 11.6: SET OF elements in ascending order of their encodings (shorter padded with zeros).
  predicate BytesLeq(a: bytes, b: bytes)
    decreases |a|
  {
    if |a| == 0 then true
    else if |b| == 0 then a[0] == 0 && BytesLeq(a[1..], [])
    else a[0] < b[0] || (a[0] == b[0] && BytesLeq(a[1..], b[1..]))
  }

  predicate SetOfSorted(b: bytes, ks: seq<Der.Node>)
    requires forall k :: 0 <= k < |ks| ==> Der.Valid(b, ks[k])
  {
    forall i :: 0 <= i < |ks| - 1 ==> BytesLeq(Raw(b, ks[i]), Raw(b, ks[i + 1]))
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.7.2, 3.7.3: keys and signature algorithms.

  const OidEcPublicKey := "1.2.840.10045.2.1"
  const OidP256 := "1.2.840.10045.3.1.7"
  const OidP384 := "1.3.132.0.34"
  const OidEd25519 := "1.3.101.112"
  const OidEcdsaSha256 := "1.2.840.10045.4.3.2"
  const OidEcdsaSha384 := "1.2.840.10045.4.3.3"
  const OidSha256 := "2.16.840.1.101.3.4.2.1"
  const OidSha384 := "2.16.840.1.101.3.4.2.2"

  datatype KeyKind = P256 | P384 | Ed25519 | OtherKey
  datatype SigAlg = EcdsaSha256 | EcdsaSha384 | OtherSig
  datatype Spki = Spki(der: bytes, kind: KeyKind, point: bytes)

  predicate SigningKey(k: KeyKind) { k == P256 || k == Ed25519 }
  predicate ChainKey(k: KeyKind) { k == P256 || k == P384 }

  // The curve equation y^2 = x^3 - 3x + b over the prime field (3.7.2 "on the curve").
  const P256Prime: nat := 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
  const P256B: nat := 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
  const P384Prime: nat := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
  const P384B: nat := 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF

  function OnCurve(x: nat, y: nat, p: nat, b: nat): bool
    requires p > 3
  {
    x < p && y < p && (y * y) % p == (x * x * x + (p - 3) * x + b) % p
  }

  function PointOk(point: bytes, kind: KeyKind): bool
    requires kind == P256 || kind == P384
  {
    var w := if kind == P256 then 32 else 48;
    |point| == 1 + 2 * w && point[0] == 0x04
    && (if kind == P256 then OnCurve(Der.BE(point, 1, w), Der.BE(point, 1 + w, w), P256Prime, P256B)
        else OnCurve(Der.BE(point, 1, w), Der.BE(point, 1 + w, w), P384Prime, P384B))
  }

  // AlgorithmIdentifier: (oid, the parameter nodes).
  function AlgId(b: bytes, n: Der.Node): Chk<(string, seq<Der.Node>)>
    requires Der.Valid(b, n)
  {
    var ks :- Seq(b, n);
    if |ks| == 0 then Fail(CertificateInvalid, "AlgorithmIdentifier: empty")
    else var oid :- OidOf(b, ks[0]); Ok((oid, ks[1..]))
  }

  // A structurally valid SubjectPublicKeyInfo; its kind is OtherKey unless it is one of 3.7.2,
  // and a key of 3.7.2 whose point or length is malformed is rejected (3.7.2 "malformed, not unsupported").
  function ParseSpki(der: bytes): Chk<Spki>
  {
    var top :- OpenDer(der);
    var ks :- Seq(der, top);
    if |ks| != 2 then Fail(CertificateInvalid, "SPKI: expected algorithm and key")
    else
      var (alg, params) :- AlgId(der, ks[0]);
      var bits := Der.BitStringBytes(der, ks[1]);
      if bits.Failure? then Fail(CertificateInvalid, bits.error)
      else if bits.value.0 != 0 then Fail(CertificateInvalid, "SPKI: key bits not octet-aligned")
      else
        var point := bits.value.1;
        if alg == OidEcPublicKey then
          if |params| != 1 then Fail(CertificateInvalid, "SPKI: ecPublicKey without a named curve")
          else
            var curve :- OidOf(der, params[0]);
            if curve == OidP256 then (if PointOk(point, P256) then Ok(Spki(der, P256, point)) else Fail(CertificateInvalid, "SPKI: P-256 point malformed"))
            else if curve == OidP384 then (if PointOk(point, P384) then Ok(Spki(der, P384, point)) else Fail(CertificateInvalid, "SPKI: P-384 point malformed"))
            else Ok(Spki(der, OtherKey, point))
        else if alg == OidEd25519 then
          if |params| != 0 then Fail(CertificateInvalid, "SPKI: Ed25519 with parameters")
          else if |point| != 32 then Fail(CertificateInvalid, "SPKI: Ed25519 key not 32 bytes")
          else Ok(Spki(der, Ed25519, point))
        else Ok(Spki(der, OtherKey, point))
  }

  // 3.7.3: ecdsa-with-SHA256 / -SHA384 without parameters; anything else is OtherSig.
  function SigAlgOf(b: bytes, n: Der.Node): Chk<SigAlg>
    requires Der.Valid(b, n)
  {
    var (oid, params) :- AlgId(b, n);
    if oid == OidEcdsaSha256 && |params| == 0 then Ok(EcdsaSha256)
    else if oid == OidEcdsaSha384 && |params| == 0 then Ok(EcdsaSha384)
    else Ok(OtherSig)
  }

  // ---------------------------------------------------------------------------
  // X.509 (RFC 5280) over the strict reader: the fields section 4 and 5 read.

  datatype Ext = Ext(oid: string, critical: bool, value: bytes, raw: bytes)

  datatype Cert = Cert(
    der: bytes,
    tbs: bytes,              // the tbsCertificate TLV, what the signature covers
    tbsBeforeExts: bytes,    // the TBS content up to the [3] extensions element
    serial: bytes,
    sigAlg: SigAlg,
    issuer: bytes,           // the Name TLV
    notBefore: int,
    notAfter: int,
    subject: bytes,
    spki: Spki,
    exts: seq<Ext>,
    hasExts: bool,
    signature: bytes)

  const OidKeyUsage := "2.5.29.15"
  const OidSubjectAltName := "2.5.29.17"
  const OidBasicConstraints := "2.5.29.19"
  const OidNameConstraints := "2.5.29.30"
  const OidExtKeyUsage := "2.5.29.37"
  const OidSubjectKeyId := "2.5.29.14"
  const OidSctList := "1.3.6.1.4.1.11129.2.4.2"
  const OidCodeSigning := "1.3.6.1.5.5.7.3.3"
  const OidTimeStamping := "1.3.6.1.5.5.7.3.8"
  const OidAnyEku := "2.5.29.37.0"
  const FulcioPrefix := "1.3.6.1.4.1.57264.1."
  const OidFulcioOtherName := "1.3.6.1.4.1.57264.1.7"

  // Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE (absent when FALSE: 2.1.14), extnValue OCTET STRING }
  function ParseExt(b: bytes, n: Der.Node): Chk<Ext>
    requires Der.Valid(b, n)
  {
    var ks :- Seq(b, n);
    if |ks| != 2 && |ks| != 3 then Fail(CertificateInvalid, "Extension: expected two or three elements")
    else
      var oid :- OidOf(b, ks[0]);
      var crit :- (if |ks| == 3 then (match Der.Bool(b, ks[1]) { case Success(true) => Ok(true) case Success(false) => Fail(CertificateInvalid, "Extension: critical FALSE encoded") case Failure(e) => Fail(CertificateInvalid, e) }) else Ok(false));
      match Der.OctetStringBytes(b, ks[|ks| - 1]) {
        case Failure(e) => Fail(CertificateInvalid, e)
        case Success(v) => Ok(Ext(oid, crit, v, Raw(b, n)))
      }
  }

  function ParseExts(b: bytes, ks: seq<Der.Node>): Chk<seq<Ext>>
    requires forall k :: 0 <= k < |ks| ==> Der.Valid(b, ks[k])
    ensures ParseExts(b, ks).Ok? ==> |ParseExts(b, ks).value| == |ks|
  {
    var each := seq(|ks|, i requires 0 <= i < |ks| => ParseExt(b, ks[i]));
    if forall i :: 0 <= i < |each| ==> each[i].Ok? then Ok(seq(|each|, i requires 0 <= i < |each| => each[i].value))
    else Fail(CertificateInvalid, "Extension: malformed")
  }

  predicate NoDuplicateOids(exts: seq<Ext>) { forall i, j :: 0 <= i < j < |exts| ==> exts[i].oid != exts[j].oid }

  function FindExt(exts: seq<Ext>, oid: string): Option<Ext>
  {
    if |exts| == 0 then None else if exts[0].oid == oid then Some(exts[0]) else FindExt(exts[1..], oid)
  }

  // 5.2.1: a strict DER v3 Certificate with the field checks named there; the
  // code is the caller's (CertificateInvalid for the leaf, InvalidTrustedRoot for a chain).
  function ParseCert(der: bytes, code: SigCode): (r: Chk<Cert>)
    ensures |der| > MaxCertificate ==> r.Err?
    ensures r.Err? ==> r.fault.code == code
  {
    if |der| > MaxCertificate then Fail(code, "certificate above 16 KiB")
    else match ParseCertStrict(der) { case Ok(c) => Ok(c) case Err(f) => Fail(code, f.message) }
  }

  opaque function ParseCertStrict(der: bytes): (r: Chk<Cert>)
    ensures r.Ok? ==> var c := r.value; |c.serial| > 0 && c.serial[0] < 0x80 && !(|c.serial| == 1 && c.serial[0] == 0) && NoDuplicateOids(c.exts) && c.der == der
  {
    var top :- OpenDer(der);
    var ks :- Seq(der, top);
    if |ks| != 3 then Fail(CertificateInvalid, "Certificate: expected three elements")
    else
      var tbsNode := ks[0];
      var tbs :- Seq(der, tbsNode);
      if |tbs| < 7 then Fail(CertificateInvalid, "TBSCertificate: too few elements")
      else if tbs[0].tag != Der.ContextTag(0, true) then Fail(CertificateInvalid, "TBSCertificate: version missing")
      else
        var vk :- Kids(der, tbs[0]);
        if |vk| != 1 || Der.IntegerNat(der, vk[0]) != Success(2) then Fail(CertificateInvalid, "TBSCertificate: not version 3")
        else
          var serial := Der.IntegerBytes(der, tbs[1]);
          if serial.Failure? then Fail(CertificateInvalid, serial.error)
          else if serial.value[0] >= 0x80 || (|serial.value| == 1 && serial.value[0] == 0) then Fail(CertificateInvalid, "TBSCertificate: serialNumber not positive")
          else if Raw(der, tbs[2]) != Raw(der, ks[1]) then Fail(CertificateInvalid, "Certificate: signatureAlgorithm differs from tbsCertificate.signature")
          else
            var sigAlg :- SigAlgOf(der, ks[1]);
            if tbs[3].tag != Der.Sequence || tbs[5].tag != Der.Sequence then Fail(CertificateInvalid, "TBSCertificate: Name not a SEQUENCE")
            else
              var val :- Seq(der, tbs[4]);
              if |val| != 2 then Fail(CertificateInvalid, "Validity: expected two times")
              else
                var nb, na := Der.TimeValue(der, val[0]), Der.TimeValue(der, val[1]);
                if nb.Failure? || na.Failure? then Fail(CertificateInvalid, "Validity: malformed time")
                else
                  var spki :- ParseSpki(Raw(der, tbs[6]));
                  var sig := Der.BitStringBytes(der, ks[2]);
                  if sig.Failure? then Fail(CertificateInvalid, sig.error)
                  else if sig.value.0 != 0 then Fail(CertificateInvalid, "Certificate: signature bits not octet-aligned")
                  else
                    // issuerUniqueID [1] and subjectUniqueID [2] are carried through; extensions are [3] EXPLICIT.
                    var rest := tbs[7..];
                    var n1 := if |rest| > 0 && rest[0].tag == Der.ContextTag(1, false) then 1 else 0;
                    var n2 := if |rest| > n1 && rest[n1].tag == Der.ContextTag(2, false) then n1 + 1 else n1;
                    if |rest| > n2 + 1 then Fail(CertificateInvalid, "TBSCertificate: trailing elements")
                    else if |rest| == n2 then
                      Ok(Cert(der, Raw(der, tbsNode), der[tbsNode.contentStart .. tbsNode.end], serial.value, sigAlg, Raw(der, tbs[3]), nb.value, na.value, Raw(der, tbs[5]), spki, [], false, sig.value.1))
                    else if rest[n2].tag != Der.ContextTag(3, true) then Fail(CertificateInvalid, "TBSCertificate: unexpected element")
                    else
                      var ek :- Kids(der, rest[n2]);
                      if |ek| != 1 then Fail(CertificateInvalid, "Extensions: expected one SEQUENCE")
                      else
                        var en :- Seq(der, ek[0]);
                        if |en| == 0 then Fail(CertificateInvalid, "Extensions: empty")
                        else
                          var exts :- ParseExts(der, en);
                          if !NoDuplicateOids(exts) then Fail(CertificateInvalid, "Extensions: duplicate OID")
                          else Ok(Cert(der, Raw(der, tbsNode), der[tbsNode.contentStart .. rest[n2].start], serial.value, sigAlg, Raw(der, tbs[3]), nb.value, na.value, Raw(der, tbs[5]), spki, exts, true, sig.value.1))
  }

  // --- Extension decoders -----------------------------------------------------

  // (present, digitalSignature, nonRepudiation, keyCertSign); a malformed value is an error.
  function KeyUsageOf(c: Cert): Chk<Option<(bool, bool, bool)>>
  {
    match FindExt(c.exts, OidKeyUsage) {
      case None => Ok(None)
      case Some(e) =>
        var n :- OpenDer(e.value);
        match Der.BitStringBytes(e.value, n) {
          case Failure(m) => Fail(CertificateInvalid, m)
          case Success((_, bits)) =>
            var b0 := if |bits| > 0 then bits[0] else 0;
            Ok(Some((b0 / 0x80 % 2 == 1, b0 / 0x40 % 2 == 1, b0 / 0x04 % 2 == 1)))
        }
    }
  }

  // (cA, pathLenConstraint); None when the extension is absent.
  function BasicConstraintsOf(c: Cert): Chk<Option<(bool, Option<nat>)>>
  {
    match FindExt(c.exts, OidBasicConstraints) {
      case None => Ok(None)
      case Some(e) =>
        var n :- OpenDer(e.value);
        var ks :- Seq(e.value, n);
        if |ks| == 0 then Ok(Some((false, None)))
        else if ks[0].tag == Der.Boolean then
          var ca := Der.Bool(e.value, ks[0]);
          if ca.Failure? then Fail(CertificateInvalid, ca.error)
          else if !ca.value then Fail(CertificateInvalid, "basicConstraints: cA FALSE encoded")
          else if |ks| == 1 then Ok(Some((true, None)))
          else if |ks| == 2 then (match Der.IntegerNat(e.value, ks[1]) { case Success(p) => Ok(Some((true, Some(p)))) case Failure(m) => Fail(CertificateInvalid, m) })
          else Fail(CertificateInvalid, "basicConstraints: too many elements")
        else if |ks| == 1 then (match Der.IntegerNat(e.value, ks[0]) { case Success(p) => Ok(Some((false, Some(p)))) case Failure(m) => Fail(CertificateInvalid, m) })
        else Fail(CertificateInvalid, "basicConstraints: malformed")
    }
  }

  function OidList(b: bytes, ks: seq<Der.Node>): Chk<seq<string>>
    requires forall k :: 0 <= k < |ks| ==> Der.Valid(b, ks[k])
  {
    var each := seq(|ks|, i requires 0 <= i < |ks| => OidOf(b, ks[i]));
    if forall i :: 0 <= i < |each| ==> each[i].Ok? then Ok(seq(|each|, i requires 0 <= i < |each| => each[i].value))
    else Fail(CertificateInvalid, "extKeyUsage: malformed OID")
  }

  function ExtKeyUsageOf(c: Cert): Chk<Option<seq<string>>>
  {
    match FindExt(c.exts, OidExtKeyUsage) {
      case None => Ok(None)
      case Some(e) =>
        var n :- OpenDer(e.value);
        var ks :- Seq(e.value, n);
        var oids :- OidList(e.value, ks);
        Ok(Some(oids))
    }
  }

  function SubjectKeyIdOf(c: Cert): Option<bytes>
  {
    match FindExt(c.exts, OidSubjectKeyId) {
      case None => None
      case Some(e) =>
        match Der.Open(e.value) {
          case Failure(_) => None
          case Success(n) => match Der.OctetStringBytes(e.value, n) { case Success(v) => Some(v) case Failure(_) => None }
        }
    }
  }

  datatype SanType = URI | EMAIL | OTHER_NAME
  datatype San = San(sanType: SanType, value: string)

  // 5.2.5: exactly one GeneralName of the three forms.
  function SanOf(c: Cert): Chk<San>
  {
    match FindExt(c.exts, OidSubjectAltName) {
      case None => Fail(CertificateInvalid, "subjectAltName: missing")
      case Some(e) =>
        var n :- OpenDer(e.value);
        var ks :- Seq(e.value, n);
        if |ks| != 1 then Fail(CertificateInvalid, "subjectAltName: expected exactly one GeneralName")
        else
          var g := ks[0];
          if g.tag == Der.ContextTag(1, false) || g.tag == Der.ContextTag(6, false) then
            match Der.AsciiString(Der.Content(e.value, g)) {
              case None => Fail(CertificateInvalid, "subjectAltName: IA5String not ASCII")
              case Some(s) => Ok(San(if g.tag == Der.ContextTag(1, false) then EMAIL else URI, s))
            }
          else if g.tag == Der.ContextTag(0, true) then
            var ok :- Kids(e.value, g);
            if |ok| != 2 then Fail(CertificateInvalid, "otherName: expected type-id and value")
            else
              var tid :- OidOf(e.value, ok[0]);
              if tid != OidFulcioOtherName then Fail(CertificateInvalid, "otherName: type-id is not the Fulcio one")
              else if ok[1].tag != Der.ContextTag(0, true) then Fail(CertificateInvalid, "otherName: value not [0] EXPLICIT")
              else
                var vk :- Kids(e.value, ok[1]);
                if |vk| != 1 then Fail(CertificateInvalid, "otherName: value not one element")
                else match Der.Utf8StringValue(e.value, vk[0]) {
                       case Success(s) => Ok(San(OTHER_NAME, s))
                       case Failure(m) => Fail(CertificateInvalid, m)
                     }
          else Fail(CertificateInvalid, "subjectAltName: GeneralName of another type")
    }
  }

  // The arc after the Fulcio prefix, when the OID is a Fulcio extension OID.
  function FulcioArc(oid: string): Option<nat>
  {
    if |oid| > |FulcioPrefix| && oid[..|FulcioPrefix|] == FulcioPrefix && AllDigits(oid[|FulcioPrefix|..]) && oid[|FulcioPrefix|] != '0'
    then Some(DigitsValue(oid[|FulcioPrefix|..])) else None
  }

  predicate IsFulcioOid(oid: string)
  {
    var a := FulcioArc(oid);
    a.Some? && ((1 <= a.value <= 6) || (8 <= a.value <= 24))
  }

  // 5.2.6: .1.1 to .1.6 as raw UTF-8 bytes, .1.8 to .1.24 as a DER UTF8String filling extnValue.
  function FulcioValue(e: Ext): Chk<string>
    requires IsFulcioOid(e.oid)
  {
    var arc := FulcioArc(e.oid).value;
    if arc <= 6 then
      match Utf8Strict.DecodeStrict(e.value) { case Some(s) => Ok(s) case None => Fail(CertificateInvalid, e.oid + ": not UTF-8") }
    else
      var n :- OpenDer(e.value);
      match Der.Utf8StringValue(e.value, n) { case Success(s) => Ok(s) case Failure(m) => Fail(CertificateInvalid, e.oid + ": " + m) }
  }

  // Every Fulcio extension of the leaf with its decoded value, in certificate order (5.8.6).
  function FulcioExts(c: Cert): Chk<seq<(string, string)>>
  {
    var each :- Collect(seq(|c.exts|, i requires 0 <= i < |c.exts| => FulcioEntry(c.exts[i])));
    Ok(Somes(each))
  }

  // A `match` inside a seq comprehension miscompiles on the Python backend (the lambda loses the index), so one function per element.
  function FulcioEntry(e: Ext): Chk<Option<(string, string)>>
  {
    if !IsFulcioOid(e.oid) then Ok(None) else var v :- FulcioValue(e); Ok(Some((e.oid, v)))
  }

  function Somes<T>(xs: seq<Option<T>>): seq<T>
  {
    if |xs| == 0 then [] else (if xs[0].Some? then [xs[0].value] else []) + Somes(xs[1..])
  }

  function Lookup(pairs: seq<(string, string)>, key: string): Option<string>
  {
    if |pairs| == 0 then None else if pairs[0].0 == key then Some(pairs[0].1) else Lookup(pairs[1..], key)
  }

  // 5.2.7: .1.8 when present, else .1.1, else undefined.
  function OidcIssuer(fulcio: seq<(string, string)>): Option<string>
  {
    match Lookup(fulcio, FulcioPrefix + "8") { case Some(v) => Some(v) case None => Lookup(fulcio, FulcioPrefix + "1") }
  }

  // 4.2.4, 5.2.4: critical extensions outside the four known ones.
  predicate CriticalKnown(c: Cert)
  {
    forall i :: 0 <= i < |c.exts| && c.exts[i].critical ==> c.exts[i].oid in [OidKeyUsage, OidBasicConstraints, OidSubjectAltName, OidExtKeyUsage]
  }

  // 5.7.6: the TBS re-encoded without the SCT list extension.
  function PrecertTbs(c: Cert): bytes
  {
    var kept := seq(|c.exts|, i requires 0 <= i < |c.exts| => if c.exts[i].oid == OidSctList then [] else c.exts[i].raw);
    var extBytes := Cat(kept);
    if !c.hasExts || |extBytes| == 0 then Tlv(Der.Sequence, c.tbsBeforeExts)
    else Tlv(Der.Sequence, c.tbsBeforeExts + Tlv(Der.ContextTag(3, true), Tlv(Der.Sequence, extBytes)))
  }

  // ---------------------------------------------------------------------------
  // The native surface (NOTES section 5): two hashes and two signature checks.
  // Keys are SPKI DER everywhere, so a port converts once. ECDSA verifies a
  // digest (the core hashes with Sha256 or Sha384 first; the curve is the
  // SPKI's; the signature is a DER Ecdsa-Sig-Value), which is the one form
  // every port has (Go VerifyASN1, Python Prehashed, Rust verify_prehash,
  // Swift's digest overload, JDK NONEwithECDSA, noble for JavaScript) and the
  // only form 5.9.3 allows. Ed25519 verifies the message (PureEdDSA, a 64-byte
  // signature). The ghost members are the model the proofs speak about: a
  // port's object is trusted to agree with them.
  trait Crypto extends object {
    ghost function Sha256Of(b: bytes): bytes
    ghost function Sha384Of(b: bytes): bytes
    ghost predicate EcdsaOk(spki: bytes, digest: bytes, sig: bytes)
    ghost predicate Ed25519Ok(spki: bytes, msg: bytes, sig: bytes)
    method Sha256(b: bytes) returns (h: bytes) ensures h == Sha256Of(b)
    method Sha384(b: bytes) returns (h: bytes) ensures h == Sha384Of(b)
    method VerifyEcdsa(spki: bytes, digest: bytes, sig: bytes) returns (ok: bool) ensures ok == EcdsaOk(spki, digest, sig)
    method VerifyEd25519(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool) ensures ok == Ed25519Ok(spki, msg, sig)
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.4, 3.5: the artifact and the policy.

  datatype ArtifactInput = ArtifactInput(data: Option<bytes>, digest: Option<bytes>)

  datatype SanSpec = Exact(value: string) | Pat(pattern: string)
  datatype Identity = Identity(san: SanSpec, sanType: SanType, issuer: string, extensions: seq<(string, string)>)
  datatype TrustedKey = TrustedKey(spki: bytes, keyDetails: string, hint: Option<string>, validFor: Option<Window>)
                      | PinnedCert(der: bytes, hint: Option<string>, validFor: Option<Window>)  // 3.5.9
  datatype PolicyKind = CertIdentity(id: Identity) | KeySet(keys: seq<TrustedKey>)
  datatype Selector = Any | First | Named(name: string)
  datatype Policy = Policy(kind: PolicyKind, tlogThreshold: nat, sctThreshold: nat, selector: Selector, requireObserverTime: bool, now: Option<Instant>)

  const KdP256 := "PKIX_ECDSA_P256_SHA_256"
  const KdEd25519 := "PKIX_ED25519"

  predicate KeyDetailsAgree(kd: string, kind: KeyKind) { (kd == KdP256 && kind == P256) || (kd == KdEd25519 && kind == Ed25519) }

  // A trusted key as resolved by CheckPolicy: the parsed key and its hint (3.5.4 default: base64 of H(spki)); der is the pinned certificate (3.5.9).
  datatype Trusted = Trusted(spki: Spki, hint: string, validFor: Option<Window>, der: Option<bytes>)

  function PinnedDer(k: TrustedKey): Option<bytes> { match k case PinnedCert(d, _, _) => Some(d) case _ => None }

  datatype Checked = Checked(policy: Policy, keys: seq<Trusted>, digest: bytes)

  predicate StarsRun(p: string) { exists i :: 0 <= i && i + 2 < |p| && p[i] == '*' && p[i + 1] == '*' && p[i + 2] == '*' }

  // 3.5.3: non-empty, no run of three stars, and few enough stars for Kit.Pattern to decide it.
  predicate ValidPattern(p: string) { |p| > 0 && !StarsRun(p) && Pattern.Stars(p, 0, 0) <= Pattern.MaxStars }

  predicate ValidIdentity(id: Identity)
  {
    && (match id.san case Exact(v) => |v| > 0 case Pat(p) => ValidPattern(p))
    && |id.issuer| > 0
    && (forall i :: 0 <= i < |id.extensions| ==> IsFulcioOid(id.extensions[i].0))
  }

  predicate DistinctHints(keys: seq<Trusted>) { forall i, j :: 0 <= i < j < |keys| ==> keys[i].hint != keys[j].hint }

  // 3.4, 3.5 as pure checks; the key hints need H(spki), so CheckPolicy finishes them.
  function CheckPolicyPure(policy: Policy, artifact: ArtifactInput): Chk<()>
  {
    if artifact.data.Some? == artifact.digest.Some? then Fail(InvalidPolicy, "exactly one of the artifact bytes and the digest")
    else if artifact.digest.Some? && |artifact.digest.value| != 32 then Fail(InvalidPolicy, "the artifact digest is 32 bytes")
    else if policy.kind.CertIdentity? && !ValidIdentity(policy.kind.id) then Fail(InvalidPolicy, "malformed certificate identity")
    else if policy.kind.KeySet? && |policy.kind.keys| == 0 then Fail(InvalidPolicy, "empty key set")
    else if policy.selector.Named? && |policy.selector.name| == 0 then Fail(InvalidPolicy, "empty subject name")
    else if !policy.requireObserverTime && policy.now.None? then Fail(InvalidPolicy, "requireObserverTime false needs now")
    else Ok(())
  }

  function CheckKey(k: TrustedKey): Chk<Spki>
  {
    match k {
      case PinnedCert(der, _, _) =>  // 3.5.9: the structural rules of 5.2.1 and a signing key, nothing else
        var cert :- ParseCert(der, InvalidPolicy);
        if !SigningKey(cert.spki.kind) then Fail(InvalidPolicy, "pinned certificate: not a signing key of 3.7.2") else Ok(cert.spki)
      case TrustedKey(_, _, _, _) =>
        match ParseSpki(k.spki) {
          case Err(f) => Fail(InvalidPolicy, "trusted key: " + f.message)
          case Ok(spki) =>
            if !SigningKey(spki.kind) then Fail(InvalidPolicy, "trusted key: not a signing key of 3.7.2")
            else if !KeyDetailsAgree(k.keyDetails, spki.kind) then Fail(InvalidPolicy, "trusted key: keyDetails disagrees with the SPKI")
            else Ok(spki)
        }
    }
  }

  method CheckPolicy(c: Crypto, policy: Policy, artifact: ArtifactInput) returns (r: Chk<Checked>)
    ensures r.Ok? ==> CheckPolicyPure(policy, artifact).Ok? && r.value.policy == policy && |r.value.digest| == 32
    ensures CheckPolicyPure(policy, artifact).Err? ==> r.Err? && r.fault == CheckPolicyPure(policy, artifact).fault
    ensures r.Err? ==> r.fault.code == InvalidPolicy
    ensures r.Ok? && artifact.data.Some? ==> r.value.digest == c.Sha256Of(artifact.data.value)
    ensures r.Ok? && artifact.digest.Some? ==> r.value.digest == artifact.digest.value
    ensures r.Ok? && policy.kind.KeySet? ==> (|r.value.keys| == |policy.kind.keys| && DistinctHints(r.value.keys)
                                              && forall i :: 0 <= i < |r.value.keys| ==> CheckKey(policy.kind.keys[i]) == Ok(r.value.keys[i].spki) && r.value.keys[i].validFor == policy.kind.keys[i].validFor && r.value.keys[i].der == PinnedDer(policy.kind.keys[i]))
  {
    var pure := CheckPolicyPure(policy, artifact);
    if pure.Err? { return Err(pure.fault); }
    var digest: bytes;
    if artifact.data.Some? { digest := c.Sha256(artifact.data.value); if |digest| != 32 { return Fail(InvalidPolicy, "SHA-256 returned the wrong length"); } }
    else { digest := artifact.digest.value; }
    var keys: seq<Trusted> := [];
    if policy.kind.KeySet? {
      var ks := policy.kind.keys;
      for i := 0 to |ks|
        invariant |keys| == i && DistinctHints(keys)
        invariant forall j :: 0 <= j < i ==> CheckKey(ks[j]) == Ok(keys[j].spki) && keys[j].validFor == ks[j].validFor && keys[j].der == PinnedDer(ks[j])
      {
        var k := CheckKey(ks[i]);
        if k.Err? { return Err(k.fault); }
        var hint: string;
        if ks[i].hint.Some? { hint := ks[i].hint.value; } else { var h := c.Sha256(if ks[i].TrustedKey? then ks[i].spki else k.value.der); hint := Base64.Encode(h); }
        if exists j :: 0 <= j < i && keys[j].hint == hint { return Fail(InvalidPolicy, "two trusted keys with the same hint"); }
        keys := keys + [Trusted(k.value, hint, ks[i].validFor, PinnedDer(ks[i]))];
      }
    }
    return Ok(Checked(policy, keys, digest));
  }

  // ---------------------------------------------------------------------------
  // SPEC 4: the trusted root.

  datatype LogInstance = LogInstance(host: string, keyDetails: string, spki: Option<Spki>, logId: bytes, window: Window, ckid: Option<bytes>, operator: Option<string>)
  datatype Authority = Authority(chain: seq<Cert>, window: Window, operator: Option<string>, supported: bool)
  datatype Root = Root(v02: bool, tlogs: seq<LogInstance>, cas: seq<Authority>, ctlogs: seq<LogInstance>, tsas: seq<Authority>)

  predicate Supported(l: LogInstance) { l.spki.Some? }

  const RootMediaTypes := ["application/vnd.dev.sigstore.trustedroot+json;version=0.1", "application/vnd.dev.sigstore.trustedroot.v0.1+json", "application/vnd.dev.sigstore.trustedroot.v0.2+json"]
  const RootV02 := "application/vnd.dev.sigstore.trustedroot.v0.2+json"

  function IndexOf(s: string, c: char): Option<nat>
    ensures IndexOf(s, c).Some? ==> IndexOf(s, c).value < |s| && s[IndexOf(s, c).value] == c
  {
    if |s| == 0 then None else if s[0] == c then Some(0) else match IndexOf(s[1..], c) { case Some(i) => Some(i + 1) case None => None }
  }

  function Lower(s: string): string { seq(|s|, i requires 0 <= i < |s| => if 'A' <= s[i] <= 'Z' then (s[i] as int + 32) as char else s[i]) }

  // 4.1.7: the host name of a URL (after "://", before '/', without a port) or of a bare host name, lowercased.
  function HostOf(url: string): Option<string>
  {
    var afterScheme := SchemeRest(url);
    var path := IndexOf(afterScheme, '/');
    var authority := if path.Some? then afterScheme[..path.value] else afterScheme;
    var at := LastIndexOf(authority, '@');
    var hostport := if at.Some? then authority[at.value + 1..] else authority;
    var colon := IndexOf(hostport, ':');
    var host := if colon.Some? then hostport[..colon.value] else hostport;
    if |host| == 0 || (colon.Some? && !(AllDigits(hostport[colon.value + 1..]))) then None else Some(Lower(host))
  }

  function LastIndexOf(s: string, c: char): Option<nat>
    ensures LastIndexOf(s, c).Some? ==> LastIndexOf(s, c).value < |s|
  {
    if |s| == 0 then None else if s[|s| - 1] == c then Some(|s| - 1) else LastIndexOf(s[..|s| - 1], c)
  }

  // The text after "scheme://" when present, the whole string otherwise.
  function SchemeRest(url: string): string
  {
    match IndexOf(url, ':') {
      case Some(i) => if i + 3 <= |url| && url[i .. i + 3] == "://" && IndexOf(url[..i], '/').None? then url[i + 3..] else url
      case None => url
    }
  }

  predicate TlogSupported(kd: string) { kd == KdP256 || kd == KdEd25519 }
  predicate CtlogSupported(kd: string) { kd == KdP256 }

  // 4.1.3 to 4.1.10, 4.5.1: one log instance; the checkpoint key id is finished by LoadRoot.
  opaque function ParseInstance(ms: Members, ctlog: bool, v02: bool): (r: Chk<LogInstance>)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
    ensures r.Ok? ==> var l := r.value;
                      && Str(ms, "baseUrl", InvalidTrustedRoot).Ok? && |Str(ms, "baseUrl", InvalidTrustedRoot).value| > 0 && HostOf(Str(ms, "baseUrl", InvalidTrustedRoot).value) == Some(l.host)
                      && Str(ms, "hashAlgorithm", InvalidTrustedRoot) == Ok("SHA2_256")
                      && Obj(ms, "publicKey", InvalidTrustedRoot).Ok? && Obj(ms, "logId", InvalidTrustedRoot).Ok?
                      && BytesOf(Obj(ms, "logId", InvalidTrustedRoot).value, "keyId", InvalidTrustedRoot) == Ok(l.logId) && |l.logId| == 32
                      && (l.ckid.Some? ==> |l.ckid.value| == 4)
                      && (!v02 ==> l.operator.None? && l.ckid.None?)
                      && (v02 && Member(ms, "checkpointKeyId").Some? ==> Obj(ms, "checkpointKeyId", InvalidTrustedRoot).Ok? && BytesOf(Obj(ms, "checkpointKeyId", InvalidTrustedRoot).value, "keyId", InvalidTrustedRoot).Ok?
                                                                         && |BytesOf(Obj(ms, "checkpointKeyId", InvalidTrustedRoot).value, "keyId", InvalidTrustedRoot).value| >= 4 && l.ckid == Some(BytesOf(Obj(ms, "checkpointKeyId", InvalidTrustedRoot).value, "keyId", InvalidTrustedRoot).value[..4]))
                      && var pk := Obj(ms, "publicKey", InvalidTrustedRoot).value;
                      && BytesOf(pk, "rawBytes", InvalidTrustedRoot).Ok? && |BytesOf(pk, "rawBytes", InvalidTrustedRoot).value| > 0
                      && Str(pk, "keyDetails", InvalidTrustedRoot) == Ok(l.keyDetails)
                      && Obj(pk, "validFor", InvalidTrustedRoot).Ok? && WindowOf(Obj(pk, "validFor", InvalidTrustedRoot).value, InvalidTrustedRoot) == Ok(l.window)
                      && (Supported(l) <==> (if ctlog then CtlogSupported(l.keyDetails) else TlogSupported(l.keyDetails)))
                      && (Supported(l) ==> ParseSpki(BytesOf(pk, "rawBytes", InvalidTrustedRoot).value) == Ok(l.spki.value) && KeyDetailsAgree(l.keyDetails, l.spki.value.kind))
  {
    var code := InvalidTrustedRoot;
    var baseUrl :- Str(ms, "baseUrl", code);
    var hashAlg :- Str(ms, "hashAlgorithm", code);
    var pk :- Obj(ms, "publicKey", code);
    var logIdObj :- Obj(ms, "logId", code);
    var logId :- BytesOf(logIdObj, "keyId", code);
    var ck :- OptObj(ms, "checkpointKeyId", code);
    var operator :- OptStr(ms, "operator", code);
    var rawBytes :- BytesOf(pk, "rawBytes", code);
    var keyDetails :- Str(pk, "keyDetails", code);
    var vf :- Obj(pk, "validFor", code);
    var window :- WindowOf(vf, code);
    if |baseUrl| == 0 then Fail(code, "baseUrl: empty")
    else if hashAlg != "SHA2_256" then Fail(code, "hashAlgorithm: not SHA2_256")
    else if |logId| != 32 then Fail(code, "logId.keyId: not 32 bytes")
    else if |rawBytes| == 0 then Fail(code, "publicKey.rawBytes: empty")
    else
      var ckid :- (if ck.Some? && v02 then (var b :- BytesOf(ck.value, "keyId", code); if |b| < 4 then Fail(code, "checkpointKeyId: under 4 bytes") else Ok(Some(b[..4]))) else Ok(None));
      match HostOf(baseUrl) {
        case None => Fail(code, "baseUrl: no host name")
        case Some(host) =>
          var supported := if ctlog then CtlogSupported(keyDetails) else TlogSupported(keyDetails);
          if !supported then Ok(LogInstance(host, keyDetails, None, logId, window, ckid, if v02 then operator else None))
          else match ParseSpki(rawBytes) {
                 case Err(f) => Fail(code, "publicKey.rawBytes: " + f.message)
                 case Ok(spki) =>
                   if !KeyDetailsAgree(keyDetails, spki.kind) then Fail(code, "publicKey: keyDetails disagrees with the SPKI")
                   else Ok(LogInstance(host, keyDetails, Some(spki), logId, window, ckid, if v02 then operator else None))
               }
      }
  }

  function InstanceOf(v: Value, ctlog: bool, v02: bool): (r: Chk<LogInstance>)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    match v { case JObject(ms) => ParseInstance(ms, ctlog, v02) case _ => Fail(InvalidTrustedRoot, "log instance: not an object") }
  }

  function ParseInstances(items: seq<Value>, ctlog: bool, v02: bool): (r: Chk<seq<LogInstance>>)
    ensures r.Ok? ==> |r.value| == |items|
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    Collect(seq(|items|, i requires 0 <= i < |items| => InstanceOf(items[i], ctlog, v02)))
  }

  // Every value, or the first failure (5.0.1: array order).
  function Collect<T>(each: seq<Chk<T>>): (r: Chk<seq<T>>)
    ensures r.Ok? ==> |r.value| == |each| && forall i :: 0 <= i < |each| ==> each[i] == Ok(r.value[i])
    ensures r.Err? ==> exists i :: 0 <= i < |each| && each[i] == Err(r.fault)
  {
    if forall i :: 0 <= i < |each| ==> each[i].Ok? then Ok(seq(|each|, i requires 0 <= i < |each| => each[i].value))
    else FirstErr(each)
  }

  function FirstErr<T, U>(each: seq<Chk<T>>): (r: Chk<U>)
    requires exists i :: 0 <= i < |each| && each[i].Err?
    ensures r.Err? && exists i :: 0 <= i < |each| && each[i] == Err(r.fault)
  {
    if each[0].Err? then Err(each[0].fault) else FirstErr(each[1..])
  }

  predicate DistinctLogIds(ls: seq<LogInstance>) { forall i, j :: 0 <= i < j < |ls| ==> ls[i].logId != ls[j].logId }

  // 4.2.1, 4.2.2 (first sentence), 4.5.2: one authority; the links are verified by LoadRoot.
  opaque function ParseAuthority(ms: Members, tsa: bool, v02: bool): (r: Chk<Authority>)
    ensures r.Ok? ==> |r.value.chain| > 0 && Obj(ms, "validFor", InvalidTrustedRoot).Ok? && WindowOf(Obj(ms, "validFor", InvalidTrustedRoot).value, InvalidTrustedRoot) == Ok(r.value.window)
                      && (!v02 ==> r.value.operator.None?)
                      && (r.value.supported <==> forall k <- r.value.chain :: ChainKey(k.spki.kind) && k.sigAlg != OtherSig)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    var code := InvalidTrustedRoot;
    var cc :- Obj(ms, "certChain", code);
    var certs :- ReqArr(cc, "certificates", code);
    var vf :- Obj(ms, "validFor", code);
    var window :- WindowOf(vf, code);
    var operator :- OptStr(ms, "operator", code);
    if |certs| == 0 then Fail(code, "certChain: empty")
    else
      var chain :- Collect(seq(|certs|, i requires 0 <= i < |certs| => ChainCertOf(certs[i])));
      var supported := forall i :: 0 <= i < |chain| ==> ChainKey(chain[i].spki.kind) && chain[i].sigAlg != OtherSig;
      var a := Authority(chain, window, if v02 then operator else None, supported);
      if !supported then Ok(a)
      else var _ :- CheckChainShape(a, tsa); Ok(a)
  }

  function ChainCertOf(v: Value): (r: Chk<Cert>)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    match v { case JObject(cm) => (var raw :- BytesOf(cm, "rawBytes", InvalidTrustedRoot); ParseCert(raw, InvalidTrustedRoot)) case _ => Fail(InvalidTrustedRoot, "certificate: not an object") }
  }

  // 4.2.3, 4.2.4 for a supported authority: CA flags, critical extensions, name constraints, path lengths.
  function CheckChainShape(a: Authority, tsa: bool): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    var code := InvalidTrustedRoot;
    var n := |a.chain|;
    var _ :- Collect(seq(n, i requires 0 <= i < n => ChainCertShape(a.chain[i], i, tsa)));
    Ok(())
  }

  function ChainCertShape(c: Cert, i: nat, tsa: bool): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    var code := InvalidTrustedRoot;
    var bc := BasicConstraintsOf(c);
    var ku := KeyUsageOf(c);
    if bc.Err? || ku.Err? then Fail(code, "chain certificate: malformed extension")
    else if !CriticalKnown(c) then Fail(code, "chain certificate: unknown critical extension")
    else if FindExt(c.exts, OidNameConstraints).Some? then Fail(code, "chain certificate: nameConstraints not supported")
    else if tsa && i == 0 then (if bc.value.Some? && bc.value.value.0 then Fail(code, "TSA signing certificate is a CA") else Ok(()))
    else if bc.value.None? || !bc.value.value.0 then Fail(code, "chain certificate: not a CA")
    else if ku.value.Some? && !ku.value.value.2 then Fail(code, "chain certificate: keyUsage without keyCertSign")
    else if bc.value.value.1.Some? && bc.value.value.1.value < (if tsa then i - 1 else i) then Fail(code, "chain certificate: pathLenConstraint exceeded")
    else Ok(())
  }

  function AuthorityOf(v: Value, tsa: bool, v02: bool): (r: Chk<Authority>)
    ensures r.Ok? ==> |r.value.chain| > 0
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    match v { case JObject(ms) => ParseAuthority(ms, tsa, v02) case _ => Fail(InvalidTrustedRoot, "authority: not an object") }
  }

  function ParseAuthorities(items: seq<Value>, tsa: bool, v02: bool): (r: Chk<seq<Authority>>)
    ensures r.Ok? ==> |r.value| == |items| && forall a <- r.value :: |a.chain| > 0
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    Collect(seq(|items|, i requires 0 <= i < |items| => AuthorityOf(items[i], tsa, v02)))
  }

  // 3.1.11, 3.1 and 4.1.1 to 4.5.2 without the hashing and the chain signatures.
  opaque function ParseRoot(raw: bytes): (r: Chk<Root>)
    ensures r.Ok? ==> (forall a <- r.value.cas :: |a.chain| > 0) && (forall a <- r.value.tsas :: |a.chain| > 0)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
    ensures |raw| > MaxDocument ==> r.Err?
    ensures r.Ok? ==> ParseObject(raw, InvalidTrustedRoot, "trusted root").Ok? && var ms := ParseObject(raw, InvalidTrustedRoot, "trusted root").value;
                                                                               Str(ms, "mediaType", InvalidTrustedRoot).Ok? && Str(ms, "mediaType", InvalidTrustedRoot).value in RootMediaTypes
                                                                               && (r.value.v02 <==> Str(ms, "mediaType", InvalidTrustedRoot).value == RootV02)
                                                                               && DistinctLogIds(r.value.tlogs) && DistinctLogIds(r.value.ctlogs)
  {
    var code := InvalidTrustedRoot;
    if |raw| > MaxDocument then Fail(code, "trusted root above 4 MiB")
    else
      var ms :- ParseObject(raw, code, "trusted root");
      var mediaType :- Str(ms, "mediaType", code);
      if !(mediaType in RootMediaTypes) then Fail(code, "mediaType: not a trusted root media type")
      else
        var v02 := mediaType == RootV02;
        var tl :- Arr(ms, "tlogs", code);
        var ca :- Arr(ms, "certificateAuthorities", code);
        var ct :- Arr(ms, "ctlogs", code);
        var ts :- Arr(ms, "timestampAuthorities", code);
        var tlogs :- ParseInstances(tl, false, v02);
        var cas :- ParseAuthorities(ca, false, v02);
        var ctlogs :- ParseInstances(ct, true, v02);
        var tsas :- ParseAuthorities(ts, true, v02);
        if !DistinctLogIds(tlogs) then Fail(code, "tlogs: duplicate log id")
        else if !DistinctLogIds(ctlogs) then Fail(code, "ctlogs: duplicate log id")
        else Ok(Root(v02, tlogs, cas, ctlogs, tsas))
  }

  // --- The links (4.2.2) and key ids (4.1.9), which need the hashes ----------

  ghost predicate LinkOk(c: Crypto, child: Cert, parent: Cert)
    reads c
  {
    match child.sigAlg
    case EcdsaSha256 => c.EcdsaOk(parent.spki.der, c.Sha256Of(child.tbs), child.signature)
    case EcdsaSha384 => c.EcdsaOk(parent.spki.der, c.Sha384Of(child.tbs), child.signature)
    case OtherSig => false
  }

  ghost predicate ChainLinked(c: Crypto, chain: seq<Cert>)
    reads c
  {
    forall i :: 0 <= i < |chain| - 1 ==> chain[i].issuer == chain[i + 1].subject && LinkOk(c, chain[i], chain[i + 1])
  }

  // The signature of child under parent's key with child's algorithm (3.7.3); false for OtherSig.
  method VerifyLink(c: Crypto, child: Cert, parent: Cert) returns (ok: bool)
    ensures ok == LinkOk(c, child, parent)
  {
    match child.sigAlg {
      case EcdsaSha256 => var d := c.Sha256(child.tbs); ok := c.VerifyEcdsa(parent.spki.der, d, child.signature);
      case EcdsaSha384 => var d := c.Sha384(child.tbs); ok := c.VerifyEcdsa(parent.spki.der, d, child.signature);
      case OtherSig => ok := false;
    }
  }

  method VerifyChains(c: Crypto, auths: seq<Authority>) returns (r: Chk<()>)
    ensures r.Ok? ==> forall i :: 0 <= i < |auths| && auths[i].supported ==> ChainLinked(c, auths[i].chain)
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
  {
    for i := 0 to |auths|
      invariant forall j :: 0 <= j < i && auths[j].supported ==> ChainLinked(c, auths[j].chain)
    {
      if auths[i].supported {
        var chain := auths[i].chain;
        var k := 0;
        while k + 1 < |chain|
          invariant k < |chain| || |chain| == 0
          invariant forall j :: 0 <= j < k && j + 1 < |chain| ==> chain[j].issuer == chain[j + 1].subject && LinkOk(c, chain[j], chain[j + 1])
        {
          if chain[k].issuer != chain[k + 1].subject { return Fail(InvalidTrustedRoot, "certChain: issuer does not equal the next subject"); }
          var ok := VerifyLink(c, chain[k], chain[k + 1]);
          if !ok { return Fail(InvalidTrustedRoot, "certChain: a link does not verify"); }
          k := k + 1;
        }
      }
    }
    return Ok(());
  }

  // 4.1.9: the checkpoint key id of a supported tlog instance.
  method CheckpointKeyId(c: Crypto, l: LogInstance) returns (ckid: Option<bytes>)
    requires Supported(l)
    ensures ckid.Some? && |ckid.value| == 4
  {
    if l.ckid.Some? && |l.ckid.value| == 4 { return l.ckid; }
    var h: bytes;
    if l.spki.value.kind == Ed25519 { h := c.Sha256(Utf8Strict.Encode(l.host) + [0x0A, 0x01] + l.spki.value.point); }
    else { h := c.Sha256(l.spki.value.der); }
    if |h| < 4 { h := h + seq(4 - |h|, _ => 0); }
    return Some(h[..4]);
  }

  // Section 4 whole: the parsed root with every supported chain linked and every tlog key id known.
  method LoadRoot(c: Crypto, raw: bytes) returns (r: Chk<Root>)
    ensures r.Ok? ==> ParseRoot(raw).Ok?
    ensures ParseRoot(raw).Err? ==> r.Err? && r.fault == ParseRoot(raw).fault
    ensures r.Err? ==> r.fault.code == InvalidTrustedRoot
    ensures r.Ok? ==> (var p := ParseRoot(raw).value; r.value.v02 == p.v02 && r.value.cas == p.cas && r.value.ctlogs == p.ctlogs && r.value.tsas == p.tsas && |r.value.tlogs| == |p.tlogs|
                                                      && forall i :: 0 <= i < |p.tlogs| ==> r.value.tlogs[i] == p.tlogs[i].(ckid := r.value.tlogs[i].ckid) && (Supported(p.tlogs[i]) ==> r.value.tlogs[i].ckid.Some? && |r.value.tlogs[i].ckid.value| == 4))
    ensures r.Ok? ==> forall i :: 0 <= i < |r.value.cas| && r.value.cas[i].supported ==> ChainLinked(c, r.value.cas[i].chain)
    ensures r.Ok? ==> forall i :: 0 <= i < |r.value.tsas| && r.value.tsas[i].supported ==> ChainLinked(c, r.value.tsas[i].chain)
  {
    var parsed := ParseRoot(raw);
    if parsed.Err? { return Err(parsed.fault); }
    var root := parsed.value;
    var ok := VerifyChains(c, root.cas);
    if ok.Err? { return Err(ok.fault); }
    ok := VerifyChains(c, root.tsas);
    if ok.Err? { return Err(ok.fault); }
    var tlogs: seq<LogInstance> := [];
    for i := 0 to |root.tlogs|
      invariant |tlogs| == i
      invariant forall j :: 0 <= j < i ==> tlogs[j] == root.tlogs[j].(ckid := tlogs[j].ckid) && (Supported(root.tlogs[j]) ==> tlogs[j].ckid.Some? && |tlogs[j].ckid.value| == 4)
    {
      var l := root.tlogs[i];
      if Supported(l) { var k := CheckpointKeyId(c, l); l := l.(ckid := k); }
      tlogs := tlogs + [l];
    }
    return Ok(root.(tlogs := tlogs));
  }

  // ---------------------------------------------------------------------------
  // SPEC 3.2: the bundle.

  const BundleMediaType := "application/vnd.dev.sigstore.bundle.v0.3+json"
  const InTotoPayloadType := "application/vnd.in-toto+json"

  datatype Material = CertMat(raw: bytes) | KeyMat(hint: string)
  datatype Proof = Proof(logIndex: int, rootHash: bytes, treeSize: int, hashes: seq<bytes>, envelope: string)
  datatype Entry = Entry(logIndex: int, logId: bytes, kind: string, version: string, integratedTime: int, promise: Option<bytes>, proof: Proof, body: bytes)
  datatype Content = MsgSig(digest: bytes, signature: bytes) | Dsse(payload: bytes, payloadType: string, sig: bytes, keyid: Option<string>)
  datatype Bundle = Bundle(material: Material, entries: seq<Entry>, timestamps: seq<bytes>, content: Content)

  function SigOf(b: Bundle): bytes { match b.content case MsgSig(_, s) => s case Dsse(_, _, s, _) => s }

  function NonEmpty(b: bytes, what: string, code: SigCode): Chk<bytes> { if |b| == 0 then Fail(code, what + ": empty") else Ok(b) }

  function ProofHashOf(v: Value): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == InvalidBundle
    ensures r.Ok? ==> |r.value| == 32
  {
    match v {
      case JString(s) => (match Base64.DecodeStrict(s) { case Some(h) => if |h| == 32 then Ok(h) else Fail(InvalidBundle, "hashes: not 32 bytes") case None => Fail(InvalidBundle, "hashes: not canonical base64") })
      case _ => Fail(InvalidBundle, "hashes: not a string")
    }
  }

  // 3.2.7
  opaque function ParseProof(ms: Members): (r: Chk<Proof>)
    ensures r.Ok? ==> r.value.logIndex >= 0 && r.value.treeSize >= 1 && |r.value.rootHash| == 32 && |r.value.hashes| <= MaxHashes && (forall h <- r.value.hashes :: |h| == 32) && |r.value.envelope| > 0
                      && |Utf8Strict.Encode(r.value.envelope)| <= MaxCheckpoint
                      && Member(ms, "hashes").Some? && Member(ms, "checkpoint").Some? && Member(ms, "rootHash").Some? && Member(ms, "treeSize").Some? && Member(ms, "logIndex").Some?
    ensures r.Err? ==> r.fault.code == InvalidBundle
  {
    var code := InvalidBundle;
    var logIndex :- ReqInt64(ms, "logIndex", code);
    var rootHash :- BytesOf(ms, "rootHash", code);
    var treeSize :- ReqInt64(ms, "treeSize", code);
    var hs :- ReqArr(ms, "hashes", code);
    var cp :- Obj(ms, "checkpoint", code);
    var envelope :- Str(cp, "envelope", code);
    if logIndex < 0 then Fail(code, "inclusionProof.logIndex: negative")
    else if |rootHash| != 32 then Fail(code, "inclusionProof.rootHash: not 32 bytes")
    else if treeSize < 1 then Fail(code, "inclusionProof.treeSize: below 1")
    else if |hs| > MaxHashes then Fail(code, "inclusionProof.hashes: above 64 elements")
    else if |envelope| == 0 then Fail(code, "checkpoint.envelope: empty")
    else if |Utf8Strict.Encode(envelope)| > MaxCheckpoint then Fail(code, "checkpoint above 16 KiB")
    else var hashes :- Collect(seq(|hs|, i requires 0 <= i < |hs| => ProofHashOf(hs[i]))); Ok(Proof(logIndex, rootHash, treeSize, hashes, envelope))
  }

  // 3.2.6
  opaque function ParseEntry(ms: Members): (r: Chk<Entry>)
    ensures r.Ok? ==> EntryShape(r.value) && var e := r.value;
                                          |e.logId| == 32 && |e.kind| > 0 && |e.version| > 0 && (e.promise.Some? ==> |e.promise.value| > 0) && 0 < |e.body| <= MaxBody
                                          && (Member(ms, "integratedTime").None? ==> e.integratedTime == 0) && Obj(ms, "inclusionProof", InvalidBundle).Ok?
    ensures r.Err? ==> r.fault.code == InvalidBundle
  {
    var code := InvalidBundle;
    var logIndex :- ReqInt64(ms, "logIndex", code);
    var lid :- Obj(ms, "logId", code);
    var logId :- BytesOf(lid, "keyId", code);
    var kv :- Obj(ms, "kindVersion", code);
    var kind :- Str(kv, "kind", code);
    var version :- Str(kv, "version", code);
    var it :- Int64(ms, "integratedTime", code);
    var ip :- OptObj(ms, "inclusionPromise", code);
    var promise :- (if ip.Some? then (var s :- BytesOf(ip.value, "signedEntryTimestamp", code); var s2 :- NonEmpty(s, "signedEntryTimestamp", code); Ok(Some(s2))) else Ok(None));
    var pm :- Obj(ms, "inclusionProof", code);
    var proof :- ParseProof(pm);
    var body :- BytesOf(ms, "canonicalizedBody", code);
    if logIndex < 0 then Fail(code, "logIndex: negative")
    else if |logId| != 32 then Fail(code, "logId.keyId: not 32 bytes")
    else if |kind| == 0 || |version| == 0 then Fail(code, "kindVersion: empty")
    else if it.Some? && it.value < 0 then Fail(code, "integratedTime: negative")
    else if |body| == 0 then Fail(code, "canonicalizedBody: empty")
    else if |body| > MaxBody then Fail(code, "canonicalizedBody above 64 KiB")
    else Ok(Entry(logIndex, logId, kind, version, if it.Some? then it.value else 0, promise, proof, body))
  }

  predicate EntryShape(e: Entry) { e.logIndex >= 0 && e.integratedTime >= 0 && e.proof.logIndex >= 0 && e.proof.treeSize >= 1 }

  function EntryOf(v: Value): (r: Chk<Entry>)
    ensures r.Ok? ==> EntryShape(r.value)
    ensures r.Err? ==> r.fault.code == InvalidBundle
  { match v { case JObject(ms) => ParseEntry(ms) case _ => Fail(InvalidBundle, "tlogEntries: not an object") } }

  function TimestampBytesOf(v: Value): (r: Chk<bytes>)
    ensures r.Err? ==> r.fault.code == InvalidBundle
    ensures r.Ok? ==> 0 < |r.value| <= MaxTimestamp
  {
    match v {
      case JObject(ms) =>
        var t :- BytesOf(ms, "signedTimestamp", InvalidBundle);
        if |t| == 0 then Fail(InvalidBundle, "signedTimestamp: empty") else if |t| > MaxTimestamp then Fail(InvalidBundle, "signedTimestamp above 64 KiB") else Ok(t)
      case _ => Fail(InvalidBundle, "rfc3161Timestamps: not an object")
    }
  }

  // 3.2.9
  function ParseMsgSig(ms: Members): (r: Chk<Content>)
    ensures r.Err? ==> r.fault.code == InvalidBundle
    ensures r.Ok? ==> r.value.MsgSig? && |r.value.digest| == 32 && |r.value.signature| > 0
                      && Obj(ms, "messageDigest", InvalidBundle).Ok? && Str(Obj(ms, "messageDigest", InvalidBundle).value, "algorithm", InvalidBundle) == Ok("SHA2_256")
  {
    var code := InvalidBundle;
    var sig :- BytesOf(ms, "signature", code);
    var md :- Obj(ms, "messageDigest", code);
    var alg :- Str(md, "algorithm", code);
    var digest :- BytesOf(md, "digest", code);
    if |sig| == 0 then Fail(code, "messageSignature.signature: empty")
    else if alg != "SHA2_256" then Fail(code, "messageDigest.algorithm: not SHA2_256")
    else if |digest| != 32 then Fail(code, "messageDigest.digest: not 32 bytes")
    else Ok(MsgSig(digest, sig))
  }

  // 3.2.10
  function ParseDsse(ms: Members): (r: Chk<Content>)
    ensures r.Err? ==> r.fault.code == InvalidBundle
    ensures r.Ok? ==> r.value.Dsse? && 0 < |r.value.payload| <= MaxPayload && |r.value.payloadType| > 0 && |r.value.sig| > 0
                      && ReqArr(ms, "signatures", InvalidBundle).Ok? && |ReqArr(ms, "signatures", InvalidBundle).value| == 1
    ensures ReqArr(ms, "signatures", InvalidBundle).Ok? && |ReqArr(ms, "signatures", InvalidBundle).value| != 1 ==> r.Err?
  {
    var code := InvalidBundle;
    var payload :- BytesOf(ms, "payload", code);
    var payloadType :- Str(ms, "payloadType", code);
    var sigs :- ReqArr(ms, "signatures", code);
    if |payload| == 0 then Fail(code, "dsseEnvelope.payload: empty")
    else if |payload| > MaxPayload then Fail(code, "dsseEnvelope.payload above 4 MiB")
    else if |payloadType| == 0 then Fail(code, "dsseEnvelope.payloadType: empty")
    else if |sigs| != 1 then Fail(code, "dsseEnvelope.signatures: not exactly one")
    else match sigs[0] {
           case JObject(sm) =>
             var sig :- BytesOf(sm, "sig", code);
             var keyid :- OptStr(sm, "keyid", code);
             if |sig| == 0 then Fail(code, "dsseEnvelope.signatures[0].sig: empty") else Ok(Dsse(payload, payloadType, sig, keyid))
           case _ => Fail(code, "dsseEnvelope.signatures[0]: not an object")
         }
  }

  // 3.1.11, 3.1, 3.2.1 to 3.2.10 in that order (5.0.1).
  opaque function ParseBundle(raw: bytes): (r: Chk<Bundle>)
    ensures r.Ok? ==> forall e <- r.value.entries :: EntryShape(e)
    ensures r.Err? ==> r.fault.code == InvalidBundle || r.fault.code == UnsupportedBundleVersion
    ensures |raw| > MaxDocument ==> r.Err? && r.fault.code == InvalidBundle
    ensures r.Ok? ==> ParseObject(raw, InvalidBundle, "bundle").Ok? && var ms := ParseObject(raw, InvalidBundle, "bundle").value;
                                                                    && Str(ms, "mediaType", InvalidBundle) == Ok(BundleMediaType) && Obj(ms, "verificationMaterial", InvalidBundle).Ok?
                                                                    && (Member(ms, "messageSignature").Some? != Member(ms, "dsseEnvelope").Some?)
                                                                    && var vm := Obj(ms, "verificationMaterial", InvalidBundle).value;
                                                                    && !Has(vm, "x509CertificateChain") && (Has(vm, "certificate") != Has(vm, "publicKey")) && (r.value.material.CertMat? <==> Has(vm, "certificate"))
                                                                    && (match r.value.material case CertMat(der) => |der| > 0 case KeyMat(hint) => |hint| > 0)
                                                                    && |r.value.entries| <= MaxEntries && |r.value.timestamps| <= MaxTimestamps && (forall t <- r.value.timestamps :: 0 < |t| <= MaxTimestamp)
                                                                    && (Member(vm, "timestampVerificationData").None? ==> r.value.timestamps == [])
    ensures ParseObject(raw, InvalidBundle, "bundle").Ok? && (Member(ParseObject(raw, InvalidBundle, "bundle").value, "messageSignature").Some? == Member(ParseObject(raw, InvalidBundle, "bundle").value, "dsseEnvelope").Some?)
            ==> r.Err? && r.fault.code == InvalidBundle
    ensures r.Err? && r.fault.code == UnsupportedBundleVersion ==> ParseObject(raw, InvalidBundle, "bundle").Ok? && Str(ParseObject(raw, InvalidBundle, "bundle").value, "mediaType", InvalidBundle).Ok?
                                                                   && Str(ParseObject(raw, InvalidBundle, "bundle").value, "mediaType", InvalidBundle).value != BundleMediaType
  {
    var code := InvalidBundle;
    if |raw| > MaxDocument then Fail(code, "bundle above 4 MiB")
    else
      var ms :- ParseObject(raw, code, "bundle");
      var mediaType :- Str(ms, "mediaType", code);
      var vm :- Obj(ms, "verificationMaterial", code);
      var msg :- OptObj(ms, "messageSignature", code);
      var dsse :- OptObj(ms, "dsseEnvelope", code);
      if msg.Some? == dsse.Some? then Fail(code, "exactly one of messageSignature and dsseEnvelope")
      else if mediaType != BundleMediaType then Fail(UnsupportedBundleVersion, "mediaType: " + mediaType)
      else
        var cert :- OptObj(vm, "certificate", code);
        var pk :- OptObj(vm, "publicKey", code);
        if Has(vm, "x509CertificateChain") then Fail(code, "x509CertificateChain: not allowed in v0.3")
        else if cert.Some? == pk.Some? then Fail(code, "exactly one of certificate and publicKey")
        else
          var material :- (if cert.Some? then (var r :- BytesOf(cert.value, "rawBytes", code); if |r| == 0 then Fail(code, "certificate.rawBytes: empty") else Ok(CertMat(r)))
                           else (var h :- Str(pk.value, "hint", code); if |h| == 0 then Fail(code, "publicKey.hint: empty") else Ok(KeyMat(h))));
          var tl :- Arr(vm, "tlogEntries", code);
          if |tl| > MaxEntries then Fail(code, "tlogEntries: above 32")
          else
            var entries :- Collect(seq(|tl|, i requires 0 <= i < |tl| => EntryOf(tl[i])));
            var tvd :- OptObj(vm, "timestampVerificationData", code);
            var ta :- (if tvd.Some? then Arr(tvd.value, "rfc3161Timestamps", code) else Ok([]));
            if |ta| > MaxTimestamps then Fail(code, "rfc3161Timestamps: above 32")
            else
              var timestamps :- Collect(seq(|ta|, i requires 0 <= i < |ta| => TimestampBytesOf(ta[i])));
              var content :- (if msg.Some? then ParseMsgSig(msg.value) else ParseDsse(dsse.value));
              Ok(Bundle(material, entries, timestamps, content))
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.3.5, 5.3.6: the entry body.

  // The ASCII bytes of a string that is ASCII; non-ASCII characters become '?', which never equals a body byte.
  function AsciiBytes(s: string): bytes { seq(|s|, i requires 0 <= i < |s| => if s[i] as int < 0x80 then s[i] as int as uint8 else 0x3F) }

  predicate PemWs(c: char) { c == '\n' || c == '\r' || c == ' ' || c == '\t' }

  function TrimWs(s: string): string
  {
    if |s| > 0 && PemWs(s[0]) then TrimWs(s[1..]) else if |s| > 0 && PemWs(s[|s| - 1]) then TrimWs(s[..|s| - 1]) else s
  }

  function Lines(s: string): seq<string>
    decreases |s|
  {
    match IndexOf(s, '\n') { case None => [s] case Some(i) => [s[..i]] + Lines(s[i + 1..]) }
  }

  function Filter<T>(xs: seq<T>, keep: T -> bool): seq<T> { if |xs| == 0 then [] else (if keep(xs[0]) then [xs[0]] else []) + Filter(xs[1..], keep) }

  function StripWs(s: string): string { Jcs.Concat(seq(|s|, i requires 0 <= i < |s| => if PemWs(s[i]) then "" else [s[i]])) }

  // 5.3.6: one PEM block of the given types, read leniently: any line breaks, header lines (with ':') ignored, then strict base64.
  function PemDer(content: bytes, types: seq<string>): Option<bytes>
  {
    match Der.AsciiString(content) {
      case None => None
      case Some(text) =>
        var t := TrimWs(text);
        var ls := Lines(t);
        if |ls| < 2 || !(exists ty <- types :: TrimWs(ls[0]) == "-----BEGIN " + ty + "-----" && TrimWs(ls[|ls| - 1]) == "-----END " + ty + "-----") then None
        else
          var body := Filter(ls[1 .. |ls| - 1], (l: string) => IndexOf(l, ':').None?);
          Base64.DecodeStrict(StripWs(Jcs.Concat(body)))
    }
  }

  // The DER a body's verifier must decode to: the leaf certificate or the signing key's SPKI.
  datatype Signer = SignerCert(leafDer: bytes, spki: Spki) | SignerKey(hint: string, spki: Spki)

  function SignerSpki(s: Signer): Spki { match s case SignerCert(_, k) => k case SignerKey(_, k) => k }

  function SignerDer(s: Signer): bytes { match s case SignerCert(d, _) => d case SignerKey(_, k) => k.der }

  function BodyObj(ms: Members, name: string, allowed: seq<string>): Chk<Members>
  {
    var o :- Obj(ms, name, TlogEntryInvalid);
    if !OnlyMembers(o, allowed) then Fail(TlogEntryInvalid, name + ": unknown member") else Ok(o)
  }

  function BodyStr(ms: Members, name: string): Chk<string> { Str(ms, name, TlogEntryInvalid) }

  function BodyB64(ms: Members, name: string): Chk<bytes> { BytesOf(ms, name, TlogEntryInvalid) }

  // hashedrekord 0.0.1
  function CheckHashedRekordV1(spec: Members, dm: bytes, sig: bytes, signer: Signer): Chk<()>
  {
    var code := TlogEntryInvalid;
    if !OnlyMembers(spec, ["data", "signature"]) then Fail(code, "spec: unknown member")
    else
      var data :- BodyObj(spec, "data", ["hash"]);
      var hash :- BodyObj(data, "hash", ["algorithm", "value"]);
      var alg :- BodyStr(hash, "algorithm");
      var value :- BodyStr(hash, "value");
      var signature :- BodyObj(spec, "signature", ["content", "publicKey"]);
      var content :- BodyB64(signature, "content");
      var pk :- BodyObj(signature, "publicKey", ["content"]);
      var pem :- BodyB64(pk, "content");
      if alg != "sha256" then Fail(code, "data.hash.algorithm: not sha256")
      else if value != EncodeHex(dm) then Fail(code, "data.hash.value: not the artifact digest")
      else if content != sig then Fail(code, "signature.content: not the bundle's signature")
      else if PemDer(pem, ["CERTIFICATE", "PUBLIC KEY"]) != Some(SignerDer(signer)) then Fail(code, "signature.publicKey.content: not the signer material")
      else Ok(())
  }

  // dsse 0.0.1; payloadHash is H(payload), computed by the caller.
  function CheckDsseV1(spec: Members, isDsse: bool, payloadHash: bytes, sig: bytes, signer: Signer): Chk<()>
  {
    var code := TlogEntryInvalid;
    if !OnlyMembers(spec, ["envelopeHash", "payloadHash", "signatures"]) then Fail(code, "spec: unknown member")
    else
      var eh :- BodyObj(spec, "envelopeHash", ["algorithm", "value"]);
      var _ :- BodyStr(eh, "algorithm");
      var _ :- BodyStr(eh, "value");
      var ph :- BodyObj(spec, "payloadHash", ["algorithm", "value"]);
      var alg :- BodyStr(ph, "algorithm");
      var value :- BodyStr(ph, "value");
      var sigs :- ReqArr(spec, "signatures", code);
      if !isDsse then Fail(code, "dsse entry for a message signature")
      else if alg != "sha256" then Fail(code, "payloadHash.algorithm: not sha256")
      else if value != EncodeHex(payloadHash) then Fail(code, "payloadHash.value: not the payload digest")
      else if |sigs| != 1 then Fail(code, "signatures: not exactly one")
      else match sigs[0] {
             case JObject(sm) =>
               if !OnlyMembers(sm, ["signature", "verifier"]) then Fail(code, "signatures[0]: unknown member")
               else
                 var signature :- BodyB64(sm, "signature");
                 var verifier :- BodyB64(sm, "verifier");
                 if signature != sig then Fail(code, "signatures[0].signature: not the bundle's signature")
                 else if PemDer(verifier, ["CERTIFICATE", "PUBLIC KEY"]) != Some(SignerDer(signer)) then Fail(code, "signatures[0].verifier: not the signer material")
                 else Ok(())
             case _ => Fail(code, "signatures[0]: not an object")
           }
  }

  // hashedrekord 0.0.2
  function CheckHashedRekordV2(spec: Members, dm: bytes, sig: bytes, signer: Signer): Chk<()>
  {
    var code := TlogEntryInvalid;
    if !OnlyMembers(spec, ["hashedRekordV002"]) then Fail(code, "spec: unknown member")
    else
      var h :- BodyObj(spec, "hashedRekordV002", ["data", "signature"]);
      var data :- BodyObj(h, "data", ["algorithm", "digest"]);
      var alg :- BodyStr(data, "algorithm");
      var digest :- BodyB64(data, "digest");
      var signature :- BodyObj(h, "signature", ["content", "verifier"]);
      var content :- BodyB64(signature, "content");
      var verifier :- BodyObj(signature, "verifier", ["x509Certificate", "publicKey", "keyDetails"]);
      var kd :- BodyStr(verifier, "keyDetails");
      if alg != "SHA2_256" then Fail(code, "data.algorithm: not SHA2_256")
      else if digest != dm then Fail(code, "data.digest: not the artifact digest")
      else if content != sig then Fail(code, "signature.content: not the bundle's signature")
      else if kd != KdP256 then Fail(code, "verifier.keyDetails: not PKIX_ECDSA_P256_SHA_256")
      else if Has(verifier, "x509Certificate") == Has(verifier, "publicKey") then Fail(code, "verifier: exactly one of x509Certificate and publicKey")
      else
        var member := if signer.SignerCert? then "x509Certificate" else "publicKey";
        if !Has(verifier, member) then Fail(code, "verifier: not the signer material's kind")
        else
          var inner :- BodyObj(verifier, member, ["rawBytes"]);
          var raw :- BodyB64(inner, "rawBytes");
          if raw != SignerDer(signer) then Fail(code, "verifier.rawBytes: not the signer material") else Ok(())
  }

  datatype Body = Body(apiVersion: string, kind: string, spec: Members)

  // 5.3.5: the body under 3.1 as the closed object, equal to its own JCS form.
  opaque function ParseBody(e: Entry): Chk<Body>
  {
    var code := TlogEntryInvalid;
    match Utf8Strict.DecodeStrict(e.body) {
      case None => Fail(code, "body: not UTF-8")
      case Some(text) =>
        match ParseDoc(text) {
          case Some(JObject(ms)) =>
            if !OnlyMembers(ms, ["apiVersion", "kind", "spec"]) then Fail(code, "body: unknown member")
            else
              var apiVersion :- Str(ms, "apiVersion", code);
              var kind :- Str(ms, "kind", code);
              var spec :- Obj(ms, "spec", code);
              if kind != e.kind then Fail(code, "body.kind: not kindVersion.kind")
              else if apiVersion != e.version then Fail(code, "body.apiVersion: not kindVersion.version")
              else match Jcs.Serialize(JObject(ms)) {
                     case Some(canon) => if Utf8Strict.Encode(canon) == e.body then Ok(Body(apiVersion, kind, spec)) else Fail(code, "body: not in JCS form")
                     case None => Fail(code, "body: not canonicalizable")
                   }
          case Some(_) => Fail(code, "body: not an object")
          case None => Fail(code, "body: not JSON")
        }
    }
  }

  predicate IsV1Hashed(e: Entry) { e.kind == "hashedrekord" && e.version == "0.0.1" }
  predicate IsV1Dsse(e: Entry) { e.kind == "dsse" && e.version == "0.0.1" }
  predicate IsV2(e: Entry) { e.kind == "hashedrekord" && e.version == "0.0.2" }
  predicate KnownKind(e: Entry) { IsV1Hashed(e) || IsV1Dsse(e) || IsV2(e) }

  // 5.3.4 to 5.3.6 and 5.3.9 without the hashes: the pure part of an entry.
  function CheckEntryBody(e: Entry, dm: bytes, isDsse: bool, payloadHash: bytes, sig: bytes, signer: Signer): Chk<()>
  {
    var code := TlogEntryInvalid;
    if !KnownKind(e) then Fail(code, "kindVersion: not a supported kind")
    else
      var body :- ParseBody(e);
      if SignerSpki(signer).kind != P256 then Fail(code, "the signing key is not ECDSA P-256: Rekor records no entry for it")
      else
        var _ :- (if IsV1Hashed(e) then CheckHashedRekordV1(body.spec, dm, sig, signer)
                  else if IsV1Dsse(e) then CheckDsseV1(body.spec, isDsse, payloadHash, sig, signer)
                  else CheckHashedRekordV2(body.spec, dm, sig, signer));
        Ok(())
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.3.7: the checkpoint (C2SP signed note and tlog checkpoint).

  datatype SigLine = SigLine(name: string, keyId: bytes, sig: bytes)
  datatype Checkpoint = Checkpoint(text: bytes, origin: string, size: nat, root: bytes, lines: seq<SigLine>)

  predicate UnicodeSpace(c: char)
  {
    (0x09 <= c as int <= 0x0D) || c == ' ' || c as int == 0x85 || c as int == 0xA0 || c as int == 0x1680
    || (0x2000 <= c as int <= 0x200A) || c as int == 0x2028 || c as int == 0x2029 || c as int == 0x202F || c as int == 0x205F || c as int == 0x3000
  }

  function SplitLines(b: bytes): seq<bytes>
    decreases |b|
  {
    if |b| == 0 then [] else
    var i := FirstNl(b, 0);
    if i == |b| then [b] else [b[..i]] + SplitLines(b[i + 1..])
  }

  function FirstNl(b: bytes, i: nat): (j: nat)
    requires i <= |b|
    ensures i <= j <= |b|
    decreases |b| - i
  {
    if i < |b| && b[i] != 0x0A then FirstNl(b, i + 1) else i
  }

  function LastDoubleNl(b: bytes, i: nat): (r: Option<nat>)
    requires i <= |b|
    ensures r.Some? ==> r.value + 2 <= |b|
    decreases i
  {
    if i < 2 then None else if b[i - 2] == 0x0A && b[i - 1] == 0x0A then Some(i - 2) else LastDoubleNl(b, i - 1)
  }

  predicate CheckpointSize(s: string) { |s| > 0 && AllDigits(s) && (s[0] != '0' || |s| == 1) && |s| <= 19 && DigitsValue(s) <= Int64Max }

  function ParseSigLine(line: bytes): (r: Chk<SigLine>)
    ensures r.Ok? ==> |line| >= 4 && line[..4] == [0xE2, 0x80, 0x94, 0x20] && |r.value.keyId| == 4 && |r.value.name| > 0 && |r.value.sig| >= 1
                      && forall i :: 0 <= i < |r.value.name| ==> !UnicodeSpace(r.value.name[i]) && r.value.name[i] != '+'
    ensures r.Err? ==> r.fault.code == CheckpointInvalid
  {
    var code := CheckpointInvalid;
    if |line| < 4 || line[..4] != [0xE2, 0x80, 0x94, 0x20] then Fail(code, "signature line: no em dash prefix")
    else
      var rest := line[4..];
      var sp := FirstSpace(rest, 0);
      if sp == |rest| || sp == 0 then Fail(code, "signature line: no name or no signature")
      else
        var nameBytes, b64 := rest[..sp], rest[sp + 1..];
        match Utf8Strict.DecodeStrict(nameBytes) {
          case None => Fail(code, "signature line: name not UTF-8")
          case Some(name) =>
            if exists i :: 0 <= i < |name| && (UnicodeSpace(name[i]) || name[i] == '+') then Fail(code, "signature line: name with white space or '+'")
            else match Der.AsciiString(b64) {
                   case None => Fail(code, "signature line: signature not ASCII")
                   case Some(s) =>
                     match Base64.DecodeStrict(s) {
                       case None => Fail(code, "signature line: not canonical base64")
                       case Some(d) => if |d| < 5 then Fail(code, "signature line: under 5 bytes") else Ok(SigLine(name, d[..4], d[4..]))
                     }
                 }
        }
  }

  function FirstSpace(b: bytes, i: nat): (j: nat)
    requires i <= |b|
    ensures i <= j <= |b|
    decreases |b| - i
  {
    if i < |b| && b[i] != 0x20 then FirstSpace(b, i + 1) else i
  }

  opaque function ParseCheckpoint(envelope: string): (r: Chk<Checkpoint>)
    ensures r.Ok? ==> |r.value.lines| <= MaxSignatureLines && |r.value.root| == 32 && r.value.size <= Int64Max
                      && forall l <- r.value.lines :: |l.keyId| == 4 && |l.name| > 0 && |l.sig| >= 1
    ensures r.Err? ==> r.fault.code == CheckpointInvalid
  {
    var code := CheckpointInvalid;
    var b := Utf8Strict.Encode(envelope);
    if exists i :: 0 <= i < |b| && b[i] < 0x20 && b[i] != 0x0A then Fail(code, "control byte in the envelope")
    else match LastDoubleNl(b, |b|) {
           case None => Fail(code, "no blank line between text and signatures")
           case Some(k) =>
             var text, sigs := b[..k + 1], b[k + 2..];
             if |sigs| == 0 || sigs[|sigs| - 1] != 0x0A then Fail(code, "signature section empty or not newline-terminated")
             else
               var tl := SplitLines(text[..|text| - 1]);
               if |tl| < 3 || exists i :: 0 <= i < |tl| && |tl[i]| == 0 then Fail(code, "text: fewer than three lines or an empty line")
               else match (Utf8Strict.DecodeStrict(tl[0]), Der.AsciiString(tl[1]), Der.AsciiString(tl[2])) {
                      case (Some(origin), Some(sizeText), Some(rootText)) =>
                        if !CheckpointSize(sizeText) then Fail(code, "size: not a decimal below 2^63")
                        else match Base64.DecodeStrict(rootText) {
                               case None => Fail(code, "root hash: not canonical base64")
                               case Some(root) =>
                                 if |root| != 32 then Fail(code, "root hash: not 32 bytes")
                                 else
                                   var sl := SplitLines(sigs[..|sigs| - 1]);
                                   if |sl| > MaxSignatureLines then Fail(code, "more than 32 signature lines")
                                   else var lines :- Collect(seq(|sl|, i requires 0 <= i < |sl| => ParseSigLine(sl[i]))); Ok(Checkpoint(text, origin, DigitsValue(sizeText), root, lines))
                             }
                      case _ => Fail(code, "text: not UTF-8 or ASCII")
                    }
         }
  }

  // The origin is the host name or "<host> - <treeID>".
  predicate OriginOk(origin: string, host: string)
  {
    origin == host || (|origin| > |host| + 3 && origin[..|host| + 3] == host + " - " && AllDigits(origin[|host| + 3..]))
  }

  predicate IsLogLine(l: SigLine, host: string, ckid: bytes) { l.name == host && l.keyId == ckid }

  // 5.3.7 without the signatures: shape, origin, the log's lines present, size and root as the proof's.
  function CheckCheckpointPure(cp: Checkpoint, log: LogInstance, proof: Proof): Chk<()>
    requires log.ckid.Some?
  {
    var code := CheckpointInvalid;
    if !OriginOk(cp.origin, log.host) then Fail(code, "origin: not the log's host name")
    else if !(exists i :: 0 <= i < |cp.lines| && IsLogLine(cp.lines[i], log.host, log.ckid.value)) then Fail(code, "no signature line from the log")
    else if cp.size != proof.treeSize then Fail(code, "size differs from inclusionProof.treeSize")
    else if cp.root != proof.rootHash then Fail(code, "root hash differs from inclusionProof.rootHash")
    else Ok(())
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.3.10: the signed entry timestamp's bytes.

  function NatText(n: nat): string { Der.NatString(n) }

  function SetBytes(e: Entry): bytes
    requires e.integratedTime >= 0 && e.logIndex >= 0
  {
    AsciiBytes("{\"body\":\"" + Base64.Encode(e.body) + "\",\"integratedTime\":" + NatText(e.integratedTime) + ",\"logID\":\"" + EncodeHex(e.logId) + "\",\"logIndex\":" + NatText(e.logIndex) + "}")
  }

  // ---------------------------------------------------------------------------
  // Hashes by algorithm (3.7.4), for the chain links, the SignerInfo and the imprint.

  datatype HashAlg = Sha256H | Sha384H

  function HashAlgOfOid(oid: string): Option<HashAlg> { if oid == OidSha256 then Some(Sha256H) else if oid == OidSha384 then Some(Sha384H) else None }
  function HashAlgOfSig(a: SigAlg): Option<HashAlg> { match a case EcdsaSha256 => Some(Sha256H) case EcdsaSha384 => Some(Sha384H) case OtherSig => None }

  ghost function HashOf(c: Crypto, h: HashAlg, b: bytes): bytes { match h case Sha256H => c.Sha256Of(b) case Sha384H => c.Sha384Of(b) }

  method Hash(c: Crypto, h: HashAlg, b: bytes) returns (d: bytes)
    ensures d == HashOf(c, h, b)
  {
    match h { case Sha256H => d := c.Sha256(b); case Sha384H => d := c.Sha384(b); }
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.4: RFC 3161 timestamps (TimeStampResp, CMS SignedData, TSTInfo).

  const OidSignedData := "1.2.840.113549.1.7.2"
  const OidCtTstInfo := "1.2.840.113549.1.9.16.1.4"
  const OidAttrContentType := "1.2.840.113549.1.9.3"
  const OidAttrMessageDigest := "1.2.840.113549.1.9.4"

  datatype Sid = IssuerSerial(issuer: bytes, serial: bytes) | Skid(id: bytes)

  datatype Token = Token(
    tstInfo: bytes,        // the eContent bytes, the TSTInfo DER
    imprintAlg: HashAlg,
    imprint: bytes,
    genTime: Instant,
    sid: Sid,
    digestAlg: HashAlg,
    signedAttrs: bytes,    // the signedAttrs DER with its tag replaced by SET OF (5.4.7)
    messageDigest: bytes,  // the messageDigest attribute's value
    sigAlg: SigAlg,
    signature: bytes)

  function TsFail<T>(m: string): Chk<T> { Fail(TimestampInvalid, m) }

  function TsSeq(b: bytes, n: Der.Node): (r: Chk<seq<Der.Node>>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
    ensures TsSeq(b, n).Ok? ==> forall k :: 0 <= k < |TsSeq(b, n).value| ==> Der.Valid(b, TsSeq(b, n).value[k])
  {
    match Seq(b, n) { case Ok(ks) => Ok(ks) case Err(f) => TsFail(f.message) }
  }

  function TsKids(b: bytes, n: Der.Node): (r: Chk<seq<Der.Node>>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
    ensures TsKids(b, n).Ok? ==> forall k :: 0 <= k < |TsKids(b, n).value| ==> Der.Valid(b, TsKids(b, n).value[k])
  {
    match Kids(b, n) { case Ok(ks) => Ok(ks) case Err(f) => TsFail(f.message) }
  }

  function TsOid(b: bytes, n: Der.Node): (r: Chk<string>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    match OidOf(b, n) { case Ok(o) => Ok(o) case Err(f) => TsFail(f.message) }
  }

  function TsOctets(b: bytes, n: Der.Node): (r: Chk<bytes>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    match Der.OctetStringBytes(b, n) { case Success(v) => Ok(v) case Failure(m) => TsFail(m) }
  }

  function TsHashAlg(b: bytes, n: Der.Node): (r: Chk<HashAlg>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    var a := AlgId(b, n);
    if a.Err? then TsFail(a.fault.message)
    else match HashAlgOfOid(a.value.0) { case Some(h) => Ok(h) case None => TsFail("digest algorithm: not SHA-256 or SHA-384") }
  }

  // GeneralizedTime "YYYYMMDDHHMMSS[.f+]Z" (5.4.4: fractional seconds allowed, at most nine digits).
  function GenTime(b: bytes, n: Der.Node): (r: Chk<Instant>)
    requires Der.Valid(b, n)
    ensures r.Ok? ==> ValidInstant(r.value)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    if n.tag != Der.GeneralizedTime then TsFail("genTime: not GeneralizedTime")
    else match Der.AsciiString(Der.Content(b, n)) {
           case None => TsFail("genTime: not ASCII")
           case Some(s) =>
             if |s| < 15 || s[|s| - 1] != 'Z' then TsFail("genTime: not YYYYMMDDHHMMSS[.f]Z")
             else
               var frac := if |s| > 15 && s[14] == '.' then s[15 .. |s| - 1] else "";
               if |s| > 15 && (s[14] != '.' || |frac| == 0) then TsFail("genTime: malformed fraction")
               else if !(|frac| <= 9 && AllDigits(frac)) then TsFail("genTime: fraction not 1 to 9 digits")
               else match (Time.Num(s, 0, 4), Time.Num(s, 4, 2), Time.Num(s, 6, 2), Time.Num(s, 8, 2), Time.Num(s, 10, 2), Time.Num(s, 12, 2)) {
                      case (Some(y), Some(m), Some(d), Some(h), Some(mi), Some(sec)) =>
                        (match Time.FromCivil(y, m, d, h, mi, sec) {
                           case None => TsFail("genTime: not a date")
                           case Some(t) => FracNanos(frac); Ok(Instant(t, DigitsValue(frac) * Pow10(9 - |frac|)))
                         })
                      case _ => TsFail("genTime: not digits")
                    }
         }
  }

  // TSTInfo (5.4.4): version 1, the imprint, genTime; the rest is skipped.
  opaque function ParseTstInfo(der: bytes): (r: Chk<(HashAlg, bytes, Instant)>)
    ensures r.Ok? ==> ValidInstant(r.value.2)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    var top := OpenDer(der);
    if top.Err? then TsFail(top.fault.message)
    else
      var ks :- TsSeq(der, top.value);
      if |ks| < 5 then TsFail("TSTInfo: too few elements")
      else if Der.IntegerNat(der, ks[0]) != Success(1) then TsFail("TSTInfo: version not 1")
      else
        var mi :- TsSeq(der, ks[2]);
        if |mi| != 2 then TsFail("messageImprint: malformed")
        else
          var alg :- TsHashAlg(der, mi[0]);
          var imprint :- TsOctets(der, mi[1]);
          var t :- GenTime(der, ks[4]);
          Ok((alg, imprint, t))
  }

  // Attribute ::= SEQUENCE { type OID, values SET OF ANY }: (type, the values' TLV bytes).
  function ParseAttr(b: bytes, n: Der.Node): (r: Chk<(string, seq<bytes>)>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    var ks :- TsSeq(b, n);
    if |ks| != 2 || ks[1].tag != Der.Set then TsFail("Attribute: malformed")
    else var t :- TsOid(b, ks[0]); var vs :- TsKids(b, ks[1]); Ok((t, seq(|vs|, i requires 0 <= i < |vs| => Raw(b, vs[i]))))
  }

  function CountAttr(attrs: seq<(string, seq<bytes>)>, oid: string): nat
  {
    if |attrs| == 0 then 0 else (if attrs[0].0 == oid then 1 else 0) + CountAttr(attrs[1..], oid)
  }

  function FindAttr(attrs: seq<(string, seq<bytes>)>, oid: string): (r: Option<seq<bytes>>)
    ensures CountAttr(attrs, oid) > 0 ==> r.Some?
  {
    if |attrs| == 0 then None else if attrs[0].0 == oid then Some(attrs[0].1) else FindAttr(attrs[1..], oid)
  }

  function ValueOid(raw: bytes): (r: Chk<string>) ensures r.Err? ==> r.fault.code == TimestampInvalid { var n := OpenDer(raw); if n.Err? then TsFail(n.fault.message) else TsOid(raw, n.value) }
  function ValueOctets(raw: bytes): (r: Chk<bytes>) ensures r.Err? ==> r.fault.code == TimestampInvalid { var n := OpenDer(raw); if n.Err? then TsFail(n.fault.message) else TsOctets(raw, n.value) }

  // SignerInfo (5.4.5 to 5.4.7 without the hashes and the signature).
  opaque function ParseSignerInfo(b: bytes, n: Der.Node): (r: Chk<(Sid, HashAlg, bytes, bytes, SigAlg, bytes)>)
    requires Der.Valid(b, n)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
    ensures r.Ok? ==> |r.value.2| > 0 && r.value.2[0] == Der.Set && r.value.4 != OtherSig
  {
    var ks :- TsSeq(b, n);
    if |ks| < 6 then TsFail("SignerInfo: too few elements")
    else
      var sid :- (if ks[1].tag == Der.Sequence then
                    (var isn :- TsSeq(b, ks[1]);
                     if |isn| != 2 || isn[0].tag != Der.Sequence then TsFail("issuerAndSerialNumber: malformed")
                     else match Der.IntegerBytes(b, isn[1]) { case Success(sn) => Ok(IssuerSerial(Raw(b, isn[0]), sn)) case Failure(m) => TsFail(m) })
                  else if ks[1].tag == Der.ContextTag(0, false) then Ok(Skid(Der.Content(b, ks[1])))
                  else TsFail("sid: not issuerAndSerialNumber or subjectKeyIdentifier"));
      var digestAlg :- TsHashAlg(b, ks[2]);
      if ks[3].tag != Der.ContextTag(0, true) then TsFail("signedAttrs: missing")
      else
        var an :- TsKids(b, ks[3]);
        if !SetOfSorted(b, an) then TsFail("signedAttrs: not in DER order")
        else
          var attrs :- Collect(seq(|an|, i requires 0 <= i < |an| => ParseAttr(b, an[i])));
          if CountAttr(attrs, OidAttrContentType) != 1 || CountAttr(attrs, OidAttrMessageDigest) != 1 then TsFail("signedAttrs: contentType and messageDigest once each")
          else
            var ct := FindAttr(attrs, OidAttrContentType).value;
            var md := FindAttr(attrs, OidAttrMessageDigest).value;
            if |ct| != 1 || |md| != 1 then TsFail("signedAttrs: attribute with other than one value")
            else
              var ctOid :- ValueOid(ct[0]);
              var mdVal :- ValueOctets(md[0]);
              if ctOid != OidCtTstInfo then TsFail("contentType attribute: not id-ct-TSTInfo")
              else
                var sa := SigAlgOf(b, ks[4]);
                if sa.Err? then TsFail(sa.fault.message)
                else if sa.value == OtherSig then TsFail("signatureAlgorithm: not of 3.7.3")
                else
                  var sig :- TsOctets(b, ks[5]);
                  var signedAttrs := [Der.Set] + Raw(b, ks[3])[1..];
                  Ok((sid, digestAlg, signedAttrs, mdVal, sa.value, sig))
  }

  // 5.4.2, 5.4.3, 5.4.4, 5.4.5 without the hashes: the token's fields.
  opaque function ParseToken(raw: bytes): (r: Chk<Token>)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
    ensures r.Ok? ==> |r.value.signedAttrs| > 0 && r.value.signedAttrs[0] == Der.Set && r.value.sigAlg != OtherSig && ValidInstant(r.value.genTime)
  {
    var top := OpenDer(raw);
    if top.Err? then TsFail(top.fault.message)
    else
      var ks :- TsSeq(raw, top.value);
      if |ks| != 2 then TsFail("TimeStampResp: status and token expected")
      else
        var st :- TsSeq(raw, ks[0]);
        if |st| == 0 || Der.IntegerNat(raw, st[0]) != Success(0) then TsFail("status: not granted")
        else
          var ci :- TsSeq(raw, ks[1]);
          if |ci| != 2 then TsFail("ContentInfo: malformed")
          else
            var ct :- TsOid(raw, ci[0]);
            if ct != OidSignedData then TsFail("ContentInfo: not id-signedData")
            else if ci[1].tag != Der.ContextTag(0, true) then TsFail("ContentInfo: content not [0] EXPLICIT")
            else
              var cc :- TsKids(raw, ci[1]);
              if |cc| != 1 then TsFail("ContentInfo: content not one element")
              else
                var sd :- TsSeq(raw, cc[0]);
                if |sd| < 4 then TsFail("SignedData: too few elements")
                else
                  var eci :- TsSeq(raw, sd[2]);
                  if |eci| != 2 then TsFail("encapContentInfo: eContent missing")
                  else
                    var ect :- TsOid(raw, eci[0]);
                    if ect != OidCtTstInfo then TsFail("eContentType: not id-ct-TSTInfo")
                    else if eci[1].tag != Der.ContextTag(0, true) then TsFail("eContent: not [0] EXPLICIT")
                    else
                      var ek :- TsKids(raw, eci[1]);
                      if |ek| != 1 then TsFail("eContent: not one OCTET STRING")
                      else
                        var tst :- TsOctets(raw, ek[0]);
                        var (imprintAlg, imprint, genTime) :- ParseTstInfo(tst);
                        var last := sd[|sd| - 1];
                        if last.tag != Der.Set then TsFail("signerInfos: missing")
                        else
                          var sis :- TsKids(raw, last);
                          if |sis| != 1 then TsFail("signerInfos: not exactly one")
                          else
                            var (sid, digestAlg, signedAttrs, md, sigAlg, sig) :- ParseSignerInfo(raw, sis[0]);
                            Ok(Token(tst, imprintAlg, imprint, genTime, sid, digestAlg, signedAttrs, md, sigAlg, sig))
  }

  // 5.4.6: sid identifies the TSA's signing certificate.
  predicate SidMatches(sid: Sid, cert: Cert)
  {
    match sid
    case IssuerSerial(issuer, serial) => issuer == cert.issuer && serial == cert.serial
    case Skid(id) => SubjectKeyIdOf(cert) == Some(id)
  }

  // 5.4.8: key usage and extended key usage of the TSA chain.
  function CheckTsaUsage(chain: seq<Cert>): (r: Chk<()>)
    requires |chain| > 0
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    var ku := KeyUsageOf(chain[0]);
    var eku := ExtKeyUsageOf(chain[0]);
    if ku.Err? || eku.Err? then TsFail("TSA certificate: malformed usage extension")
    else if ku.value.Some? && !(ku.value.value.0 || ku.value.value.1) then TsFail("TSA certificate: keyUsage without digitalSignature or nonRepudiation")
    else if eku.value.None? || eku.value.value != [OidTimeStamping] then TsFail("TSA certificate: extKeyUsage not exactly id-kp-timeStamping")
    else if FindExt(chain[0].exts, OidExtKeyUsage).Some? && !FindExt(chain[0].exts, OidExtKeyUsage).value.critical then TsFail("TSA certificate: extKeyUsage not critical")
    else
      var rest := seq(|chain| - 1, i requires 0 <= i < |chain| - 1 => ChainEku(chain[i + 1]));
      var _ :- Collect(rest);
      Ok(())
  }

  function ChainEku(c: Cert): (r: Chk<()>)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    var eku := ExtKeyUsageOf(c);
    if eku.Err? then TsFail("TSA chain certificate: malformed extKeyUsage")
    else if eku.value.Some? && !(OidTimeStamping in eku.value.value || OidAnyEku in eku.value.value) then TsFail("TSA chain certificate: extKeyUsage without timeStamping")
    else Ok(())
  }

  // 5.4.9: genTime inside the TSA window and every chain certificate's validity.
  predicate InChain(chain: seq<Cert>, t: Instant) { forall i :: 0 <= i < |chain| ==> Leq(Secs(chain[i].notBefore), t) && Leq(t, Secs(chain[i].notAfter)) }

  // ---------------------------------------------------------------------------
  // SPEC 5.7: signed certificate timestamps.

  datatype Sct = Sct(logId: bytes, timestamp: nat, extensions: bytes, signature: bytes)

  function U64(b: bytes, i: nat): nat requires i + 8 <= |b| { Der.BE(b, i, 8) }

  // 5.7.3
  function ParseSct(b: bytes): Chk<Sct>
  {
    var code := SctInvalid;
    if |b| < 1 + 32 + 8 + 2 then Fail(code, "SCT: truncated")
    else if b[0] != 0 then Fail(code, "SCT: version not v1")
    else
      var extLen := U16(b, 41) as nat;
      var p := 43 + extLen;
      if p + 4 > |b| then Fail(code, "SCT: truncated after extensions")
      else if b[p] != 4 || b[p + 1] != 3 then Fail(code, "SCT: not sha256/ecdsa")
      else
        var sigLen := U16(b, p + 2) as nat;
        if p + 4 + sigLen != |b| then Fail(code, "SCT: signature length does not end the SCT")
        else Ok(Sct(b[1..33], U64(b, 33), b[43..p], b[p + 4..]))
  }

  // The 2-byte-length-prefixed items of a TLS vector, exactly tiling it.
  function TlsItems(b: bytes, i: nat, acc: seq<bytes>): Option<seq<bytes>>
    requires i <= |b|
    decreases |b| - i
  {
    if i == |b| then Some(acc)
    else if i + 2 > |b| then None
    else var n := U16(b, i) as nat; if i + 2 + n > |b| then None else TlsItems(b, i + 2 + n, acc + [b[i + 2 .. i + 2 + n]])
  }

  // 5.7.2: the SCT list of the leaf; Ok(None) when the extension is absent.
  function SctListOf(leaf: Cert): Chk<Option<seq<Sct>>>
  {
    match FindExt(leaf.exts, OidSctList) {
      case None => Ok(None)
      case Some(e) =>
        var n := OpenDer(e.value);
        if n.Err? then Fail(SctInvalid, "SCT list: " + n.fault.message)
        else match Der.OctetStringBytes(e.value, n.value) {
               case Failure(m) => Fail(SctInvalid, "SCT list: " + m)
               case Success(list) =>
                 if |list| < 2 || U16(list, 0) as nat != |list| - 2 then Fail(SctInvalid, "SCT list: length prefix does not cover the list")
                 else match TlsItems(list, 2, []) {
                        case None => Fail(SctInvalid, "SCT list: items do not tile the list")
                        case Some(items) =>
                          if |items| == 0 then Fail(SctMissing, "SCT list: empty")
                          else var scts :- Collect(seq(|items|, i requires 0 <= i < |items| => ParseSct(items[i]))); Ok(Some(scts))
                      }
             }
    }
  }

  function BE64(v: nat): bytes { seq(8, i requires 0 <= i < 8 => ((v / Pow256(7 - i)) % 256) as uint8) }
  function Pow256(k: nat): nat ensures Pow256(k) > 0 { if k == 0 then 1 else 256 * Pow256(k - 1) }
  function Len24(n: nat): bytes { [((n / 0x1_0000) % 256) as uint8, ((n / 0x100) % 256) as uint8, (n % 256) as uint8] }
  function Len16(n: nat): bytes { [((n / 0x100) % 256) as uint8, (n % 256) as uint8] }

  // 5.7.6: the signed input of a precert SCT.
  function SctInput(sct: Sct, issuerKeyHash: bytes, tbs: bytes): bytes
  {
    [0x00, 0x00] + BE64(sct.timestamp) + [0x00, 0x01] + issuerKeyHash + Len24(|tbs|) + tbs + Len16(|sct.extensions|) + sct.extensions
  }

  // 5.7.7: the SCT timestamp as an instant.
  function SctInstant(sct: Sct): Instant { Instant(sct.timestamp / 1000, (sct.timestamp % 1000) * 1_000_000) }

  predicate DistinctSctLogs(scts: seq<Sct>) { forall i, j :: 0 <= i < j < |scts| ==> scts[i].logId != scts[j].logId }

  // ---------------------------------------------------------------------------
  // SPEC 5.9.5: DSSE PAE; 5.10: the in-toto statement.

  function Pae(payloadType: string, payload: bytes): bytes
  {
    var t := Utf8Strict.Encode(payloadType);
    AsciiBytes("DSSEv1 " + NatText(|t|) + " ") + t + AsciiBytes(" " + NatText(|payload|) + " ") + payload
  }

  const StatementTypes := ["https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"]

  datatype Subject = Subject(name: Option<string>, digest: Members)

  function SubjectOf(v: Value): (r: Chk<Subject>)
    ensures r.Err? ==> r.fault.code == InvalidStatement
  {
    var code := InvalidStatement;
    match v {
      case JObject(ms) =>
        if !OnlyMembers(ms, ["name", "digest"]) then Fail(code, "subject: unknown member")
        else
          var name :- OptStr(ms, "name", code);
          var digest :- Obj(ms, "digest", code);
          if |digest| > MaxDigests then Fail(code, "subject.digest: above 32 members")
          else if !(forall i :: 0 <= i < |digest| ==> digest[i].1.JString? && IsHex(digest[i].1.s)) then Fail(code, "subject.digest: not hex strings")
          else Ok(Subject(name, digest))
      case _ => Fail(code, "subject: not an object")
    }
  }

  // 5.10.2, 5.10.3
  opaque function ParseStatement(payload: bytes): (r: Chk<seq<Subject>>)
    ensures r.Ok? ==> 1 <= |r.value| <= MaxSubjects
    ensures r.Err? ==> r.fault.code == InvalidStatement
    ensures r.Ok? ==> ParseObject(payload, InvalidStatement, "statement").Ok? && var ms := ParseObject(payload, InvalidStatement, "statement").value;
                                                                              OnlyMembers(ms, ["_type", "subject", "predicateType", "predicate"]) && Str(ms, "_type", InvalidStatement).Ok? && Str(ms, "_type", InvalidStatement).value in StatementTypes && Str(ms, "predicateType", InvalidStatement).Ok?
  {
    var code := InvalidStatement;
    var ms :- ParseObject(payload, code, "statement");
    if !OnlyMembers(ms, ["_type", "subject", "predicateType", "predicate"]) then Fail(code, "statement: unknown member")
    else
      var t :- Str(ms, "_type", code);
      var subject :- ReqArr(ms, "subject", code);
      var _ :- Str(ms, "predicateType", code);
      if !(t in StatementTypes) then Fail(code, "_type: not an in-toto Statement type")
      else if |subject| == 0 then Fail(code, "subject: empty")
      else if |subject| > MaxSubjects then Fail(code, "subject: above 1024 elements")
      else Collect(seq(|subject|, i requires 0 <= i < |subject| => SubjectOf(subject[i])))
  }

  // 5.10.4, 5.10.5
  function CheckSubjects(subjects: seq<Subject>, selector: Selector, digest: bytes): (r: Chk<()>)
    requires |subjects| > 0
    ensures selector.Any? ==> (r.Ok? <==> exists i :: 0 <= i < |subjects| && SubjectHasDigest(subjects[i], digest))
    ensures selector.First? ==> (r.Ok? <==> SubjectHasDigest(subjects[0], digest))
    ensures selector.Named? && |NamedSubjects(subjects, selector.name)| != 1 ==> r.Err?
    ensures r.Err? ==> r.fault.code == DigestMismatch
  {
    var selected :- (match selector {
                       case Any => Ok(subjects)
                       case First => Ok([subjects[0]])
                       case Named(name) =>
                         var named := NamedSubjects(subjects, name);
                         if |named| != 1 then Fail(DigestMismatch, "subject: not exactly one named " + name) else Ok(named)
                     });
    if exists i :: 0 <= i < |selected| && SubjectHasDigest(selected[i], digest) then Ok(())
    else Fail(DigestMismatch, "no selected subject carries the artifact's sha256")
  }

  function NamedSubjects(subjects: seq<Subject>, name: string): seq<Subject>
  {
    if |subjects| == 0 then [] else (if subjects[0].name == Some(name) then [subjects[0]] else []) + NamedSubjects(subjects[1..], name)
  }

  predicate SubjectHasDigest(s: Subject, digest: bytes)
  {
    match Member(s.digest, "sha256") { case Some(JString(h)) => Lower(h) == EncodeHex(digest) case _ => false }
  }

  // ---------------------------------------------------------------------------
  // SPEC 5.8: the identity policy.

  datatype Leaf = Leaf(cert: Cert, san: San, fulcio: seq<(string, string)>)

  function LeafIssuer(l: Leaf): Option<string> { OidcIssuer(l.fulcio) }

  predicate SanMatches(spec: SanSpec, san: string)
  {
    match spec case Exact(v) => san == v case Pat(p) => Pattern.Matches(p, san)
  }

  predicate IdentityMatches(id: Identity, l: Leaf)
  {
    && l.san.sanType == id.sanType
    && SanMatches(id.san, l.san.value)
    && LeafIssuer(l).Some? && LeafIssuer(l).value == id.issuer
    && forall i :: 0 <= i < |id.extensions| ==> Lookup(l.fulcio, id.extensions[i].0) == Some(id.extensions[i].1)
  }

  function CheckIdentity(id: Identity, l: Leaf): Chk<()>
    ensures CheckIdentity(id, l).Ok? <==> IdentityMatches(id, l)
  {
    var code := IdentityMismatch;
    if l.san.sanType != id.sanType then Fail(code, "SAN type differs from the policy's")
    else if !SanMatches(id.san, l.san.value) then Fail(code, "SAN does not match the policy")
    else if LeafIssuer(l).None? then Fail(code, "no OIDC issuer extension")
    else if LeafIssuer(l).value != id.issuer then Fail(code, "OIDC issuer differs from the policy's")
    else if !(forall i :: 0 <= i < |id.extensions| ==> Lookup(l.fulcio, id.extensions[i].0) == Some(id.extensions[i].1)) then Fail(code, "a policy extension is absent or differs")
    else Ok(())
  }

  // 5.2.1 to 5.2.6: the leaf.
  opaque function ParseLeaf(raw: bytes): (r: Chk<Leaf>)
    ensures r.Ok? ==> var l := r.value; ParseCert(raw, CertificateInvalid) == Ok(l.cert) && SigningKey(l.cert.spki.kind) && l.cert.sigAlg != OtherSig
                                        && BasicConstraintsOf(l.cert).Ok? && (BasicConstraintsOf(l.cert).value.None? || !BasicConstraintsOf(l.cert).value.value.0)
                                        && KeyUsageOf(l.cert).Ok? && (KeyUsageOf(l.cert).value.Some? ==> KeyUsageOf(l.cert).value.value.0)
                                        && ExtKeyUsageOf(l.cert).Ok? && ExtKeyUsageOf(l.cert).value.Some? && OidCodeSigning in ExtKeyUsageOf(l.cert).value.value
                                        && CriticalKnown(l.cert) && SanOf(l.cert) == Ok(l.san) && FulcioExts(l.cert) == Ok(l.fulcio)
    ensures ParseCert(raw, CertificateInvalid).Err? ==> r.Err? && r.fault.code == CertificateInvalid
    ensures ParseCert(raw, CertificateInvalid).Ok? && !SigningKey(ParseCert(raw, CertificateInvalid).value.spki.kind) ==> r.Err? && r.fault.code == UnsupportedAlgorithm
  {
    var cert :- ParseCert(raw, CertificateInvalid);
    if !SigningKey(cert.spki.kind) then Fail(UnsupportedAlgorithm, "leaf: key not ECDSA P-256 or Ed25519")
    else if cert.sigAlg == OtherSig then Fail(UnsupportedAlgorithm, "leaf: signature algorithm not of 3.7.3")
    else
      var bc :- BasicConstraintsOf(cert);
      if bc.Some? && bc.value.0 then Fail(CertificateInvalid, "leaf: is a CA")
      else
        var ku :- KeyUsageOf(cert);
        if ku.Some? && !ku.value.0 then Fail(CertificateInvalid, "leaf: keyUsage without digitalSignature")
        else
          var eku :- ExtKeyUsageOf(cert);
          if eku.None? || !(OidCodeSigning in eku.value) then Fail(CertificateInvalid, "leaf: extKeyUsage without codeSigning")
          else if !CriticalKnown(cert) then Fail(CertificateInvalid, "leaf: unknown critical extension")
          else
            var san :- SanOf(cert);
            var fulcio :- FulcioExts(cert);
            Ok(Leaf(cert, san, fulcio))
  }

  // ---------------------------------------------------------------------------
  // The verification machine (section 5). Every step is a method over Crypto
  // whose postcondition names, as a ghost predicate over the parsed inputs,
  // what its success established; Verify composes them in the 5.0.1 order.

  datatype SignerOut = IdentityOut(san: San, issuer: Option<string>, fulcio: seq<(string, string)>) | KeyOut(hint: string)
  datatype Verified = Verified(signer: SignerOut, observerTimes: seq<Instant>, logs: nat, ctlogs: nat, statement: Option<bytes>)

  // 4.4.3: instances collapse by operator under v0.2, by log id otherwise.
  datatype LogKey = ByOperator(op: string) | ById(id: bytes)
  function LogKeyOf(l: LogInstance): LogKey { if l.operator.Some? then ByOperator(l.operator.value) else ById(l.logId) }

  function LogOf(ls: seq<LogInstance>, id: bytes): Option<LogInstance>
  {
    if |ls| == 0 then None else if ls[0].logId == id then Some(ls[0]) else LogOf(ls[1..], id)
  }

  ghost function H(c: Crypto): bytes -> bytes { (x: bytes) => c.Sha256Of(x) }

  // --- 5.3.7: the log's signature lines --------------------------------------

  opaque ghost predicate LineOk(c: Crypto, log: LogInstance, text: bytes, l: SigLine)
    requires Supported(log)
    reads c
  {
    var k := log.spki.value;
    (k.kind == P256 && c.EcdsaOk(k.der, c.Sha256Of(text), l.sig)) || (k.kind == Ed25519 && c.Ed25519Ok(k.der, text, l.sig))
  }

  opaque ghost predicate CheckpointSigned(c: Crypto, log: LogInstance, cp: Checkpoint)
    reads c
  {
    Supported(log) && log.ckid.Some? && forall i :: 0 <= i < |cp.lines| && IsLogLine(cp.lines[i], log.host, log.ckid.value) ==> LineOk(c, log, cp.text, cp.lines[i])
  }

  method VerifyCheckpoint(c: Crypto, log: LogInstance, cp: Checkpoint, proof: Proof) returns (r: Chk<()>)
    requires Supported(log) && log.ckid.Some?
    ensures r.Ok? ==> CheckCheckpointPure(cp, log, proof).Ok? && CheckpointSigned(c, log, cp)
  {
    reveal CheckpointSigned(), LineOk();
    var pure := CheckCheckpointPure(cp, log, proof);
    if pure.Err? { return Err(pure.fault); }
    var k := log.spki.value;
    var digest := c.Sha256(cp.text);
    for i := 0 to |cp.lines|
      invariant forall j :: 0 <= j < i && IsLogLine(cp.lines[j], log.host, log.ckid.value) ==> LineOk(c, log, cp.text, cp.lines[j])
    {
      var l := cp.lines[i];
      if IsLogLine(l, log.host, log.ckid.value) {
        var ok: bool;
        if k.kind == P256 { ok := c.VerifyEcdsa(k.der, digest, l.sig); }
        else if k.kind == Ed25519 { ok := c.VerifyEd25519(k.der, cp.text, l.sig); }
        else { ok := false; }
        if !ok { return Fail(CheckpointInvalid, "a signature line of the log does not verify"); }
      }
    }
    return Ok(());
  }

  // --- 5.3.8: the inclusion proof, one hash per step of Kit.Merkle's walk ----

  opaque ghost predicate InclusionOk(c: Crypto, e: Entry)
    reads c
  {
    e.proof.logIndex >= 0 && e.proof.treeSize >= 1
    && Merkle.InclusionRoot(e.proof.logIndex, e.proof.treeSize, c.Sha256Of(Merkle.LeafInput(e.body)), e.proof.hashes, H(c)) == Some(e.proof.rootHash)
  }

  method InclusionRoot(c: Crypto, index: nat, size: nat, leafHash: bytes, proof: seq<bytes>) returns (r: Option<bytes>)
    ensures r == Merkle.InclusionRoot(index, size, leafHash, proof, H(c))
  {
    if index >= size { return None; }
    var w := Merkle.Start(index, size);
    var node := leafHash;
    var i := 0;
    while !Merkle.Done(w)
      invariant i <= |proof|
      invariant Merkle.RootFrom(Merkle.Start(index, size), leafHash, proof, H(c)) == Merkle.RootFrom(w, node, proof[i..], H(c))
      decreases w.sn
    {
      if i == |proof| { return None; }
      var input := Merkle.StepInput(w, proof[i], node);
      node := c.Sha256(input);
      assert proof[i..][1..] == proof[i + 1..];
      w, i := Merkle.Next(w), i + 1;
    }
    if i != |proof| { assert proof[i..] != []; return None; }
    return Some(node);
  }

  // --- 5.3.10: the signed entry timestamp -------------------------------------

  opaque ghost predicate SetOk(c: Crypto, log: LogInstance, e: Entry)
    reads c
  {
    Supported(log) && log.spki.value.kind == P256 && e.promise.Some? && e.integratedTime >= 1 && e.logIndex >= 0
    && c.EcdsaOk(log.spki.value.der, c.Sha256Of(SetBytes(e)), e.promise.value) && InWindow(log.window, Secs(e.integratedTime))
  }

  method VerifySet(c: Crypto, log: LogInstance, e: Entry) returns (r: Chk<()>)
    requires Supported(log) && e.promise.Some? && e.logIndex >= 0 && e.integratedTime >= 0
    ensures r.Ok? ==> SetOk(c, log, e)
  {
    reveal SetOk();
    if log.spki.value.kind != P256 { return Fail(SetInvalid, "the log's key is not ECDSA P-256"); }
    var d := c.Sha256(SetBytes(e));
    var ok := c.VerifyEcdsa(log.spki.value.der, d, e.promise.value);
    if !ok { return Fail(SetInvalid, "signedEntryTimestamp does not verify"); }
    if e.integratedTime < 1 { return Fail(SetInvalid, "integratedTime below 1"); }
    if !InWindow(log.window, Secs(e.integratedTime)) { return Fail(SetInvalid, "integratedTime outside the log key's window"); }
    return Ok(());
  }

  // --- 5.3.3 to 5.3.11: one entry --------------------------------------------

  datatype EntryOut = Skipped | Counted(key: LogKey, time: Option<Instant>)

  opaque ghost predicate EntryCounted(c: Crypto, root: Root, e: Entry, dm: bytes, isDsse: bool, payloadHash: bytes, sig: bytes, signer: Signer)
    reads c
  {
    var log := LogOf(root.tlogs, e.logId);
    log.Some? && Supported(log.value) && log.value.ckid.Some?
    && CheckEntryBody(e, dm, isDsse, payloadHash, sig, signer).Ok?
    && ParseCheckpoint(e.proof.envelope).Ok? && CheckCheckpointPure(ParseCheckpoint(e.proof.envelope).value, log.value, e.proof).Ok?
    && CheckpointSigned(c, log.value, ParseCheckpoint(e.proof.envelope).value)
    && InclusionOk(c, e)
    && (IsV2(e) ==> e.logIndex == e.proof.logIndex && e.promise.None?)
    && (e.promise.Some? ==> SetOk(c, log.value, e))
  }

  opaque ghost predicate EntrySkipped(root: Root, e: Entry)
  {
    var log := LogOf(root.tlogs, e.logId);
    log.Some? && !Supported(log.value)
  }

  function EntryTime(e: Entry): Option<Instant> { if e.promise.Some? then Some(Secs(e.integratedTime)) else None }

  method VerifyEntry(c: Crypto, root: Root, e: Entry, dm: bytes, isDsse: bool, payloadHash: bytes, sig: bytes, signer: Signer) returns (r: Chk<EntryOut>)
    requires e.logIndex >= 0 && e.integratedTime >= 0 && e.proof.logIndex >= 0 && e.proof.treeSize >= 1
    requires forall l <- root.tlogs :: Supported(l) ==> l.ckid.Some?
    ensures r.Ok? && r.value.Skipped? ==> EntrySkipped(root, e)
    ensures r.Ok? && r.value.Counted? ==> EntryCounted(c, root, e, dm, isDsse, payloadHash, sig, signer)
                                          && LogOf(root.tlogs, e.logId).Some? && r.value.key == LogKeyOf(LogOf(root.tlogs, e.logId).value) && r.value.time == EntryTime(e)
  {
    var log := LogOf(root.tlogs, e.logId);
    if log.None? { return Fail(LogNotTrusted, "logId names no tlog of the root"); }
    if !Supported(log.value) { assert EntrySkipped(root, e) by { reveal EntrySkipped(); } return Ok(Skipped); }
    LogOfIn(root.tlogs, e.logId);
    var l := log.value;
    var body := CheckEntryBody(e, dm, isDsse, payloadHash, sig, signer);
    if body.Err? { return Err(body.fault); }
    var cp := ParseCheckpoint(e.proof.envelope);
    if cp.Err? { return Err(cp.fault); }
    var cpOk := VerifyCheckpoint(c, l, cp.value, e.proof);
    if cpOk.Err? { return Err(cpOk.fault); }
    var leafHash := c.Sha256(Merkle.LeafInput(e.body));
    var computed := InclusionRoot(c, e.proof.logIndex, e.proof.treeSize, leafHash, e.proof.hashes);
    if computed != Some(e.proof.rootHash) { return Fail(InclusionProofInvalid, "the proof does not reach the checkpoint's root hash"); }
    if IsV2(e) {
      if e.logIndex != e.proof.logIndex { return Fail(TlogEntryInvalid, "v2 entry: logIndex differs from inclusionProof.logIndex"); }
      if e.promise.Some? { return Fail(TlogEntryInvalid, "v2 entry: carries an inclusionPromise"); }
    }
    if e.promise.Some? {
      var setOk := VerifySet(c, l, e);
      if setOk.Err? { return Err(setOk.fault); }
    }
    assert InclusionOk(c, e) by { reveal InclusionOk(); }
    assert EntryCounted(c, root, e, dm, isDsse, payloadHash, sig, signer) by { reveal EntryCounted(); }
    return Ok(Counted(LogKeyOf(l), EntryTime(e)));
  }

  lemma LogOfIn(ls: seq<LogInstance>, id: bytes)
    requires LogOf(ls, id).Some?
    ensures LogOf(ls, id).value in ls
  {
    if |ls| > 0 && ls[0].logId != id { LogOfIn(ls[1..], id); }
  }

  predicate DistinctEntries(es: seq<Entry>) { forall i, j :: 0 <= i < j < |es| ==> (es[i].logId, es[i].logIndex) != (es[j].logId, es[j].logIndex) }

  predicate EntriesWellFormed(es: seq<Entry>) { forall e <- es :: e.logIndex >= 0 && e.integratedTime >= 0 && e.proof.logIndex >= 0 && e.proof.treeSize >= 1 }

  // 5.3.1, 5.3.2, 5.3.12: every entry counted or skipped; the distinct keys of the counted ones.
  method VerifyEntries(c: Crypto, root: Root, es: seq<Entry>, dm: bytes, isDsse: bool, payloadHash: bytes, sig: bytes, signer: Signer, threshold: nat)
    returns (r: Chk<(nat, seq<Instant>)>)
    requires EntriesWellFormed(es)
    requires forall l <- root.tlogs :: Supported(l) ==> l.ckid.Some?
    ensures r.Ok? ==> DistinctEntries(es) && r.value.0 >= threshold
    ensures r.Ok? ==> forall k :: 0 <= k < |es| ==> EntryCounted(c, root, es[k], dm, isDsse, payloadHash, sig, signer) || EntrySkipped(root, es[k])
    ensures r.Ok? ==> exists S: set<LogKey> :: |S| == r.value.0 && forall key <- S :: exists k :: 0 <= k < |es| && EntryCounted(c, root, es[k], dm, isDsse, payloadHash, sig, signer) && LogOf(root.tlogs, es[k].logId).Some? && LogKeyOf(LogOf(root.tlogs, es[k].logId).value) == key
    ensures r.Ok? ==> forall t <- r.value.1 :: exists k :: 0 <= k < |es| && EntryCounted(c, root, es[k], dm, isDsse, payloadHash, sig, signer) && EntryTime(es[k]) == Some(t)
  {
    if !DistinctEntries(es) { return Fail(TlogEntryInvalid, "two entries with the same logId and logIndex"); }
    var keys: set<LogKey> := {};
    var times: seq<Instant> := [];
    for i := 0 to |es|
      invariant forall k :: 0 <= k < i ==> EntryCounted(c, root, es[k], dm, isDsse, payloadHash, sig, signer) || EntrySkipped(root, es[k])
      invariant forall key <- keys :: exists k :: 0 <= k < i && EntryCounted(c, root, es[k], dm, isDsse, payloadHash, sig, signer) && LogOf(root.tlogs, es[k].logId).Some? && LogKeyOf(LogOf(root.tlogs, es[k].logId).value) == key
      invariant forall t <- times :: exists k :: 0 <= k < i && EntryCounted(c, root, es[k], dm, isDsse, payloadHash, sig, signer) && EntryTime(es[k]) == Some(t)
    {
      var out := VerifyEntry(c, root, es[i], dm, isDsse, payloadHash, sig, signer);
      if out.Err? { return Err(out.fault); }
      if out.value.Counted? {
        keys := keys + {out.value.key};
        if out.value.time.Some? { times := times + [out.value.time.value]; }
      }
    }
    if |keys| < threshold { return Fail(TlogInsufficient, "fewer distinct logs than tlogThreshold"); }
    return Ok((|keys|, times));
  }

  // --- 5.4: timestamps ---------------------------------------------------------

  // The signature of the SignerInfo under the TSA's signing certificate (5.4.7), with its hash equal to digestAlg.
  opaque ghost predicate TokenSigned(c: Crypto, t: Token, signing: Cert)
    reads c
  {
    HashAlgOfSig(t.sigAlg) == Some(t.digestAlg) && c.EcdsaOk(signing.spki.der, HashOf(c, t.digestAlg, t.signedAttrs), t.signature)
  }

  // 5.4.2 to 5.4.9 for one supported TSA.
  opaque ghost predicate TimestampOk(c: Crypto, tsa: Authority, raw: bytes, sig: bytes)
    reads c
  {
    tsa.supported && |tsa.chain| > 0 && ParseToken(raw).Ok?
    && var t := ParseToken(raw).value;
    && t.imprint == HashOf(c, t.imprintAlg, sig)
    && t.messageDigest == HashOf(c, t.digestAlg, t.tstInfo)
    && SidMatches(t.sid, tsa.chain[0])
    && TokenSigned(c, t, tsa.chain[0])
    && CheckTsaUsage(tsa.chain).Ok?
    && InWindow(tsa.window, t.genTime) && InChain(tsa.chain, t.genTime)
  }

  opaque ghost predicate TimestampIgnored(root: Root, raw: bytes)
  {
    ParseToken(raw).Ok? && var t := ParseToken(raw).value;
                        (exists i :: 0 <= i < |root.tsas| && !root.tsas[i].supported && |root.tsas[i].chain| > 0 && SidMatches(t.sid, root.tsas[i].chain[0]))
                        && !(exists i :: 0 <= i < |root.tsas| && root.tsas[i].supported && |root.tsas[i].chain| > 0 && SidMatches(t.sid, root.tsas[i].chain[0]))
  }

  // The first TSA from i on whose signing certificate the sid identifies, supported ones only when asked.
  function FirstSidMatch(tsas: seq<Authority>, sid: Sid, i: nat, supportedOnly: bool): (r: Option<nat>)
    requires i <= |tsas| && forall a <- tsas :: |a.chain| > 0
    ensures r.Some? ==> i <= r.value < |tsas| && SidMatches(sid, tsas[r.value].chain[0]) && (supportedOnly ==> tsas[r.value].supported)
    ensures r.None? ==> forall j :: i <= j < |tsas| && (!supportedOnly || tsas[j].supported) ==> !SidMatches(sid, tsas[j].chain[0])
    decreases |tsas| - i
  {
    if i == |tsas| then None
    else if SidMatches(sid, tsas[i].chain[0]) && (!supportedOnly || tsas[i].supported) then Some(i)
    else FirstSidMatch(tsas, sid, i + 1, supportedOnly)
  }

  method VerifyTimestamp(c: Crypto, root: Root, raw: bytes, sig: bytes) returns (r: Chk<Option<Instant>>)
    requires forall a <- root.tsas :: |a.chain| > 0
    ensures r.Ok? && r.value.Some? ==> ParseToken(raw).Ok? && exists i :: 0 <= i < |root.tsas| && TimestampOk(c, root.tsas[i], raw, sig) && r.value.value == ParseToken(raw).value.genTime
    ensures r.Ok? && r.value.None? ==> TimestampIgnored(root, raw)
    ensures r.Err? ==> r.fault.code == TimestampInvalid
  {
    var parsed := ParseToken(raw);
    if parsed.Err? { return Err(parsed.fault); }
    var t := parsed.value;
    var imprint := Hash(c, t.imprintAlg, sig);
    if t.imprint != imprint { return Fail(TimestampInvalid, "messageImprint is not the hash of the signature"); }
    var md := Hash(c, t.digestAlg, t.tstInfo);
    if t.messageDigest != md { return Fail(TimestampInvalid, "messageDigest attribute is not the hash of the TSTInfo"); }
    // 5.4.6: the first supported TSA the sid identifies decides (the signing certificate is bound by sid,
    // so another TSA with the same certificate would reach the same verdict).
    var m := FirstSidMatch(root.tsas, t.sid, 0, true);
    if m.None? {
      var any := FirstSidMatch(root.tsas, t.sid, 0, false);
      if any.Some? { assert TimestampIgnored(root, raw) by { reveal TimestampIgnored(); } return Ok(None); }
      return Fail(TimestampInvalid, "sid identifies no TSA of the root");
    }
    var tsa := root.tsas[m.value];
    if HashAlgOfSig(t.sigAlg) != Some(t.digestAlg) { return Fail(TimestampInvalid, "signatureAlgorithm's hash differs from digestAlgorithm"); }
    var attrsDigest := Hash(c, t.digestAlg, t.signedAttrs);
    var ok := c.VerifyEcdsa(tsa.chain[0].spki.der, attrsDigest, t.signature);
    if !ok { return Fail(TimestampInvalid, "SignerInfo signature does not verify under the TSA's certificate"); }
    var usage := CheckTsaUsage(tsa.chain);
    if usage.Err? { return Err(usage.fault); }
    if !InWindow(tsa.window, t.genTime) { return Fail(TimestampInvalid, "genTime outside the TSA's validFor window"); }
    if !InChain(tsa.chain, t.genTime) { return Fail(TimestampInvalid, "genTime outside the TSA chain's validity"); }
    assert TimestampOk(c, tsa, raw, sig) by { reveal TimestampOk(), TokenSigned(); }
    return Ok(Some(t.genTime));
  }

  method VerifyTimestamps(c: Crypto, root: Root, stamps: seq<bytes>, sig: bytes) returns (r: Chk<seq<Instant>>)
    requires forall a <- root.tsas :: |a.chain| > 0
    ensures r.Ok? ==> forall t <- r.value :: exists j, i :: 0 <= j < |stamps| && 0 <= i < |root.tsas| && ParseToken(stamps[j]).Ok? && TimestampOk(c, root.tsas[i], stamps[j], sig) && ParseToken(stamps[j]).value.genTime == t
    ensures r.Ok? ==> forall j :: 0 <= j < |stamps| ==> TimestampIgnored(root, stamps[j]) || exists i :: 0 <= i < |root.tsas| && TimestampOk(c, root.tsas[i], stamps[j], sig)
  {
    var times: seq<Instant> := [];
    for j := 0 to |stamps|
      invariant forall t <- times :: exists jj, i :: 0 <= jj < j && 0 <= i < |root.tsas| && ParseToken(stamps[jj]).Ok? && TimestampOk(c, root.tsas[i], stamps[jj], sig) && ParseToken(stamps[jj]).value.genTime == t
      invariant forall jj :: 0 <= jj < j ==> TimestampIgnored(root, stamps[jj]) || exists i :: 0 <= i < |root.tsas| && TimestampOk(c, root.tsas[i], stamps[jj], sig)
    {
      var one := VerifyTimestamp(c, root, stamps[j], sig);
      if one.Err? { return Err(one.fault); }
      if one.value.Some? { times := times + [one.value.value]; }
    }
    return Ok(times);
  }

  // --- 5.6: the chain at the observer times -----------------------------------

  opaque ghost predicate Candidate(c: Crypto, leaf: Cert, ca: Authority)
    reads c
  {
    ca.supported && |ca.chain| > 0 && leaf.issuer == ca.chain[0].subject && LinkOk(c, leaf, ca.chain[0])
  }

  predicate TimesInChain(leaf: Cert, ca: Authority, times: seq<Instant>)
  {
    forall t <- times :: InChain([leaf] + ca.chain, t) && InWindow(ca.window, t)
  }

  // 5.6.3, 5.6.5, 5.6.6: the first candidate whose windows hold every observer time.
  method ChooseChain(c: Crypto, root: Root, leaf: Cert, times: seq<Instant>) returns (r: Chk<nat>)
    requires forall a <- root.cas :: |a.chain| > 0
    ensures r.Ok? ==> r.value < |root.cas| && Candidate(c, leaf, root.cas[r.value]) && TimesInChain(leaf, root.cas[r.value], times)
  {
    var any := false;
    for i := 0 to |root.cas|
      invariant any ==> exists j :: 0 <= j < i && Candidate(c, leaf, root.cas[j])
    {
      var ca := root.cas[i];
      if ca.supported && leaf.issuer == ca.chain[0].subject {
        var ok := VerifyLink(c, leaf, ca.chain[0]);
        if ok {
          assert Candidate(c, leaf, ca) by { reveal Candidate(); }
          any := true;
          if TimesInChain(leaf, ca, times) { return Ok(i); }
        }
      }
    }
    if any { return Fail(CertificateExpired, "no candidate CA's windows hold every observer time"); }
    return Fail(CertificateInvalid, "no CA of the root issued the leaf");
  }

  // --- 5.7: SCTs ---------------------------------------------------------------

  opaque ghost predicate SctOk(c: Crypto, log: LogInstance, sct: Sct, issuerSpki: bytes, tbs: bytes)
    reads c
  {
    Supported(log) && log.spki.value.kind == P256
    && c.EcdsaOk(log.spki.value.der, c.Sha256Of(SctInput(sct, c.Sha256Of(issuerSpki), tbs)), sct.signature)
    && InWindow(log.window, SctInstant(sct))
  }

  opaque ghost predicate SctCounted(c: Crypto, root: Root, sct: Sct, issuerSpki: bytes, tbs: bytes)
    reads c
  {
    var log := LogOf(root.ctlogs, sct.logId);
    log.Some? && SctOk(c, log.value, sct, issuerSpki, tbs)
  }

  opaque ghost predicate SctIgnored(root: Root, sct: Sct)
  {
    var log := LogOf(root.ctlogs, sct.logId);
    log.None? || !Supported(log.value)
  }

  // 5.7.2 to 5.7.8
  method VerifyScts(c: Crypto, root: Root, leaf: Cert, issuerSpki: bytes, threshold: nat) returns (r: Chk<nat>)
    ensures r.Ok? ==> r.value >= threshold
    ensures r.Ok? ==> SctListOf(leaf).Ok? && SctListOf(leaf).value.Some? && var scts := SctListOf(leaf).value.value; DistinctSctLogs(scts)
                                                                                                                     && (forall i :: 0 <= i < |scts| ==> SctCounted(c, root, scts[i], issuerSpki, PrecertTbs(leaf)) || SctIgnored(root, scts[i]))
                                                                                                                     && exists S: set<LogKey> :: |S| == r.value && forall key <- S :: exists i :: 0 <= i < |scts| && SctCounted(c, root, scts[i], issuerSpki, PrecertTbs(leaf)) && LogOf(root.ctlogs, scts[i].logId).Some? && LogKeyOf(LogOf(root.ctlogs, scts[i].logId).value) == key
  {
    var list := SctListOf(leaf);
    if list.Err? { return Err(list.fault); }
    if list.value.None? { return Fail(SctMissing, "the leaf carries no SCT list extension"); }
    var scts := list.value.value;
    if !DistinctSctLogs(scts) { return Fail(SctDuplicateLog, "two SCTs from the same log"); }
    var tbs := PrecertTbs(leaf);
    var issuerKeyHash := c.Sha256(issuerSpki);
    var keys: set<LogKey> := {};
    for i := 0 to |scts|
      invariant forall k :: 0 <= k < i ==> SctCounted(c, root, scts[k], issuerSpki, tbs) || SctIgnored(root, scts[k])
      invariant forall key <- keys :: exists k :: 0 <= k < i && SctCounted(c, root, scts[k], issuerSpki, tbs) && LogOf(root.ctlogs, scts[k].logId).Some? && LogKeyOf(LogOf(root.ctlogs, scts[k].logId).value) == key
    {
      var sct := scts[i];
      var log := LogOf(root.ctlogs, sct.logId);
      if log.Some? && Supported(log.value) {
        var l := log.value;
        if l.spki.value.kind != P256 { return Fail(SctInvalid, "ctlog key is not ECDSA P-256"); }
        var d := c.Sha256(SctInput(sct, issuerKeyHash, tbs));
        var ok := c.VerifyEcdsa(l.spki.value.der, d, sct.signature);
        if !ok { return Fail(SctInvalid, "SCT signature does not verify"); }
        if !InWindow(l.window, SctInstant(sct)) { return Fail(SctInvalid, "SCT timestamp outside the ctlog key's window"); }
        assert SctCounted(c, root, sct, issuerSpki, tbs) by { reveal SctCounted(), SctOk(); }
        keys := keys + {LogKeyOf(l)};
      } else {
        assert SctIgnored(root, sct) by { reveal SctIgnored(); }
      }
    }
    if |keys| < threshold { return Fail(SctMissing, "fewer distinct ctlogs than sctThreshold"); }
    return Ok(|keys|);
  }

  // --- 5.9: the signature -----------------------------------------------------

  opaque ghost predicate SignatureVerified(c: Crypto, spki: Spki, m: Option<bytes>, dm: bytes, sig: bytes)
    reads c
  {
    (spki.kind == P256 && c.EcdsaOk(spki.der, dm, sig)) || (spki.kind == Ed25519 && m.Some? && c.Ed25519Ok(spki.der, m.value, sig))
  }

  method VerifySignature(c: Crypto, spki: Spki, m: Option<bytes>, dm: bytes, sig: bytes) returns (r: Chk<()>)
    ensures r.Ok? ==> SignatureVerified(c, spki, m, dm, sig)
  {
    reveal SignatureVerified();
    if spki.kind == P256 {
      var ok := c.VerifyEcdsa(spki.der, dm, sig);
      return if ok then Ok(()) else Fail(SignatureInvalid, "the signature does not verify under the signing key");
    } else if spki.kind == Ed25519 {
      if m.None? { return Fail(UnsupportedAlgorithm, "Ed25519 cannot verify from a digest"); }
      var ok := c.VerifyEd25519(spki.der, m.value, sig);
      return if ok then Ok(()) else Fail(SignatureInvalid, "the signature does not verify under the signing key");
    }
    return Fail(UnsupportedAlgorithm, "signing key of another algorithm");
  }

  // --- Section 5 whole -------------------------------------------------------

  // 5.1.4: the signed message, when available.
  function MessageOf(b: Bundle, artifact: ArtifactInput): Option<bytes>
  {
    match b.content case MsgSig(_, _) => artifact.data case Dsse(payload, payloadType, _, _) => Some(Pae(payloadType, payload))
  }

  // 5.2, 5.2.8: the signing key the bundle names, for the policy's keys as CheckPolicy resolved them.
  function FindTrusted(keys: seq<Trusted>, hint: string): Option<Trusted>
  {
    if |keys| == 0 then None else if keys[0].hint == hint then Some(keys[0]) else FindTrusted(keys[1..], hint)
  }

  // 5.2.9: the pinned certificate the leaf equals byte for byte, first in list order.
  function FindPinned(keys: seq<Trusted>, raw: bytes): Option<Trusted>
  {
    if |keys| == 0 then None else if keys[0].der == Some(raw) then Some(keys[0]) else FindPinned(keys[1..], raw)
  }

  // The trusted key the bundle is verified under, when the policy is a key set: the hint's (5.2.8) or the pinned certificate's (5.2.9).
  function TrustedOf(policy: Policy, keys: seq<Trusted>, b: Bundle): Option<Trusted>
  {
    if !policy.kind.KeySet? then None else match b.material case KeyMat(hint) => FindTrusted(keys, hint) case CertMat(raw) => FindPinned(keys, raw)
  }

  // What a Success proves (section 7.1.1), over the parsed inputs.
  opaque ghost predicate Proves(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput, keys: seq<Trusted>, digest: bytes, v: Verified)
    reads c
  {
    && ParseBundle(bundle).Ok? && ParseRoot(root).Ok? && CheckPolicyPure(policy, artifact).Ok?
    && var b := ParseBundle(bundle).value;
    && var m := MessageOf(b, artifact);
    && var dm := if m.Some? then c.Sha256Of(m.value) else digest;
    && var sig := SigOf(b);
    // (a) the signature verified under the signing key over the signed message or its digest
    //     (a certificate under a certificate identity is the leaf's key; under a key set, 5.2.9, the pinned certificate's)
    && (match b.material
        case CertMat(raw) => (policy.kind.CertIdentity? && ParseLeaf(raw).Ok? && SignatureVerified(c, ParseLeaf(raw).value.cert.spki, m, dm, sig))
                             || (policy.kind.KeySet? && FindPinned(keys, raw).Some? && SignatureVerified(c, FindPinned(keys, raw).value.spki, m, dm, sig))
        case KeyMat(hint) => policy.kind.KeySet? && FindTrusted(keys, hint).Some? && SignatureVerified(c, FindTrusted(keys, hint).value.spki, m, dm, sig))
    // 5.1.2, 5.1.3: the payload type, and a DSSE keyid names the hint
    && (b.content.Dsse? ==> b.content.payloadType == InTotoPayloadType)
    && (b.material.KeyMat? && b.content.Dsse? && b.content.keyid.Some? && |b.content.keyid.value| > 0 ==> b.content.keyid.value == b.material.hint)
    // (c) the identity matched the policy
    && (b.material.CertMat? && policy.kind.CertIdentity? ==> IdentityMatches(policy.kind.id, ParseLeaf(b.material.raw).value))
    // (b) every observer time lies in the chain's and the CA's windows, or the trusted key's
    && (b.material.CertMat? && policy.kind.CertIdentity? ==> exists i :: 0 <= i < |ParseRoot(root).value.cas| && Candidate(c, ParseLeaf(b.material.raw).value.cert, ParseRoot(root).value.cas[i])
                                                                         && TimesInChain(ParseLeaf(b.material.raw).value.cert, ParseRoot(root).value.cas[i], v.observerTimes))
    && (TrustedOf(policy, keys, b).Some? ==> var k := TrustedOf(policy, keys, b).value;
                                             forall t <- (if policy.requireObserverTime then v.observerTimes else [policy.now.value]) :: k.validFor.None? || InWindow(k.validFor.value, t))
    // (d) the thresholds were met by distinct supported logs
    && v.logs >= policy.tlogThreshold && v.ctlogs >= policy.sctThreshold
    // (e) at least one observer time, each attested by a supported log or TSA, none after now
    && (TrustedOf(policy, keys, b).None? || policy.requireObserverTime ==> |v.observerTimes| >= 1)
    && (policy.now.Some? ==> forall t <- v.observerTimes :: Leq(t, policy.now.value))
    // the artifact is bound: the digest of a message signature, or a subject of the statement
    && (match b.content
        case MsgSig(d, _) => d == digest
        case Dsse(payload, payloadType, _, _) => payloadType == InTotoPayloadType && v.statement == Some(payload) && ParseStatement(payload).Ok? && CheckSubjects(ParseStatement(payload).value, policy.selector, digest).Ok?)
  }

  // Where every observer time came from: a counted entry's promise or a verified timestamp.
  opaque ghost predicate TimesAttested(c: Crypto, root: Root, b: Bundle, dm: bytes, payloadHash: bytes, signer: Signer, times: seq<Instant>)
    reads c
  {
    forall t <- times ::
      (exists k :: 0 <= k < |b.entries| && EntryCounted(c, root, b.entries[k], dm, b.content.Dsse?, payloadHash, SigOf(b), signer) && EntryTime(b.entries[k]) == Some(t))
      || (exists j, i :: 0 <= j < |b.timestamps| && 0 <= i < |root.tsas| && ParseToken(b.timestamps[j]).Ok? && TimestampOk(c, root.tsas[i], b.timestamps[j], SigOf(b)) && ParseToken(b.timestamps[j]).value.genTime == t)
  }

  // Section 4, then 3.4 and 3.5, then 5.1 to 5.10 (5.0.1).
  method Verify(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput) returns (r: Result<Verified, SigFault>)
    ensures r.Success? ==> exists keys, digest :: Proves(c, bundle, root, policy, artifact, keys, digest, r.value)
                                                  && (artifact.data.Some? ==> digest == c.Sha256Of(artifact.data.value)) && (artifact.digest.Some? ==> digest == artifact.digest.value)
  {
    var out := VerifyChk(c, bundle, root, policy, artifact);
    match out {
      case Ok(v) => return Success(v);
      case Err(f) => return Failure(f);
    }
  }

  method {:isolate_assertions} VerifyChk(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput) returns (r: Chk<Verified>)
    ensures r.Ok? ==> exists keys, digest :: Proves(c, bundle, root, policy, artifact, keys, digest, r.value)
                                             && (artifact.data.Some? ==> digest == c.Sha256Of(artifact.data.value)) && (artifact.digest.Some? ==> digest == artifact.digest.value)
    // 5.0.1: section 4 first, then 3.4 and 3.5, then the bundle.
    ensures ParseRoot(root).Err? ==> r.Err? && r.fault == ParseRoot(root).fault
    ensures ParseRoot(root).Ok? && CheckPolicyPure(policy, artifact).Err? ==> r.Err? && (r.fault.code == InvalidTrustedRoot || r.fault.code == InvalidPolicy)
    ensures ParseRoot(root).Ok? && CheckPolicyPure(policy, artifact).Ok? && ParseBundle(bundle).Err? ==> r.Err? && (r.fault.code == InvalidTrustedRoot || r.fault.code == InvalidPolicy || r.fault == ParseBundle(bundle).fault)
  {
    // Section 4
    var rootR := LoadRoot(c, root);
    if rootR.Err? { return Err(rootR.fault); }
    var rt := rootR.value;
    // 3.4, 3.5
    var checkedR := CheckPolicy(c, policy, artifact);
    if checkedR.Err? { return Err(checkedR.fault); }
    var checked := checkedR.value;
    var digest := checked.digest;
    // 5.1.1
    var bR := ParseBundle(bundle);
    if bR.Err? { return Err(bR.fault); }
    var b := bR.value;
    var sig := SigOf(b);
    // 5.1.2
    if b.content.Dsse? && b.content.payloadType != InTotoPayloadType { return Fail(PayloadTypeUnsupported, "payloadType: " + b.content.payloadType); }
    // 5.1.3
    if b.material.KeyMat? && b.content.Dsse? && b.content.keyid.Some? && |b.content.keyid.value| > 0 && b.content.keyid.value != b.material.hint {
      return Fail(InvalidBundle, "dsseEnvelope keyid differs from the hint");
    }
    // 5.1.4
    var m := MessageOf(b, artifact);
    var dm: bytes;
    if m.Some? { dm := c.Sha256(m.value); } else { dm := digest; }
    // 5.1.5
    if b.material.KeyMat? && !policy.kind.KeySet? { return Fail(IdentityMismatch, "public-key hint under a certificate identity"); }
    // 5.2
    var signer: Signer;
    var leafOpt: Option<Leaf> := None;
    var trustedOpt: Option<Trusted> := None;
    match b.material {
      case CertMat(raw) =>
        if policy.kind.KeySet? {
          // 5.1.5, 5.2.9: under a key set the leaf must be a pinned certificate, byte for byte; 5.2.1 to 5.2.7 are not applied
          var k := FindPinned(checked.keys, raw);
          if k.None? { return Fail(KeyNotTrusted, "certificate signer material under a key set: the leaf is no pinned certificate"); }
          trustedOpt := k;
          signer := SignerCert(raw, k.value.spki);
        } else {
          var leafR := ParseLeaf(raw);
          if leafR.Err? { return Err(leafR.fault); }
          leafOpt := Some(leafR.value);
          signer := SignerCert(raw, leafR.value.cert.spki);
        }
      case KeyMat(hint) =>
        var k := FindTrusted(checked.keys, hint);
        if k.None? { return Fail(KeyNotTrusted, "the hint names no trusted key"); }
        trustedOpt := k;
        signer := SignerKey(hint, k.value.spki);
    }
    // 5.3
    var payloadHash: bytes := [];
    if b.content.Dsse? { payloadHash := c.Sha256(b.content.payload); }
    var entriesR := VerifyEntries(c, rt, b.entries, dm, b.content.Dsse?, payloadHash, sig, signer, policy.tlogThreshold);
    if entriesR.Err? { return Err(entriesR.fault); }
    var (logs, entryTimes) := entriesR.value;
    // 5.4
    var tsR := VerifyTimestamps(c, rt, b.timestamps, sig);
    if tsR.Err? { return Err(tsR.fault); }
    // 5.5
    var times := tsR.value + entryTimes;
    if |times| == 0 && !(trustedOpt.Some? && !policy.requireObserverTime) { return Fail(NoObserverTime, "no verified timestamp and no verified signed entry timestamp"); }
    if policy.now.Some? && exists t <- times :: !Leq(t, policy.now.value) { return Fail(TimeInFuture, "an observer time is after now"); }
    // 5.6
    var ctlogs := 0;
    if trustedOpt.Some? {
      var k := trustedOpt.value;
      var checkAt := if policy.requireObserverTime then times else [policy.now.value];
      if k.validFor.Some? && exists t <- checkAt :: !InWindow(k.validFor.value, t) { return Fail(KeyExpired, "an instant lies outside the trusted key's validFor"); }
      // 5.7.1
      if policy.sctThreshold > 0 { return Fail(SctMissing, "key signer material with sctThreshold above 0"); }
    } else {
      var leaf := leafOpt.value;
      var chosen := ChooseChain(c, rt, leaf.cert, times);
      if chosen.Err? { return Err(chosen.fault); }
      var ca := rt.cas[chosen.value];
      // 5.7
      if policy.sctThreshold > 0 {
        var sctR := VerifyScts(c, rt, leaf.cert, ca.chain[0].spki.der, policy.sctThreshold);
        if sctR.Err? { return Err(sctR.fault); }
        ctlogs := sctR.value;
      }
      // 5.8
      var idR := CheckIdentity(policy.kind.id, leaf);
      if idR.Err? { return Err(idR.fault); }
    }
    // 5.9
    var sigR := VerifySignature(c, SignerSpki(signer), m, dm, sig);
    if sigR.Err? { return Err(sigR.fault); }
    // 5.10
    var statement: Option<bytes> := None;
    match b.content {
      case MsgSig(d, _) =>
        if d != digest { return Fail(DigestMismatch, "messageDigest.digest differs from the artifact digest"); }
      case Dsse(payload, _, _, _) =>
        var stR := ParseStatement(payload);
        if stR.Err? { return Err(stR.fault); }
        var subR := CheckSubjects(stR.value, policy.selector, digest);
        if subR.Err? { return Err(subR.fault); }
        statement := Some(payload);
    }
    var signerOut := if trustedOpt.Some? then KeyOut(trustedOpt.value.hint) else IdentityOut(leafOpt.value.san, LeafIssuer(leafOpt.value), leafOpt.value.fulcio);
    var v := Verified(signerOut, times, logs, ctlogs, statement);
    ghost var keys := checked.keys;
    assert b == ParseBundle(bundle).value && rt.cas == ParseRoot(root).value.cas;
    assert trustedOpt == TrustedOf(policy, keys, b);
    assert (match b.material
            case CertMat(raw) => (policy.kind.CertIdentity? && ParseLeaf(raw).Ok? && SignatureVerified(c, ParseLeaf(raw).value.cert.spki, m, dm, sig))
                                 || (policy.kind.KeySet? && FindPinned(keys, raw).Some? && SignatureVerified(c, FindPinned(keys, raw).value.spki, m, dm, sig))
            case KeyMat(hint) => policy.kind.KeySet? && FindTrusted(keys, hint).Some? && SignatureVerified(c, FindTrusted(keys, hint).value.spki, m, dm, sig));
    assert b.material.CertMat? && policy.kind.CertIdentity? ==> IdentityMatches(policy.kind.id, ParseLeaf(b.material.raw).value);
    assert b.material.CertMat? && policy.kind.CertIdentity? ==> exists i :: 0 <= i < |rt.cas| && Candidate(c, leafOpt.value.cert, rt.cas[i]) && TimesInChain(leafOpt.value.cert, rt.cas[i], times);
    assert TrustedOf(policy, keys, b).Some? ==> (var k := TrustedOf(policy, keys, b).value;
                                                 forall t <- (if policy.requireObserverTime then times else [policy.now.value]) :: k.validFor.None? || InWindow(k.validFor.value, t));
    assert (match b.content
            case MsgSig(d, _) => d == digest
            case Dsse(payload, payloadType, _, _) => payloadType == InTotoPayloadType && statement == Some(payload) && ParseStatement(payload).Ok? && CheckSubjects(ParseStatement(payload).value, policy.selector, digest).Ok?);
    assert Proves(c, bundle, root, policy, artifact, keys, digest, v) by { reveal Proves(); }
    return Ok(v);
  }

}

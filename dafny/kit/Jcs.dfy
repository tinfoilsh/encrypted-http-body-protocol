// Kit.Jcs: the JSON Canonicalization Scheme (RFC 8785) over Kit.Json.Value.
// Serialize writes members sorted by name as UTF-16 code units (Less), no
// whitespace, strings escaped minimally (section 3.2.2.2: the short forms
// for the control characters that have one, \u00xx lowercase for the rest,
// only '"' and '\\' besides), and numbers only as the integers the protocols
// produce: digits without a leading zero, below 2^53 (IsCanonicalInt); any
// other number makes it None. Bytes to hash come from Utf8Strict.Encode.
// Nothing recurses per character or per member: Concat and Sort run as
// array loops over their recursive specifications; Serialize recurses per
// nesting level only.
// Proved: Sort yields a sorted permutation (SortSorted).
// TODO: the parser inversion ParseJson(Serialize(v)) == Some(Canon(v))
// (idempotence) is tested in kit_tests.dfy on the RFC 8785 examples and a
// nested document but not yet proved: the string, number and array cases
// close, the object case times out on the postcondition that
// Kit.Json.MembersFrom reads the sorted members back (a 700-obligation proof
// in a scratch file, not committed).
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"
include "Json.dfy"
include "Hex.dfy"

module Kit.Jcs {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Json
  import Hex

  // --- Order: UTF-16 code units (RFC 8785 section 3.2.3) ---------------------

  /** The first UTF-16 code unit of c: itself below U+10000, else its high surrogate. */
  function Unit0(c: char): int { if c as int < 0x10000 then c as int else 0xD800 + (c as int - 0x10000) / 0x400 }

  /** Holds when a sorts before b by UTF-16 code units (RFC 8785 section 3.2.3). */
  predicate CharLess(a: char, b: char) { Unit0(a) < Unit0(b) || (Unit0(a) == Unit0(b) && a < b) }

  /** Compares a and b from index i on, as Less does. */
  predicate LessFrom(a: string, b: string, i: nat)
    requires i <= |a| && i <= |b|
    decreases |a| - i
  {
    if i == |a| then i < |b| else if i == |b| then false else if a[i] == b[i] then LessFrom(a, b, i + 1) else CharLess(a[i], b[i])
  }

  /** Holds when a sorts before b as a JCS member name: code unit by code unit, a proper prefix first. */
  predicate Less(a: string, b: string) { LessFrom(a, b, 0) }

  // --- Sorting by name: insertion from the right, stable ----------------------

  /** Inserts m into the sorted s from the right, after any equal name (stable). */
  function Insert<T>(m: (string, T), s: seq<(string, T)>): seq<(string, T)>
    decreases |s|
  {
    if |s| == 0 || !Less(m.0, s[|s| - 1].0) then s + [m] else Insert(m, s[..|s| - 1]) + [s[|s| - 1]]
  }

  /** Sorts members by name under Less, stably; compiled as an insertion-sort loop over an array, proved equal
      to the recursive form. */
  function Sort<T>(ms: seq<(string, T)>): seq<(string, T)>
    decreases |ms|
  {
    if |ms| == 0 then [] else Insert(ms[|ms| - 1], Sort(ms[..|ms| - 1]))
  }
  by method {
    if |ms| == 0 { return []; }
    var a := new (string, T)[|ms|](i requires 0 <= i < |ms| => ms[i]);
    var k := 0;
    while k < |ms|
      invariant 0 <= k <= |ms| && a.Length == |ms| && a[..k] == Sort(ms[..k]) && a[k..] == ms[k..]
    {
      var x := a[k];
      ghost var sorted := a[..k];
      var j := k;
      while j > 0 && Less(x.0, a[j - 1].0)
        invariant 0 <= j <= k && a[..j] == sorted[..j] && a[k + 1..] == ms[k + 1..]
        invariant Insert(x, sorted) == Insert(x, a[..j]) + a[j + 1..k + 1]
      {
        ghost var before := a[..];
        a[j] := a[j - 1];
        assert a[..j - 1] == before[..j - 1] && a[j..k + 1] == [before[j - 1]] + before[j + 1..k + 1];
        assert Insert(x, before[..j]) == Insert(x, before[..j - 1]) + [before[j - 1]] by { assert before[..j][..j - 1] == before[..j - 1]; }
        j := j - 1;
      }
      ghost var before := a[..];
      a[j] := x;
      assert a[..k + 1] == before[..j] + [x] + before[j + 1..k + 1];
      assert ms[..k + 1][..k] == ms[..k];
      k := k + 1;
    }
    assert ms[..|ms|] == ms;
    return a[..];
  }

  // --- Concatenation as one array fill ---------------------------------------

  /** Concatenates strings; compiled as one array fill, proved equal to the recursive form. */
  function Concat(ps: seq<string>): string
    decreases |ps|
  {
    if |ps| == 0 then "" else Concat(ps[..|ps| - 1]) + ps[|ps| - 1]
  }
  by method {
    var total, k := 0, 0;
    while k < |ps|
      invariant 0 <= k <= |ps| && total == |Concat(ps[..k])|
    {
      assert ps[..k + 1][..k] == ps[..k];
      total, k := total + |ps[k]|, k + 1;
    }
    assert ps[..|ps|] == ps;
    var a := new char[total](_ => ' ');
    var n := 0;
    k := 0;
    ConcatPrefix(ps, 0);
    while k < |ps|
      invariant 0 <= k <= |ps| && a.Length == total && 0 <= n <= total && n == |Concat(ps[..k])| && a[..n] == Concat(ps[..k])
    {
      ConcatPrefix(ps, k + 1);
      assert ps[..k + 1][..k] == ps[..k];
      var p := ps[k];
      var j := 0;
      while j < |p|
        invariant 0 <= j <= |p| && n + |p| <= total && a[..n + j] == Concat(ps[..k]) + p[..j]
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

  /** Proof helper for Concat's loop. */
  lemma ConcatPrefix(ps: seq<string>, k: nat)
    requires k <= |ps|
    ensures |Concat(ps[..k])| <= |Concat(ps)|
    decreases |ps| - k
  {
    if k < |ps| { assert ps[..k + 1][..k] == ps[..k]; ConcatPrefix(ps, k + 1); }
    else { assert ps[..k] == ps; }
  }

  /** Concatenates ps with sep between consecutive parts. */
  function Join(ps: seq<string>, sep: string): string {
    Concat(seq(|ps|, i requires 0 <= i < |ps| => if i == 0 then ps[0] else sep + ps[i]))
  }

  // --- Strings and numbers ---------------------------------------------------

  /** The JCS escape of one character (RFC 8785 section 3.2.2.2): the short forms, \u00xx for the other control
      characters, itself otherwise. */
  function EscChar(c: char): string {
    if c == '"' then "\\\"" else if c == '\\' then "\\\\"
    else if c as int == 8 then "\\b" else if c == '\t' then "\\t" else if c == '\n' then "\\n"
    else if c as int == 12 then "\\f" else if c == '\r' then "\\r"
    else if c as int < 0x20 then "\\u00" + [Hex.HexDigits[c as int / 16], Hex.HexDigits[c as int % 16]]
    else [c]
  }

  /** The quoted, escaped form of s. */
  opaque function Quote(s: string): (q: string)
    ensures |q| >= 2 && q[0] == '"'
  {
    "\"" + Concat(seq(|s|, i requires 0 <= i < |s| => EscChar(s[i]))) + "\""
  }

  /** The value of the digit string raw from index i on, accumulating into acc. */
  function IntValue(raw: string, i: nat, acc: nat): nat
    requires i <= |raw| && forall k :: 0 <= k < |raw| ==> IsDigit(raw[k])
    decreases |raw| - i
  {
    if i == |raw| then acc else assert IsDigit(raw[i]); IntValue(raw, i + 1, acc * 10 + (raw[i] as int - '0' as int))
  }

  /** 2^53, the first integer Serialize refuses. */
  const MaxSafeInteger: nat := 0x20_0000_0000_0000 // 2^53

  /** Holds for the number texts Serialize accepts: a non-negative integer below 2^53, digits without a leading
      zero. */
  predicate IsCanonicalInt(raw: string) {
    0 < |raw| <= 16 && (forall k :: 0 <= k < |raw| ==> IsDigit(raw[k])) && (raw[0] != '0' || |raw| == 1) && IntValue(raw, 0, 0) < MaxSafeInteger
  }

  // --- The serializer --------------------------------------------------------

  /** The RFC 8785 canonical text of v: members sorted by Less, no whitespace, minimal escapes; None when any
      number is not IsCanonicalInt (floats are out of scope). */
  function Serialize(v: Value): Option<string>
    decreases v
  {
    match v
    case JNull => Some("null")
    case JBool(x) => Some(if x then "true" else "false")
    case JNumber(raw) => if IsCanonicalInt(raw) then Some(raw) else None
    case JString(s) => Some(Quote(s))
    case JArray(items) =>
      var parts := seq(|items|, i requires 0 <= i < |items| => Serialize(items[i]));
      if forall i :: 0 <= i < |parts| ==> parts[i].Some?
      then Some("[" + Join(seq(|parts|, i requires 0 <= i < |parts| => parts[i].value), ",") + "]")
      else None
    case JObject(ms) =>
      var parts := seq(|ms|, i requires 0 <= i < |ms| => Serialize(ms[i].1));
      if forall i :: 0 <= i < |parts| ==> parts[i].Some?
      then
        var sorted := Sort(seq(|ms|, i requires 0 <= i < |ms| => (ms[i].0, parts[i].value)));
        Some("{" + Join(seq(|sorted|, i requires 0 <= i < |sorted| => Quote(sorted[i].0) + ":" + sorted[i].1), ",") + "}")
      else None
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** Proof helper for LessAsymmetric. */
  lemma CharLessAsymmetric(a: char, b: char)
    ensures CharLess(a, b) ==> !CharLess(b, a)
  {}

  /** Proof helper for LessAsymmetric. */
  lemma LessFromAsymmetric(a: string, b: string, i: nat)
    requires i <= |a| && i <= |b|
    ensures LessFrom(a, b, i) ==> !LessFrom(b, a, i)
    decreases |a| - i
  {
    if i < |a| && i < |b| && a[i] == b[i] { LessFromAsymmetric(a, b, i + 1); }
  }

  /** Less is asymmetric: a before b rules out b before a. */
  lemma LessAsymmetric(a: string, b: string)
    ensures Less(a, b) ==> !Less(b, a)
  {
    LessFromAsymmetric(a, b, 0);
  }

  /** Holds when no member sorts before its predecessor. */
  ghost predicate Sorted<T>(s: seq<(string, T)>) {
    forall i :: 0 <= i < |s| - 1 ==> !Less(s[i + 1].0, s[i].0)
  }

  /** Inserting into a sorted sequence keeps it sorted and adds exactly that member. */
  lemma InsertSorted<T>(m: (string, T), s: seq<(string, T)>)
    requires Sorted(s)
    ensures Sorted(Insert(m, s))
    ensures |Insert(m, s)| == |s| + 1
    ensures var r := Insert(m, s); r[|r| - 1] == m || (|s| > 0 && r[|r| - 1] == s[|s| - 1])
    ensures multiset(Insert(m, s)) == multiset(s) + multiset{m}
    decreases |s|
  {
    if |s| > 0 && Less(m.0, s[|s| - 1].0) {
      var front := s[..|s| - 1];
      assert Sorted(front);
      InsertSorted(m, front);
      var r := Insert(m, front);
      LessAsymmetric(m.0, s[|s| - 1].0);
      assert s == front + [s[|s| - 1]];
    }
  }

  /** Sort yields a sorted permutation of its input (stable: equal names keep their order). */
  lemma SortSorted<T>(ms: seq<(string, T)>)
    ensures Sorted(Sort(ms)) && multiset(Sort(ms)) == multiset(ms)
    decreases |ms|
  {
    if |ms| > 0 {
      SortSorted(ms[..|ms| - 1]);
      InsertSorted(ms[|ms| - 1], Sort(ms[..|ms| - 1]));
      assert ms == ms[..|ms| - 1] + [ms[|ms| - 1]];
    }
  }
}

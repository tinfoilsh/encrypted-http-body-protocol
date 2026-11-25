// Kit.Json: a bounded RFC 8259 parser and the string escaper. A duplicate
// member resolves to its last occurrence (Member), as Go's encoding/json does;
// an invalid surrogate escape decodes to U+FFFD; nesting deeper than
// MaxJsonDepth is rejected; decoded strings are kept to MaxJsonStringChars
// (Keep), so a hostile document cannot make the parser copy quadratically.
// The recursive ItemsFrom / MembersFrom are the spec; ParseItems and
// ParseMembers are compiled as loops over a growing array (Append), since one
// frame per item or `acc + [v]` per item overflowed small stacks on a 64 KiB
// body. A Value keeps numbers as their text (JNumber). Readers of a particular
// document (a problem document, a token) belong to the protocol that defines it.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"
include "../std/Math.dfy"
include "Hex.dfy"

module Kit.Json {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import Std.Math
  import opened Hex

  /** A parsed JSON value; JNumber keeps the number's text, JObject its members in document order. */
  datatype Value = JNull | JBool(b: bool) | JNumber(raw: string) | JString(s: string) | JArray(items: seq<Value>) | JObject(members: seq<(string, Value)>)

  /** Nesting deeper than this (64) is rejected. */
  const MaxJsonDepth: nat := 64

  /** Holds for the four whitespace characters of RFC 8259. */
  predicate JsonWs(c: char) { c == ' ' || c == '\t' || c == '\n' || c == '\r' }

  /** Holds for an ASCII digit. */
  predicate IsDigit(c: char) { '0' <= c <= '9' }

  /** The index of the first non-whitespace character at or after i. */
  function SkipWs(s: string, i: nat): (j: nat)
    requires i <= |s|
    ensures i <= j <= |s|
    decreases |s| - i
  {
    if i < |s| && JsonWs(s[i]) then SkipWs(s, i + 1) else i
  }

  /** The index just past the run of digits starting at i. */
  function Digits(s: string, i: nat): (j: nat)
    requires i <= |s|
    ensures i <= j <= |s|
    decreases |s| - i
  {
    if i < |s| && IsDigit(s[i]) then Digits(s, i + 1) else i
  }

  /** The value of the four hex digits at i, as in a \uXXXX escape; None if absent or not hex. */
  function Hex4(s: string, i: nat): Option<int>
    requires i <= |s|
    ensures Hex4(s, i).Some? ==> 0 <= Hex4(s, i).value < 0x1_0000
  {
    if i + 4 > |s| then None
    else match (HexDigitValue(s[i]), HexDigitValue(s[i + 1]), HexDigitValue(s[i + 2]), HexDigitValue(s[i + 3])) {
      case (Some(a), Some(b), Some(c), Some(d)) => Some(a as int * 0x1000 + b as int * 0x100 + c as int * 0x10 + d as int)
      case _ => None
    }
  }

  /** Decoded characters kept per string (1,024): longer strings are cut by Keep, so a hostile document cannot
      make the parser copy quadratically. */
  const MaxJsonStringChars: nat := 1024

  /** Appends add to acc, cut to MaxJsonStringChars characters in all. */
  function Keep(acc: string, add: string): string
    ensures |Keep(acc, add)| <= Math.Max(|acc|, MaxJsonStringChars)
  {
    if |acc| >= MaxJsonStringChars then acc
    else if |acc| + |add| <= MaxJsonStringChars then acc + add
    else acc + add[.. MaxJsonStringChars - |acc|]
  }


  /** The end of the run of unescaped characters from i: the index of the next quote, backslash, control
      character, or the end of input. */
  function LiteralEnd(s: string, i: nat): (j: nat)
    requires i <= |s|
    ensures i <= j <= |s|
    decreases |s| - i
  {
    if i == |s| || s[i] == '"' || s[i] == '\\' || s[i] as int < 0x20 then i else LiteralEnd(s, i + 1)
  }

  /** Parses a string body from i (just after the opening quote): the decoded text and the index after the
      closing quote; an invalid surrogate escape decodes to U+FFFD. */
  function ParseString(s: string, i: nat, acc: string): (r: Option<(string, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i
  {
    var j := LiteralEnd(s, i);
    var run := Keep(acc, s[i .. j]);
    if j == |s| then None
    else if s[j] == '"' then Some((run, j + 1))
    else if s[j] as int < 0x20 then None
    else if j + 1 == |s| then None
    else
      var c := s[j + 1];
      if c == '"' || c == '\\' || c == '/' then ParseString(s, j + 2, Keep(run, [c]))
      else if c == 'b' then ParseString(s, j + 2, Keep(run, [8 as char]))
      else if c == 'f' then ParseString(s, j + 2, Keep(run, [12 as char]))
      else if c == 'n' then ParseString(s, j + 2, Keep(run, ['\n']))
      else if c == 'r' then ParseString(s, j + 2, Keep(run, ['\r']))
      else if c == 't' then ParseString(s, j + 2, Keep(run, ['\t']))
      else if c != 'u' then None
      else match Hex4(s, j + 2) {
        case None => None
        case Some(cp) =>
          if 0xD800 <= cp <= 0xDBFF then
            var lo := if j + 8 <= |s| && s[j + 6] == '\\' && s[j + 7] == 'u' then Hex4(s, j + 8) else None;
            if lo.Some? && 0xDC00 <= lo.value <= 0xDFFF then
              ParseString(s, j + 12, Keep(run, [(0x10000 + (cp - 0xD800) * 0x400 + (lo.value - 0xDC00)) as char]))
            else ParseString(s, j + 6, Keep(run, [0xFFFD as char]))
          else if 0xDC00 <= cp <= 0xDFFF then ParseString(s, j + 6, Keep(run, [0xFFFD as char]))
          else ParseString(s, j + 6, Keep(run, [cp as char]))
      }
  }

  /** The index after the optional fraction at i; None for a '.' without digits. */
  function Frac(s: string, i: nat): (r: Option<nat>)
    requires i <= |s|
    ensures r.Some? ==> i <= r.value <= |s|
  {
    if i < |s| && s[i] == '.' then (if i + 1 < |s| && IsDigit(s[i + 1]) then Some(Digits(s, i + 1)) else None)
    else Some(i)
  }

  /** The index after the optional exponent at i; None for an 'e' without digits. */
  function Exponent(s: string, i: nat): (r: Option<nat>)
    requires i <= |s|
    ensures r.Some? ==> i <= r.value <= |s|
  {
    if i < |s| && (s[i] == 'e' || s[i] == 'E') then
      var j := if i + 1 < |s| && (s[i + 1] == '+' || s[i + 1] == '-') then i + 2 else i + 1;
      if j < |s| && IsDigit(s[j]) then Some(Digits(s, j)) else None
    else Some(i)
  }

  /** Parses the number at i as a JNumber of its text; None unless it has the RFC 8259 shape. */
  function ParseNumber(s: string, i: nat): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
  {
    var j := if i < |s| && s[i] == '-' then i + 1 else i;
    if j == |s| then None
    else
      var k := if s[j] == '0' then Some(j + 1) else if IsDigit(s[j]) then Some(Digits(s, j + 1)) else None;
      if k.None? then None
      else match Frac(s, k.value) {
        case None => None
        case Some(f) =>
          match Exponent(s, f) {
            case None => None
            case Some(end) => Some((JNumber(s[i .. end]), end))
          }
      }
  }

  /** Parses the keyword word at i (true, false, null) as value. */
  function Literal(s: string, i: nat, word: string, value: Value): (r: Option<(Value, nat)>)
    requires i <= |s| && |word| > 0
    ensures r.Some? ==> i < r.value.1 <= |s|
  {
    if i + |word| <= |s| && s[i .. i + |word|] == word then Some((value, i + |word|)) else None
  }

  /** Parses the value at i (no leading whitespace) and returns the index after it; None past MaxJsonDepth. */
  function ParseValue(s: string, i: nat, depth: nat): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 0
  {
    if i == |s| then None
    else if (s[i] == '{' || s[i] == '[') && depth >= MaxJsonDepth then None
    else if s[i] == '{' then ParseMembers(s, SkipWs(s, i + 1), depth + 1, [], true)
    else if s[i] == '[' then ParseItems(s, SkipWs(s, i + 1), depth + 1, [], true)
    else if s[i] == '"' then
      match ParseString(s, i + 1, []) { case None => None case Some((str, j)) => Some((JString(str), j)) }
    else if s[i] == 't' then Literal(s, i, "true", JBool(true))
    else if s[i] == 'f' then Literal(s, i, "false", JBool(false))
    else if s[i] == 'n' then Literal(s, i, "null", JNull)
    else ParseNumber(s, i)
  }

  /** The recursive spec of ParseItems: the array items from i (after '[' and whitespace), accumulated in acc. */
  function ItemsFrom(s: string, i: nat, depth: nat, acc: seq<Value>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 1
  {
    if i == |s| then None
    else if first && s[i] == ']' then Some((JArray(acc), i + 1))
    else match ParseValue(s, i, depth) {
      case None => None
      case Some((v, k)) =>
        var m := SkipWs(s, k);
        if m == |s| then None
        else if s[m] == ',' then ItemsFrom(s, SkipWs(s, m + 1), depth, acc + [v], false)
        else if s[m] == ']' then Some((JArray(acc + [v]), m + 1))
        else None
    }
  }

  /** Parses the items of an array from i; compiled as a loop over an array grown by Append (one frame per item
      overflowed small stacks on a 64 KiB body), proved equal to ItemsFrom. */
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
      var r := ParseValue(s, j, depth);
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

  /** The recursive spec of ParseMembers: the object members from i (after '{' and whitespace), accumulated in acc. */
  function MembersFrom(s: string, i: nat, depth: nat, acc: seq<(string, Value)>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 1
  {
    if i == |s| then None
    else if first && s[i] == '}' then Some((JObject(acc), i + 1))
    else if s[i] != '"' then None
    else match ParseString(s, i + 1, []) {
      case None => None
      case Some((name, k)) =>
        var c := SkipWs(s, k);
        if c == |s| || s[c] != ':' then None
        else match ParseValue(s, SkipWs(s, c + 1), depth) {
          case None => None
          case Some((v, k2)) =>
            var m := SkipWs(s, k2);
            if m == |s| then None
            else if s[m] == ',' then MembersFrom(s, SkipWs(s, m + 1), depth, acc + [(name, v)], false)
            else if s[m] == '}' then Some((JObject(acc + [(name, v)]), m + 1))
            else None
        }
    }
  }

  /** Parses the members of an object from i; compiled as a loop over an array grown by Append, proved equal to
      MembersFrom. */
  function ParseMembers(s: string, i: nat, depth: nat, acc: seq<(string, Value)>, first: bool): (r: Option<(Value, nat)>)
    requires i <= |s|
    ensures r.Some? ==> i < r.value.1 <= |s|
    decreases |s| - i, 2
  {
    MembersFrom(s, i, depth, acc, first)
  }
  by method {
    var a := new (string, Value)[0](_ => ("", JNull));
    var n, j, f := 0, i, first;
    assert acc + a[..0] == acc;
    while true
      invariant fresh(a) && i <= j <= |s| && n <= a.Length
      invariant MembersFrom(s, i, depth, acc, first) == MembersFrom(s, j, depth, acc + a[..n], f)
      decreases |s| - j
    {
      if j == |s| { return None; }
      if f && s[j] == '}' { return Some((JObject(acc + a[..n]), j + 1)); }
      if s[j] != '"' { return None; }
      var rn := ParseString(s, j + 1, []);
      if rn.None? { return None; }
      var (name, k) := rn.value;
      var c := SkipWs(s, k);
      if c == |s| || s[c] != ':' { return None; }
      var r := ParseValue(s, SkipWs(s, c + 1), depth);
      if r.None? { return None; }
      var (v, k2) := r.value;
      var m := SkipWs(s, k2);
      if m == |s| { return None; }
      if s[m] == '}' { return Some((JObject(acc + a[..n] + [(name, v)]), m + 1)); }
      if s[m] != ',' { return None; }
      ghost var pre := acc + a[..n];
      a := Append(a, n, (name, v));
      assert acc + a[..n + 1] == pre + [(name, v)];
      n, j, f := n + 1, SkipWs(s, m + 1), false;
    }
  }

  /** Stores v at a[n], moving into a fresh array of twice the size when a is full. The parsers fill arrays this
      way because `acc + [v]` per item builds a chain of lazy concatenations in some runtimes, which a 64 KiB
      body turned into a 4 MiB stack overflow. */
  method Append<T>(a: array<T>, n: nat, v: T) returns (b: array<T>)
    requires n <= a.Length
    modifies a
    ensures n < b.Length && b[..n + 1] == old(a[..n]) + [v]
    ensures b == a || fresh(b)
  {
    if n < a.Length {
      a[n] := v;
      return a;
    }
    b := new T[2 * n + 1](k reads a => if 0 <= k < n then a[k] else v);
  }

  /** Parses a whole document: exactly one value surrounded by whitespace only, else None. */
  function ParseJson(s: string): Option<Value>
  {
    match ParseValue(s, SkipWs(s, 0), 0) {
      case None => None
      case Some((v, j)) => if SkipWs(s, j) == |s| then Some(v) else None
    }
  }

  /** The value of the last member named name, as Go's encoding/json resolves a duplicate; None if absent. */
  function Member(members: seq<(string, Value)>, name: string): Option<Value> { MemberFrom(members, |members|, name) }

  /** Searches the first n members from the end for name. */
  function MemberFrom(members: seq<(string, Value)>, n: nat, name: string): Option<Value>
    requires n <= |members|
  {
    if n == 0 then None
    else if members[n - 1].0 == name then Some(members[n - 1].1)
    else MemberFrom(members, n - 1, name)
  }

  /** The string value of the last member named name; None if absent or not a string. */
  function StringMember(members: seq<(string, Value)>, name: string): Option<string>
  {
    match Member(members, name) { case Some(JString(v)) => Some(v) case _ => None }
  }

  /** Quotes s for JSON output: escapes '"', '\' and control characters (as \u00XX), nothing else. */
  function Escape(s: string): string
  {
    if |s| == 0 then []
    else
      var c := s[0];
      (if c == '"' then "\\\"" else if c == '\\' then "\\\\"
       else if c as int < 0x20 then "\\u00" + [HexDigits[c as int / 16], HexDigits[c as int % 16]]
       else [c]) + Escape(s[1..])
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** A string without quotes, backslashes or control characters escapes to itself (hex needs no escaping). */
  lemma EscapePlain(s: string)
    requires forall i :: 0 <= i < |s| ==> s[i] != '"' && s[i] != '\\' && s[i] as int >= 0x20
    ensures Escape(s) == s
  { if |s| > 0 { EscapePlain(s[1..]); } }
}

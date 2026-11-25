// Kit.Utf8Strict: strict UTF-8 (Unicode 15 table 3-7: no overlong form, no
// surrogate, nothing past U+10FFFF, no truncated sequence). Std.Unicode has a
// strict decoder, but its closure drags Std.Strings, Std.Arithmetic and more
// of Std.Collections.Seq into the vendored files every bundle compiles, and
// its loop takes a subsequence per code point and appends to its result
// (quadratic, and the `acc + [x]` chain that overflowed a Rust stack in
// Kit.Json), so the kit keeps its own: SeqLen classifies one sequence,
// IsValidUtf8 is a tail-recursive scan, DecodeFrom the recursive spec and
// DecodeStrict a loop over a preallocated array proved equal to it.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"

module Kit.Utf8Strict {
  import opened Std.Wrappers
  import opened Std.BoundedInts

  /** Holds for a UTF-8 continuation byte (10xxxxxx). */
  predicate Cont(b: uint8) { 0x80 <= b <= 0xBF }

  /** The length (1..4) of the well-formed UTF-8 sequence at b[i], or 0 when there is none (Unicode table 3-7). */
  function SeqLen(b: bytes, i: nat): (n: nat)
    requires i < |b|
    ensures n <= 4 && i + n <= |b|
  {
    var c := b[i];
    if c < 0x80 then 1
    else if 0xC2 <= c <= 0xDF && i + 2 <= |b| && Cont(b[i + 1]) then 2
    else if 0xE0 <= c <= 0xEF && i + 3 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2])
            && (c != 0xE0 || b[i + 1] >= 0xA0) && (c != 0xED || b[i + 1] <= 0x9F) then 3
    else if 0xF0 <= c <= 0xF4 && i + 4 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2]) && Cont(b[i + 3])
            && (c != 0xF0 || b[i + 1] >= 0x90) && (c != 0xF4 || b[i + 1] <= 0x8F) then 4
    else 0
  }

  /** The code point of the well-formed sequence at b[i]; never a surrogate or above U+10FFFF. */
  function CodePoint(b: bytes, i: nat): (cp: int)
    requires i < |b| && SeqLen(b, i) > 0
    ensures 0 <= cp < 0xD800 || 0xE000 <= cp < 0x11_0000
  {
    var n := SeqLen(b, i);
    if n == 1 then b[i] as int
    else if n == 2 then (b[i] as int - 0xC0) * 0x40 + (b[i + 1] as int - 0x80)
    else if n == 3 then (b[i] as int - 0xE0) * 0x1000 + (b[i + 1] as int - 0x80) * 0x40 + (b[i + 2] as int - 0x80)
    else (b[i] as int - 0xF0) * 0x40000 + (b[i + 1] as int - 0x80) * 0x1000 + (b[i + 2] as int - 0x80) * 0x40 + (b[i + 3] as int - 0x80)
  }

  /** Holds when b from i on is a run of well-formed sequences. */
  predicate ValidFrom(b: bytes, i: nat)
    requires i <= |b|
    decreases |b| - i
  {
    i == |b| || (SeqLen(b, i) > 0 && ValidFrom(b, i + SeqLen(b, i)))
  }

  /** Holds when b is well-formed UTF-8: no overlong form, no surrogate, nothing past U+10FFFF, no truncation. */
  predicate IsValidUtf8(b: bytes) { ValidFrom(b, 0) }

  /** The recursive spec of DecodeStrict from offset i. */
  function DecodeFrom(b: bytes, i: nat): string
    requires i <= |b| && ValidFrom(b, i)
    decreases |b| - i
  {
    if i == |b| then [] else [CodePoint(b, i) as char] + DecodeFrom(b, i + SeqLen(b, i))
  }

  /** Decodes well-formed UTF-8, else None; compiled as a loop over a preallocated array, proved equal to
      DecodeFrom. */
  function DecodeStrict(b: bytes): Option<string> {
    if IsValidUtf8(b) then Some(DecodeFrom(b, 0)) else None
  }
  by method {
    if !IsValidUtf8(b) { return None; }
    var a := new char[|b|](_ => ' ');
    var i, n := 0, 0;
    while i < |b|
      invariant i <= |b| && n <= i && ValidFrom(b, i)
      invariant DecodeFrom(b, 0) == a[..n] + DecodeFrom(b, i)
    {
      ghost var pre := a[..n];
      a[n] := CodePoint(b, i) as char;
      assert a[..n + 1] == pre + [CodePoint(b, i) as char];
      i, n := i + SeqLen(b, i), n + 1;
    }
    assert a[..n] + DecodeFrom(b, i) == a[..n];
    return Some(a[..n]);
  }

  /** The one to four UTF-8 bytes of c. */
  function EncodeChar(c: char): (e: bytes)
    ensures 1 <= |e| <= 4
  {
    var cp := c as int;
    if cp < 0x80 then [cp as uint8]
    else if cp < 0x800 then [(0xC0 + cp / 0x40) as uint8, (0x80 + cp % 0x40) as uint8]
    else if cp < 0x10000 then [(0xE0 + cp / 0x1000) as uint8, (0x80 + cp / 0x40 % 0x40) as uint8, (0x80 + cp % 0x40) as uint8]
    else [(0xF0 + cp / 0x40000) as uint8, (0x80 + cp / 0x1000 % 0x40) as uint8, (0x80 + cp / 0x40 % 0x40) as uint8, (0x80 + cp % 0x40) as uint8]
  }

  /** The recursive spec of Encode from index i. */
  function EncodeFrom(s: string, i: nat): bytes
    requires i <= |s|
    decreases |s| - i
  {
    if i == |s| then [] else EncodeChar(s[i]) + EncodeFrom(s, i + 1)
  }

  /** The UTF-8 of s; compiled as a loop over a preallocated array of four bytes per character, proved equal to
      EncodeFrom. */
  function Encode(s: string): bytes { EncodeFrom(s, 0) }
  by method {
    var a := new uint8[4 * |s|](_ => 0);
    var i, n := 0, 0;
    while i < |s|
      invariant 0 <= i <= |s| && 0 <= n <= 4 * i && a.Length == 4 * |s|
      invariant EncodeFrom(s, 0) == a[..n] + EncodeFrom(s, i)
    {
      var e := EncodeChar(s[i]);
      ghost var pre := a[..n];
      var j := 0;
      while j < |e|
        invariant j <= |e| && a[..n + j] == pre + e[..j]
      {
        a[n + j] := e[j];
        assert e[..j + 1] == e[..j] + [e[j]];
        j := j + 1;
      }
      assert e[..|e|] == e;
      i, n := i + 1, n + |e|;
    }
    assert a[..n] + EncodeFrom(s, i) == a[..n];
    return a[..n];
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** The bytes of a character are one well-formed sequence that decodes to it. */
  lemma EncodeCharDecodes(b: bytes, j: nat, c: char)
    requires j + |EncodeChar(c)| <= |b| && b[j .. j + |EncodeChar(c)|] == EncodeChar(c)
    ensures SeqLen(b, j) == |EncodeChar(c)| && CodePoint(b, j) == c as int
  {
    var cp, e := c as int, EncodeChar(c);
    if cp < 0x80 {
    } else if cp < 0x800 {
      assert b[j] == e[0] && b[j + 1] == e[1];
    } else if cp < 0x10000 {
      assert b[j] == e[0] && b[j + 1] == e[1] && b[j + 2] == e[2];
      assert cp == cp / 0x1000 * 0x1000 + cp / 0x40 % 0x40 * 0x40 + cp % 0x40;
    } else {
      assert b[j] == e[0] && b[j + 1] == e[1] && b[j + 2] == e[2] && b[j + 3] == e[3];
      assert cp == cp / 0x40000 * 0x40000 + cp / 0x1000 % 0x40 * 0x1000 + cp / 0x40 % 0x40 * 0x40 + cp % 0x40;
    }
  }

  /** Proof helper for DecodeEncode. */
  lemma DecodeEncodeFrom(s: string, i: nat, b: bytes, j: nat)
    requires i <= |s| && j <= |b| && b[j..] == EncodeFrom(s, i)
    ensures ValidFrom(b, j) && DecodeFrom(b, j) == s[i..]
    decreases |s| - i
  {
    if i < |s| {
      var e := EncodeChar(s[i]);
      assert b[j .. j + |e|] == e;
      EncodeCharDecodes(b, j, s[i]);
      assert b[j + |e|..] == EncodeFrom(s, i + 1);
      DecodeEncodeFrom(s, i + 1, b, j + |e|);
    }
  }

  /** Decoding inverts encoding: DecodeStrict(Encode(s)) == Some(s). */
  lemma DecodeEncode(s: string)
    ensures DecodeStrict(Encode(s)) == Some(s)
  {
    DecodeEncodeFrom(s, 0, Encode(s), 0);
  }

  /** ASCII bytes decode to the same characters. */
  lemma DecodeAscii(b: bytes)
    requires forall i :: 0 <= i < |b| ==> b[i] < 0x80
    ensures DecodeStrict(b) == Some(seq(|b|, i requires 0 <= i < |b| => b[i] as char))
  {
    AsciiFrom(b, 0);
    var d, e := DecodeFrom(b, 0), seq(|b|, i requires 0 <= i < |b| => b[i] as char);
    assert d == e by { forall k | 0 <= k < |b| ensures d[k] == e[k] {} }
  }

  /** Proof helper for DecodeAscii. */
  lemma AsciiFrom(b: bytes, i: nat)
    requires i <= |b| && forall k :: 0 <= k < |b| ==> b[k] < 0x80
    ensures ValidFrom(b, i) && DecodeFrom(b, i) == seq(|b| - i, k requires 0 <= k < |b| - i => b[i + k] as char)
    decreases |b| - i
  {
    if i < |b| { AsciiFrom(b, i + 1); }
  }

  /** A well-formed input decodes to at most one character per byte. */
  lemma DecodeLength(b: bytes, i: nat)
    requires i <= |b| && ValidFrom(b, i)
    ensures |DecodeFrom(b, i)| <= |b| - i
    decreases |b| - i
  {
    if i < |b| { DecodeLength(b, i + SeqLen(b, i)); }
  }
}

// Kit.Hex: strict hex encoding and decoding (SPEC 4.1). EncodeHex is lowercase;
// DecodeHex accepts either case, even length only, no prefix, no whitespace
// (IsHex), and inverts EncodeHex.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"

module Kit.Hex {
  import opened Std.Wrappers
  import opened Std.BoundedInts

  /** The value of one hex digit of either case, or None for any other character. */
  function HexDigitValue(c: char): Option<uint8>
    ensures HexDigitValue(c).Some? ==> HexDigitValue(c).value < 16
  {
    if '0' <= c <= '9' then Some((c as int - '0' as int) as uint8)
    else if 'a' <= c <= 'f' then Some((c as int - 'a' as int + 10) as uint8)
    else if 'A' <= c <= 'F' then Some((c as int - 'A' as int + 10) as uint8)
    else None
  }

  /** Holds for strict hex (SPEC 4.1): even length, no prefix, no whitespace, digits of either case. */
  predicate IsHex(s: string) { |s| % 2 == 0 && forall i :: 0 <= i < |s| ==> HexDigitValue(s[i]).Some? }

  /** Decodes strict hex to bytes, two digits per byte; None unless IsHex(s). */
  function DecodeHex(s: string): Option<bytes>
    ensures DecodeHex(s).Some? ==> |DecodeHex(s).value| * 2 == |s|
  {
    if !IsHex(s) then None
    else Some(seq(|s| / 2, i requires 0 <= i < |s| / 2 =>
      HexDigitValue(s[2 * i]).value * 16 + HexDigitValue(s[2 * i + 1]).value))
  }

  /** The lowercase digits EncodeHex writes. */
  const HexDigits: string := "0123456789abcdef"

  /** Encodes bytes as lowercase hex, two digits per byte. */
  function EncodeHex(b: bytes): string
    ensures |EncodeHex(b)| == 2 * |b|
  {
    seq(2 * |b|, i requires 0 <= i < 2 * |b| =>
      if i % 2 == 0 then HexDigits[b[i / 2] as int / 16] else HexDigits[b[i / 2] as int % 16])
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only): EncodeHex is lowercase and DecodeHex inverts it.

  /** Each lowercase digit reads back as its value. */
  lemma HexDigitRoundTrip(v: uint8)
    requires v < 16
    ensures HexDigitValue(HexDigits[v]) == Some(v)
  {}

  /** EncodeHex writes only lowercase digits. */
  lemma EncodeHexLowercase(b: bytes)
    ensures forall i :: 0 <= i < |EncodeHex(b)| ==> EncodeHex(b)[i] in HexDigits
  {}

  /** Decoding inverts encoding: DecodeHex(EncodeHex(b)) == Some(b). */
  lemma DecodeEncodeHex(b: bytes)
    ensures DecodeHex(EncodeHex(b)) == Some(b)
  {
    var s := EncodeHex(b);
    forall i | 0 <= i < |s| ensures HexDigitValue(s[i]).Some? {
      if i % 2 == 0 { HexDigitRoundTrip(b[i / 2] / 16); } else { HexDigitRoundTrip(b[i / 2] % 16); }
    }
    assert IsHex(s);
    var d := DecodeHex(s).value;
    forall i | 0 <= i < |b| ensures d[i] == b[i] {
      HexDigitRoundTrip(b[i] / 16); HexDigitRoundTrip(b[i] % 16);
    }
    assert d == b;
  }
}

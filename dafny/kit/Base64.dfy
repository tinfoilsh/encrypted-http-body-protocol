// Kit.Base64: strict base64 (RFC 4648 section 4) and unpadded base64url
// (section 5) over the vendored Std.Base64. Strict means the standard alphabet,
// padding present and the bits under it zero, so a string decodes to at most
// one byte sequence; whitespace and the URL-safe alphabet are rejected. The
// base64url form serves checkpoint signatures and cache salts. Std's Encode and
// Decode run as loops over preallocated arrays (its DecodeRecursively /
// EncodeRecursively are `by method`), so nothing here is recursive per block.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"
include "../std/Base64.dfy"

module Kit.Base64 {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import B = Std.Base64

  /** Encodes bytes as padded standard base64 (RFC 4648 section 4). */
  function Encode(b: bytes): string { B.Encode(b) }

  /** Decodes canonical padded standard base64; None for anything else (whitespace, the URL alphabet, missing
      padding, non-zero bits under the padding). */
  function DecodeStrict(s: string): Option<bytes> {
    if B.IsBase64String(s) then Some(B.Decode(s).value) else None
  }

  /** Holds for a character of the base64url alphabet. */
  predicate IsUrlChar(c: char) { c == '-' || c == '_' || '0' <= c <= '9' || 'A' <= c <= 'Z' || 'a' <= c <= 'z' }

  /** Maps a standard-alphabet character to its base64url one ('+' to '-', '/' to '_'). */
  function ToUrl(c: char): char { if c == '+' then '-' else if c == '/' then '_' else c }

  /** Maps a base64url character back to the standard alphabet. */
  function FromUrl(c: char): char { if c == '-' then '+' else if c == '_' then '/' else c }

  /** How many '=' Encode appends for n bytes: 0, 2 or 1 by n mod 3. */
  function Padding(n: nat): nat { if n % 3 == 0 then 0 else if n % 3 == 1 then 2 else 1 }

  /** Encodes bytes as base64url without padding (RFC 4648 section 5), for checkpoint signatures and cache salts. */
  function EncodeUrl(b: bytes): string
    ensures |EncodeUrl(b)| == |Encode(b)| - Padding(|b|)
    ensures forall i :: 0 <= i < |EncodeUrl(b)| ==> IsUrlChar(EncodeUrl(b)[i])
  {
    EncodeShape(b);
    var e := Encode(b);
    seq(|e| - Padding(|b|), i requires 0 <= i < |e| - Padding(|b|) => ToUrl(e[i]))
  }

  /** Decodes unpadded base64url; None on a '=', a length of 1 mod 4, a character outside the alphabet, or
      non-canonical bits. */
  function DecodeUrlStrict(s: string): Option<bytes> {
    if |s| % 4 == 1 || !(forall i :: 0 <= i < |s| ==> IsUrlChar(s[i])) then None
    else DecodeStrict(seq(|s|, i requires 0 <= i < |s| => FromUrl(s[i])) + seq((4 - |s| % 4) % 4, _ => '='))
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** Decoding inverts encoding: DecodeStrict(Encode(b)) == Some(b). */
  lemma DecodeStrictEncode(b: bytes)
    ensures DecodeStrict(Encode(b)) == Some(b)
  {
    B.EncodeBVIsBase64(B.UInt8sToBVs(b));
    B.EncodeDecode(b);
  }

  /** Encode(b) is a multiple of four characters: base64 digits, then exactly Padding(|b|) '='. */
  lemma EncodeShape(b: bytes)
    ensures var e := Encode(b); var p := Padding(|b|);
            |e| % 4 == 0 && p <= |e|
            && (forall i :: 0 <= i < |e| - p ==> B.IsBase64Char(e[i]))
            && (forall i :: |e| - p <= i < |e| ==> e[i] == '=')
  {
    var bv := B.UInt8sToBVs(b);
    var e := B.EncodeBV(bv);
    B.EncodeBVLengthCongruentToZeroMod4(bv);
    if |b| % 3 == 0 {
      B.EncodeBVIsUnpadded(bv);
      B.EncodeUnpaddedBase64(bv);
    } else if |b| % 3 == 1 {
      B.EncodeBVIs2Padded(bv);
      B.EncodeUnpaddedBase64(bv[..|bv| - 1]);
      assert e == B.EncodeUnpadded(bv[..|bv| - 1]) + B.Encode2Padding(bv[|bv| - 1..]);
    } else {
      B.EncodeBVIs1Padded(bv);
      B.EncodeUnpaddedBase64(bv[..|bv| - 2]);
      assert e == B.EncodeUnpadded(bv[..|bv| - 2]) + B.Encode1Padding(bv[|bv| - 2..]);
    }
  }

  /** Decoding inverts encoding for base64url: DecodeUrlStrict(EncodeUrl(b)) == Some(b). */
  lemma DecodeUrlStrictEncodeUrl(b: bytes)
    ensures DecodeUrlStrict(EncodeUrl(b)) == Some(b)
  {
    EncodeShape(b);
    var e, p := Encode(b), Padding(|b|);
    var s := EncodeUrl(b);
    assert |s| == |e| - p;
    assert (4 - |s| % 4) % 4 == p by {
      if p > 0 { assert |s| == 4 * (|e| / 4 - 1) + (4 - p); }
    }
    var t := seq(|s|, i requires 0 <= i < |s| => FromUrl(s[i])) + seq(p, _ => '=');
    assert t == e by {
      forall i | 0 <= i < |e| ensures t[i] == e[i] {
        if i < |s| { assert B.IsBase64Char(e[i]); }
      }
    }
    DecodeStrictEncode(b);
  }
}

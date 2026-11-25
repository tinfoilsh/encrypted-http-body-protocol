// Kit.Utf8: lenient UTF-8 decoding with U+FFFD replacement. An invalid byte,
// a truncated or overlong sequence, or a surrogate code point decodes to
// U+FFFD and the decoder moves on by one byte, as Go's encoding does. The
// recursive DecodeFrom is the spec; Decode is compiled as a loop over a
// preallocated array (one frame per byte overflowed small stacks on a 64 KiB
// body). A strict decoder is Std.Unicode's; both may coexist.
include "../std/BoundedInts.dfy"

module Kit.Utf8 {
  import opened Std.BoundedInts

  /** Holds for a UTF-8 continuation byte (10xxxxxx). */
  predicate Cont(b: uint8) { 0x80 <= b <= 0xBF }

  /** The recursive spec of Decode: decodes b from offset i onto acc, one U+FFFD per malformed byte. */
  function DecodeFrom(b: bytes, i: nat, acc: string): string
    requires i <= |b|
    decreases |b| - i
  {
    if i == |b| then acc
    else
      var c := b[i];
      if c < 0x80 then DecodeFrom(b, i + 1, acc + [c as char])
      else if 0xC2 <= c <= 0xDF && i + 2 <= |b| && Cont(b[i + 1]) then
        DecodeFrom(b, i + 2, acc + [((c as int - 0xC0) * 0x40 + (b[i + 1] as int - 0x80)) as char])
      else if 0xE0 <= c <= 0xEF && i + 3 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2]) then
        var cp := (c as int - 0xE0) * 0x1000 + (b[i + 1] as int - 0x80) * 0x40 + (b[i + 2] as int - 0x80);
        if cp < 0x800 || (0xD800 <= cp <= 0xDFFF) then DecodeFrom(b, i + 1, acc + [0xFFFD as char])
        else DecodeFrom(b, i + 3, acc + [cp as char])
      else if 0xF0 <= c <= 0xF4 && i + 4 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2]) && Cont(b[i + 3]) then
        var cp := (c as int - 0xF0) * 0x40000 + (b[i + 1] as int - 0x80) * 0x1000 + (b[i + 2] as int - 0x80) * 0x40 + (b[i + 3] as int - 0x80);
        if cp < 0x10000 || cp > 0x10FFFF then DecodeFrom(b, i + 1, acc + [0xFFFD as char])
        else DecodeFrom(b, i + 4, acc + [cp as char])
      else DecodeFrom(b, i + 1, acc + [0xFFFD as char])
  }

  /** Decodes bytes as lenient UTF-8: an invalid byte, a truncated or overlong sequence or a surrogate becomes
      U+FFFD and decoding moves on by one byte, as Go does. Compiled as a loop over a preallocated array (one
      frame per byte overflowed small stacks), proved equal to DecodeFrom. */
  function Decode(b: bytes): string { DecodeFrom(b, 0, []) }
  by method {
    var a := new char[|b|](_ => ' ');
    var i, n := 0, 0;
    while i < |b|
      invariant i <= |b| && n <= i
      invariant DecodeFrom(b, 0, []) == DecodeFrom(b, i, a[..n])
    {
      var c := b[i];
      var cp, w := 0xFFFD, 1;
      if c < 0x80 {
        cp := c as int;
      } else if 0xC2 <= c <= 0xDF && i + 2 <= |b| && Cont(b[i + 1]) {
        cp, w := (c as int - 0xC0) * 0x40 + (b[i + 1] as int - 0x80), 2;
      } else if 0xE0 <= c <= 0xEF && i + 3 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2]) {
        var v := (c as int - 0xE0) * 0x1000 + (b[i + 1] as int - 0x80) * 0x40 + (b[i + 2] as int - 0x80);
        if !(v < 0x800 || (0xD800 <= v <= 0xDFFF)) { cp, w := v, 3; }
      } else if 0xF0 <= c <= 0xF4 && i + 4 <= |b| && Cont(b[i + 1]) && Cont(b[i + 2]) && Cont(b[i + 3]) {
        var v := (c as int - 0xF0) * 0x40000 + (b[i + 1] as int - 0x80) * 0x1000 + (b[i + 2] as int - 0x80) * 0x40 + (b[i + 3] as int - 0x80);
        if !(v < 0x10000 || v > 0x10FFFF) { cp, w := v, 4; }
      }
      ghost var pre := a[..n];
      a[n] := cp as char;
      assert a[..n + 1] == pre + [cp as char];
      i, n := i + w, n + 1;
    }
    return a[..n];
  }
}

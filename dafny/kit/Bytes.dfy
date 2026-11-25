// Kit.Bytes: the byte-level helpers every module shares over seq<uint8>.
// Big-endian integers (U16/U32 read, BE16/BE32 write), ASCII strings as bytes,
// Iota, a uint32 minimum, the bytes of a uint64, and the lemmas that invert
// them. No protocol here.
include "../std/BoundedInts.dfy"

module Kit.Bytes {
  import opened Std.BoundedInts

  /** Reads the big-endian uint16 at offset i of b; requires i + 2 <= |b|. */
  function U16(b: bytes, i: nat): uint16
    requires i + 2 <= |b|
  {
    (b[i] as uint16) * 0x100 + (b[i + 1] as uint16)
  }

  /** Reads the big-endian uint32 at offset i of b; requires i + 4 <= |b|. */
  function U32(b: bytes, i: nat): uint32
    requires i + 4 <= |b|
  {
    (U16(b, i) as uint32) * 0x1_0000 + (U16(b, i + 2) as uint32)
  }

  /** Writes v as two big-endian bytes. */
  function BE16(v: uint16): bytes
    ensures |BE16(v)| == 2
  {
    [(v / 0x100) as uint8, (v % 0x100) as uint8]
  }

  /** Writes v as four big-endian bytes. */
  function BE32(v: uint32): bytes
    ensures |BE32(v)| == 4
  {
    BE16((v / 0x1_0000) as uint16) + BE16((v % 0x1_0000) as uint16)
  }

  /** Holds when every character of s is below U+0080, so Ascii may encode it. */
  predicate IsAscii(s: string) { forall i :: 0 <= i < |s| ==> s[i] as int < 0x80 }

  /** The bytes of an ASCII string, one per character; requires IsAscii(s). */
  function Ascii(s: string): bytes
    requires IsAscii(s)
    ensures |Ascii(s)| == |s|
  {
    seq(|s|, i requires 0 <= i < |s| => s[i] as int as uint8)
  }

  /** The byte ramp [0, 1, .., n-1]; requires n <= 256. A lambda inside a const crashes Dafny 4.11's verifier,
      so a constant ramp goes through this function. */
  function Iota(n: nat): bytes requires n <= 256 { seq(n, i requires 0 <= i < n => i as uint8) }

  /** The smaller of two uint32 values. */
  function Min32(a: uint32, b: uint32): uint32 { if a < b then a else b }

  /** Byte k of x, k = 0 being the least significant; requires k < 8. */
  function ByteAt(x: uint64, k: uint32): uint8
    requires k < 8
  {
    if k == 0 then (x % 0x100) as uint8 else ByteAt(x / 0x100, k - 1)
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only; nothing below is compiled).

  /** Reading back what BE16 wrote gives the value, whatever follows it. */
  lemma U16BE16(v: uint16, tail: bytes)
    ensures U16(BE16(v) + tail, 0) == v
  {}

  /** Reading back what BE32 wrote gives the value, whatever follows it. */
  lemma U32BE32(v: uint32, tail: bytes)
    ensures U32(BE32(v) + tail, 0) == v
  {
    var hi, lo := (v / 0x1_0000) as uint16, (v % 0x1_0000) as uint16;
    assert BE32(v) + tail == BE16(hi) + (BE16(lo) + tail);
    U16BE16(hi, BE16(lo) + tail);
    assert (BE32(v) + tail)[2] == BE16(lo)[0] && (BE32(v) + tail)[3] == BE16(lo)[1];
    assert U16(BE32(v) + tail, 2) == lo;
  }

  /** Reading the uint32 at offset i of buf is reading it at offset 0 of buf[i..]. */
  lemma U32Slice(buf: bytes, i: nat)
    requires i + 4 <= |buf|
    ensures U32(buf[i..], 0) == U32(buf, i)
  {}

  /** Proof helper for ByteAtDetermines: x shifted right by k bytes. */
  ghost function Shift(x: uint64, k: nat): uint64 { if k == 0 then x else Shift(x / 0x100, k - 1) }

  /** Proof helper for ByteAtDetermines. */
  lemma ByteAtIsShift(x: uint64, k: uint32)
    requires k < 8
    ensures ByteAt(x, k) == (Shift(x, k as nat) % 0x100) as uint8
  { if k > 0 { ByteAtIsShift(x / 0x100, k - 1); } }

  /** Proof helper for ByteAtDetermines. */
  lemma ShiftDiv(x: uint64, k: nat)
    ensures Shift(x, k + 1) == Shift(x, k) / 0x100
  { if k > 0 { ShiftDiv(x / 0x100, k - 1); } }

  /** Proof helper for ByteAtDetermines. */
  lemma ShiftEight(x: uint64)
    ensures Shift(x, 8) == 0
  {
    ShiftDiv(x, 0); ShiftDiv(x, 1); ShiftDiv(x, 2); ShiftDiv(x, 3); ShiftDiv(x, 4); ShiftDiv(x, 5); ShiftDiv(x, 6); ShiftDiv(x, 7);
  }

  /** The eight bytes of a uint64 determine it: equal ByteAt for k in 0..8 implies equal values. */
  lemma ByteAtDetermines(a: uint64, b: uint64)
    requires forall k: uint32 :: k < 8 ==> ByteAt(a, k) == ByteAt(b, k)
    ensures a == b
  {
    ShiftEight(a); ShiftEight(b);
    var k := 8;
    while k > 0
      invariant k <= 8 && Shift(a, k) == Shift(b, k)
    {
      ShiftDiv(a, k - 1); ShiftDiv(b, k - 1);
      ByteAtIsShift(a, (k - 1) as uint32); ByteAtIsShift(b, (k - 1) as uint32);
      k := k - 1;
    }
  }

  /** Every byte of zero is zero. */
  lemma ByteAtZero(k: uint32) requires k < 8 ensures ByteAt(0, k) == 0 { if k > 0 { ByteAtZero(k - 1); } }

  /** A bv8 survives the trip through uint8 and back. */
  lemma BvRoundTrip(p: bv8) ensures (p as uint8) as bv8 == p {}

  /** A uint8 survives the trip through bv8 and back. */
  lemma IntRoundTrip(n: uint8) ensures (n as bv8) as uint8 == n {}

  /** XOR with one p is injective: p ^ q == p ^ r implies q == r (the nonce proof of EHBP builds on it). */
  lemma BvXorCancels(p: bv8, q: bv8, r: bv8) requires p ^ q == p ^ r ensures q == r {}
}

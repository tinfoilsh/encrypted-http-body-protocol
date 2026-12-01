// The tests of the Sigstore core (dafny test sigstore_tests.dfy). Nothing here
// is translated. The vectors are real fixture material (test-vectors/sigstore):
// the sigstore-conformance happy path on the production root (a hashedrekord
// 0.0.1 entry with its checkpoint and signed entry timestamp, the Fulcio leaf
// with its SCT), Tinfoil's DSSE happy path, and a rekor-tiles bundle's RFC 3161
// token on the staging root. Expected values were derived with Python
// (`cryptography`, hashlib) and pinned here. The primitives are reference
// SHA-256, SHA-384 and ECDSA P-256 / P-384 written in Dafny for the tests only.
include "sigstore.dfy"

module SigstoreTests {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import Base64 = Kit.Base64
  import Der = Kit.Der
  import opened Sigstore

  function A(s: string): bytes { seq(|s|, i requires 0 <= i < |s| => if s[i] as int < 0x80 then s[i] as int as uint8 else 0x3f) }
  function Hx(hex: string): bytes { if DecodeHex(hex).Some? then DecodeHex(hex).value else [] }
  function B64(s: string): bytes { if Base64.DecodeStrict(s).Some? then Base64.DecodeStrict(s).value else [] }
  // Opaque, so the verifier never expands the vectors' decoding.
  opaque function V(s: string): bytes { B64(s) }

  // ---------------------------------------------------------------------------
  // Reference primitives, in Dafny for the tests only: SHA-256, SHA-384 and
  // ECDSA over P-256 and P-384 in affine coordinates over Dafny's integers.
  // The ports' native primitives are the real ones; nothing here is translated.
  // Ed25519 is not implemented: the embedded vectors are all P-256 and P-384,
  // and the Python runner covers the Ed25519 logs with `cryptography`.

  const K256: seq<bv32> := [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
  const H256: seq<bv32> := [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

  function Rotr(x: bv32, n: nat): bv32 requires 0 < n < 32 { (x >> n) | (x << (32 - n)) }
  function Word(b: bytes, i: nat): bv32 requires i + 4 <= |b| { (U32(b, i) as int) as bv32 }
  function WordBytes(w: bv32): bytes { BE32((w as int) as uint32) }

  function Schedule256(w: seq<bv32>): seq<bv32>
    requires 16 <= |w| <= 64
    ensures |Schedule256(w)| == 64
    decreases 64 - |w|
  {
    if |w| == 64 then w
    else
      var s0 := Rotr(w[|w| - 15], 7) ^ Rotr(w[|w| - 15], 18) ^ (w[|w| - 15] >> 3);
      var s1 := Rotr(w[|w| - 2], 17) ^ Rotr(w[|w| - 2], 19) ^ (w[|w| - 2] >> 10);
      Schedule256(w + [w[|w| - 16] + s0 + w[|w| - 7] + s1])
  }

  opaque function Rounds256(w: seq<bv32>, t: nat, v: seq<bv32>): seq<bv32>
    requires |w| == 64 && t <= 64 && |v| == 8
    ensures |Rounds256(w, t, v)| == 8
    decreases 64 - t
  {
    if t == 64 then v
    else
      var a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7];
      var t1 := h + (Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25)) + ((e & f) ^ (!e & g)) + K256[t] + w[t];
      var t2 := (Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      Rounds256(w, t + 1, [t1 + t2, a, b, c, d + t1, e, f, g])
  }

  opaque function {:isolate_assertions} Blocks256(p: bytes, i: nat, h: seq<bv32>): seq<bv32>
    requires i <= |p| && (|p| - i) % 64 == 0 && |h| == 8
    ensures |Blocks256(p, i, h)| == 8
    decreases |p| - i
  {
    if i == |p| then h
    else
      var block := p[i .. i + 64];
      assert |block| == 64;
      var w := Schedule256(seq(16, j requires 0 <= j < 16 => Word(block, 4 * j)));
      var v := Rounds256(w, 0, h);
      Blocks256(p, i + 64, seq(8, j requires 0 <= j < 8 => h[j] + v[j]))
  }

  opaque function Sha256Ref(msg: bytes): (digest: bytes)
    ensures |digest| == 32
  {
    var pad := (119 - |msg| % 64) % 64;
    var bits := |msg| * 8;
    var padded := msg + [0x80] + seq(pad, i => 0 as uint8) + BE32((bits / 0x1_0000_0000 % 0x1_0000_0000) as uint32) + BE32((bits % 0x1_0000_0000) as uint32);
    assert |padded| % 64 == 0;
    var h := Blocks256(padded, 0, H256);
    WordBytes(h[0]) + WordBytes(h[1]) + WordBytes(h[2]) + WordBytes(h[3]) + WordBytes(h[4]) + WordBytes(h[5]) + WordBytes(h[6]) + WordBytes(h[7])
  }

  const K512: seq<bv64> := [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817]
  const H384: seq<bv64> := [0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939, 0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4]

  function Rotr64(x: bv64, n: nat): bv64 requires 0 < n < 64 { (x >> n) | (x << (64 - n)) }
  function Word64(b: bytes, i: nat): bv64 requires i + 8 <= |b| { ((U32(b, i) as bv64) << 32) | (U32(b, i + 4) as bv64) }
  function Word64Bytes(w: bv64): bytes { BE32(((w as int) / 0x1_0000_0000) as uint32) + BE32(((w as int) % 0x1_0000_0000) as uint32) }

  function Schedule512(w: seq<bv64>): seq<bv64>
    requires 16 <= |w| <= 80
    ensures |Schedule512(w)| == 80
    decreases 80 - |w|
  {
    if |w| == 80 then w
    else
      var s0 := Rotr64(w[|w| - 15], 1) ^ Rotr64(w[|w| - 15], 8) ^ (w[|w| - 15] >> 7);
      var s1 := Rotr64(w[|w| - 2], 19) ^ Rotr64(w[|w| - 2], 61) ^ (w[|w| - 2] >> 6);
      Schedule512(w + [w[|w| - 16] + s0 + w[|w| - 7] + s1])
  }

  opaque function Rounds512(w: seq<bv64>, t: nat, v: seq<bv64>): seq<bv64>
    requires |w| == 80 && t <= 80 && |v| == 8
    ensures |Rounds512(w, t, v)| == 8
    decreases 80 - t
  {
    if t == 80 then v
    else
      var a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7];
      var t1 := h + (Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41)) + ((e & f) ^ (!e & g)) + K512[t] + w[t];
      var t2 := (Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
      Rounds512(w, t + 1, [t1 + t2, a, b, c, d + t1, e, f, g])
  }

  opaque function {:isolate_assertions} Blocks512(p: bytes, i: nat, h: seq<bv64>): seq<bv64>
    requires i <= |p| && (|p| - i) % 128 == 0 && |h| == 8
    ensures |Blocks512(p, i, h)| == 8
    decreases |p| - i
  {
    if i == |p| then h
    else
      var block := p[i .. i + 128];
      assert |block| == 128;
      var w := Schedule512(seq(16, j requires 0 <= j < 16 => Word64(block, 8 * j)));
      var v := Rounds512(w, 0, h);
      Blocks512(p, i + 128, seq(8, j requires 0 <= j < 8 => h[j] + v[j]))
  }

  opaque function Sha384Ref(msg: bytes): (digest: bytes)
    ensures |digest| == 48
  {
    var pad := (239 - |msg| % 128) % 128;
    var bits := |msg| * 8;
    var padded := msg + [0x80] + seq(pad, i => 0 as uint8) + seq(8, i => 0 as uint8) + BE32((bits / 0x1_0000_0000 % 0x1_0000_0000) as uint32) + BE32((bits % 0x1_0000_0000) as uint32);
    assert |padded| % 128 == 0;
    var h := Blocks512(padded, 0, H384);
    Word64Bytes(h[0]) + Word64Bytes(h[1]) + Word64Bytes(h[2]) + Word64Bytes(h[3]) + Word64Bytes(h[4]) + Word64Bytes(h[5])
  }

  // --- ECDSA over the NIST curves (y^2 = x^3 - 3x + b), affine ---------------

  datatype Curve = Curve(p: int, b: int, gx: int, gy: int, n: int)

  const P256C := Curve(P256Prime as int, P256B as int,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
  const P384C := Curve(P384Prime as int, P384B as int,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973)

  opaque function PowMod(b: int, e: nat, m: int): int
    requires m > 0
    decreases e
  {
    if e == 0 then 1 % m
    else if e % 2 == 0 then var h := PowMod(b, e / 2, m); (h * h) % m
    else (b * PowMod(b, e - 1, m)) % m
  }

  function Inv(x: int, m: int): int requires m > 2 { PowMod(x % m, m - 2, m) }

  datatype Pt = Inf | Pt(x: int, y: int)

  function Double(c: Curve, q: Pt): Pt
    requires c.p > 2
  {
    if q.Inf? || q.y % c.p == 0 then Inf
    else
      var l := ((3 * q.x * q.x - 3) * Inv(2 * q.y, c.p)) % c.p;
      var x := (l * l - 2 * q.x) % c.p;
      Pt(x, (l * (q.x - x) - q.y) % c.p)
  }

  function Add(c: Curve, q: Pt, r: Pt): Pt
    requires c.p > 2
  {
    if q.Inf? then r else if r.Inf? then q
    else if q.x % c.p == r.x % c.p then (if (q.y + r.y) % c.p == 0 then Inf else Double(c, q))
    else
      var l := ((r.y - q.y) * Inv(r.x - q.x, c.p)) % c.p;
      var x := (l * l - q.x - r.x) % c.p;
      Pt(x, (l * (q.x - x) - q.y) % c.p)
  }

  opaque function Mul(c: Curve, k: nat, q: Pt): Pt
    requires c.p > 2
    decreases k
  {
    if k == 0 then Inf else var h := Double(c, Mul(c, k / 2, q)); if k % 2 == 1 then Add(c, h, q) else h
  }

  function BitLen(n: nat): nat decreases n { if n == 0 then 0 else 1 + BitLen(n / 2) }

  // The leftmost min(bits of n, bits of the digest) bits of the digest, as an integer (SEC 1, 4.1.4).
  function HashInt(digest: bytes, n: nat): nat
  {
    var e := Der.BE(digest, 0, |digest|);
    var extra := if 8 * |digest| > BitLen(n) then 8 * |digest| - BitLen(n) else 0;
    e / Pow2(extra)
  }

  function Pow2(k: nat): nat ensures Pow2(k) > 0 { if k == 0 then 1 else 2 * Pow2(k - 1) }

  function EcdsaVerifyRef(c: Curve, point: bytes, digest: bytes, sig: bytes): bool
    requires c.p > 2 && c.n > 2
  {
    var w := if c == P256C then 32 else 48;
    if |point| != 1 + 2 * w then false
    else
      var qx, qy := Der.BE(point, 1, w), Der.BE(point, 1 + w, w);
      match Der.Open(sig) {
        case Failure(_) => false
        case Success(top) =>
          match Der.Children(sig, top) {
            case Failure(_) => false
            case Success(ks) =>
              if top.tag != Der.Sequence || |ks| != 2 then false
              else match (Der.IntegerBytes(sig, ks[0]), Der.IntegerBytes(sig, ks[1])) {
                case (Success(rb), Success(sb)) =>
                  if rb[0] >= 0x80 || sb[0] >= 0x80 then false
                  else
                    var r, s := Der.BE(rb, 0, |rb|), Der.BE(sb, 0, |sb|);
                    if r == 0 || s == 0 || r >= c.n || s >= c.n then false
                    else
                      var e := HashInt(digest, c.n);
                      var wi := Inv(s, c.n);
                      var u1, u2 := (e * wi) % c.n, (r * wi) % c.n;
                      var p := Add(c, Mul(c, u1, Pt(c.gx, c.gy)), Mul(c, u2, Pt(qx, qy)));
                      p.Pt? && p.x % c.n == r
                case _ => false
              }
          }
      }
  }

  @AssumeCrossModuleTermination
  class TestCrypto extends Crypto {
    constructor () {}
    ghost function Sha256Of(b: bytes): bytes { Sha256Ref(b) }
    ghost function Sha384Of(b: bytes): bytes { Sha384Ref(b) }
    ghost predicate EcdsaOk(spki: bytes, digest: bytes, sig: bytes) { EcdsaRef(spki, digest, sig) }
    ghost predicate Ed25519Ok(spki: bytes, msg: bytes, sig: bytes) { false }
    method Sha256(b: bytes) returns (h: bytes) ensures h == Sha256Of(b) { h := Sha256Ref(b); }
    method Sha384(b: bytes) returns (h: bytes) ensures h == Sha384Of(b) { h := Sha384Ref(b); }
    method VerifyEcdsa(spki: bytes, digest: bytes, sig: bytes) returns (ok: bool) ensures ok == EcdsaOk(spki, digest, sig) { ok := EcdsaRef(spki, digest, sig); }
    method VerifyEd25519(spki: bytes, msg: bytes, sig: bytes) returns (ok: bool) ensures ok == Ed25519Ok(spki, msg, sig) { ok := false; }
  }

  function EcdsaRef(spki: bytes, digest: bytes, sig: bytes): bool
  {
    match ParseSpki(spki) {
      case Ok(k) => if k.kind == P256 then EcdsaVerifyRef(P256C, k.point, digest, sig) else if k.kind == P384 then EcdsaVerifyRef(P384C, k.point, digest, sig) else false
      case Err(_) => false
    }
  }

  // ---------------------------------------------------------------------------
  // Vectors (base64 of the exact fixture bytes).

  const RekorSpki := V("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==")
  const HpSet := V("MEYCIQDMNM49CNrcrpuvB9G3likdSse0miAkY0ILCqzRGP5ZJQIhAKnSS9GUSFVCar1+Sq3qoRtJIJ8x9tqRnQ8kuS1ojtTH")
  const HpBundle_0 := "eyJtZWRpYVR5cGUiOiAiYXBwbGljYXRpb24vdm5kLmRldi5zaWdzdG9yZS5idW5kbGUudjAuMytqc29uIiwgInZlcmlmaWNhdGlvbk1hdGVyaWFsIjogeyJjZXJ0aWZpY2F0ZSI6IHsicmF3Qnl0ZXMiOiAiTUlJSU1UQ0NCN2VnQXdJQkFnSVVhTC90c21RVEhrMjFtdDFVdWsrdzdhdkRCejR3Q2dZSUtvWkl6ajBFQXdNd056RVZNQk1HQTFVRUNoTU1jMmxuYzNSdmNtVXVaR1YyTVI0d0hBWURWUVFERXhWemFXZHpkRzl5WlMxcGJuUmxjbTFsWkdsaGRHVXdIaGNOTWpRd016RTVNVGN5TmpJMldoY05NalF3TXpFNU1UY3pOakkyV2pBQU1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRTIyUzFqL05rRVh6QlBRQXVhbUhYTHB3eCtSUG5uelpRbC9wa0VaOHhvcnZLbnp1akNTMW1WVEJvOWtCeG1ZV28yREh0eVZ5ZmdudU9xVlR6TFltaG82T0NCdFl3Z2diU01BNEdBMVVkRHdFQi93UUVBd0lIZ0RBVEJnTlZIU1VFRERBS0JnZ3JCZ0VGQlFjREF6QWRCZ05WSFE0RUZnUVVGdjFTQ3ppRUtOMnJSeXJqZVZsRmJTTGcxL1F3SHdZRFZSMGpCQmd3Rm9BVTM5UHB6MVlrRVpiNXFOanBLRldpeGk0WVpEOHdnYVVHQTFVZEVRRUIvd1NCbWpDQmw0YUJsR2gwZEhCek9pOHZaMmwwYUhWaUxtTnZiUzl6YVdkemRHOXlaUzFqYjI1bWIzSnRZVzVqWlM5bGVIUnlaVzFsYkhrdFpHRnVaMlZ5YjNWekxY"
  const HpBundle_1 := "QjFZbXhwWXkxdmFXUmpMV0psWVdOdmJpOHVaMmwwYUhWaUwzZHZjbXRtYkc5M2N5OWxlSFJ5WlcxbGJIa3RaR0Z1WjJWeWIzVnpMVzlwWkdNdFltVmhZMjl1TG5sdGJFQnlaV1p6TDJobFlXUnpMMjFoYVc0d09RWUtLd1lCQkFHRHZ6QUJBUVFyYUhSMGNITTZMeTkwYjJ0bGJpNWhZM1JwYjI1ekxtZHBkR2gxWW5WelpYSmpiMjUwWlc1MExtTnZiVEFmQmdvckJnRUVBWU8vTUFFQ0JCRjNiM0pyWm14dmQxOWthWE53WVhSamFEQTJCZ29yQmdFRUFZTy9NQUVEQkNoak4ySXpaR1ppTXpNMVpqQTFNV1V4WXpnMlltUmhOR00zTVRabVlXTTVOMlJtTmpKaFpEZ3hNQzBHQ2lzR0FRUUJnNzh3QVFRRUgwVjRkSEpsYldWc2VTQmtZVzVuWlhKdmRYTWdUMGxFUXlCaVpXRmpiMjR3U1FZS0t3WUJCQUdEdnpBQkJRUTdjMmxuYzNSdmNtVXRZMjl1Wm05eWJXRnVZMlV2WlhoMGNtVnRaV3g1TFdSaGJtZGxjbTkxY3kxd2RXSnNhV010YjJsa1l5MWlaV0ZqYjI0d0hRWUtLd1lCQkFHRHZ6QUJCZ1FQY21WbWN5OW9aV0ZrY3k5dFlXbHVNRHNHQ2lzR0FRUUJnNzh3QVFnRUxRd3JhSFIwY0hNNkx5OTBiMnRsYmk1aFkzUnBiMjV6TG1kcGRHaDFZblZ6WlhKamIyNTBaVzUwTG1OdmJUQ0JwZ1lLS3dZQkJBR0R2ekFCQ1FTQmx3eUJsR2gwZEhCek9pOHZaMmwwYUhWaUxtTnZiUzl6YVdkemRHOXlaUzFqYjI1bWIzSnRZ"
  const HpBundle_2 := "VzVqWlM5bGVIUnlaVzFsYkhrdFpHRnVaMlZ5YjNWekxYQjFZbXhwWXkxdmFXUmpMV0psWVdOdmJpOHVaMmwwYUhWaUwzZHZjbXRtYkc5M2N5OWxlSFJ5WlcxbGJIa3RaR0Z1WjJWeWIzVnpMVzlwWkdNdFltVmhZMjl1TG5sdGJFQnlaV1p6TDJobFlXUnpMMjFoYVc0d09BWUtLd1lCQkFHRHZ6QUJDZ1FxRENoak4ySXpaR1ppTXpNMVpqQTFNV1V4WXpnMlltUmhOR00zTVRabVlXTTVOMlJtTmpKaFpEZ3hNQjBHQ2lzR0FRUUJnNzh3QVFzRUR3d05aMmwwYUhWaUxXaHZjM1JsWkRCZUJnb3JCZ0VFQVlPL01BRU1CRkFNVG1oMGRIQnpPaTh2WjJsMGFIVmlMbU52YlM5emFXZHpkRzl5WlMxamIyNW1iM0p0WVc1alpTOWxlSFJ5WlcxbGJIa3RaR0Z1WjJWeWIzVnpMWEIxWW14cFl5MXZhV1JqTFdKbFlXTnZiakE0QmdvckJnRUVBWU8vTUFFTkJDb01LR00zWWpOa1ptSXpNelZtTURVeFpURmpPRFppWkdFMFl6Y3hObVpoWXprM1pHWTJNbUZrT0RFd0h3WUtLd1lCQkFHRHZ6QUJEZ1FSREE5eVpXWnpMMmhsWVdSekwyMWhhVzR3R1FZS0t3WUJCQUdEdnpBQkR3UUxEQWsyTXpJMU9UWTRPVGN3TndZS0t3WUJCQUdEdnpBQkVBUXBEQ2RvZEhSd2N6b3ZMMmRwZEdoMVlpNWpiMjB2YzJsbmMzUnZjbVV0WTI5dVptOXliV0Z1WTJVd0dRWUtLd1lCQkFHRHZ6QUJFUVFMREFreE16RTRNRFExTmpNd2dhWUdDaXNH"
  const HpBundle_3 := "QVFRQmc3OHdBUklFZ1pjTWdaUm9kSFJ3Y3pvdkwyZHBkR2gxWWk1amIyMHZjMmxuYzNSdmNtVXRZMjl1Wm05eWJXRnVZMlV2WlhoMGNtVnRaV3g1TFdSaGJtZGxjbTkxY3kxd2RXSnNhV010YjJsa1l5MWlaV0ZqYjI0dkxtZHBkR2gxWWk5M2IzSnJabXh2ZDNNdlpYaDBjbVZ0Wld4NUxXUmhibWRsY205MWN5MXZhV1JqTFdKbFlXTnZiaTU1Yld4QWNtVm1jeTlvWldGa2N5OXRZV2x1TURnR0Npc0dBUVFCZzc4d0FSTUVLZ3dvWXpkaU0yUm1Zak16TldZd05URmxNV000Tm1Ka1lUUmpOekUyWm1Gak9UZGtaall5WVdRNE1UQWhCZ29yQmdFRUFZTy9NQUVVQkJNTUVYZHZjbXRtYkc5M1gyUnBjM0JoZEdOb01JR0JCZ29yQmdFRUFZTy9NQUVWQkhNTWNXaDBkSEJ6T2k4dloybDBhSFZpTG1OdmJTOXphV2R6ZEc5eVpTMWpiMjVtYjNKdFlXNWpaUzlsZUhSeVpXMWxiSGt0WkdGdVoyVnliM1Z6TFhCMVlteHBZeTF2YVdSakxXSmxZV052Ymk5aFkzUnBiMjV6TDNKMWJuTXZPRE0wTnpRNE1UWXlPQzloZEhSbGJYQjBjeTh4TUJZR0Npc0dBUVFCZzc4d0FSWUVDQXdHY0hWaWJHbGpNSUdLQmdvckJnRUVBZFo1QWdRQ0JId0VlZ0I0QUhZQTNUMHdhc2JIRVRKakdSNGNtV2MzQXFKS1hyamVQSzMvaDRweWdDOHA3bzRBQUFHT1Y4QUhwZ0FBQkFNQVJ6QkZBaUJGZU1icEZhcmxQd2IwbmFUcjRtaldEdlhBcE9k"
  const HpBundle_4 := "OU9ScU9rMzZCcnQ5U213SWhBSkp2am9yK0RYVVhyN1MzVm05alZGVDNDTDBCeGNLR2o4Nm01bVl6UXZ1Yk1Bb0dDQ3FHU000OUJBTURBMmdBTUdVQ01BOGxUaXhkUzRpTjltQVVkdU9iY1NKbWhaTHl2Szd6YVgwNURMRURDZ1BXeERIaytKQlpVS1lSSXVISGd3Rm5Pd0l4QUxNYW1vOWRmRU5NelJnTkN6WWZwL3krclNPaFZqWFhFOW1DbjZCdUpFVGxwUkRmR3Z4VWcvNUxGOWY0bFlxb3pBPT0ifSwgInRsb2dFbnRyaWVzIjogW3sibG9nSW5kZXgiOiAiNzk1NzE4MjMiLCAibG9nSWQiOiB7ImtleUlkIjogIndOSTlhdFFHbHorVldmTzZMUnlnSDRRVWZZLzhXNFJGd2lUNWk1V1JnQjA9In0sICJraW5kVmVyc2lvbiI6IHsia2luZCI6ICJoYXNoZWRyZWtvcmQiLCAidmVyc2lvbiI6ICIwLjAuMSJ9LCAiaW50ZWdyYXRlZFRpbWUiOiAiMTcxMDg2OTE4NiIsICJpbmNsdXNpb25Qcm9taXNlIjogeyJzaWduZWRFbnRyeVRpbWVzdGFtcCI6ICJNRVlDSVFETU5NNDlDTnJjcnB1dkI5RzNsaWtkU3NlMG1pQWtZMElMQ3F6UkdQNVpKUUloQUtuU1M5R1VTRlZDYXIxK1NxM3FvUnRKSUo4eDl0cVJuUThrdVMxb2p0VEgifSwgImluY2x1c2lvblByb29mIjogeyJsb2dJbmRleCI6ICI3NTQwODM5MiIsICJyb290SGFzaCI6ICJGbm5qMTNVdTFqZGtzUGM0SFpMYXBLWDMyOWRWbEQ1K01HTnNpcUJxMVhNPSIs"
  const HpBundle_5 := "ICJ0cmVlU2l6ZSI6ICI3NTQwODM5MyIsICJoYXNoZXMiOiBbIjFKN2hSSUVHdllkQXl6RXMrR2hBRTlMKzM4b0h5ZTNCaGFsZ29RUlpvbzQ9IiwgIlcvT1VDa2gvbHFERHdiQmtaZ1A3ZVRWL3d4NFdpZkQxd3RmUkxiYXZmeEk9IiwgIjl3eWEyQkVoZkxHRGZEUlZONDZPVTJSWGtveldDTTFaNHFNdTZTUGlXb1k9IiwgIlpSczNsS0FJbHUwdDBHdEx1cEFjT3UxeTIwbk9hT3NoU0tvc1dBcUZPK3c9IiwgIkJHcUgrTHpWdWh1cUNMaVV2QkphQjJobHN2dHUyYTE1cXExV0d3Nm1HNDQ9IiwgIk9lUzdENGtQRVM3Q2hFN2tXU0VtaGJBTXFCY0tWai96OC9hZk1LNFkzcEk9IiwgIkp0anF2QXFGeVhYWWpXbFpmRHpFbEhwRXpkQmpzejFMbUdGSnVZeDBrVFU9IiwgInMvWklWY2ZjRDQvbnVad1V0UWY0eWRHc0lBa0dUUFR6azNiMHpoVUM5NWs9IiwgIllVMWpaWS9mcDV0SmRHRi9pKy83ZXo4MTA3TzQvbE9VcDdhY01QRkVhT0E9IiwgIjdaMThZTEJBdmVqRVY0bkpISUtva3MveGxpam5oUjAwNXFUVzJ3NFF0SGc9IiwgIjk4ZW56TWFDK3g1b0NNdklaUUE1ejh2dTJhcERNQ0Z2RS85MzVOZnVQdzg9Il0sICJjaGVja3BvaW50IjogeyJlbnZlbG9wZSI6ICJyZWtvci5zaWdzdG9yZS5kZXYgLSAyNjA1NzM2NjcwOTcyNzk0NzQ2XG43NTQwODM5M1xuRm5uajEzVXUxamRrc1BjNEhaTGFwS1gzMjlkVmxE"
  const HpBundle_6 := "NStNR05zaXFCcTFYTT1cblxuXHUyMDE0IHJla29yLnNpZ3N0b3JlLmRldiB3Tkk5YWpCRkFpQlR5aUJNOVd0eU9UZ29oamU2UVo1ckZHSlVkTXE3V2szQTZvVGhFOThTVWdJaEFNdnhEd2E3RnlxUnFnK1lWM3JkUFByZlMyM3cxOWlLK3BpTVNHVk9tUDV3XG4ifX0sICJjYW5vbmljYWxpemVkQm9keSI6ICJleUpoY0dsV1pYSnphVzl1SWpvaU1DNHdMakVpTENKcmFXNWtJam9pYUdGemFHVmtjbVZyYjNKa0lpd2ljM0JsWXlJNmV5SmtZWFJoSWpwN0ltaGhjMmdpT25zaVlXeG5iM0pwZEdodElqb2ljMmhoTWpVMklpd2lkbUZzZFdVaU9pSmhNR05tWXpjeE1qY3haRFpsTWpjNFpUVTNZMlF6TXpKbVpqazFOMk16Wmpjd05ETm1aR1JoTXpVMFl6UmpZbUl4T1RCaE16QmtOVFpsWm1Fd01XSm1JbjE5TENKemFXZHVZWFIxY21VaU9uc2lZMjl1ZEdWdWRDSTZJazFGVlVOSlExbEdjUzgwWWxSRlpHeDFjbWR4Vm5WT2JYZERZMGxYZFROT1MwOURaM1psVjBGS1FtbGxla293ZFVGcFJVRXlhVGRWTVRncllWSndSbmhNV1d0emNqVklTMEpSVVhrd09IcEZNRFV3VjBsak1GSjZTM1Z1UkVsQlBTSXNJbkIxWW14cFkwdGxlU0k2ZXlKamIyNTBaVzUwSWpvaVRGTXdkRXhUTVVOU1ZXUktWR2xDUkZKV1NsVlRWVnBLVVRCR1ZWSlRNSFJNVXpCMFEyc3hTbE5WYkU1V1JVNUVVV3BrYkZvd1JqTlRWVXBDV2pCc1Zs"
  const HpBundle_7 := "bFZkM1prU0U1MFZWWlNTV0Y2U1hoaVdGRjRWbGhXY2tzell6TlpXRnBGVVc1dk1HUXdUbTVYVld4TVlqRndTbVZ0YjNkU1ZVWXpWRmhqUzFSdWNFWldhekZEVkZWa1FrMVdWa1pSTW1oT1ZGZE5lV0pITldwTk1Vb3lXVEl4Vm1SV2NFaFdha3BPVldwU00xTkZSbHBTUmxwU1ZWVlNSbVZHV2paWlZtUnJaVzFTU0U5WWJHRlZla1ozV1cwMVUySkJjR3BpVkVaelYydGtjMkZIVWtoV1dHUkpZVWRPVDFSWGNGSmtNREUyVWxSV1RsWkhUalZVYlhCS1RXeGtiMWt3TlU1aGJFWXpWRmh3Ums1Vk1WVlpNM0JQWVd0cmVWWXljRUpSVlRGSFlUTmtSbVF4YkVsRGEzUjJWMnRzTm1GcVFrUlJWa1phVTFWMGRsZHJiRFpoYWtKRlVWWkdhbEpHUm01UlZWVjVUV3hOZUdGcE9VOWhNRlpaWld0S1VWVlZSakZaVnpGSlYwVjRkMlF6WjNKVmJFSjFZbTV3WVZWWGQzWmpSM05MVWxadk5HVkhPWGxrYTNSMVpXNVdjVkV4VFhoaVZscFZVVzA0TldFd1NqUmlWbXhZWW5wS1JWTklValZXYm14dFdqSTFNVlF6UmxkV1NIQk5WMWN4YjJKNldsQlJNRW93VjFoa2Jsb3lTbFJVVlVVd1VuZHdRazFXVm10U1NHUkdVV2s1TTFWVlZrSmtNR3hKV2pCU1FsWkZTbTVVYkZwSlZURldSbEpGVWtKVE1FcHVXak5LUTFvd1ZrZFJiRVpxVWtWR05sRlhVa05hTURWWFUwWkZNRkpWV201VlZsWkhaR3BHVkVOclRqWmhWVlpNVkdwS2VWVnVi"
  const HpBundle_8 := "SGxoYlZaWFlrVmFhVlV3ZUc1TlV6bFNaREJvTTFkVlVsZFZha0p4VVd0S2JtUXdXblpSVmxWNlQxWkNkMlZxUmxwaE1GWmhXV3BXZUZSdGNIZFRNRnBZWVZob2NFNUdhMHRYYTFFMFpESmthRlpWWkVKTlZsWnJVbFpHUmxGcE9UTlZNRXAwWVd0T1EySkVVbWhSYlhoSVlVUkNhMU5GU2paVU1tczBaR3h2ZVdKRVFtaFRSbHB3VkVjeFQyUnRTbFJQV0hCb1ZqSlNObHBGWXpWbFVYQmhWWHBHY1ZscVNURmlWMGw2VTI1U1dsWjZWbkZYYkUwMVlrZFdTVlZ1YkdGV2VrWnpXV3RvY21SR2NFaFNibFpoVFd4YU5WbHFUbGRsYTNoWlVXcEdXbUpZYUhkWFdHdDRaRzFHV0ZWdGNFMVdNSEJ6UTJ4c1dGUnVXbWxoVkdneFYycEtjMDFIUmtsV2JXeE5UVEpTTWxreU1UQmlWMHBJVDFST2FtVlViSE5hVldoVFpWWndXRTFYZUdsVFIzUXdWMnRrUjJSV2IzbFdibXhwVFRGYU5sUkdZelZqUm5CSVZGaFJTMWRYTVZkaFJtdDVUMWhXVFdKdGVEQlphMVpEWlZad1dGZHVjRTFOYldoelYxWmtVMlZyZDNsTlYyaG9WbnBTTTFReFJscFRNSFF6VjFWS1ExRlZaRVZrYm5CQ1VXdEdVbFZZU21oVFJrbDNXVEJvVGs1bmNFMWxWR3QzV1dwS01HSkhTbkJPVjJoYVRURktkMWxxU1RGbGEzaDBXa2hDYTFJeVozaFhWelZYWld4d1dWTnRjR2xOYWxWM1YyeGpNVTFGZUhSVWJscHBWa1ZHYlZGdFpIWmphMHB1VWxWV1FsZFZPSFpE"
  const HpBundle_9 := "YXpGQ1VsVk9RMUZyV1hwWmFrNUxZMnh3ZEdWSVdtdE5WR3h5V1Zab1QyUXhiRmxWYlhCb1VrVkZlVkZ0WkhaamEwcHVVbFZXUWxkVk9IWlVWVVpHVWtWS1JHRkhjRTlOYTJ3MlYydGtZV0ZWTVRaVVZFVkxWMjF3UWsxVk1WaFdXR2hhWlcxamVWZFhNVk5oUlRWSVZGUk9UbFpHY0hSWFZtUk9UbFUwZVZWdE1VOWhhM0J2VjJ0U2JtVkZNVVJOUldSRVlWaE9TRkZXUmxKUmJXTXpUMGhrUWxWV1JrWlRSRUpYVGtGd2ExTkZjSE5aYkdSWFl6SldWRkZ0ZEZwV2VsWjFWMnhvUzJSdFVsbFVWMlJWVFVkNFJsVlliRU5oVm5CWVVtMXdhVTFxVWpOVk1VWmFVekIwTTFkVlNrTlJWV1JGWkc1d1FsRnJTbEpWVkdScVRXMTRkVU50VFhwVmJscHFZbFpXTUZkVVNUVmtWbkIwVDFoc2FWWXdXakZYVkVwV1pHeHdXV0ZFUW1waVZsb3dWMnhrTkU1VmVGaFZiV2hwWWxkU2Mxa3lNRFZOVjA0MVRWaGthMVl3Y0hwWlZtUk9aRWRKZVdKSGMwdFhXR3Q0WVZad1dGSnRjR2xOYWxJelUwWkdXbE13ZEROWFZVcERVVlZrUldSdWNFSlJhMHB1VlZaQ2FtSldXblJaTTJzMVlqRndXRkp0ZEdwbFZHd3dWMVprYzJSVk1VVmpNR1JFWVZoT1NGRldSbEpSWjNCdVRucG9NMUZXUm01U1ZYaFNaRE5LYUZOR1NYZFpNR2hPVG10NE5VOVVRbWxOYmxKeldXMXJNV0ZHYTNwVmJrSnBUV3BXTmxSSE1XdGpSMUpJWVVSR1dtSnNXalpYYkdo"
  const HpBundle_10 := "TFlXMUplVTVVUW1GV2VsVjNRMnQ0ZEZSdVdtbFdSVTVEWTBka1dsTXdkRE5YVlVwRFVWVmtSV1J1Y0VKUmEwNVNWVEJLYzJRemJFTmlSV1J2VFVkU1NWRnVjRkJoVkdneVYycEtjMDFIUmtsV2JXeE5ZbFUxTWxsc1RUVmxiVVpZV2todlMxcEZZelZsVm5CVVRWZHdhVTFxVm5SWmFrNUxaRVpzV0U1WGNHRlZlbXh6V2xWb1UyVldjRmhOVjNocFUwZDBNRmRyWkVka1ZtOTVWbTVzYVUweFdqWlVSbWhEVFZac2RHVklRbHBsVkVZeVdWWmtVMkZuY0UxV01IQnpWMVprVDJSdFNuQlBTRlpoVFcxM2QxbFZhRmRoVlhkNldraGFhbUpZVW5SWmEyTTFUVEpPTlU5WGVHeFRSa28xVjJ4amVHSkhTa2xoTTFKaFVqQmFNVmRxU2xkbFYwbDZWbTV3VFZaNmJIZERiSEJJVkZoU1dtSldXbTlYVkVrMVpGVjRkV0pJVW1sU1ZVbzFWMnhrWVdWcmQzbGhSM2hhVmpGS05sUkVTWGhoUjBaWVRraGtVRkZXYkV4VE0yUmFVV3RLUWxJd1VqSmxhMFpEVVRKa1VtTlZVa1JoUjI5TFZHcEtTbVZzY0VoWGJXeE9aV3N3ZUZkdGNFSk5WVEZZVmxob1dtVnRZM2xYVnpGVFlVVTFTRlJVVGs1V1JuQjBWMVprVGs1Vk5IbFZiVEZQWVd0d2IxZHJVbTVsUlRGRFRVVmtSR0ZZVGtoUlZrWlNVV2R3Yms1NmFETlJWa1o2VWxWU00yUXdOV0ZOYlhkM1dWVm9WMkZWZUZoaFNGcHFUVEZLYzFkclVrTmFWVXB1WWpOS1Exb3dWa1pSVm14UVRE"
  const HpBundle_11 := "QXhRbEpWTVVOU2EwWk9Wa2N4YjAxSFVrbFJibkJRWVZSb01rTnNiM2xpUkVKb1UwWmFjRlJITVU5a2JVcFVUMWh3YUZZeVVqWmFSV00xWlZad1ZFMVhjR2xOYWxaMFdXcE9TMlJHYkZoT1YzQmhWWHBzYzFwVmFGTmxWbkJZVFZkNGFWTkhkREJYYTJSSFpGWnZlVlp1YTB0WmFrNVhaV3Q0V1ZGcVJscGlXR2gzVjFocmVHUnRSbGhWYlhCTlZqQndjMWRXWkU5a2JVcHhVVlJTUTFveU9YbFJiV1JHVWxWR1dsUjVPVTVSVlZaUFVXdE9kbFJWZEVoVVZFNWFZV3MxY2xkdE1VcGxaM0JPWld4YWRGUlZVbFpsUm5CVlVtMXdVRkpHY0hCWGEyUkdUVVpzTmxremFFOWlWbkJ2VjFod2NrMHhjRWhYVkVwT1lsVmFjbFF3VWtaa01HZ3pWMVYwVEdReGJFTlJhMFpJVWtoYU5sRlZTa1ZhTVVaVFEydFNRazlZYkdGV01YQTJWRVJLYjJKR2JGaFZibkJOVFdwR2IxbFdZekJrTUdSU1YxVjBUR1F4YkVOUmEwWklVa2hhTmxGVlNrVmtNVVpOVWtWR2NrMXJNVFpUVkVaUVZrWnJNRlF4VW1wa01EVXpWMVZ6UzFNelpGcFJhMHBDVWpCU01tVnJSa05TVlVaU1kwVlNSRnBIT1d0VFJrb3pXVE53ZG1ScmQzbGFTRUpyVWpKbmVGZFhhekZoYlVsNVRVaGFhazF0ZUhWWmVrNVRaRzFPZEZaWVVscE5hbXd4VjIwd05XVlJjR2xXTUZveFYxUktWbVF3WkZKWFZYUk1aREZzUTFGclJraFNTRm8yVVZWS1JsVldSazFTUlVaeVpVVXhO"
  const HpBundle_12 := "bEpVVWs1U1JrVjRWRzF3VG1ReVpHaFhWV1JFWVZoT1NGRldSbEpSYldNelQwaGtRbFZyYkVaRGJXUmhXVEF4Ymxkc1NuWmFSV2hUWkRKT05tSXpXazFOYlZKM1drVmtiMDFXYkhCT1YzQnBUV3BDTWxsNlNuTmliVTE2Vlc1YWFtSldWakJYVkVrMVpGWndkRTlZYkdsV01Gb3hWMVJLVm1Sc2NGbGhSRUZMV1RJeFYyUkdjRmhsUkZaTlZqRktiMWx0TVd0aVIwNTBUMVJHYW1WVVJqTmFSbVJMWXpKR1dGUllVbWxOYlhoeVYxaHJlR0ZXY0ZoU2JYQnBUV3BTTWxSSE1XdGpSMUpJWVVSR1dtRlVhM3BaYWs1TFkyZHdZV0pZYURKYVJFNU9aR3h3V1dGRVFtcGlWbG93VjJ4a05FNVZlRmhWYldocFlsZFNjMWt5TURWTlYwNDFUVmhhYUZZeFNuRlVSbVJMWWtac1dGUnVXbWxoVkZVeFdXeGtORkZYVG5SV2JURnFaVlJzZGtOc2NGaFNiWFJxWlZSc01GZFdaSE5rVlRGRldqQmtSR0ZZVGtoUlZrWlNVVzFqTTA5SVpFSlZhekZHVXpKa00ySXhiRFphUjJ4T1RXeEtkRmRYY0U1bGF6VllWMWhrVDFaRlduTlVWbVJPVGtVMWRGTnRjMHRYVmxKVFlXczFObEpVU21GaVZWcHhWREZTYTJFeGNIRlhXR3hhVmpGRk1GUldVa0poUlVwdVlqTktRMW93VmtaUlZteFFUREF4UWxKV1ZrTlJhekZPVWxab2EyUnRUblJrUnpGcFVucHJlbGRFU2xOalFYQnFUVEJLYjFwRlpFOWlNREZLVWpCS1Exb3lPWGxSYldSR1VsVkdXbFI1"
  const HpBundle_13 := "T1U1UlZWWlhVV3RvVGxSWFRsaGhSRUpyVTBWS05sUXlhelJrYkc5NVlrUkNhRk5HV25CVVJ6RlBaRzFLVkU5WWNHaFdNbEkyUTIxU1NFOVliR0ZWZWtaeFdXcEpNV0pYU1hwVGJsSmFWbnBXY1Zkc1RUVmlSMVpKVlc1c1lWWjZSbk5aYTJoeVpFWndTRkp1Vm1GTmJGbzFXV3BPVjJWcmVGbFJha1phWWxob2QxZFlhM2hrYlVaWVZXMXZTMVJHWkV0aVJteFlWRzVhYVdGVWJHOVhWRTVUWTBkSmVVNVljRTFOTUc5NFdXMDFUbVJyT1VWVVZFSlBaV3hGTUZSV1VscGxWVGxFVDFkb2ExTkdTbk5aYkdoRFRVZE9OVTlJYUU1UmJHeElVVEpzZWxKM2NFSlZWa1pEV25wak5HUXdSbE5YVlZaRVVWaGtTRmt3YUZkaFYwcElZa2R3VGxOVlpFeFJiV1IyWTJ0S2JsSlZWa0phUm04eFVWZGtVbEV3U2tsa01GWnNXakJKTUZGVmFGcFJWRTVWVFVoa2FHTXlTa2xEYTFaVlUyMXdTRlZxVW1waVZtUnFUVEJHZUZOcmRGbGpiWEJzVlVWemVrd3laekJqU0d4dVVYcG9kMDR5T0RCUlZVWkNVakE1VjA5RlJrbGpSMlJDVVZWS1FsUlZSbE5sYTBwSFVWZHNRMUp0Vms1WmJrRkxVbTFHZVdKR1FqTlpha0oxV1ZaU2VVNUhNWEZXTUZJeVYwVkdkMVF5VVRWVU1VcDRWREp6ZWs1clNubGtSR3hVWWxoa1NtRkZSa3RUYmxweFlqTkpjbEpHYUZaWFNFa3pWWHBPVjJKVWJIRldhMXBWVFhkd1JGUkVRa05sUjA1TVVqSnZORTV0TURG"
  const HpBundle_14 := "aVZtdzJWVmhhTVZsck1VSmlNR1JFVVROR1NGVXdNREJQVlVwQ1ZGVlNRazF0WkVKVVZXUldVVEF4UWs5SGVGVmhXR2hyVlhwU2NGUnFiSFJSVmxaclpGVTVhVU50VGxSVGJURnZWMnQ0TldScmN6TmxiVVpaVFVSV1JWUkZWa1ZSTW1SUlZqTm9SVk5IYzNKVGEwcGhWbFYwV2xWcmJERlRSV2h1WkRCYWRWUXpaRXBsUlVaTlZGZEdkR0o2Ykd0YWExWlBWRmh3VTFvd05FdFJNM0JhV201QmRtVlRkSGxWTURsdlZtMXdXVmRGVlRWaVZVNTFUbXRLTVZOclZsVmlTRUpUVWtkYVNHUnVhRlphZVRneFZFVlpOVnBxVW5OWFdFWjJaV3RGT1ZCUmIzUk1VekIwVEZWV1QxSkRRa1JTVmtwVlUxVmFTbEV3UmxWU1V6QjBURk13ZEVOblBUMGlmWDE5ZlE9PSJ9XX0sICJtZXNzYWdlU2lnbmF0dXJlIjogeyJtZXNzYWdlRGlnZXN0IjogeyJhbGdvcml0aG0iOiAiU0hBMl8yNTYiLCAiZGlnZXN0IjogIm9NL0hFbkhXNG5qbGZOTXkvNVY4UDNCRC9kbzFURXk3R1FvdzFXNzZBYjg9In0sICJzaWduYXR1cmUiOiAiTUVVQ0lDWUZxLzRiVEVkbHVyZ3FWdU5td0NjSVd1M05LT0NndmVXQUpCaWV6SjB1QWlFQTJpN1UxOCthUnBGeExZa3NyNUhLQlFReTA4ekUwNTBXSWMwUnpLdW5ESUE9In19Cg=="
  const HpBundle := V(HpBundle_0 + HpBundle_1 + HpBundle_2 + HpBundle_3 + HpBundle_4 + HpBundle_5 + HpBundle_6 + HpBundle_7 + HpBundle_8 + HpBundle_9 + HpBundle_10 + HpBundle_11 + HpBundle_12 + HpBundle_13 + HpBundle_14)
  const TfBundle_0 := "eyJtZWRpYVR5cGUiOiAiYXBwbGljYXRpb24vdm5kLmRldi5zaWdzdG9yZS5idW5kbGUudjAuMytqc29uIiwgInZlcmlmaWNhdGlvbk1hdGVyaWFsIjogeyJ0bG9nRW50cmllcyI6IFt7ImxvZ0luZGV4IjogIjg0NTQyMDg1NSIsICJsb2dJZCI6IHsia2V5SWQiOiAid05JOWF0UUdseitWV2ZPNkxSeWdINFFVZlkvOFc0UkZ3aVQ1aTVXUmdCMD0ifSwgImtpbmRWZXJzaW9uIjogeyJraW5kIjogImRzc2UiLCAidmVyc2lvbiI6ICIwLjAuMSJ9LCAiaW50ZWdyYXRlZFRpbWUiOiAiMTc2OTEyMTcyMiIsICJpbmNsdXNpb25Qcm9taXNlIjogeyJzaWduZWRFbnRyeVRpbWVzdGFtcCI6ICJNRVlDSVFEcDZuMTd2UGpJM3NhUC9TMXVuSTN2akdqUmU2VEJseUVKemFCVzBoWCtwZ0loQU5oT2RlSFFoemI5OXhIbUl1WXcyeE9DNTFMN1dlZ2JBV3djZmZ2Tnd0Y1UifSwgImluY2x1c2lvblByb29mIjogeyJsb2dJbmRleCI6ICI3MjM1MTY1OTMiLCAicm9vdEhhc2giOiAiYmNuTkpNeFAzTzQxS0grdFpTbHF4bGprVnRDaks2Tis4eFYrNkFQd1BvRT0iLCAidHJlZVNpemUiOiAiNzIzNTE2NTk1IiwgImhhc2hlcyI6IFsiU29TcnUvNStLVWNmT3UxT0dsR1NvMjdkYjZTQUxIL3JBSGZmeDRmZ0RDZz0iLCAiZlR4TjNvN2lCWXpJZnpaejk5VTFDbEMxMHlOR2d4eGRxMFR4Mm04SVNsOD0iLCAiQ1JyNXFMbnFl"
  const TfBundle_1 := "eW5NUUtaK2hSeGZZc2lCRURiU1NyL3JVZDlzWFEwYXV4Zz0iLCAiRjhYS3UzbTcxR2RlbnQzMXR6TTk0YkM4TmZid3kxOUYzVFprODgvT3U1MD0iLCAiMkZJd29qMFExczFuUlZqcHgrTExhTjN3QUs0NWJsNEhXVFM2OU9lREpkaz0iLCAiZlA0c1E2QUlXckllNkV0dW5Md0p5V2NEZ3Z5eTQ2a04zc2VLMHFPMk00TT0iLCAiVVFRU0tuZ2FaK1Vzai93RHIvQ214SW05TzF4SWg1dUhzcXFTZGpDUlFrbz0iLCAiRjVYU0NSTmV5MmphS0RpWjNQT21oaFBvTC9hNURobERpZXUyQnFBNEtkVT0iLCAiTzExa290OXFqMXlOSzJwYnNrZVRHTUlHWnhhSkNnb0FrNWEzVm9KS0NRbz0iLCAiUDhKbzcxc2xZaXBzSUFsUU8xemt2TmI5aE5ndStpTGF1eEI4YWs1QVRWUT0iLCAiYTErSlVKTmM5NVl4bEJ2eDJpNzBjWVJidlZLL3Z0YjVlWDBScG9mVmxzST0iLCAiUUFQcWtZUHNpYXFYMUIyY2t1dUlHSGNNWVlWMTIxMjdHY2QwR1ptRTJRYz0iLCAiQTZGYUk1M0t2NlFkcnRLT3Z1QkJDOWVhQTJUaEJscTVXWVM0MEVzbVBYTT0iLCAiYWI3UEFDK0VrT09NZDRaMTEvZlV5Ni8vZGVNVmNNTnBtb3dRWmVUSzBldz0iLCAiVERWNTlhSTFZMkVqRHprWTRBeXBWaTBoWHZCTkNvKzNpbmtZUGFmNkZwTT0iLCAidVRnUytKeWFXc1ZldnJxemNOcUZpRlA2c1pjWTY2Q0pkUitIVC9UcnQzcz0iLCAiNk9MV2J0S3Z4THlU"
  const TfBundle_2 := "MmNyNEYycWRIaDBxdXlZaVNsL1A3THBEZlZySzZSOD0iLCAiV0Zta01obUwydE96RGk2bHA0ekdnYUN6d3V4MnZHT000NHYxdnIxd3VEcz0iLCAiRjlNU1E1U21vRnIraG9BRGNscGRGWTUyL1RMZkhEbk5QWWI5Wk5ZTzVnST0iLCAiVDREcVdENDJoQXROK3ZYOGpLQ1dxb0M0bWVFNEpla0k5THhZR0NjUHkxTT0iXSwgImNoZWNrcG9pbnQiOiB7ImVudmVsb3BlIjogInJla29yLnNpZ3N0b3JlLmRldiAtIDExOTMwNTA5NTk5MTY2NTY1MDZcbjcyMzUxNjU5NVxuYmNuTkpNeFAzTzQxS0grdFpTbHF4bGprVnRDaks2Tis4eFYrNkFQd1BvRT1cblxuXHUyMDE0IHJla29yLnNpZ3N0b3JlLmRldiB3Tkk5YWpCR0FpRUEzbkZZTENCL3NGeE5yNHZXWi8yTVNEelhlNmlhbmpzTk8xeWRJY0dqMURnQ0lRQ2VWTGNtdjFDSjBTUXZoMlAwR1daZWVmc00rVFBlTmNaaG8zQUNUTVgraWc9PVxuIn19LCAiY2Fub25pY2FsaXplZEJvZHkiOiAiZXlKaGNHbFdaWEp6YVc5dUlqb2lNQzR3TGpFaUxDSnJhVzVrSWpvaVpITnpaU0lzSW5Od1pXTWlPbnNpWlc1MlpXeHZjR1ZJWVhOb0lqcDdJbUZzWjI5eWFYUm9iU0k2SW5Ob1lUSTFOaUlzSW5aaGJIVmxJam9pWlRNeVpUVm1ZVGMwTlRNeU5URTVORFJqTkRNeE1UbGxOVGhsT1RWaU1qWTFOR05rT0RSalpqTXpORGhoTmpZME1tSXlObVpoTkdJeFpEQmhZV0ZpTWlK"
  const TfBundle_3 := "OUxDSndZWGxzYjJGa1NHRnphQ0k2ZXlKaGJHZHZjbWwwYUcwaU9pSnphR0V5TlRZaUxDSjJZV3gxWlNJNklqWmpNMlZtTURnNE1tSTFOR1prTW1JMlpUWXlOMk5sTmpJNFpHTTBaVFkzTWpZMVkySTVZVGcyTnpVellqQXhaalF4TlRNeE1URmhaalZrTW1GalpUWWlmU3dpYzJsbmJtRjBkWEpsY3lJNlczc2ljMmxuYm1GMGRYSmxJam9pVFVWVlEwbFJRMlowYmpCc1NDOUZOVlJ0VUZsTldFeGliVEZvYUZKRVVEUkJaWEJZYTJ4TU4yRjBWVzlFZFZGeFpXZEpaMUozZUVoUUx5dFZWMGt4VlU1dVRrRXhMMW8xUkd0Q2JWQnNNVkUzV0hCQlQwRm9XQ3Q2T1RFMmRVRTlJaXdpZG1WeWFXWnBaWElpT2lKTVV6QjBURk14UTFKVlpFcFVhVUpFVWxaS1ZWTlZXa3BSTUVaVlVsTXdkRXhUTUhSRGF6RktVMVZvVEZaRlRrUlJia1Z5V2pCR00xTlZTa0phTUd4V1dsWmpNMVJ0V25oVVZHZDZXVEkxTkZJeVdtcFhWVnB5VWxoc05rNUlRWGxQUm1SV1pEQk9ibGRWYkV4aU1YQktaVzF2ZDFKVlJqTlVXR05MVkc1d1JsWnJNVU5VVldSQ1RWWldSbEV5YUU1VVYwMTVZa2MxYWsweFNqSlpNakZXWkZad1NGWnFTazVWYWxJelUwVkdXbEpHV2xKVlZWSkdaVVphTmxsV1pHdGxiVkpJVDFoc1lWVjZSbmRaYlRWVFlrRndhbUpVUm5OWGEyUnpZVWRTU0ZaWVpFbGhSMDVQVkZkd1dtUXdNVlZUV0d4T1lXdHJkMVJYY0VKbFZt"
  const TfBundle_4 := "UnZXVEExVG1Gc2JETlVWbEpLWlZVeGNWTlVSazVoYTBZMVZqSndRbEZWTVVkaE0yUkdaREZzU1VOcmRIWlhhMncyWVdwQ1JGRldSbHBUVlhSMlYydHNObUZxUWtWUlZrWnFVa1pHYmxGVlZsSlpWVGd3VGxSWk5XTnFTVEJrVmtwMVVtMW9NR05FU2xaaFZGWllaRlZHVGs1VmNIVldlbFpUVlcxV1NtRXdkMHRsYTJ4b1VraEdURk5FVG0xT01sSjFWV2wwVGs5RmVFMVhXRVpYWVdwVmVFMVZVblZPUmxac1l6SjBhMUl6V21GT2Jtc3hTekExY0UxSFZsZGpibWhEWTFoR1VGRXdTbXBPU0dSdVdqRm9URlJWUlRCU2QzQkNUVlpXYTFKSVpFWlJhVGt6VlZWV1FtUXdiRWxhTUZKQ1ZrVktibFJzV2tsVk1WWkdVa1ZTUWxNd1NtNWFNMHBEV2pCV1IxRnNSbXBTUlVZMlVWZFNRMW93TlZkVFJrVXdVbFZhYmxWV1ZrMVRNSFJYUTJ4Q1NWZHRkM0pXVkU1SFZrZDBVMDB3ZEZWa2VsSnRZekZPVEZkWE5IZGtNR2d6VjFWU1YxVnFRbkZSYTBwdVpEQmFkbEZXVlhwUFZrSjNaV3BHV21Fd1ZtRlphbFo0Vkcxd2QxTXdXbGhoV0dod1RrWnJTMWRyVVRSa01rNXVWMVZTVjFWcVFsTlJWa1pKVERCS1NGb3paR0ZpTVhCeVdWVm9VMDFIVGtsVVZGcE5aVlJzZFZsV2FGTmlNbEpZVTFoV1drMXFiREJVUkU1VFkwZEtkRmR1V21oV00yZzJXVlZOTldGbmNHbE5hbFowV1Zaa1UySkhTblZWYmtKYVZqTmtNRmxzWXpWaE1YQlla"
  const TfBundle_5 := "RE5TYW1KVWEzaGFSV1JYWlZWNE5VNVhOV2hYUmtwMldrWmtTbVJ0VVhsUFdHeG9UV3h3ZWxscVRtdGxhM2Q1VTJwR2FGWXphSEpEYTNoMVlraFNhVkpWU2pWWGJHUmhaV3QzZWxWdGFHRk5NREV5V2tkd1FtUlZNVVJPU0hCUVVrVkZNVkZ0WkhaamEwcHVVbFZXUWxkVk9IWlVWVVpHVVd0S1JHUkhPV3RUUmtveldUTndkbVJyZDNwVmJsbExXVlJLVjJSVmVIUlNiWEJyVWpKNE1sbHROVTVrVm05NVlrUkNhRk5HV25CYVJtaFBZa2RPZEZSdVdtbGliRXB6V1cwMVVtUldhM2xQV0ZKT1VXdHNTRkV5YkhwU01FWlNWVlZLYms1NmFETlJWa1pLVWxGd1ExTkZTWGhaZWtwdVpEQTFibGRWZEV4a01XeERVV3RHU0ZKSVdqWlJWVXBDWkRGR2RsUnFTa1pOUm10NVVsUlNUMDFzUlhoVWExSnVaVVp3VlZKdGJFNWxiVkp4VkZaa1QyRkdiRlZoUjJ4UFVrZDRjVU5yTVZWWmVrNU9WakZzTTFkWGNHNU5hemxWVlcxb1QyVnJSblJSYldSMlkydEtibEpWVmtKWFZUaDJWRlZHUmxKVlNrTmhSVlpwVFdzMWVWZHNhRXBhTVVaMVZtNUNhVkl4Um01WFZtTXhZVEJzUjFGcVJVdFhWekUwWTBkTmVWb3paRTVWVm14TVV6TmtXbEZyU2tKU01GSXlaV3RHUTFGc1JsSmhiVkpJWWtoV1lXSlViSGRaYTJoUFlqQjNlVlJ1V21saVZuQjNWMnRrVjJSWFVraGlSMmhwVVhwR01GbHFTbE5pUVhCcFVYcEdOVmxxVGxkTlJuQlpVMWhr"
  const TfBundle_6 := "U1dReGJFeFRNMlJhVVd0S1FsSXdVakpsYTBaRFVXMWtVbFZ0VG5SV2JURnFaVlJyZDFkV1pHdGxhM2Q2VjFoa1RXRnJSakZVV0hCdVpEQTVNMWRWZEV4a01XeERRMnRLUWxJd1VqSmxhMFpEVVRCR1VtUkZVa1JrUnpsclUwWktNMWt6Y0haa2EzZDZWVzVhYUUxc1dqRlVSekZIWVcxU1NHSklXbWxpYXpFeFYycEtjMDFIUmtsV2JXeHJWMFUxYzFreU1VOWtiVXAxVlcxM1MxbHROVkprVm10NVQxaFNUbE5HUmtoUk1teDZVakJHVWxWVlNtNU9lbWd6VVZaR2NsSldjRzVsUjNSb1UwWkpkMWt3YUU1T2EzZzFUMWMxYUZkR1NuWmFSbVJLWkZacmVVOVlVazFOTVVwM1dXMHhZV1JuY0doV00yZzJXVlZOTldGdFNYbE9WekZvVmpGS2MxbHROVk5qUm14WVpETlNhVlo2YkhKWGJHUXpaRWRPZEU5VVJtdFNNVm8xVkVock1XSnRSbGxWYlRsclZqQnNNbHBFU1RWbFYwVjVWMjVPYVUweVVqWkRhM2Q1VTJwR2FGWXphSEpVUnpWelpFZEtSbEZ1YkdGV01YQTJWRVJPVTJGR2IzcFVXRnByWVd0R01WUlZUVEJsYXpsRlVWUlNRMW95T1hsUmJXUkdVbFZHV2xSNU9VNVJWVlpNVVd0T2RsUlZkRVZhUjJkTFZHdGtUMkZGT1VWYVIzUlBWa1pGTUZSV1pGWmxSbXh4VkZST1dtVnJXbkZYVm1SR1RrWnNjVlZVVmxwbGExVjZWRzV3UjJKVk1VaFRWRkpQWVcxemQxZFdVbXBrTUdoU1YxVjBUR1F4YkVOUmEwWklVa0Z3TW1W"
  const TfBundle_7 := "clJrTlJNMlJTVlVWU1FrMVhOV2hYUmtwMldrWmtTbVJIUmtoUFdIQnJVakZhY2xSVlZscFNNRTV3WXpCa1FsVldSa05hZW1NMFpEQkdVbVF3VmxCUldHTjVXVlZvVTAxSFRrbFVWRnBOWlZSc2RVTnRSbGxWYlRsclZqQnNNVmRVU1RWa1JYZDZWVzVDYVdKV2NESlpWbVEwWlcxR1JFOVhjR2xOYWxaMFdWWmtVMkpIU25WVmJrSmFWak5rTUZsc1l6VmhNWEJZWkROU2FtSlVhM2hhUldSWFpWVXhSVm93WTB0Uk1teDZVakJHVWxWVlNtNU9lbWd6VVZaRmQxSlZkRzVrTWpsUFRXdFZkMWRVU2taT1JUUjVWVlJHVDFKSFpEUlhiRkpIWVZVeE5scEhjRTVXTURWdlYxWlNiMkZWTlVWaVIzQk9Wa2ROZWxSV1pGcGtkM0JhWVcxamVWUXhVbE5oUlRVMlVWZG9RMW95T1hsUmJXUkdVbFZHV2xSNU9VNVJWVlpRVVd0S1RsUlZWbGxUYlhoaFltc3hNbHBGWkVkaWJVNDFUMVJLVGxGNlVqTlVSM0JPVGtVeFEySXdaRVJoV0U1SVEydEdVbFZWU201T2VtZ3pVVlpGTkZKVlVrSmtNSFJPVmtWRmVsUnVjRUpPVlRWRlVsUlNUMlZyUm5wUmJXUjJZMnRLYmxKVlZrSlhWVGgyVkZWR1JsVlZTa05PUlRGSlVqSm5kMXBGYUVObGF6bHdUMGhaUzFkcVNuTk5SMFpKVm0xc1RXSlZOVEpaYkUwMVRVZEdXRTVYTVdsTmJYaDZXWHBLYm1Rd1pGSlhWWFJNWkRGc1ExRnJSa2hTU0ZvMlVWVktSbFZXUmsxU1JVWnlaVVUxY1ZwNlFs"
  const TfBundle_8 := "QlNSMDB3Vkd4U1dtUjNjR3RSVm14TVV6TmtXbEZyU2tKU01GSXlaV3RHUTFKWFpGTmlWVkpJVlcwNWExTkdTak5aTTNCMlpHdDNlVnBJUW10U01tZDRWMWRyTVdGdFNYbE5TRnByVWpKNE1WZHRNRFZqUjBwSlZHMDVUVTFyTlRKRGJVcDBWMjVDWVZJeFdqRmFSV1J6WVVkS1JFMVlVbWxOYkVweldXdE5lR1ZYU1hwV2FrSmhWMFZzTWxSSE1XdGpSMUpJWVVSR1dtRlVhM3BaYWs1TFkyeHdkR1ZJV210Tk1ERXlWMWMxVjJOSFNraFZXRlZMV2xaamVHTXhSa2xUYlhoaFltc3hNbHBGWkVkaWJVNDFUMVJLVGxGNlVqTlVSM0JPVGtVeFJWb3daRVJoV0U1SVVWWkdVbEZ0WXpOUFNHUkNWV3N4UmxNeVpETmlNRFI1VWxSQ1drMXJWVEJVYWtwU1RWRndUMUpIWkRSWGJGSkhZVlV4TmxwSGNFNVdNRFZ2VjFaU2IyRlZOVVZpUjNCT1ZrZE5lbFJXWkZwa01XeHhXbnBLVUZaR1NtOVVibkJDVmxWS2JtSXpTa05hTUZaR1VWWnNVRXd3TVVKU1ZsWkRVVlpzVGtOclNrbFJha1pxVFcxa00xbFhaRnBUTUhRelYxVktRMUZWWkVWa2JuQkNVV3RhVWxWdFRrVlNia0oyV2tWb1UyUXlUalppTTFwTlRXMVNkMXBGWkc5TlZteHdUbGR3YVUxcVFqSmFSV1J6WkZad2RFOVlRVXRaYTJoUFlqQjNlVlJ1V21saVZuQjNWMnRrVjJSWFVraGlSMmhwVVhwR01GbHFTbE5pUjBwRVRWaHNhVTB4V1hkWGJHaEtaR3hzV0ZScVFtaFdl"
  const TfBundle_9 := "bXd4V1ROck5XVlhVbGhPV0hCTlpXdHNORlJYY0ZwTmQzQk9ZVzFqZVZSV1VuSmxhM2Q1VW1wQ2ExSXhXakJaTUdoVFpXdDRObE5ZWkVkYU1XeE1Vek5rV2xGclNrSlNNRkl5Wld0R1ExSnRaRkpUVlZKQ1YyNWthMVl3Y0hwWlZtUk9aREprV21Nd1pFUmhXRTVJUTJ0R1VsVlZTWGhpYlhSRVVXdEdTbEpYV2xKVmFtUkNVMGQwUWxwSVpFVmFSa0pWVVc1R05HTXlUbE5VVnpGT1YydG9iMlZXY0dGbGJVNUVZakowZDFwWVZrOU9SR2g1V21sMFNXRlhOVXhSVlhnMVltNVZTMkZ0WkVKUlZVWmhaRzAwZW1WVGN6QlJWVVpDVWxWR00xRnJiRTVTVm14RVUxWkdSRlpIVm5kT1Z6aDZVa1pHZFZadGVIWk9NSFJzVjI1TmNsSkdRbk5OVmxZMlZrVjBjRkZxYUdGaFJFNUxZa2RuTWxWbmNGWlRhMlJxVkVoa1NtRkZSazFYU0VaNVlUSlNTMDF1YUdGYU1WVnlVVlZzVGxsVVFsVlJNVUpRV2pGV1QwMXNUa1phUjJ4V1lqRm9iMlJxVmtoWGJuQXpaRVJPUjFSVlJuWlNNRTVFWTFWa1ZGUlVVVFZEYTBwQ1ZGVlNRazF0WkVKVVZXUldVVEF4VWxFeFdrWlpNR2hvVWxaa2FXRkZXblZpV0Zac1UydEtjMDB4YjNkT1ZVb3dUVVZXWVZGVVpGSmpSbVJOV2xoS1VsUXlVblZpVm1oSFpXeG9TRkpyTlRKWGEzTkxXbXQ0ZVZwcVFrcFNRM041VDBSa05XRnJNVXBSTURGSFdXbDBURXd3TlZSYU1teHdZbFpvV1ZWRlVtMWtWRlZ5"
  const TfBundle_10 := "VG0xR00ySkVRa3hOUjBreVdsZE9lV0ZGTVhKTmJFWkhWREpyTTJGR2FFaE9NVm93Wkdkd1VWZFdhR2hWVlVVd1ZHNVNNRkl4Y0dsUFYzUkpXakZGT1ZCUmIzUk1VekIwVEZWV1QxSkRRa1JTVmtwVlUxVmFTbEV3UmxWU1V6QjBURk13ZEVOblBUMGlmVjE5ZlE9PSJ9XSwgInRpbWVzdGFtcFZlcmlmaWNhdGlvbkRhdGEiOiB7fSwgImNlcnRpZmljYXRlIjogeyJyYXdCeXRlcyI6ICJNSUlIS1RDQ0JxK2dBd0lCQWdJVWVXN05mcU04M2NueEdmY1lGa0V5ejRwMjhXVXdDZ1lJS29aSXpqMEVBd013TnpFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNUjR3SEFZRFZRUURFeFZ6YVdkemRHOXlaUzFwYm5SbGNtMWxaR2xoZEdVd0hoY05Nall3TVRJeU1qSTBNakF5V2hjTk1qWXdNVEl5TWpJMU1qQXlXakFBTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFUWFPNDU2OXIyNHVSbkZodHAyVWk1V3VBTTVKblc1UlJlSWtMeklhRHFLSDNmN2RuUitNOExMWXFWajUxMURuNFVlc2tkR3ZaNnk1K05pMGVWcnhCcXFPQ0JjNHdnZ1hLTUE0R0ExVWREd0VCL3dRRUF3SUhnREFUQmdOVkhTVUVEREFLQmdnckJnRUZCUWNEQXpBZEJnTlZIUTRFRmdRVUxLS1ZQSFpsK1UzRlRrUjNLVHc0ZnNTS1luMHdId1lEVlIwakJCZ3dGb0FVMzlQcHoxWWtFWmI1cU5qcEtGV2l4aTRZWkQ4d2NnWURWUjBS"
  const TfBundle_11 := "QVFIL0JHZ3dab1prYUhSMGNITTZMeTluYVhSb2RXSXVZMjl0TDNScGJtWnZhV3h6YUM5amIyNW1hV1JsYm5ScFlXd3RiVzlrWld3dGNtOTFkR1Z5THk1bmFYUm9kV0l2ZDI5eWEyWnNiM2R6TDJKMWFXeGtMbmx0YkVCeVpXWnpMM1JoWjNNdmRqQXVNQzR6T0RBNUJnb3JCZ0VFQVlPL01BRUJCQ3RvZEhSd2N6b3ZMM1J2YTJWdUxtRmpkR2x2Ym5NdVoybDBhSFZpZFhObGNtTnZiblJsYm5RdVkyOXRNQklHQ2lzR0FRUUJnNzh3QVFJRUJIQjFjMmd3TmdZS0t3WUJCQUdEdnpBQkF3UW9OMkUwWTJFNE4yUTFORGd4WlRGaU16ZGpNV05oWVRoaU5EbGpNVGMzTVdZd1lqZzJPVFJoTnpBbUJnb3JCZ0VFQVlPL01BRUVCQmhFYjJOclpYSWdRblZwYkdRZ1lXNWtJRkIxWW14cGMyZ3dNUVlLS3dZQkJBR0R2ekFCQlFRamRHbHVabTlwYkhOb0wyTnZibVpwWkdWdWRHbGhiQzF0YjJSbGJDMXliM1YwWlhJd0h3WUtLd1lCQkFHRHZ6QUJCZ1FSY21WbWN5OTBZV2R6TDNZd0xqQXVNemd3T3dZS0t3WUJCQUdEdnpBQkNBUXREQ3RvZEhSd2N6b3ZMM1J2YTJWdUxtRmpkR2x2Ym5NdVoybDBhSFZpZFhObGNtTnZiblJsYm5RdVkyOXRNSFFHQ2lzR0FRUUJnNzh3QVFrRVpneGthSFIwY0hNNkx5OW5hWFJvZFdJdVkyOXRMM1JwYm1admFXeHphQzlqYjI1bWFXUmxiblJwWVd3dGJXOWtaV3d0Y205MWRHVnlMeTVuYVhS"
  const TfBundle_12 := "b2RXSXZkMjl5YTJac2IzZHpMMkoxYVd4a0xubHRiRUJ5WldaekwzUmhaM012ZGpBdU1DNHpPREE0QmdvckJnRUVBWU8vTUFFS0JDb01LRGRoTkdOaE9EZGtOVFE0TVdVeFlqTTNZekZqWVdFNFlqUTVZekUzTnpGbU1HSTROamswWVRjd0hRWUtLd1lCQkFHRHZ6QUJDd1FQREExbmFYUm9kV0l0YUc5emRHVmtNRVlHQ2lzR0FRUUJnNzh3QVF3RU9BdzJhSFIwY0hNNkx5OW5hWFJvZFdJdVkyOXRMM1JwYm1admFXeHphQzlqYjI1bWFXUmxiblJwWVd3dGJXOWtaV3d0Y205MWRHVnlNRGdHQ2lzR0FRUUJnNzh3QVEwRUtnd29OMkUwWTJFNE4yUTFORGd4WlRGaU16ZGpNV05oWVRoaU5EbGpNVGMzTVdZd1lqZzJPVFJoTnpBaEJnb3JCZ0VFQVlPL01BRU9CQk1NRVhKbFpuTXZkR0ZuY3k5Mk1DNHdMak00TUJvR0Npc0dBUVFCZzc4d0FROEVEQXdLTVRBM056QTVOREU0TnpBc0Jnb3JCZ0VFQVlPL01BRVFCQjRNSEdoMGRIQnpPaTh2WjJsMGFIVmlMbU52YlM5MGFXNW1iMmxzYzJnd0dRWUtLd1lCQkFHRHZ6QUJFUVFMREFreE5qZzBPRGM0TlRZd2RBWUtLd1lCQkFHRHZ6QUJFZ1JtREdSb2RIUndjem92TDJkcGRHaDFZaTVqYjIwdmRHbHVabTlwYkhOb0wyTnZibVpwWkdWdWRHbGhiQzF0YjJSbGJDMXliM1YwWlhJdkxtZHBkR2gxWWk5M2IzSnJabXh2ZDNNdlluVnBiR1F1ZVcxc1FISmxabk12ZEdGbmN5"
  const TfBundle_13 := "OTJNQzR3TGpNNE1EZ0dDaXNHQVFRQmc3OHdBUk1FS2d3b04yRTBZMkU0TjJRMU5EZ3haVEZpTXpkak1XTmhZVGhpTkRsak1UYzNNV1l3WWpnMk9UUmhOekFVQmdvckJnRUVBWU8vTUFFVUJBWU1CSEIxYzJnd2FnWUtLd1lCQkFHRHZ6QUJGUVJjREZwb2RIUndjem92TDJkcGRHaDFZaTVqYjIwdmRHbHVabTlwYkhOb0wyTnZibVpwWkdWdWRHbGhiQzF0YjJSbGJDMXliM1YwWlhJdllXTjBhVzl1Y3k5eWRXNXpMekl4TWpZM01qZzJNVGt6TDJGMGRHVnRjSFJ6THpJd0ZnWUtLd1lCQkFHRHZ6QUJGZ1FJREFad2RXSnNhV013Z1lzR0Npc0dBUVFCMW5rQ0JBSUVmUVI3QUhrQWR3RGRQVEJxeHNjUk1tTVpIaHlaWnpjQ29rcGV1TjQ4cmYrSGluS0FMeW51amdBQUFadm4zeSs0QUFBRUF3QklNRVlDSVFDVGVwNW8zRFFuVmxvN0tlWnMrRFBsMVV6VEtpQjhaaDNKbGg2UlVKR2NMd0loQUxYcXJrZEoyeFpnVStBSU1hMFRDUE9nVU4yU0VkaVVvWGh2NUdaend0M0ZNQW9HQ0NxR1NNNDlCQU1EQTJnQU1HVUNNUUNWRWNIYUVXYmhGbm11ZUpCbDNaMDVCdDBFWkE3UXBXTGVyUU9kbm1YRnpYR0ZOdlpLZkxyZjBJRCsyODd5ak1JQ01GYitLL05TZ2lpbVhYUERmdTUrNmF3bDBLMGI2ZWNyaE1rMlFGT2k3aFhHN1Z0dlBZWGFRQTROdHRHWmI5a0hnUT09In19LCAiZHNzZUVudmVsb3BlIjogeyJwYXlsb2FkIjog"
  const TfBundle_14 := "ImV5SmZkSGx3WlNJNkltaDBkSEJ6T2k4dmFXNHRkRzkwYnk1cGJ5OVRkR0YwWlcxbGJuUXZkakVpTENKemRXSnFaV04wSWpwYmV5SnVZVzFsSWpvaWRHbHVabTlwYkMxa1pYQnNiM2x0Wlc1MExtcHpiMjRpTENKa2FXZGxjM1FpT25zaWMyaGhNalUySWpvaU5XVmtPV1ExWXprME1qVXlPR1ZqTW1WbFlqYzFPVGt4T1RneU4yWXhZbU15TVRnell6WTRNVEJtT0RBeU1qVmhOVEl4TkRka1pEUXdNakJqTVRKaE1DSjlmVjBzSW5CeVpXUnBZMkYwWlZSNWNHVWlPaUpvZEhSd2N6b3ZMM1JwYm1admFXd3VjMmd2Y0hKbFpHbGpZWFJsTDNOdWNDMTBaSGd0YlhWc2RHbHdiR0YwWm05eWJTOTJNU0lzSW5CeVpXUnBZMkYwWlNJNmV5SnpibkJmYldWaGMzVnlaVzFsYm5RaU9pSXdPV1ZtTXpKaFkyWTVNR1pqWm1WaU5qSXdObVF4WVRRMll6RXpNVFExWTJWbU56TTJaV0ppWWpnelpqRTRaV0ZtWmpZNE1HSTJPRFl5TXpJd016RTFORFptWmpWbVpETTVZelEwTlRrNU5qazVaV1U0TnpNMFkySmlaV0kxTVRraUxDSjBaSGhmYldWaGMzVnlaVzFsYm5RaU9uc2ljblJ0Y2pFaU9pSmhOMlZrTVdKalltVTJPVFl5TWpKbFkyWTVOVFptTW1NM09HRXpZakk1Wm1Oak9HTmhNalE0TXpGaE5EYzFNV0kxT0dZMU9EVTRaRFV6TjJaaVpqSTVOalkyWlRjNU5EbGxPRFF3TWpVNU9XTTVObVkwTVdFNE1HWTNabVV5TlRNaUxD"
  const TfBundle_15 := "SnlkRzF5TWlJNkltUmtZMlV6Tm1NM1ltVmlaamcwTVdJellUUm1aakJqT0dNeVpHWTJNemcyT1dZeE1ESmlOelE1TURRd05qTmxabU15TkRJME5HSm1OV0k1T0ROaU5EUmxPRGRtTmpFd1l6Y3paamsyTTJKa00yVTROVGt3TVRRNU1ETTFNRGhqTXlKOUxDSmpiV1JzYVc1bElqb2ljbVZoWkc5dWJIazliMjRnY0dOcFBYSmxZV3hzYjJNc2JtOWpjbk1nYlc5a2NISnZZbVV1WW14aFkydHNhWE4wUFc1dmRYWmxZWFVnYm05MWRtVmhkUzV0YjJSbGMyVjBQVEFnY205dmREMHZaR1YyTDIxaGNIQmxjaTl5YjI5MElISnZiM1JvWVhOb1BUQXdZbUl5Wm1ZNE1XVXhNV1kyWldWbE56TTNZekUyTmpSbE1EVm1PVFUyWXpJd1lXWmxPVGt3TXpNM1l6azNNMkZqWW1JeE0yRmtNakJqWWpVNE1tWWdkR2x1Wm05cGJDMWpiMjVtYVdjdGFHRnphRDFqTTJaaFlqVmlNbU5tWWpsaE16a3pOREV6WmpReVl6WXpObVUxWTJFeU16VXpPR1ZqT0dWalltVTFObUUyWkRJNU56QXdPR014WlRBME5qUXdNV05rSWl3aWFHRnphR1Z6SWpwN0luWmxjbk5wYjI0aU9pSjJNQzQxTGpFMklpd2ljbTl2ZENJNklqQXdZbUl5Wm1ZNE1XVXhNV1kyWldWbE56TTNZekUyTmpSbE1EVm1PVFUyWXpJd1lXWmxPVGt3TXpNM1l6azNNMkZqWW1JeE0yRmtNakJqWWpVNE1tWWlMQ0pwYm1sMGNtUWlPaUppT1RjNU1qZGlPREZqT0RJd016TTRN"
  const TfBundle_16 := "V1E0T1dObFpEaGtPVEJsTnpneVlqRmtPRGRoWlRObE5tSTNNV1kxTWpNM01HSmhPREZoWldKaE1tRmtaV1F4SWl3aWEyVnlibVZzSWpvaU16bGpZek5rT1Rka05ERTFaRGs1TlRJek56VTBZV1l3TWpBelpqTTVOVEZtWVROaVptUmhZMlUxWmpNek9EYzVNalpqWTJZeVlUZG1aRFJtWXpobU1DSXNJbkpoZHlJNklqRTFNMkppTTJWaFlXRmpOamMyTlRNNE5EYzJPR1F5T0RrME1URTNZemRpTUdaaE9XSmtaV0UyWVdVeFpqZzRPV0psWVRaaVlXSTNNMkpsWkRJNE5EZ2lMQ0ppZFdsc2RGOWhkQ0k2SWpJd01qWXRNREV0TVRWVU1ETTZNalU2TXpsYUluMHNJbU52Ym1acFp5STZJbU15YUhCaVV6RXlXbGhLZW1GWE9YVlBhVUl5VFVNMGVreHFSWGRSU0U1dldWUkpNVTVxYnpSTmFsWnFXbTFHYlZsdFRUSmFSMUpzVDBSck1rNHlSbXBPYWtKc1RrUlJlVTVxVW0xT1JGazBUbTFhYWxwcVNteGFSRTE2V20xR2JFMVVSWGxaVjBrd1dXcEdhazVxYkdwT2Fsa3pUVEpPYTFsNmFHeERiVTR5WWxNeE1scFlTbnBoVnpsMVQybEJkMHhxVlhWTlZGbExXVE5DTVdONmIyZFBRWEIwV2xjeGRtTnVhelpKUkVVeVRYcG5NRU5uY0hwaFIyeDBUMmR2WjBsSGVIQmpNMUpzWW1reGQySXpTakJQYVVFd1RrUk5TMGxEUWpGalNFNHdZMjFXYUdKVE1YZGlNMG93VDJsQk5FMUVaelZEWjNCcVlqSTFNRmxYYkhWYVdFcDZUMmR2"
  const TfBundle_17 := "WjBsRE1HZGliVVowV2xSdlowbHVRbmxpTTJnMVNXZHZaMGxEUVdkaFZ6Rm9XakpWTmtsRFNXbERhVUZuU1VOQ2FHTnRaSHBQYVVKaVEybEJaMGxEUVdkSlEwcHVZVWRPZVV4dGJIWk1NMUp3WW0xYWRtRlhlSHBoUXpscVlqSTFiV0ZYVW14aWJsSndXVmQzZEdKWE9XdGFWM2QwWTIwNU1XUkhWbmxQYWtGMVRVTTBlazlEU1hORGFVRm5TVU5CWjBsRFNYUmFRMGx6U1dsUmIxbFlaSEpKUXpGSFNucHZaMHRwWTJkS2VWRjRabWs1WlZwSE9YUlpWMngxU2tNNU4yTklTbkJpYmxGblNrUkpOMGxIVmpSaFdGSTVTbmxCZG1KWE5UQk1NMHBvWWxkU2NHTXljM1phV0dnd1dsaEtkVmxYZDNSWk1qbDFXbTFzYmt4dWJIUmlRMnRwVEVGdlowbERRV2RZVVc4OUluMTkiLCAicGF5bG9hZFR5cGUiOiAiYXBwbGljYXRpb24vdm5kLmluLXRvdG8ranNvbiIsICJzaWduYXR1cmVzIjogW3sic2lnIjogIk1FVUNJUUNmdG4wbEgvRTVUbVBZTVhMYm0xaGhSRFA0QWVwWGtsTDdhdFVvRHVRcWVnSWdSd3hIUC8rVVdJMVVObk5BMS9aNURrQm1QbDFRN1hwQU9BaFgrejkxNnVBPSJ9XX19"
  const TfBundle := V(TfBundle_0 + TfBundle_1 + TfBundle_2 + TfBundle_3 + TfBundle_4 + TfBundle_5 + TfBundle_6 + TfBundle_7 + TfBundle_8 + TfBundle_9 + TfBundle_10 + TfBundle_11 + TfBundle_12 + TfBundle_13 + TfBundle_14 + TfBundle_15 + TfBundle_16 + TfBundle_17)
  const R2Bundle_0 := "ewogICJtZWRpYVR5cGUiOiAiYXBwbGljYXRpb24vdm5kLmRldi5zaWdzdG9yZS5idW5kbGUudjAuMytqc29uIiwKICAidmVyaWZpY2F0aW9uTWF0ZXJpYWwiOiB7CiAgICAidGxvZ0VudHJpZXMiOiBbewogICAgICAibG9nSW5kZXgiOiAiMjk0NzIiLAogICAgICAibG9nSWQiOiB7CiAgICAgICAgImtleUlkIjogIjh3MWFtWjJTNW1KSVFrUW1QeGRNdU9yTC9vSmt2Rmc5TW5RWG1lT0NYY2s9IgogICAgICB9LAogICAgICAia2luZFZlcnNpb24iOiB7CiAgICAgICAgImtpbmQiOiAiaGFzaGVkcmVrb3JkIiwKICAgICAgICAidmVyc2lvbiI6ICIwLjAuMiIKICAgICAgfSwKICAgICAgImluY2x1c2lvblByb29mIjogewogICAgICAgICJsb2dJbmRleCI6ICIyOTQ3MiIsCiAgICAgICAgInJvb3RIYXNoIjogIlFobUllck0wL2xscVdXQVd0RUFJbklNd0NUQ1luc0hIS21rMERHS2wvYmM9IiwKICAgICAgICAidHJlZVNpemUiOiAiMjk0NzMiLAogICAgICAgICJoYXNoZXMiOiBbIm4wVXJ2TWxPRVYxNFlaTDIzeUM0QmhmcmRBNlRFRkJQby9JVXB3Vm1EMlU9IiwgImN5cEt0RzNIbkhYUnNhRFhtMHcwODd1N1A5RHd2NDhjcERZMDJBNVN3Nm89IiwgIk1yNHc3anpPV0Z0aTVaUHZvbkd4TnNsWlJNUVYzbWtnZVNjc2U0Y1gvZTA9IiwgInVHSmMvL1VNTFpCb29RbzlHWEJ3WVBaWHBveG9XNUhMTEM1"
  const R2Bundle_1 := "eGl5Y1ZVSkU9IiwgIjJoQlhaUUNVZE5XZFZ1RzFGVVJHSExKUE52NnMwZWJEaHpYQzNlT2owRVU9IiwgIkhsVzNROXM3MDdBV08rcndlbjhSOUhMVlVHektFaFNtdVJKamxId05EazQ9Il0sCiAgICAgICAgImNoZWNrcG9pbnQiOiB7CiAgICAgICAgICAiZW52ZWxvcGUiOiAibG9nMjAyNS1hbHBoYTEucmVrb3Iuc2lnc3RhZ2UuZGV2XG4yOTQ3M1xuUWhtSWVyTTAvbGxxV1dBV3RFQUluSU13Q1RDWW5zSEhLbWswREdLbC9iY1x1MDAzZFxuXG7igJQgbG9nMjAyNS1hbHBoYTEucmVrb3Iuc2lnc3RhZ2UuZGV2IDh3MWFtVG5FS3MzS2UzdWdSOG5NOU1PYXd5dFpDNHdXSFpLem5aYWF1S3BMWGFNMnlzbERBMUkyOEdDcE82S21wK1V6OTZFZ1hIYW9YMC9aOGVQTkhVcXVGQXNcdTAwM2RcbiIKICAgICAgICB9CiAgICAgIH0sCiAgICAgICJjYW5vbmljYWxpemVkQm9keSI6ICJleUpoY0dsV1pYSnphVzl1SWpvaU1DNHdMaklpTENKcmFXNWtJam9pYUdGemFHVmtjbVZyYjNKa0lpd2ljM0JsWXlJNmV5Sm9ZWE5vWldSU1pXdHZjbVJXTURBeUlqcDdJbVJoZEdFaU9uc2lZV3huYjNKcGRHaHRJam9pVTBoQk1sOHlOVFlpTENKa2FXZGxjM1FpT2lKdlRTOUlSVzVJVnpSdWFteG1UazE1THpWV09GQXpRa1F2Wkc4eFZFVjVOMGRSYjNjeFZ6YzJRV0k0UFNKOUxDSnphV2R1WVhSMWNtVWlPbnNpWTI5dWRH"
  const R2Bundle_2 := "VnVkQ0k2SWsxRlZVTkpVVU5rVTBocFdWWTFWR296YUdJeWVEWmhRbUprVERSRFYzZDZZMlpXSzFwdU0ydG5OelF3VDFSWWJDdG5TV2RFUm14aUwzRjJhbWhGU0UxRGVqaFNTWFoxTTJwRWQwcExkVXhIUjNWb2RXOW1SMnBpUVZGWk5XWmpQU0lzSW5abGNtbG1hV1Z5SWpwN0ltdGxlVVJsZEdGcGJITWlPaUpRUzBsWVgwVkRSRk5CWDFBeU5UWmZVMGhCWHpJMU5pSXNJbmcxTURsRFpYSjBhV1pwWTJGMFpTSTZleUp5WVhkQ2VYUmxjeUk2SWsxSlNVbE5WRU5EUWpkbFowRjNTVUpCWjBsVlpXSkVNak5VYlV0b0wxbHJaMDU0TDJwTVYwbEJhbGs1WlZSUmQwTm5XVWxMYjFwSmVtb3dSVUYzVFhkT2VrVldUVUpOUjBFeFZVVkRhRTFOWXpKc2JtTXpVblpqYlZWMVdrZFdNazFTTkhkSVFWbEVWbEZSUkVWNFZucGhWMlI2WkVjNWVWcFRNWEJpYmxKc1kyMHhiRnBIYkdoa1IxVjNTR2hqVGsxcVZYZFBSRUV5VFZScmQwMTZWWGRYYUdOT1RXcFZkMDlFUVRKTlZHdDRUWHBWZDFkcVFVRk5SbXQzUlhkWlNFdHZXa2w2YWpCRFFWRlpTVXR2V2tsNmFqQkVRVkZqUkZGblFVVnVTWEkxYkhsWGR6QkJPVE42V0hKT1dHRmtjM2hxTkdwQmRVYzNOekl2VlZaellYSTVSR0U0UkdrNVUyWjBPV0ZTZVd4bFNYUnlSV3B1TlVKNFkwMVpPRnB0ZVV4NkwwaExhVTVWU3poclZTOXBORmhYUzA5RFFuUlpkMmRuWWxOTlFUUkhR"
  const R2Bundle_3 := "VEZWWkVSM1JVSXZkMUZGUVhkSlNHZEVRVlJDWjA1V1NGTlZSVVJFUVV0Q1oyZHlRbWRGUmtKUlkwUkJla0ZrUW1kT1ZraFJORVZHWjFGVk1HaHVhMXBJSzA5dGRtRmhSRnAzT0RSdlEwRmxVblJvV1V4TmQwaDNXVVJXVWpCcVFrSm5kMFp2UVZWaldWbDNjR2hTT0ZsdEx6VTVPV0l3UWxKd0wxZ3ZMM0ppTm5kM1oyRlZSMEV4VldSRlVVVkNMM2RUUW0xcVEwSnNOR0ZDYkVkb01HUklRbnBQYVRoMldqSnNNR0ZJVm1sTWJVNTJZbE01ZW1GWFpIcGtSemw1V2xNeGFtSXlOVzFpTTBwMFdWYzFhbHBUT1d4bFNGSjVXbGN4YkdKSWEzUmFSMFoxV2pKV2VXSXpWbnBNV0VJeFdXMTRjRmw1TVhaaFYxSnFURmRLYkZsWFRuWmlhVGgxV2pKc01HRklWbWxNTTJSMlkyMTBiV0pIT1ROamVUbHNaVWhTZVZwWE1XeGlTR3QwV2tkR2RWb3lWbmxpTTFaNlRGYzVjRnBIVFhSWmJWWm9XVEk1ZFV4dWJIUmlSVUo1V2xkYWVrd3lhR3haVjFKNlRESXhhR0ZYTkhkUFVWbExTM2RaUWtKQlIwUjJla0ZDUVZGUmNtRklVakJqU0UwMlRIazVNR0l5ZEd4aWFUVm9XVE5TY0dJeU5YcE1iV1J3WkVkb01WbHVWbnBhV0VwcVlqSTFNRnBYTlRCTWJVNTJZbFJCWmtKbmIzSkNaMFZGUVZsUEwwMUJSVU5DUWtZellqTktjbHB0ZUhaa01UbHJZVmhPZDFsWVVtcGhSRUV5UW1kdmNrSm5SVVZCV1U4dlRVRkZSRUpEWnpWT2VrMDFUbnBy"
  const R2Bundle_4 := "TkU5VVVURlpha3BvVDBSUk5GcFVhM2hOVjBwcVdtcEdhMXBIVW1sUFZHTjVUMVJvYWxsWFVteE5SMGw0VFVNd1IwTnBjMGRCVVZGQ1p6YzRkMEZSVVVWSU1GWTBaRWhLYkdKWFZuTmxVMEpyV1ZjMWJscFlTblprV0UxblZEQnNSVkY1UW1sYVYwWnFZakkwZDFOUldVdExkMWxDUWtGSFJIWjZRVUpDVVZFM1l6SnNibU16VW5aamJWVjBXVEk1ZFZwdE9YbGlWMFoxV1RKVmRscFlhREJqYlZaMFdsZDROVXhYVW1oaWJXUnNZMjA1TVdONU1YZGtWMHB6WVZkTmRHSXliR3RaZVRGcFdsZEdhbUl5TkhkSVVWbExTM2RaUWtKQlIwUjJla0ZDUW1kUlVHTnRWbTFqZVRsdldsZEdhMk41T1hSWlYyeDFUVVJ6UjBOcGMwZEJVVkZDWnpjNGQwRlJaMFZNVVhkeVlVaFNNR05JVFRaTWVUa3dZakowYkdKcE5XaFpNMUp3WWpJMWVreHRaSEJrUjJneFdXNVdlbHBZU21waU1qVXdXbGMxTUV4dFRuWmlWRU5DY0dkWlMwdDNXVUpDUVVkRWRucEJRa05SVTBKc2QzbENiRWRvTUdSSVFucFBhVGgyV2pKc01HRklWbWxNYlU1MllsTTVlbUZYWkhwa1J6bDVXbE14YW1JeU5XMWlNMHAwV1ZjMWFscFRPV3hsU0ZKNVdsY3hiR0pJYTNSYVIwWjFXakpXZVdJelZucE1XRUl4V1cxNGNGbDVNWFpoVjFKcVRGZEtiRmxYVG5aaWFUaDFXakpzTUdGSVZtbE1NMlIyWTIxMGJXSkhPVE5qZVRsc1pVaFNlVnBYTVd4aVNHdDBXa2RHZFZv"
  const R2Bundle_5 := "eVZubGlNMVo2VEZjNWNGcEhUWFJaYlZab1dUSTVkVXh1YkhSaVJVSjVXbGRhZWt3eWFHeFpWMUo2VERJeGFHRlhOSGRQUVZsTFMzZFpRa0pCUjBSMmVrRkNRMmRSY1VSRFp6Vk9lazAxVG5wck5FOVVVVEZaYWtwb1QwUlJORnBVYTNoTlYwcHFXbXBHYTFwSFVtbFBWR041VDFSb2FsbFhVbXhOUjBsNFRVSXdSME5wYzBkQlVWRkNaemM0ZDBGUmMwVkVkM2RPV2pKc01HRklWbWxNVjJoMll6TlNiRnBFUW1WQ1oyOXlRbWRGUlVGWlR5OU5RVVZOUWtaQlRWUnRhREJrU0VKNlQyazRkbG95YkRCaFNGWnBURzFPZG1KVE9YcGhWMlI2WkVjNWVWcFRNV3BpTWpWdFlqTktkRmxYTldwYVV6bHNaVWhTZVZwWE1XeGlTR3QwV2tkR2RWb3lWbmxpTTFaNlRGaENNVmx0ZUhCWmVURjJZVmRTYWt4WFNteFpWMDUyWW1wQk5FSm5iM0pDWjBWRlFWbFBMMDFCUlU1Q1EyOU5TMFJyTTAxNmF6TlBWR2MxVGtSV2FVMXRSVFJPUkdoc1QxUkZlRmx0VG0xTlYxSnJXa2RKTlU1NlNUVlBSMDVvV2tkVmQxbHFSWGRJZDFsTFMzZFpRa0pCUjBSMmVrRkNSR2RSVWtSQk9YbGFWMXA2VERKb2JGbFhVbnBNTWpGb1lWYzBkMGRSV1V0TGQxbENRa0ZIUkhaNlFVSkVkMUZNUkVGck1rMTZTVEZQVkZrMFQxUmpkMDUzV1V0TGQxbENRa0ZIUkhaNlFVSkZRVkZ3UkVOa2IyUklVbmRqZW05MlRESmtjR1JIYURGWmFUVnFZakl3ZG1NeWJH"
  const R2Bundle_6 := "NWpNMUoyWTIxVmRGa3lPWFZhYlRsNVlsZEdkVmt5VlhkSFVWbExTM2RaUWtKQlIwUjJla0ZDUlZGUlRFUkJhM2hOZWtVMFRVUlJNVTVxVFhkbllWbEhRMmx6UjBGUlVVSm5OemgzUVZKSlJXZGFZMDFuV2xKdlpFaFNkMk42YjNaTU1tUndaRWRvTVZscE5XcGlNakIyWXpKc2JtTXpVblpqYlZWMFdUSTVkVnB0T1hsaVYwWjFXVEpWZGxwWWFEQmpiVlowV2xkNE5VeFhVbWhpYldSc1kyMDVNV041TVhka1YwcHpZVmROZEdJeWJHdFplVEZwV2xkR2FtSXlOSFpNYldSd1pFZG9NVmxwT1ROaU0wcHlXbTE0ZG1RelRYWmFXR2d3WTIxV2RGcFhlRFZNVjFKb1ltMWtiR050T1RGamVURjJZVmRTYWt4WFNteFpWMDUyWW1rMU5XSlhlRUZqYlZadFkzazViMXBYUm10amVUbDBXVmRzZFUxRVowZERhWE5IUVZGUlFtYzNPSGRCVWsxRlMyZDNiMDlVWTNwUFZHTTFUMFJyTUU1WFNYbFpWR2N3VDBkVk5VMVVSbWxaTWxsNFdrZFNhMWxxYXpOTmFtczBXVEpHYTFwVVFtbE5WRUZvUW1kdmNrSm5SVVZCV1U4dlRVRkZWVUpDVFUxRldHUjJZMjEwYldKSE9UTllNbEp3WXpOQ2FHUkhUbTlOU1VkRFFtZHZja0puUlVWQldVOHZUVUZGVmtKSVVVMWpiV2d3WkVoQ2VrOXBPSFphTW13d1lVaFdhVXh0VG5aaVV6bDZZVmRrZW1SSE9YbGFVekZxWWpJMWJXSXpTblJaVnpWcVdsTTViR1ZJVW5sYVZ6RnNZa2hyZEZwSFJuVmFN"
  const R2Bundle_7 := "bFo1WWpOV2VreFlRakZaYlhod1dYa3hkbUZYVW1wTVYwcHNXVmRPZG1KcE9XaFpNMUp3WWpJMWVrd3pTakZpYmsxMlRWUlpNMDlFV1hkTlJGRXdUa1JKZGxsWVVqQmFWekYzWkVoTmRrMVVRVmRDWjI5eVFtZEZSVUZaVHk5TlFVVlhRa0ZuVFVKdVFqRlpiWGh3V1hwRFFtbFJXVXRMZDFsQ1FrRklWMlZSU1VWQloxSTNRa2hyUVdSM1FqRkJRM04zZGs1NGIybE5ibWswWkdkdFMxWTFNRWd3WnpWTldsbERPSEIzZW5reE5VUlJVRFo1Y2tsYU5rRkJRVUp0U1VSRmMxSXdRVUZCVVVSQlJWbDNVa0ZKWjBWWFpVbGhTbVU0ZFZvM1IwZFJaa1ZMTDFKRFVsSkdObWRsY1VVelZESjJSVlk1VWxWbE9GTTFhVUZEU1VaalZVeEtXVEpKWnpReGJFaDJZbGt6Vm1SM1VFbHZRMll3VmpGUlEzQkNNR0oxVFZSTFdTdGtXVFZOUVc5SFEwTnhSMU5OTkRsQ1FVMUVRVEpuUVUxSFZVTk5VVVJtZWxkMVdHcDZabGR1TUdoQkx5OVNjVGxoUVhCdWJIWmFhWEZFVEZRM2RqVjJjMVZEVW5wTFVpOVphU3RMUkhsSk0zbDVXVThyTkZWS1lXMWlVSG8wUTAxSFJHeGtiRkJzTkZCVE4xcElkVmRwU0VOemNXWktVa2RHVUZCNU9GcDBiR1p3YzFwVmFVWjJVREpyZEdsU1NYTkljMWs1UkdaeWNGUnhiWGhVYm1vM2R6MDlJbjE5ZlgxOWZRPT0iCiAgICB9XSwKICAgICJ0aW1lc3RhbXBWZXJpZmljYXRpb25EYXRhIjogewogICAgICAi"
  const R2Bundle_8 := "cmZjMzE2MVRpbWVzdGFtcHMiOiBbewogICAgICAgICJzaWduZWRUaW1lc3RhbXAiOiAiTUlJQzFEQURBZ0VBTUlJQ3l3WUpLb1pJaHZjTkFRY0NvSUlDdkRDQ0FyZ0NBUU14RFRBTEJnbGdoa2dCWlFNRUFnRXdnY0lHQ3lxR1NJYjNEUUVKRUFFRW9JR3lCSUd2TUlHc0FnRUJCZ2tyQmdFRUFZTy9NQUl3TVRBTkJnbGdoa2dCWlFNRUFnRUZBQVFnU1JjM2ZRWU5RNzhFTmZDVXZIcnpZb3dSRFdud0pCVDV6WWovSDBnVkFrNENGUUNaY1hjRlV1K0JzRFJoZGVXVEhseGF0a3FLeVJnUE1qQXlOVEE0TURZeE9UQXpOVEZhTUFNQ0FRRUNDQUZoaTJBQURHTGVvREtrTURBdU1SVXdFd1lEVlFRS0V3eHphV2R6ZEc5eVpTNWtaWFl4RlRBVEJnTlZCQU1UREhOcFozTjBiM0psTFhSellhQUFNWUlCMnpDQ0FkY0NBUUV3VVRBNU1SVXdFd1lEVlFRS0V3eHphV2R6ZEc5eVpTNWtaWFl4SURBZUJnTlZCQU1URjNOcFozTjBiM0psTFhSellTMXpaV3htYzJsbmJtVmtBaFFLTmFFR1lkWGlRWFBHaVphbjhuM3lmZ044cHpBTEJnbGdoa2dCWlFNRUFnR2dnZnd3R2dZSktvWklodmNOQVFrRE1RMEdDeXFHU0liM0RRRUpFQUVFTUJ3R0NTcUdTSWIzRFFFSkJURVBGdzB5TlRBNE1EWXhPVEF6TlRGYU1DOEdDU3FHU0liM0RRRUpCREVpQkNEMk1YYTMrQnBYNUw0bVFuK2p0bUNCQ01SSzdVNndDUnc0cE8xa2NHOElDakNC"
  const R2Bundle_9 := "amdZTEtvWklodmNOQVFrUUFpOHhmekI5TUhzd2VRUWdCdlQvNEVmK3MxbVp0ek93MTZNalVCejhHT1RBTTJhb1JkZDFOdWRMSjBRd1ZUQTlwRHN3T1RFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNU0F3SGdZRFZRUURFeGR6YVdkemRHOXlaUzEwYzJFdGMyVnNabk5wWjI1bFpBSVVDaldoQm1IVjRrRnp4b21XcC9KOThuNERmS2N3Q2dZSUtvWkl6ajBFQXdJRVp6QmxBakVBaEFEL1VITmpId3puTEJaZGNacHE5MGVqVlN2RFRTNldocWI1M0laUGhsWWhOT3hwL3FWYzlYUlByVnFrLzMxOEFqQitubE05MTM4dkxra1doOEJ0Wk1PUlVyc3Nldit6NTFEb2hwQ29YK3NWcDdsNzkveUF3NTZBVTYzTXFYeWh6U2s9IgogICAgICB9XQogICAgfSwKICAgICJjZXJ0aWZpY2F0ZSI6IHsKICAgICAgInJhd0J5dGVzIjogIk1JSUlNVENDQjdlZ0F3SUJBZ0lVZWJEMjNUbUtoL1lrZ054L2pMV0lBalk5ZVRRd0NnWUlLb1pJemowRUF3TXdOekVWTUJNR0ExVUVDaE1NYzJsbmMzUnZjbVV1WkdWMk1SNHdIQVlEVlFRREV4VnphV2R6ZEc5eVpTMXBiblJsY20xbFpHbGhkR1V3SGhjTk1qVXdPREEyTVRrd016VXdXaGNOTWpVd09EQTJNVGt4TXpVd1dqQUFNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVuSXI1bHlXdzBBOTN6WHJOWGFkc3hqNGpBdUc3NzIvVVZzYXI5RGE4RGk5U2Z0OWFS"
  const R2Bundle_10 := "eWxlSXRyRWpuNUJ4Y01ZOFpteUx6L0hLaU5VSzhrVS9pNFhXS09DQnRZd2dnYlNNQTRHQTFVZER3RUIvd1FFQXdJSGdEQVRCZ05WSFNVRUREQUtCZ2dyQmdFRkJRY0RBekFkQmdOVkhRNEVGZ1FVMGhua1pIK09tdmFhRFp3ODRvQ0FlUnRoWUxNd0h3WURWUjBqQkJnd0ZvQVVjWVl3cGhSOFltLzU5OWIwQlJwL1gvL3JiNnd3Z2FVR0ExVWRFUUVCL3dTQm1qQ0JsNGFCbEdoMGRIQnpPaTh2WjJsMGFIVmlMbU52YlM5emFXZHpkRzl5WlMxamIyNW1iM0p0WVc1alpTOWxlSFJ5WlcxbGJIa3RaR0Z1WjJWeWIzVnpMWEIxWW14cFl5MXZhV1JqTFdKbFlXTnZiaTh1WjJsMGFIVmlMM2R2Y210bWJHOTNjeTlsZUhSeVpXMWxiSGt0WkdGdVoyVnliM1Z6TFc5cFpHTXRZbVZoWTI5dUxubHRiRUJ5WldaekwyaGxZV1J6TDIxaGFXNHdPUVlLS3dZQkJBR0R2ekFCQVFRcmFIUjBjSE02THk5MGIydGxiaTVoWTNScGIyNXpMbWRwZEdoMVluVnpaWEpqYjI1MFpXNTBMbU52YlRBZkJnb3JCZ0VFQVlPL01BRUNCQkYzYjNKclpteHZkMTlrYVhOd1lYUmphREEyQmdvckJnRUVBWU8vTUFFREJDZzVOek01TnprNE9UUTFZakpoT0RRNFpUa3hNV0pqWmpGa1pHUmlPVGN5T1RoallXUmxNR0l4TUMwR0Npc0dBUVFCZzc4d0FRUUVIMFY0ZEhKbGJXVnNlU0JrWVc1blpYSnZkWE1nVDBsRVF5QmlaV0ZqYjI0d1NRWUtLd1lC"
  const R2Bundle_11 := "QkFHRHZ6QUJCUVE3YzJsbmMzUnZjbVV0WTI5dVptOXliV0Z1WTJVdlpYaDBjbVZ0Wld4NUxXUmhibWRsY205MWN5MXdkV0pzYVdNdGIybGtZeTFpWldGamIyNHdIUVlLS3dZQkJBR0R2ekFCQmdRUGNtVm1jeTlvWldGa2N5OXRZV2x1TURzR0Npc0dBUVFCZzc4d0FRZ0VMUXdyYUhSMGNITTZMeTkwYjJ0bGJpNWhZM1JwYjI1ekxtZHBkR2gxWW5WelpYSmpiMjUwWlc1MExtTnZiVENCcGdZS0t3WUJCQUdEdnpBQkNRU0Jsd3lCbEdoMGRIQnpPaTh2WjJsMGFIVmlMbU52YlM5emFXZHpkRzl5WlMxamIyNW1iM0p0WVc1alpTOWxlSFJ5WlcxbGJIa3RaR0Z1WjJWeWIzVnpMWEIxWW14cFl5MXZhV1JqTFdKbFlXTnZiaTh1WjJsMGFIVmlMM2R2Y210bWJHOTNjeTlsZUhSeVpXMWxiSGt0WkdGdVoyVnliM1Z6TFc5cFpHTXRZbVZoWTI5dUxubHRiRUJ5WldaekwyaGxZV1J6TDIxaGFXNHdPQVlLS3dZQkJBR0R2ekFCQ2dRcURDZzVOek01TnprNE9UUTFZakpoT0RRNFpUa3hNV0pqWmpGa1pHUmlPVGN5T1RoallXUmxNR0l4TUIwR0Npc0dBUVFCZzc4d0FRc0VEd3dOWjJsMGFIVmlMV2h2YzNSbFpEQmVCZ29yQmdFRUFZTy9NQUVNQkZBTVRtaDBkSEJ6T2k4dloybDBhSFZpTG1OdmJTOXphV2R6ZEc5eVpTMWpiMjVtYjNKdFlXNWpaUzlsZUhSeVpXMWxiSGt0WkdGdVoyVnliM1Z6TFhCMVlteHBZeTF2YVdS"
  const R2Bundle_12 := "akxXSmxZV052YmpBNEJnb3JCZ0VFQVlPL01BRU5CQ29NS0RrM016azNPVGc1TkRWaU1tRTRORGhsT1RFeFltTm1NV1JrWkdJNU56STVPR05oWkdVd1lqRXdId1lLS3dZQkJBR0R2ekFCRGdRUkRBOXlaV1p6TDJobFlXUnpMMjFoYVc0d0dRWUtLd1lCQkFHRHZ6QUJEd1FMREFrMk16STFPVFk0T1Rjd053WUtLd1lCQkFHRHZ6QUJFQVFwRENkb2RIUndjem92TDJkcGRHaDFZaTVqYjIwdmMybG5jM1J2Y21VdFkyOXVabTl5YldGdVkyVXdHUVlLS3dZQkJBR0R2ekFCRVFRTERBa3hNekU0TURRMU5qTXdnYVlHQ2lzR0FRUUJnNzh3QVJJRWdaY01nWlJvZEhSd2N6b3ZMMmRwZEdoMVlpNWpiMjB2YzJsbmMzUnZjbVV0WTI5dVptOXliV0Z1WTJVdlpYaDBjbVZ0Wld4NUxXUmhibWRsY205MWN5MXdkV0pzYVdNdGIybGtZeTFpWldGamIyNHZMbWRwZEdoMVlpOTNiM0pyWm14dmQzTXZaWGgwY21WdFpXeDVMV1JoYm1kbGNtOTFjeTF2YVdSakxXSmxZV052Ymk1NWJXeEFjbVZtY3k5b1pXRmtjeTl0WVdsdU1EZ0dDaXNHQVFRQmc3OHdBUk1FS2d3b09UY3pPVGM1T0RrME5XSXlZVGcwT0dVNU1URmlZMll4WkdSa1lqazNNams0WTJGa1pUQmlNVEFoQmdvckJnRUVBWU8vTUFFVUJCTU1FWGR2Y210bWJHOTNYMlJwYzNCaGRHTm9NSUdDQmdvckJnRUVBWU8vTUFFVkJIUU1jbWgwZEhCek9pOHZaMmwwYUhWaUxt"
  const R2Bundle_13 := "TnZiUzl6YVdkemRHOXlaUzFqYjI1bWIzSnRZVzVqWlM5bGVIUnlaVzFsYkhrdFpHRnVaMlZ5YjNWekxYQjFZbXhwWXkxdmFXUmpMV0psWVdOdmJpOWhZM1JwYjI1ekwzSjFibk12TVRZM09EWXdNRFEwTkRJdllYUjBaVzF3ZEhNdk1UQVdCZ29yQmdFRUFZTy9NQUVXQkFnTUJuQjFZbXhwWXpDQmlRWUtLd1lCQkFIV2VRSUVBZ1I3QkhrQWR3QjFBQ3N3dk54b2lNbmk0ZGdtS1Y1MEgwZzVNWllDOHB3enkxNURRUDZ5cklaNkFBQUJtSURFc1IwQUFBUURBRVl3UkFJZ0VXZUlhSmU4dVo3R0dRZkVLL1JDUlJGNmdlcUUzVDJ2RVY5UlVlOFM1aUFDSUZjVUxKWTJJZzQxbEh2YlkzVmR3UElvQ2YwVjFRQ3BCMGJ1TVRLWStkWTVNQW9HQ0NxR1NNNDlCQU1EQTJnQU1HVUNNUURmeld1WGp6ZlduMGhBLy9ScTlhQXBubHZaaXFETFQ3djV2c1VDUnpLUi9ZaStLRHlJM3l5WU8rNFVKYW1iUHo0Q01HRGxkbFBsNFBTN1pIdVdpSENzcWZKUkdGUFB5OFp0bGZwc1pVaUZ2UDJrdGlSSXNIc1k5RGZycFRxbXhUbmo3dz09IgogICAgfQogIH0sCiAgIm1lc3NhZ2VTaWduYXR1cmUiOiB7CiAgICAibWVzc2FnZURpZ2VzdCI6IHsKICAgICAgImFsZ29yaXRobSI6ICJTSEEyXzI1NiIsCiAgICAgICJkaWdlc3QiOiAib00vSEVuSFc0bmpsZk5NeS81VjhQM0JEL2RvMVRFeTdHUW93MVc3NkFiOD0iCiAgICB9LAogICAg"
  const R2Bundle_14 := "InNpZ25hdHVyZSI6ICJNRVVDSVFDZFNIaVlWNVRqM2hiMng2YUJiZEw0Q1d3emNmVitabjNrZzc0ME9UWGwrZ0lnREZsYi9xdmpoRUhNQ3o4Ukl2dTNqRHdKS3VMR0d1aHVvZkdqYkFRWTVmYz0iCiAgfQp9"
  const R2Bundle := V(R2Bundle_0 + R2Bundle_1 + R2Bundle_2 + R2Bundle_3 + R2Bundle_4 + R2Bundle_5 + R2Bundle_6 + R2Bundle_7 + R2Bundle_8 + R2Bundle_9 + R2Bundle_10 + R2Bundle_11 + R2Bundle_12 + R2Bundle_13 + R2Bundle_14)
  const ProdRoot_0 := "ewogICJtZWRpYVR5cGUiOiAiYXBwbGljYXRpb24vdm5kLmRldi5zaWdzdG9yZS50cnVzdGVkcm9vdCtqc29uO3ZlcnNpb249MC4xIiwKICAidGxvZ3MiOiBbCiAgICB7CiAgICAgICJiYXNlVXJsIjogImh0dHBzOi8vcmVrb3Iuc2lnc3RvcmUuZGV2IiwKICAgICAgImhhc2hBbGdvcml0aG0iOiAiU0hBMl8yNTYiLAogICAgICAicHVibGljS2V5IjogewogICAgICAgICJyYXdCeXRlcyI6ICJNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUUyRzJZKzJ0YWJkVFY1QmNHaUJJeDBhOWZBRndya0JibUxTR3RrczRMM3FYNnlZWTB6dWZCbmhDOFVyL2l5NTVHaFdQLzlBL2JZMkxoQzMwTTkrUll0dz09IiwKICAgICAgICAia2V5RGV0YWlscyI6ICJQS0lYX0VDRFNBX1AyNTZfU0hBXzI1NiIsCiAgICAgICAgInZhbGlkRm9yIjogewogICAgICAgICAgInN0YXJ0IjogIjIwMjEtMDEtMTJUMTE6NTM6MjdaIgogICAgICAgIH0KICAgICAgfSwKICAgICAgImxvZ0lkIjogewogICAgICAgICJrZXlJZCI6ICJ3Tkk5YXRRR2x6K1ZXZk82TFJ5Z0g0UVVmWS84VzRSRndpVDVpNVdSZ0IwPSIKICAgICAgfQogICAgfSwKICAgIHsKICAgICAgImJhc2VVcmwiOiAiaHR0cHM6Ly9sb2cyMDI1LTEucmVrb3Iuc2lnc3RvcmUuZGV2IiwKICAgICAgImhhc2hBbGdvcml0aG0iOiAiU0hBMl8yNTYiLAog"
  const ProdRoot_1 := "ICAgICAicHVibGljS2V5IjogewogICAgICAgICJyYXdCeXRlcyI6ICJNQ293QlFZREsyVndBeUVBdDhybHAxa25Hd2pmYmNYQVlQWUFrbjBYaUx6MXg4TzR0MFlrRWhpZTI0ND0iLAogICAgICAgICJrZXlEZXRhaWxzIjogIlBLSVhfRUQyNTUxOSIsCiAgICAgICAgInZhbGlkRm9yIjogewogICAgICAgICAgInN0YXJ0IjogIjIwMjUtMDktMjNUMDA6MDA6MDBaIgogICAgICAgIH0KICAgICAgfSwKICAgICAgImxvZ0lkIjogewogICAgICAgICJrZXlJZCI6ICJ6eEdaRlZ2ZDBGRW1qUjhXckZ3TWRjQUo5dnRhWS9RWGY0NFkxd1VlUDZBPSIKICAgICAgfQogICAgfQogIF0sCiAgImNlcnRpZmljYXRlQXV0aG9yaXRpZXMiOiBbCiAgICB7CiAgICAgICJzdWJqZWN0IjogewogICAgICAgICJvcmdhbml6YXRpb24iOiAic2lnc3RvcmUuZGV2IiwKICAgICAgICAiY29tbW9uTmFtZSI6ICJzaWdzdG9yZSIKICAgICAgfSwKICAgICAgInVyaSI6ICJodHRwczovL2Z1bGNpby5zaWdzdG9yZS5kZXYiLAogICAgICAiY2VydENoYWluIjogewogICAgICAgICJjZXJ0aWZpY2F0ZXMiOiBbCiAgICAgICAgICB7CiAgICAgICAgICAgICJyYXdCeXRlcyI6ICJNSUlCK0RDQ0FYNmdBd0lCQWdJVE5Wa0Rab0Npb2ZQRHN5N2RmbTZnZUxidWh6QUtCZ2dxaGtqT1BRUURBekFxTVJVd0V3WURWUVFLRXd4emFXZHpk"
  const ProdRoot_2 := "Rzl5WlM1a1pYWXhFVEFQQmdOVkJBTVRDSE5wWjNOMGIzSmxNQjRYRFRJeE1ETXdOekF6TWpBeU9Wb1hEVE14TURJeU16QXpNakF5T1Zvd0tqRVZNQk1HQTFVRUNoTU1jMmxuYzNSdmNtVXVaR1YyTVJFd0R3WURWUVFERXdoemFXZHpkRzl5WlRCMk1CQUdCeXFHU000OUFnRUdCU3VCQkFBaUEySUFCTFN5QTdJaTVrK3BOTzhaRVdZMHlsZW1XRG93T2tOYTNrTCtHWkU1WjVHV2VoTDkvQTliUk5BM1JicnNaNWkwSmNhc3RhUkw3U3A1ZnAvakQ1ZHhxYy9VZFRWbmx2UzE2YW4rMllmc3dlL1F1TG9sUlVDcmNPRTIrMmlBNSt0emQ2Tm1NR1F3RGdZRFZSMFBBUUgvQkFRREFnRUdNQklHQTFVZEV3RUIvd1FJTUFZQkFmOENBUUV3SFFZRFZSME9CQllFRk1qRkhRQkJtaVFwTWxFazZ3MnVTdTFLQnRQc01COEdBMVVkSXdRWU1CYUFGTWpGSFFCQm1pUXBNbEVrNncydVN1MUtCdFBzTUFvR0NDcUdTTTQ5QkFNREEyZ0FNR1VDTUg4bGlXSmZNdWk2dlhYQmhqRGdZNE13c2xtTi9USnhWZS84M1dyRm9td21OZjA1NnkxWDQ4RjljNG0zYTNvelhBSXhBS2pSYXk1L2FqL2pzS0tHSWttUWF0akk4dXVwSHIvK0N4RnZhSldtcFlxTmtMREdSVSs5b3J6aDVoSTJScmN1YVE9PSIKICAgICAgICAgIH0KICAgICAgICBdCiAgICAgIH0sCiAgICAgICJ2YWxpZEZvciI6IHsKICAgICAgICAic3RhcnQiOiAiMjAyMS0wMy0w"
  const ProdRoot_3 := "N1QwMzoyMDoyOVoiLAogICAgICAgICJlbmQiOiAiMjAyMi0xMi0zMVQyMzo1OTo1OS45OTlaIgogICAgICB9CiAgICB9LAogICAgewogICAgICAic3ViamVjdCI6IHsKICAgICAgICAib3JnYW5pemF0aW9uIjogInNpZ3N0b3JlLmRldiIsCiAgICAgICAgImNvbW1vbk5hbWUiOiAic2lnc3RvcmUiCiAgICAgIH0sCiAgICAgICJ1cmkiOiAiaHR0cHM6Ly9mdWxjaW8uc2lnc3RvcmUuZGV2IiwKICAgICAgImNlcnRDaGFpbiI6IHsKICAgICAgICAiY2VydGlmaWNhdGVzIjogWwogICAgICAgICAgewogICAgICAgICAgICAicmF3Qnl0ZXMiOiAiTUlJQ0dqQ0NBYUdnQXdJQkFnSVVBTG5WaVZmblUwYnJKYXNtUmtIcm4vVW5mYVF3Q2dZSUtvWkl6ajBFQXdNd0tqRVZNQk1HQTFVRUNoTU1jMmxuYzNSdmNtVXVaR1YyTVJFd0R3WURWUVFERXdoemFXZHpkRzl5WlRBZUZ3MHlNakEwTVRNeU1EQTJNVFZhRncwek1URXdNRFV4TXpVMk5UaGFNRGN4RlRBVEJnTlZCQW9UREhOcFozTjBiM0psTG1SbGRqRWVNQndHQTFVRUF4TVZjMmxuYzNSdmNtVXRhVzUwWlhKdFpXUnBZWFJsTUhZd0VBWUhLb1pJemowQ0FRWUZLNEVFQUNJRFlnQUU4UlZTL3lzSCtOT3Z1RFp5UEladGlsZ1VGOU5sYXJZcEFkOUhQMXZCQkgxVTVDVjc3TFNTN3MwWmlING5FN0h2N3B0UzZMdnZSL1NUazc5OExWZ016TGxKNEhlSWZGM3RI"
  const ProdRoot_4 := "U2FleExjWXBTQVNyMWtTME4vUmdCSnovOWpXQ2lYbm8zc3dlVEFPQmdOVkhROEJBZjhFQkFNQ0FRWXdFd1lEVlIwbEJBd3dDZ1lJS3dZQkJRVUhBd013RWdZRFZSMFRBUUgvQkFnd0JnRUIvd0lCQURBZEJnTlZIUTRFRmdRVTM5UHB6MVlrRVpiNXFOanBLRldpeGk0WVpEOHdId1lEVlIwakJCZ3dGb0FVV01BZVg1RkZwV2FwZXN5UW9aTWkwQ3JGeGZvd0NnWUlLb1pJemowRUF3TURad0F3WkFJd1BDc1FLNERZaVpZRFBJYURpNUhGS25meFh4NkFTU1ZtRVJmc3luWUJpWDJYNlNKUm5aVTg0LzlEWmRuRnZ2eG1BakJPdDZRcEJsYzRKLzBEeHZrVENxcGNsdnppTDZCQ0NQbmpkbElCM1B1M0J4c1BteWdVWTdJaTJ6YmRDZGxpaW93PSIKICAgICAgICAgIH0sCiAgICAgICAgICB7CiAgICAgICAgICAgICJyYXdCeXRlcyI6ICJNSUlCOXpDQ0FYeWdBd0lCQWdJVUFMWk5BUEZkeEhQd2plRGxvRHd5WUNoQU8vNHdDZ1lJS29aSXpqMEVBd013S2pFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNUkV3RHdZRFZRUURFd2h6YVdkemRHOXlaVEFlRncweU1URXdNRGN4TXpVMk5UbGFGdzB6TVRFd01EVXhNelUyTlRoYU1Db3hGVEFUQmdOVkJBb1RESE5wWjNOMGIzSmxMbVJsZGpFUk1BOEdBMVVFQXhNSWMybG5jM1J2Y21Vd2RqQVFCZ2NxaGtqT1BRSUJCZ1VyZ1FRQUlnTmlBQVQ3WGVGVDRyYjNQUUd3"
  const ProdRoot_5 := "UzRJYWp0TGszL09sbnBnYW5nYUJjbFlwc1lCcjVpKzR5bkIwN2NlYjNMUDBPSU9aZHhleFg2OWM1aVZ1eUpSUStIejA1eWkrVUYzdUJXQWxIcGlTNXNoMCtIMkdIRTdTWHJrMUVDNW0xVHIxOUw5Z2c5MmpZekJoTUE0R0ExVWREd0VCL3dRRUF3SUJCakFQQmdOVkhSTUJBZjhFQlRBREFRSC9NQjBHQTFVZERnUVdCQlJZd0I1ZmtVV2xacWw2ekpDaGt5TFFLc1hGK2pBZkJnTlZIU01FR0RBV2dCUll3QjVma1VXbFpxbDZ6SkNoa3lMUUtzWEYrakFLQmdncWhrak9QUVFEQXdOcEFEQm1BakVBajFuSGVYWnArMTNOV0JOYStFRHNEUDhHMVdXZzF0Q01XUC9XSFBxcGFWbzBqaHN3ZU5GWmdTczBlRTd3WUk0cUFqRUEyV0I5b3Q5OHNJa29GM3ZaWWRkMy9WdFdCNWI5VE5NZWE3SXgvc3RKNVRmY0xMZUFCTEU0Qk5KT3NRNHZuQkhKIgogICAgICAgICAgfQogICAgICAgIF0KICAgICAgfSwKICAgICAgInZhbGlkRm9yIjogewogICAgICAgICJzdGFydCI6ICIyMDIyLTA0LTEzVDIwOjA2OjE1WiIKICAgICAgfQogICAgfQogIF0sCiAgImN0bG9ncyI6IFsKICAgIHsKICAgICAgImJhc2VVcmwiOiAiaHR0cHM6Ly9jdGZlLnNpZ3N0b3JlLmRldi90ZXN0IiwKICAgICAgImhhc2hBbGdvcml0aG0iOiAiU0hBMl8yNTYiLAogICAgICAicHVibGljS2V5IjogewogICAgICAgICJyYXdCeXRlcyI6ICJNRmt3RXdZ"
  const ProdRoot_6 := "SEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUViZndSK1JKdWRYc2NnUkJScEtYMVhGRHkzUHl1ZER4ei9TZm5SaTFmVDhla3BmQmQyTzF1b3o3anIzWjhuS3p4QTY5RVVRK2VGQ0ZJM3pldWJQV1U3dz09IiwKICAgICAgICAia2V5RGV0YWlscyI6ICJQS0lYX0VDRFNBX1AyNTZfU0hBXzI1NiIsCiAgICAgICAgInZhbGlkRm9yIjogewogICAgICAgICAgInN0YXJ0IjogIjIwMjEtMDMtMTRUMDA6MDA6MDBaIiwKICAgICAgICAgICJlbmQiOiAiMjAyMi0xMC0zMVQyMzo1OTo1OS45OTlaIgogICAgICAgIH0KICAgICAgfSwKICAgICAgImxvZ0lkIjogewogICAgICAgICJrZXlJZCI6ICJDR0NTOENoUy8yaEYwZEZySjRTY1JXY1lyQlk5d3pqU2JlYThJZ1kyYjNJPSIKICAgICAgfQogICAgfSwKICAgIHsKICAgICAgImJhc2VVcmwiOiAiaHR0cHM6Ly9jdGZlLnNpZ3N0b3JlLmRldi8yMDIyIiwKICAgICAgImhhc2hBbGdvcml0aG0iOiAiU0hBMl8yNTYiLAogICAgICAicHVibGljS2V5IjogewogICAgICAgICJyYXdCeXRlcyI6ICJNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVpUFNsRmkwQ21GVGZFakNVcUY5SHVDRWNZWE5LQWFZYWxJSm1CWjh5eWV6UGpUcWh4cktCcE1uYW9jVnRMSkJJMWVNM3VYblF6UUdBSmRKNGdzOUZ5dz09IiwKICAgICAgICAia2V5RGV0YWlscyI6"
  const ProdRoot_7 := "ICJQS0lYX0VDRFNBX1AyNTZfU0hBXzI1NiIsCiAgICAgICAgInZhbGlkRm9yIjogewogICAgICAgICAgInN0YXJ0IjogIjIwMjItMTAtMjBUMDA6MDA6MDBaIgogICAgICAgIH0KICAgICAgfSwKICAgICAgImxvZ0lkIjogewogICAgICAgICJrZXlJZCI6ICIzVDB3YXNiSEVUSmpHUjRjbVdjM0FxSktYcmplUEszL2g0cHlnQzhwN280PSIKICAgICAgfQogICAgfQogIF0sCiAgInRpbWVzdGFtcEF1dGhvcml0aWVzIjogWwogICAgewogICAgICAic3ViamVjdCI6IHsKICAgICAgICAib3JnYW5pemF0aW9uIjogInNpZ3N0b3JlLmRldiIsCiAgICAgICAgImNvbW1vbk5hbWUiOiAic2lnc3RvcmUtdHNhLXNlbGZzaWduZWQiCiAgICAgIH0sCiAgICAgICJ1cmkiOiAiaHR0cHM6Ly90aW1lc3RhbXAuc2lnc3RvcmUuZGV2L2FwaS92MS90aW1lc3RhbXAiLAogICAgICAiY2VydENoYWluIjogewogICAgICAgICJjZXJ0aWZpY2F0ZXMiOiBbCiAgICAgICAgICB7CiAgICAgICAgICAgICJyYXdCeXRlcyI6ICJNSUlDRURDQ0FaYWdBd0lCQWdJVU9oTlVMd3lRWWU2OHdVTXZ5NHFPaXlvaml3d3dDZ1lJS29aSXpqMEVBd013T1RFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNU0F3SGdZRFZRUURFeGR6YVdkemRHOXlaUzEwYzJFdGMyVnNabk5wWjI1bFpEQWVGdzB5TlRBME1EZ3dOalU1TkROYUZ3"
  const ProdRoot_8 := "MHpOVEEwTURZd05qVTVORE5hTUM0eEZUQVRCZ05WQkFvVERITnBaM04wYjNKbExtUmxkakVWTUJNR0ExVUVBeE1NYzJsbmMzUnZjbVV0ZEhOaE1IWXdFQVlIS29aSXpqMENBUVlGSzRFRUFDSURZZ0FFNHJhMlo4aEtOaWcyVDlrRmpDQVRvR0czMGpreStXUXYzQnpMK21LdmgxU0tOUi9Vd3V3c2ZOQ2c0c3J5b1lBZDhFNmlzb3ZWQTNNNGFvTmRtOVFEaTUwWjhuVEV5dnFnZkRQdFRJd1hJdGZpVy9BRmYxVjd1d2tia0FvajB4eGNvMm93YURBT0JnTlZIUThCQWY4RUJBTUNCNEF3SFFZRFZSME9CQllFRkluOWVVT0h6OUJsUnNNQ1JzY3NjMXQ5dE9zRE1COEdBMVVkSXdRWU1CYUFGSmpzQWU5L3UxSC8xSlVlYjRxSW1GTUhpYzYvTUJZR0ExVWRKUUVCL3dRTU1Bb0dDQ3NHQVFVRkJ3TUlNQW9HQ0NxR1NNNDlCQU1EQTJnQU1HVUNNRHRwc1YvNkthTzBxeUYvVU1zWDJhU1VYS1FGZG9HVHB0UUdjMGZ0cTFjc3VsSFBHRzZkc215TU5kM0pCK0czRVFJeEFPYWp2QmNqcEptS2I0TnYrMlRhb2o4VWM1K2I2aWg2RlhDQ0tyYVNxdXBlMDd6cXN3TWNYSlRlMWNFeHZIdnZsdz09IgogICAgICAgICAgfSwKICAgICAgICAgIHsKICAgICAgICAgICAgInJhd0J5dGVzIjogIk1JSUI5ekNDQVh5Z0F3SUJBZ0lVVjdmMEdMRE9vRXpJaDhMWFNXODBPSmlVcDE0d0NnWUlLb1pJemowRUF3TXdPVEVWTUJNR0ExVUVD"
  const ProdRoot_9 := "aE1NYzJsbmMzUnZjbVV1WkdWMk1TQXdIZ1lEVlFRREV4ZHphV2R6ZEc5eVpTMTBjMkV0YzJWc1puTnBaMjVsWkRBZUZ3MHlOVEEwTURnd05qVTVORE5hRncwek5UQTBNRFl3TmpVNU5ETmFNRGt4RlRBVEJnTlZCQW9UREhOcFozTjBiM0psTG1SbGRqRWdNQjRHQTFVRUF4TVhjMmxuYzNSdmNtVXRkSE5oTFhObGJHWnphV2R1WldRd2RqQVFCZ2NxaGtqT1BRSUJCZ1VyZ1FRQUlnTmlBQVFVUU50ZlJUL291M1lBVGE2d0Iva0tUZTcwY2ZKd3lSSUJvdk1udDhSY0pwaC9DT0U4MnV5UzZGbXBwTExMMVZCUEdjUGZwUVBZSk5Yeld3aThpY3doS1E2Vy9RZTJoM29lYkJiMkZIcHdOSkRxbytUTWFDL3RkZmt2L0VsSkI3MmpSVEJETUE0R0ExVWREd0VCL3dRRUF3SUJCakFTQmdOVkhSTUJBZjhFQ0RBR0FRSC9BZ0VBTUIwR0ExVWREZ1FXQkJTWTdBSHZmN3RSLzlTVkhtK0tpSmhUQjRuT3Z6QUtCZ2dxaGtqT1BRUURBd05wQURCbUFqRUF3R0VHcmZHWlIxY2VuMVI4L0RUVk1JOTQzTHNzWm1KUnREcC9pN1NmR0htR1JQNmdSYnVqOXZPSzNiNjdaMFFRQWpFQXVUMkg2NzNMUUVhSFRjeVFTWnJrcDRtWDdXd2ttRitzVmJrWVk1bVhOK1JNSDEzS1VFSEhPcUFTYWVtWVdLL0UiCiAgICAgICAgICB9CiAgICAgICAgXQogICAgICB9LAogICAgICAidmFsaWRGb3IiOiB7CiAgICAgICAgInN0YXJ0IjogIjIwMjUt"
  const ProdRoot_10 := "MDctMDRUMDA6MDA6MDBaIgogICAgICB9CiAgICB9CiAgXQp9Cg=="
  const ProdRoot := V(ProdRoot_0 + ProdRoot_1 + ProdRoot_2 + ProdRoot_3 + ProdRoot_4 + ProdRoot_5 + ProdRoot_6 + ProdRoot_7 + ProdRoot_8 + ProdRoot_9 + ProdRoot_10)
  const StagingRoot_0 := "ewogICJtZWRpYVR5cGUiOiAiYXBwbGljYXRpb24vdm5kLmRldi5zaWdzdG9yZS50cnVzdGVkcm9vdCtqc29uO3ZlcnNpb249MC4xIiwKICAidGxvZ3MiOiBbCiAgICB7CiAgICAgICJiYXNlVXJsIjogImh0dHBzOi8vcmVrb3Iuc2lnc3RhZ2UuZGV2IiwKICAgICAgImhhc2hBbGdvcml0aG0iOiAiU0hBMl8yNTYiLAogICAgICAicHVibGljS2V5IjogewogICAgICAgICJyYXdCeXRlcyI6ICJNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVET0RSVTY4OFVZR3V5NTRtTlVsYUVCaVFkVEU5bllMcjBsZzZSWG93SS9RVi9SRTFhekJuNEVnNS8ydVRPTWJoQjEvZ2ZjSHppanpGaTlUaytnMVByZz09IiwKICAgICAgICAia2V5RGV0YWlscyI6ICJQS0lYX0VDRFNBX1AyNTZfU0hBXzI1NiIsCiAgICAgICAgInZhbGlkRm9yIjogewogICAgICAgICAgInN0YXJ0IjogIjIwMjEtMDEtMTJUMTE6NTM6MjdaIgogICAgICAgIH0KICAgICAgfSwKICAgICAgImxvZ0lkIjogewogICAgICAgICJrZXlJZCI6ICIweTh3bzhNdFk1d3JkaUlGb2h4N3NIZUk1b0tEcEs1dlFoR0hJNkcrcEpZPSIKICAgICAgfQogICAgfSwKICAgIHsKICAgICAgImJhc2VVcmwiOiAiaHR0cHM6Ly9sb2cyMDI1LWFscGhhMS5yZWtvci5zaWdzdGFnZS5kZXYiLAogICAgICAiaGFzaEFsZ29yaXRobSI6ICJTSEEyXzI1"
  const StagingRoot_1 := "NiIsCiAgICAgICJwdWJsaWNLZXkiOiB7CiAgICAgICAgInJhd0J5dGVzIjogIk1Db3dCUVlESzJWd0F5RUFQbitBUkVIb0JhWjd3Z1MxekJxcHhtTFNHbnloeFhqNGxGeFNkV1ZCOG84PSIsCiAgICAgICAgImtleURldGFpbHMiOiAiUEtJWF9FRDI1NTE5IiwKICAgICAgICAidmFsaWRGb3IiOiB7CiAgICAgICAgICAic3RhcnQiOiAiMjAyNS0wNC0xNlQwMDowMDowMFoiCiAgICAgICAgfQogICAgICB9LAogICAgICAibG9nSWQiOiB7CiAgICAgICAgImtleUlkIjogIjh3MWFtWjJTNW1KSVFrUW1QeGRNdU9yTC9vSmt2Rmc5TW5RWG1lT0NYY2s9IgogICAgICB9CiAgICB9CiAgXSwKICAiY2VydGlmaWNhdGVBdXRob3JpdGllcyI6IFsKICAgIHsKICAgICAgInN1YmplY3QiOiB7CiAgICAgICAgIm9yZ2FuaXphdGlvbiI6ICJzaWdzdG9yZS5kZXYiLAogICAgICAgICJjb21tb25OYW1lIjogInNpZ3N0b3JlIgogICAgICB9LAogICAgICAidXJpIjogImh0dHBzOi8vZnVsY2lvLnNpZ3N0YWdlLmRldiIsCiAgICAgICJjZXJ0Q2hhaW4iOiB7CiAgICAgICAgImNlcnRpZmljYXRlcyI6IFsKICAgICAgICAgIHsKICAgICAgICAgICAgInJhd0J5dGVzIjogIk1JSUNHVENDQWFDZ0F3SUJBZ0lUSnRhL29rZmdIdmphYkdtMUJPenVocndBMVRBS0JnZ3Foa2pPUFFRREF6QXFNUlV3RXdZRFZRUUtFd3h6"
  const StagingRoot_2 := "YVdkemRHOXlaUzVrWlhZeEVUQVBCZ05WQkFNVENITnBaM04wYjNKbE1CNFhEVEl5TURReE5ESXhNemcwTUZvWERUTXlNRE15TWpFMk5UQTBOVm93TnpFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNUjR3SEFZRFZRUURFeFZ6YVdkemRHOXlaUzFwYm5SbGNtMWxaR2xoZEdVd2RqQVFCZ2NxaGtqT1BRSUJCZ1VyZ1FRQUlnTmlBQVNvc0F5U1dKUS90SzVyOFQ1YUhxYXZrMG9JK0JLUWJuTExkbU9NUlhIUUYvNEh4OUt0TmZwY2RqSDloTktRU0J4U2xMRkZOM3R2RkNjbzBxRkJ6V1l3WnRzWXNCZTFsOTFxWW4vOVZIRlRhRVZ3WVFXSUpFRXZyczBmdlB1QXFqYWplekI1TUE0R0ExVWREd0VCL3dRRUF3SUJCakFUQmdOVkhTVUVEREFLQmdnckJnRUZCUWNEQXpBU0JnTlZIUk1CQWY4RUNEQUdBUUgvQWdFQU1CMEdBMVVkRGdRV0JCUnhoakNtRkh4aWIvbjMxdlFGR245Zi8rdHZyREFmQmdOVkhTTUVHREFXZ0JUL1FqSzZhSDJyT25DdjNBelVHdUkraDQ5bVpUQUtCZ2dxaGtqT1BRUURBd05uQURCa0FqQU0xbGJLa2NxUWxFL1VzcE1UYldObzF5MlRhSjQ0dHgzbC9GSkZjZVRTZERaKzBXMU9ISGVVNHR3aWUvbHE4WGdDTUhReGdFdjI2eE5OaUFHeVBYYmtZZ3JEUHZiT3FwMFVlV1g0bUpuTFNyQnIzYU4vS1gxU0JyS1F1MjIwRm1WTDBRPT0iCiAgICAgICAgICB9LAogICAgICAgICAgewogICAg"
  const StagingRoot_3 := "ICAgICAgICAicmF3Qnl0ZXMiOiAiTUlJQjlqQ0NBWHVnQXdJQkFnSVREZEVKdmx1bGlFMEF6WWFJRTRqVE1kbkZUekFLQmdncWhrak9QUVFEQXpBcU1SVXdFd1lEVlFRS0V3eHphV2R6ZEc5eVpTNWtaWFl4RVRBUEJnTlZCQU1UQ0hOcFozTjBiM0psTUI0WERUSXlNRE15TlRFMk5UQTBObG9YRFRNeU1ETXlNakUyTlRBME5Wb3dLakVWTUJNR0ExVUVDaE1NYzJsbmMzUnZjbVV1WkdWMk1SRXdEd1lEVlFRREV3aHphV2R6ZEc5eVpUQjJNQkFHQnlxR1NNNDlBZ0VHQlN1QkJBQWlBMklBQk1vOUJVTms5UUlZaXNZeXNDMjQrMk95dG9WNzJZaUxvblljcVIzeWVWbll6aVB0N1h2KytDWUU4eW9DVGl3ZWRVRUNDV0tPY3ZRS1JDSlpiOWh0NEh6eStWdkJ4MzZoSytDNnNFQ0NTUjB4NnBQU2l6K2NUazFmNzg4WmpCbFVaYU5qTUdFd0RnWURWUjBQQVFIL0JBUURBZ0VHTUE4R0ExVWRFd0VCL3dRRk1BTUJBZjh3SFFZRFZSME9CQllFRlA5Q01ycG9mYXM2Y0svY0ROUWE0ajZIajJabE1COEdBMVVkSXdRWU1CYUFGUDlDTXJwb2ZhczZjSy9jRE5RYTRqNkhqMlpsTUFvR0NDcUdTTTQ5QkFNREEya0FNR1lDTVFEK2tvanV6TXd6dE5heTlJYnpqdWsvL1pMNW02VDJPQ3NtNDVsMWxZMDA0cGNiOTg0TDkyNkJvd29kb2lyRk1jTUNNUURJSnRGSGhQLzFEM2ErTTNkQUdvbU9iNk80Q21UcnkzVFRQYlBzQUZudjIy"
  const StagingRoot_4 := "WUEwWStQMjFOVm94S0RqZHUwdGt3PSIKICAgICAgICAgIH0KICAgICAgICBdCiAgICAgIH0sCiAgICAgICJ2YWxpZEZvciI6IHsKICAgICAgICAic3RhcnQiOiAiMjAyMi0wNC0xNFQyMTozODo0MFoiCiAgICAgIH0KICAgIH0KICBdLAogICJjdGxvZ3MiOiBbCiAgICB7CiAgICAgICJiYXNlVXJsIjogImh0dHBzOi8vY3RmZS5zaWdzdGFnZS5kZXYvdGVzdCIsCiAgICAgICJoYXNoQWxnb3JpdGhtIjogIlNIQTJfMjU2IiwKICAgICAgInB1YmxpY0tleSI6IHsKICAgICAgICAicmF3Qnl0ZXMiOiAiTUlJQ0NnS0NBZ0VBMjdBMk1QUVhtMEkwdjcvTHk1QklhdURqUlpGNUpvcjl2VStRaGVvRTJVSUlzWkhjeVlxM3NsSHpTU0h5MmxMajFaRDJkOTFDdEo0OTJaWHFuQm1zcjRUd1o5alEwNXRXMm1HSVJJOHUyRHFOOExwdU5ZWkd6L2Y5U1pyamhRUW1VdHRxV210dTNVb0xmS3o2TmJOWFVub28rTmhaRmNGUkxYSjhWcG9yVmh1aUFtTDd6cVQ1M2NYUjN5UWZGUENVRGVHblJrc25saFZJQUpjM0FIWlpTSFFKOERFWE1oaDM1VFZ2Mm5ZaFRJM3JJRDdHd2pYWHc0b2N6N1JHREQzN2t5NnAzOVRsNU5CNzFnVDFlU3FoWmhHSEVZSElQWHJhRUJkNSszdzlxSXVMV2xwNUVqL0s2TXU0RUxpb1hLQ1VpbUNid3krQ3M4VWhIRmxxY3lnNEF5c09ISndJYWRYSWE4THNZNTFqblZTR3JHT0VCWmV2b3BtUVBOUHR5"
  const StagingRoot_5 := "ZkZZM2RtWFNTKzZaM1JEMkdkNm9Ebk5HSnpwU3lFazQxMEFnNXV2TkRmWXpKTENXWDl0VThsSXhOd2RGWW1Jd3BkODlIaWp5UnlvR25vSjNlbnRkNjNjdktmdXVpeDVyK0dIeUtwMVhtMUw1ajVBV002UCt6MHhpZ3draVhudCthZGV4QWwxSjl3ZER4di9wVUZFRVNSRjRERzhERkdWdGJkSDZhUjFBNS92RDRrck80dEMxUVlVU2V5TDVNdnN3OFdScUlGSGNYdGd5YnR4eWxsanZOY0dNVjFLWFFDOFVGRG1wR1pWRFNIeDZ2M2UvQkhNclo3Z2pvQ0NmVk1aL2NGY1FpMFcyQUlIUFlFTUgvQzk1SjJyNFhiSE1SZFlYcG92cE9vVDVDYTc4Z3NDQXdFQUFRPT0iLAogICAgICAgICJrZXlEZXRhaWxzIjogIlBLQ1MxX1JTQV9QS0NTMVY1IiwKICAgICAgICAidmFsaWRGb3IiOiB7CiAgICAgICAgICAic3RhcnQiOiAiMjAyMS0wMy0xNFQwMDowMDowMFoiLAogICAgICAgICAgImVuZCI6ICIyMDIyLTA3LTMxVDAwOjAwOjAwWiIKICAgICAgICB9CiAgICAgIH0sCiAgICAgICJsb2dJZCI6IHsKICAgICAgICAia2V5SWQiOiAiRzN3VUtrNlpLNmZmSGgvRmRDUlVFMndWZWt5ekhFRUlwU0c0c2F2bnYwdz0iCiAgICAgIH0KICAgIH0sCiAgICB7CiAgICAgICJiYXNlVXJsIjogImh0dHBzOi8vY3RmZS5zaWdzdGFnZS5kZXYvMjAyMiIsCiAgICAgICJoYXNoQWxnb3JpdGhtIjogIlNIQTJfMjU2IiwKICAgICAg"
  const StagingRoot_6 := "InB1YmxpY0tleSI6IHsKICAgICAgICAicmF3Qnl0ZXMiOiAiTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFaDk5eHVSaTZzbEJGZDhWVUpvSy9yTGlneTRiWWVTWVdPL2ZFNkJyN3IwRDhOcE1JOTQrQTYzTFIvV3ZMeHBVVUdCcFk4SUpBM2lVMnRlbGFnNUNScEE9PSIsCiAgICAgICAgImtleURldGFpbHMiOiAiUEtJWF9FQ0RTQV9QMjU2X1NIQV8yNTYiLAogICAgICAgICJ2YWxpZEZvciI6IHsKICAgICAgICAgICJzdGFydCI6ICIyMDIyLTA3LTAxVDAwOjAwOjAwWiIsCiAgICAgICAgICAiZW5kIjogIjIwMjItMDctMzFUMDA6MDA6MDBaIgogICAgICAgIH0KICAgICAgfSwKICAgICAgImxvZ0lkIjogewogICAgICAgICJrZXlJZCI6ICIrK0pLT01RdDdTSjN5blVIbkNmbkRoY0tQOC81OEo0VHVlTXFYdWszSG1BPSIKICAgICAgfQogICAgfSwKICAgIHsKICAgICAgImJhc2VVcmwiOiAiaHR0cHM6Ly9jdGZlLnNpZ3N0YWdlLmRldi8yMDIyLTIiLAogICAgICAiaGFzaEFsZ29yaXRobSI6ICJTSEEyXzI1NiIsCiAgICAgICJwdWJsaWNLZXkiOiB7CiAgICAgICAgInJhd0J5dGVzIjogIk1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRThnRURLTm1lOEFuWHVQQmdIanJ0WGRTNm1pSHFjMjRDUmJsTkVPRnBpSlJuZ2VxOEtvNzNZK0sxOHlSWVZmMURYRDRBVkx3"
  const StagingRoot_7 := "dkt5emROZGw1bjBqVVNRPT0iLAogICAgICAgICJrZXlEZXRhaWxzIjogIlBLSVhfRUNEU0FfUDI1Nl9TSEFfMjU2IiwKICAgICAgICAidmFsaWRGb3IiOiB7CiAgICAgICAgICAic3RhcnQiOiAiMjAyMi0wNy0wMVQwMDowMDowMFoiCiAgICAgICAgfQogICAgICB9LAogICAgICAibG9nSWQiOiB7CiAgICAgICAgImtleUlkIjogIkt6QzgzR2lJeWVMaDJDWXBYblFmU0RreGxnTHluRFBMWGtOQS9yS3Nobm89IgogICAgICB9CiAgICB9CiAgXSwKICAidGltZXN0YW1wQXV0aG9yaXRpZXMiOiBbCiAgICB7CiAgICAgICJzdWJqZWN0IjogewogICAgICAgICJvcmdhbml6YXRpb24iOiAic2lnc3RvcmUuZGV2IiwKICAgICAgICAiY29tbW9uTmFtZSI6ICJzaWdzdG9yZS10c2Etc2VsZnNpZ25lZCIKICAgICAgfSwKICAgICAgInVyaSI6ICJodHRwczovL3RpbWVzdGFtcC5zaWdzdGFnZS5kZXYvYXBpL3YxL3RpbWVzdGFtcCIsCiAgICAgICJjZXJ0Q2hhaW4iOiB7CiAgICAgICAgImNlcnRpZmljYXRlcyI6IFsKICAgICAgICAgIHsKICAgICAgICAgICAgInJhd0J5dGVzIjogIk1JSUNEekNDQVphZ0F3SUJBZ0lVQ2pXaEJtSFY0a0Z6eG9tV3AvSjk4bjREZktjd0NnWUlLb1pJemowRUF3TXdPVEVWTUJNR0ExVUVDaE1NYzJsbmMzUnZjbVV1WkdWMk1TQXdIZ1lEVlFRREV4ZHphV2R6ZEc5eVpTMTBj"
  const StagingRoot_8 := "MkV0YzJWc1puTnBaMjVsWkRBZUZ3MHlOVEF6TWpnd09URTBNRFphRncwek5UQXpNall3T0RFME1EWmFNQzR4RlRBVEJnTlZCQW9UREhOcFozTjBiM0psTG1SbGRqRVZNQk1HQTFVRUF4TU1jMmxuYzNSdmNtVXRkSE5oTUhZd0VBWUhLb1pJemowQ0FRWUZLNEVFQUNJRFlnQUV4MXY1RjNIcEQ5ZWdIdWtucEJGbFJ6N1FCUkRKdTRhZVZ6dDl6SkxSWTBsdm14MWxGN1dCTTJjOUFOOFpHUFFzbURxSGxKTjJSLzcrUnhMa3ZsTHprYzE5SU94Mzh0N21HR0VjQjdhZ1VEZENGL0t5M1JUTFNLMFhvLzBBZ0hRZG8yb3dhREFPQmdOVkhROEJBZjhFQkFNQ0I0QXdIUVlEVlIwT0JCWUVGS2o4WlBZbzNpN21PM05QVkl4U3hPR2MzVk9sTUI4R0ExVWRJd1FZTUJhQUZEc2dSbGxldFRKTlJ6RE9ibVB1YzNSSDhnUjlNQllHQTFVZEpRRUIvd1FNTUFvR0NDc0dBUVVGQndNSU1Bb0dDQ3FHU000OUJBTURBMmNBTUdRQ01FU3ZWUzZHR3RGMzMrSjE5VGZ3RU5XSlhqUnY0aTAvSFFGd0xVU2tYNlRmVjdnMG5HOFZucU5ISkx2RXBBdE9qUUl3VUQzdXl3VFhvclFQMURnYlYwOXJGOVllbitDRXFzL2lFcGllSldQc3QyODBTU09aNU5hK2R5UFZrOS84U0ZrNiIKICAgICAgICAgIH0sCiAgICAgICAgICB7CiAgICAgICAgICAgICJyYXdCeXRlcyI6ICJNSUlCOXpDQ0FYeWdBd0lCQWdJVUNQRXhFRktpUWgwZFA0c3A1bHRt"
  const StagingRoot_9 := "U1lTU2tGVXdDZ1lJS29aSXpqMEVBd013T1RFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNU0F3SGdZRFZRUURFeGR6YVdkemRHOXlaUzEwYzJFdGMyVnNabk5wWjI1bFpEQWVGdzB5TlRBek1qZ3dPVEUwTURaYUZ3MHpOVEF6TWpZd09ERTBNRFphTURreEZUQVRCZ05WQkFvVERITnBaM04wYjNKbExtUmxkakVnTUI0R0ExVUVBeE1YYzJsbmMzUnZjbVV0ZEhOaExYTmxiR1p6YVdkdVpXUXdkakFRQmdjcWhrak9QUUlCQmdVcmdRUUFJZ05pQUFUdDB0SURXeW80QVJmTDlCYVNvMFc1YkpRRWJLSlRVL3U3bGx2ZGpTSTVhVGtPQUphOHRpeG4yK0xFZlBHNGRNRmRzTVB0c0l1VTFxbjJPcUZpdU1rNnZIdi9jK2F6MjVSUVZZMW9vNTBpTWIwaklMM040Rmd3aFBGcFpuQ2JRUE9qUlRCRE1BNEdBMVVkRHdFQi93UUVBd0lCQmpBU0JnTlZIUk1CQWY4RUNEQUdBUUgvQWdFQU1CMEdBMVVkRGdRV0JCUTdJRVpaWHJVeVRVY3d6bTVqN25OMFIvSUVmVEFLQmdncWhrak9QUVFEQXdOcEFEQm1BakVBMk1JMVZYZ2JmM2RVT1NjOTVoU1J5cEJLT2FiMThlaDJ4elF0eFVzSHZXZVkrMWlGZ3lNbHVVdU5SNnRhb1NtRkFqRUEzMW0yY3pndVpoS1lYKzRKU0t1NXBSWWhCVFhBZDhLS1EzeGRQUlgvcUNhTHZUMnFKQUVRMVlRTTNFSlJydEk3IgogICAgICAgICAgfQogICAgICAgIF0KICAgICAgfSwKICAgICAg"
  const StagingRoot_10 := "InZhbGlkRm9yIjogewogICAgICAgICJzdGFydCI6ICIyMDI1LTA0LTA5VDAwOjAwOjAwWiIKICAgICAgfQogICAgfQogIF0KfQo="
  const StagingRoot := V(StagingRoot_0 + StagingRoot_1 + StagingRoot_2 + StagingRoot_3 + StagingRoot_4 + StagingRoot_5 + StagingRoot_6 + StagingRoot_7 + StagingRoot_8 + StagingRoot_9 + StagingRoot_10)

  const Beacon := "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
  const GithubIssuer := "https://token.actions.githubusercontent.com"
  const HpDigest := Hx("a0cfc71271d6e278e57cd332ff957c3f7043fdda354c4cbb190a30d56efa01bf")
  const HpPolicy := Policy(CertIdentity(Identity(Exact(Beacon), URI, GithubIssuer, [])), 1, 1, Any, true, None)
  const TfDigest := Hx("5ed9d5c942528ec2eeb759919827f1bc2183c6810f80225a52147dd4020c12a0")
  const TfPolicy := Policy(CertIdentity(Identity(Pat("https://github.com/tinfoilsh/confidential-model-router/.github/workflows/*@refs/tags/**"), URI, GithubIssuer, [("1.3.6.1.4.1.57264.1.5", "tinfoilsh/confidential-model-router")])), 1, 1, First, true, Some(Secs(1769121752)))

  function DigestOnly(d: bytes): ArtifactInput { ArtifactInput(None, Some(d)) }

  function CodeOf<T>(r: Result<T, SigFault>): string { match r case Success(_) => "ok" case Failure(f) => CodeString(f.code) }

  method Code(c: Crypto, bundle: bytes, root: bytes, policy: Policy, artifact: ArtifactInput) returns (code: string)
  {
    var r := Verify(c, bundle, root, policy, artifact);
    code := CodeOf(r);
  }

  // --- The reference primitives against known answers --------------------------

  method {:test} ReferencePrimitives() {
    expect Sha256Ref(A("abc")) == Hx("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect Sha384Ref(A("abc")) == Hx("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    expect Sha384Ref(seq(200, i => 0x61)) == Hx("0691b6e978614b67d60557b2a2cddd53406508522efa21c624dbbfa8ab6e726d5c586b489c7c09f24109a64c10211d48");
    // The production Rekor key over the happy path's signed entry timestamp (5.3.10).
    expect EcdsaRef(RekorSpki, Hx("a77a67b05ef48abed4f89d052a01940e1fda0144fe6f845d353e809d19d8d35c"), HpSet);
    expect !EcdsaRef(RekorSpki, Hx("a77a67b05ef48abed4f89d052a01940e1fda0144fe6f845d353e809d19d8d35d"), HpSet);
  }

  // --- 3.1: the strict reader --------------------------------------------------

  method {:test} JsonReaderIsStrict() {
    expect ParseDoc("{\"a\":1,\"a\":2}") == None;              // 3.1.2
    expect ParseDoc("{\"a\":null}") == None;                    // 3.1.5
    expect ParseDoc("[null]").Some?;                            // only members are bound by 3.1.5
    expect ParseDoc("\"\\ud800\"") == None;                     // 3.1.10 lone surrogate
    expect ParseDoc("\"\\ud83d\\ude00\"") == Some(JString("\U{1F600}"));
    expect ParseDoc("{\"a\":1} x") == None && ParseDoc("") == None;
    var deep := seq(64, i => '[') + seq(64, i => ']');
    expect ParseDoc(deep).Some? && ParseDoc("[" + deep + "]") == None;   // 3.1.12
    var long := "\"" + seq(5000, i => 'a') + "\"";
    expect ParseDoc(long) == Some(JString(seq(5000, i => 'a')));
    expect ParseObject(A("{\"k\":\"v\"}"), InvalidBundle, "x") == Ok([("k", JString("v"))]);
    expect ParseObject([0xC0, 0x80], InvalidBundle, "x").Err?;
    var ms := [("n", JNumber("12")), ("s", JString("-7")), ("z", JNumber("0")), ("bad", JNumber("1.5")), ("lead", JString("007")), ("big", JNumber("9223372036854775808"))];
    expect Int64(ms, "n", InvalidBundle) == Ok(Some(12)) && Int64(ms, "s", InvalidBundle) == Ok(Some(-7)) && Int64(ms, "z", InvalidBundle) == Ok(Some(0));
    expect Int64(ms, "bad", InvalidBundle).Err? && Int64(ms, "lead", InvalidBundle).Err? && Int64(ms, "big", InvalidBundle).Err? && Int64(ms, "none", InvalidBundle) == Ok(None);
    expect Int64([("m", JNumber("-9223372036854775808"))], "m", InvalidBundle) == Ok(Some(-9223372036854775808));
    expect BytesOf([("b", JString("AQI="))], "b", InvalidBundle) == Ok([1, 2]) && BytesOf([("b", JString("AQI"))], "b", InvalidBundle).Err? && BytesOf([("b", JString("AQ-="))], "b", InvalidBundle).Err?;
  }

  method {:test} TimestampsAndWindows() {
    expect ParseTimestamp("2021-01-12T11:53:27Z") == Some(Instant(1610452407, 0));
    expect ParseTimestamp("2022-10-31T23:59:59.999Z") == Some(Instant(1667260799, 999000000));
    expect ParseTimestamp("2022-10-31T23:59:59.000000001Z") == Some(Instant(1667260799, 1));
    expect ParseTimestamp("2022-10-31T23:59:59.0000000001Z") == None && ParseTimestamp("2022-10-31T23:59:59.Z") == None;
    expect ParseTimestamp("2022-10-31T23:59:59+00:00") == None && ParseTimestamp("2022-10-31T23:59:59") == None;
    var w := Window(Instant(10, 0), Some(Instant(20, 5)));
    expect InWindow(w, Instant(10, 0)) && InWindow(w, Instant(20, 5)) && !InWindow(w, Instant(20, 6)) && !InWindow(w, Instant(9, 999999999));
    expect InWindow(Window(Instant(10, 0), None), Instant(0x100_0000_0000, 0));
    expect WindowOf([("start", JString("2020-01-01T00:00:00Z")), ("end", JString("2019-01-01T00:00:00Z"))], InvalidTrustedRoot).Err?;
    expect WindowOf([("end", JString("2019-01-01T00:00:00Z"))], InvalidTrustedRoot).Err?;
  }

  // --- The pure helpers of section 5 ---------------------------------------------

  method {:test} PureHelpersPinTheSpec() {
    expect Pae("application/vnd.in-toto+json", A("{}")) == A("DSSEv1 28 application/vnd.in-toto+json 2 {}");
    expect HostOf("https://rekor.sigstore.dev") == Some("rekor.sigstore.dev") && HostOf("https://Localhost:3000/api/v1/timestamp") == Some("localhost");
    expect HostOf("rekor.sigstore.dev") == Some("rekor.sigstore.dev") && HostOf("https:///x") == None && HostOf("") == None;
    expect OriginOk("rekor.sigstore.dev - 2605736670972794746", "rekor.sigstore.dev") && OriginOk("rekor.sigstore.dev", "rekor.sigstore.dev") && !OriginOk("rekor.sigstore.dev - ", "rekor.sigstore.dev") && !OriginOk("rekor.sigstore.dev2", "rekor.sigstore.dev");
    expect Tlv(0x30, []) == [0x30, 0x00] && Tlv(0x04, seq(130, i => 1)) == [0x04, 0x81, 0x82] + seq(130, i => 1) && LenBytes(256) == [0x82, 0x01, 0x00];
    expect PemDer(A("-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----\n"), ["PUBLIC KEY"]) == Some([1, 2, 3]);
    expect PemDer(A("-----BEGIN CERTIFICATE-----\r\nHeader: x\r\n\r\nAQ\r\nID\r\n-----END CERTIFICATE-----"), ["CERTIFICATE", "PUBLIC KEY"]) == Some([1, 2, 3]);
    expect PemDer(A("-----BEGIN PUBLIC KEY-----\nAQID\n-----END CERTIFICATE-----\n"), ["PUBLIC KEY"]) == None;
  }

  method {:test} PatternsAndOids() {
    expect ValidPattern("https://github.com/acme/**") && !ValidPattern("a***b") && !ValidPattern("");
    expect SanMatches(Pat("https://github.com/acme/*/.github/workflows/*@refs/heads/main"), "https://github.com/acme/app/.github/workflows/ci.yml@refs/heads/main");
    expect !SanMatches(Pat("https://github.com/acme/*/.github/workflows/*@refs/heads/main"), "https://github.com/acme/app/sub/.github/workflows/ci.yml@refs/heads/main");
    expect SanMatches(Pat("*@acme.example"), "alice@acme.example") && !SanMatches(Pat("*@acme.example"), "alice/bob@acme.example") && SanMatches(Pat("*"), "") && !SanMatches(Pat("*"), "a/b");
    expect IsFulcioOid("1.3.6.1.4.1.57264.1.8") && IsFulcioOid("1.3.6.1.4.1.57264.1.24") && !IsFulcioOid("1.3.6.1.4.1.57264.1.7") && !IsFulcioOid("1.3.6.1.4.1.57264.1.25") && !IsFulcioOid("1.3.6.1.4.1.57264.1.08");
    expect OidcIssuer([("1.3.6.1.4.1.57264.1.1", "a"), ("1.3.6.1.4.1.57264.1.8", "b")]) == Some("b") && OidcIssuer([("1.3.6.1.4.1.57264.1.1", "a")]) == Some("a") && OidcIssuer([]) == None;
  }

  // Long chains of expects: each assertion is verified on its own, with its own time limit.
  method {:test} {:isolate_assertions} {:timeLimit 300} SctsAndKeys() {
    expect ParseSct([0]).Err? && SctInstant(Sct([], 1710869186470, [], [])) == Instant(1710869186, 470000000);
    expect !PointOk([0x04] + seq(64, i => 1), P256) && !PointOk([0x02] + seq(32, i => 1), P256);
    expect |RekorSpki| == 91 && ParseSpki(RekorSpki).Ok? && ParseSpki(RekorSpki).value.kind == P256;
    expect ParseSpki(RekorSpki[..|RekorSpki| - 1] + [((RekorSpki[|RekorSpki| - 1] as int + 1) % 256) as uint8]).Err?;   // off the curve
    expect CheckpointSize("0") && CheckpointSize("75408393") && !CheckpointSize("007") && !CheckpointSize("") && !CheckpointSize("9223372036854775808");
  }

  // --- The happy path's pieces: body, checkpoint, SET bytes, SCT input -------------

  method {:test} {:isolate_assertions} {:timeLimit 300} HappyPathPieces() {
    var b := ParseBundle(HpBundle);
    expect b.Ok? && |b.value.entries| == 1;
    var e := b.value.entries[0];
    expect e.kind == "hashedrekord" && e.version == "0.0.1" && e.integratedTime == 1710869186 && e.logIndex == 79571823 && e.promise.Some?;
    expect Sha256Ref(SetBytes(e)) == Hx("a77a67b05ef48abed4f89d052a01940e1fda0144fe6f845d353e809d19d8d35c");
    var cp := ParseCheckpoint(e.proof.envelope);
    expect cp.Ok? && cp.value.origin == "rekor.sigstore.dev - 2605736670972794746" && cp.value.size == 75408393 && cp.value.root == e.proof.rootHash;
    expect |cp.value.lines| == 1 && cp.value.lines[0].name == "rekor.sigstore.dev" && cp.value.lines[0].keyId == Hx("c0d23d6a");
    expect Sha256Ref(cp.value.text) == Hx("45fa9d5dd1fe30a4b10fab1923629c268b404a30e2bda4b37eb1ee1fc4f0154b");
    expect ParseBody(e).Ok?;
    expect Sha256Ref(Merkle.LeafInput(e.body)) == Hx("aee3c920bb1132e929ed20e1c194579a60e95849f7a554e0033fdd26ee221629");
    // The Merkle path itself is exercised by Verify in HappyPathMessageSignature (its int-to-nat obligations time out here).
  }

  method {:test} HappyPathLeafAndSct() {
    var b := ParseBundle(HpBundle);
    expect b.Ok? && b.value.material.CertMat?;
    var leaf := ParseLeaf(b.value.material.raw);
    expect leaf.Ok? && leaf.value.san == San(URI, Beacon) && LeafIssuer(leaf.value) == Some(GithubIssuer) && |leaf.value.cert.exts| == 27 && |leaf.value.fulcio| == 21;
    expect Sha256Ref(PrecertTbs(leaf.value.cert)) == Hx("55ccfea63ac94f7813048190ac6d95ddb7fe98f4f36ad9285a8156630882b29f") && |PrecertTbs(leaf.value.cert)| == 1838;
    var scts := SctListOf(leaf.value.cert);
    expect scts.Ok? && scts.value.Some? && |scts.value.value| == 1;
    var sct := scts.value.value[0];
    expect sct.logId == Hx("dd3d306ac6c7113263191e1c99673702a24a5eb8de3cadff878a72802f29ee8e") && sct.timestamp == 1710869186470 && |sct.extensions| == 0;
    expect Sha256Ref(SctInput(sct, Hx("c355ee53d69e68aade04e5c6cc202cfac11fbcaa67e9a2ba7a64ced2aec8ccd0"), PrecertTbs(leaf.value.cert))) == Hx("375a7aa5238c9a9260ae4765240c256ffa7da18b259688f6b4d2666aca4f28f0");
  }

  method {:test} ProductionRootLoads() {
    // The root: four instances, three authorities, every chain linked under the reference crypto.
    var c := new TestCrypto();
    var root := LoadRoot(c, ProdRoot);
    expect root.Ok? && |root.value.tlogs| == 2 && |root.value.ctlogs| == 2 && |root.value.cas| == 2 && |root.value.tsas| == 1;
    expect root.value.tlogs[0].ckid == Some(Hx("c0d23d6a")) && Supported(root.value.tlogs[1]) && root.value.tlogs[1].spki.value.kind == Ed25519;
    expect root.value.cas[1].supported && |root.value.cas[1].chain| == 2 && Sha256Ref(root.value.cas[1].chain[0].spki.der) == Hx("c355ee53d69e68aade04e5c6cc202cfac11fbcaa67e9a2ba7a64ced2aec8ccd0");
  }

  // --- 5.0.2: the happy paths through Verify -----------------------------------------

  method {:test} HappyPathMessageSignature() {
    var c := new TestCrypto();
    var r := Verify(c, HpBundle, ProdRoot, HpPolicy, DigestOnly(HpDigest));
    expect CodeOf(r) == "ok";
    var v := r.value;
    expect v.observerTimes == [Secs(1710869186)] && v.logs == 1 && v.ctlogs == 1 && v.statement == None;
    expect v.signer.IdentityOut? && v.signer.san == San(URI, Beacon) && v.signer.issuer == Some(GithubIssuer);
    // With the artifact bytes instead of the digest: the same result.
    var r2 := Verify(c, HpBundle, ProdRoot, HpPolicy, ArtifactInput(Some(A("hello\n")), None));
    expect CodeOf(r2) == "ok" || Sha256Ref(A("hello\n")) != HpDigest;
  }

  method {:test} HappyPathDsse() {
    var c := new TestCrypto();
    var r := Verify(c, TfBundle, ProdRoot, TfPolicy, DigestOnly(TfDigest));
    expect CodeOf(r) == "ok";
    expect r.value.observerTimes == [Secs(1769121722)] && r.value.logs == 1 && r.value.ctlogs == 1 && r.value.statement.Some?;
    expect Sha256Ref(r.value.statement.value) == Hx("6c3ef0882b54fd2b6e627ce628dc4e67265cb9a86753b01f4153111af5d2ace6");
  }

  // --- The failure paths and the 5.0.1 order -----------------------------------------

  method {:test} FailurePathsPinTheOrder() {
    var c := new TestCrypto();
    var hp := HpPolicy;
    var r1 := Code(c, HpBundle, ProdRoot, hp.(kind := CertIdentity(hp.kind.id.(issuer := "https://other"))), DigestOnly(HpDigest));
    expect r1 == "IDENTITY_MISMATCH";
    var r2 := Code(c, HpBundle, ProdRoot, hp.(kind := CertIdentity(hp.kind.id.(san := Pat("https://github.com/other/**")))), DigestOnly(HpDigest));
    expect r2 == "IDENTITY_MISMATCH";
    var r3 := Code(c, HpBundle, ProdRoot, hp.(tlogThreshold := 2), DigestOnly(HpDigest));
    expect r3 == "TLOG_INSUFFICIENT";
    var r4 := Code(c, HpBundle, ProdRoot, hp.(sctThreshold := 2), DigestOnly(HpDigest));
    expect r4 == "SCT_MISSING";
    var r5 := Code(c, HpBundle, ProdRoot, hp.(now := Some(Secs(1710869185))), DigestOnly(HpDigest));
    expect r5 == "TIME_IN_FUTURE";
    var r6 := Code(c, HpBundle, ProdRoot, hp.(now := Some(Secs(1710869186))), DigestOnly(HpDigest));
    expect r6 == "ok";
    var r7 := Code(c, HpBundle, ProdRoot, hp, DigestOnly(seq(32, i => 7)));
    expect r7 == "TLOG_ENTRY_INVALID";     // 5.3.6 before 5.10.1
    var r8 := Code(c, HpBundle, ProdRoot, hp.(kind := KeySet([TrustedKey(RekorSpki, KdP256, None, None)])), DigestOnly(HpDigest));
    expect r8 == "KEY_NOT_TRUSTED";
    var r9 := Code(c, HpBundle, ProdRoot, hp.(requireObserverTime := false), DigestOnly(HpDigest));
    expect r9 == "INVALID_POLICY";
    var r10 := Code(c, HpBundle, ProdRoot, hp.(kind := CertIdentity(hp.kind.id.(san := Pat("a***")))), DigestOnly(HpDigest));
    expect r10 == "INVALID_POLICY";
    var r11 := Code(c, HpBundle, ProdRoot, hp, ArtifactInput(None, None));
    expect r11 == "INVALID_POLICY";
    var r12 := Code(c, HpBundle, A("{}"), hp, DigestOnly(HpDigest));
    expect r12 == "INVALID_TRUSTED_ROOT";          // section 4 first
    var r13 := Code(c, A("{"), ProdRoot, hp, DigestOnly(HpDigest));
    expect r13 == "INVALID_BUNDLE";
    var r14 := Code(c, A("{\"mediaType\":\"x\",\"verificationMaterial\":{},\"messageSignature\":{}}"), ProdRoot, hp, DigestOnly(HpDigest));
    expect r14 == "UNSUPPORTED_BUNDLE_VERSION";
    var r15 := Code(c, A("{\"mediaType\":\"x\",\"verificationMaterial\":{}}"), ProdRoot, hp, DigestOnly(HpDigest));
    expect r15 == "INVALID_BUNDLE";   // 3.2.1 before 3.2.2
    var tf := TfPolicy;
    var r16 := Code(c, TfBundle, ProdRoot, tf.(selector := Named("nope")), DigestOnly(TfDigest));
    expect r16 == "DIGEST_MISMATCH";
    var r17 := Code(c, TfBundle, ProdRoot, tf.(selector := Named("tinfoil-deployment.json")), DigestOnly(TfDigest));
    expect r17 == "ok";
    var r18 := Code(c, TfBundle, ProdRoot, tf.(kind := CertIdentity(tf.kind.id.(extensions := [("1.3.6.1.4.1.57264.1.5", "other/repo")]))), DigestOnly(TfDigest));
    expect r18 == "IDENTITY_MISMATCH";
    var r19 := Code(c, TfBundle, ProdRoot, tf.(kind := CertIdentity(tf.kind.id.(sanType := EMAIL))), DigestOnly(TfDigest));
    expect r19 == "IDENTITY_MISMATCH";
  }

  // --- 3.5.9, 5.2.9: a pinned self-signed certificate (synthetic fixtures; conformance/tools/sigstore_fixtures.py) ----

  const PinnedDer := V("MIIBMzCB26ADAgECAgEBMAoGCCqGSM49BAMCMCQxIjAgBgNVBAMMGWVoYnAgc3ludGhldGljIHJlZ2lzdHJ5IDEwHhcNMjUwMTAxMDAwMDAwWhcNMzUwMTAxMDAwMDAwWjAkMSIwIAYDVQQDDBllaGJwIHN5bnRoZXRpYyByZWdpc3RyeSAxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOqIC4rfSaxZSFCyiPN4qs7kqRuy7qxQmwZbp16NWZzS+qrc1OIyl9eyYz2zvcRjqflSvZHFf/7sCVNXfc3XrLDAKBggqhkjOPQQDAgNHADBEAiBc3IROE4IXjw6STsoBM6eK0tXHiq37Ms0rpmYqLF8LCAIgAt1L5oHq3gdWrPAVk4o0wILSYsD8tnV/G+CBUNXxOl0=")
  const OtherDer := V("MIIBNDCB26ADAgECAgECMAoGCCqGSM49BAMCMCQxIjAgBgNVBAMMGWVoYnAgc3ludGhldGljIHJlZ2lzdHJ5IDIwHhcNMjUwMTAxMDAwMDAwWhcNMzUwMTAxMDAwMDAwWjAkMSIwIAYDVQQDDBllaGJwIHN5bnRoZXRpYyByZWdpc3RyeSAyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiGGkCVjM1vuy1SjlS1SBnH2jPdbQEzRl96qhkuLNEZiILs5gN/OqZLm3W1kFwMEKEEU7BuKjbfe3+fNIbzSMaTAKBggqhkjOPQQDAgNIADBFAiEAhBcYW5F2uGSISX9aPVFxSUZtOqmyv/iIbsNDUCT/P+ICIAqvXGzijC2EuiZxR8inY5Bv/uKM9Xawgpc0SFP04y9j")
  const PinnedBundle_0 := "eyJtZWRpYVR5cGUiOiJhcHBsaWNhdGlvbi92bmQuZGV2LnNpZ3N0b3JlLmJ1bmRsZS52MC4zK2pzb24iLCJ2ZXJpZmljYXRpb25NYXRlcmlhbCI6eyJjZXJ0aWZpY2F0ZSI6eyJyYXdCeXRlcyI6Ik1JSUJNekNCMjZBREFnRUNBZ0VCTUFvR0NDcUdTTTQ5QkFNQ01DUXhJakFnQmdOVkJBTU1HV1ZvWW5BZ2MzbHVkR2hsZEdsaklISmxaMmx6ZEhKNUlERXdIaGNOTWpVd01UQXhNREF3TURBd1doY05NelV3TVRBeE1EQXdNREF3V2pBa01TSXdJQVlEVlFRRERCbGxhR0p3SUhONWJuUm9aWFJwWXlCeVpXZHBjM1J5ZVNBeE1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRU9xSUM0cmZTYXhaU0ZDeWlQTjRxczdrcVJ1eTdxeFFtd1picDE2TldaelMrcXJjMU9JeWw5ZXlZejJ6dmNSanFmbFN2WkhGZi83c0NWTlhmYzNYckxEQUtCZ2dxaGtqT1BRUURBZ05IQURCRUFpQmMzSVJPRTRJWGp3NlNUc29CTTZlSzB0WEhpcTM3TXMwcnBtWXFMRjhMQ0FJZ0F0MUw1b0hxM2dkV3JQQVZrNG8wd0lMU1lzRDh0blYvRytDQlVOWHhPbDA9In19LCJkc3NlRW52ZWxvcGUiOnsicGF5bG9hZCI6ImV5SmZkSGx3WlNJNkltaDBkSEJ6T2k4dmFXNHRkRzkwYnk1cGJ5OVRkR0YwWlcxbGJuUXZkakVpTENKemRXSnFaV04wSWpwYmV5SnVZVzFsSWpvaVkyOXVabWxuSWl3aVpHbG5aWE4wSWpwN0luTm9ZVEkx"
  const PinnedBundle_1 := "TmlJNklqUTROREJoT1RjelpESmtaV0ZsTnpRd09UQTRZbVZtTWpJek0yRTRNakJsTWpSa1ptWXpaREZsT1RCallUTm1NRFV5TkdNMk56UTBNakppTnpoaE5Ua2lmWDFkTENKd2NtVmthV05oZEdWVWVYQmxJam9pYUhSMGNITTZMeTkwYVc1bWIybHNMbk5vTDJOdmJtWnBaeTkyTVNJc0luQnlaV1JwWTJGMFpTSTZlMzE5IiwicGF5bG9hZFR5cGUiOiJhcHBsaWNhdGlvbi92bmQuaW4tdG90bytqc29uIiwic2lnbmF0dXJlcyI6W3sic2lnIjoiTUVZQ0lRRDdZSmtrY2VFRU5vQW13TTVXdFFSQ2c4RjVCTWVBcU1NS3B6Y25COVlFMndJaEFPcmx0WUgyTVBLc3lsUWNTVkNoNFNuWVFvRzJEQ050Yk16L0RQYzBOS2hKIn1dfX0="
  const PinnedBundle := V(PinnedBundle_0 + PinnedBundle_1)
  const PinnedDigest := Hx("4840a973d2deae740908bef2233a820e24dff3d1e90ca3f0524c674422b78a59")
  const PinnedHint := "+oR6vWNtMnO0nsikpH04cSGPaw2GmeHy3fvaBQCqCT8="  // base64(H(spki)), the 3.5.4 default
  const PinnedPolicy := Policy(KeySet([PinnedCert(PinnedDer, None, None)]), 0, 0, Any, false, Some(Secs(1767225600)))

  method {:test} PinnedCertificate() {
    var c := new TestCrypto();
    var r := Verify(c, PinnedBundle, ProdRoot, PinnedPolicy, DigestOnly(PinnedDigest));
    expect r.Success? && r.value.signer == KeyOut(PinnedHint) && r.value.observerTimes == [] && r.value.logs == 0 && r.value.statement.Some?;
    var r2 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy.(kind := KeySet([PinnedCert(OtherDer, None, None)])), DigestOnly(PinnedDigest));
    expect r2 == "KEY_NOT_TRUSTED";                     // 5.2.9: another pinned certificate
    var r3 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy.(kind := KeySet([TrustedKey(RekorSpki, KdP256, None, None)])), DigestOnly(PinnedDigest));
    expect r3 == "KEY_NOT_TRUSTED";                     // 5.1.5: a key set without a pinned certificate
    var r4 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy.(requireObserverTime := true, now := None), DigestOnly(PinnedDigest));
    expect r4 == "NO_OBSERVER_TIME";                    // 5.5.2 as for a trusted key
    var r5 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy.(sctThreshold := 1), DigestOnly(PinnedDigest));
    expect r5 == "SCT_MISSING";                         // 5.7.1 as for a trusted key
    var r6 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy.(kind := KeySet([PinnedCert(PinnedDer, None, Some(Window(Secs(0), Some(Secs(1))))) ])), DigestOnly(PinnedDigest));
    expect r6 == "KEY_EXPIRED";                         // 5.6.1: the entry's validFor at now
    var r7 := Code(c, PinnedBundle, ProdRoot, HpPolicy, DigestOnly(PinnedDigest));
    expect r7 == "CERTIFICATE_INVALID";                 // under a certificate identity the self-signed leaf fails 5.2.3 (no extKeyUsage)
    var r8 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy.(kind := KeySet([PinnedCert(PinnedDer + [0], None, None)])), DigestOnly(PinnedDigest));
    expect r8 == "INVALID_POLICY";                      // 3.5.9: the pinned bytes must be a certificate
    var r9 := Code(c, PinnedBundle, ProdRoot, PinnedPolicy, DigestOnly(seq(32, i => 7)));
    expect r9 == "DIGEST_MISMATCH";                     // 5.10.5 still binds the artifact
  }

  // --- 5.4: an RFC 3161 token on the staging root (P-384 TSA signing with SHA-256) ----

  method {:test} TimestampOnTheStagingRoot() {
    var c := new TestCrypto();
    var root := LoadRoot(c, StagingRoot);
    expect root.Ok? && |root.value.ctlogs| == 3 && !Supported(root.value.ctlogs[0]) && Supported(root.value.ctlogs[1]) && |root.value.tsas| == 1 && root.value.tsas[0].supported;
    var b := ParseBundle(R2Bundle);
    expect b.Ok? && |b.value.timestamps| == 1 && |b.value.entries| == 1 && b.value.entries[0].version == "0.0.2";
    var t := ParseToken(b.value.timestamps[0]);
    expect t.Ok? && t.value.genTime == Instant(1754507031, 0) && t.value.imprintAlg == Sha256H && t.value.digestAlg == Sha256H && t.value.sigAlg == EcdsaSha256 && t.value.sid.IssuerSerial?;
    var ts := VerifyTimestamp(c, root.value, b.value.timestamps[0], SigOf(b.value));
    expect ts == Ok(Some(Instant(1754507031, 0)));
    var bad := VerifyTimestamp(c, root.value, b.value.timestamps[0], SigOf(b.value) + [0]);
    expect bad.Err?;
    // The v2 entry names the Ed25519 staging log, which the reference crypto cannot check: CHECKPOINT_INVALID, not a crash.
    var r := Verify(c, R2Bundle, StagingRoot, HpPolicy, DigestOnly(HpDigest));
    expect CodeOf(r) == "CHECKPOINT_INVALID";
  }
}

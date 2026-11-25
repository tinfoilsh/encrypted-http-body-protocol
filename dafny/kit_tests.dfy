// The tests of the kit (dafny test kit_tests.dfy): known vectors for every
// module Kit.* adds beyond what EHBP exercises. Nothing here is translated.
include "kit/Base64.dfy"
include "kit/Utf8Strict.dfy"
include "kit/Jcs.dfy"
include "kit/Der.dfy"
include "kit/Merkle.dfy"
include "kit/Time.dfy"
include "kit/Pattern.dfy"
include "kit/Bytes.dfy"

module KitTests {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Json
  import Base64 = Kit.Base64
  import Utf8Strict = Kit.Utf8Strict
  import Jcs = Kit.Jcs
  import Der = Kit.Der
  import Merkle = Kit.Merkle
  import Time = Kit.Time
  import Pattern = Kit.Pattern

  function A(s: string): bytes { seq(|s|, i requires 0 <= i < |s| => if s[i] as int < 0x80 then s[i] as int as uint8 else 0x3f) }
  function H(hex: string): bytes { if DecodeHex(hex).Some? then DecodeHex(hex).value else [] }

  // --- Base64: RFC 4648 section 10, then what strictness rejects ------------

  method {:test} Base64Vectors() {
    var vectors := [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")];
    for i := 0 to |vectors| {
      var (plain, encoded) := vectors[i];
      expect Base64.Encode(A(plain)) == encoded;
      expect Base64.DecodeStrict(encoded) == Some(A(plain));
    }
    expect Base64.DecodeStrict("Zg") == None && Base64.DecodeStrict("Zg===") == None && Base64.DecodeStrict("Zg=") == None;
    expect Base64.DecodeStrict("Zh==") == None && Base64.DecodeStrict("Zm9=") == None; // bits under the padding not zero
    expect Base64.DecodeStrict("Zm8=\n") == None && Base64.DecodeStrict("Zm 8=") == None && Base64.DecodeStrict("-_8=") == None;
    expect Base64.Encode([0xFB, 0xFF]) == "+/8=" && Base64.EncodeUrl([0xFB, 0xFF]) == "-_8";
    expect Base64.DecodeUrlStrict("-_8") == Some([0xFB, 0xFF]) && Base64.DecodeUrlStrict("+/8") == None;
    expect Base64.DecodeUrlStrict("Zg") == Some(A("f")) && Base64.DecodeUrlStrict("Zg==") == None && Base64.DecodeUrlStrict("Z") == None;
    expect Base64.DecodeUrlStrict("Zm9vYmFy") == Some(A("foobar")) && Base64.DecodeUrlStrict("") == Some([]);
    expect Base64.DecodeUrlStrict("Zh") == None;
  }

  // --- UTF-8: Unicode table 3-7 ----------------------------------------------

  method {:test} Utf8StrictVectors() {
    expect Utf8Strict.DecodeStrict(A("hello")) == Some("hello");
    expect Utf8Strict.DecodeStrict([0x68, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80]) == Some("h\U{e9}\U{20ac}\U{1F600}");
    expect Utf8Strict.Encode("h\U{e9}\U{20ac}\U{1F600}") == [0x68, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80];
    var bad := [[0xC0, 0x80], [0xE0, 0x80, 0x80], [0xED, 0xA0, 0x80], [0xF4, 0x90, 0x80, 0x80], [0xE2, 0x82], [0x80], [0xC3], [0xF0, 0x80, 0x80, 0x80], [0xFF], [0xC1, 0xBF]];
    for i := 0 to |bad| { expect !Utf8Strict.IsValidUtf8(bad[i]) && Utf8Strict.DecodeStrict(bad[i]) == None; }
    expect Utf8Strict.DecodeStrict([0xEF, 0xBF, 0xBD]) == Some([0xFFFD as char]);
    expect Utf8Strict.DecodeStrict([]) == Some("");
  }

  // --- JCS: RFC 8785 sections 3.2.2.2 and 3.2.3 -------------------------------

  method {:test} JcsVectors() {
    expect Jcs.Quote("\U{20ac}$\U{f}\U{a}A'\U{42}\U{22}\U{5c}\\\"/") == "\"\U{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"";
    expect Jcs.EscChar(8 as char) == "\\b" && Jcs.EscChar(12 as char) == "\\f" && Jcs.EscChar('\t') == "\\t" && Jcs.EscChar('\r') == "\\r" && Jcs.EscChar(0x1f as char) == "\\u001f";
    expect Jcs.EscChar(0x7f as char) == [0x7f as char] && Jcs.EscChar('/') == "/";
    var doc := ParseJson("{\"\\u20ac\": \"Euro Sign\", \"\\r\": \"Carriage Return\", \"\\ufb33\": \"Hebrew Letter Dalet With Dagesh\", \"1\": \"One\", \"\\ud83d\\ude02\": \"Emoji: Smiling Face With Tears Of Joy\", \"\\u0080\": \"Control\", \"\\u00f6\": \"Latin Small Letter O With Diaeresis\"}");
    expect doc.Some?;
    expect Jcs.Serialize(doc.value) == Some("{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\U{80}\":\"Control\",\"\U{f6}\":\"Latin Small Letter O With Diaeresis\",\"\U{20ac}\":\"Euro Sign\",\"\U{1F602}\":\"Emoji: Smiling Face With Tears Of Joy\",\"\U{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}");
    expect Jcs.Serialize(JNumber("0")) == Some("0") && Jcs.Serialize(JNumber("9007199254740991")) == Some("9007199254740991");
    expect Jcs.Serialize(JNumber("9007199254740992")) == None && Jcs.Serialize(JNumber("01")) == None && Jcs.Serialize(JNumber("1.5")) == None && Jcs.Serialize(JNumber("-1")) == None && Jcs.Serialize(JNumber("1e3")) == None;
    var nested := ParseJson(" [ 1 , [ true , null ] , { \"b\" : { } , \"a\" : [ ] , \"a\" : \"x\" } , false ] ");
    expect nested.Some? && Jcs.Serialize(nested.value) == Some("[1,[true,null],{\"a\":[],\"a\":\"x\",\"b\":{}},false]");
    expect ParseJson(Jcs.Serialize(nested.value).value).Some? && Jcs.Serialize(ParseJson(Jcs.Serialize(nested.value).value).value) == Jcs.Serialize(nested.value);
    expect Jcs.Serialize(JArray([JNumber("1.0")])) == None;
    expect Jcs.Less("a", "b") && !Jcs.Less("b", "a") && Jcs.Less("", "a") && Jcs.Less("a", "ab") && !Jcs.Less("a", "a");
    expect Jcs.Less("\U{1F602}", "\U{fb33}") && Jcs.Less("\U{20ac}", "\U{1F602}") && Jcs.Less("\U{1F602}", "\U{e000}"); // UTF-16 order: a surrogate pair sorts below U+E000
  }

  // --- DER: an X.509-style SEQUENCE, OIDs, times, strictness -----------------

  method Opened(hex: string) returns (b: bytes, n: Der.Node)
    ensures Der.Valid(b, n)
  {
    b := H(hex);
    var r := Der.Open(b);
    expect r.Success?;
    n := r.value;
  }

  method {:test} DerOids() {
    var oid := H("2b0601040183bf300108");
    expect Der.DecodeArcs(oid) == Some([1, 3, 6, 1, 4, 1, 57264, 1, 8]);
    expect Der.EncodeArcs([1, 3, 6, 1, 4, 1, 57264, 1, 8]) == Some(oid);
    expect Der.OidString([1, 3, 6, 1, 4, 1, 57264, 1, 8]) == "1.3.6.1.4.1.57264.1.8";
    expect Der.DecodeArcs(H("550403")) == Some([2, 5, 4, 3]) && Der.EncodeArcs([2, 5, 4, 3]) == Some(H("550403"));
    expect Der.DecodeArcs(H("2a864886f70d01010b")) == Some([1, 2, 840, 113549, 1, 1, 11]);
    expect Der.DecodeArcs(H("2b8006")) == None && Der.DecodeArcs(H("2b80")) == None && Der.DecodeArcs(H("")) == None && Der.DecodeArcs(H("2b")) == Some([1, 3]);
    expect Der.EncodeArcs([3, 1]) == None && Der.EncodeArcs([1, 40]) == None && Der.EncodeArcs([2, 999]).Some? && Der.EncodeArcs([1]) == None;
    expect Der.DecodeArcs(H("699fffffffffffffffffffffffffffffffff7f")) == Some([2, 25, 0xfffffffffffffffffffffffffffffff]);
  }

  // SEQUENCE { INTEGER 2, BOOLEAN TRUE, BIT STRING 11 (6 unused), UTCTime, GeneralizedTime, [0] { INTEGER 256 },
  //            PrintableString "Test", IA5String "a@b", UTF8String "é", OCTET STRING 0102, NULL, AlgorithmIdentifier SEQUENCE }
  method {:test} DerStructure() {
    var cert, top := Opened("30" + "54"
      + "020102" + "0101ff" + "030206c0"
      + "170d" + EncodeHex(A("230101000000Z")) + "180f" + EncodeHex(A("20500101000000Z"))
      + "a004" + "02020100"
      + "1304" + EncodeHex(A("Test")) + "1603" + EncodeHex(A("a@b")) + "0c02c3a9" + "04020102" + "0500"
      + "300d06092a864886f70d01010b0500");
    expect top.tag == Der.Sequence && top.depth == 0 && top.end == |cert| == 86;
    var kids := Der.Children(cert, top);
    expect kids.Success? && |kids.value| == 12;
    var k := kids.value;
    expect Der.IntegerNat(cert, k[0]) == Success(2) && Der.IntegerBytes(cert, k[0]) == Success([2]);
    expect Der.Bool(cert, k[1]) == Success(true);
    expect Der.BitStringBytes(cert, k[2]) == Success((6, [0xC0]));
    expect Der.TimeValue(cert, k[3]) == Success(1672531200) && Der.TimeValue(cert, k[4]) == Success(2524608000);
    expect Der.Expect(cert, k[5], Der.ContextTag(0, true)).Success? && Der.Expect(cert, k[5], Der.ContextTag(1, true)).Failure?;
    var inner := Der.Children(cert, k[5]);
    expect inner.Success? && |inner.value| == 1 && inner.value[0].depth == 2 && Der.IntegerNat(cert, inner.value[0]) == Success(256);
    expect Der.PrintableStringValue(cert, k[6]) == Success("Test") && Der.IA5StringValue(cert, k[7]) == Success("a@b");
    expect Der.Utf8StringValue(cert, k[8]) == Success("\U{e9}") && Der.OctetStringBytes(cert, k[9]) == Success([1, 2]);
    expect Der.NullValue(cert, k[10]).Success? && Der.Bool(cert, k[10]).Failure?;
    var alg := Der.Children(cert, k[11]);
    expect alg.Success? && |alg.value| == 2 && Der.OidArcs(cert, alg.value[0]) == Success([1, 2, 840, 113549, 1, 1, 11]) && Der.NullValue(cert, alg.value[1]).Success?;
    expect Der.Children(cert, k[0]).Failure?; // content "02" is a truncated header
    expect Der.Children(cert, k[3]).Failure?; // "230101000000Z" is not a run of TLVs
  }

  method {:test} DerLengths() {
    var long := [0x04, 0x81, 0x80] + seq(128, _ => 0 as uint8);
    var r := Der.Open(long);
    expect r.Success? && r.value.contentStart == 3 && r.value.end == 131;
    expect Der.Open([0x04, 0x81, 0x7F] + seq(127, _ => 0 as uint8)).Failure?;
    expect Der.Open([0x04, 0x82, 0x00, 0x80] + seq(128, _ => 0 as uint8)).Failure?;
    expect Der.Open([0x30, 0x80, 0x00, 0x00]).Failure? && Der.Open([0x04, 0x01]).Failure? && Der.Open([0x04, 0x00, 0x00]).Failure? && Der.Open([]).Failure?;
    expect Der.Open([0x1F, 0x01, 0x00]).Failure? && Der.Open([0x04, 0x85, 0, 0, 0, 0, 1, 0]).Failure?;
    r := Der.Open([0x31, 0x00]);
    expect r.Success? && Der.Expect([0x31, 0x00], r.value, Der.Set).Success?;
  }

  method {:test} DerScalars() {
    var b, n := Opened("02020005");
    expect Der.IntegerBytes(b, n).Failure?;
    b, n := Opened("020200ff");
    expect Der.IntegerBytes(b, n) == Success([0, 0xFF]) && Der.IntegerNat(b, n) == Success(255);
    b, n := Opened("020180");
    expect Der.IntegerNat(b, n).Failure? && Der.IntegerBytes(b, n) == Success([0x80]);
    b, n := Opened("0202ff80");
    expect Der.IntegerBytes(b, n).Failure?;
    b, n := Opened("0200");
    expect Der.IntegerBytes(b, n).Failure?;
    b, n := Opened("0209010000000000000000");
    expect Der.IntegerNat(b, n).Failure?;
    b, n := Opened("0208ffffffffffffffff");
    expect Der.IntegerNat(b, n).Failure?;
    b, n := Opened("02087fffffffffffffff");
    expect Der.IntegerNat(b, n) == Success(0x7fffffffffffffff);
    b, n := Opened("010101");
    expect Der.Bool(b, n).Failure?;
    b, n := Opened("010100");
    expect Der.Bool(b, n) == Success(false);
    b, n := Opened("030206c1");
    expect Der.BitStringBytes(b, n).Failure?;
    b, n := Opened("030108");
    expect Der.BitStringBytes(b, n).Failure?;
    b, n := Opened("030100");
    expect Der.BitStringBytes(b, n) == Success((0, []));
    b, n := Opened("13015f");
    expect Der.PrintableStringValue(b, n).Failure?;
    b, n := Opened("1601c3");
    expect Der.IA5StringValue(b, n).Failure?;
    b, n := Opened("0c01c3");
    expect Der.Utf8StringValue(b, n).Failure?;
    b, n := Opened("0500");
    expect Der.NullValue(b, n).Success? && Der.OctetStringBytes(b, n).Failure?;
  }

  method {:test} DerTimes() {
    var b, n := Opened("170d" + EncodeHex(A("500101000000Z")));
    expect Der.TimeValue(b, n) == Success(-631152000);
    b, n := Opened("170d" + EncodeHex(A("491231235959Z")));
    expect Der.TimeValue(b, n) == Success(2524607999);
    b, n := Opened("170c" + EncodeHex(A("491231235959")));
    expect Der.TimeValue(b, n).Failure?;
    b, n := Opened("1811" + EncodeHex(A("20230101000000.5Z")));
    expect Der.TimeValue(b, n).Failure?;
    b, n := Opened("180f" + EncodeHex(A("20230230000000Z")));
    expect Der.TimeValue(b, n).Failure?;
    b, n := Opened("180f" + EncodeHex(A("20240229000000Z")));
    expect Der.TimeValue(b, n) == Success(1709164800);
    b, n := Opened("180f" + EncodeHex(A("2024022900000ZZ")));
    expect Der.TimeValue(b, n).Failure?;
    b, n := Opened("0500");
    expect Der.TimeValue(b, n).Failure?;
  }

  // 33 SEQUENCE levels: the 33rd Children fails on depth.
  method {:test} DerNesting() {
    var deep: bytes := [0x05, 0x00];
    for i := 0 to 33
      invariant |deep| == 2 + 2 * i
    {
      deep := [0x30, |deep| as uint8] + deep;
    }
    var r := Der.Open(deep);
    expect r.Success?;
    var node, depth := r.value, 0;
    while depth < 32
      invariant Der.Valid(deep, node)
    {
      var c := Der.Children(deep, node);
      expect c.Success? && |c.value| == 1;
      node, depth := c.value[0], depth + 1;
    }
    expect node.depth == 32 && Der.Children(deep, node).Failure?;
  }

  // --- Merkle: RFC 6962 trees over the eight test leaves ----------------------

  function Sha(b: bytes): bytes { Sha256(b) }

  method {:test} MerkleVectors() {
    var leaves := [A(""), [0x00], [0x10], [0x20, 0x21], [0x30, 0x31], [0x40, 0x41, 0x42, 0x43], [0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
                   [0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f]];
    var root8 := H("5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328");
    var proof0 := [H("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"), H("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"), H("6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4")];
    var proof5 := [H("bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"), H("ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0"), H("d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7")];
    expect Sha(Merkle.LeafInput(leaves[0])) == H("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
    expect Merkle.InclusionRoot(0, 8, Sha(Merkle.LeafInput(leaves[0])), proof0, Sha) == Some(root8);
    expect Merkle.InclusionRoot(5, 8, Sha(Merkle.LeafInput(leaves[5])), proof5, Sha) == Some(root8);
    expect Merkle.InclusionRoot(5, 8, Sha(Merkle.LeafInput(leaves[5])), proof0, Sha) != Some(root8);
    expect Merkle.InclusionRoot(5, 8, Sha(Merkle.LeafInput(leaves[5])), proof5[..2], Sha) == None && Merkle.InclusionRoot(8, 8, [], [], Sha) == None;
    expect Merkle.InclusionRoot(2, 3, Sha(Merkle.LeafInput(leaves[2])), [H("fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125")], Sha)
        == Some(H("aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77"));
    expect Merkle.InclusionRoot(0, 1, Sha(Merkle.LeafInput(leaves[0])), [], Sha) == Some(H("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"));
    expect Merkle.ExpectedLength(Merkle.Start(0, 8)) == 3 && Merkle.ExpectedLength(Merkle.Start(5, 8)) == 3 && Merkle.ExpectedLength(Merkle.Start(2, 3)) == 1 && Merkle.ExpectedLength(Merkle.Start(0, 1)) == 0;
    // The step form: the proof node sits on the right for leaf 0 at every level, on the left first for leaf 5.
    var w := Merkle.Start(0, 8);
    expect !Merkle.ProofOnLeft(w) && !Merkle.ProofOnLeft(Merkle.Next(w)) && !Merkle.ProofOnLeft(Merkle.Next(Merkle.Next(w))) && Merkle.Done(Merkle.Next(Merkle.Next(Merkle.Next(w))));
    w := Merkle.Start(5, 8);
    expect Merkle.ProofOnLeft(w) && !Merkle.ProofOnLeft(Merkle.Next(w)) && Merkle.ProofOnLeft(Merkle.Next(Merkle.Next(w)));
    var r := Sha(Merkle.LeafInput(leaves[5]));
    r := Sha(Merkle.StepInput(w, proof5[0], r)); w := Merkle.Next(w);
    r := Sha(Merkle.StepInput(w, proof5[1], r)); w := Merkle.Next(w);
    r := Sha(Merkle.StepInput(w, proof5[2], r)); w := Merkle.Next(w);
    expect Merkle.Done(w) && r == root8;
  }

  // --- Time: RFC 3339, leap days, the range ------------------------------------

  method {:test} TimeVectors() {
    expect Time.FromRfc3339("1970-01-01T00:00:00Z") == Some(0) && Time.FromRfc3339("1969-12-31T23:59:59Z") == Some(-1);
    expect Time.FromRfc3339("2024-02-29T12:34:56Z") == Some(1709210096) && Time.FromRfc3339("2024-02-29T12:34:56.789Z") == Some(1709210096);
    expect Time.FromRfc3339("2023-02-29T12:34:56Z") == None && Time.FromRfc3339("2024-02-29T12:34:56.Z") == None;
    expect Time.FromRfc3339("2024-02-29T12:34:56") == None && Time.FromRfc3339("2024-02-29t12:34:56z") == None && Time.FromRfc3339("2024-02-29T12:34:56+00:00") == None;
    expect Time.FromRfc3339("2024-02-29T24:00:00Z") == None && Time.FromRfc3339("1999-12-31T23:59:60Z") == None && Time.FromRfc3339("2024-13-01T00:00:00Z") == None;
    expect Time.FromRfc3339("2000-02-29T00:00:00Z") == Some(951782400) && Time.FromRfc3339("1900-02-29T00:00:00Z") == None && Time.FromRfc3339("2100-02-29T00:00:00Z") == None;
    expect Time.FromRfc3339("0000-01-01T00:00:00Z") == Some(Time.MinTime) && Time.FromRfc3339("9999-12-31T23:59:59Z") == Some(Time.MaxTime);
    expect Time.ToRfc3339(1709210096) == "2024-02-29T12:34:56Z" && Time.ToRfc3339(0) == "1970-01-01T00:00:00Z" && Time.ToRfc3339(-1) == "1969-12-31T23:59:59Z";
    expect Time.ToRfc3339(Time.MinTime) == "0000-01-01T00:00:00Z" && Time.ToRfc3339(Time.MaxTime) == "9999-12-31T23:59:59Z";
    expect Time.ToRfc3339(951782400) == "2000-02-29T00:00:00Z" && Time.ToRfc3339(2524607999) == "2049-12-31T23:59:59Z";
    expect Time.FromCivil(2024, 2, 29, 12, 34, 56) == Some(1709210096) && Time.FromCivil(2024, 2, 30, 0, 0, 0) == None && Time.FromCivil(10000, 1, 1, 0, 0, 0) == None;
  }

  // --- Patterns ----------------------------------------------------------------

  method {:test} PatternVectors() {
    var p := "https://github.com/org/repo/.github/workflows/*.yml@refs/heads/*";
    expect Pattern.Matches(p, "https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main");
    expect !Pattern.Matches(p, "https://github.com/org/repo/.github/workflows/a/b.yml@refs/heads/main");
    expect !Pattern.Matches(p, "https://github.com/org/repo/.github/workflows/release.yml@refs/heads/feature/x");
    expect Pattern.Matches("https://github.com/org/repo/.github/workflows/*.yml@refs/heads/**", "https://github.com/org/repo/.github/workflows/release.yml@refs/heads/feature/x");
    expect Pattern.Matches("**", "") && Pattern.Matches("**", "a/b/c") && Pattern.Matches("*", "") && !Pattern.Matches("*", "/") && Pattern.Matches("*", "abc");
    expect Pattern.Matches("a*b", "ab") && Pattern.Matches("a*b", "axxb") && !Pattern.Matches("a*b", "a/b") && !Pattern.Matches("a*b", "axxbx") && !Pattern.Matches("a*b", "xab");
    expect Pattern.Matches("**/x", "a/b/x") && Pattern.Matches("**/x", "/x") && !Pattern.Matches("**/x", "x") && Pattern.Matches("***", "a/b");
    expect Pattern.Matches("exact", "exact") && !Pattern.Matches("exact", "exact ") && !Pattern.Matches("exact", "exac") && !Pattern.Matches("", "a") && Pattern.Matches("", "");
    expect Pattern.Matches("a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*", "aaaaaaaaaaaaaaaa") && !Pattern.Matches("a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*", "aaaaaaaaaaaaaaaaa");
    expect !Pattern.Matches("a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*", "aaaaaaaaaaaaaaab");
  }

  // --- A reference SHA-256 (FIPS 180-4) for the Merkle vectors, and for the
  // HMAC and HPKE vectors of ehbp_tests.dfy, which includes this file ---------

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

  function MessageSchedule(w: seq<bv32>): seq<bv32>
    requires 16 <= |w| <= 64
    ensures |MessageSchedule(w)| == 64
    decreases 64 - |w|
  {
    if |w| == 64 then w
    else
      var s0 := Rotr(w[|w| - 15], 7) ^ Rotr(w[|w| - 15], 18) ^ (w[|w| - 15] >> 3);
      var s1 := Rotr(w[|w| - 2], 17) ^ Rotr(w[|w| - 2], 19) ^ (w[|w| - 2] >> 10);
      MessageSchedule(w + [w[|w| - 16] + s0 + w[|w| - 7] + s1])
  }

  opaque function Rounds(w: seq<bv32>, t: nat, v: seq<bv32>): seq<bv32>
    requires |w| == 64 && t <= 64 && |v| == 8
    ensures |Rounds(w, t, v)| == 8
    decreases 64 - t
  {
    if t == 64 then v
    else
      var a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7];
      var t1 := h + (Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25)) + ((e & f) ^ (!e & g)) + K256[t] + w[t];
      var t2 := (Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
      Rounds(w, t + 1, [t1 + t2, a, b, c, d + t1, e, f, g])
  }

  opaque function {:isolate_assertions} Blocks(p: bytes, i: nat, h: seq<bv32>): seq<bv32>
    requires i <= |p| && (|p| - i) % 64 == 0 && |h| == 8
    ensures |Blocks(p, i, h)| == 8
    decreases |p| - i
  {
    if i == |p| then h
    else
      var block := p[i .. i + 64];
      assert |block| == 64;
      var w := MessageSchedule(seq(16, j requires 0 <= j < 16 => Word(block, 4 * j)));
      var v := Rounds(w, 0, h);
      Blocks(p, i + 64, seq(8, j requires 0 <= j < 8 => h[j] + v[j]))
  }

  opaque function Sha256(msg: bytes): (digest: bytes)
    ensures |digest| == 32
  {
    var pad := (119 - |msg| % 64) % 64;
    var bits := |msg| * 8;
    var padded := msg + [0x80] + seq(pad, i => 0 as uint8) + BE32((bits / 0x1_0000_0000 % 0x1_0000_0000) as uint32) + BE32((bits % 0x1_0000_0000) as uint32);
    assert |padded| % 64 == 0;
    var h := Blocks(padded, 0, H256);
    WordBytes(h[0]) + WordBytes(h[1]) + WordBytes(h[2]) + WordBytes(h[3]) + WordBytes(h[4]) + WordBytes(h[5]) + WordBytes(h[6]) + WordBytes(h[7])
  }


  method {:test} Sha256KnownAnswer() {
    expect EncodeHex(Sha256(A("abc"))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  }
}

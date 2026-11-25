// Kit.Der: a strict DER reader (ITU-T X.690) over bytes. A Node is the span
// of one TLV in the buffer (identifier octet, content, end, nesting depth);
// Open reads the TLV that is exactly the buffer, Children tiles a node's
// content into nodes (one loop, no recursion per child), Expect checks a tag,
// and the readers below decode one node each. Strictness: a single identifier
// octet (tag numbers below 31), definite lengths in their shortest form (no
// indefinite form, no leading zero octet, the long form only from 128), at
// most four length octets, a BOOLEAN of 0x00 or 0xFF, a minimal INTEGER, zero
// padding bits in a BIT STRING, minimal OBJECT IDENTIFIER subidentifiers,
// UTCTime and GeneralizedTime as RFC 5280 section 4.1.2.5 spells them (seconds
// present, 'Z', no fraction; the UTCTime century pivot is 50). Bounds:
// MaxDepth (32) levels of Children, MaxOidBytes (128) of OID content, eight
// INTEGER octets for IntegerNat. Proofs: every child lies inside its parent,
// lengths are minimal, OIDs round-trip, and a tag with a content has one
// encoding (OpenUnique and the *Unique lemmas). X.509 and the other structures
// belong to the protocol that reads them, not here.
// TODO: OidArcs is not yet proved unique; it needs the injectivity of minimal
// base-128 subidentifiers, the converse of OidRoundTrip. kit_tests.dfy checks
// the OID round trip.
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"
include "Time.dfy"
include "Utf8Strict.dfy"

module Kit.Der {
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import Time
  import Utf8Strict

  /** Nesting levels of Children allowed (32). */
  const MaxDepth: nat := 32

  /** OID content bytes DecodeArcs accepts (128). */
  const MaxOidBytes: nat := 128

  /** The universal identifier octet of BOOLEAN. */
  const Boolean: uint8 := 0x01

  /** The universal identifier octet of INTEGER. */
  const Integer: uint8 := 0x02

  /** The universal identifier octet of BIT STRING. */
  const BitString: uint8 := 0x03

  /** The universal identifier octet of OCTET STRING. */
  const OctetString: uint8 := 0x04

  /** The universal identifier octet of NULL. */
  const Null: uint8 := 0x05

  /** The universal identifier octet of OBJECT IDENTIFIER. */
  const Oid: uint8 := 0x06

  /** The universal identifier octet of UTF8String. */
  const Utf8String: uint8 := 0x0C

  /** The universal identifier octet of PrintableString. */
  const PrintableString: uint8 := 0x13

  /** The universal identifier octet of IA5String. */
  const IA5String: uint8 := 0x16

  /** The universal identifier octet of UTCTime. */
  const UtcTime: uint8 := 0x17

  /** The universal identifier octet of GeneralizedTime. */
  const GeneralizedTime: uint8 := 0x18

  /** The universal identifier octet of SEQUENCE (constructed). */
  const Sequence: uint8 := 0x30

  /** The universal identifier octet of SET (constructed). */
  const Set: uint8 := 0x31

  /** The identifier octet of the context-specific tag [n], constructed (EXPLICIT) or primitive (IMPLICIT over a
      primitive type); requires n < 31. */
  function ContextTag(n: nat, constructed: bool): uint8
    requires n < 31
  {
    (if constructed then 0xA0 else 0x80) + n as uint8
  }

  /** One TLV's span in the buffer: its identifier octet, the offsets of its start, its content and its end, and
      its nesting depth. */
  datatype Node = Node(tag: uint8, start: nat, contentStart: nat, end: nat, depth: nat)

  /** Holds when n's offsets lie in order within b. */
  predicate Valid(b: bytes, n: Node) { n.start < n.contentStart <= n.end <= |b| }

  /** The content octets of n. */
  function Content(b: bytes, n: Node): bytes
    requires Valid(b, n)
  {
    b[n.contentStart .. n.end]
  }

  /** The big-endian value of b[i .. i + n]. */
  function BE(b: bytes, i: nat, n: nat): nat
    requires i + n <= |b|
  {
    if n == 0 then 0 else BE(b, i, n - 1) * 256 + b[i + n - 1] as nat
  }

  /** Reads the TLV at offset i of b as a Node at depth; fails on a tag number above 30, an indefinite or
      non-minimal length, more than four length octets, or truncation. */
  function ReadAt(b: bytes, i: nat, depth: nat): (r: Result<Node, string>)
    requires i <= |b|
    ensures r.Success? ==> r.value.start == i && r.value.depth == depth && Valid(b, r.value)
  {
    if i + 2 > |b| then Failure("DER: truncated header")
    else
      var tag, l := b[i], b[i + 1];
      if tag % 32 == 31 then Failure("DER: tag number above 30")
      else if l < 0x80 then
        if i + 2 + l as nat > |b| then Failure("DER: truncated content") else Success(Node(tag, i, i + 2, i + 2 + l as nat, depth))
      else if l == 0x80 then Failure("DER: indefinite length")
      else
        var n := (l - 0x80) as nat;
        if n > 4 then Failure("DER: length above four octets")
        else if i + 2 + n > |b| then Failure("DER: truncated length")
        else
          var len := BE(b, i + 2, n);
          if b[i + 2] == 0 || len < 0x80 then Failure("DER: length not in shortest form")
          else if i + 2 + n + len > |b| then Failure("DER: truncated content")
          else Success(Node(tag, i, i + 2 + n, i + 2 + n + len, depth))
  }

  /** Reads the one TLV that is exactly the whole buffer; fails on trailing bytes. */
  function Open(b: bytes): (r: Result<Node, string>)
    ensures r.Success? ==> Valid(b, r.value) && r.value.start == 0 && r.value.end == |b|
  {
    match ReadAt(b, 0, 0) {
      case Failure(e) => Failure(e)
      case Success(n) => if n.end == |b| then Success(n) else Failure("DER: trailing data")
    }
  }

  /** Checks that n carries tag. */
  function Expect(b: bytes, n: Node, tag: uint8): Result<Node, string> {
    if n.tag == tag then Success(n) else Failure("DER: unexpected tag")
  }

  /** The recursive spec of Children: the nodes tiling b[i .. end] at depth. */
  function ChildrenFrom(b: bytes, i: nat, end: nat, depth: nat): (r: Result<seq<Node>, string>)
    requires i <= end <= |b|
    ensures r.Success? ==> forall k :: 0 <= k < |r.value| ==> Valid(b, r.value[k]) && i <= r.value[k].start && r.value[k].end <= end && r.value[k].depth == depth
    decreases end - i
  {
    if i == end then Success([])
    else match ReadAt(b, i, depth) {
      case Failure(e) => Failure(e)
      case Success(n) =>
        if n.end > end then Failure("DER: element past its parent")
        else match ChildrenFrom(b, n.end, end, depth) {
          case Failure(e) => Failure(e)
          case Success(rest) => Success([n] + rest)
        }
    }
  }

  /** Proof helper for Children's loop. */
  ghost function Prepend(pre: seq<Node>, r: Result<seq<Node>, string>): Result<seq<Node>, string> {
    match r { case Success(s) => Success(pre + s) case Failure(e) => Failure(e) }
  }

  /** Proof helper for Children's loop. */
  lemma PrependStep(b: bytes, pre: seq<Node>, i: nat, end: nat, depth: nat)
    requires i < end <= |b| && ReadAt(b, i, depth).Success? && ReadAt(b, i, depth).value.end <= end
    ensures Prepend(pre, ChildrenFrom(b, i, end, depth)) == Prepend(pre + [ReadAt(b, i, depth).value], ChildrenFrom(b, ReadAt(b, i, depth).value.end, end, depth))
  {
    var n := ReadAt(b, i, depth).value;
    match ChildrenFrom(b, n.end, end, depth) {
      case Success(s) => assert pre + ([n] + s) == (pre + [n]) + s;
      case Failure(_) =>
    }
  }

  /** The nodes tiling n's content, one level deeper; fails past MaxDepth. Compiled as two passes over the
      content (count, then fill), proved equal to ChildrenFrom. */
  function Children(b: bytes, n: Node): (r: Result<seq<Node>, string>)
    requires Valid(b, n)
    ensures r.Success? ==> forall k :: 0 <= k < |r.value| ==> Valid(b, r.value[k]) && n.contentStart <= r.value[k].start && r.value[k].end <= n.end
  {
    if n.depth >= MaxDepth then Failure("DER: nesting deeper than 32") else ChildrenFrom(b, n.contentStart, n.end, n.depth + 1)
  }
  by method {
    if n.depth >= MaxDepth { return Failure("DER: nesting deeper than 32"); }
    var d := n.depth + 1;
    ghost var whole := ChildrenFrom(b, n.contentStart, n.end, d);
    var i, count := n.contentStart, 0;
    ghost var pre: seq<Node> := [];
    assert whole == Prepend([], whole) by { if whole.Success? { assert [] + whole.value == whole.value; } }
    while i < n.end
      invariant n.contentStart <= i <= n.end && count == |pre|
      invariant whole == Prepend(pre, ChildrenFrom(b, i, n.end, d))
    {
      var r := ReadAt(b, i, d);
      if r.Failure? { return Failure(r.error); }
      if r.value.end > n.end { return Failure("DER: element past its parent"); }
      PrependStep(b, pre, i, n.end, d);
      pre := pre + [r.value];
      i, count := r.value.end, count + 1;
    }
    assert pre + [] == pre;
    assert whole == Success(pre);
    var a := new Node[count](_ => Node(0, 0, 1, 1, 0));
    var k := 0;
    i := n.contentStart;
    while i < n.end
      invariant n.contentStart <= i <= n.end && k <= count
      invariant whole == Prepend(a[..k], ChildrenFrom(b, i, n.end, d))
    {
      var r := ReadAt(b, i, d);
      assert r.Success? && r.value.end <= n.end && ChildrenFrom(b, i, n.end, d).Success?;
      assert k < count by { assert |pre| == k + |ChildrenFrom(b, i, n.end, d).value|; }
      PrependStep(b, a[..k], i, n.end, d);
      ghost var p := a[..k];
      a[k] := r.value;
      assert a[..k + 1] == p + [r.value];
      i, k := r.value.end, k + 1;
    }
    assert a[..k] + [] == a[..k];
    return Success(a[..k]);
  }

  // --- Readers ---------------------------------------------------------------

  /** The value of a BOOLEAN node; only 0x00 and 0xFF are accepted. */
  function Bool(b: bytes, n: Node): Result<bool, string>
    requires Valid(b, n)
  {
    var c := Content(b, n);
    if n.tag != Boolean then Failure("DER: expected BOOLEAN")
    else if |c| != 1 || (c[0] != 0 && c[0] != 0xFF) then Failure("DER: BOOLEAN not 0x00 or 0xFF")
    else Success(c[0] == 0xFF)
  }

  /** The two's-complement content of an INTEGER node, which must be minimal: no 0x00 before a byte below 0x80,
      no 0xFF before one at or above. */
  function IntegerBytes(b: bytes, n: Node): Result<bytes, string>
    requires Valid(b, n)
  {
    var c := Content(b, n);
    if n.tag != Integer then Failure("DER: expected INTEGER")
    else if |c| == 0 then Failure("DER: empty INTEGER")
    else if |c| >= 2 && ((c[0] == 0 && c[1] < 0x80) || (c[0] == 0xFF && c[1] >= 0x80)) then Failure("DER: INTEGER not minimal")
    else Success(c)
  }

  /** The value of a non-negative INTEGER node of at most eight content octets (below 2^63). */
  function IntegerNat(b: bytes, n: Node): Result<nat, string>
    requires Valid(b, n)
  {
    match IntegerBytes(b, n) {
      case Failure(e) => Failure(e)
      case Success(c) =>
        if c[0] >= 0x80 then Failure("DER: negative INTEGER")
        else if |c| > 8 then Failure("DER: INTEGER above eight octets")
        else Success(BE(c, 0, |c|))
    }
  }

  /** The (unused bit count, bytes) of a BIT STRING node; the unused bits must be zero. */
  function BitStringBytes(b: bytes, n: Node): Result<(nat, bytes), string>
    requires Valid(b, n)
  {
    var c := Content(b, n);
    if n.tag != BitString then Failure("DER: expected BIT STRING")
    else if |c| == 0 then Failure("DER: empty BIT STRING")
    else if c[0] > 7 || (|c| == 1 && c[0] != 0) then Failure("DER: BIT STRING unused bits")
    else if |c| > 1 && c[|c| - 1] as nat % Pow2(c[0] as nat) != 0 then Failure("DER: BIT STRING padding not zero")
    else Success((c[0] as nat, c[1..]))
  }

  /** 2 to the k. */
  function Pow2(k: nat): nat ensures Pow2(k) > 0 { if k == 0 then 1 else 2 * Pow2(k - 1) }

  /** The content of an OCTET STRING node. */
  function OctetStringBytes(b: bytes, n: Node): Result<bytes, string>
    requires Valid(b, n)
  {
    if n.tag != OctetString then Failure("DER: expected OCTET STRING") else Success(Content(b, n))
  }

  /** Checks that n is a NULL with empty content. */
  function NullValue(b: bytes, n: Node): Result<(), string>
    requires Valid(b, n)
  {
    if n.tag != Null then Failure("DER: expected NULL") else if n.contentStart != n.end then Failure("DER: NULL with content") else Success(())
  }

  /** Reads one base-128 subidentifier from c[i] on, continuing the value acc; its leading octet may not be 0x80
      (minimal form). */
  function ReadSub(c: bytes, i: nat, acc: nat): (r: Option<(nat, nat)>)
    requires i <= |c|
    ensures r.Some? ==> i < r.value.1 <= |c|
    decreases |c| - i
  {
    if i == |c| then None
    else
      var x := c[i];
      if acc == 0 && x == 0x80 then None
      else
        var v := acc * 128 + (x % 128) as nat;
        if x < 0x80 then Some((v, i + 1)) else ReadSub(c, i + 1, v)
  }

  /** The arcs of OID content from i on, the first subidentifier split into the first two arcs. */
  function ArcsFrom(c: bytes, i: nat, acc: seq<nat>): Option<seq<nat>>
    requires i <= |c|
    decreases |c| - i
  {
    if i == |c| then Some(acc)
    else match ReadSub(c, i, 0) {
      case None => None
      case Some((v, j)) =>
        if |acc| == 0 then
          var first := if v < 40 then 0 else if v < 80 then 1 else 2;
          ArcsFrom(c, j, [first, v - 40 * first])
        else ArcsFrom(c, j, acc + [v])
    }
  }

  /** The arcs of OID content; None if empty, above MaxOidBytes, or malformed. */
  function DecodeArcs(c: bytes): Option<seq<nat>> {
    if |c| == 0 || |c| > MaxOidBytes then None else ArcsFrom(c, 0, [])
  }

  /** The arcs of an OBJECT IDENTIFIER node. */
  function OidArcs(b: bytes, n: Node): Result<seq<nat>, string>
    requires Valid(b, n)
  {
    if n.tag != Oid then Failure("DER: expected OBJECT IDENTIFIER")
    else match DecodeArcs(Content(b, n)) { case None => Failure("DER: malformed OBJECT IDENTIFIER") case Some(arcs) => Success(arcs) }
  }

  /** The continuation octets (high bit set) of a subidentifier, most significant first. */
  function High(u: nat): bytes
    decreases u
  {
    if u == 0 then [] else High(u / 128) + [(u % 128 + 128) as uint8]
  }

  /** The minimal base-128 encoding of one subidentifier. */
  function Sub(v: nat): bytes { High(v / 128) + [(v % 128) as uint8] }

  /** Holds for an arc list an OID can encode: at least two arcs, the first at most 2, the second below 40 under
      0 or 1. */
  predicate ValidArcs(arcs: seq<nat>) { |arcs| >= 2 && arcs[0] <= 2 && (arcs[0] < 2 ==> arcs[1] < 40) }

  /** The encoding of arcs[k..], one subidentifier each. */
  function EncodeRest(arcs: seq<nat>, k: nat): bytes
    requires k <= |arcs|
    decreases |arcs| - k
  {
    if k == |arcs| then [] else Sub(arcs[k]) + EncodeRest(arcs, k + 1)
  }

  /** The DER content of an OID with these arcs; None unless ValidArcs. */
  function EncodeArcs(arcs: seq<nat>): Option<bytes> {
    if !ValidArcs(arcs) then None else Some(Sub(arcs[0] * 40 + arcs[1]) + EncodeRest(arcs, 2))
  }

  /** The decimal text of n. */
  function NatString(n: nat): string
    decreases n
  {
    (if n >= 10 then NatString(n / 10) else "") + [('0' as int + n % 10) as char]
  }

  /** The dotted form of arcs, "1.3.6.1.4.1.57264.1.8". */
  function OidString(arcs: seq<nat>): string {
    if |arcs| == 0 then "" else OidString(arcs[..|arcs| - 1]) + (if |arcs| == 1 then "" else ".") + NatString(arcs[|arcs| - 1])
  }

  /** The content as a string when every byte is ASCII, else None. */
  function AsciiString(c: bytes): Option<string> {
    if forall i :: 0 <= i < |c| ==> c[i] < 0x80 then Some(seq(|c|, i requires 0 <= i < |c| => c[i] as char)) else None
  }

  /** The text of a UTF8String node, strictly decoded (Kit.Utf8Strict). */
  function Utf8StringValue(b: bytes, n: Node): Result<string, string>
    requires Valid(b, n)
  {
    if n.tag != Utf8String then Failure("DER: expected UTF8String")
    else match Utf8Strict.DecodeStrict(Content(b, n)) { case None => Failure("DER: UTF8String not UTF-8") case Some(s) => Success(s) }
  }

  /** Holds for a character of the PrintableString alphabet. */
  predicate IsPrintable(c: char) {
    ('A' <= c <= 'Z') || ('a' <= c <= 'z') || ('0' <= c <= '9') || c in " '()+,-./:=?"
  }

  /** The text of a PrintableString node; every character must be IsPrintable. */
  function PrintableStringValue(b: bytes, n: Node): Result<string, string>
    requires Valid(b, n)
  {
    if n.tag != PrintableString then Failure("DER: expected PrintableString")
    else match AsciiString(Content(b, n)) {
      case None => Failure("DER: PrintableString not printable")
      case Some(s) => if forall i :: 0 <= i < |s| ==> IsPrintable(s[i]) then Success(s) else Failure("DER: PrintableString not printable")
    }
  }

  /** The text of an IA5String node; every byte must be ASCII. */
  function IA5StringValue(b: bytes, n: Node): Result<string, string>
    requires Valid(b, n)
  {
    if n.tag != IA5String then Failure("DER: expected IA5String")
    else match AsciiString(Content(b, n)) { case None => Failure("DER: IA5String not ASCII") case Some(s) => Success(s) }
  }

  /** Seconds since the epoch of a UTCTime ("YYMMDDHHMMSSZ", years 1950..2049) or GeneralizedTime
      ("YYYYMMDDHHMMSSZ") node, as RFC 5280 section 4.1.2.5 spells them, through Kit.Time.FromCivil. */
  function TimeValue(b: bytes, n: Node): Result<int, string>
    requires Valid(b, n)
  {
    if n.tag != UtcTime && n.tag != GeneralizedTime then Failure("DER: expected UTCTime or GeneralizedTime")
    else match AsciiString(Content(b, n)) {
      case None => Failure("DER: time not ASCII")
      case Some(s) =>
        var yw := if n.tag == UtcTime then 2 else 4;
        if |s| != yw + 11 || s[|s| - 1] != 'Z' then Failure("DER: time not YYYY..SSZ")
        else match (Time.Num(s, 0, yw), Time.Num(s, yw, 2), Time.Num(s, yw + 2, 2), Time.Num(s, yw + 4, 2), Time.Num(s, yw + 6, 2), Time.Num(s, yw + 8, 2)) {
          case (Some(y), Some(m), Some(d), Some(h), Some(mi), Some(sec)) =>
            var year := if n.tag != UtcTime then y else if y >= 50 then 1900 + y else 2000 + y;
            match Time.FromCivil(year, m, d, h, mi, sec) { case None => Failure("DER: time not a date") case Some(t) => Success(t) }
          case _ => Failure("DER: time not digits")
        }
    }
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** Every child lies inside its parent's content, one level deeper. */
  lemma ChildrenInside(b: bytes, n: Node)
    requires Valid(b, n) && Children(b, n).Success?
    ensures forall c <- Children(b, n).value :: Valid(b, c) && n.contentStart <= c.start < c.end <= n.end && c.depth == n.depth + 1
  {}

  /** Proof helper for LengthMinimal: the octets the shortest length encoding of len takes. */
  ghost function LengthOctets(len: nat): nat
    decreases len
  {
    if len < 0x80 then 1 else 1 + Octets(len)
  }

  /** Proof helper for LengthMinimal: the base-256 digits of x. */
  ghost function Octets(x: nat): nat
    decreases x
  {
    if x == 0 then 0 else 1 + Octets(x / 256)
  }

  /** Proof helper for LengthMinimal: 256 to the k. */
  ghost function Pow256(k: nat): nat { if k == 0 then 1 else 256 * Pow256(k - 1) }

  /** Proof helper for LengthMinimal. */
  lemma BEBounds(b: bytes, i: nat, n: nat)
    requires i + n <= |b| && n > 0 && b[i] != 0
    ensures Pow256(n - 1) <= BE(b, i, n) < Pow256(n)
  {
    if n > 1 { BEBounds(b, i, n - 1); }
  }

  /** Proof helper for LengthMinimal. */
  lemma OctetsOf(x: nat, k: nat)
    requires Pow256(k) <= x < Pow256(k + 1)
    ensures Octets(x) == k + 1
    decreases k
  {
    if k > 0 { OctetsOf(x / 256, k - 1); }
  }

  /** ReadAt accepts only the shortest length encoding: a node's header is one identifier octet plus
      LengthOctets of its content length. */
  lemma LengthMinimal(b: bytes, i: nat, depth: nat)
    requires i <= |b| && ReadAt(b, i, depth).Success?
    ensures var n := ReadAt(b, i, depth).value; n.contentStart == i + 1 + LengthOctets(n.end - n.contentStart)
  {
    var n := ReadAt(b, i, depth).value;
    var len := n.end - n.contentStart;
    if b[i + 1] >= 0x80 {
      var k := (b[i + 1] - 0x80) as nat;
      BEBounds(b, i + 2, k);
      OctetsOf(len, k - 1);
    }
  }

  /** Proof helper for OidRoundTrip: the base-128 value of s continuing acc. */
  ghost function Fold(acc: nat, s: bytes): nat
    decreases |s|
  {
    if s == [] then acc else Fold(acc * 128 + (s[0] % 128) as nat, s[1..])
  }

  /** Proof helper for OidRoundTrip. */
  lemma FoldSnoc(acc: nat, s: bytes, x: uint8)
    ensures Fold(acc, s + [x]) == Fold(acc, s) * 128 + (x % 128) as nat
    decreases |s|
  {
    if s != [] { assert (s + [x])[1..] == s[1..] + [x]; FoldSnoc(acc * 128 + (s[0] % 128) as nat, s[1..], x); }
    else { assert s + [x] == [x]; }
  }

  /** Proof helper for OidRoundTrip. */
  lemma FoldHigh(u: nat)
    ensures Fold(0, High(u)) == u
    decreases u
  {
    if u > 0 { FoldHigh(u / 128); FoldSnoc(0, High(u / 128), (u % 128 + 128) as uint8); }
  }

  /** Proof helper for OidRoundTrip. */
  lemma HighShape(u: nat)
    ensures forall k :: 0 <= k < |High(u)| ==> High(u)[k] >= 0x80
    ensures u > 0 ==> High(u)[0] != 0x80
    decreases u
  {
    if u > 0 { HighShape(u / 128); }
  }

  /** Proof helper for OidRoundTrip. */
  lemma ReadSubOf(c: bytes, i: nat, s: bytes, acc: nat)
    requires i + |s| <= |c| && c[i .. i + |s|] == s && |s| > 0
    requires forall k :: 0 <= k < |s| - 1 ==> s[k] >= 0x80
    requires s[|s| - 1] < 0x80 && (acc == 0 ==> s[0] != 0x80)
    ensures ReadSub(c, i, acc) == Some((Fold(acc, s), i + |s|))
    decreases |s|
  {
    if |s| > 1 {
      assert c[i + 1 .. i + |s|] == s[1..];
      ReadSubOf(c, i + 1, s[1..], acc * 128 + (s[0] % 128) as nat);
    }
  }

  /** Proof helper for OidRoundTrip: ReadSub on Sub(v) at i yields v and stops just after it. */
  lemma ReadSubValue(c: bytes, i: nat, v: nat)
    requires i + |Sub(v)| <= |c| && c[i .. i + |Sub(v)|] == Sub(v)
    ensures ReadSub(c, i, 0) == Some((v, i + |Sub(v)|))
  {
    HighShape(v / 128);
    ReadSubOf(c, i, Sub(v), 0);
    FoldHigh(v / 128);
    FoldSnoc(0, High(v / 128), (v % 128) as uint8);
  }

  /** Proof helper for OidRoundTrip. */
  lemma ArcsOf(c: bytes, i: nat, arcs: seq<nat>, k: nat, acc: seq<nat>)
    requires 2 <= k <= |arcs| && |acc| >= 2 && i <= |c| && c[i..] == EncodeRest(arcs, k)
    ensures ArcsFrom(c, i, acc) == Some(acc + arcs[k..])
    decreases |arcs| - k
  {
    if k < |arcs| {
      var s := Sub(arcs[k]);
      assert c[i .. i + |s|] == s;
      ReadSubValue(c, i, arcs[k]);
      assert c[i + |s|..] == EncodeRest(arcs, k + 1);
      ArcsOf(c, i + |s|, arcs, k + 1, acc + [arcs[k]]);
      assert acc + [arcs[k]] + arcs[k + 1..] == acc + arcs[k..];
    } else {
      assert acc + arcs[k..] == acc;
    }
  }

  /** Decoding inverts encoding for every valid arc list within MaxOidBytes. */
  lemma OidRoundTrip(arcs: seq<nat>)
    requires ValidArcs(arcs) && |EncodeArcs(arcs).value| <= MaxOidBytes
    ensures DecodeArcs(EncodeArcs(arcs).value) == Some(arcs)
  {
    var c := EncodeArcs(arcs).value;
    var v := arcs[0] * 40 + arcs[1];
    var s := Sub(v);
    assert c[0 .. |s|] == s;
    ReadSubValue(c, 0, v);
    var first := if v < 40 then 0 else if v < 80 then 1 else 2;
    assert first == arcs[0] && v - 40 * first == arcs[1];
    assert c[|s|..] == EncodeRest(arcs, 2);
    ArcsOf(c, |s|, arcs, 2, [arcs[0], arcs[1]]);
    assert [arcs[0], arcs[1]] + arcs[2..] == arcs;
  }

  // --- Non-malleability: a tag and a content have one DER encoding -----------

  /** Equal big-endian values over n octets mean equal octets. */
  lemma BEInjective(a: bytes, b: bytes, i: nat, n: nat)
    requires i + n <= |a| && i + n <= |b| && BE(a, i, n) == BE(b, i, n)
    ensures a[i .. i + n] == b[i .. i + n]
  {
    if n > 0 {
      assert a[i + n - 1] == b[i + n - 1] && BE(a, i, n - 1) == BE(b, i, n - 1);
      BEInjective(a, b, i, n - 1);
      assert a[i .. i + n] == a[i .. i + n - 1] + [a[i + n - 1]];
      assert b[i .. i + n] == b[i .. i + n - 1] + [b[i + n - 1]];
    }
  }

  /** Non-malleability: two whole buffers that open to the same tag and content are the same bytes (the
      shortest-form length rule leaves one header per content length). */
  lemma OpenUnique(a: bytes, b: bytes)
    requires Open(a).Success? && Open(b).Success?
    requires Open(a).value.tag == Open(b).value.tag && Content(a, Open(a).value) == Content(b, Open(b).value)
    ensures a == b
  {
    var na, nb := Open(a).value, Open(b).value;
    LengthMinimal(a, 0, 0);
    LengthMinimal(b, 0, 0);
    var len := na.end - na.contentStart;
    assert nb.end - nb.contentStart == len && na.contentStart == nb.contentStart;
    var cs := na.contentStart;
    if a[1] < 0x80 {
      assert cs == 2 && a[1] as nat == len;
      assert b[1] < 0x80 && b[1] as nat == len;
    } else {
      var n := (a[1] - 0x80) as nat;
      assert cs == 2 + n && BE(a, 2, n) == len;
      assert b[1] >= 0x80 && (b[1] - 0x80) as nat == n && BE(b, 2, n) == len;
      BEInjective(a, b, 2, n);
    }
    assert a[.. cs] == b[.. cs] by {
      forall i | 0 <= i < cs ensures a[i] == b[i] {
        if i >= 2 { assert a[i] == a[2 .. cs][i - 2] && b[i] == b[2 .. cs][i - 2]; }
      }
    }
    assert a == a[.. cs] + a[cs ..] && b == b[.. cs] + b[cs ..];
  }

  /** An OCTET STRING value has one encoding. */
  lemma OctetStringUnique(a: bytes, b: bytes)
    requires Open(a).Success? && Open(b).Success?
    requires OctetStringBytes(a, Open(a).value).Success? && OctetStringBytes(a, Open(a).value) == OctetStringBytes(b, Open(b).value)
    ensures a == b
  { OpenUnique(a, b); }

  /** An INTEGER content has one encoding. */
  lemma IntegerUnique(a: bytes, b: bytes)
    requires Open(a).Success? && Open(b).Success?
    requires IntegerBytes(a, Open(a).value).Success? && IntegerBytes(a, Open(a).value) == IntegerBytes(b, Open(b).value)
    ensures a == b
  { OpenUnique(a, b); }

  /** A BOOLEAN value has one encoding. */
  lemma BoolUnique(a: bytes, b: bytes)
    requires Open(a).Success? && Open(b).Success?
    requires Bool(a, Open(a).value).Success? && Bool(a, Open(a).value) == Bool(b, Open(b).value)
    ensures a == b
  {
    var ca, cb := Content(a, Open(a).value), Content(b, Open(b).value);
    assert ca == [ca[0]] && cb == [cb[0]] && ca[0] == cb[0];
    OpenUnique(a, b);
  }

  /** A BIT STRING value has one encoding. */
  lemma BitStringUnique(a: bytes, b: bytes)
    requires Open(a).Success? && Open(b).Success?
    requires BitStringBytes(a, Open(a).value).Success? && BitStringBytes(a, Open(a).value) == BitStringBytes(b, Open(b).value)
    ensures a == b
  {
    var ca, cb := Content(a, Open(a).value), Content(b, Open(b).value);
    assert ca == [ca[0]] + ca[1..] && cb == [cb[0]] + cb[1..];
    OpenUnique(a, b);
  }

  /** NULL has one encoding. */
  lemma NullUnique(a: bytes, b: bytes)
    requires Open(a).Success? && Open(b).Success?
    requires NullValue(a, Open(a).value).Success? && NullValue(b, Open(b).value).Success?
    ensures a == b
  {
    assert Content(a, Open(a).value) == [] == Content(b, Open(b).value);
    OpenUnique(a, b);
  }
}

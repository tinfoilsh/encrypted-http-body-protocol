// Kit.Merkle: RFC 6962 / RFC 9162 Merkle tree hashing as pure functions over
// an abstract hash. LeafInput and NodeInput prefix the domain bytes (0x00,
// 0x01); the inclusion proof walk of RFC 9162 section 2.1.3.2 (the C2SP tlog
// algorithm) is a state Walk(fn, sn) that Next advances, so a core that hashes
// through actions runs it one StepInput at a time, and InclusionRoot folds it
// over a given hash. A proof is accepted only when its length is exactly
// ExpectedLength (at most 64 steps for a tree of fewer than 2^64 leaves).
include "../std/Wrappers.dfy"
include "../std/BoundedInts.dfy"

module Kit.Merkle {
  import opened Std.Wrappers
  import opened Std.BoundedInts

  /** The bytes hashed for a leaf: 0x00 then the data (RFC 6962 section 2.1). */
  function LeafInput(data: bytes): bytes { [0x00] + data }

  /** The bytes hashed for an inner node: 0x01, the left hash, the right hash. */
  function NodeInput(l: bytes, r: bytes): bytes { [0x01] + l + r }

  /** The state of an inclusion proof walk (RFC 9162 section 2.1.3.2): fn is the index of the node the running
      hash stands for, sn the last index at that level. */
  datatype Walk = Walk(fn: nat, sn: nat)

  /** The walk for the leaf at index in a tree of size leaves; requires index < size. */
  function Start(index: nat, size: nat): Walk
    requires index < size
  {
    Walk(index, size - 1)
  }

  /** Holds when the running hash is the root. */
  predicate Done(w: Walk) { w.sn == 0 }

  /** Holds when the next proof node is the left input of the hash (the running hash is a right child, or the
      last node of its level); a function of index and size alone. */
  predicate ProofOnLeft(w: Walk) { w.fn % 2 == 1 || w.fn == w.sn }

  /** Right-shifts both indices until fn is odd or zero: climbing out of a complete subtree on the right edge. */
  function Ascend(w: Walk): (a: Walk)
    ensures a.sn <= w.sn
    decreases w.fn
  {
    if w.fn % 2 == 0 && w.fn != 0 then Ascend(Walk(w.fn / 2, w.sn / 2)) else w
  }

  /** The walk after one hash step; requires !Done(w). */
  function Next(w: Walk): (n: Walk)
    requires !Done(w)
    ensures n.sn < w.sn
  {
    var a := if ProofOnLeft(w) && w.fn % 2 == 0 then Ascend(w) else w;
    Walk(a.fn / 2, a.sn / 2)
  }

  /** How many proof nodes the walk consumes. */
  function ExpectedLength(w: Walk): nat
    decreases w.sn
  {
    if Done(w) then 0 else 1 + ExpectedLength(Next(w))
  }

  /** The bytes to hash next, given the next proof node p and the running hash r. */
  function StepInput(w: Walk, p: bytes, r: bytes): bytes
    requires !Done(w)
  {
    if ProofOnLeft(w) then NodeInput(p, r) else NodeInput(r, p)
  }

  /** Folds the walk over proof from the running hash r with hash; None unless proof has exactly the nodes the
      walk consumes. */
  function RootFrom(w: Walk, r: bytes, proof: seq<bytes>, hash: bytes -> bytes): Option<bytes>
    decreases w.sn
  {
    if Done(w) then (if proof == [] then Some(r) else None)
    else if proof == [] then None
    else RootFrom(Next(w), hash(StepInput(w, proof[0], r)), proof[1..], hash)
  }

  /** The root an inclusion proof claims for leafHash at index in a tree of size leaves, or None when index >=
      size or the proof is not exactly ExpectedLength nodes. */
  function InclusionRoot(index: nat, size: nat, leafHash: bytes, proof: seq<bytes>, hash: bytes -> bytes): Option<bytes> {
    if index >= size then None else RootFrom(Start(index, size), leafHash, proof, hash)
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** The root is defined iff the proof has exactly ExpectedLength nodes. */
  lemma RootDefined(w: Walk, r: bytes, proof: seq<bytes>, hash: bytes -> bytes)
    ensures RootFrom(w, r, proof, hash).Some? <==> |proof| == ExpectedLength(w)
    decreases w.sn
  {
    if !Done(w) && proof != [] { RootDefined(Next(w), hash(StepInput(w, proof[0], r)), proof[1..], hash); }
  }

  /** Proof helper for ExpectedLengthBound: the bit length of n. */
  ghost function Log2(n: nat): nat
    decreases n
  {
    if n == 0 then 0 else 1 + Log2(n / 2)
  }

  /** Proof helper for ExpectedLengthBound. */
  lemma Log2Bound(n: nat, k: nat)
    requires n < Pow2(k)
    ensures Log2(n) <= k
    decreases k
  {
    if n > 0 { Log2Bound(n / 2, k - 1); }
  }

  /** Proof helper for ExpectedLengthBound. */
  ghost function Pow2(k: nat): nat { if k == 0 then 1 else 2 * Pow2(k - 1) }

  /** Proof helper for ExpectedLengthBound. */
  lemma Log2Monotone(a: nat, b: nat)
    requires a <= b
    ensures Log2(a) <= Log2(b)
    decreases b
  {
    if a > 0 { Log2Monotone(a / 2, b / 2); }
  }

  /** A proof has at most Log2(size - 1) nodes: 64 for any tree a uint64 counts. */
  lemma ExpectedLengthBound(w: Walk)
    ensures ExpectedLength(w) <= Log2(w.sn)
    decreases w.sn
  {
    if !Done(w) {
      ExpectedLengthBound(Next(w));
      Log2Monotone(Next(w).sn, w.sn / 2);
    }
  }
}

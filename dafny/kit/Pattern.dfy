// Kit.Pattern: the anchored identity pattern language. A pattern matches the
// whole string: a character matches itself, `*` matches any run of
// characters without '/', and a run of two or more `*` matches any run.
// Matches simulates the pattern as an automaton over its positions (a set of
// reachable positions per input character, so no backtracking: the work is
// the input length times the pattern length times the star run length); a
// pattern with more than MaxStars stars matches nothing.
module Kit.Pattern {
  /** A pattern with more stars than this (16) matches nothing. */
  const MaxStars: nat := 16

  /** Counts the stars of p from i on, starting from n. */
  function Stars(p: string, i: nat, n: nat): nat
    requires i <= |p|
    decreases |p| - i
  {
    if i == |p| then n else Stars(p, i + 1, if p[i] == '*' then n + 1 else n)
  }

  /** Holds when position i of p is a star in a run of two or more. */
  predicate Double(p: string, i: nat)
    requires i < |p|
  {
    p[i] == '*' && ((i > 0 && p[i - 1] == '*') || (i + 1 < |p| && p[i + 1] == '*'))
  }

  /** Holds when position i is reachable from a position in st by skipping stars (which match the empty run). */
  function Reach(p: string, st: seq<bool>, i: nat): bool
    requires |st| == |p| + 1 && i <= |p|
    decreases i
  {
    st[i] || (i > 0 && p[i - 1] == '*' && Reach(p, st, i - 1))
  }

  /** The positions reachable from st through stars. */
  function Closure(p: string, st: seq<bool>): seq<bool>
    requires |st| == |p| + 1
  {
    seq(|p| + 1, i requires 0 <= i <= |p| => Reach(p, st, i))
  }

  /** The positions reachable after consuming c from the closed set st. */
  function Advance(p: string, st: seq<bool>, c: char): seq<bool>
    requires |st| == |p| + 1
  {
    seq(|p| + 1, i requires 0 <= i <= |p| =>
      (i > 0 && p[i - 1] != '*' && p[i - 1] == c && st[i - 1])
      || (i < |p| && p[i] == '*' && st[i] && (Double(p, i) || c != '/')))
  }

  /** Holds when s[j..] drives the automaton from st to the end of p. */
  function Run(p: string, st: seq<bool>, s: string, j: nat): bool
    requires |st| == |p| + 1 && j <= |s|
    decreases |s| - j
  {
    if j == |s| then st[|p|] else Run(p, Closure(p, Advance(p, st, s[j])), s, j + 1)
  }

  /** The state before any input: position 0 only. */
  function Initial(p: string): seq<bool> { seq(|p| + 1, i => i == 0) }

  /** Holds when p matches all of s: a character matches itself, one star any run without '/', two or more stars
      any run. Simulated as an automaton over p's positions, so no backtracking; the work is |s| times |p| times
      the star run length. */
  function Matches(p: string, s: string): bool {
    Stars(p, 0, 0) <= MaxStars && Run(p, Closure(p, Initial(p)), s, 0)
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** Holds for a pattern without stars. */
  ghost predicate Exact(p: string) { forall i :: 0 <= i < |p| ==> p[i] != '*' }

  /** Proof helper for ExactMatchesOnly. */
  lemma StarsCount(p: string, i: nat, n: nat)
    requires i <= |p| && Exact(p)
    ensures Stars(p, i, n) == n
    decreases |p| - i
  {}

  /** Proof helper for ExactMatchesOnly. */
  lemma ClosureExact(p: string, st: seq<bool>)
    requires Exact(p) && |st| == |p| + 1
    ensures Closure(p, st) == st
  {
    forall i | 0 <= i <= |p| ensures Reach(p, st, i) == st[i] {}
  }

  /** Proof helper for ExactMatchesOnly: the state of an exact pattern after j characters. */
  ghost function At(p: string, s: string, j: nat): seq<bool>
    requires j <= |s|
  {
    seq(|p| + 1, i => i == j && j <= |p| && s[..j] == p[..j])
  }

  /** Proof helper for ExactMatchesOnly. */
  lemma RunExact(p: string, s: string, j: nat)
    requires Exact(p) && j <= |s|
    ensures Run(p, At(p, s, j), s, j) == (s == p)
    decreases |s| - j
  {
    if j < |s| {
      var next := Closure(p, Advance(p, At(p, s, j), s[j]));
      ClosureExact(p, Advance(p, At(p, s, j), s[j]));
      assert next == At(p, s, j + 1) by {
        forall i | 0 <= i <= |p| ensures next[i] == (i == j + 1 && j + 1 <= |p| && s[..j + 1] == p[..j + 1]) {
          if i == j + 1 && j + 1 <= |p| {
            assert s[..j + 1] == s[..j] + [s[j]] && p[..j + 1] == p[..j] + [p[j]];
          }
        }
      }
      RunExact(p, s, j + 1);
    } else {
      assert s[..j] == s;
      if |s| == |p| { assert p[..j] == p; }
    }
  }

  /** A pattern without stars matches itself and nothing else. */
  lemma ExactMatchesOnly(p: string, s: string)
    requires Exact(p)
    ensures Matches(p, s) == (s == p)
  {
    StarsCount(p, 0, 0);
    ClosureExact(p, Initial(p));
    assert Initial(p) == At(p, s, 0);
    RunExact(p, s, 0);
  }

  /** Proof helper for DoubleStarMatchesAll. */
  lemma DoubleStarClosed(st: seq<bool>)
    requires |st| == 3 && st[0]
    ensures Closure("**", st) == [true, true, true]
  {
    var c := Closure("**", st);
    assert Reach("**", st, 0) && Reach("**", st, 1) && Reach("**", st, 2);
    assert c == [c[0], c[1], c[2]];
  }

  /** Proof helper for DoubleStarMatchesAll. */
  lemma DoubleStarRun(s: string, j: nat)
    requires j <= |s|
    ensures Run("**", [true, true, true], s, j)
    decreases |s| - j
  {
    if j < |s| {
      var adv := Advance("**", [true, true, true], s[j]);
      assert adv[0] by { assert Double("**", 0); }
      DoubleStarClosed(adv);
      DoubleStarRun(s, j + 1);
    }
  }

  /** The pattern "**" matches every string. */
  lemma DoubleStarMatchesAll(s: string)
    ensures Matches("**", s)
  {
    DoubleStarClosed(Initial("**"));
    DoubleStarRun(s, 0);
  }
}

"""prune.py over a small program: declarations, references and the closures."""
from pathlib import Path

from gen import prune

PROGRAM = '''
module Std.Lib {
  /** A pair */
  datatype Option<+T> = None | Some(value: T) {
    predicate IsFailure() { None? }
    function Extract(): T requires Some? { value }
    function GetOr(d: T): T { if Some? then value else d }
  }
  function Used(n: nat): nat { n + 1 }
  function Unused(xs: seq<int>): set<int> { set x | x in xs } // {braces} in a comment
  lemma UsedPositive(n: nat) ensures Used(n) > 0 {}
  @IsolateAssertions
  lemma Banner()
    ensures true
  {}
}
module Core {
  import opened Std.Lib
  import L = Std.Lib
  datatype Code = Transport | Fail(message: string)
  const Label: string := "a { brace } in a string"
  function Root(c: Code): nat
    ensures Root(c) in {0, 1} - {2}
  {
    UsedPositive(1);
    L.Used(if c.Fail? then 1 else 0)
  }
  function Dead(c: Code): Option<nat> { Some(Root(c)) }
  function ByTest(o: Option<nat>): nat { o.GetOr(0) }
  ghost function Spec(c: Code): nat { Root(c) + Hidden(c) }
  function Hidden(c: Code): nat { 0 }
}
module Tests {
  import opened Core
  method {:test} T() { expect ByTest(None) == 0; }
}
'''


def program(tmp_path: Path) -> prune.Program:
    (tmp_path / "p.dfy").write_text(PROGRAM)
    modules: dict = {}
    return prune.Program(prune.parse(tmp_path / "p.dfy", "p.dfy", modules), modules)


def test_declarations(tmp_path):
    p = program(tmp_path)
    kinds = {d.key: (d.kind, d.ghost, d.parent) for d in p.decls}
    assert kinds["Std.Lib.Option"] == ("datatype", False, None)
    assert kinds["Std.Lib.Option.GetOr"] == ("function", False, "Option")
    assert kinds["Std.Lib.UsedPositive"] == ("lemma", True, None)
    assert kinds["Core.Spec"] == ("function", True, None)
    assert p.by_key["Tests.T"].test
    assert p.by_key["Core.Code"].ctors == ["Transport", "Fail"]
    spans = {d.key: (d.start, d.end) for d in p.decls}
    lines = PROGRAM.split("\n")
    assert lines[spans["Std.Lib.Option"][0]].strip() == "/** A pair */" and lines[spans["Std.Lib.Option"][1]].strip() == "}"
    assert lines[spans["Std.Lib.Banner"][0]].strip() == "@IsolateAssertions" and lines[spans["Std.Lib.Banner"][1]].strip() == "{}"
    assert lines[spans["Core.Root"][1]].strip() == "}"  # the set displays in the ensures are not its body
    assert p.modules["Core"].imports == {"Lib": "Std.Lib", "L": "Std.Lib"} and p.modules["Core"].opened == ["Lib"]


def test_references(tmp_path):
    p = program(tmp_path)
    refs = lambda key: sorted({r.key for r in p.refs(p.by_key[key])})  # noqa: E731
    assert refs("Core.Root") == ["Core.Code", "Core.Root", "Std.Lib.Used", "Std.Lib.UsedPositive"]
    assert refs("Core.ByTest") == ["Core.ByTest", "Std.Lib.Option", "Std.Lib.Option.GetOr"]  # `o.GetOr` is a member access
    assert "Std.Lib.Option" in refs("Core.Dead") and "Std.Lib.Option" not in refs("Core.Label")


def test_closures(tmp_path):
    p = program(tmp_path)
    ports = p.closure([p.by_key["Core.Root"]], through_ghost=False)
    assert ports == {"Core.Root", "Core.Code", "Std.Lib.Used", "Std.Lib.UsedPositive"}
    tests = p.closure(prune.program_roots(p), through_ghost=False)
    assert "Core.ByTest" in tests and "Std.Lib.Option.GetOr" in tests and "Core.Dead" not in tests
    dead = [d.key for d in p.decls if d.compiled and d.module == "Core" and d.key not in ports | tests]
    assert dead == ["Core.Label", "Core.Dead", "Core.Hidden"]  # Hidden is only named by a ghost function
    everything = p.closure([d for d in p.decls if d.module != "Std.Lib"], through_ghost=True)
    assert everything & {d.key for d in p.decls if d.module == "Std.Lib"} == {"Std.Lib.Option", "Std.Lib.Option.GetOr", "Std.Lib.Used", "Std.Lib.UsedPositive"}


def test_prune_is_idempotent_and_keeps_only_keep(tmp_path, monkeypatch):
    (tmp_path / "lib.dfy").write_text(PROGRAM.split("module Core")[0])
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    monkeypatch.setattr(prune, "STD", ["lib.dfy"])
    modules: dict = {}
    p = prune.Program(prune.parse(tmp_path / "lib.dfy", "lib.dfy", modules), modules)
    once = prune.prune_std(p, {"Std.Lib.Option", "Std.Lib.Option.GetOr", "Std.Lib.Used"})["lib.dfy"]
    assert "GetOr" in once and "/** A pair */" in once and "Extract" not in once and "Unused" not in once and "Banner" not in once
    (tmp_path / "lib.dfy").write_text(once)
    modules = {}
    p = prune.Program(prune.parse(tmp_path / "lib.dfy", "lib.dfy", modules), modules)
    assert prune.prune_std(p, {"Std.Lib.Option", "Std.Lib.Option.GetOr", "Std.Lib.Used"})["lib.dfy"] == once


def test_real_sources_have_no_dead_code():
    p = prune.load()
    _, dead = prune.report(p, prune.OURS)
    assert dead == []
    assert prune.keep_list(p) == prune.KEEP.read_text().split()

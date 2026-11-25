# Vendored Dafny standard library

Six modules of the Dafny standard library at tag `v4.11.0` of
https://github.com/dafny-lang/dafny (`Source/DafnyStandardLibraries/src/Std`),
under the upstream `LICENSE.txt` (MIT), pruned to the declarations our sources
reach. `KEEP` is that list, computed by `../prune.py --keep` (the closure of
every declaration of `dafny/*.dfy` and `dafny/kit/*.dfy` through the Std files, lemmas a kept proof
names included; `check.py dead` fails when it is stale). `sync.sh [tag]`
re-copies the files verbatim from the tag and runs `../prune.py --std`, which
deletes every declaration outside `KEEP` (a datatype member goes with its
datatype); nothing here is edited by hand.

| File | Module | Kept |
| --- | --- | --- |
| `Wrappers.dfy` | `Std.Wrappers` | `Option`, `Result<T, Fault>` (`Success` / `Failure`), without their members (the core never uses `:-`) |
| `BoundedInts.dfy` | `Std.BoundedInts` | `uint8` .. `uint64`, `byte`, `bytes` and the `TWO_TO_THE_*` bounds they name |
| `Math.dfy` | `Std.Math` | `Min`, `Max` |
| `Collections/Seq.dfy` | `Std.Collections.Seq` | `Repeat`, `Last` (tests), `Flatten` (named by the framing proofs) |
| `Relations.dfy` | `Std.Relations` | nothing (ghost only; imported by `Seq`) |
| `Base64.dfy` | `Std.Base64` | `Encode`, `Decode`, `IsBase64String` and what they and their round-trip lemmas reach (`Kit.Base64`); the `export` sets are dropped, the kit imports the module whole |

The core `include`s these files, so every backend compiles them into its
bundle (the Rust backend has no prebuilt standard library, which rules out
`--standard-libraries`; `--library` would skip code generation): pruning
them is what keeps `Outcome`, `int128`, `MergeSortBy` and the rest out of
the SDKs. `dafny verify` does not verify included files unless
`--verify-included-files` is passed, so the gate never re-verifies them.
Verified once (`Std.Base64` has two lemmas, `EncodeBVIsBase64` and
`EncodeBVLengthCongruentToZeroMod4`, whose whole-body proofs time out here
and two `calc` steps that only prove whole, so the file takes two runs):

```
dafny verify --verification-time-limit 300 Wrappers.dfy BoundedInts.dfy Math.dfy Relations.dfy Collections/Seq.dfy Base64.dfy
Dafny program verifier finished with 306 verified, 0 errors, 2 time outs
dafny verify --isolate-assertions --verification-time-limit 300 --filter-symbol Std.Base64.EncodeBVIsBase64 --filter-symbol Std.Base64.EncodeBVLengthCongruentToZeroMod4 Wrappers.dfy BoundedInts.dfy Base64.dfy
Dafny program verifier finished with 9 verified, 0 errors
```

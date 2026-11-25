#!/bin/sh
# Re-copies the vendored Dafny standard library modules from the
# dafny-lang/dafny tag named in README.md (or $1), then prunes them to KEEP
# (../prune.py --std: the declarations our sources reach, see
# ../../docs/generated.md section 5). Run after a Dafny upgrade, then
# re-count the obligations the README records.
set -eu
cd "$(dirname "$0")"
TAG=${1:-v4.11.0}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
git clone -q --depth 1 --branch "$TAG" --filter=blob:none --sparse https://github.com/dafny-lang/dafny "$TMP"
git -C "$TMP" sparse-checkout set Source/DafnyStandardLibraries/src/Std
for f in Wrappers.dfy BoundedInts.dfy Math.dfy Relations.dfy Collections/Seq.dfy Base64.dfy; do
  cp "$TMP/Source/DafnyStandardLibraries/src/Std/$f" "$f"
done
cp "$TMP/LICENSE.txt" LICENSE.txt
python3 ../prune.py --std

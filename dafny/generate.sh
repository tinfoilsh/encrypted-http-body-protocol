#!/bin/sh
# Regenerates the Go output of the pure module dafny/ehbp.dfy into
# generated/go/EHBP (plus the kit and Std modules it includes,
# generated/go/Kit_* and generated/go/Std_*),
# with the Go runtime it needs (generated/go/dafny,
# generated/go/System_) kept in-tree so patch-runtime.py can patch it and
# importers of this module get the patched copy. generate-events.sh adds the
# event modules next to it and every other language's bundle. Commit the result.
# Pass --no-verify to skip verification (CI verifies; local iteration can skip).
set -eu
cd "$(dirname "$0")"
# dafny formats Go output with goimports, which lives in GOPATH/bin.
export PATH="$PATH:$(go env GOPATH)/bin"
MOD=github.com/tinfoilsh/encrypted-http-body-protocol/generated/go
OUT=../generated/go
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

[ "${1:-}" = "--no-verify" ] || dafny verify ehbp.dfy

dafny translate go --no-verify --include-runtime --go-module-name "$MOD" --output "$TMP/ehbp" ehbp.dfy
# EHBP, the kit modules it includes (dafny/kit: Kit_Bytes, Kit_Hex) and the
# vendored Std modules (dafny/std: Std_Wrappers, Std_BoundedInts).
for m in EHBP $(cd "$TMP/ehbp-go" && ls -d Kit_* Std_*); do
  mkdir -p "$OUT/$m"
  cp "$TMP/ehbp-go/$m/$m.go" "$OUT/$m/$m.go"
done
rm -rf "$OUT/dafny" "$OUT/System_"
cp -R "$TMP/ehbp-go/dafny" "$TMP/ehbp-go/System_" "$OUT/"
sed -i.bak "s#_dafny \"dafny\"#_dafny \"$MOD/dafny\"#" "$OUT/System_/System_.go" && rm "$OUT/System_/System_.go.bak"
python3 patch-runtime.py

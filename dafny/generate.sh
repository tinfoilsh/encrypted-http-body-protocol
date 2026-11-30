#!/bin/sh
# Regenerates the Go output of the pure module dafny/ehbp.dfy into
# generated/go/EHBP, with the Go runtime it needs (generated/go/dafny,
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
mkdir -p "$OUT/EHBP"
cp "$TMP/ehbp-go/EHBP/EHBP.go" "$OUT/EHBP/EHBP.go"
rm -rf "$OUT/dafny" "$OUT/System_"
cp -R "$TMP/ehbp-go/dafny" "$TMP/ehbp-go/System_" "$OUT/"
sed -i.bak "s#_dafny \"dafny\"#_dafny \"$MOD/dafny\"#" "$OUT/System_/System_.go" && rm "$OUT/System_/System_.go.bak"
python3 patch-runtime.py

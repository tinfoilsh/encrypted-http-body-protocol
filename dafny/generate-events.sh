#!/bin/sh
# Regenerates the event bundles under generated/: the Go output of
# dafny/ehbp_server.dfy (modules EHBPEvents and EHBPServer; Go is the only
# server) into generated/go next to the EHBP module and the patched runtime
# from generate.sh (the included EHBP, Kit_Bytes/Kit_Hex and
# Std_Wrappers/Std_BoundedInts modules and the runtime are not copied again:
# the imports are rewritten to them),
# and the client core alone (ehbp_events.dfy: EHBP, EHBPEvents and the kit
# and Std modules they include, no server, no tests) for JavaScript
# (generated/js), Python (generated/python), Rust (generated/rust, crate
# ehbp-events-core) and Java (generated/java). Tests live in ehbp_tests.dfy and
# are never translated. Pass --no-verify to skip verification.
set -eu
cd "$(dirname "$0")"
export PATH="$PATH:$(go env GOPATH)/bin"
MOD=github.com/tinfoilsh/encrypted-http-body-protocol/generated/go
OUT=../generated
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# spec_rules.dfy is ghost only: verified with the core, never translated.
[ "${1:-}" = "--no-verify" ] || dafny verify ehbp_server.dfy spec_rules.dfy

dafny translate go --no-verify --go-module-name "$MOD" --output "$TMP/ehbp_server" ehbp_server.dfy
# The event modules and the kit and Std modules ehbp_events.dfy adds
# (Kit_Utf8, Kit_Json, Kit_Hkdf, Std_Math, Std_Relations, Std_Collections_Seq).
for m in EHBPEvents EHBPServer $(cd "$TMP/ehbp_server-go" && ls -d Kit_* Std_* | grep -v -e Kit_Bytes -e Kit_Hex -e Std_Wrappers -e Std_BoundedInts); do
  mkdir -p "$OUT/go/$m"
  sed -E -e "s#github.com/dafny-lang/DafnyRuntimeGo/v4/(dafny|System_)\"#$MOD/\\1\"#" "$TMP/ehbp_server-go/$m/$m.go" > "$OUT/go/$m/$m.go"
  gofmt -w "$OUT/go/$m"
done

dafny translate js --no-verify --include-runtime --output "$TMP/ehbp_events" ehbp_events.dfy
mkdir -p "$OUT/js"
{ cat "$TMP/ehbp_events.js"; echo 'module.exports = { EHBP, EHBPEvents, Kit_Bytes, Kit_Hex, Kit_Hkdf, Std_Wrappers, _dafny };'; } > "$OUT/js/ehbp.js"
cat > "$OUT/js/package.json" <<'JSON'
{
  "name": "ehbp-dafny-gen",
  "private": true,
  "description": "Dafny-generated EHBP event core for JavaScript; regenerate with dafny/generate-events.sh",
  "dependencies": {
    "bignumber.js": "^9.3.0"
  }
}
JSON

dafny translate py --no-verify --include-runtime --output "$TMP/ehbp_events" ehbp_events.dfy
rm -rf "$OUT/python" && mkdir -p "$OUT/python"
cp -R "$TMP/ehbp_events-py/." "$OUT/python/"
rm -f "$OUT/python/__main__.py"

dafny translate rs --no-verify --enforce-determinism --rust-sync --include-runtime --output "$TMP/ehbp_events" ehbp_events.dfy
rm -rf "$OUT/rust" && mkdir -p "$OUT/rust"
cp -R "$TMP/ehbp_events-rust/src" "$OUT/rust/"
cat > "$OUT/rust/Cargo.toml" <<'TOML'
[package]
name = "ehbp-events-core"
version = "0.0.0"
edition = "2021"
publish = false

[lib]
path = "src/ehbp_events.rs"

[dependencies]
dafny_runtime = { package = "dafny-runtime", version = "=0.3.1", features = ["small-int", "sync"] }
TOML

dafny translate java --no-verify --output "$TMP/ehbp_events" ehbp_events.dfy
rm -rf "$OUT/java" && mkdir -p "$OUT/java"
cp -R "$TMP/ehbp_events-java/." "$OUT/java/"

# The JS and Python runtimes get the performance patches the SDKs rely on
# (see patch-runtime.py); it fails if the Dafny runtime no longer matches.
python3 patch-runtime.py

# Generated code

The rule: derived from a machine-readable source, generated; otherwise
committed code with a check. Two generators feed the tree: the Dafny
compiler, whose output is committed under `generated/` (section 2), and
`conformance/tools/gen.py`, which renders the error files, the `core`
accessor regions and the FFI coders from the Dafny declarations (section 1).
Nothing under `generated/` is edited by hand and a reviewer does not read it:
CI regenerates everything and fails on any diff (section 4).

## 1. What `gen.py` renders

The rule: derived from a machine-readable source, generated; otherwise
committed code with a check. One entry point, `python3
conformance/tools/gen.py [--check] [target ...]` (`all` is the default; exit
1 on drift with `--check`, 2 on an unknown target), one package,
`conformance/tools/gen/`, with a module per target. The
`conformance/tools/gen_<target>.py` scripts forward to it. Nothing
per-language lives in a target module: a language is one profile,
`gen/profiles/<lang>.py` (short spellings with `$name` holes), plus one
Jinja template per target, `gen/templates/<lang>/<target>.<ext>.j2`,
rendered with `trim_blocks`, `lstrip_blocks` and `keep_trailing_newline`
(`gen/__init__.py`). A region inside a hand-written file is
`<comment> <name>:begin (<note>)` .. `<comment> <name>:end` and is
replaced whole (`gen/markers.py`); a whole file carries a "do not edit"
header.

| Target | Source | Output | Languages (`LANGS`) | Profile keys (`PROFILE_KEYS`) |
| --- | --- | --- | --- | --- |
| `errors` | `CodeString` and the typed `const` block of `ehbp.dfy` (`gen/dafny_decls.py`) | the whole `errors` and `protocol` files (templates `errors`, `protocol`; Rust through `rustfmt`) | go, python, kotlin, rust, js | `files`, `error_native` |
| `core` | `ACCESSOR` in `gen/core.py`: the ops of `OPS` (`gen/ffi.py`) that take and return bytes and strings (`ParseConfig`, `MarshalConfig`, `CheckPublicKey`, `NonceFor`, `EncodeHex`, `DecodeHex`, `FormatToken`) plus `ParseToken` (parse and `ValidateTokenFields` in one call, returning the native token type); the profile's `core` section | the `core` region of the accessor file; Swift's is every op of `OPS` over the ABI | all six | `files`, `comment`, `end_gap`, `region_indent`, `casing`, `types`, `core` |
| `ffi` | `ROOTS` and `OPS` in `gen/ffi.py` over the datatypes of both Dafny files (`SOURCES`) | the `ffi` region of `rust/ffi/src/lib.rs` and `swift/Sources/EHBP/Core.swift` | rust, swift | `files`, `ffi_ty`, `ffi_name`, `ffi_enc`, `ffi_dec`, `ffi_coder` |

The parsers: `gen/dafny_decls.py` reads declaration lines only (datatypes
with constructor and field order, aliases, newtypes, function signatures,
typed consts, the `CodeString` table) and checks every `OPS` entry exists
in the core with the listed module and arity; `gen/operations_md.py` reads
the first two columns of the operations table (`same as X` inherits) for
`check.py operations`.

Committed code, checked: the native files ([ports.md](ports.md) section 1; the pump is `Perform` in
the core, ports.md section 2), the shims (ports.md section 3), the adapters (section 3), the
accessor file's exchange helpers and native token type, the ABI's primitive
coders and six entry points, Go's server operations and RSS probe.

Gates: `python3 conformance/tools/check.py [section ...]` runs `layout`,
`bindings`, `budgets`, `actions`, `operations`, `api`, `generated` (the
`--check` of `errors`, `core` and `ffi`), `docs`, `rules` and `dead`
(section 5); `conformance/.venv/bin/python -m pytest conformance/tools/tests -q`
(`test_cli.py`, `test_dafny_decls.py`, `test_golden.py`, `test_markers.py`,
`test_operations_md.py`, `test_profiles.py`, `test_docs.py`,
`test_spec_rules.py`, `test_prune.py`) renders every target into a temporary tree and compares
it with the committed one, checks rendering is idempotent, names a profile
key or template a target lacks, and runs the `docs` and `rules` sections.

## 2. The Dafny bundles in `generated/`

The Dafny bundles: `dafny/generate.sh` translates `ehbp.dfy` to Go with
its runtime into `generated/go` (`EHBP`, `Kit_Bytes`, `Kit_Hex`,
`Std_Wrappers`, `Std_BoundedInts`, `dafny`, `System_`);
`dafny/generate-events.sh` translates `ehbp_server.dfy`
to Go (`generated/go/EHBPEvents`, `EHBPServer`, `Kit_Utf8`, `Kit_Json`,
`Kit_Hkdf`, `Std_Math`, `Std_Relations`, `Std_Collections_Seq`, importing
the same `EHBP`, `Kit_Bytes`, `Kit_Hex` and runtime)
and `ehbp_events.dfy` (client only: `EHBP`, `EHBPEvents` and the kit and Std
modules they include, no server, no
tests) to JavaScript (`generated/js/ehbp.js`), Python (`generated/python`),
Rust (`generated/rust`, crate `ehbp-events-core`) and Java
(`generated/java`).
Both run `dafny/patch-runtime.py`, which rewrites one verbatim anchor per
patch and fails when an anchor is in neither its original nor its patched
form: `generated/js/ehbp.js` (`Seq.Concat`, `Seq.UnicodeFromString`,
`Seq#slice` loop instead of spreading), `generated/python/_dafny/__init__.py`
(a `seq<uint8>` built from `bytes` stays `bytes`), `generated/go/dafny/dafny.go`
and `dafnyFromDafny.go` (a `[]byte`-backed `GoByteArray`). The SDKs import
the bundles as-is.

Layout: `generated/go/{EHBP,EHBPEvents,EHBPServer,Kit_*,Std_*,dafny,System_}` is one Go
import root (`github.com/tinfoilsh/encrypted-http-body-protocol/generated/go/<pkg>`,
the module at the repository root); `generated/js/ehbp.js` is copied into
the gitignored src/gen and dist/*/gen directories of `js/` by `js/scripts/copy-core.js`;
`generated/python` is imported through `python/src/ehbp/_gen/__init__.py`
and copied into wheels by the `force-include` of `python/pyproject.toml`;
`generated/rust` is the path dependency `ehbp-core` of `rust/Cargo.toml` and
`rust/ffi/Cargo.toml`; `generated/java` is a `srcDir` of
`kotlin/build.gradle.kts` (JitPack builds it from the tag, `jitpack.yml`).
Swift links `generated/rust` through `rust/ffi` ([swift-ffi.md](swift-ffi.md)).
`.gitattributes` marks `generated/**` `linguist-generated`.

Besides the three performance patches, `patch-runtime.py` redacts the
printers of every secret-bearing constructor:

Every backend generates a string rendering for each datatype (Go `String`,
JS `toString`, Python `__dafnystr__` and `__repr__`, Rust `Debug` and
`DafnyPrint`, Java `toString`). The patch step (`SECRET_TYPES` in
`dafny/patch-runtime.py`) rewrites the generated printer of every constructor
that holds key material to `<Module>.<Datatype>.<Ctor>(<redacted>)`:
`EHBP.Token`; in `EHBPEvents` the `Event` results `RandomResult`,
`X25519Result`, `HmacResult`, the `Action`s `PublishToken`, `X25519`,
`HmacSha256`, `AeadSeal`, `AeadOpen`, `Ctx`, `Hpke.HEnc`, `Hpke.HSchedule`
and `Response.AwaitKeys`; in `Kit.Hkdf` both `Job` constructors and
`JobOut.Output`; in
`EHBPServer` the same crypto events and actions, `Phase.Deriving` and `SState`.
Containers (`State`, `SessionStore`, `HpkeOut`, the `Response` body phases)
print those fields through the constructor's own printer, so logging any core
value cannot expose a secret. Equality and hashing are unchanged.

## 3. The adapters

`conformance/adapters/<lang>` for go, python, js, rust, kotlin and swift are
committed code (`ADAPTERS` in `check.py`): the same program per language,
one dispatch over the operation name. Every operation of the table in `docs/conformance.md` is
one of seven shapes: pure (one core call, bytes out), decrypt (whole or
streaming), exchange (body bytes, stream or pattern; the token read 500 ms
after sending, one byte then close, the token once ended, the RSS probe),
discover, hardening (reserved header, cross-origin, credentials), selfcheck
and server (Go only: `decrypt_request`, `middleware_request`, `SERVER_OPS`).
`check.py operations` fails when an adapter's dispatch does not name an
operation of the table; an operation missing from the harness side fails the
run. What every adapter agrees on: the nonce header, the reported header
subset (`ehbp-response-nonce`, `content-length`, `transfer-encoding`,
`content-type`), the probe path and cross-origin target, the hold delay
(500 ms), the reserved-header and `Host` values and the pattern block shift.
Go adds `server.go` and `rss_*.go`.

`conformance/harness/run.py` builds the adapters it is asked for
(`build_adapters`: `go build` for Go, the conformance venv for Python,
`js/dist` for Node, `cargo build --release` for Rust,
`swift/build-core.sh` then `swift build -c release` for Swift,
`./gradlew -PnoAndroid :adapter:installDist` for Kotlin, Playwright for
`js-chromium` and `js-firefox`), starts the oracle (`conformance/server`)
and runs the fixtures; flags `--adapter <name>` (repeatable) and `--heavy`.
`conformance/tools/bench.py` times built adapters against the oracle.


## 4. CI

`.github/workflows/test.yml`: `test-go` (`go test -race ./...`),
`check-generated` (`dafny verify kit/*.dfy kit_tests.dfy ehbp.dfy ehbp_events.dfy ehbp_server.dfy ehbp_tests.dfy fixtures.dfy spec_rules.dfy`,
`dafny test ehbp_tests.dfy`, `dafny test kit_tests.dfy`, `generate.sh --no-verify`,
`generate-events.sh --no-verify`, the generator tests, `check.py`,
`fixture_check.py`, then fails on any diff), `test-js`, `test-swift`
(`swift/build-core.sh`, `swift build`, `swift test`) and `test-kotlin`.
`.github/workflows/conformance.yml` runs `gen_fixtures.py` against the
committed vectors and the full adapter matrix through `harness/run.py`.

## 5. What the bundles leave out

Dafny translates every compiled declaration of an included file, so the
bundles carry what the sources carry. `conformance/tools/gen/prune.py`
(`dafny/prune.py` forwards to it) cuts `dafny/*.dfy`, `dafny/kit/*.dfy` and `dafny/std/*.dfy`
into declarations and follows the names each one references from the roots:
the C ABI ops and types (`OPS`, `ROOTS` in `gen/ffi.py`) plus `ENTRY`, the
entry points and helpers the native files, shims and port tests call (`Step`,
`Perform`, `KindOf`, `PerformCrypto`, `PerformSession`, `Initial`, `KeysOf`, `Push`, `HpkeStep`, ..), in that one list.
`check.py dead` fails when a compiled declaration of a kit module, `ehbp.dfy`,
`ehbp_events.dfy` or `ehbp_server.dfy` is reachable neither from the roots
nor from a `{:test}` method (`ehbp_tests.dfy`, `kit_tests.dfy`) or `Main` (so a helper the tests alone need
moves to `ehbp_tests.dfy`, as the reference SHA-256, HMAC and X25519 did, and
one only a proof names becomes `ghost`), and when `dafny/std/KEEP` is stale.
`KEEP` is the Std closure of everything in `dafny/*.dfy` and `dafny/kit/*.dfy`, proofs included
(`dafny/prune.py --keep`); `dafny/std/sync.sh` copies the six Std files
from the tag and `dafny/prune.py --std` deletes every declaration outside it,
`export` sets included (`dafny/std/README.md` lists what stays). A kit
module only the Sigstore core will include (`Kit.Base64` .. `Kit.Pattern`)
is translated into no bundle until a translated file includes it; its
declarations stay live through `kit_tests.dfy`. `dafny/prune.py` alone prints the
reachability per file.

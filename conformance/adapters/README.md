# Adapters

The Go, Python, JavaScript, Rust, Kotlin and Swift adapters are the same
program in a different language, written by hand and following the operation
table of `../../docs/conformance.md` (`docs/generated.md` section 3); the browser adapter
(`js-browser/`, `runner.mjs` + `page.html`) likewise. `python3
conformance/tools/check.py operations` fails when an adapter's dispatch does
not name every operation of the table. To add a language, write the adapter
(the dispatch over the operation name, one expression per pure operation over
the SDK's `core` accessor, a single `map_error`), list it in `ADAPTERS` of
`../tools/check.py` and register it in `../harness/run.py`
(`build_adapters`). Go adds the server-side operations (`server.go`) and its
RSS probe (`rss_*.go`), which have no client in the other SDKs.

## Interface

- **Input:** one fixture JSON object on stdin.
- **Output:** one normalized result JSON object on stdout (see
  `../schema/result.schema.json`). Exit 0 even for `outcome: error`; reserve a
  non-zero exit and stderr for an adapter crash (a bug in the adapter itself).
- **Environment:** `ORACLE_URL`, plus one `ORACLE_<TARGET>_URL` per auxiliary
  oracle listener (`bad_ct`, `non200`, `ct_params`, `status203`, `redirect`,
  `trailing`, and any future target). A fixture's `inputs.target` names the
  listener; the adapter upper-cases it to look up `ORACLE_<TARGET>_URL` and
  falls back to `ORACLE_URL` when unset.

## Required shape

1. Read and parse the fixture.
2. Dispatch on `operation` (listed in `../../docs/conformance.md`). Never branch on
   the fixture `id`.
3. Call only the library's public API — the entrypoints the README documents.
4. Byte outputs go to `body_hex` (lowercase hex).
5. On any library error, translate it in one place: a single `map_error` function
   that returns a canonical code from `../../docs/errors.md` by reading the code
   the library attached to its error; never match on message text. Put the raw
   error in `native_error`; the harness checks it carries the code (`CODE:`),
   so an uncoded error can never pass as classified.
6. Track fail-closed honestly: `plaintext_emitted_before_error` and
   `bytes_emitted_before_error` reflect bytes actually delivered before an error.
7. Return `skipped` only when the fixture authorizes that runner and exact reason
   in `allowed_skips`. A hard or failing case is never a capability skip.

## Operation output convention

| operation | success `body_hex` |
| --- | --- |
| `derive_keys` | `key` (32) `\|\|` `nonce_base` (12) |
| `decrypt_response`, `decrypt_response_streaming` | plaintext |
| `compute_nonce` | nonce (12) |
| `token_roundtrip` | decoded `exportedSecret` (32) `\|\|` `requestEnc` (32) |
| `parse_config` | public key (32) |
| `marshal_config` | marshaled config bytes |
| `request` | delivered body: decrypted plaintext, or a pass-through body |
| `decrypt_request` | decrypted request plaintext |
| `middleware_request` | none; success means application code ran |

## e2e result fields

For `operation: request` also set `status`, `response_headers` (lowercased subset:
`ehbp-response-nonce`, `content-length`, `transfer-encoding`, `content-type`), and
`passthrough` (true only for a non-2xx response with no nonce that the client hands
back unauthenticated).

## Which API layer

Use each library's primary client/transport — the path a real user calls to send a
request and get a decrypted response. That is the layer whose behavior must agree
across languages. Do not reach past it into internals to smooth over a difference;
a difference is a finding.

## Registry

| language | dir | run | toolchain here |
| --- | --- | --- | --- |
| Go | `go/` | built binary | yes |
| Python | `python/` | `.venv` python | yes |
| JavaScript (Node) | `js/` | built `dist` | yes |
| Swift | `swift/` | built binary | yes |
| Kotlin | `kotlin/` | `installDist` launcher (Gradle build in `kotlin/`) | yes |
| Rust | `rust/` | cargo binary | CI only (no local toolchain) |
| JavaScript (browser) | `js-browser/` | Playwright page | Step 6 |

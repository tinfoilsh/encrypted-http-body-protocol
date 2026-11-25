# Conformance

One fixture set runs on every client (Go, JavaScript, Python, Rust, Swift, Kotlin). Each
run emits a normalized result. The harness asserts all languages agree with each
other and with the fixture. Any disagreement fails CI.

Built in steps:

- [x] Step 1 — Contract: error enum, result schema, fixture schema, requirements
- [x] Step 2 — Fixtures: crypto + config (and multi-frame, streaming, e2e, shape)
- [x] Step 3 — Oracle server (Go)
- [x] Step 4 — Go adapter + orchestrator
- [x] Step 5 — Native adapters: Python, Rust, JS-node, Swift
- [x] Step 6 — Browser adapter + Playwright (Chromium + Firefox)
- [x] Step 7 — CI: strict, fails on any divergence, uploads the report
- [ ] Step 8 — Fix each reported divergence in its client (or amend the spec)

## Running

Run the matrix (each `--adapter` is optional; omit to reduce toolchains):

```
python3 conformance/harness/run.py \
  --adapter go --adapter python --adapter js --adapter rust --adapter swift \
  --adapter kotlin --adapter js-chromium --adapter js-firefox
```

The harness builds each adapter, starts the oracle for e2e/shape fixtures, and
exits non-zero if any runner diverges from the spec expectation or the runners
disagree. Every divergence is written to conformance/report.md and report.json (gitignored). A genuine
`skipped` is exempt only when the fixture authorizes that runner and exact
reason. CI runs
the full matrix on macOS and uploads the report (see
`.github/workflows/conformance.yml`).

## Scope

The suite splits the protocol into three surfaces.

- **Crypto.** Key derivation, response decryption, config parse/marshal, token
  JSON. Deterministic. Run in-process against golden vectors. No HTTP.
- **Transport.** Headers, pass-through, 422 recovery, streaming, truncation,
  replay/reordering, malformed nonces, undersized/oversized chunks. Run
  end-to-end against the oracle server.
- **Server boundary.** Duplicate encapsulation headers, hostile request frame
  lengths, empty-frame bursts, and trailing-frame authentication. Run through
  the Go server's public API in an isolated adapter process.

## Layout

```
test-vectors/conformance/*.json     fixtures (source of truth)
docs/errors.md                      canonical error enum
conformance/schema/*.schema.json    result and fixture formats
conformance/server/                 Go oracle server
conformance/adapters/{go,js,python,rust,swift,kotlin}/   CLI runners (public API only)
conformance/adapters/js-browser/    Playwright page (Chromium and Firefox batch runners)
conformance/harness/                orchestrator: run, collect, diff, report
```

Native adapters are CLIs: read a fixture on stdin, call the public API, print one
JSON result. The browser adapter is the same logic in a Playwright page. The
protocol always runs over HTTP; CLI versus page is only how the harness invokes a
runner.

## Requirements

Normative. A change that weakens one MUST be rejected.

1. Equality is asserted over `outcome`, `status`, the normalized header subset,
   `body_hex`, `passthrough`, `plaintext_emitted_before_error`,
   `bytes_emitted_before_error`, and `error_code`. `native_error` MUST NOT be
   asserted. Two clients can share a code while one leaked plaintext first.
2. Crypto correctness MUST be pinned to golden bytes in-process, independent of
   the server. e2e responses are bound to each request's random `enc` and so
   cannot be byte-pinned; instead every adversarial route MUST be a deterministic
   transform of a correctly derived response (drop a header, flip a tag byte,
   truncate a frame). A tolerant peer MUST NOT be a path's only evidence.
3. Every request-decryption path MUST also be checked in-process against vectors.
   A Go-client / Go-server round-trip MUST NOT be a path's only evidence; both
   ends share the reference crypto.
4. On an error fixture, `plaintext_emitted_before_error` MUST be `false` and
   `bytes_emitted_before_error` MUST be `0`, unless the fixture states otherwise.
5. An unobservable fixture MUST be reported `skipped` with a machine-readable
   reason. A skip MUST NOT count as a pass.
6. Adapters MUST call only the public API.
7. The oracle server MUST write exact byte sequences. Fixtures MUST NOT depend on
   timing. A flaky fixture MUST be fixed, never muted.
8. Every divergence from the spec expectation fails CI and is listed in the
   report (conformance/report.md and report.json). Known divergences are not suppressed or
   allow-listed; only a genuine `skipped` (operation unsupported by a library)
   is exempt.
9. Every requested adapter MUST be present. Adapter timeout, crash, malformed
   JSON, duplicate/missing result, wrong fixture id, and invalid result schema
   MUST fail closed as `ADAPTER_CRASH`; the harness may not silently reduce the
   matrix.
10. A runner may return `skipped` only when the fixture's `allowed_skips` map
    names that runner and exact reason. Implementation-specific surfaces use
    `runners`; non-applicable runners are not treated as passes or skips.

## Known blind spots

- Request bytes are not byte-comparable; each request uses a fresh random `enc`.
  Request fixtures assert round-trip plaintext, not golden request bytes.
- Browsers coalesce duplicate headers. The duplicate-nonce fixture is `skipped` in
  browser mode and covered by native adapters.
- Only Go has a server. The suite tests six clients against one reference server.
- Because framing has no authenticated end marker, truncation exactly on a
  valid frame boundary is indistinguishable from a complete shorter message.
  This protocol-level limitation is documented in `conformance/SECURITY-AUDIT.md` rather
  than disguised as a test a conforming implementation could pass.

## Fixtures

The fixture families that need no crypto (`config`, `e2e`, `shape`,
`client-api`, `server-security`) are one Dafny program over the core,
`dafny/fixtures.dfy`, printed through the kit's `Escape` (`dafny/kit/Json.dfy`).
`dafny/gen-fixtures.sh` writes `test-vectors/conformance/<family>.json`
from it and `crypto.json` from `conformance/tools/gen_fixtures.py`, which
seals frames natively. `conformance/tools/fixture_check.py` runs the
program on the Go and Python backends and fails when their output differs
or the committed files drift; it is not part of `check.py`.
`conformance/tools/gen_fixtures.py` seals the crypto family with the ehbp
Python package. Regenerate every family with `dafny/gen-fixtures.sh`.

## Operations

Each fixture names one `operation`. An adapter reads the fixture, performs the
operation through the library's public API, and reports the result. Byte outputs
go in `body_hex` (lowercase hex). All byte inputs are lowercase hex. `seqHex` is a
big-endian hex u64, carried as a string so no language loses precision.

A fixture file is a JSON array of fixture objects (see `conformance/schema/fixture.schema.json`).

| operation | inputs | success `body_hex` | error codes |
| --- | --- | --- | --- |
| `derive_keys` | `exportedSecret`, `requestEnc`, `responseNonce` | `derivedKey` (32) `\|\|` `derivedNonceBase` (12) = 44 bytes | `INVALID_INPUT` on wrong input length |
| `decrypt_response` | `exportedSecret`, `requestEnc`, `responseNonce`, `encryptedResponse` (full framed body) | decrypted plaintext | `FRAMING_TRUNCATED`, `CHUNK_TOO_LARGE`, `AEAD_DECRYPT_FAILED`, `SEQUENCE_OVERFLOW`, `INVALID_RESPONSE_NONCE` |
| `decrypt_response_streaming` | same as `decrypt_response`, plus top-level `chunking` | decrypted plaintext | same as `decrypt_response` |
| `compute_nonce` | `nonceBase` (12), `seqHex` | nonce (12) | `INVALID_INPUT` |
| `token_roundtrip` | `json` (token JSON string) | decoded `exportedSecret` (32) `\|\|` `requestEnc` (32) | `INVALID_TOKEN` |
| `parse_config` | `config` (RFC 9458 key config) | parsed public key (32) | `INVALID_KEY_CONFIG`, `UNSUPPORTED_SUITE` |
| `marshal_config` | `publicKey` (32), optional `keyId` | marshaled config bytes | `INVALID_KEY_CONFIG` (a public key that is not 32 bytes) |
| `decrypt_request` | `mutation`, optional mutation parameters | decrypted request plaintext | `INVALID_ENCAPSULATED_KEY`, `FRAMING_TRUNCATED`, `CHUNK_TOO_LARGE`, `KEY_CONFIG_MISMATCH` |
| `middleware_request` | `mutation` | no body; the handler reads the request body to EOF and success means that read completed | `AEAD_DECRYPT_FAILED` (a later frame failed inside the handler's read; the authenticated prefix was delivered and is reported in `bytes_emitted_before_error`), `KEY_CONFIG_MISMATCH`, `INVALID_ENCAPSULATED_KEY` |
| `request` | top-level `request` {`method`, `path`, `headers`, `body_hex`} against the oracle `server_scenario` | decrypted response body; `status`, `response_headers`, `passthrough` also reported | any client-side code: `MISSING_RESPONSE_NONCE`, `UNEXPECTED_REDIRECT`, `INVALID_RESPONSE_NONCE`, `DUPLICATE_RESPONSE_NONCE`, `KEY_CONFIG_MISMATCH`, `FRAMING_TRUNCATED`, `CHUNK_TOO_LARGE`, `AEAD_DECRYPT_FAILED` |
| `discover` | `target`: the oracle (`ORACLE_URL`) or one of its discovery variants `bad_ct`, `non200`, `ct_params`, `status203`, `redirect`, `trailing`, exposed to adapters as `ORACLE_<TARGET>_URL` | none; success means the client accepted the key config | `INVALID_KEY_CONFIG` |
| `reject_reserved_header` | `header`: the reserved header the adapter sets on the request (`Ehbp-Response-Nonce`, `Ehbp-Encapsulated-Key`, or `Host`) | none; the request MUST NOT be sent | `INVALID_INPUT` |
| `reject_cross_origin` | none (adapter targets an absolute URL on another origin) | none; the request MUST NOT be sent | `INVALID_INPUT` |
| `residue_selfcheck` | none | the failed checks of the core's `SelfCheckActions`, judged by `SelfCheckJudge`, joined by newlines, so empty on success; `native_error` carries the same checks joined by `; ` (one line), or is null on success | none: a failure is a non-empty body |
| `reject_url_credentials` | none (adapter configures a base URL with userinfo) | none; the request MUST NOT be sent | `INVALID_INPUT` |
| `large_body` (`heavy`) | `size_bytes`, `block_seed`; body is a 1 MiB block with `block[i] = (i + seed) & 0xff` repeated, generated lazily | the oracle's raw SHA-256 of the plaintext; `peak_rss_bytes` reported when measurable and failed above 512 MiB | as `request` |
| `request_stream` | top-level `request` with `body_hex` supplied by an unknown-length producer | as `request`, including a plaintext exchange on empty input | as `request` |
| `close_response_early` | top-level `request` against the echo oracle | first response byte, `token_before_close` and `token_after_close` after a partial read | as `request` |
| `token_before_response` | top-level `request`; the oracle holds its reply 5 s, the adapter reads the session recovery token 500 ms after sending | echoed body; `token_before_response` (ASSERTED, cross-compared) is whether the token was readable while the response was pending | as `request` |
| `token_after_exchange` | top-level `request` against `server_scenario`; afterwards the adapter reads the public session-recovery-token accessor | as `request`; `token_after_exchange` (ASSERTED, also on error outcomes) is whether a token was still readable after the exchange ended (SPEC 6.3 requires `false`) | as `request` |

## Rules

- `decrypt_response_streaming` MUST feed the framed body split at the byte offsets
  in `chunking`, in order, and MUST emit a chunk's plaintext only after that frame
  authenticates. On error it MUST report `plaintext_emitted_before_error` and
  `bytes_emitted_before_error` truthfully.
- `token_roundtrip` reports the decoded token bytes, not a re-serialized string, so
  JSON formatting differences never affect equality. A malformed token MUST yield
  `INVALID_TOKEN`, including a field whose decoded length is not 32 bytes.
- `parse_config` MUST parse the first key config and ignore any following configs.
- A complete ciphertext frame shorter than the AEAD tag is an authentication
  failure, not truncated framing: the declared frame was completely received.
- Partial 1-, 2-, and 3-byte length prefixes at entity-body EOF are
  `FRAMING_TRUNCATED`. An encrypted request with no authenticated plaintext bytes
  also yields `FRAMING_TRUNCATED`. A 1xx or 2xx response to an encrypted request
  also requires at least one authenticated frame, which may seal empty plaintext.
- Frame replay and reordering MUST fail because each frame is bound to its
  sequence nonce.
- Server security operations are applicable only to runners named by the
  fixture's `runners` field. They execute in disposable adapter processes so
  allocation, recursion, and middleware fail-closed behavior are observable
  without endangering the harness.
- An adapter MUST NOT special-case a fixture id. It sees only `operation` and
  `inputs`.

## The gate over the ports

`python3 conformance/tools/check.py [section ...]` runs, by default, every
section and exits 1 on any failure: `layout` (the role files and the four
`native` files of every port exist), `bindings` (each native file declares
the canonical names of [ports.md](ports.md) section 1 in order), `budgets`
(each native file within its line budget), `actions` (every action tag
handled), `operations` (every operation of the table above named in
every adapter's dispatch), `api` (every member of the ports.md section 3
table spelled in the port's files), `generated` (`gen.py --check`), `docs`
(every path the documents name exists) and `rules` (the SPEC table of
[core.md](core.md) section 3 names lemmas, fixtures and tests that exist and
lists every `Spec_*` lemma). `conformance/.venv/bin/python -m pytest
conformance/tools/tests -q` is the generators' test suite
([generated.md](generated.md) section 1).

## Benchmarks

`conformance/tools/bench.py` drives each built adapter against the oracle
with timed workloads and reports wall time and the adapter's peak RSS; run it
on two checkouts (`--tree <path> --label <name>`) to compare them.

## The sigstore family

`test-vectors/sigstore/{upstream,tinfoil}.json` carry Sigstore bundle
verification cases in the shape of
`conformance/schema/sigstore-fixture.schema.json`: one `sigstore_verify`
operation per case with the exact bundle and trusted-root bytes (base64, so a
strict parser of `sigstore/SPEC.md` 3.1 sees the original), the artifact's
SHA-256 (`digest_hex`; every source artifact is under 200 bytes and no case
needs the bytes), the policy of SPEC 3.5 (`identity` or `keys`, thresholds,
`subject_selector`, optional `now`) and `expect` with a code of SPEC section 6.
Trusted roots used by more than one fixture are stored once under
`test-vectors/sigstore/roots/` and named by `trusted_root_ref`; the rest are
inline. The adapter resolves the reference and must not special-case ids.

Sources (`conformance/tools/sigstore_fixtures.py` records the commits):

- sigstore/sigstore-conformance at `b5f6e89e1fbdcbd214e0811f24a0068458eae7a9`,
  test/assets/bundle-verify: 70 cases, all materialized, none skipped. The
  suite's identity defaults (the OIDC beacon workflow, the GitHub issuer, `a.txt`)
  are applied as `test/client.py` does; `--key` cases become a key set with the
  bundle's hint and `sct_threshold` 0 (SPEC 5.7.1 would otherwise reject every
  key signer).
- sigstore/sigstore-go at `459eb7250577d2fecaedae9834f76acf31d673b6`,
  examples/trusted-root-public-good.json: the production trusted root
  (`roots/sigstore-production.json`, SHA-256 `6494e21e…`, byte-identical to
  the TUF target trusted_root.json of targets version 14). The staging root
  the rekor2 cases ship is `roots/sigstore-staging.json`; three more shared
  roots are named after the cases that carry them.
- `tinfoil-conformance` at `81d1b81b501ebd2fbd4fd6772677735302e13052`,
  vectors/sigstore: 60 cases, all materialized. The identity is the SPEC
  8.3.1 mapping (SAN regular expression from `repo` and `workflow_ref_prefix`,
  issuer, the repository extension), `verification_time_unix` is `now`,
  `subject_selector` is `first`. Its production root is the same document as
  `sigstore-production` re-indented and is deduplicated to it. The two
  `v3-authenticate-provenance` vectors wrap a bundle in a Tinfoil attestation
  document and are an application operation, not materialized.

Regenerate (and `--check` for drift) with the clones at hand:

```
conformance/.venv/bin/pip install jsonschema
conformance/.venv/bin/python conformance/tools/sigstore_fixtures.py \
  --sigstore-conformance /tmp/sigstore-clones/sigstore-conformance \
  --sigstore-go /tmp/sigstore-clones/sigstore-go \
  --tinfoil-conformance ~/tinfoil/tinfoil-conformance [--check]
```

Counts by tag (upstream / tinfoil): `v0.3` 42 / 59, `legacy-v0.1` 15 / 0,
`legacy-v0.2` 8 / 1, `legacy-v0.3` 3 / 0, `unknown-version` 1 / 0; `msg` 55 / 0,
`dsse` 14 / 59; signer `cert` 41 / 58, `key` 4 / 0, `chain` 24 / 1; `tlog_v1`
40 / 52, `tlog_v2` 29 / 6, `tsa` 33 / 5, `intoto-0.0.2` 6 / 0; `application`
0 / 8 (tinfoil rejects on predicate or statement-type rules the specification
leaves to the application, 5.10.6, so the fixture expects `ok`);
`root-unsupported-entry` 30 / 0 (the root lists the staging instance's legacy
RSA ctlog, which SPEC 4.5.1 skips as an unsupported entry; every SCT of those
cases names a P-256 log, so they run on their own rules).

Expected codes, upstream: `UNSUPPORTED_BUNDLE_VERSION` 26, `ok` 16,
`TLOG_ENTRY_INVALID` 9, `CHECKPOINT_INVALID` 5, `TIMESTAMP_INVALID` 5,
`INVALID_BUNDLE` 2, `CERTIFICATE_EXPIRED` 2, `INVALID_TRUSTED_ROOT` 2,
`IDENTITY_MISMATCH` 1, `NO_OBSERVER_TIME` 1, `null` 1.

Rejected by design (tag `rejected-by-design`, 26 upstream and 1 tinfoil) are
cases where a routing rule of the specification fires before the case's own
rule; the own rule and its code are kept in `note` so a port can be checked
against them should the specification change:

- 25 upstream cases and tinfoil `079` carry a `;version=0.1`, `0.2` or `0.3`
  media type and are `UNSUPPORTED_BUNDLE_VERSION` by 3.2.2 (the suite's
  `bundle-unknown-version_fail` is the same code on its own merits).
- `trust-root-tlog-validity-end-inclusive` is `INVALID_TRUSTED_ROOT` because
  its root carries JSON `null` members (3.1.5).

Pinned from the bytes rather than from the suite's prose: every `*-mismatch`
and `*-invalid-sig` case whose log entry records the original signature is
`TLOG_ENTRY_INVALID` (5.3.6 runs before 5.9.2); tinfoil `064` and `099` are
`TIME_IN_FUTURE` because their `verification_time_unix` precedes the observer
time (5.5.3 runs before 5.6); tinfoil `060b` and `070` pass, since the SAN
matches and the 8.3.1 identity does not pin the `GitHubWorkflowRef`
extension; tinfoil `078` is `INVALID_STATEMENT` (`_type` is `.../V1`).
One case has `error_code: null`: `managed-key-wrong-key_fail`, whose policy
key is an off-curve P-256 point; the code depends on whether the key set is
validated with the policy (`UNSUPPORTED_ALGORITHM`) or at 5.9.1
(`TLOG_ENTRY_INVALID` first), to be pinned by the reference.

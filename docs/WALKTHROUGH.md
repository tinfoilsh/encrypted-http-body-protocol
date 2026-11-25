# Reading EHBP top to bottom

The order a reviewer reads this repository: the protocol, the verified core,
its proofs, the pump and the native surface, the ports file by file, what is
generated, and how conformance is checked. Every claim below names the file
and, where it matters, the line. The same material as a static site, generated
from the tree: `python3 docs/site/build.py --serve` (`docs/site/README.md`).

**Fifteen minutes:** read section 1, the two `Contract` predicates and the
ten properties in section 3, the loop in section 4, and the first table of
section 5. **Two hours:** read `dafny/ehbp_events.dfy` top to bottom with
section 2's table beside it, then `spec_rules.dfy` against the rule table in
[core.md](core.md), then one port's `http` native file next to another's.
**Reviewing a change:** section 8.

## 1. What EHBP is

EHBP encrypts an HTTP message body and leaves everything else of the message
alone, so proxies route on method, URL and headers without reading the body.
A client sends one HPKE encapsulation per request (`Ehbp-Encapsulated-Key`),
the server answers under keys derived from that exchange and a fresh
`Ehbp-Response-Nonce`; both bodies are length-prefixed AES-256-GCM frames.
Bodyless requests are plain. The specification is [`SPEC.md`](../SPEC.md)
(sections 3 keys, 4 messages, 5 processing, 6 recovery tokens, 7 security);
[`errors.md`](errors.md) is the error code list every port exposes.

## 2. The core

Everything the protocol decides is six Dafny files under `dafny/` over the
protocol-independent kit under `dafny/kit/` ([core.md](core.md) has the file table):

| File | Role |
| --- | --- |
| [`kit/`](../dafny/kit/README.md) | the kit, one module per concern: `Kit.Bytes` (big-endian integers, ASCII), `Kit.Hex`, `Kit.Utf8` (lenient, U+FFFD), `Kit.Json` (bounded parser, `Escape`), `Kit.Hkdf` (HKDF as a job over HMAC results); a second core includes them |
| [`ehbp.dfy`](../dafny/ehbp.dfy) | module `EHBP`: codes, constants, nonce, key configuration, token, framing, response classification, origin and request guards |
| [`ehbp_events.dfy`](../dafny/ehbp_events.dfy) | module `EHBPEvents`: the client as a pure state machine (`Step`), HPKE over the kit's HKDF, the two JSON documents, the frame decoder, the session rules, the self-check vectors, then the ghost proofs |
| [`ehbp_server.dfy`](../dafny/ehbp_server.dfy) | module `EHBPServer`: the server machine (`ServerStep`) over the same primitives, and its proofs; Go only |
| [`spec_rules.dfy`](../dafny/spec_rules.dfy) | one lemma per normative SPEC rule, `Spec_<section>_<slug>`; ghost, never translated |
| [`ehbp_tests.dfy`](../dafny/ehbp_tests.dfy) | the 20 `{:test}` drivers; never translated |
| [`fixtures.dfy`](../dafny/fixtures.dfy) | the non-crypto conformance fixtures as one program over the core |
| [`std/`](../dafny/std/README.md) | the Dafny standard library modules the core includes (`Option`, `Result`, the fixed-width integers, `Seq.Repeat`, `Math.Min`), vendored and pruned to what the core reaches (`std/KEEP`) |

The event model, verbatim from
[`ehbp_events.dfy#L39`](../dafny/ehbp_events.dfy#L39) (`Stream` and `BodyEnd` at `#L24`, `Event` at
[`#L47`](../dafny/ehbp_events.dfy#L48), `Action` at
[`#L70`](../dafny/ehbp_events.dfy#L71); the constructor order is the wire tag
of the C ABI):

```
datatype Stream  = RequestBody | ResponseBody
datatype BodyEnd = More | Last | Aborted(code: Code)

datatype Event =
  | Start(verb, url, scheme, host, port, hasPort, hasUserinfo, headers, hasBody)
  | DiscoverStart
  | SessionBegun(generation)
  | RandomResult(data) | X25519Result(point) | HmacResult(mac)
  | AeadSealResult(ciphertext) | AeadOpenResult(ok, plaintext)
  | ResponseHead(status, headers, redirected)
  | Chunk(stream, data, eof) | StreamFailed(stream)
  | CallerRead | CallerClose

datatype Action =
  | BeginSession | PublishToken(generation, exportedSecret, requestEnc) | ClearToken(generation)
  | RandomBytes(length) | X25519(scalar, point) | HmacSha256(key, data)
  | AeadSeal(key, nonce, plaintext) | AeadOpen(key, nonce, ciphertext)
  | Send(verb, url, headers, hasBody) | Write(data, end) | Read(stream) | Close(stream)
  | EmitPlaintext(data)
  | Passthrough(status, headers, prefix) | Done(status, headers) | Finished
  | Discovered(publicKey) | Fail(code, message)
```

A port feeds one `Event`, `Step` ([`#L727`](../dafny/ehbp_events.dfy#L825))
returns the next `State` and the `Action`s to perform, and every native
result comes back as the event of the same name. `Initial`
([`#L589`](../dafny/ehbp_events.dfy#L663)) is a client; `ResponseOnly`
([`#L597`](../dafny/ehbp_events.dfy#L671)) only decrypts from a recovery
token. The server is `ServerStep`
([`ehbp_server.dfy#L434`](../dafny/ehbp_server.dfy#L434)) over `SEvent` and
`SAction`, with the crypto events and actions mapped one to one. Every
field is a tag, integer, boolean, byte sequence, string or header list, which
is what lets Swift drive the same `Step` over a C ABI.

Where each SPEC section lives:

| SPEC | Dafny |
| --- | --- |
| 3.1 Discovery | `EHBP.ClassifyDiscovery` ([`ehbp.dfy#L456`](../dafny/ehbp.dfy#L456)); the `DiscAwaitHead` / `DiscReading` phases of `Step` |
| 3.2 Key config | `EHBP.ParseConfig` ([`#L266`](../dafny/ehbp.dfy#L266)), `MarshalConfig` ([`#L311`](../dafny/ehbp.dfy#L312)), `CheckPublicKey` ([`#L26`](../dafny/ehbp.dfy#L26)) |
| 4.1 Request headers | `Kit.Hex.IsHex` / `DecodeHex` (`kit/Hex.dfy` [`#L25`](../dafny/kit/Hex.dfy#L25)); `Step` emits `Send` with `Ehbp-Encapsulated-Key` when the export job completes |
| 4.2 Response headers | `EHBP.Classify` ([`#L419`](../dafny/ehbp.dfy#L419)) |
| 4.3 Framing | `EHBP.Frame` ([`#L361`](../dafny/ehbp.dfy#L361)); the decoder `EHBPEvents.Push` ([`ehbp_events.dfy#L581`](../dafny/ehbp_events.dfy#L581)) |
| 4.4.1 Key derivation | `HpkeStep` ([`#L359`](../dafny/ehbp_events.dfy#L368)), HKDF as `Kit.Hkdf.JobStep` (`kit/Hkdf.dfy` [`#L40`](../dafny/kit/Hkdf.dfy#L40)), `EHBP.ComputeNonce` ([`ehbp.dfy#L235`](../dafny/ehbp.dfy#L235)) |
| 5.1 Client | `EHBP.MakeOrigin` ([`#L471`](../dafny/ehbp.dfy#L466)), `ValidateRequest` ([`#L494`](../dafny/ehbp.dfy#L491)), `Step` |
| 5.2 Server | `EHBPServer.ServerStep` ([`#L419`](../dafny/ehbp_server.dfy#L434)) |
| 5.3 Mode detection | `EHBP.Classify` |
| 5.4 Errors and recovery | `EHBP.Code` ([`#L33`](../dafny/ehbp.dfy#L33)), `EHBPEvents.ParseProblem` ([`#L421`](../dafny/ehbp_events.dfy#L494)), `EHBPServer.Answer` ([`#L297`](../dafny/ehbp_server.dfy#L297)) |
| 5.5 Error classes | `EHBP.Codes` ([`#L75`](../dafny/ehbp.dfy#L75)), rendered into every port's `errors` file |
| 6 Recovery tokens | `EHBP.Token` ([`#L338`](../dafny/ehbp.dfy#L338)), `ParseToken` ([`#L431`](../dafny/ehbp_events.dfy#L504)), `FormatToken` ([`#L440`](../dafny/ehbp_events.dfy#L513)), `SessionApply` ([`#L460`](../dafny/ehbp_events.dfy#L533)), `DecryptStart` / `DeriveStart` / `KeysOf` ([`#L607`](../dafny/ehbp_events.dfy#L694)) |
| 7.4 Bodyless requests | the `hasBody` branches of `Step` and the `PassRequest` action of `ServerStep` |

The JSON the protocol needs (key configurations, 422 problem documents,
tokens) is parsed in the core too (`Kit.Json.ParseJson`,
`kit/Json.dfy` [`#L325`](../dafny/kit/Json.dfy#L325)); no port carries a JSON dependency
([core.md](core.md) section 4).

## 3. The proofs

Every `Step` ensures `Contract`
([`ehbp_events.dfy#L628`](../dafny/ehbp_events.dfy#L724)):

```
predicate Contract(s: State, e: Event, r: (State, seq<Action>))
{
  && (Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1)))
  && (!Ends(r.1) ==> NoClear(r.1))
  && EmitsOpened(s, e, r.1)
  && ChunksFromOpens(s, e, r.0)
}
```

and every `ServerStep` ensures its own
([`ehbp_server.dfy#L269`](../dafny/ehbp_server.dfy#L434)):

```
predicate Contract(s: SState, e: SEvent, r: (SState, seq<SAction>))
{
  && (forall i :: 0 <= i < |r.1| && r.1[i].EmitPlaintext? ==> e.AeadOpenResult? && e.ok && r.1[i].data == e.plaintext)
  && PayloadOnlyFromPlaintext(s, e, r.0)
  && (Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload)
  && TerminalLast(r.1)
  && Inv(r.0)
}
```

The ten properties, in plain words ([core.md](core.md) section 3 has each
with its lemma names and line links):

1. Plaintext is released only by the step that consumed a successful AEAD
   open of a response frame, and only that open's plaintext (or a chunk an
   earlier successful open of the same body yielded); no other event, in no
   other phase, emits bytes.
2. The recovery token is cleared exactly once, only when the exchange ends,
   whatever the outcome; a non-terminal step never clears it.
3. Nonces never repeat under a key: two seals (or two opens) in one run use
   different nonces (`RequestNoncesDistinct`
   [`#L1615`](../dafny/ehbp_events.dfy#L1748), `ResponseNoncesDistinct`
   [`#L1632`](../dafny/ehbp_events.dfy#L1765); server
   [`#L754`](../dafny/ehbp_server.dfy#L817)).
4. The two directions use different key derivations.
5. Wrong-length or all-zero results are refused: a crypto result of the
   wrong length, or an all-zero X25519 output, ends the exchange without
   further crypto or plaintext (`MalformedResultRefused`).
6. The request context is created once per exchange by the HPKE setup; the
   published token is this exchange's `(exporterSecret, requestEnc)`;
   `PublishToken` precedes `Send` (`StepKeyFacts`).
7. Framing is lossless and bounded: any chunking decodes to the frames in
   order, an oversized prefix is refused before allocation, EOF inside a frame
   is `FRAMING_TRUNCATED` (`FramingRoundTrip`
   [`#L1362`](../dafny/ehbp_events.dfy#L1446)).
8. The server dispatches the handler only after a plaintext byte
   authenticated (`Inv`, [`ehbp_server.dfy#L134`](../dafny/ehbp_server.dfy#L139)).
9. Error responses do not disclose the cause: a 422 body and headers do not
   depend on which step failed (`Spec_5_4_4_StableProblemTitle`; this was a
   finding against the Go reference, fixed on this branch).
10. Fail closed on the wire: any 3xx, a missing or invalid nonce, a repeated
    header, a bodyless success, a reserved header, a cross-origin target.

The rule table in [core.md](core.md) section 3 maps the 79 normative rules
of `SPEC.md`: 67 to a lemma of `spec_rules.dfy`, 10 to a conformance
fixture (behaviour of the native HTTP stack), 1 to a Dafny test, 1 to
deployment (SPEC 7.3, key handling), with the 5.4.4 finding recorded under
it. `conformance/tools/tests/test_spec_rules.py` fails when a row names
something that does not exist or a `Spec_*` lemma is not in the table.

Not proven, and therefore trusted: the Dafny backends and runtimes, the
runtime patches of `dafny/patch-runtime.py`, the native crypto, the HTTP
stacks and the hand-written native files ([core.md](core.md) section 1 states the
boundary; section 6 below says how the trusted parts are cross-checked).

## 4. The pump and the native surface

Every port runs the same loop by hand ([ports.md](ports.md) section 2):

```
run(first):
    events = [first]
    loop:
        if events is empty: return
        actions = Step(state, events.pop())          # the core decides
        for action in actions:
            if action is terminal: record the outcome; return
            if action is Send with a body:
                lane = run on the remaining actions  # the upload, concurrently
            match Perform(crypto, http, session, action):   # the core dispatches
                Got(event) -> events.push(event)
                Quiet      -> nothing
                Stop       -> return
            if action is Send with a body: break
```

What a port must supply is three objects, one Dafny trait each
([`ehbp_events.dfy#L125`](../dafny/ehbp_events.dfy#L125)):

- `Crypto`: five primitives, bytes in and bytes out: `X25519`, `HmacSha256`,
  `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`, `RandomBytes`;
- `Http`: one HTTP transaction, `Send`, `Write`, `Read`, `Close`, and
  `EmitPlaintext` for its caller; the only block that holds native state;
- `Session`: a mutex around one `SessionStore` value, `BeginSession`,
  `PublishToken`, `ClearToken`, every decision being `SessionApply`.

`KindOf` ([`#L180`](../dafny/ehbp_events.dfy#L184)) matches every `Action`
constructor to the object that performs it; `Perform`
([`#L267`](../dafny/ehbp_events.dfy#L271)) composes `PerformCrypto`,
`PerformHttp` and `PerformSession`, each calling the trait method of the
same name and wrapping the result in the event of the same name. Go, Python
and Kotlin implement the three traits and call the generated `Perform`, so a
new action constructor fails to compile in a port rather than being ignored
(`pump.go#L45`, `pump.py#L43`, `Pump.kt#L41`). JavaScript, Rust and Swift
await inside their HTTP bindings, which a Dafny trait method cannot, so they
hand-write the four `Http` cases in `perform`; Rust hands the rest to
`PerformCrypto` and `PerformSession` (`pump.rs#L42`), JavaScript to
`PerformSession` (`pump.ts#L24`; WebCrypto is asynchronous too), and Swift,
which reaches the core over a C ABI that carries `Step` only, writes every
case; `check.py actions` holds all six to the action tag list.

## 5. The ports, file by file

Each port is the same role files; Go adds the server. To compare two ports,
open the same `native` file in both: the four files (`crypto`, `http`,
`session`, `pump`) hold the same declarations in the same order
([ports.md](ports.md) section 1; `check.py layout` and `bindings` enforce
it). Line counts are at the time of writing; "gen" marks a file (or the
named region of it) rendered by `conformance/tools/gen.py`.

| Role | Go | Python | JavaScript | Rust | Kotlin (`kotlin/src/main/kotlin/sh/tinfoil/ehbp/`) | Swift (`swift/Sources/EHBP/`) |
| --- | --- | --- | --- | --- | --- | --- |
| native: crypto | `internal/native/crypto.go` 105 | `python/src/ehbp/native/crypto.py` 75 | `js/src/native/crypto.ts` 49 | `rust/src/native/crypto.rs` 73 | `native/Crypto.kt` 61 | `Native/Crypto.swift` 41 |
| native: http | `internal/native/http.go` 152 | `python/src/ehbp/native/http.py` 107 | `js/src/native/http.ts` 132 | `rust/src/native/http.rs` 145 | `native/Http.kt` 143 | `Native/Http.swift` 150 |
| native: session | `internal/native/session.go` 52 | `python/src/ehbp/native/session.py` 48 | `js/src/native/session.ts` 37 | `rust/src/native/session.rs` 72 | `native/Session.kt` 36 | `Native/Session.swift` 29 |
| native: pump | `internal/native/pump.go` 204 | `python/src/ehbp/native/pump.py` 135 (+ `__init__.py` 9) | `js/src/native/pump.ts` 175 | `rust/src/native/pump.rs` 253 (+ `mod.rs` 11) | `native/Pump.kt` 140 | `Native/Pump.swift` 163 |
| client (the shim) | `client/client.go` 231 | `python/src/ehbp/client.py` 192 | `js/src/client.ts` 156 (+ `spool.ts` 148, `request-options.ts` 40) | `rust/src/client.rs` 748 (tests inline) | `client/Client.kt` 147 | `Client.swift` 152 |
| core (test accessor) | `client/core.go` 181, `core` region gen | `python/src/ehbp/core.py` 142, region gen | `js/src/core.ts` 84, region gen | `rust/src/core.rs` 300, region gen | `Core.kt` 111, region gen | `Core.swift` 523: `ffi` and `core` regions gen, `CoreState` and `CoreHelpers` by hand |
| errors | `protocol/errors.go` 64 gen | `python/src/ehbp/errors.py` 102 gen | `js/src/errors.ts` 83 gen | `rust/src/error.rs` 110 gen | `protocol/Errors.kt` 38 gen | `Errors.swift` 49 (by hand: Swift has no Dafny bundle) |
| protocol | `protocol/protocol.go` 11 gen | `python/src/ehbp/protocol.py` 24 gen | `js/src/protocol.ts` 16 gen | `rust/src/protocol.rs` 22 gen | `protocol/Protocol.kt` 9 gen | `Protocol.swift` 64 (by hand) |
| bundle (the Dafny output as the port sees it) | imports `generated/go/*` | `python/src/ehbp/_gen/__init__.py` 21 (path shim over `generated/python`) | `js/src/bundle.ts` 126, the typed view of `generated/js/ehbp.js` | `generated/rust` as crate `ehbp-core` (`rust/src/lib.rs` 23) | `generated/java` as a `srcDir` | the `ffi` region of `Core.swift` over `rust/ffi/src/lib.rs` 1212 (region gen) |
| server | `identity/identity.go` 182, `identity/middleware.go` 62, `identity/crypt.go` 65, `internal/native/server.go` 151 | – | – | – | – | – |
| other | – | – | `js/src/index.ts` 37 | – | `identity/Identity.kt` 14: the public token type, package-bound | – |

What legitimately differs per language, and where it is:

| | Go | Python | JavaScript | Rust | Kotlin | Swift |
| --- | --- | --- | --- | --- | --- | --- |
| the HTTP transaction | `native/http.go` | `native/http.py` | `native/http.ts` | `native/http.rs` | `native/Http.kt` | `Native/Http.swift` |
| HTTP stack | net/http | `httpx` | `fetch` (WHATWG streams; Node and browsers) | `reqwest` on tokio | OkHttp | `URLSession` with a delegate |
| upload lane | a goroutine (`pump.go#L43`) feeding an `io.Pipe` (`http.go#L43`) | a thread | an unawaited promise feeding a `ReadableStream` | a tokio task (`pump.rs#L90`) feeding an `mpsc` channel (`http.rs#L62`) | a thread (`Pump.kt#L39`) feeding an okio `Pipe` (`Http.kt#L41`) | a `Task` (`Pump.swift#L64`), writes on a serial `DispatchQueue` (`Http.swift#L34`) |
| body to the caller | `io.Reader` | generator | `ReadableStream` | `Stream` of `Bytes` | `okio.Source` | `AsyncSequence` / `Data` |
| session mutex | `sync.Mutex` (`session.go#L15`) | `threading.Lock` (`session.py#L17`) | none: single-threaded (`session.ts#L6`) | `std::sync::Mutex` (`session.rs#L16`) | `@Synchronized` (`Session.kt#L12`) | `NSLock` (`Session.swift#L6`) |
| redirects refused | `CheckRedirect` returns `ErrUseLastResponse` (`client.go#L208`) | `follow_redirects=False` (`client.py#L61`) | `redirect: 'manual'`; an `opaqueredirect` is reported as redirected (`http.ts#L60`) | `redirect::Policy::none()` (`client.rs#L70`) | `followRedirects(false)` (`Client.kt#L118`) | `willPerformHTTPRedirection` answers nil (`Http.swift#L147`) |
| read chunk handed to the core | 128 KiB | 64 KiB | 64 KiB | the transport's | 64 KiB | the transport's |

The core sees none of this: a redirect reaches it as `ResponseHead(..,
redirected)` and is refused by `Classify`; chunk sizes only change how many
`Chunk` events a body takes.

## 6. Generated code

`generated/` holds every Dafny translation and nothing else, committed so Go
consumers and JitPack build from a tag ([generated.md](generated.md)
section 2):

| Directory | From | By |
| --- | --- | --- |
| `generated/go/{EHBP,Kit_Bytes,Kit_Hex,Std_Wrappers,Std_BoundedInts,dafny,System_}` | `dafny/ehbp.dfy` and the Go runtime | `dafny/generate.sh` |
| `generated/go/{EHBPEvents,EHBPServer,Kit_Utf8,Kit_Json,Kit_Hkdf,Std_Math,Std_Relations,Std_Collections_Seq}` | `dafny/ehbp_server.dfy` | `dafny/generate-events.sh` |
| `generated/js`, `generated/python`, `generated/rust`, `generated/java` | `dafny/ehbp_events.dfy` (client only, no tests) | `dafny/generate-events.sh` |

Both scripts end in `dafny/patch-runtime.py`, which applies the three
runtime patches (JS `Seq` without argument spreading, Python byte sequences
kept as `bytes`, Go byte sequences unboxed) and rewrites the printer of
every secret-bearing constructor (`SECRET_TYPES`) to `<redacted>`; each
patch anchors on verbatim runtime text and fails if a Dafny upgrade moves
it. Everything else that is generated (`errors`, `protocol`, the `core` and
`ffi` regions) is rendered by `conformance/tools/gen.py` from the Dafny
declarations ([generated.md](generated.md) section 1). CI's
`check-generated` job (`.github/workflows/test.yml`) verifies the core, runs
both generate scripts and `gen.py`, and fails on any diff, so the committed
output is the sources' output. Reviewers do not read `generated/`.

## 7. Conformance

[conformance.md](conformance.md). The oracle is a Go server
(`conformance/server/main.go`) that writes exact bytes per scenario; the
fixtures in `test-vectors/conformance/*.json` come in six families
(`config`, `crypto`, `e2e`, `shape`, `client-api`, `server-security`). Every
family but `crypto` is one Dafny program, `dafny/fixtures.dfy`; `crypto` is
sealed natively by `conformance/tools/gen_fixtures.py`.
`conformance/tools/fixture_check.py` runs the fixture program on the Go and
the Python backend and fails if they differ from each other or from the
committed files, which is the cross-check on the trusted backends. The
harness (`conformance/harness/run.py`) builds the adapters it is asked for,
starts the oracle and runs every fixture through every adapter
(`conformance/adapters/<lang>`: the same hand-written program per language,
one dispatch over the operation name), failing on any divergence from the
expectation or between runners; `js-chromium` and `js-firefox` run the
JavaScript port in a Playwright page. `conformance/tools/check.py` is the
gate over the committed code (layout, bindings, budgets, actions,
operations, api, generated, docs, rules) and `conformance/tools/bench.py`
times the built adapters.

## 8. How to review a change

- A protocol change: `SPEC.md`, then the Dafny function the SPEC table in
  section 2 names, its lemma in `dafny/spec_rules.dfy` and the row of the rule
  table in [core.md](core.md) section 3 (`test_spec_rules.py` fails on a rule
  without a row), then `dafny/fixtures.dfy` if a fixture pins it. The ports
  do not change unless an `Action` or `Event` constructor does; then the
  ports' native files and the C ABI coders regenerate or fail to compile.
- A port change: the role file of section 5, read against the same file in
  another port; `check.py` for the shape, the port's unit suite, the harness
  for its adapter.
- A generator change: `conformance/tools/gen/<target>.py`, the profile and
  template it uses, then the rendered regions in every port (the diff is the
  review); `pytest conformance/tools/tests` renders everything into a
  temporary tree and compares.

The gates, as CI runs them:

```
cd dafny && dafny verify --verification-time-limit 120 kit/*.dfy ehbp.dfy ehbp_events.dfy ehbp_server.dfy ehbp_tests.dfy fixtures.dfy spec_rules.dfy && dafny test ehbp_tests.dfy
./dafny/generate.sh --no-verify && ./dafny/generate-events.sh --no-verify   # then: git status is clean
python3 conformance/tools/gen.py --check
python3 conformance/tools/check.py
python3 conformance/tools/fixture_check.py
conformance/.venv/bin/python -m pytest conformance/tools/tests -q
go test -race ./... ; (cd js && npm test) ; pytest python/tests ; (cd rust && cargo test) ; (cd rust/ffi && cargo test) ; (cd kotlin && ./gradlew test) ; ./swift/build-core.sh && swift test
python3 conformance/harness/run.py --adapter go --adapter python --adapter js --adapter rust --adapter swift --adapter kotlin --adapter js-chromium
```

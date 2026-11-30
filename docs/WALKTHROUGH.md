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
[core.md](core.md), then one port's `residue` file next to another's.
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

Everything the protocol decides is six Dafny files under `dafny/`
([core.md](core.md) has the file table):

| File | Role |
| --- | --- |
| [`ehbp.dfy`](../dafny/ehbp.dfy) | module `EHBP`: codes, constants, hex, nonce, key configuration, token, framing, response classification, origin and request guards |
| [`ehbp_events.dfy`](../dafny/ehbp_events.dfy) | module `EHBPEvents`: the client as a pure state machine (`Step`), HPKE, HKDF, JSON, the frame decoder, the session rules, the self-check vectors, then the ghost proofs |
| [`ehbp_server.dfy`](../dafny/ehbp_server.dfy) | module `EHBPServer`: the server machine (`ServerStep`) over the same primitives, and its proofs; Go only |
| [`spec_rules.dfy`](../dafny/spec_rules.dfy) | one lemma per normative SPEC rule, `Spec_<section>_<slug>`; ghost, never translated |
| [`ehbp_tests.dfy`](../dafny/ehbp_tests.dfy) | the 19 `{:test}` drivers; never translated |
| [`fixtures.dfy`](../dafny/fixtures.dfy) | the non-crypto conformance fixtures as one program over the core |

The event model, verbatim from
[`ehbp_events.dfy#L24`](../dafny/ehbp_events.dfy#L24) (`Stream` and `BodyEnd` at `#L24`, `Event` at
[`#L29`](../dafny/ehbp_events.dfy#L29), `Action` at
[`#L51`](../dafny/ehbp_events.dfy#L51); the constructor order is the wire tag
of the C ABI):

```
datatype Stream  = RequestBody | ResponseBody
datatype BodyEnd = More | Done | Aborted(code: Code)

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

A residue feeds one `Event`, `Step` ([`#L944`](../dafny/ehbp_events.dfy#L944))
returns the next `State` and the `Action`s to perform, and every native
result comes back as the event of the same name. `Initial`
([`#L813`](../dafny/ehbp_events.dfy#L813)) is a client; `ResponseOnly`
([`#L821`](../dafny/ehbp_events.dfy#L821)) only decrypts from a recovery
token. The server is `ServerStep`
([`ehbp_server.dfy#L317`](../dafny/ehbp_server.dfy#L317)) over `SEvent` and
`SAction`, with the crypto events and actions mapped one to one. Every
field is a tag, integer, boolean, byte sequence, string or header list, which
is what lets Swift drive the same `Step` over a C ABI.

Where each SPEC section lives:

| SPEC | Dafny |
| --- | --- |
| 3.1 Discovery | `EHBP.ClassifyDiscovery` ([`ehbp.dfy#L435`](../dafny/ehbp.dfy#L435)); the `DiscAwaitHead` / `DiscReading` phases of `Step` |
| 3.2 Key config | `EHBP.ParseConfig` ([`#L267`](../dafny/ehbp.dfy#L267)), `MarshalConfig` ([`#L307`](../dafny/ehbp.dfy#L307)), `CheckPublicKey` ([`#L18`](../dafny/ehbp.dfy#L18)) |
| 4.1 Request headers | `IsHex` / `DecodeHex` ([`#L209`](../dafny/ehbp.dfy#L209)); `Step` emits `Send` with `Ehbp-Encapsulated-Key` when the export job completes |
| 4.2 Response headers | `EHBP.Classify` ([`#L399`](../dafny/ehbp.dfy#L399)) |
| 4.3 Framing | `EHBP.Frame` ([`#L351`](../dafny/ehbp.dfy#L351)); the decoder `EHBPEvents.Push` ([`ehbp_events.dfy#L749`](../dafny/ehbp_events.dfy#L749)) |
| 4.4.1 Key derivation | `HpkeStep` ([`#L247`](../dafny/ehbp_events.dfy#L247)), HKDF as `JobStep` ([`#L182`](../dafny/ehbp_events.dfy#L182)), `EHBP.ComputeNonce` ([`ehbp.dfy#L231`](../dafny/ehbp.dfy#L231)) |
| 5.1 Client | `EHBP.MakeOrigin` ([`#L448`](../dafny/ehbp.dfy#L448)), `ValidateRequest` ([`#L467`](../dafny/ehbp.dfy#L467)), `Step` |
| 5.2 Server | `EHBPServer.ServerStep` ([`#L317`](../dafny/ehbp_server.dfy#L317)) |
| 5.3 Mode detection | `EHBP.Classify` |
| 5.4 Errors and recovery | `EHBP.Code` ([`#L23`](../dafny/ehbp.dfy#L23)), `EHBPEvents.ParseProblem` ([`#L667`](../dafny/ehbp_events.dfy#L667)), `EHBPServer.Answer` ([`#L206`](../dafny/ehbp_server.dfy#L206)) |
| 5.5 Error classes | `EHBP.Codes` ([`#L66`](../dafny/ehbp.dfy#L66)), rendered into every port's `errors` file |
| 6 Recovery tokens | `EHBP.Token` ([`#L332`](../dafny/ehbp.dfy#L332)), `ParseToken` ([`#L676`](../dafny/ehbp_events.dfy#L676)), `FormatToken` ([`#L694`](../dafny/ehbp_events.dfy#L694)), `SessionApply` ([`#L709`](../dafny/ehbp_events.dfy#L709)), `DecryptStart` / `DeriveStart` / `KeysOf` ([`#L832`](../dafny/ehbp_events.dfy#L832)) |
| 7.4 Bodyless requests | the `hasBody` branches of `Step` and the `PassRequest` action of `ServerStep` |

The JSON the protocol needs (key configurations, 422 problem documents,
tokens) is parsed in the core too (`ParseJson`,
[`#L588`](../dafny/ehbp_events.dfy#L588)); no port carries a JSON dependency
([core.md](core.md) section 4).

## 3. The proofs

Every `Step` ensures `Contract`
([`ehbp_events.dfy#L851`](../dafny/ehbp_events.dfy#L851)):

```
predicate Contract(s: State, e: Event, r: (State, seq<Action>))
{
  && (Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1)))
  && (!Ends(r.1) ==> NoClear(r.1))
  && (!NoEmit(r.1) ==> e.AeadOpenResult? && e.ok && s.phase.Exchanging? && s.phase.response.Opening?)
}
```

and every `ServerStep` ensures its own
([`ehbp_server.dfy#L189`](../dafny/ehbp_server.dfy#L189)):

```
predicate Contract(s: SState, e: SEvent, r: (SState, seq<SAction>))
{
  && (!NoEmit(r.1) ==> e.AeadOpenResult? && e.ok)
  && (Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload)
  && TerminalLast(r.1)
  && Inv(r.0)
}
```

The ten properties, in plain words ([core.md](core.md) section 3 has each
with its lemma names and line links):

1. Plaintext is released only by the step that consumed a successful AEAD
   open of a response frame; no other event, in no other phase, emits bytes.
2. The recovery token is cleared exactly once, only when the exchange ends,
   whatever the outcome; a non-terminal step never clears it.
3. Nonces never repeat under a key: two seals (or two opens) in one run use
   different nonces (`RequestNoncesDistinct`
   [`#L1934`](../dafny/ehbp_events.dfy#L1934), `ResponseNoncesDistinct`
   [`#L1950`](../dafny/ehbp_events.dfy#L1950); server
   [`#L622`](../dafny/ehbp_server.dfy#L622)).
4. The two directions use different key derivations.
5. A lying residue cannot poison the key schedule: a crypto result of the
   wrong length ends the exchange without further crypto or plaintext
   (`MalformedResultRefused`).
6. The request context is created once per exchange by the HPKE setup; the
   published token is this exchange's `(exporterSecret, requestEnc)`;
   `PublishToken` precedes `Send` (`StepKeyFacts`).
7. Framing is lossless and bounded: any chunking decodes to the frames in
   order, an oversized prefix is refused before allocation, EOF inside a frame
   is `FRAMING_TRUNCATED` (`FramingRoundTrip`
   [`#L1716`](../dafny/ehbp_events.dfy#L1716)).
8. The server dispatches the handler only after a plaintext byte
   authenticated (`Inv`, [`ehbp_server.dfy#L111`](../dafny/ehbp_server.dfy#L111)).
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
stacks and the hand-written residues ([core.md](core.md) section 1 states the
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
            match Perform(self, action):             # the core dispatches
                Got(event) -> events.push(event)
                Quiet      -> nothing
                Stop       -> return
            if action is Send with a body: break
```

`Performer` ([`ehbp_events.dfy#L94`](../dafny/ehbp_events.dfy#L94)) is a
trait with one method per non-terminal action; `Perform`
([`#L113`](../dafny/ehbp_events.dfy#L113)) matches every `Action`
constructor, calls the method of the same name and wraps the result in the
event of the same name. What a port must supply is therefore exactly:

- five crypto primitives, bytes in and bytes out: `RandomBytes`, `X25519`,
  `HmacSha256`, `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`;
- one HTTP transaction: `send`, `write`, `read`, `close`, the only block that
  holds native state;
- a mutex around one `SessionStore` value, every decision being
  `SessionApply`.

Go, Python and Kotlin implement `Performer` and call the generated `Perform`,
so a new action constructor fails to compile in a port rather than being
ignored (`residue.go#L322`, `_residue.py#L245`, `Residue.kt#L266`).
JavaScript, Rust and Swift await inside their HTTP bindings, which a Dafny
trait method cannot, and Swift reaches the core over a C ABI that carries
`Step` only, so those three keep a hand-written `perform` with the same
cases; `check.py actions` holds all six to the action tag list.

## 5. The ports, file by file

Each port is the same five role files; Go adds the server. To compare two
ports, open `residue` in both: the sections (`crypto`, `http`, `session`,
`pump`, `conversions`, `mapping`) are in the same order with the same
bindings in the same order ([ports.md](ports.md) section 1; `check.py
layout` and `bindings` enforce it). Line counts are at the time of writing;
"gen" marks a file (or the named region of it) rendered by
`conformance/tools/gen.py`.

| Role | Go | Python | JavaScript | Rust | Kotlin (`kotlin/src/main/kotlin/sh/tinfoil/ehbp/`) | Swift (`swift/Sources/EHBP/`) |
| --- | --- | --- | --- | --- | --- | --- |
| residue | `internal/eventresidue/residue.go` 482 | `python/src/ehbp/_residue.py` 341 | `js/src/residue.ts` 382 | `rust/src/residue.rs` 480 | `residue/Residue.kt` 368 | `Residue.swift` 375 |
| client (the shim) | `client/client.go` 230 | `python/src/ehbp/client.py` 190 | `js/src/client.ts` 154 (+ `spool.ts` 148, `request-options.ts` 40) | `rust/src/client.rs` 741 (tests inline) | `client/Client.kt` 145 | `Client.swift` 152 |
| core (test accessor) | `client/core.go` 171, `core` region gen | `python/src/ehbp/core.py` 140, region gen | `js/src/core.ts` 83, region gen | `rust/src/core.rs` 296, region gen | `Core.kt` 110, region gen | `Core.swift` 519: `ffi` and `core` regions gen, `CoreState` and `CoreHelpers` by hand |
| errors | `protocol/errors.go` 64 gen | `python/src/ehbp/errors.py` 102 gen | `js/src/errors.ts` 83 gen | `rust/src/error.rs` 110 gen | `protocol/Errors.kt` 38 gen | `Errors.swift` 49 (by hand: Swift has no Dafny bundle) |
| protocol | `protocol/protocol.go` 11 gen | `python/src/ehbp/protocol.py` 24 gen | `js/src/protocol.ts` 16 gen | `rust/src/protocol.rs` 22 gen | `protocol/Protocol.kt` 9 gen | `Protocol.swift` 64 (by hand) |
| bundle (the Dafny output as the port sees it) | imports `generated/go/*` | `python/src/ehbp/_gen/__init__.py` 20 (path shim over `generated/python`) | `js/src/bundle.ts` 118, the typed view of `generated/js/ehbp.js` | `generated/rust` as crate `ehbp-core` (`rust/src/lib.rs` 23) | `generated/java` as a `srcDir` | the `ffi` region of `Core.swift` over `rust/ffi/src/lib.rs` 1189 (region gen) |
| server | `identity/identity.go` 180, `identity/middleware.go` 62, `identity/crypt.go` 65, `internal/eventresidue/server.go` 167 | – | – | – | – | – |
| other | – | – | `js/src/index.ts` 37 | – | `identity/Identity.kt` 14: the public token type, package-bound | – |

What legitimately differs per language, and where the `http` section of
each residue is:

| | Go | Python | JavaScript | Rust | Kotlin | Swift |
| --- | --- | --- | --- | --- | --- | --- |
| `http` section | `residue.go` L92–215 | `_residue.py` L67–186 | `residue.ts` L69–194 | `residue.rs` L75–197 | `Residue.kt` L92–202 | `Residue.swift` L43–221 |
| HTTP stack | net/http | `httpx` | `fetch` (WHATWG streams; Node and browsers) | `reqwest` on tokio | OkHttp | `URLSession` with a delegate |
| upload lane | a goroutine feeding an `io.Pipe` (`residue.go#L101`) | a thread | an unawaited promise feeding a `ReadableStream` | a tokio task feeding an `mpsc` channel (`residue.rs#L85`) | a thread feeding an okio `Pipe` (`Residue.kt#L108`) | a `Task`, writes on a serial `DispatchQueue` (`Residue.swift#L74`) |
| body to the caller | `io.Reader` | generator | `ReadableStream` | `Stream` of `Bytes` | `okio.Source` | `AsyncSequence` / `Data` |
| session mutex | `sync.Mutex` (`residue.go#L219`) | `threading.Lock` (`_residue.py#L192`) | none: single-threaded (`residue.ts#L196`) | `std::sync::Mutex` (`residue.rs#L202`) | `@Synchronized` (`Residue.kt#L208`) | `NSLock` (`Residue.swift#L225`) |
| redirects refused | `CheckRedirect` returns `ErrUseLastResponse` (`client.go#L205`) | `follow_redirects=False` (`client.py#L59`) | `redirect: 'manual'`; an `opaqueredirect` is reported as redirected (`residue.ts#L119`) | `redirect::Policy::none()` (`client.rs#L64`) | `followRedirects(false)` (`Client.kt#L116`) | `willPerformHTTPRedirection` answers nil (`Residue.swift#L187`) |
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
| `generated/go/{EHBP,dafny,System_}` | `dafny/ehbp.dfy` and the Go runtime | `dafny/generate.sh` |
| `generated/go/{EHBPEvents,EHBPServer}` | `dafny/ehbp_server.dfy` | `dafny/generate-events.sh` |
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
  five residues and the C ABI coders regenerate or fail to compile.
- A port change: the role file of section 5, read against the same file in
  another port; `check.py` for the shape, the port's unit suite, the harness
  for its adapter.
- A generator change: `conformance/tools/gen/<target>.py`, the profile and
  template it uses, then the rendered regions in every port (the diff is the
  review); `pytest conformance/tools/tests` renders everything into a
  temporary tree and compares.

The gates, as CI runs them:

```
cd dafny && dafny verify --verification-time-limit 120 ehbp.dfy ehbp_events.dfy ehbp_server.dfy ehbp_tests.dfy fixtures.dfy spec_rules.dfy && dafny test ehbp_tests.dfy
./dafny/generate.sh --no-verify && ./dafny/generate-events.sh --no-verify   # then: git status is clean
python3 conformance/tools/gen.py --check
python3 conformance/tools/check.py
python3 conformance/tools/fixture_check.py
conformance/.venv/bin/python -m pytest conformance/tools/tests -q
go test -race ./... ; (cd js && npm test) ; pytest python/tests ; (cd rust && cargo test) ; (cd rust/ffi && cargo test) ; (cd kotlin && ./gradlew test) ; ./swift/build-core.sh && swift test
python3 conformance/harness/run.py --adapter go --adapter python --adapter js --adapter rust --adapter swift --adapter kotlin --adapter js-chromium
```

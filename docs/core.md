# The verified core

Everything the protocol decides is Dafny: `dafny/ehbp.dfy` (module `EHBP`),
`dafny/ehbp_events.dfy` (module `EHBPEvents`) and `dafny/ehbp_server.dfy`
(module `EHBPServer`, Go only), over the protocol-independent kit under
`dafny/kit` (`Kit.Bytes`, `Kit.Hex`, `Kit.Utf8`, `Kit.Json`, `Kit.Hkdf`;
`dafny/kit/README.md`); `dafny/spec_rules.dfy` holds the rule lemmas
and `dafny/ehbp_tests.dfy` the tests, and neither is translated. The kit
also holds the protocol-independent modules the Sigstore core builds on
(`Kit.Base64`, `Kit.Utf8Strict`, `Kit.Jcs`, `Kit.Der`, `Kit.Merkle`,
`Kit.Time`, `Kit.Pattern`; tests in `dafny/kit_tests.dfy`), which `EHBP`
does not include, so no EHBP bundle carries them. Each SDK
keeps its *native glue*: three objects the core drives through events and
actions (`Crypto`, `Http`, `Session`), a pump loop, and an API shim
([ports.md](ports.md); older text called the glue a residue). What is derived
from a machine-readable source is rendered by `conformance/tools/gen.py`
([generated.md](generated.md)); everything else is committed code that
`conformance/tools/check.py` holds to the shape described in these documents.
Every sentence names the file it can be checked against.

The core builds on six modules of the Dafny standard library, vendored
under `dafny/std` pruned to what the sources reach (`dafny/std/README.md`
names the tag and the keep list, `dafny/std/sync.sh` re-copies and re-prunes
them, [generated.md](generated.md) section 5): `Std.Wrappers` (`Option`, `Result`),
`Std.BoundedInts` (`uint8` .. `uint64`, `bytes`), `Std.Math` (`Min`, `Max`),
`Std.Collections.Seq` (`Repeat`, `Last`, `Flatten`), `Std.Relations` (what
`Seq` imports) and `Std.Base64` (`Kit.Base64` only; not in the EHBP bundles). Every failing `Result` carries `EHBP.Fault(code, message)`:
`Result<T, Fault>` is `Success(value)` or `Failure(Fault(code, message))`.
The files are `include`d, so every translation compiles them into its
bundle; `dafny verify` leaves them alone (included files are not verified
unless `--verify-included-files` is passed).

Six Dafny files and the kit, one role each, in reading order:

| File | Role | Translated into |
|---|---|---|
| `dafny/kit/*.dfy` | The protocol-independent kit, one module per concern: `Kit.Bytes` (big-endian integers, ASCII, `Iota`, `ByteAt`), `Kit.Hex` (strict hex), `Kit.Utf8` (lenient UTF-8, U+FFFD), `Kit.Json` (bounded RFC 8259 parser, `Escape`), `Kit.Hkdf` (HKDF-SHA256 as a job over HMAC results); for the Sigstore core, `Kit.Base64`, `Kit.Utf8Strict`, `Kit.Jcs`, `Kit.Der`, `Kit.Merkle`, `Kit.Time`, `Kit.Pattern`. Proofs travel with the code (`dafny/kit/README.md`). | every port (the EHBP five); none yet (the Sigstore seven) |
| `dafny/ehbp.dfy` | Module `EHBP`: pure protocol functions. Key configuration (SPEC 3), headers and nonce (SPEC 4.1–4.2), framing (4.3), nonce computation (4.4.1), response classification (5.1, 5.3, 5.4.2), origin and request validation (5.1). | every port |
| `dafny/ehbp_events.dfy` | Module `EHBPEvents`: the client as a pure state machine. Events, actions, HPKE (RFC 9180) over the kit's HKDF, the two JSON documents over the kit's parser, the frame decoder, session-recovery rules (SPEC 6), `Step`, the self-check vectors, then the ghost proofs. | every port |
| `dafny/ehbp_server.dfy` | Module `EHBPServer`: the server as a state machine over the same primitives (SPEC 5.2, 7.4), and its proofs. | Go only |
| `dafny/spec_rules.dfy` | One lemma per normative SPEC rule, named `Spec_<section>_<rule>`, each quoting the rule in its comment. The table in section 3 maps all 79 rules to a lemma or a fixture. | never (ghost) |
| `dafny/ehbp_tests.dfy` | The 20 `{:test}` drivers: RFC vectors, happy paths, failure paths. | never |
| `dafny/fixtures.dfy` | Emits the non-crypto conformance fixtures; run through two backends and diffed by `conformance/tools/fixture_check.py`. | Go and Python, at check time |
| `dafny/sigstore.dfy`, `dafny/sigstore_rules.dfy`, `dafny/sigstore_tests.dfy`, `dafny/sigstore_main.dfy` | The Sigstore bundle verifier of `sigstore/SPEC.md` in the same shape, over the kit's seven Sigstore modules: [sigstore.md](sigstore.md). | none yet (the Python fixture run only) |

`dafny verify --verification-time-limit 120 kit/*.dfy *.dfy` is the proof; `dafny test
ehbp_tests.dfy` runs the drivers and `dafny test kit_tests.dfy` the kit's vectors. `dafny/generate.sh` and
`dafny/generate-events.sh` translate into `generated/` and patch the runtimes
(`dafny/patch-runtime.py`, [generated.md](generated.md) section 2).

## 1. Purpose and trust boundary

Verified (`dafny verify`, run by the `check-generated` job of
`.github/workflows/test.yml`):

- `dafny/kit/*.dfy`: hex (`Kit.Hex.DecodeHex`, `EncodeHex`), the
  big-endian and ASCII helpers (`Kit.Bytes`), lenient UTF-8
  (`Kit.Utf8.Decode`), the JSON parser (`Kit.Json.ParseJson`, `Escape`) and
  HKDF as a job over HMAC results (`Kit.Hkdf.Job`, `JobStep`).
- `dafny/ehbp.dfy`: the error codes (`Code`, `CodeString`, `Codes`), the
  protocol constants (`KemX25519` .. `MaxEmptyReads`), the nonce (`ComputeNonce`, `NonceFor`), the
  key configuration (`ParseConfig`, `MarshalConfig`, `CheckPublicKey`), the
  token (`Token`, `ValidateTokenFields`), the response classifier
  (`Classify`, `ClassifyProblem`, `ClassifyDiscovery`), the origin and
  request guards (`MakeOrigin`, `ValidateRequest`, `DropFraming`).
- `dafny/ehbp_events.dfy`, module `EHBPEvents`: the client exchange as a
  pure step function (`Step`), the kit's HKDF job as an action
  (`JobAction`), HPKE base mode over `RandomBytes`, `X25519` and
  `HmacSha256` (`Hpke`, `HpkeStep`), the frame decoder (`Dec`, `Push`,
  `Finish`), the two JSON documents (`ParseProblem`, `ParseToken`,
  `FormatToken`), the session rules
  (`SessionStore`, `SessionApply`) and the self-check vectors
  (`SelfCheckActions`, `SelfCheckJudge`).
- `dafny/ehbp_server.dfy`, module `EHBPServer`: the server exchange
  (`ServerInitial`, `ServerStep`), used by the Go middleware only
  (`internal/native/server.go`, `identity/middleware.go`).
- `dafny/spec_rules.dfy`, module `SpecRules`: the normative rules of
  `SPEC.md` as lemmas over the two machines and the pure functions (section
  3); verified, never translated.

Native and trusted, per language:

- Five crypto primitives, one per `Action` constructor: `RandomBytes`,
  `X25519`, `HmacSha256`, `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`.
- One HTTP transaction: `send`, `write`, `read`, `close`, and `emitPlaintext` for its caller ([ports.md](ports.md) section 1).
- A mutex around one `SessionStore` value.
- The Dafny backends and their runtimes (`generated/{go,js,python,rust,java}`) and the runtime patches of
  `dafny/patch-runtime.py` ([generated.md](generated.md) section 2).
- For Swift, the Rust bundle behind the C ABI of `rust/ffi` and the coders
  on both sides of it ([swift-ffi.md](swift-ffi.md)).

Nothing in a port's native files inspects a status code, a header value, a nonce, a
frame length, a JSON member or a crypto result: it hands them to the core as events.
The core checks every result's length and refuses an all-zero X25519 output, the
mark of a low-order point (RFC 9180 section 7.1.1, `HpkeStep`, `WellFormed`), so
no port carries that check itself.

Every backend generates a string rendering for each datatype (Go `String`,
JS `toString`, Python `__dafnystr__` and `__repr__`, Rust `Debug` and
`DafnyPrint`, Java `toString`). The patch step (`SECRET_TYPES` in
`dafny/patch-runtime.py`) rewrites the generated printer of every constructor
that holds key material to `<Module>.<Datatype>.<Ctor>(<redacted>)`:
`EHBP.Token`; in `EHBPEvents` the `Event` results `RandomResult`,
`X25519Result`, `HmacResult`, the `Action`s `PublishToken`, `X25519`,
`HmacSha256`, `AeadSeal`, `AeadOpen`, `Ctx`, `Hpke.HEnc`, `Hpke.HSchedule`
and `RespKdf` (the response key derivation both machines run); in `Kit.Hkdf`
both `Job` constructors and `JobOut.Output`; in `EHBPServer` the same crypto
events and actions, `Phase.AwaitNonce` (the exported secret) and `SState`.
Containers (`State`, `SessionStore`, `HpkeOut`, the `Response` body phases)
print those fields through the constructor's own printer, so logging any core
value cannot expose a secret. Equality and hashing are unchanged.


## 2. The event model

The declarations of `dafny/ehbp_events.dfy`, verbatim in constructor order
(the order is the wire tag of the C ABI, `docs/swift-ffi.md`):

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

Every field is a tag, integer, boolean, byte sequence, string or
`Headers` (`seq<(string, string)>`), so the same `Step` is driven over a C
interface. The result of a crypto or I/O action is the event of the same
name; `Send` answers with `ResponseHead` or `StreamFailed(ResponseBody)`,
`Read(stream)` with `Chunk(stream, ..)` or `StreamFailed(stream)`;
`BeginSession` answers with `SessionBegun`; `PublishToken`, `ClearToken`,
`Write` and `Close` produce no event. `Write`'s `end` is `More`, `Last`
(the upload ends after this data) or `Aborted(code)` (the upload fails with
that code). The caller's reads of a decrypted body are `CallerRead` events
and its close is `CallerClose`.

Entry points: `Initial(origin, publicKey)` is the state of a client; a
request starts with `Start(..)` and discovery with `DiscoverStart`.
`ResponseOnly(origin, token)` is a state that only decrypts: `DecryptStart`
and `DeriveStart` step it with a `ResponseHead`, and `KeysOf` reads the
derived key and nonce base once `Done` was emitted (the two token helpers
every SDK exposes, [ports.md](ports.md) section 3). The server has its own `SEvent` and
`SAction` (`RequestStart`, `HandlerRead`, `HandlerHead`, `HandlerChunk`,
`HandlerDone`; `PassRequest`, `Respond`, `Dispatch`, `StartResponse`, ..)
with the crypto events and actions mapped one to one (`ToEvent`,
`ToAction`).


## 3. Proven properties

Predicates of `dafny/ehbp_events.dfy`, each stated in one sentence:

- `EndsExchange(a)`: `Fail`, `Finished`, `Passthrough`, `Discovered` and
  `Close` are the actions that end the exchange. This is not the pump's
  terminal set ([ports.md](ports.md) section 2: `Passthrough`, `Done`,
  `Finished`, `Discovered`, `Fail`): `Done` starts the decrypted body and
  does not end the exchange, and `Close(ResponseBody)`, the last action of
  a `CallerClose` step, does.
- `Ends(acts)`: the list contains an action that ends the exchange.
  `NoClear(acts)`: no `ClearToken`. `ClearsOnce(acts, g)`: exactly one
  `ClearToken`, and it carries generation `g`. `NoEmit(acts)`: no
  `EmitPlaintext`.
- `Contract(s, e, r)`, which `Step` ensures: a list that ends leaves the
  token unpublished and clears it exactly once if it was published and
  never otherwise; a list that does not end never clears it; plaintext is
  emitted only by the step whose event is a successful `AeadOpenResult` in
  the `Opening` response state, and every emitted chunk is that open's
  plaintext or a chunk `Opening` already held (`EmitsOpened`); the chunks
  `Opening` holds are empty when a body chunk starts and otherwise grow only
  by the plaintext of the successful open the step consumed
  (`ChunksFromOpens`), so by induction every released byte came out of an
  `AeadOpen` that succeeded.
- `Ending(s, r)`, which `End`, `Abort` and `Unexpected` ensure: the last
  action ends the exchange, a published token is cleared exactly once by the
  action just before it (so the pump has performed the clear when it returns
  on the last action), the token is unpublished, and nothing is emitted.
- `Kit.Hkdf.JobStep` ensures an `Output` has the requested length
  (`HashLength` for extract); `Piece` ensures it is the slice it stands for.
- Server (`EHBPServer`): `Inv(s)`, an `Exporting`, `AwaitNonce`, `Deriving`
  or `Running` phase has seen an authenticated plaintext byte;
  `TerminalLast(acts)`, a terminal server action (`PassRequest`, `Respond`,
  `Dispatch`, `Close(ResponseBody)`, `Write(_, Aborted)`) is the last of its
  list; `Contract(s, e, r)`, which `ServerStep` ensures: plaintext only on a
  successful `AeadOpenResult` and only that open's plaintext; the payload
  flag is first set only by a successful open of a non-empty plaintext
  (`PayloadOnlyFromPlaintext`, SPEC 5.2's "at least one byte"); `Dispatch`
  only in `Running` with a payload, `TerminalLast`, and `Inv`.

Lemmas of `dafny/ehbp.dfy`: `CodeStringsAreDistinct`,
`MarshalParseRoundTrip`; and, ghost only, at the end of the file:
`ComputeNonceInjective` (`ComputeNonce(base, a) != ComputeNonce(base,
b)` for `a != b`, through `Kit.Bytes.ByteAtDetermines`: the eight low bytes
determine a `uint64`), `ComputeNonceZero` (`ComputeNonce(base, 0) == base`),
`NonceByte` (byte `j >= 4` of the nonce is `base[j] XOR` byte `11 - j` of the
sequence number), `ValidateHeadersOk` / `ValidateHeadersFromReserved` (a
request validates iff no header is reserved), `DropFramingKeeps` /
`DropFramingComplete` (`DropFraming` removes exactly the framing headers),
`NoHeaderValues`. Lemmas of the kit: `Kit.Hex.DecodeEncodeHex`
(`DecodeHex(EncodeHex(b)) == Some(b)`), `EncodeHexLowercase`;
`Kit.Bytes.U32BE32`, `U16BE16`, `U32Slice`, `ByteAtDetermines`;
`Kit.Json.EscapePlain`; `Kit.Hkdf.JobStepContinues`.

Ghost proofs at the end of `EHBPEvents` (nothing compiled; the bundles are
unchanged apart from `expect` positions):

- The decoder as a stream: `Consecutive(fs, acc, from, upto)` (`fs` extends
  `acc` by frames numbered `from .. upto-1`); `FramesConsecutive`,
  `PushConsecutive` (`Push` numbers the frames it yields consecutively from
  `d.next`); `WFPending` (what is left pending is never a complete, empty
  or oversized frame), `FramesPendingWF`; `FramesShift`, `FramesAppend`,
  `FramesPendingIrrelevant`, `FramesAcc`, `PushIsOneShot`, `PushAllIsOneShot`
  (`Push` over any chunking yields the frames, decoder and error of
  `Frames` over the concatenation); `Wire`, `Numbered`, `FramesOneFrame`,
  `WireFrames`, `FramingRoundTrip` (the concatenation of `Frame(ct_i)`,
  split however, decodes to `Framed(d.next + i, ct_i)` in order with no
  error). The sequence number is not on the wire (SPEC 4.3): the decoder
  assigns it, so a replayed or reordered frame is caught by the AEAD nonce,
  not the framing (`decrypt-response-replayed-frame`,
  `decrypt-response-reordered-frames`).
- `Inv(s)`, preserved by `Step` (`StepInv`) and true of `Initial` and
  `ResponseOnly`: encryption is committed to only with a plaintext byte in
  hand; `AwaitExport` runs the export job of this exchange's context
  (`Continues(job, ExportJob(s.ctx, "ehbp response", 32))`); `AwaitKeys`
  runs the response key derivation `RespKdf` (`RespKdfStart`,
  `RespKdfStep`: `Extract(enc + nonce, secret)` then `Expand(prk, "key",
  32)` then `Expand(prk, "nonce", 12)`, the one machine both the client and
  the server drive, `RespKdfInv` preserved by `RespKdfStepInv`) over
  `token.requestEnc`, the head's nonce and `token.exportedSecret`
  (`AwaitKeysInv`); the frames of `Opening` are consecutive and end just
  before `dec.next` (`FramesEndAt`) and its chunks are non-empty; the kept
  request headers are never reserved.
- Nonce uniqueness. A lane (`View`: live, dead, outstanding call, mark,
  key, base) is what one direction's AEAD calls look like from the state:
  `SealView` (the request lane: mark `ctx.seqNo`, outstanding while
  `Sealing`) and `OpenView` (the response lane: mark the frame being
  opened, else `dec.next`). `ViewStep(v, w, issued)` is what one step may
  do to a lane; `StepSealView` (`SealFacts`, proved per phase by
  `SealFactsExport`, `SealFactsUpload`, `SealFactsElsewhere`) and
  `StepOpenView` prove `Step` does only that, and that every `AeadSeal` / `AeadOpen` it issues uses the lane's key
  and `ComputeNonce(base, mark)`. `MarksIncrease`: along any run of views
  the marks of the issuing steps strictly increase under one key and base.
  `IsRun(states, events)`, `Acts`, `RunInv`; `RequestNoncesDistinct` and
  `ResponseNoncesDistinct`: two seals (two opens) of one run use the same
  key and different nonces.
- Result validation: `WellFormed(s, e)` (a `RandomResult` of 32 bytes, an
  `X25519Result` of 32 bytes that are not all zero, an `HmacResult` of 32,
  an `AeadSealResult` of the outstanding plaintext plus the tag, an
  `AeadOpenResult` that is `ok` and the outstanding ciphertext minus the
  tag); `MalformedResultRefused`: any other result ends the exchange or
  aborts the upload (`Refused`), issues no crypto (`NoCrypto`), emits
  nothing, and leaves `ctx` and the response keys (`RespKeys`) unchanged.
- Key binding, five named predicates proved by `StepKeyFacts` (per phase:
  `KeyFactsSetup`, `KeyFactsExport`, `KeyFactsUpload`, `KeyFactsResponse`,
  `KeyFactsElsewhere`) and each restated by its own lemma (`StepCtxSetOnce`
  ..), which `spec_rules.dfy` cites clause by clause: `CtxSetOnce`, `ctx` is
  set once, by `HReady` of this exchange's HPKE setup with `seqNo` 0, and
  afterwards only `Bump`ed; `TokenSetOnce`, the token is set once, when
  published, and is constant while `Exchanging`; `PublishShape`,
  `PublishToken(g, secret, enc)` is action 0 of the step that completes the
  export job, with `g` the current generation, `enc` the setup's `enc`,
  `secret` the job's output, and `Send` (carrying
  `Ehbp-Encapsulated-Key: hex(enc)`) action 1; `RespDerivationStart`, the
  response derivation starts from the token in flight and the nonce
  `Classify` returned for this head; `RespCtxOnce`, the response context is
  created once, from the two expansions. `StepInv` and `StepOpenView`
  (`OpenFacts`) are split the same way (`InvStart`, `InvExport`,
  `InvResponse`, `InvElsewhere`; `OpenFactsResponse`, `OpenFactsElsewhere`).

Ghost proofs at the end of `EHBPServer`, the same shape: `ReqOf`, `SInv`
(`Inv` plus: `Opening` frames consecutive before `dec.next` and, once a
payload byte authenticated, all at sequence number 1 or more; a
`ReqFailed(422)` lane and `Idle` / `Decap` have no payload; `Exporting`
runs the export job of `s.ctx`; `DerivingInv`: `Deriving` runs `RespKdf`
(`RespKdfInv`) over `s.enc` and a 32-byte nonce; `Running` carries a
32-byte nonce), `LaneStepInv`,
`ServerStepInv`; `SealView` (the response lane), `OpenView` (the request
lane), `StepSealView`, `StepOpenView`, `IsRun`, `Acts`, `RunInv`,
`ResponseNoncesDistinct`, `RequestNoncesDistinct`; `WellFormed`,
`MalformedResultRefused` (a malformed result ends the exchange or fails the
request lane for good, issues no AEAD, emits nothing, never dispatches, and
leaves `ctx` and the response keys unchanged); `StepKeyFacts`, per phase as
on the client, over `CtxSetOnce` (`ctx` is set once by decapsulating this
request's `enc`), `RespCtxOnce` (the response context is created once from
the last expansion, then is only `Bump`ed) and `HeadCarriesNonce`
(`StartResponse` sends the nonce the keys were derived from); `SealFacts`
and `OpenFacts` likewise (`SealFactsResponse`, `SealFactsElsewhere`,
`OpenFactsLane`, `OpenFactsElsewhere`), and `ServerStepInv` over
`SInvPeek`, `SInvDerive`, `SInvRunning`, `SInvElsewhere`.

### The ten properties, in plain words

Every `Step` carries `ensures Contract(s, e, r)` ([`ehbp_events.dfy#L628`](../dafny/ehbp_events.dfy#L825)); every `ServerStep` likewise ([`ehbp_server.dfy#L269`](../dafny/ehbp_server.dfy#L434)). The predicates it is built from (`Terminal`, `Ends`, `NoClear`, `ClearsOnce`, `NoEmit`) are at [`ehbp_events.dfy#L95`](../dafny/ehbp_events.dfy#L114). Each property below is stated once, then the lemmas that prove it, then what it means to a reader who does not read Dafny.

**1. Plaintext only after authentication** (SPEC 5.4.1, 4.3)
- **Property:** a step releases plaintext only when the event it consumed is a successful AEAD open of a response frame in the `Opening` state, and what it releases is that open's plaintext or a chunk `Opening` already held, which in turn came from an earlier successful open (`EmitsOpened`, `ChunksFromOpens`); the server's `Contract` says the same of its request frames (each `EmitPlaintext` carries `e.plaintext` of the successful open) and sets its payload flag only on a non-empty authenticated plaintext (`PayloadOnlyFromPlaintext`).
- **Lemma(s):** `Contract` (client, server), `Spec_5_4_1_FailClosed`, `Spec_4_3_NoPlaintextAfterFailure`.
- **Means:** the application never sees a byte that did not come out of a frame that authenticated, and nothing after the first frame that fails.

**2. The recovery token is cleared exactly once, and only when the exchange ends** (SPEC 6.3)
- **Property:** a terminal action list clears a published token once, under the generation it was published with, and a non-terminal step never clears it (`Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1))`, `!Ends(r.1) ==> NoClear(r.1)`).
- **Lemma(s):** `Contract`, `Ending`, `SessionApply`, `Spec_6_3_TokenClearedExactlyOnceWhenExchangeEnds`, `Spec_6_3_NewRequestSupersedesToken`, `Spec_6_3_TokenSetOncePerExchange`, `Spec_6_TokenPublishedBeforeSend`.
- **Means:** every port consumes the token the same way on pass-through, early close, failure and completion, and a stale exchange cannot clear a newer one's token.

**3. Nonces never repeat under a key** (SPEC 4.4.1)
- **Property:** two `AeadSeal` actions (or two `AeadOpen`) in one run under the same key carry different nonces.
- **Lemma(s):** [`RequestNoncesDistinct` `#L1615`](../dafny/ehbp_events.dfy#L1748), [`ResponseNoncesDistinct` `#L1632`](../dafny/ehbp_events.dfy#L1765), server [`#L754`](../dafny/ehbp_server.dfy#L817), [`#L772`](../dafny/ehbp_server.dfy#L817); built from `ComputeNonceInjective` ([`ehbp.dfy#L586`](../dafny/ehbp.dfy#L583), the nonce is injective in the sequence number for a fixed base), `SealView`/`OpenView` ([`#L1526`](../dafny/ehbp_events.dfy#L1683), each step projected onto the key, base and sequence number it issued), `MarksIncrease` ([`#L1495`](../dafny/ehbp_events.dfy#L1606), the sequence number strictly increases per direction) and `StepInv` ([`#L1421`](../dafny/ehbp_events.dfy#L1550), the invariant `Step` preserves); `Spec_4_4_1_NoncesNeverRepeat`, `Spec_4_4_1_NoncesNeverRepeatOnTheServer`, `Spec_4_4_1_NonceIsBaseXorSequence`, `Spec_4_4_1_SequenceStartsAtZero`, `Spec_6_2_1_SequenceFromZeroPerNonEmptyFrame`.
- **Means:** AES-GCM is only safe while no nonce is reused under a key, and the core cannot issue a repeat in either direction on either side.

**4. The two directions use different keys** (SPEC 4.4.1)
- **Property:** the request and response keys come from distinct HKDF invocations of the exporter secret, with the labels and lengths the SPEC fixes.
- **Lemma(s):** `Spec_4_4_1_DirectionsUseDistinctDerivations`, `Spec_4_4_1_ResponseKeyDerivation`, `Spec_4_4_1_ExportLabelAndLength`.
- **Means:** a response can never be decrypted with the request key or the other way round, so the two streams cannot be confused or swapped.

**5. Wrong-length or all-zero results are refused**
- **Property:** a crypto result event of the wrong length (shared secret, HMAC, AEAD output, random bytes), or an all-zero X25519 output (a low-order point, RFC 9180 section 7.1.1), ends the exchange or aborts the upload without issuing further crypto, emitting plaintext, or changing the context or response keys.
- **Lemma(s):** [`MalformedResultRefused` `#L1693`](../dafny/ehbp_events.dfy#L1825), server [`#L829`](../dafny/ehbp_server.dfy#L892), over `WellFormed` ([`#L1665`](../dafny/ehbp_events.dfy#L1798)).
- **Means:** a buggy or hostile native binding can make the exchange fail, but cannot feed the key schedule a result of the wrong shape; a result of the right shape but the wrong value (a MAC of 32 bytes that is not the HMAC) is what the native primitives are trusted for (section 1).

**6. Key binding across the exchange**
- **Property:** the request context is created once by the HPKE setup with sequence number 0 and afterwards only advanced; the published token equals this exchange's `(exporterSecret, requestEnc)`; `PublishToken` is the first action of its step and precedes `Send`; the response context is derived once, from the in-flight token and this response's nonce.
- **Lemma(s):** [`StepKeyFacts` `#L1705`](../dafny/ehbp_events.dfy#L1924), server [`#L843`](../dafny/ehbp_server.dfy#L960), `Spec_7_2_FreshHpkePerExchange`, `Spec_6_1_TokenIsExportAndEnc`, `Spec_6_2_DecryptWithToken`.
- **Means:** the keys of a response are tied to the very request that produced them, so a response cannot be replayed against or mixed with another exchange.

**7. Framing is lossless and bounded** (SPEC 4.3)
- **Property:** the concatenation of encoded frames, split at any chunk boundaries, decodes to exactly those frames in order; a length prefix above the cap is rejected on the prefix; a frame shorter than the tag fails; EOF inside a frame is `FRAMING_TRUNCATED`.
- **Lemma(s):** [`FramingRoundTrip` `#L1362`](../dafny/ehbp_events.dfy#L1446), `PushAllIsOneShot`, `PushConsecutive`, `Spec_4_3_FramingRoundTrip`, `Spec_4_3_ChunkTooLargeRejectedOnThePrefix`, `Spec_4_3_SenderFramesBounded`, `Spec_6_2_1_PartialFrameRejectedAtEof`, `Spec_4_3_ZeroLengthFrameSkipped`.
- **Means:** however the network chops the body, the receiver sees the frames the sender wrote, memory stays bounded by one frame, and a cut-off body is reported rather than silently accepted.

**8. The server dispatches only after authenticated plaintext** (SPEC 5.2, 7.4)
- **Property:** `Inv` (keys derived and the handler running imply a payload byte authenticated), `Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload`, and `TerminalLast` (a terminal action ends its list, which the pump relies on).
- **Lemma(s):** `Inv` and `Contract` ([`ehbp_server.dfy#L134`](../dafny/ehbp_server.dfy#L282)), `Spec_7_4_ServerDispatchAfterAuth`, `Spec_5_2_PlaintextBeforeDispatch`, `Spec_5_2_MalformedKeyRejectedBeforeDispatch`, `Spec_5_4_2_422OnlyBeforePlaintext`.
- **Means:** an application handler never runs on a request whose first byte did not authenticate, so forged ciphertext cannot trigger it.

**9. Error responses do not leak the cause** (SPEC 5.4.4)
- **Property:** a 422 body and headers do not depend on which step failed.
- **Lemma(s):** `Spec_5_4_4_StableProblemTitle`.
- **Means:** a client that sees a 422 learns only that its key configuration is stale, not whether decapsulation or a frame failed (a finding: the Go reference titled the two differently).

**10. Fail closed on the wire** (SPEC 5.1, 5.3, 4.2)
- **Property:** any 3xx or redirected head (including a browser's opaque redirect reported as status 0), a missing, repeated, coalesced or invalid nonce, a bodyless success, a reserved header, or a cross-origin or credentialed target is refused, and only error statuses pass through.
- **Lemma(s):** `Spec_5_3_RedirectFailsClosed`, `Spec_5_3_PassthroughOnlyOnErrors`, `Spec_5_1_InvalidOrMissingNonceFails`, `Spec_4_2_RepeatedHeaderRefused`, `Spec_4_2_CoalescedNonceIsInvalid`, `Spec_5_3_BodylessSuccessFails`, `Spec_5_1_ReservedHeadersRefused`, `Spec_5_1_CrossOriginAndCredentialsRefused`.
- **Means:** when the wire is not exactly what the protocol expects, the client stops rather than guesses, so a downgrade or redirect trick cannot expose plaintext.

### What is not proven

The Dafny backends and runtimes, the runtime patches of `dafny/patch-runtime.py`, the native crypto, the HTTP stacks and the hand-written native files are trusted. `conformance/tools/fixture_check.py` diffs two backends against each other and the harness runs every fixture through every port against the Go oracle; section 1 states the boundary.

### SPEC rule to lemma or fixture

Every normative rule of `SPEC.md` that the core decides is a lemma of
`dafny/spec_rules.dfy`, named `Spec_<section>_<slug>` and documented by the
sentence it pins; a rule about the native glue or the HTTP stack names the
fixture of `test-vectors/conformance` or the Dafny test that checks it.
`conformance/tools/tests/test_spec_rules.py` checks that every lemma, fixture
and test named here exists and that every `Spec_*` lemma is listed.

| SPEC | Rule | Proof |
| --- | --- | --- |
| 3.1 | discovery accepts only a 200 with the keys media type; no redirect is followed | `Spec_3_1_DiscoveryAccepts200AndKeysMediaTypeOnly` |
| 3.1 | media type compared case-insensitively, parameters ignored | test: `ClassifierPinsTheSpec`; native: `discover-content-type-params` |
| 3.1 | bytes after the first `key_config` are ignored | `Spec_3_1_TrailingBytesIgnored` |
| 3.2 | exactly one suite, `UNSUPPORTED_SUITE` otherwise | `Spec_3_2_ExactlyOneSupportedSuite` |
| 3.2 | the first config's 32-byte public key is used | `Spec_3_2_PublicKeyIs32Bytes` |
| 4.1 | `Ehbp-Encapsulated-Key` iff the body is encrypted | `Spec_4_1_EncapsulatedKeyIffEncrypted` |
| 4.1 | strict hex in, lowercase hex out | `Spec_4_1_StrictHex` |
| 4.1 | wire framing: chunked or `Content-Length`, never both | native: `e2e-caller-framing-headers`, `e2e-echo-large` |
| 4.2 | `Ehbp-Response-Nonce` is exactly 32 bytes | `Spec_4_2_ResponseNonceIs32Bytes` |
| 4.2 | servers set the nonce on encrypted responses | `Spec_4_2_ServerSetsResponseNonce` |
| 4.2 | receivers accept chunked or `Content-Length` | native: `e2e-echo-roundtrip`, `e2e-empty-response` |
| 4.2 | a plaintext response carries no EHBP header | `Spec_4_2_PlaintextResponseHasNoEhbpHeaders` |
| 4.2 | an empty nonce is `INVALID_RESPONSE_NONCE` whatever the status | `Spec_4_2_EmptyNonceIsInvalid` |
| 4.2 | a repeated header is refused on either side | `Spec_4_2_RepeatedHeaderRefused` |
| 4.2 | a coalesced nonce value is `INVALID_RESPONSE_NONCE` | `Spec_4_2_CoalescedNonceIsInvalid`; native: `e2e-duplicate-nonce-coalesced` |
| 4.3 | chunk = big-endian length of the ciphertext, then the ciphertext | `Spec_4_3_FrameIsLengthPrefixedCiphertext` |
| 4.3 | one sealer/opener per direction, reused for every chunk | `Spec_4_4_1_NoncesNeverRepeat`, `Spec_4_4_1_NoncesNeverRepeatOnTheServer` |
| 4.3 | a zero-length chunk is skipped and does not advance the sequence | `Spec_4_3_ZeroLengthFrameSkipped` |
| 4.3 | sequence number `i` names the i-th non-empty chunk | `Spec_4_3_SequenceNumbersConsecutive` |
| 4.3 | end of message is the end of the body, no sentinel | `Spec_4_3_FramingRoundTrip` |
| 4.3 | a length above 64 MiB is `CHUNK_TOO_LARGE` before allocation | `Spec_4_3_ChunkTooLargeRejectedOnThePrefix` |
| 4.3 | senders stream, frames of at most 64 KiB plaintext | `Spec_4_3_SenderFramesBounded`; native (memory): `e2e-large-body-3gib` |
| 4.3 | receivers read a length, that many bytes, open in order | `Spec_4_3_FramingRoundTrip` |
| 4.3 | no plaintext after a failed chunk or framing violation | `Spec_4_3_NoPlaintextAfterFailure` |
| 4.3 | a complete frame shorter than the tag fails authentication | `Spec_4_3_FrameShorterThanTagFails` |
| 4.4.1 | step 1: `Export("ehbp response", 32)` | `Spec_4_4_1_ExportLabelAndLength` |
| 4.4.1 | step 2: a random 32-byte response nonce | `Spec_4_4_1_ResponseNonceIs32RandomBytes` |
| 4.4.1 | steps 3-4: `Extract(concat(enc, nonce), secret)`, `Expand "key"` 32, `Expand "nonce"` 12 | `Spec_4_4_1_ResponseKeyDerivation` |
| 4.4.1 | step 5: nonce for chunk `i` is `aead_nonce XOR i` | `Spec_4_4_1_NonceIsBaseXorSequence` |
| 4.4.1 | step 5: AES-256-GCM with empty AAD | native: `residue-selfcheck` |
| 4.4.1 | the sequence starts at zero | `Spec_4_4_1_SequenceStartsAtZero` |
| 4.4.1 | request and response keys come from different derivations | `Spec_4_4_1_DirectionsUseDistinctDerivations` |
| 4.4.2 | response keys bound to `enc`, the secret and the nonce | native: `decrypt-response-wrong-request-enc`, `decrypt-response-wrong-exported-secret`, `decrypt-response-wrong-nonce` |
| 5.1 | encrypt iff a non-empty body; otherwise no key header | `Spec_5_1_EncryptIffNonEmptyBody` |
| 5.1 | a committed sender aborts without plaintext | `Spec_5_1_CommitOnlyAfterPlaintext` |
| 5.1 | reserved headers are `INVALID_INPUT` | `Spec_5_1_ReservedHeadersRefused` |
| 5.1 | cross-origin URL or credentials are `INVALID_INPUT` | `Spec_5_1_CrossOriginAndCredentialsRefused` |
| 5.1 | `Content-Length` and `Transfer-Encoding` are dropped, others kept | `Spec_5_1_FramingHeadersDropped` |
| 5.1 | caller transport parameters are preserved | native: `e2e-request-meta-encrypted`, `e2e-request-meta-bodyless` |
| 5.1 | with a nonce, decrypt whatever the status except 3xx | `Spec_5_1_DecryptWhateverTheStatus` |
| 5.1 | an invalid nonce, or none on 1xx/2xx, fails | `Spec_5_1_InvalidOrMissingNonceFails` |
| 5.1 | a 4xx/5xx without a nonce passes through and consumes the token | `Spec_5_1_PassthroughConsumesToken` |
| 5.1 | the response to a bodyless request is plain | `Spec_5_1_BodylessResponseIsPlain` |
| 5.2 | no key header: the request passes through | `Spec_5_2_PassThroughWithoutKey` |
| 5.2 | a malformed key or failed decapsulation is rejected before the handler | `Spec_5_2_MalformedKeyRejectedBeforeDispatch`, `Spec_5_4_2_Status422` |
| 5.2 | plaintext is delivered as it authenticates, never whole-body buffered | native: `e2e-large-body-256mib` |
| 5.2 | a failure after dispatch stops delivery; status if not started, abort if started | `Spec_5_2_FailureAfterDispatch` |
| 5.2 | open frames until a plaintext byte; 400 if the body ends first | `Spec_5_2_PlaintextBeforeDispatch` |
| 5.2 | an empty response carries one frame; 204/205 become 200 | `Spec_5_2_EmptyResponseCarriesAFrame` |
| 5.2 | an aborted response is a transport failure on the wire | native: `server-middleware-trailing-tamper` |
| 5.3 | a 3xx fails closed, nonce or not, never followed | `Spec_5_3_RedirectFailsClosed` |
| 5.3 | pass-through only for 4xx/5xx without a nonce | `Spec_5_3_PassthroughOnlyOnErrors` |
| 5.3 | a 1xx/2xx with a nonce needs an authenticated frame; an empty one counts | `Spec_5_3_SuccessNeedsAnAuthenticatedFrame` |
| 5.3 | 204/205 fail; header validation comes first | `Spec_5_3_BodylessSuccessFails` |
| 5.4.1 | fail closed: nothing released after an authentication failure | `Spec_5_4_1_FailClosed` |
| 5.4.2 | 400: malformed key, framing violation, later-frame failure | `Spec_5_4_2_Status400` |
| 5.4.2 | 422: decapsulation or first-frame failure | `Spec_5_4_2_Status422` |
| 5.4.2 | a 422 only before any plaintext was released | `Spec_5_4_2_422OnlyBeforePlaintext` |
| 5.4.2 | the 422 problem document: media type, `type`, `title` | `Spec_5_4_2_ProblemDocument` |
| 5.4.2 | client detection: 422, media type, no nonce, `type`, size cap | `Spec_5_4_2_ProblemDetection` |
| 5.4.2 | a 422 with a nonce is decrypted like any response | `Spec_5_4_2_Encrypted422IsDecrypted` |
| 5.4.3 | recovery: refresh the config, recreate, resend | native: `e2e-keyconfig-422` |
| 5.4.4 | no fine-grained cryptographic cause in error responses | `Spec_5_4_4_StableProblemTitle` |
| 5.5 | one class per failure; distinct, append-only codes | `Spec_5_5_CodesAreDistinct` |
| 5.5 | typed classes and the `<CODE>: <detail>` message | native: the error field of every fixture (`docs/errors.md`), `residue-selfcheck` |
| 6 | the token is obtainable before the request is sent | `Spec_6_TokenPublishedBeforeSend` |
| 6.1 | token = (export secret, `enc`) | `Spec_6_1_TokenIsExportAndEnc` |
| 6.1.1 | lowercase hex JSON fields, validated as 32 bytes | `Spec_6_1_1_TokenJsonIsLowercaseHex`; native: `token-roundtrip-vector` |
| 6.2 | decrypt from a token: the same derivation with the token's fields | `Spec_6_2_DecryptWithToken` |
| 6.2.1 | the original nonce; sequence from zero per non-empty frame | `Spec_6_2_1_SequenceFromZeroPerNonEmptyFrame` |
| 6.2.1 | buffer partial frames, emit after authentication, reject a partial frame at EOF | `Spec_6_2_1_PartialFrameRejectedAtEof` |
| 6.2.1 | a replayed response restarts at sequence zero | native: `decrypt-response-replayed-frame`, `decrypt-response-reordered-frames` |
| 6.3 | a token is consumed when the exchange ends, whatever the outcome | `Spec_6_3_TokenClearedExactlyOnceWhenExchangeEnds` |
| 6.3 | a new request supersedes the token | `Spec_6_3_NewRequestSupersedesToken` |
| 6.3 | tokens are scoped to one exchange | `Spec_6_3_TokenSetOncePerExchange` |
| 7.2 | a fresh HPKE setup per exchange | `Spec_7_2_FreshHpkePerExchange` |
| 7.3 | private keys protected, keys rotated, labels distinct across protocols | deployment: not checked |
| 7.4 | a bodyless request is sent plain and answered plain | `Spec_7_4_BodylessRequestIsPlain` |
| 7.4 | a server holding a key dispatches only after a plaintext byte | `Spec_7_4_ServerDispatchAfterAuth` |

Finding (5.4.4), fixed on this branch: the Go reference titled a 422 after a
failed decapsulation `failed to decrypt request` and after a first-frame
authentication failure `failed to read decrypted request body`, which
disclosed the cause. `EHBPServer.Answer` now uses one title for every 422;
`Spec_5_4_4_StableProblemTitle` proves the body and headers do not depend
on the failure.

Tests (`dafny test ehbp_tests.dfy`, same CI job; all in `ehbp_tests.dfy`,
so no bundle carries test code): `ConfigRoundTrip`,
`HexAndMediaType`, `ClassifierPinsTheSpec` (over `ehbp.dfy`);
`DeriveAndDecryptEntries`, `JsonStringsAreBoundedAndLinear`,
`ReferencePrimitivesMatchKnownAnswers`, `HpkeMatchesRfc9180Vector`,
`JsonParsesTheProtocolDocuments`, `DecoderSplitsAtAnyBoundary`,
`DriverHappyPath`, `DriverBodylessAndGuards`, `SessionRulesPinTheSpec`,
`DriverFailurePaths`, `LowOrderPointRefused`, `DriverUploadLaneAndDiscovery`, `ServerHappyPath`,
`ServerRefusesBadKeys`, `ServerDecapsulationFailureIs422`,
`ServerTruncatedRequests`, `ServerEmptyResponseCarriesAFrame`. The RFC
9180 vector is driven through `HpkeStep` with reference HMAC and X25519
written in Dafny for the tests only, over the reference SHA-256 of
`dafny/kit_tests.dfy` (`KitTests.Sha256`, the one copy; `ehbp_tests.dfy`
includes that file, so `dafny test ehbp_tests.dfy` runs the kit's vectors
as well).


## 4. JSON in the core

The core parses the two JSON documents itself (`ParseJson` in
`dafny/kit/Json.dfy`, RFC 8259, nesting depth `MaxJsonDepth` = 64; bodies are
decoded by `Kit.Utf8.Decode`, an invalid byte becoming U+FFFD). Member names are exact
and case-sensitive; the last duplicate wins (`MemberFrom` searches from the
end); an invalid `\u` escape fails the document, a lone surrogate decodes to
U+FFFD (`ParseString`). Decoded strings are kept to `MaxJsonStringChars` =
1,024 characters (`Keep`): the protocol reads only a URN, a title and two
hex fields, and the bound keeps parsing linear whatever a server sends
(`JsonStringsAreBoundedAndLinear`). `ParseProblem`, `ParseToken` and
`FormatToken` (`ehbp_events.dfy`) are the three functions over it. A port does no JSON work
and keeps no JSON dependency.


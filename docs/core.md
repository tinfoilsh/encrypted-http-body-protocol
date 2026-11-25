# The verified core

Everything the protocol decides is Dafny: `dafny/ehbp.dfy` (module `EHBP`),
`dafny/ehbp_events.dfy` (module `EHBPEvents`) and `dafny/ehbp_server.dfy`
(module `EHBPServer`, Go only); `dafny/spec_rules.dfy` holds the rule lemmas
and `dafny/ehbp_tests.dfy` the tests, and neither is translated. Each SDK
keeps a *residue*: native bindings the core drives through events and
actions, a pump loop, and an API shim ([ports.md](ports.md)). What is derived
from a machine-readable source is rendered by `conformance/tools/gen.py`
([generated.md](generated.md)); everything else is committed code that
`conformance/tools/check.py` holds to the shape described in these documents.
Every sentence names the file it can be checked against.

Six Dafny files, one role each, in reading order:

| File | Role | Translated into |
|---|---|---|
| `dafny/ehbp.dfy` | Module `EHBP`: pure protocol functions. Hex, key configuration (SPEC 3), headers and nonce (SPEC 4.1–4.2), framing (4.3), nonce computation (4.4.1), response classification (5.1, 5.3, 5.4.2), origin and request validation (5.1). | every port |
| `dafny/ehbp_events.dfy` | Module `EHBPEvents`: the client as a pure state machine. Events, actions, HPKE (RFC 9180), HKDF (RFC 5869), the JSON parser, the frame decoder, session-recovery rules (SPEC 6), `Step`, the self-check vectors, then the ghost proofs. | every port |
| `dafny/ehbp_server.dfy` | Module `EHBPServer`: the server as a state machine over the same primitives (SPEC 5.2, 7.4), and its proofs. | Go only |
| `dafny/spec_rules.dfy` | One lemma per normative SPEC rule, named `Spec_<section>_<rule>`, each quoting the rule in its comment. The table in section 3 maps all 79 rules to a lemma or a fixture. | never (ghost) |
| `dafny/ehbp_tests.dfy` | The 19 `{:test}` drivers: RFC vectors, happy paths, failure paths. | never |
| `dafny/fixtures.dfy` | Emits the non-crypto conformance fixtures; run through two backends and diffed by `conformance/tools/fixture_check.py`. | Go and Python, at check time |

`dafny verify --verification-time-limit 120 *.dfy` is the proof; `dafny test
ehbp_tests.dfy` runs the drivers. `dafny/generate.sh` and
`dafny/generate-events.sh` translate into `generated/` and patch the runtimes
(`dafny/patch-runtime.py`, [generated.md](generated.md) section 2).

## 1. Purpose and trust boundary

Verified (`dafny verify`, run by the `check-generated` job of
`.github/workflows/test.yml`):

- `dafny/ehbp.dfy`: the error codes (`Code`, `CodeString`, `Codes`), the
  protocol constants (`KemX25519` .. `MaxEmptyReads`), hex
  (`DecodeHex`, `EncodeHex`), the nonce (`ComputeNonce`, `NonceFor`), the
  key configuration (`ParseConfig`, `MarshalConfig`, `CheckPublicKey`), the
  token (`Token`, `ValidateTokenFields`), the response classifier
  (`Classify`, `ClassifyProblem`, `ClassifyDiscovery`), the origin and
  request guards (`MakeOrigin`, `ValidateRequest`, `DropFraming`).
- `dafny/ehbp_events.dfy`, module `EHBPEvents`: the client exchange as a
  pure step function (`Step`), HKDF as a job over `HmacSha256` results
  (`Job`, `JobStep`), HPKE base mode over `RandomBytes`, `X25519` and
  `HmacSha256` (`Hpke`, `HpkeStep`), the frame decoder (`Dec`, `Push`,
  `Finish`), the JSON parser (`ParseJson`), the session rules
  (`SessionStore`, `SessionApply`) and the self-check vectors
  (`SelfCheckActions`, `SelfCheckJudge`).
- `dafny/ehbp_server.dfy`, module `EHBPServer`: the server exchange
  (`ServerInitial`, `ServerStep`), used by the Go middleware only
  (`internal/eventresidue/server.go`, `identity/middleware.go`).
- `dafny/spec_rules.dfy`, module `SpecRules`: the normative rules of
  `SPEC.md` as lemmas over the two machines and the pure functions (section
  3); verified, never translated.

Native and trusted, per language:

- Five crypto primitives, one per `Action` constructor: `RandomBytes`,
  `X25519`, `HmacSha256`, `AeadSeal` (AES-256-GCM, empty AAD), `AeadOpen`.
- One HTTP transaction: `send`, `write`, `read`, `close` ([ports.md](ports.md) section 1).
- A mutex around one `SessionStore` value.
- The Dafny backends and their runtimes (`generated/{go,js,python,rust,java}`) and the runtime patches of
  `dafny/patch-runtime.py` ([generated.md](generated.md) section 2).
- For Swift, the Rust bundle behind the C ABI of `rust/ffi` and the coders
  on both sides of it ([swift-ffi.md](swift-ffi.md)).

Nothing in a residue inspects a status code, a header value, a nonce, a
frame length or a JSON member: it hands them to the core as events.

Every backend generates a string rendering for each datatype (Go `String`,
JS `toString`, Python `__dafnystr__` and `__repr__`, Rust `Debug` and
`DafnyPrint`, Java `toString`). The patch step (`SECRET_TYPES` in
`dafny/patch-runtime.py`) rewrites the generated printer of every constructor
that holds key material to `<Module>.<Datatype>.<Ctor>(<redacted>)`:
`EHBP.Token`; in `EHBPEvents` the `Event` results `RandomResult`,
`X25519Result`, `HmacResult`, the `Action`s `PublishToken`, `X25519`,
`HmacSha256`, `AeadSeal`, `AeadOpen`, both `Job` constructors, `JobOut.Output`,
`Ctx`, `Hpke.HEnc`, `Hpke.HSchedule` and `Response.AwaitKeys`; in
`EHBPServer` the same crypto events and actions, `Phase.Deriving` and `SState`.
Containers (`State`, `SessionStore`, `HpkeOut`, the `Response` body phases)
print those fields through the constructor's own printer, so logging any core
value cannot expose a secret. Equality and hashing are unchanged.


## 2. The event model

The declarations of `dafny/ehbp_events.dfy`, verbatim in constructor order
(the order is the wire tag of the C ABI, `docs/swift-ffi.md`):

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

Every field is a tag, integer, boolean, byte sequence, string or
`Headers` (`seq<(string, string)>`), so the same `Step` is driven over a C
interface. The result of a crypto or I/O action is the event of the same
name; `Send` answers with `ResponseHead` or `StreamFailed(ResponseBody)`,
`Read(stream)` with `Chunk(stream, ..)` or `StreamFailed(stream)`;
`BeginSession` answers with `SessionBegun`; `PublishToken`, `ClearToken`,
`Write` and `Close` produce no event. `Write`'s `end` is `More`, `Done`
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

- `Terminal(a)`: `Fail`, `Finished`, `Passthrough`, `Discovered` and
  `Close` are the actions that end a step's list.
- `Ends(acts)`: the list contains a terminal action. `NoClear(acts)`: no
  `ClearToken`. `ClearsOnce(acts, g)`: exactly one `ClearToken`, and it
  carries generation `g`. `NoEmit(acts)`: no `EmitPlaintext`.
- `Contract(s, e, r)`, which `Step` ensures: a list that ends leaves the
  token unpublished and clears it exactly once if it was published and
  never otherwise; a list that does not end never clears it; and plaintext
  is emitted only by the step whose event is a successful `AeadOpenResult`
  in the `Opening` response state.
- `Ending(s, r)`, which `End`, `Abort` and `Unexpected` ensure: the list
  ends, the token is unpublished, cleared as `Contract` says, and nothing
  is emitted.
- `JobStep` ensures an `Output` has the requested length (`HashLength`
  for extract); `Piece` ensures it is the slice it stands for.
- Server (`EHBPServer`): `Inv(s)`, a `Deriving` or `Running` phase has seen
  an authenticated plaintext byte; `TerminalLast(acts)`, a terminal server
  action (`PassRequest`, `Respond`, `Dispatch`, `Close(ResponseBody)`,
  `Write(_, Aborted)`) is the last of its list; `Contract(s, e, r)`, which
  `ServerStep` ensures: plaintext only on a successful `AeadOpenResult`,
  `Dispatch` only in `Running` with a payload, `TerminalLast`, and `Inv`.

Lemmas of `dafny/ehbp.dfy`: `CodeStringsAreDistinct`,
`MarshalParseRoundTrip`, `ClassifyIsTotal`; and, ghost only, after the
tests: `ComputeNonceInjective` (`ComputeNonce(base, a) != ComputeNonce(base,
b)` for `a != b`, through `ByteAtDetermines`: the eight low bytes determine
a `uint64`), `ComputeNonceZero` (`ComputeNonce(base, 0) == base`),
`NonceByte` (byte `j >= 4` of the nonce is `base[j] XOR` byte `11 - j` of the
sequence number), `DecodeEncodeHex` (`DecodeHex(EncodeHex(b)) == Some(b)`),
`EncodeHexLowercase`, `ValidateHeadersOk` / `ValidateHeadersFromReserved` (a
request validates iff no header is reserved), `DropFramingKeeps` /
`DropFramingComplete` (`DropFraming` removes exactly the framing headers),
`NoHeaderValues`.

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
  runs `Extract(token.requestEnc + nonce, token.exportedSecret)` then
  `Expand(prk, "key", 32)` then `Expand(prk, "nonce", 12)`
  (`AwaitKeysInv`); the frames of `Opening` are consecutive and end just
  before `dec.next` (`FramesEndAt`); the kept request headers are never
  reserved.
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
- Result validation: `WellFormed(s, e)` (a `RandomResult` / `X25519Result`
  of 32 bytes, an `HmacResult` of 32, an `AeadSealResult` of the
  outstanding plaintext plus the tag, an `AeadOpenResult` that is `ok` and
  the outstanding ciphertext minus the tag); `MalformedResultRefused`: any
  other result ends the exchange or aborts the upload (`Refused`), issues no
  crypto (`NoCrypto`), emits nothing, and leaves `ctx` and the response
  keys (`RespKeys`) unchanged. No check had to be added: every result event
  was already length-checked where it is consumed.
- Key binding (`StepKeyFacts`): `ctx` is set once, by `HReady` of this
  exchange's HPKE setup with `seqNo` 0, and afterwards only `Bump`ed; the
  token is set once, when published, and is constant while `Exchanging`;
  `PublishToken(g, secret, enc)` is action 0 of the step that completes the
  export job, with `g` the current generation, `enc` the setup's `enc`,
  `secret` the job's output, and `Send` (carrying
  `Ehbp-Encapsulated-Key: hex(enc)`) action 1; the response derivation
  starts from the token in flight and the nonce `Classify` returned for this
  head; the response context is created once, from the two expansions.

Ghost proofs at the end of `EHBPServer`, the same shape: `ReqOf`, `SInv`
(`Inv` plus: `Opening` frames consecutive before `dec.next` and, once a
payload byte authenticated, all at sequence number 1 or more; a
`ReqFailed(422)` lane and `Idle` / `Decap` have no payload; `DerivingInv`:
stage 0 runs the export job of `s.ctx`, stage 2 `Extract(s.enc + nonce,
secret)` with a 32-byte nonce, stages 3 and 4 the `"key"` and `"nonce"`
expansions; `Running` carries a 32-byte nonce), `LaneStepInv`,
`ServerStepInv`; `SealView` (the response lane), `OpenView` (the request
lane), `StepSealView`, `StepOpenView`, `IsRun`, `Acts`, `RunInv`,
`ResponseNoncesDistinct`, `RequestNoncesDistinct`; `WellFormed`,
`MalformedResultRefused` (a malformed result ends the exchange or fails the
request lane for good, issues no AEAD, emits nothing, never dispatches, and
leaves `ctx` and the response keys unchanged); `StepKeyFacts` (`ctx` is set
once by decapsulating this request's `enc`; the response context is created
once from the last expansion and carries the nonce `StartResponse` sends,
then is only `Bump`ed).

### The ten properties, in plain words

Every `Step` carries `ensures Contract(s, e, r)` ([`ehbp_events.dfy#L851`](../dafny/ehbp_events.dfy#L851)); every `ServerStep` likewise ([`ehbp_server.dfy#L189`](../dafny/ehbp_server.dfy#L189)). The predicates it is built from (`Terminal`, `Ends`, `NoClear`, `ClearsOnce`, `NoEmit`) are at [`ehbp_events.dfy#L75`](../dafny/ehbp_events.dfy#L75).

**1. Plaintext only after authentication** (SPEC 5.4.1, 4.3).
`!NoEmit(r.1) ==> e.AeadOpenResult? && e.ok && s.phase.Exchanging? && s.phase.response.Opening?`
A step emits plaintext only when the event it consumed is a successful AEAD open of a response frame. No other event, in no other phase, can release bytes. The server analogue: `!NoEmit(r.1) ==> e.AeadOpenResult? && e.ok`. Rule lemmas: `Spec_5_4_1_FailClosed`, `Spec_4_3_NoPlaintextAfterFailure`.

**2. The recovery token is cleared exactly once, and only when the exchange ends** (SPEC 6.3).
`Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1))` and `!Ends(r.1) ==> NoClear(r.1)`.
A terminal action list clears a published token once, with the generation it was published under; a non-terminal step never clears. Together with the session rules (`SessionApply`, a stale publish or clear is ignored) this is why every port consumes the token on pass-through, early close, failure and completion identically. Rule lemmas: `Spec_6_3_TokenClearedExactlyOnceWhenExchangeEnds`, `Spec_6_3_NewRequestSupersedesToken`, `Spec_6_3_TokenSetOncePerExchange`, `Spec_6_TokenPublishedBeforeSend`.

**3. Nonces never repeat under a key** (SPEC 4.4.1). [`RequestNoncesDistinct` `#L1934`](../dafny/ehbp_events.dfy#L1934), [`ResponseNoncesDistinct` `#L1950`](../dafny/ehbp_events.dfy#L1950), server [`#L622`](../dafny/ehbp_server.dfy#L622), [`#L639`](../dafny/ehbp_server.dfy#L639).
Two `AeadSeal` actions (or two `AeadOpen`) in one run under the same key carry different nonces. Proof shape: `ComputeNonceInjective` ([`ehbp.dfy#L587`](../dafny/ehbp.dfy#L587)) says the nonce is injective in the sequence number for a fixed base; `SealView`/`OpenView` ([`#L1857`](../dafny/ehbp_events.dfy#L1857)) project each step onto the (key, base, seqNo) it issued; `MarksIncrease` ([`#L1833`](../dafny/ehbp_events.dfy#L1833)) shows the sequence number strictly increases per direction; `StepInv` ([`#L1778`](../dafny/ehbp_events.dfy#L1778)) is the invariant `Step` preserves. This is the property AES-GCM's security depends on. Rule lemmas: `Spec_4_4_1_NoncesNeverRepeat`, `Spec_4_4_1_NoncesNeverRepeatOnTheServer`, `Spec_4_4_1_NonceIsBaseXorSequence`, `Spec_4_4_1_SequenceStartsAtZero`, `Spec_6_2_1_SequenceFromZeroPerNonEmptyFrame`.

**4. The two directions use different keys** (SPEC 4.4.1). `Spec_4_4_1_DirectionsUseDistinctDerivations`: request and response keys come from distinct HKDF invocations of the exporter secret; `Spec_4_4_1_ResponseKeyDerivation`, `Spec_4_4_1_ExportLabelAndLength` pin the labels and lengths.

**5. A lying residue cannot poison the key schedule.** [`MalformedResultRefused` `#L2010`](../dafny/ehbp_events.dfy#L2010), server [`#L688`](../dafny/ehbp_server.dfy#L688), over `WellFormed` ([`#L1986`](../dafny/ehbp_events.dfy#L1986)).
A crypto result event of the wrong length (shared secret, HMAC, AEAD output, random bytes) ends the exchange or aborts the upload without issuing further crypto, emitting plaintext, or changing the context or response keys. The core validates every native result before use.

**6. Key binding across the exchange.** [`StepKeyFacts` `#L2018`](../dafny/ehbp_events.dfy#L2018), server [`#L698`](../dafny/ehbp_server.dfy#L698).
The request context is created once by the HPKE setup with sequence number 0 and afterwards only advanced; the published token equals this exchange's `(exporterSecret, requestEnc)`; `PublishToken` is the first action of its step and precedes `Send`; the response context is derived once, from the in-flight token and this response's nonce. Rule lemmas: `Spec_7_2_FreshHpkePerExchange`, `Spec_6_1_TokenIsExportAndEnc`, `Spec_6_2_DecryptWithToken`.

**7. Framing is lossless and bounded** (SPEC 4.3). [`FramingRoundTrip` `#L1716`](../dafny/ehbp_events.dfy#L1716).
The concatenation of encoded frames, split at any chunk boundaries, decodes to exactly those frames in order; a length prefix above the cap is rejected on the prefix; a frame shorter than the tag fails; EOF inside a frame is `FRAMING_TRUNCATED`. Rule lemmas: `Spec_4_3_FramingRoundTrip`, `Spec_4_3_ChunkTooLargeRejectedOnThePrefix`, `Spec_4_3_SenderFramesBounded`, `Spec_6_2_1_PartialFrameRejectedAtEof`, `Spec_4_3_ZeroLengthFrameSkipped`.

**8. The server dispatches only after authenticated plaintext** (SPEC 5.2, 7.4). [`ehbp_server.dfy#L111`](../dafny/ehbp_server.dfy#L111): `Inv` (keys derived and handler running imply a payload byte authenticated), `Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload`, `TerminalLast` (a terminal action ends its list, which the pump relies on). Rule lemmas: `Spec_7_4_ServerDispatchAfterAuth`, `Spec_5_2_PlaintextBeforeDispatch`, `Spec_5_2_MalformedKeyRejectedBeforeDispatch`, `Spec_5_4_2_422OnlyBeforePlaintext`.

**9. Error responses do not leak the cause** (SPEC 5.4.4). `Spec_5_4_4_StableProblemTitle`: a 422 body and headers do not depend on which step failed. This was a finding: the Go reference titled decapsulation and first-frame failures differently.

**10. Fail closed on the wire** (SPEC 5.1, 5.3, 4.2). `Spec_5_3_RedirectFailsClosed` (any 3xx or a redirected head, including a browser's opaque redirect reported as status 0), `Spec_5_3_PassthroughOnlyOnErrors`, `Spec_5_1_InvalidOrMissingNonceFails`, `Spec_4_2_RepeatedHeaderRefused`, `Spec_4_2_CoalescedNonceIsInvalid`, `Spec_5_3_BodylessSuccessFails`, `Spec_5_1_ReservedHeadersRefused`, `Spec_5_1_CrossOriginAndCredentialsRefused`.

### What is not proven

The Dafny backends and runtimes, the runtime patches of `dafny/patch-runtime.py`, the native crypto, the HTTP stacks and the hand-written residues are trusted. `conformance/tools/fixture_check.py` diffs two backends against each other and the harness runs every fixture through every port against the Go oracle; section 1 states the boundary.

### SPEC rule to lemma or fixture

Every normative rule of `SPEC.md` that the core decides is a lemma of
`dafny/spec_rules.dfy`, named `Spec_<section>_<slug>` and documented by the
sentence it pins; a rule about the residue or the HTTP stack names the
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
`DriverFailurePaths`, `DriverUploadLaneAndDiscovery`, `ServerHappyPath`,
`ServerRefusesBadKeys`, `ServerDecapsulationFailureIs422`,
`ServerTruncatedRequests`, `ServerEmptyResponseCarriesAFrame`. The RFC
9180 vector is driven through `HpkeStep` with reference SHA-256, HMAC and
X25519 written in Dafny for the tests only.


## 4. JSON in the core

The core parses the two JSON documents itself (`ParseJson` in
`ehbp_events.dfy`, RFC 8259, nesting depth `MaxJsonDepth` = 64; bodies are
decoded by `Utf8`, an invalid byte becoming U+FFFD). Member names are exact
and case-sensitive; the last duplicate wins (`MemberFrom` searches from the
end); an invalid `\u` escape fails the document, a lone surrogate decodes to
U+FFFD (`ParseString`). Decoded strings are kept to `MaxJsonStringChars` =
1,024 characters (`Keep`): the protocol reads only a URN, a title and two
hex fields, and the bound keeps parsing linear whatever a server sends
(`JsonStringsAreBoundedAndLinear`). `ParseProblem`, `ParseToken` and
`FormatToken` are the three functions over it. A residue does no JSON work
and keeps no JSON dependency.


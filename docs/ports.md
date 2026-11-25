# The ports: native glue, pump and API surface

Every port is the same program in a different language: three small objects
of *native glue* driven by the core's actions (`Crypto`, `Http`, `Session`),
the pump loop, and an API shim. The core itself is [core.md](core.md); what
is rendered rather than written is [generated.md](generated.md).
`conformance/tools/check.py` holds every port to the shape described here
(sections `layout`, `bindings`, `budgets`, `actions`, `api`). Older text
called the native glue a *residue*.

## 1. The native layout

Four files in a directory named `native` in every port (`NATIVE` in
`conformance/tools/check.py`), one per object plus the pump, with the same
declarations in the same order (`CANONICAL`; names compared with case and
underscores removed). The first three implement the three Dafny traits of
`ehbp_events.dfy` where the backend has traits (Go, Python, Kotlin); the
others keep the same names as plain types:

| File | Trait (`ehbp_events.dfy`) | Declarations, in order | What it is |
| --- | --- | --- | --- |
| `crypto` | `Crypto`: `X25519`, `HmacSha256`, `AeadSeal`, `AeadOpen`, `RandomBytes` | `x25519`, `hmacSha256`, `aeadSeal`, `aeadOpen`, `randomBytes` | one native call each, bytes in, bytes out; then the trait methods, one conversion and one binding call each |
| `http` | `Http`: `Send`, `Write`, `Read`, `Close`, `EmitPlaintext` | `send`, `write`, `read`, `close` | the only block holding native state: one `Http` per request or discovery with its request and response handles, body readers and outcome; `read` and `close` dispatch on the `Stream` tag, `write` on the `BodyEnd` tag. `EmitPlaintext` is here because the plaintext goes to the caller of this exchange |
| `session` | `Session`: `BeginSession`, `PublishToken`, `ClearToken` | `beginSession`, `publishToken`, `clearToken`, `token` | a mutex around one `SessionStore`; every decision is `SessionApply`; `token` is the shim's accessor, not an action |
| `pump` | – | `perform` (JavaScript, Rust, Swift only), `run`; `seq`, `bytes`, `str`, `string`, `headerSeq`, `headerPairs`; `code`, `error` | section 2; the conversions at the runtime boundary only; the mapping from the core's `CodeString`, no table of strings |

Nothing in `native` is rendered. The directories and line budgets per file
(`NATIVE` in `check.py`): `internal/native/` (Go, package `native`; `server.go`
beside the four is the server, section 4) crypto 120, http 170, session 60,
pump 225; `python/src/ehbp/native/` crypto 90, http 125, session 60, pump 155;
`js/src/native/` crypto 60, http 150, session 50, pump 195; `rust/src/native/`
(`mod.rs` declares the four) crypto 90, http 165, session 90, pump 280;
`kotlin/src/main/kotlin/sh/tinfoil/ehbp/native/` (`Crypto.kt` ..) crypto 75,
http 165, session 50, pump 160; `swift/Sources/EHBP/Native/` (`Crypto.swift`
..) crypto 50, http 170, session 40, pump 185. Swift has no `seq`, `bytes`,
`str`, `string`: bytes and strings cross the FFI as they are.

`check.py` fails on a native or role file missing (`layout`), a missing or
misordered declaration (`bindings`), a file over budget (`budgets`), or an
action tag that no trait method, `perform` case or `run` case handles
(`actions`). Everything the core does not emit as an action is not in
`native`.

`read` hands the core one native chunk at a time: Go 128 KiB (`readChunk`
in `http.go`), Python 64 KiB (`bounded` in `http.py`, re-slicing larger
caller chunks since the runtime holds a chunk as a list of ints), JS 64 KiB
(`ReadChunkBytes` in `http.ts`), Kotlin 64 KiB (`readChunk` in `Http.kt`),
Rust and Swift the transport's own chunks (`read` in `http.rs`,
`Http.swift`). The core seals at most `RequestFrameBytes` (64 KiB,
`ehbp.dfy`) per frame and refuses a chunk of 2^32 bytes or more
(`MaxReadBytes`, `ehbp_events.dfy`).


## 2. The pump

Every port writes this loop once, by hand:

```
run(first):
    events = [first]
    loop:
        if events is empty: return                   # a step may produce no event
        actions = Step(state, events.pop())          # the core decides
        for action in actions:
            if action is terminal (Passthrough, Done, Finished, Discovered, Fail):
                record the outcome; return
            if action is Send with a body:
                lane = run on the remaining actions  # the upload: performed concurrently
            match Perform(crypto, http, session, action):   # the core dispatches
                Got(event) -> events.push(event)
                Quiet      -> nothing
                Stop       -> return                 # the upload sink is gone; this lane ends
            if action is Send with a body: break     # the lane owns the rest of this list
```

`Perform(c: Crypto, h: Http, s: Session, a: Action): Performed` in
`dafny/ehbp_events.dfy` is the dispatch: `KindOf` matches every `Action`
constructor to the object that performs it (`KCrypto`, `KHttp`, `KSession`,
or `KTerminal` for the loop's), and `PerformCrypto`, `PerformHttp` and
`PerformSession` each call the trait method of the same name and wrap the
result in the event of the same name:

```
PerformCrypto:  X25519(s, q)      -> Got(X25519Result(c.X25519(s, q)))
                HmacSha256(k, d)  -> Got(HmacResult(c.HmacSha256(k, d)))
                AeadSeal(k, n, m) -> Got(AeadSealResult(c.AeadSeal(k, n, m)))
                AeadOpen(k, n, c) -> Got(AeadOpenResult(c.AeadOpen(k, n, c)))
                RandomBytes(n)    -> Got(RandomResult(c.RandomBytes(n)))
PerformHttp:    Send(...)         -> Got(ResponseHead(..)) or Got(StreamFailed(ResponseBody)), by h.Send's ok
                Write(d, end)     -> Quiet, or Stop when h.Write returns false
                Read(stream)      -> Got(Chunk(stream, ..)) or Got(StreamFailed(stream)), by h.Read's ok
                Close(stream)     -> h.Close(stream); Quiet
                EmitPlaintext(d)  -> h.EmitPlaintext(d); Quiet                  # bytes for the caller
PerformSession: BeginSession      -> Got(SessionBegun(s.BeginSession()))
                PublishToken      -> s.PublishToken(generation, secret, enc); Quiet
                ClearToken        -> s.ClearToken(generation); Quiet
Perform:        terminal actions  -> Quiet                                      # the loop's
```

Each trait has one method per action of its kind, so a port on `Perform`
(Go, Python, Kotlin: `Crypto`, `Http` and `Session` implement the traits,
each method one conversion at the runtime boundary and one binding call)
cannot miss an action: a new constructor fails to compile in `KindOf`, and a
missing method fails the port's build. JavaScript, Rust and Swift await
inside their HTTP bindings, which a Dafny trait method cannot, so they keep a
hand-written `perform` for the four `Http` cases; Rust hands the rest to
`PerformCrypto` and `PerformSession` (its `Crypto` and `Session` implement
the traits), JavaScript to `PerformSession` (WebCrypto is asynchronous too,
so its five crypto cases are hand-written), and Swift, which drives the core
over a C ABI that carries `Step` only, writes all thirteen; `check.py
actions` holds all six to the tag list. The server driver (`SHttp`,
`SPerform` over the client's `Crypto` in `EHBPServer`, Go only) has the same
shape with `Option<SEvent>` as its result.

`stream` is `RequestBody` (the caller's body) or `ResponseBody` (the native
response); `end` is `More`, `Last` (the upload ends after `d`) or
`Aborted(code)` (the upload fails with that code). The terminal set above is
the pump's; the core's `EndsExchange` (`ehbp_events.dfy`) differs by design:
`Done` starts the decrypted body and does not end the exchange, and
`Close(ResponseBody)`, the last action of a `CallerClose` step, does.
`Ending` proves that a step which ends the exchange puts `ClearToken`
immediately before its last action, so the pump has performed the clear by
the time it returns on a terminal action. The caller's reads of a
decrypted body feed `CallerRead` events and its close feeds `CallerClose`;
`Done` hands the caller a body whose read runs the same loop. The actions
after a `Send` with a body are the upload: the pump performs them on a
concurrent lane (a goroutine, thread, generator, task or unawaited promise,
per language) because `send` only returns once the response head arrives,
which for a streamed request happens after the body was written.


## 3. The API surface

Every SDK exposes the same five entry points and nothing else at the top
level; idiomatic types differ, names follow the language's casing. The
shim is committed code; `check.py api` checks that every name spelled in the
table below appears in the port's files (the column's).

| Entry point | Contract |
| --- | --- |
| constructor `Client(server, keys)` | `server` is an http(s) origin; `keys` is one of: `discover` (fetch `/.well-known/hpke-keys`), a key configuration (RFC 9458 bytes), or a public key (32 bytes). Native transport options (client, timeouts, pinning) are one optional argument. |
| `request(method, path, headers, body)` | one entry point; `body` absent, bytes, or a native stream. Returns the native response whose body is the decrypted stream or the pass-through. Convenience verbs, if any, are one-line wrappers. |
| `discover(server)` | the same discovery the constructor runs; returns the 32-byte public key the core's `Discovered` action carries, which callers cache and pass back as the public-key source. |
| `sessionRecoveryToken()` | the token of the exchange in flight, or none: a value with the two 32-byte fields `exportedSecret` and `requestEnc` and a JSON form (SPEC 6.1.1), never the JSON alone. |
| `selfCheck()` | `SelfCheckActions` performed through this language's bindings, judged by `SelfCheckJudge`: the failed checks, empty on pass. |

Helpers over the pure core live behind a single `core` accessor each SDK
exports for the conformance adapter and the tests only. Its generated
members ([generated.md](generated.md) section 1) are the ABI ops that take and return bytes and
strings; each SDK adds hand-written helpers that run an exchange from a
token. Error classes and protocol constants are generated from the core's
code list and constants.

The spelling of each member per port. A KeySource is always three forms
spelled `Discover`, `Config`, `PublicKey` in the language's casing; the
discover *function* keeps the verb, so Go, where both are package-level,
spells the KeySource form `Discovered()`:

| Member | Go (`client/client.go`, `core.go`) | Python (`python/src/ehbp/client.py`, `core.py`) | JavaScript (`js/src/client.ts`, `core.ts`) | Rust (`rust/src/client.rs`, `core.rs`, `lib.rs`) | Kotlin (`kotlin/.../client/Client.kt`, `Core.kt`) | Swift (`swift/Sources/EHBP/Client.swift`, `Core.swift`) |
| --- | --- | --- | --- | --- | --- | --- |
| constructor | `client.New(server, keys, opts...)` | `Client(server, keys, http_client=)` | `await Transport.create(server, keys, options?)`; `new Transport(server, resolvedKeys, options?)` | `Client::new(server, keys, http_client).await` | `Transport(server, keys, httpClient)` | `try await EHBPClient(server:keys:session:)` |
| KeySource: discover | `client.Discovered()` | `Discover` | `{ discover: true }` | `KeySource::Discover` | `KeySource.Discover` | `.discover` |
| KeySource: config | `client.Config(bytes)` | `Config(bytes)` | `{ config }` | `KeySource::Config(vec)` | `KeySource.Config(bytes)` | `.config(data)` |
| KeySource: public key | `client.PublicKey(key)` | `PublicKey(bytes)` | `{ publicKey }` | `KeySource::PublicKey([u8; 32])` | `KeySource.PublicKey(bytes)` | `.publicKey(data)` |
| transport options | `client.WithHTTPClient(c)` | `http_client=httpx.Client` | `{ fetch, discoverInit }` | `Option<reqwest::Client>` | `OkHttpClient` | `URLSession` |
| request | `tr.RoundTrip(*http.Request)` (an `http.Client` `Transport`) | `client.request(method, path, headers=, body=)` | `transport.request(input, init?)`; `get`/`post`/`put`/`delete` | `client.request(method, path, headers, body).await` | `transport.roundTrip(request)` | `client.request(method:path:headers:body:)` or `(..., bodySource:)`; `requestStream(...)` likewise |
| discover | `client.Discover(ctx, server, opts...)` → `[]byte` | `discover(server, http_client=)` → `bytes` | `await discover(server, options?)` → `Uint8Array` | `Client::discover(server, http_client).await` → `[u8; 32]` | `discover(server, httpClient)` → `ByteArray` | `try await EHBPClient.discover(server, session:)` → `Data` |
| sessionRecoveryToken | `tr.SessionRecoveryToken()` → `*SessionRecoveryToken` | `client.session_recovery_token()` → `SessionRecoveryToken \| None` | `transport.sessionRecoveryToken()` → `SessionRecoveryToken \| undefined` | `client.session_recovery_token()` → `Option<SessionRecoveryToken>` | `transport.sessionRecoveryToken()` → `SessionRecoveryToken?` | `client.sessionRecoveryToken()` → `SessionRecoveryToken?` |
| token fields; JSON | `ExportedSecret`, `RequestEnc`; `json.Marshal`/`json.Unmarshal` | `exported_secret`, `request_enc`; `.json`, `core.parse_token` | `exportedSecret`, `requestEnc`; `core.formatToken`/`core.parseToken` | `exported_secret`, `request_enc`; `to_json()`, `core::parse_token` | `exportedSecret`, `requestEnc`; `Core.formatToken`/`Core.parseToken` | `exportedSecret`, `requestEnc`; `.json`, `init(json:)` |
| selfCheck | `client.SelfCheck()` → `[]string` | `self_check()` → `list[str]` | `await selfCheck()` → `string[]` | `tinfoil_ehbp::self_check().await` → `Vec<String>` | `selfCheck()` → `List<String>` | `await EHBPClient.selfCheck()` → `[String]` |
| `core` accessor | `client.Core()` (`CoreAPI`) | `ehbp.core` (the `core` module) | `core` | `tinfoil_ehbp::core` (module) | `sh.tinfoil.ehbp.Core` | `EHBPClient.core` (`CoreHelpers`, over the internal `Core` enum, both in `Core.swift`) |
| generated members | `ParseConfig`, `MarshalConfig`, `CheckPublicKey`, `NonceFor`, `EncodeHex`, `DecodeHex`, `FormatToken`, `ParseToken` | `parse_config`, `marshal_config`, `check_public_key`, `nonce_for`, `encode_hex`, `decode_hex`, `format_token`, `parse_token` | `parseConfig`, `marshalConfig`, `checkPublicKey`, `nonceFor`, `encodeHex`, `decodeHex`, `formatToken`, `parseToken` | `parse_config`, `marshal_config`, `check_public_key`, `nonce_for`, `encode_hex`, `decode_hex`, `format_token`, `parse_token` | `parseConfig`, `marshalConfig`, `checkPublicKey`, `nonceFor`, `encodeHex`, `decodeHex`, `formatToken`, `parseToken` | the internal `Core` enum: every op of `OPS` (`parseConfig` .. `selfCheckJudge`) |
| hand-written members | `DeriveKeys`, `DecryptResponse`, `EncryptRequest` | `derive_keys`, `decrypt`, `decrypted_body` | `deriveKeys`, `decryptWithToken` | `derive_response_keys`, `ResponseDecryptor`, `SessionRecoveryToken::new`/`response_decryptor` | `deriveKeys`, `decryptWithToken` | `CoreHelpers`: `parseConfig`, `marshalConfig`, `computeNonce`, `deriveResponseKeys`, `decryptWithToken` |


## 4. The files of a port

Every port keeps the same role files under the same names, so two ports are
compared by opening the same file in both: the four `native` files (sections
1 and 2), `client` (section 3, the shim), `core` (the test accessor: the
generated `core` region plus the hand-written exchange helpers and native
token type), `errors` and `protocol` (generated whole, [generated.md](generated.md)
section 1). Go adds the server (`identity/`, `internal/native/server.go`);
JavaScript keeps the typed view of the Dafny bundle in `js/src/bundle.ts`,
which for Swift is the `ffi` region of `Core.swift`; Kotlin's public token
type stays in `kotlin/src/main/kotlin/sh/tinfoil/ehbp/identity/Identity.kt`
because its package name is API. The table with every path is in
[WALKTHROUGH.md](WALKTHROUGH.md) section 5; `NATIVE` and `ROLES` in
`conformance/tools/check.py` are the lists `check.py layout` fails on.

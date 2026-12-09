# Encrypted HTTP Body Protocol (EHBP)

## 1. Introduction

EHBP (Encrypted HTTP Body Protocol) encrypts HTTP message bodies end‑to‑end between a client and an origin server while leaving HTTP headers in the clear for routing. Payloads can transit proxies unchanged. EHBP uses HPKE (RFC 9180) to derive per‑message encryption contexts and applies length‑prefixed streaming AEAD to bodies without changing HTTP semantics.

This document specifies the application-layer semantics, required headers, and on-the-wire body framing used by the reference implementation in this repository.

## 2. Protocol Overview

EHBP is a layered protocol implemented as:

- Client transport that encrypts request bodies and decrypts response bodies.
- Server middleware that decrypts request bodies and encrypts response bodies.

For each HTTP exchange:

- Request body: If present, the client derives an HPKE context from the server's public key and encrypts the body as a stream.
- Response body: The server derives response encryption keys from the request's HPKE context and encrypts the body as a stream. The client uses the same derivation to decrypt.

Request encryption uses HPKE directly. Response encryption uses keys derived from the request's HPKE shared secret via HKDF, providing cryptographic binding between request and response. Both directions frame the ciphertext as a sequence of length‑prefixed chunks.

## 3. Server Key Distribution

### 3.1 Discovery

Servers MUST expose their HPKE configuration at `/.well-known/hpke-keys` with:

- Content-Type: `application/ohttp-keys`
- Body: one or more `key_config` structures as defined in RFC 9458 Section 3, concatenated with no per-config length prefix. (The two-byte length that RFC 9458 Section 3.1 puts before each config is not used; EHBP has always served a bare `key_config`, and deployed clients parse it that way.)

Because a client can only find the next config after parsing the previous one, and parsing needs the KEM to know the public key length, a server MUST place the config with the most widely supported KEM first (Section 7.3). Clients select a config as described in Section 3.2. A server MUST NOT advertise more than one config per KEM, so a body holds at most one config per row of the table in Section 3.2 (under 2 KiB today). Clients SHOULD bound the discovery body they read; 64 KiB leaves room for KEMs added later, and a larger body MAY be rejected as `INVALID_KEY_CONFIG`.

### 3.2 Key Config

Each `key_config` has fields:

- `key_id`: 0
- `kem_id`: one of the KEMs in the table below
- `public_key`: server KEM public key, `Npk` bytes for that KEM
- `cipher_suites`: exactly one suite consisting of KDF=HKDF_SHA256 (0x0001) and AEAD=AES_256_GCM (0x0002)

Supported KEMs, in the order a client MUST prefer them:

| KEM | `kem_id` | `Npk` | `Nenc` | Reference |
| --- | --- | --- | --- | --- |
| MLKEM768-X25519 (X-Wing) | 0x647a | 1216 | 1120 | draft-ietf-hpke-pq |
| DHKEM(X25519, HKDF-SHA256) | 0x0020 | 32 | 32 | RFC 9180 |

Selection: a client parses configs in sequence from the start of the body. It stops at the end of the body, or at a config whose `kem_id` is not in the table, because the length of that config's `public_key` is then unknown; everything from that point on is ignored. Among the parsed configs the client uses the one whose KEM comes first in the table, and the first such config when several share a KEM. A client that knows a KEM's `Npk` but cannot use that KEM on the current platform parses past its configs and does not select them. Discovery is not authenticated by this protocol: an on-path attacker who can edit the body can remove or corrupt the hybrid config and leave a client on X25519. A client that requires MLKEM768-X25519, by policy or because its out-of-band key binding (Section 7.3) commits to a hybrid key, MUST fail with `UNSUPPORTED_SUITE` instead of selecting another KEM. A client that only implements X25519 therefore parses the first config and uses it, which is what every client did before MLKEM768-X25519 was added.

Every parsed config MUST advertise exactly one cipher suite. A client MUST reject the whole key configuration (`UNSUPPORTED_SUITE`) when a parsed config lists more than one cipher suite or a KDF or AEAD other than the ones above, and when no parsed config has a supported `kem_id`. A parsed config that is truncated or whose `public_key` is not a valid key for its KEM is `INVALID_KEY_CONFIG`. For MLKEM768-X25519 a valid key is one whose first 1184 bytes pass the ML-KEM-768 encapsulation key check of FIPS 203 Section 7.2 (every 12-bit coefficient below q = 3329); any 32-byte string is a valid X25519 key for this purpose. Clients MUST perform the ML-KEM check themselves when their library does not. No other suite is negotiated or accepted.

## 4. Protocol Messages

### 4.1 Request Headers

Clients MUST set:

- `Ehbp-Encapsulated-Key`: hex (lowercase, no prefix) of the HPKE encapsulated key used to derive the request encryption context; its length is the `Nenc` of the selected KEM (Section 3.2). Required if and only if the request body is encrypted (i.e., a non‑empty body is present).
- Body framing on the wire: on HTTP/1.1, an encrypted body is sent with `Transfer-Encoding: chunked` unless the total framed length is known in advance, in which case `Content-Length` MAY be sent instead; a message MUST NOT carry both. On HTTP/2 and HTTP/3, clients MUST NOT send `Transfer-Encoding`; the framed body is carried as the message body with or without `Content-Length`. Note: In browser environments, `Transfer-Encoding` cannot be set explicitly; the browser chooses the framing.

### 4.2 Response Headers

Servers MUST set for encrypted responses:

- `Ehbp-Response-Nonce`: hex (lowercase, no prefix) of the random nonce used in response key derivation. This MUST be exactly 32 bytes (64 hex characters), matching OHTTP's `max(Nn, Nk)` for AES-256-GCM.
- Body framing on the wire: the same rules as Section 4.1 apply to encrypted responses. Receivers MUST accept either `Transfer-Encoding: chunked` or `Content-Length` on HTTP/1.1 and MUST NOT require `Transfer-Encoding` on HTTP/2 or HTTP/3.

For plaintext responses corresponding to requests where `Ehbp-Encapsulated-Key` is absent, the server does NOT set any EHBP headers. The absence of `Ehbp-Response-Nonce` indicates the response is plaintext.

`Ehbp-Encapsulated-Key` and `Ehbp-Response-Nonce` are single-valued. A receiver MUST reject a message carrying more than one instance of either header (`INVALID_ENCAPSULATED_KEY` on the server, `DUPLICATE_RESPONSE_NONCE` on the client). Client stacks that coalesce repeated headers into one value (for example `fetch` and `URLSession`) observe a single value that is not valid hex of the required length and MUST treat it as invalid (`INVALID_RESPONSE_NONCE`).

### 4.3 Body Framing (Both Directions)

Encrypted bodies are framed as a sequence of chunks:

- Each chunk = `LEN(4 bytes, big-endian uint32)` || `CIPHERTEXT(LEN bytes)`; `LEN` counts ciphertext bytes only.
- `CIPHERTEXT` is produced by AEAD sealing under the single HPKE context for the message direction (AAD is empty). The sealer/opener pair is established once per body and reused for every chunk.
- A chunk length of zero MAY appear when the application performs an empty write. Receivers skip such chunks and continue parsing; a zero-length chunk is not authenticated, carries no meaning, and MUST NOT advance the sequence number (Section 4.4.1, step 5): sequence number `i` always names the i-th non-empty chunk.
- End of message is indicated by the end of the HTTP entity body; no special sentinel chunk is used.
- The maximum chunk length is 64 MiB (67,108,864 bytes of ciphertext). Senders MUST NOT emit a larger chunk; receivers MUST reject a length prefix above this maximum (`CHUNK_TOO_LARGE`) before allocating or reading the chunk.

Senders MUST produce the body as a stream: plaintext is sealed and emitted chunk by chunk as it is read, so that memory use is bounded by the chunk size rather than the body size, and a body of any length (including one whose length is not known in advance) can be sent. Senders SHOULD use chunks between 8 KiB and 64 KiB of plaintext; a sender MUST NOT buffer an entire body in order to seal it as a single chunk.

Receivers MUST read a 4‑byte length, then exactly that many ciphertext bytes, then open with the appropriate opener (HPKE for requests, derived AEAD for responses). Each chunk authenticates independently, in order, and a receiver MAY deliver a chunk's plaintext to the application as soon as that chunk has authenticated; plaintext delivered this way is an authentic prefix of the message. Once a chunk fails to authenticate, or the framing is violated, the receiver MUST deliver no further plaintext from that body (Section 5.4.1). An application that must not act on a prefix (for example one whose effect is not idempotent) reads the body to its end before acting.

### 4.4 Response Key Derivation

Response encryption uses keys derived from the request's HPKE context, providing cryptographic binding between request and response.

#### 4.4.1 Derivation Procedure

Both client and server derive response keys as follows:

The request HPKE context is established with:

```
enc, context = SetupBaseS(server_public_key, "ehbp request")
```

The derivation then follows OHTTP (RFC 9458) exactly:

1. **Export secret from HPKE context:**
   ```
   secret = context.Export("ehbp response", Nk)
   ```

   Where:
   - `context` is the HPKE context established above (opener on server, sealer on client)
   - `Nk` = 32 (AES-256 key size)

2. **Generate response nonce:**
   ```
   response_nonce = random(max(Nn, Nk))
   ```

   Where `max(Nn, Nk)` = max(12, 32) = 32 bytes for AES-256-GCM.

3. **Construct salt and derive PRK:**
   ```
   salt = concat(enc, response_nonce)
   prk = Extract(salt, secret)
   ```

4. **Derive AEAD key and nonce:**
   ```
   aead_key = Expand(prk, "key", Nk)
   aead_nonce = Expand(prk, "nonce", Nn)
   ```

   Where `Nk` = 32 and `Nn` = 12.

5. **Encrypt/decrypt using AES-256-GCM:**
   - The response body uses the same chunked framing as requests (Section 4.3)
   - Each chunk is encrypted with AES-256-GCM using `aead_key`
   - Nonce for chunk `i` is: `aead_nonce XOR i` (where `i` is zero-indexed)
   - AAD is empty

#### 4.4.2 Security Properties

This derivation ensures:
- Response keys are bound to the specific request (via `request_enc`)
- Only parties who participated in the request HPKE can derive response keys
- Each response has unique keys (via `response_nonce`)
- A MitM cannot derive response keys without the HPKE shared secret

## 5. Message Processing

### 5.1 Client

- Key acquisition: GET `/.well-known/hpke-keys` with Content-Type `application/ohttp-keys` and select a `key_config` as described in Section 3.2.
- Outbound request:

  - Encrypt the request body when a non-empty payload body is present. Establish an HPKE sealer to the server public key (Section 4.4.1) and stream‑encrypt using the chunk framing in Section 4.3, sealing and emitting chunks as the body is read rather than buffering it. Set `Ehbp-Encapsulated-Key` and carry the framed body as described in Section 4.1. Retain the HPKE sender context for response decryption.
  - When the request has no payload body, the request MUST be sent without `Ehbp-Encapsulated-Key` and the response will be unencrypted. See Section 7.4 for the security rationale. For an unknown-length source, decide from the first plaintext bytes or EOF before dispatch. A lower-level sender already committed to encryption MUST abort if the source produces no plaintext.
  - Clients that reconstruct the outbound request while encrypting (rather than mutating it in place) MUST preserve caller-supplied transport parameters — headers, cancellation, timeout, and credential/cookie and redirect policy — apart from the body-framing metadata EHBP manages (for example Content-Length) and the EHBP headers themselves. EHBP only seals the payload body; it does not alter how the request is otherwise transported.
- Inbound response:

  - For requests with encrypted bodies: Require `Ehbp-Response-Nonce` (subject to the error pass-through rule below); derive response keys using the procedure in Section 4.4 (using the retained HPKE sender context from the request). Stream-decrypt the chunked body using the derived AES-256-GCM key.
  - If `Ehbp-Response-Nonce` is present, the client decrypts the response regardless of HTTP status code, except a 3xx, which it fails (Section 5.3); servers encrypt error responses too whenever a receiver context was established (Section 5.2).
  - If `Ehbp-Response-Nonce` is invalid, or absent on a response with a 1xx or 2xx status code, the client MUST fail the request and MUST NOT treat the response body as authenticated application data. The client MAY parse plaintext error details only for diagnostics and recovery (Section 5.4), but this does not make the response trustworthy.
  - If `Ehbp-Response-Nonce` is absent on a response with a 4xx or 5xx status code, the client MAY pass the response through to the caller unchanged as an unauthenticated plaintext error (see Section 5.3 for the trust implications). Any session recovery token for that exchange (Section 6) MUST be treated as consumed.
  - For bodyless requests: The response is unencrypted. Process as a normal HTTP response.

### 5.2 Server

- Request handling:

  - The middleware checks for `Ehbp-Encapsulated-Key`. The server accepts both encrypted and plaintext requests.
  - If `Ehbp-Encapsulated-Key` is present, establish an HPKE opener using the server's private key (Section 4.4.1) and decrypt the body as a chunked stream (Section 4.3). The server retains the HPKE receiver context for response encryption. The server MAY hand each chunk's plaintext to the application as soon as it authenticates; it MUST NOT buffer the whole body merely to authenticate it first, so that bodies larger than memory can be processed.
  - A server that advertises several `key_config`s holds one private key per config and selects the key whose KEM has `Nenc` equal to the decoded length of `Ehbp-Encapsulated-Key`. The supported KEMs have distinct `Nenc` values (Section 3.2) and a server advertises at most one config per KEM (Section 3.1), so this selection is unambiguous, and the KEM is also bound into the HPKE key schedule, so a key that does not match fails to decapsulate.
  - If `Ehbp-Encapsulated-Key` is malformed or decapsulation fails, the server MUST reject the request before any application processing with the status in Section 5.4.2.
  - If a chunk fails to authenticate or the framing is invalid after application processing has begun, the server MUST stop delivering plaintext to the application at that chunk, and the exchange MUST NOT complete successfully: if the response has not started, the server responds with the status in Section 5.4.2; if it has, the server MUST abort the response so the client observes a transport-level failure rather than a complete message (on HTTP/1.1, close the connection without the terminating chunk; on HTTP/2 and HTTP/3, reset the stream).
  - Error status mapping: as defined in Section 5.4.2.
  - If `Ehbp-Encapsulated-Key` is absent, the request is passed through unchanged to the next handler. The response MUST also be plaintext and MUST not have `Ehbp-Response-Nonce` header.
  - Before invoking the handler or deriving response keys for a request carrying `Ehbp-Encapsulated-Key`, the server MUST open frames until it obtains at least one byte of plaintext. If the body ends first, reject it as a framing violation (400). Successfully opened empty frames advance the HPKE sequence normally.
  - If the request has no payload body and carries no encapsulated key, pass through unencrypted without setting any EHBP headers. The client knows it sent a bodyless request and will not attempt to decrypt the response. See Section 7.4 for the security rationale.
- Response handling:

  - If an HPKE receiver context was established from the request, generate a random 32-byte response nonce (matching OHTTP's `max(Nn, Nk)`), derive response keys using the procedure in Section 4.4, and stream-encrypt the response body with AES-256-GCM. Set `Ehbp-Response-Nonce` and carry the framed body as described in Section 4.2.
    - A response whose body is empty MUST still carry one chunk, sealing an empty plaintext, so that the client has something to authenticate (Section 5.3). A status that cannot carry a body (204, 205) therefore MUST NOT answer an encrypted request: the server sends 200 with an empty body in its place.
  - If no HPKE context was established (plaintext request or bodyless request), the response is sent as plaintext without any EHBP headers.

### 5.3 Mode Detection

The presence or absence of `Ehbp-Response-Nonce` in the response indicates whether EHBP encryption was used:

- `Ehbp-Response-Nonce` present → response body is encrypted
- `Ehbp-Response-Nonce` absent → response body is plaintext

Clients that send encrypted requests MUST verify `Ehbp-Response-Nonce` is present before treating a response body as authenticated application data:

- If the header is missing on a response with a 1xx or 2xx status code, the client MUST fail the request rather than falling back to reading plaintext. This prevents body substitution attacks where an attacker strips the nonce header and replaces the encrypted body with attacker-controlled plaintext.
- If the header is missing on a response with a 4xx or 5xx status code, the client MAY pass the response through to the caller unchanged. Such responses are typically produced by intermediaries (load balancers, CDNs, rate limiters) that reject or fail the request without it ever reaching the EHBP server. These bodies are unauthenticated: an on-path attacker can forge them, or strip the nonce header from a genuine encrypted error response and substitute arbitrary plaintext. Callers MUST treat pass-through error bodies as untrusted diagnostics and MUST NOT act on them as authenticated application data.

- If the response has a 3xx status code, the client MUST fail the request, whether or not the header is present, and MUST NOT follow the redirect. The `Location` of a redirect is not authenticated, and a followed redirect can replace the encrypted exchange with a bodyless request, which EHBP does not protect (Section 7.4): the answer to that request would be returned as the answer to the encrypted one.

- If the response has a 1xx or 2xx status code and the header is present, the client MUST fail the request unless at least one chunk of the body authenticates (`FRAMING_TRUNCATED`), and MUST NOT expose the response (its status, headers or body) to the application until one has. A chunk that seals an empty plaintext counts, and yields no data. The header alone proves nothing: any 32-byte value is accepted as a nonce, and a body with no chunks leaves nothing to check it against. A client that releases the response first lets an application act on a response that the server never sent. A 204 or 205 response cannot carry a chunk and MUST be failed.

The pass-through allowance applies only to 4xx and 5xx responses. A 1xx is not an error: the only one a client receives as a final response is 101, which hands the connection to another protocol; exchanges that claim success always fail closed without a valid nonce and an authenticated chunk.

### 5.4 Error Handling and Recovery

This section aligns EHBP error handling with OHTTP guidance and HPKE security considerations.

#### 5.4.1 Failure Classes

EHBP implementations MUST treat these as protocol failures:

- invalid `Ehbp-Encapsulated-Key` (format, length, or unsupported parameters)
- HPKE setup/decapsulation failure
- chunk framing violation
- a 1xx or 2xx response to an encrypted request in which no chunk authenticates (Section 5.3)
- AEAD authentication/decryption failure
- invalid `Ehbp-Response-Nonce`, or `Ehbp-Response-Nonce` missing from a 1xx or 2xx response, when an encrypted response is expected (a missing nonce on a 4xx or 5xx response is handled per Section 5.3 and is not a protocol failure)
- a 3xx response to an encrypted request

Implementations MUST fail closed: no plaintext fallback for encrypted exchanges and no decrypted data exposure after an authentication failure. Plaintext released before the failure, chunk by chunk as each authenticated (Section 4.3), is an authentic prefix and is not a failure of this rule; nothing from the failing chunk or any later chunk is ever released.

#### 5.4.2 HTTP Error Signaling

Servers MUST return HTTP status codes for request failures as follows:

- `400 Bad Request`: malformed encapsulated request (`Ehbp-Encapsulated-Key` not hex or not the `Nenc` of any advertised KEM), a chunk framing violation, or an AEAD authentication failure of a chunk after at least one earlier chunk of the same body authenticated. Once a chunk has authenticated the client's key is known to be correct, so a later failure is corruption or tampering, not a configuration problem.
- `422 Unprocessable Content`: key configuration mismatch: HPKE setup/decapsulation failure, or an AEAD authentication failure of the first chunk. The server cannot tell a stale client key from tampering at that point, and the client's recovery is the same: refresh the key configuration and retry (Section 5.4.3)
- `500 Internal Server Error`: server-side processing failure not attributable to client input

A 422 is only ever sent before any plaintext has been released to the application, so the client can replay safely (Section 5.4.3). A 400 or an aborted response for a later chunk means the application may already have acted on an authenticated prefix; whether to re-send is an application decision, not a protocol one.

For `422` key configuration mismatch responses, servers SHOULD use:

- `Content-Type: application/problem+json`
- JSON body with:
  - `"type": "urn:ietf:params:ehbp:error:key-config"`
  - `"title": "<human-readable summary>"`

This mirrors OHTTP key-management guidance while keeping EHBP-specific error typing.

#### 5.4.3 Key-Configuration Mismatch Recovery

On receiving a key-configuration mismatch (Section 5.4.2), the client knows the server rejected the request before any plaintext reached the application (Section 5.4.2 only signals 422 for setup or first-chunk failures). It is safe to:

1. Refresh server key configuration (e.g., by refetching `/.well-known/hpke-keys` or through a trusted out-of-band channel per Section 7.3).
2. Recreate the EHBP transport with the new key.
3. Re-send the original request.


#### 5.4.4 Side-Channel and Oracle Considerations

Error responses MUST NOT disclose fine-grained cryptographic failure causes (for example, whether decapsulation failed versus AEAD authentication failed). Implementations SHOULD use stable external error shapes/status families to reduce oracle risk.

For DHKEM implementations, developers SHOULD follow RFC 9180 guidance on implicit rejection to limit side-channel leakage from malformed public keys.

### 5.5 Error Classes

Every failure of a step this specification defines MUST be assigned exactly one of the
following classes. Transport and I/O failures outside those steps carry no class.
Implementations MUST expose the class programmatically and MUST format the
human-readable message as `<CODE>: <detail>`. The class is for the in-process caller
only: implementations MUST NOT send it on the wire. The 422 `application/problem+json`
type in Section 5.4.2 remains the only error signal a server emits. The list is
append-only; existing codes are never renamed or removed.

Implementations MUST expose the class as a typed value named after the code in the
language's own casing (`protocol.UnsupportedSuite`, `Code::UnsupportedSuite`,
`.unsupportedSuite`). Where the language's idiom is one exception type per class
(Python, JavaScript), the type is named after the code (`UnsupportedSuiteError`).

| Code | Side | Condition |
| --- | --- | --- |
| `INVALID_KEY_CONFIG` | client | Key config unparseable (truncated, bad public key, no suites) or discovery returned a non-2xx status or wrong media type |
| `UNSUPPORTED_SUITE` | client | No parsed key config has a supported KEM, or a parsed config has a KDF or AEAD other than those in Section 3.2, or more than one cipher suite |
| `INVALID_ENCAPSULATED_KEY` | server | `Ehbp-Encapsulated-Key` not hex, wrong length, or repeated; or absent where the server requires encryption (Section 5.2 pass-through is not a failure) |
| `HPKE_SETUP_FAILED` | both | HPKE setup, seal, export, or response key derivation failed |
| `MISSING_RESPONSE_NONCE` | client | `Ehbp-Response-Nonce` absent on a 1xx or 2xx response to an encrypted request |
| `UNEXPECTED_REDIRECT` | client | 3xx response to an encrypted request |
| `INVALID_RESPONSE_NONCE` | client | `Ehbp-Response-Nonce` not hex or not 32 bytes |
| `DUPLICATE_RESPONSE_NONCE` | client | More than one `Ehbp-Response-Nonce` header |
| `KEY_CONFIG_MISMATCH` | client | Server returned the Section 5.4.2 key-configuration problem response |
| `FRAMING_TRUNCATED` | both | Body ended inside a length prefix or ciphertext, or before an encrypted request yielded any plaintext or its 1xx or 2xx response authenticated any frame |
| `CHUNK_TOO_LARGE` | both | Frame length prefix exceeds the receiver's maximum; rejected before allocation |
| `AEAD_DECRYPT_FAILED` | both | AEAD authentication failed for a frame |
| `SEQUENCE_OVERFLOW` | both | Frame sequence number exhausted |
| `INVALID_TOKEN` | client | Session recovery token JSON malformed, missing a field, `exported_secret` not 32 bytes, or `request_enc` not the `Nenc` of a supported KEM (Section 6.1) |
| `INVALID_INPUT` | client | Caller misuse: reserved header set, cross-origin URL, credentials in URL, malformed primitive input |

## 6. Session Recovery Tokens (Optional)

Clients MAY extract a **session recovery token** from the HPKE sender context after encrypting a request. This token contains the minimal cryptographic material needed to derive response decryption keys (Section 4.4) without retaining the live HPKE context, enabling response decryption in a different process or session than the one that sent the request. For example, a client can persist the token before issuing a long-running request so that the response can be decrypted even if the original process is interrupted.

An implementation that offers session recovery tokens MUST make the token obtainable as soon as the request body has been encrypted and before the request is sent, so that it can be persisted ahead of the interruption window described above. This applies to every request path the implementation offers, streaming or not: any path that encrypts a body MUST publish its token.

### 6.1 Token Structure

A session recovery token consists of:

- `exported_secret`: `context.Export("ehbp response", Nk)` — the HPKE export secret.
- `request_enc`: the HPKE encapsulated key (`enc`) from the request, `Nenc` bytes for the request's KEM (Section 3.2).

### 6.1.1 JSON Serialization

When serialized to JSON (for storage or cross-language interchange), both fields MUST be encoded as **lowercase hex strings**:

```json
{
  "exportedSecret": "ab01cd...",
  "requestEnc": "ef23ab..."
}
```


### 6.2 Response Decryption with a Token

To decrypt a response using a session recovery token:

1. Read the `Ehbp-Response-Nonce` header from the response (Section 4.2).
2. Derive response keys using the procedure in Section 4.4, substituting the token's `exported_secret` for the HPKE export and the token's `request_enc` for `enc`.
3. Decrypt the response body using the derived AES-256-GCM key and the chunked framing in Section 4.3.

### 6.2.1 Incremental Recovery, Replay, and Tailing

Recovery decryption MAY be performed incrementally as encrypted response bytes
arrive. An incremental decryptor:

- MUST use the original `Ehbp-Response-Nonce` associated with the response.
- MUST begin the frame sequence number at zero and increment it only after
  successfully authenticating a non-empty frame.
- MUST buffer incomplete framing and MUST emit a frame's plaintext only after
  that complete frame has been authenticated.
- MUST reject an end-of-stream that leaves a partial length prefix or partial
  encrypted frame.

Authenticated emission establishes only that the emitted frames are valid
prefixes of the response. Application-level completion (for example an SSE
terminal event or a complete JSON document) MUST be established separately;
transport EOF alone does not prove that the application response is complete.

If recovery reconnects to a server that replays and then tails the response,
the encrypted response MUST be replayed from the first frame and the client
MUST restart decryption at sequence number zero with the original response
nonce. EHBP does not support resuming from an arbitrary ciphertext or plaintext
byte offset. A client MAY suppress already-delivered application data after
authenticating the replayed frames, but it MUST still process those frames from
sequence number zero.

### 6.3 Security Considerations for Tokens

- A session recovery token is equivalent in power to the ability to decrypt a single response. It MUST be treated as sensitive key material.
- Tokens are scoped to a single request-response exchange. Each encrypted request produces a unique token; tokens cannot be reused across requests.
- A token is considered consumed once the corresponding exchange has ended, whatever the outcome: the response has been fully decrypted; the caller closed its body before EOF; a new request supersedes it; the response was passed through unauthenticated (Section 5.1); the server returned a key-configuration problem (Section 5.4.2); or the exchange failed with a transport error or a protocol failure (Section 5.4.1), including a body that stopped authenticating mid-stream. Implementations MUST immediately discard all copies of a consumed token that they hold, so no live key material outlives the exchange it belongs to. A client that wants to recover a response after an interruption therefore persists the token before sending the request (Section 6), not after a failure. Tokens that have not yet been consumed SHOULD be stored for the minimum duration necessary for recovery; long-lived storage increases the window of exposure if the storage is compromised.

## 7. Security Considerations

### 7.1 Request-Response Binding

EHBP derives each response key from its request’s HPKE context. Within that exchange it provides the protections below. Authorization of the caller requires the application binding described in Section 7.4.

- **Response interception:** A MitM cannot decrypt responses without the request's HPKE shared secret
- **Response forgery:** A MitM cannot create valid encrypted responses
- **Response swapping:** Responses cannot be replayed or swapped between different requests

### 7.2 Scope of Protection

- EHBP encrypts HTTP bodies only. HTTP headers remain in cleartext.
- Request encryption uses a fresh HPKE setup per HTTP exchange; response encryption uses keys derived from the request context.
- Streaming frame lengths (4‑byte prefixes) reveal ciphertext chunk sizes and boundaries.

### 7.3 Keys and Suites

- Private keys MUST be protected and never transmitted.
- Public keys SHOULD be distributed and verified via a trusted channel. Where keys are bound out of band (for example by a remote attestation that commits to the server's EHBP key), the binding MUST cover every advertised `key_config`, a client MUST NOT select a config whose key it cannot verify, and a client whose binding commits to a hybrid key MUST fail rather than fall back to X25519 when that config is missing; otherwise an on-path attacker can substitute a key for the KEM the client prefers or strip the hybrid config. A client configured directly with a public key from such a channel uses the KEM that key's length implies (Section 3.2) and does not consult discovery; the selection rule of Section 3.2 governs discovery, not a key the caller already trusts.
- Key configurations SHOULD be rotated periodically; clients may cache the advertised `key_config` until rotated.
- The reference implementation supports the KEMs MLKEM768-X25519 and DHKEM(X25519, HKDF-SHA256) with KDF HKDF_SHA256 and AEAD AES_256_GCM; AAD is empty for all seals/opens. MLKEM768-X25519 is a PQ/T hybrid: its shared secret stays as strong as X25519 alone if ML-KEM is broken, and vice versa.
- Transition to MLKEM768-X25519: while clients that only implement X25519 are still supported, servers advertise the X25519 config first and the MLKEM768-X25519 config second; clients that implement both pick MLKEM768-X25519 (Section 3.2). Once no supported client lacks MLKEM768-X25519, servers drop the X25519 config and clients treat a body with no supported KEM as `UNSUPPORTED_SUITE`.
- EHBP implementations MUST ensure HPKE keys are not reused in other protocols that use the same HPKE context labels and framing semantics.
- Protocols that reuse EHBP framing MUST use distinct HPKE `info`/export labels to ensure key diversity and avoid cross-protocol key reuse.

### 7.4 Bodyless Requests

EHBP does not support encrypted responses for requests without a payload body (e.g., GET, HEAD, DELETE, OPTIONS without a body). Such requests pass through unencrypted.

The client sends a bodyless request without an encapsulated key and expects a plaintext response. A server receiving a key must enforce the nonempty plaintext requirement in Section 5.2. Empty responses to encrypted requests follow the separate rule in Section 5.3.

EHBP uses HPKE Base mode. Opening a request frame establishes that it belongs to the supplied encapsulation. Sender identity and HTTP credentials are outside that guarantee. An intermediary with access to a bearer header can initiate its own exchange using that credential if the application authorizes from the header alone. A predictable placeholder body provides no additional authorization.

Applications that return confidential data must bind authorization to the request, for example by verifying a request-specific proof inside the sealed body, or authenticate the caller through an end-to-end channel. See Section 7.5 and RFC 9180 Section 9.8.

### 7.5 Limitations

An intermediary that carries EHBP traffic can do the following without any key. Applications that need protection against them must provide it themselves.

- **Change everything outside the body.** The method, URL, request headers, response status and response headers are neither encrypted nor bound to the sealed body. A sealed request can be delivered to a different path or with different headers, including different credentials, and a response can be given a different status. An authenticated chunk shows only that the server answered this request; it does not authenticate the status, so a genuine sealed error response can be relabelled as a success. Do not treat any of them as coming from the peer.
- **Replay a request.** A sealed request is accepted each time it is delivered. Operations that must not run twice need their own replay protection.
- **Cut a body short.** A message ends where the HTTP body ends (Section 4.3), so a request or response truncated at a chunk boundary is a valid, shorter message. Clients only require that a successful response carries one authenticated chunk (Section 5.3). Use a format that fails when incomplete, or an application-level end marker.
- **Answer with an unauthenticated error.** A 4xx or 5xx response without a nonce may be passed through (Section 5.3) and may be forged.
- **Observe sizes and timing.** Chunk lengths are visible and nothing is padded. When a server writes one chunk per unit of output, such as a token of generated text, the length of every unit is revealed.
- **Read or answer anything that is not a sealed body.** Requests without a body (Section 7.4), protocol upgrades such as WebSocket, and CONNECT tunnels are outside EHBP.
- **Drop, delay or reorder exchanges.**

EHBP does not support forward secrecy.

## 8. References

- RFC 9180: Hybrid Public Key Encryption (HPKE)
- RFC 9458: Oblivious HTTP (for `application/ohttp-keys` `key_config` format)
- draft-ietf-hpke-pq: Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE (MLKEM768-X25519, `kem_id` 0x647a)

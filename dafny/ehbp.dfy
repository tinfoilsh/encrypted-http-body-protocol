// EHBP protocol core: the verified logic every SDK shares.
//
// No crypto and no I/O live here: the codes, constants, key configuration,
// token, response classifier and origin rules every SDK shares; the generic
// byte, hex, UTF-8, JSON and HKDF helpers are the kit under kit/. The exchange itself is the event-driven driver of ehbp_events.dfy;
// what a language keeps by hand is docs/ports.md. Error codes
// mirror docs/errors.md.
include "std/Wrappers.dfy"
include "std/BoundedInts.dfy"
include "kit/Bytes.dfy"
include "kit/Hex.dfy"

module EHBP {
  // Option, Result and the fixed-width integers (bytes = seq<uint8>) are the
  // Dafny standard library's, vendored verbatim under std/.
  import opened Std.Wrappers
  import opened Std.BoundedInts
  // Big-endian integers, ASCII bytes and hex are the kit's (kit/README.md).
  import opened Kit.Bytes
  import opened Kit.Hex

  /** A 32-byte X25519 public key (SPEC 3.2). */
  type PublicKey = b: bytes | |b| == 32 witness seq(32, i => 0)

  /** Checks a public key handed in from outside the core: 32 bytes, else INVALID_KEY_CONFIG (SPEC 3.2). */
  function CheckPublicKey(b: bytes): Result<PublicKey, Fault>
  {
    if |b| == 32 then var key: PublicKey := b; Success(key) else Failure(Fault(InvalidKeyConfig, "public key must be 32 bytes"))
  }

  /** The error classes of SPEC 5.5, plus Transport for what SPEC 5.5 leaves to the native side: an I/O failure
      with no protocol meaning (the shim keeps the cause), and the glue's own misuse of the machine (an event no
      phase consumes, "unexpected event"), a bug in the port rather than a protocol failure. */
  datatype Code =
    | InvalidKeyConfig
    | UnsupportedSuite
    | InvalidEncapsulatedKey
    | HpkeSetupFailed
    | MissingResponseNonce
    | UnexpectedRedirect
    | InvalidResponseNonce
    | DuplicateResponseNonce
    | KeyConfigMismatch
    | FramingTruncated
    | ChunkTooLarge
    | AeadDecryptFailed
    | SequenceOverflow
    | InvalidToken
    | InvalidInput
    // A native I/O failure with no protocol meaning, or the glue's own misuse of the machine.
    | Transport

  /** The canonical string every SDK exposes for a code (SPEC 5.5); empty for Transport, which has none. */
  function CodeString(c: Code): string
  {
    match c
    case InvalidKeyConfig => "INVALID_KEY_CONFIG"
    case UnsupportedSuite => "UNSUPPORTED_SUITE"
    case InvalidEncapsulatedKey => "INVALID_ENCAPSULATED_KEY"
    case HpkeSetupFailed => "HPKE_SETUP_FAILED"
    case MissingResponseNonce => "MISSING_RESPONSE_NONCE"
    case UnexpectedRedirect => "UNEXPECTED_REDIRECT"
    case InvalidResponseNonce => "INVALID_RESPONSE_NONCE"
    case DuplicateResponseNonce => "DUPLICATE_RESPONSE_NONCE"
    case KeyConfigMismatch => "KEY_CONFIG_MISMATCH"
    case FramingTruncated => "FRAMING_TRUNCATED"
    case ChunkTooLarge => "CHUNK_TOO_LARGE"
    case AeadDecryptFailed => "AEAD_DECRYPT_FAILED"
    case SequenceOverflow => "SEQUENCE_OVERFLOW"
    case InvalidToken => "INVALID_TOKEN"
    case InvalidInput => "INVALID_INPUT"
    case Transport => ""
  }

  /** Every code the SDKs expose, in the order of docs/errors.md. */
  const Codes: seq<Code> := [InvalidKeyConfig, UnsupportedSuite, InvalidEncapsulatedKey, HpkeSetupFailed,
    MissingResponseNonce, UnexpectedRedirect, InvalidResponseNonce, DuplicateResponseNonce, KeyConfigMismatch,
    FramingTruncated, ChunkTooLarge, AeadDecryptFailed, SequenceOverflow, InvalidToken, InvalidInput]

  /** No two codes share a string. */
  lemma CodeStringsAreDistinct()
    ensures forall i, j :: 0 <= i < j < |Codes| ==> CodeString(Codes[i]) != CodeString(Codes[j])
  {}

  /** What a failed Result carries: a code and a message (Result<T, Fault> is Success(value) |
      Failure(Fault(code, message))). */
  datatype Fault = Fault(code: Code, message: string)

  // ---------------------------------------------------------------------------
  // Constants (SPEC 3.2, 4.1, 4.3, 4.4).

  /** The KEM identifier of DHKEM(X25519, HKDF-SHA256), the only KEM accepted (SPEC 3.2). */
  const KemX25519: uint16 := 0x0020

  /** The KDF identifier of HKDF-SHA256, the only KDF accepted (SPEC 3.2). */
  const KdfHkdfSha256: uint16 := 0x0001

  /** The AEAD identifier of AES-256-GCM, the only AEAD accepted (SPEC 3.2). */
  const AeadAes256Gcm: uint16 := 0x0002

  /** The X25519 public key length, 32. */
  const PublicKeyLength: nat := 32

  /** The encapsulated key length, 32 (SPEC 4.1). */
  const RequestEncLength: nat := 32

  /** The exported secret length Nk, 32 (SPEC 4.4.1). */
  const ExportLength: nat := 32

  /** The response nonce length max(Nn, Nk), 32 (SPEC 4.4.1). */
  const ResponseNonceLength: nat := 32

  /** The AES-256 key length Nk, 32 (SPEC 4.4.1). */
  const KeyLength: nat := 32

  /** The AES-GCM nonce length Nn, 12 (SPEC 4.4.1). */
  const NonceLength: nat := 12

  /** The info of the request's HPKE context (SPEC 4.4.1). */
  const HpkeRequestInfo: string := "ehbp request"

  /** The export context of the response secret (SPEC 4.4.1). */
  const ExportLabel: string := "ehbp response"

  /** The info of the AEAD key expansion (SPEC 4.4.1). */
  const ResponseKeyLabel: string := "key"

  /** The info of the AEAD nonce expansion (SPEC 4.4.1). */
  const ResponseNonceLabel: string := "nonce"

  /** The request header carrying the encapsulated key as hex (SPEC 4.1). */
  const EncapsulatedKeyHeader: string := "Ehbp-Encapsulated-Key"

  /** The response header carrying the response nonce as hex (SPEC 4.2). */
  const ResponseNonceHeader: string := "Ehbp-Response-Nonce"

  /** The discovery path (SPEC 3.1). */
  const KeysPath: string := "/.well-known/hpke-keys"

  /** The media type a discovery response must carry (SPEC 3.1). */
  const KeysMediaType: string := "application/ohttp-keys"

  /** The media type of a 422 problem document (SPEC 5.4.2). */
  const ProblemJsonMediaType: string := "application/problem+json"

  /** The problem type that names a key-configuration mismatch (SPEC 5.4.2). */
  const KeyConfigProblemType: string := "urn:ietf:params:ehbp:error:key-config"

  /** The message of a KEY_CONFIG_MISMATCH whose problem document has no title. */
  const DefaultKeyConfigTitle: string := "key configuration mismatch"

  /** The largest ciphertext a frame may carry, 64 MiB; a length prefix above it is rejected before any
      allocation (SPEC 4.3). */
  const MaxChunkBytes: uint32 := 64 * 1024 * 1024

  /** Plaintext sealed per request frame, 64 KiB (SPEC 4.3 asks for 8 to 64 KiB). */
  const RequestFrameBytes: uint32 := 65536

  /** A 422 body larger than this (64 KiB) is not a key-config problem (SPEC 5.4.2). */
  const MaxProblemBytes: nat := 64 * 1024

  /** The most a key config can take: 37 bytes plus a uint16 of suites (SPEC 3.1). */
  const MaxKeyConfigBytes: nat := 37 + 65535

  /** Reads returning no bytes and no end before the source is reported rather than waited on. */
  const MaxEmptyReads: nat := 100

  // ---------------------------------------------------------------------------
  // String helpers.

  /** c lowered if it is an ASCII capital, else c. */
  function LowerChar(c: char): char
  {
    if 'A' <= c <= 'Z' then (c as int + 32) as char else c
  }

  /** s with its ASCII capitals lowered. */
  function Lower(s: string): string
    ensures |Lower(s)| == |s|
  {
    seq(|s|, i requires 0 <= i < |s| => LowerChar(s[i]))
  }

  /** Holds when a and b are equal up to ASCII case. */
  predicate EqualFold(a: string, b: string) { Lower(a) == Lower(b) }

  /** Holds for a space or a tab. */
  predicate IsSpace(c: char) { c == ' ' || c == '\t' }

  /** s without leading spaces and tabs. */
  function TrimLeft(s: string): string
    decreases |s|
  {
    if |s| > 0 && IsSpace(s[0]) then TrimLeft(s[1..]) else s
  }

  /** s without trailing spaces and tabs. */
  function TrimRight(s: string): string
    decreases |s|
  {
    if |s| > 0 && IsSpace(s[|s| - 1]) then TrimRight(s[..|s| - 1]) else s
  }

  /** s without leading or trailing spaces and tabs. */
  function Trim(s: string): string { TrimRight(TrimLeft(s)) }

  /** s up to the first sep, or all of s. */
  function Before(s: string, sep: char): string
  {
    BeforeFrom(s, sep, 0)
  }

  /** Helper for Before: the search from index i. */
  function BeforeFrom(s: string, sep: char, i: nat): string
    requires i <= |s|
    decreases |s| - i
  {
    if i == |s| || s[i] == sep then s[..i] else BeforeFrom(s, sep, i + 1)
  }

  /** The media type of a Content-Type value: before the first ';', trimmed, lowercased (SPEC 3.1, 5.4.2). */
  function MediaType(contentType: string): string { Lower(Trim(Before(contentType, ';'))) }

  /** Holds when contentType is present and its media type is want, compared case-insensitively. */
  predicate HasMediaType(contentType: Option<string>, want: string)
  {
    contentType.Some? && MediaType(contentType.value) == Lower(want)
  }

  // ---------------------------------------------------------------------------
  // Nonce: nonce = nonceBase XOR seq, seq big-endian in the last 8 bytes.

  /** The AEAD nonce of frame seqNo: nonceBase XOR seqNo, seqNo big-endian in the last eight bytes (SPEC 4.4.1
      step 5); requires a 12-byte base. Indices are fixed-width because a comprehension over nat costs a big
      integer per element in the compiled runtimes, and this runs once per frame. */
  function ComputeNonce(nonceBase: bytes, seqNo: uint64): bytes
    requires |nonceBase| == NonceLength
    ensures |ComputeNonce(nonceBase, seqNo)| == NonceLength
  {
    seq(NonceLength, i requires 0 <= i < NonceLength =>
      var j := i as uint32;
      if j < 4 then nonceBase[j] else ((nonceBase[j] as bv8) ^ (ByteAt(seqNo, 11 - j) as bv8)) as uint8)
  }

  /** ComputeNonce for callers outside the core: a base that is not 12 bytes is INVALID_INPUT. */
  function NonceFor(nonceBase: bytes, seqNo: uint64): Result<bytes, Fault>
  {
    if |nonceBase| != NonceLength then Failure(Fault(InvalidInput, "nonce base must be 12 bytes"))
    else Success(ComputeNonce(nonceBase, seqNo))
  }

  // ---------------------------------------------------------------------------
  // Key config (RFC 9458 application/ohttp-keys), SPEC 3.2.
  //
  // Layout: key_id(1) kem_id(2) public_key(32) suites_len(2) {kdf_id(2) aead_id(2)}*
  // Bytes after the first config are ignored (SPEC 3.1).

  /** Holds for a KDF identifier Go's crypto/hpke knows (0x0001 to 0x0003). */
  predicate KnownKdf(id: uint16) { id == 0x0001 || id == 0x0002 || id == 0x0003 }

  /** Holds for an AEAD identifier Go's crypto/hpke knows (0x0001 to 0x0003). */
  predicate KnownAead(id: uint16) { id == 0x0001 || id == 0x0002 || id == 0x0003 }

  /** The public key of the first key config in data (RFC 9458 application/ohttp-keys, SPEC 3.2): KEM X25519 and
      exactly one suite, HKDF-SHA256 with AES-256-GCM; bytes after the first config are ignored (SPEC 3.1). A
      truncated config is INVALID_KEY_CONFIG, any other suite UNSUPPORTED_SUITE. */
  function ParseConfig(data: bytes): Result<bytes, Fault>
    ensures ParseConfig(data).Success? ==> |ParseConfig(data).value| == PublicKeyLength
  {
    if |data| < 3 then Failure(Fault(InvalidKeyConfig, "invalid config"))
    else if U16(data, 1) != KemX25519 then Failure(Fault(UnsupportedSuite, "unsupported KEM"))
    else if |data| < 3 + PublicKeyLength + 2 then Failure(Fault(InvalidKeyConfig, "invalid config"))
    else
      var pk := data[3 .. 3 + PublicKeyLength];
      var suitesLen := U16(data, 3 + PublicKeyLength) as nat;
      var start := 3 + PublicKeyLength + 2;
      if |data| < start + suitesLen then Failure(Fault(InvalidKeyConfig, "invalid config"))
      else
        match ParseSuites(data[start .. start + suitesLen])
        case Failure(Fault(code, message)) => Failure(Fault(code, message))
        case Success(suites) =>
          if |suites| == 0 then Failure(Fault(InvalidKeyConfig, "no cipher suites found in config"))
          else if |suites| != 1 then Failure(Fault(UnsupportedSuite, "expected exactly one cipher suite"))
          else if suites[0] != (KdfHkdfSha256, AeadAes256Gcm) then Failure(Fault(UnsupportedSuite, "unsupported cipher suite"))
          else Success(pk)
  }

  /** The (kdf, aead) pairs of a suites list. An unknown identifier fails as soon as it is read, a
      known-but-wrong one only after the whole list parsed; the order shows only when a later suite is
      incomplete, and the Go reference behaves this way. */
  function ParseSuites(s: bytes): Result<seq<(uint16, uint16)>, Fault>
  {
    ParseSuitesFrom(s, 0, [])
  }

  /** Helper for ParseSuites: the pairs from offset i. */
  function ParseSuitesFrom(s: bytes, i: nat, acc: seq<(uint16, uint16)>): Result<seq<(uint16, uint16)>, Fault>
    requires i <= |s|
    decreases |s| - i
  {
    if i == |s| then Success(acc)
    else if |s| - i < 4 then Failure(Fault(InvalidKeyConfig, "invalid config"))
    else
      var kdf := U16(s, i);
      var aead := U16(s, i + 2);
      if !KnownKdf(kdf) then Failure(Fault(UnsupportedSuite, "invalid KDF"))
      else if !KnownAead(aead) then Failure(Fault(UnsupportedSuite, "invalid AEAD"))
      else ParseSuitesFrom(s, i + 4, acc + [(kdf, aead)])
  }

  /** The key config advertising publicKey with the one supported suite (SPEC 3.2). */
  function MarshalConfig(publicKey: bytes): Result<bytes, Fault>
  {
    if |publicKey| != PublicKeyLength then Failure(Fault(InvalidKeyConfig, "invalid public key"))
    else Success([0] + BE16(KemX25519) + publicKey + BE16(4) + BE16(KdfHkdfSha256) + BE16(AeadAes256Gcm))
  }

  /** Parsing what MarshalConfig wrote gives the key back. */
  lemma MarshalParseRoundTrip(pk: bytes)
    requires |pk| == PublicKeyLength
    ensures ParseConfig(MarshalConfig(pk).value) == Success(pk)
  {
    var cfg := MarshalConfig(pk).value;
    assert cfg[3 .. 3 + PublicKeyLength] == pk;
    var suites := cfg[37 .. 41];
    assert suites == [0, 1, 0, 2];
    assert U16(suites, 0) == KdfHkdfSha256 && U16(suites, 2) == AeadAes256Gcm;
    assert KnownKdf(KdfHkdfSha256) && KnownAead(AeadAes256Gcm);
    assert [] + [(KdfHkdfSha256, AeadAes256Gcm)] == [(KdfHkdfSha256, AeadAes256Gcm)];
    assert ParseSuitesFrom(suites, 0, []) == ParseSuitesFrom(suites, 4, [(KdfHkdfSha256, AeadAes256Gcm)]);
    assert ParseSuitesFrom(suites, 4, [(KdfHkdfSha256, AeadAes256Gcm)]) == Success([(KdfHkdfSha256, AeadAes256Gcm)]);
  }

  // ---------------------------------------------------------------------------
  // Session recovery token (SPEC 6.1.1). JSON parsing is native; the fields
  // are validated here.

  /** The session recovery token (SPEC 6.1): the exported secret and the request's encapsulated key. */
  datatype Token = Token(exportedSecret: bytes, requestEnc: bytes)

  /** Holds when both token fields are 32 bytes. */
  predicate ValidToken(t: Token) { |t.exportedSecret| == ExportLength && |t.requestEnc| == RequestEncLength }

  /** The token from the two hex fields of its JSON document (SPEC 6.1.1); a missing, non-hex or wrong-length
      field is INVALID_TOKEN. */
  function ValidateTokenFields(exportedSecretHex: Option<string>, requestEncHex: Option<string>): Result<Token, Fault>
    ensures ValidateTokenFields(exportedSecretHex, requestEncHex).Success? ==> ValidToken(ValidateTokenFields(exportedSecretHex, requestEncHex).value)
  {
    if exportedSecretHex.None? || requestEncHex.None? then Failure(Fault(InvalidToken, "token field missing"))
    else
      match (DecodeHex(exportedSecretHex.value), DecodeHex(requestEncHex.value))
      case (Some(secret), Some(enc)) =>
        if |secret| != ExportLength || |enc| != RequestEncLength then Failure(Fault(InvalidToken, "token field has wrong length"))
        else Success(Token(secret, enc))
      case _ => Failure(Fault(InvalidToken, "token field is not hex"))
  }

  // ---------------------------------------------------------------------------
  // Body framing (SPEC 4.3): frames of uint32 big-endian length then ciphertext.

  /** One frame on the wire (SPEC 4.3): the ciphertext length as a big-endian uint32, then the ciphertext. */
  function Frame(ciphertext: bytes): bytes
    requires |ciphertext| < 0x1_0000_0000
  {
    BE32(|ciphertext| as uint32) + ciphertext
  }

  /** A decoded frame: its sequence number (assigned by the decoder, not on the wire) and its ciphertext. */
  datatype Framed = Framed(seqNo: uint64, ciphertext: bytes)

  // ---------------------------------------------------------------------------
  // Classification (SPEC 3.1, 5.1, 5.3, 5.4.2). Pure functions over what the
  // transport observed; the port never decides anything here.

  /** Every header as the stack presents it, as (name, value) pairs; a coalescing stack presents one joined
      value for a repeated header (SPEC 4.2). */
  type Headers = seq<(string, string)>

  /** The values of every header named name, matched case-insensitively, in order. */
  function HeaderValues(headers: Headers, name: string): seq<string>
  {
    HeaderValuesFrom(headers, name, 0, [])
  }

  /** Helper for HeaderValues: the values from index i. */
  function HeaderValuesFrom(headers: Headers, name: string, i: nat, acc: seq<string>): seq<string>
    requires i <= |headers|
    decreases |headers| - i
  {
    if i == |headers| then acc
    else HeaderValuesFrom(headers, name, i + 1, if EqualFold(headers[i].0, name) then acc + [headers[i].1] else acc)
  }

  /** The first value of the header named name, if any. */
  function FirstHeader(headers: Headers, name: string): Option<string>
  {
    var values := HeaderValues(headers, name);
    if |values| == 0 then None else Some(values[0])
  }

  /** What the transport observed about a response: the status, the headers, and whether the stack followed a
      redirect on its own before the core saw the result. */
  datatype Head = Head(status: int, headers: Headers, redirected: bool)

  /** What to do with a response: Passthrough as is; Decrypt with this nonce (requireFrame: a success must carry
      a frame); NeedProblemBody, read a bounded 422 body before deciding; Refuse with a code. */
  datatype Disposition =
    | Passthrough
    | Decrypt(nonce: bytes, requireFrame: bool)
    // A 422 problem document must be read (bounded) before deciding.
    | NeedProblemBody
    | Refuse(code: Code, message: string)

  /** Holds for 204 and 205, which cannot carry a frame (SPEC 5.3). */
  predicate BodylessSuccess(status: int) { status == 204 || status == 205 }

  /** The disposition of a response head (SPEC 3.1, 5.1, 5.3, 5.4.2): a plaintext request passes through; a
      redirect, a missing, repeated, empty, non-hex or wrong-length nonce, or a bodyless success is refused; a
      422 problem document is read first; any other 4xx or 5xx without a nonce passes through. */
  function Classify(encrypted: bool, head: Head): Disposition
  {
    var nonces := HeaderValues(head.headers, ResponseNonceHeader);
    if !encrypted then Passthrough
    // SPEC 5.3: a redirect is refused with or without a nonce and never followed.
    else if head.redirected || (300 <= head.status < 400) then Refuse(UnexpectedRedirect, "redirect in response to an encrypted request")
    else if |nonces| == 0 then
      if head.status < 400 then Refuse(MissingResponseNonce, "missing " + ResponseNonceHeader + " header")
      else if head.status == 422 && HasMediaType(FirstHeader(head.headers, "Content-Type"), ProblemJsonMediaType) then NeedProblemBody
      else Passthrough
    else if |nonces| > 1 then Refuse(DuplicateResponseNonce, "duplicate response nonce")
    else if nonces[0] == "" then Refuse(InvalidResponseNonce, "empty response nonce")
    else
      match DecodeHex(nonces[0])
      case None => Refuse(InvalidResponseNonce, "response nonce is not hex")
      case Some(nonce) =>
        if |nonce| != ResponseNonceLength then Refuse(InvalidResponseNonce, "response nonce has wrong length")
        // SPEC 5.1: header validation first, then the bodyless-status rule.
        else if BodylessSuccess(head.status) then Refuse(FramingTruncated, "status cannot carry an authenticated frame")
        else Decrypt(nonce, head.status < 400)
  }

  /** The disposition once a 422 problem document has been read (SPEC 5.4.2): KEY_CONFIG_MISMATCH with its title
      when the type matches, else Passthrough. */
  function ClassifyProblem(oversized: bool, isObject: bool, typeValue: Option<string>, title: Option<string>): Disposition
  {
    if oversized || !isObject || typeValue != Some(KeyConfigProblemType) then Passthrough
    else Refuse(KeyConfigMismatch, if title.Some? && title.value != "" then title.value else DefaultKeyConfigTitle)
  }

  /** Accepts a discovery response only when it is a 200 with the keys media type and no redirect (SPEC 3.1). */
  function ClassifyDiscovery(head: Head): Result<(), Fault>
  {
    if head.redirected || head.status != 200 then Failure(Fault(InvalidKeyConfig, "discovery returned a non-200 status"))
    else if !HasMediaType(FirstHeader(head.headers, "Content-Type"), KeysMediaType) then Failure(Fault(InvalidKeyConfig, "discovery returned the wrong media type"))
    else Success(())
  }

  /** The validated origin requests must target: scheme, host and port, lowercased. */
  datatype Origin = Origin(scheme: string, host: string, port: int)

  /** 443 for https, else 80. */
  function DefaultPort(scheme: string): int { if Lower(scheme) == "https" then 443 else 80 }

  /** The origin of the URL parts the shim parsed: http or https, a host, no userinfo, a port of 0 to 65535 or
      the default port when none is given; else INVALID_INPUT. */
  function MakeOrigin(scheme: string, host: string, port: Option<int>, hasUserinfo: bool): (r: Result<Origin, Fault>)
    ensures r.Success? ==> 0 <= r.value.port <= 65535
  {
    var s := Lower(scheme);
    if s != "http" && s != "https" then Failure(Fault(InvalidInput, "base URL must include an HTTP origin"))
    else if host == "" then Failure(Fault(InvalidInput, "base URL must include an HTTP origin"))
    else if hasUserinfo then Failure(Fault(InvalidInput, "base URL must not include credentials"))
    else if port.Some? && !(0 <= port.value <= 65535) then Failure(Fault(InvalidInput, "base URL port must be 0 to 65535"))
    else Success(Origin(s, Lower(host), if port.Some? then port.value else DefaultPort(s)))
  }

  /** Holds when scheme, host and port agree. */
  predicate SameOrigin(a: Origin, b: Origin) { a.scheme == b.scheme && a.host == b.host && a.port == b.port }

  /** Holds for a header the caller may not set: the two protocol headers and Host (SPEC 5.1). */
  predicate ReservedHeader(name: string)
  {
    EqualFold(name, EncapsulatedKeyHeader) || EqualFold(name, ResponseNonceHeader) || EqualFold(name, "Host")
  }

  /** Holds for Content-Length and Transfer-Encoding, which belong to the implementation (SPEC 5.1). */
  predicate FramingHeader(name: string) { EqualFold(name, "Content-Length") || EqualFold(name, "Transfer-Encoding") }

  /** The SPEC 5.1 request guards: the target parses, is the configured origin, and no header is reserved; else
      INVALID_INPUT. */
  function ValidateRequest(origin: Origin, target: Result<Origin, Fault>, headers: Headers): Result<(), Fault>
  {
    if target.Failure? then Failure(Fault(InvalidInput, target.error.message))
    else if !SameOrigin(origin, target.value) then Failure(Fault(InvalidInput, "request URL must use the configured origin"))
    else ValidateHeadersFrom(headers, 0)
  }

  /** Helper for ValidateRequest: the headers from index i. */
  function ValidateHeadersFrom(headers: Headers, i: nat): Result<(), Fault>
    requires i <= |headers|
    decreases |headers| - i
  {
    if i == |headers| then Success(())
    else if ReservedHeader(headers[i].0) then Failure(Fault(InvalidInput, "reserved request header cannot be set by callers: " + headers[i].0))
    else ValidateHeadersFrom(headers, i + 1)
  }

  /** headers without the framing headers (SPEC 5.1). */
  function DropFraming(headers: Headers): Headers
  {
    DropFramingFrom(headers, 0, [])
  }

  /** Helper for DropFraming: the headers from index i, kept ones accumulated in acc. */
  function DropFramingFrom(headers: Headers, i: nat, acc: Headers): Headers
    requires i <= |headers|
    decreases |headers| - i
  {
    if i == |headers| then acc
    else DropFramingFrom(headers, i + 1, if FramingHeader(headers[i].0) then acc else acc + [headers[i]])
  }

  /** scheme://host, with :port when it is not the scheme's default. */
  function OriginUrl(origin: Origin): string
  {
    var portPart := if origin.port == DefaultPort(origin.scheme) then "" else ":" + IntToString(origin.port);
    origin.scheme + "://" + origin.host + portPart
  }

  /** The decimal text of n. */
  function IntToString(n: int): string
    decreases if n < 0 then 1 - n else n
  {
    if n < 0 then "-" + IntToString(-n)
    else if n < 10 then [('0' as int + n) as char]
    else IntToString(n / 10) + [('0' as int + n % 10) as char]
  }

  // ---------------------------------------------------------------------------
  /** The AES-GCM tag length, 16: every ciphertext is its plaintext plus this, which the event driver checks on
      native results. */
  const AeadTagLength: nat := 16

  // ---------------------------------------------------------------------------
  // Proofs (ghost only; nothing below is compiled). The nonce (SPEC 4.4.1)
  // and request-header (SPEC 5.1) facts the event driver's theorems and
  // spec_rules.dfy build on; hex (SPEC 4.1) is proved in kit/Hex.dfy.

  // ---- ComputeNonce is injective in the sequence number: nonce = base XOR seq, and the eight low bytes determine seq (Kit.Bytes.ByteAtDetermines).

  /** Byte j >= 4 of the nonce is base[j] XOR byte 11 - j of the sequence number. */
  lemma NonceByte(base: bytes, x: uint64, j: nat)
    requires |base| == NonceLength && 4 <= j < NonceLength
    ensures ComputeNonce(base, x)[j] as bv8 == (base[j] as bv8) ^ (ByteAt(x, (11 - j) as uint32) as bv8)
  {
    hide *; reveal ComputeNonce, NonceLength, TWO_TO_THE_8, TWO_TO_THE_32;
    BvRoundTrip((base[j] as bv8) ^ (ByteAt(x, (11 - j) as uint32) as bv8));
  }

  /** Proof helper for ComputeNonceInjective. */
  lemma {:isolate_assertions} SameNonceSameByte(base: bytes, a: uint64, b: uint64, k: uint32)
    requires |base| == NonceLength && k < 8
    requires ComputeNonce(base, a) == ComputeNonce(base, b)
    ensures ByteAt(a, k) == ByteAt(b, k)
  {
    hide *; reveal NonceLength, TWO_TO_THE_8, TWO_TO_THE_32;
    var j := 11 - k as nat;
    var na, nb := ComputeNonce(base, a)[j], ComputeNonce(base, b)[j];
    assert na == nb;
    var p, qa, qb := base[j] as bv8, ByteAt(a, k) as bv8, ByteAt(b, k) as bv8;
    NonceByte(base, a, j); NonceByte(base, b, j);
    assert na as bv8 == p ^ qa;
    assert nb as bv8 == p ^ qb;
    assert p ^ qa == p ^ qb;
    BvXorCancels(p, qa, qb);
    assert qa == qb;
    IntRoundTrip(ByteAt(a, k)); IntRoundTrip(ByteAt(b, k));
    assert ByteAt(a, k) == qa as uint8;
  }

  /** Two sequence numbers never share a nonce under one base (SPEC 4.4.1): the eight low bytes determine the
      number (Kit.Bytes.ByteAtDetermines). */
  lemma ComputeNonceInjective(base: bytes, a: uint64, b: uint64)
    requires |base| == NonceLength && a != b
    ensures ComputeNonce(base, a) != ComputeNonce(base, b)
  {
    hide *; reveal NonceLength, TWO_TO_THE_8, TWO_TO_THE_32;
    if ComputeNonce(base, a) == ComputeNonce(base, b) {
      forall k: uint32 | k < 8 ensures ByteAt(a, k) == ByteAt(b, k) { SameNonceSameByte(base, a, b, k); }
      ByteAtDetermines(a, b);
    }
  }

  /** Sequence number 0 uses the base itself. */
  lemma ComputeNonceZero(base: bytes)
    requires |base| == NonceLength
    ensures ComputeNonce(base, 0) == base
  {
    forall k: uint32 | k < 8 ensures ByteAt(0, k) == 0 { ByteAtZero(k); }
  }

  // ---- Request headers (SPEC 5.1).

  /** Headers that validate contain no reserved header. */
  lemma ValidateHeadersOk(headers: Headers, i: nat)
    requires i <= |headers| && ValidateHeadersFrom(headers, i).Success?
    ensures forall k :: i <= k < |headers| ==> !ReservedHeader(headers[k].0)
    decreases |headers| - i
  { if i < |headers| { ValidateHeadersOk(headers, i + 1); } }

  /** Proof helper for DropFramingKeeps. */
  lemma DropFramingFromKeeps(headers: Headers, i: nat, acc: Headers)
    requires i <= |headers|
    ensures forall h <- DropFramingFrom(headers, i, acc) :: h in acc || (h in headers && !FramingHeader(h.0))
    decreases |headers| - i
  { if i < |headers| { DropFramingFromKeeps(headers, i + 1, if FramingHeader(headers[i].0) then acc else acc + [headers[i]]); } }

  /** DropFraming keeps only headers of the input that are not framing headers. */
  lemma DropFramingKeeps(headers: Headers)
    ensures forall h <- DropFraming(headers) :: h in headers && !FramingHeader(h.0)
  { DropFramingFromKeeps(headers, 0, []); }



  /** A header list with a reserved header fails validation, naming the first one. */
  lemma ValidateHeadersFromReserved(headers: Headers, i: nat)
    requires i <= |headers| && exists k :: i <= k < |headers| && ReservedHeader(headers[k].0)
    ensures ValidateHeadersFrom(headers, i) == Failure(Fault(InvalidInput, "reserved request header cannot be set by callers: " + headers[FirstReserved(headers, i)].0))
    decreases |headers| - i
  { if !ReservedHeader(headers[i].0) { ValidateHeadersFromReserved(headers, i + 1); } }

  /** Proof helper for ValidateHeadersFromReserved: the index of the first reserved header. */
  ghost function FirstReserved(headers: Headers, i: nat): nat
    requires i <= |headers| && exists k :: i <= k < |headers| && ReservedHeader(headers[k].0)
    ensures i <= FirstReserved(headers, i) < |headers| && ReservedHeader(headers[FirstReserved(headers, i)].0)
    decreases |headers| - i
  { if ReservedHeader(headers[i].0) then i else FirstReserved(headers, i + 1) }

  /** Proof helper for DropFramingComplete. */
  lemma DropFramingFromComplete(headers: Headers, i: nat, acc: Headers)
    requires i <= |headers|
    ensures forall k :: i <= k < |headers| && !FramingHeader(headers[k].0) ==> headers[k] in DropFramingFrom(headers, i, acc)
    ensures forall h <- acc :: h in DropFramingFrom(headers, i, acc)
    decreases |headers| - i
  { if i < |headers| { DropFramingFromComplete(headers, i + 1, if FramingHeader(headers[i].0) then acc else acc + [headers[i]]); } }

  /** DropFraming keeps every header that is not a framing header. */
  lemma DropFramingComplete(headers: Headers)
    ensures forall k :: 0 <= k < |headers| && !FramingHeader(headers[k].0) ==> headers[k] in DropFraming(headers)
  { DropFramingFromComplete(headers, 0, []); }

  /** Proof helper for NoHeaderValues. */
  lemma NoHeaderValuesFrom(headers: Headers, name: string, i: nat, acc: seq<string>)
    requires i <= |headers| && forall k :: i <= k < |headers| ==> !EqualFold(headers[k].0, name)
    ensures HeaderValuesFrom(headers, name, i, acc) == acc
    decreases |headers| - i
  { if i < |headers| { NoHeaderValuesFrom(headers, name, i + 1, acc); } }

  /** A name no header carries has no values. */
  lemma NoHeaderValues(headers: Headers, name: string)
    requires forall k :: 0 <= k < |headers| ==> !EqualFold(headers[k].0, name)
    ensures HeaderValues(headers, name) == []
  { NoHeaderValuesFrom(headers, name, 0, []); }
}

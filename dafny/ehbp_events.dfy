// EHBP event-driven (sans-I/O) exchange driver.
//
// The exchange as a pure state machine over the rules of ehbp.dfy: the
// port feeds an Event, Step returns the next State and the Actions to
// perform, and every native result comes back as another Event. Nothing here
// blocks: the native glue is a pump loop plus one native binding per action
// (docs/ports.md). HPKE (RFC 9180 base mode) lives here as well, over the
// kit's HKDF job machine and JSON parser (kit/README.md); the
// native surface is five primitives (RandomBytes, X25519, HmacSha256,
// AeadSeal, AeadOpen), one HTTP transaction and the session lock.
//
// Every Event and Action is flat: tags, integers, booleans, byte and string
// sequences (headers are a sequence of string pairs), so the same Step can be
// driven over a C interface (docs/swift-ffi.md).
include "ehbp.dfy"
include "kit/Utf8.dfy"
include "kit/Json.dfy"
include "kit/Hkdf.dfy"
include "std/Math.dfy"
include "std/Relations.dfy"
include "std/Collections/Seq.dfy"

module EHBPEvents {
  import opened EHBP
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import Kit.Utf8
  import opened Kit.Json
  import opened Kit.Hkdf
  import Std.Math
  import Std.Collections.Seq

  // ---------------------------------------------------------------------------
  // Events: what the handler tells the driver.

  /** The two native byte streams the driver reads: the caller's request body and the server's response body. */
  datatype Stream = RequestBody | ResponseBody

  /** How a Write leaves the request body: More (still open), Last (this write ends it cleanly), or Aborted with
      a code. */
  datatype BodyEnd = More | Last | Aborted(code: Code)

  /** What the port tells the driver: the caller's request (Start) or a discovery, the session generation, a
      native crypto result, the response head, a chunk or failure of a stream, and the caller's reads and close.
      Every event is flat (tags, integers, booleans, bytes, strings), so it crosses a C interface. */
  datatype Event =
    // The caller's request: URL parts for MakeOrigin, headers, whether a body exists.
    | Start(verb: string, url: string, scheme: string, host: string, port: int, hasPort: bool, hasUserinfo: bool, headers: Headers, hasBody: bool)
    | DiscoverStart
    | SessionBegun(generation: uint64)
    | RandomResult(data: bytes)
    | X25519Result(point: bytes)
    | HmacResult(mac: bytes)
    | AeadSealResult(ciphertext: bytes)
    | AeadOpenResult(ok: bool, plaintext: bytes)
    // The result of Send: the head, or StreamFailed(ResponseBody) when the
    // transaction failed before one.
    | ResponseHead(status: int, headers: Headers, redirected: bool)
    // The result of Read(stream): the next bytes, or the stream failed.
    | Chunk(stream: Stream, data: bytes, eof: bool)
    | StreamFailed(stream: Stream)
    // The caller pulls the decrypted body, or releases it.
    | CallerRead
    | CallerClose

  /** What the port performs, in order: the session calls, the five crypto primitives, the HTTP transaction
      (Send, Write, Read, Close), plaintext for the caller, and the terminal outcomes (Passthrough, Done,
      Finished, Discovered, Fail). The result of a crypto or I/O action is the Event of the same name. */
  datatype Action =
    | BeginSession
    | PublishToken(generation: uint64, exportedSecret: bytes, requestEnc: bytes)
    | ClearToken(generation: uint64)
    | RandomBytes(length: nat)
    | X25519(scalar: bytes, point: bytes)
    | HmacSha256(key: bytes, data: bytes)
    | AeadSeal(key: bytes, nonce: bytes, plaintext: bytes)
    | AeadOpen(key: bytes, nonce: bytes, ciphertext: bytes)
    // Start the HTTP transaction. With a body, the actions that follow in the
    // same list belong to the upload: Write feeds it and, by `end`, ends it.
    | Send(verb: string, url: string, headers: Headers, hasBody: bool)
    | Write(data: bytes, end: BodyEnd)
    | Read(stream: Stream)
    | Close(stream: Stream)
    | EmitPlaintext(data: bytes)
    // The native response is handed through as-is after prefix.
    | Passthrough(status: int, headers: Headers, prefix: bytes)
    // A decrypted response begins; plaintext arrives through EmitPlaintext.
    | Done(status: int, headers: Headers)
    | Finished
    | Discovered(publicKey: bytes)
    | Fail(code: Code, message: string)

  /** Holds for an action that ends the exchange, after which the token is consumed. This is not the pump's
      terminal set (docs/ports.md section 2: Passthrough, Done, Finished, Discovered, Fail, where it returns): Done
      starts the decrypted body and does not end the exchange, and Close(ResponseBody), the last action of a
      CallerClose step, does. */
  predicate EndsExchange(a: Action) { a.Fail? || a.Finished? || a.Passthrough? || a.Discovered? || a.Close? }

  /** Holds when the list contains an action that ends the exchange. */
  predicate Ends(acts: seq<Action>) { exists i :: 0 <= i < |acts| && EndsExchange(acts[i]) }

  /** Holds when the list clears no token. */
  predicate NoClear(acts: seq<Action>) { forall i :: 0 <= i < |acts| ==> !acts[i].ClearToken? }

  /** Holds when the list clears the token exactly once, under generation g. */
  predicate ClearsOnce(acts: seq<Action>, g: uint64)
  {
    exists i :: 0 <= i < |acts| && acts[i] == ClearToken(g) && forall j :: 0 <= j < |acts| && j != i ==> !acts[j].ClearToken?
  }

  /** Holds when the list releases no plaintext. */
  predicate NoEmit(acts: seq<Action>) { forall i :: 0 <= i < |acts| ==> !acts[i].EmitPlaintext? }

  // ---------------------------------------------------------------------------
  // Performing actions. A port's native glue is three objects, one trait each
  // (docs/ports.md section 1): Crypto, Http and Session. The pump runs the
  // loop of section 2 over Perform; KindOf matches every constructor, so a new
  // action fails to compile here instead of being silently ignored by a port.

  /** What performing one action yields: an event to feed back, nothing, or Stop, the end of the upload lane
      (its sink is gone). */
  datatype Performed = Quiet | Got(e: Event) | Stop

  /** The five native primitives a port provides, bytes in and bytes out (docs/ports.md section 1); the core
      checks every result's length, and an X25519 output for zeros, before use. */
  trait Crypto extends object {
    /** X25519 of scalar and point: the raw 32-byte output (any other length, or an all-zero output, is refused by
        the core). */
    method X25519(scalar: bytes, point: bytes) returns (shared: bytes)

    /** HMAC-SHA256 of data under key: 32 bytes. */
    method HmacSha256(key: bytes, data: bytes) returns (mac: bytes)

    /** AES-256-GCM seal with empty AAD: the ciphertext followed by its 16-byte tag. */
    method AeadSeal(key: bytes, nonce: bytes, plaintext: bytes) returns (ciphertext: bytes)

    /** AES-256-GCM open with empty AAD: ok is false when the tag does not verify, and plaintext is then ignored. */
    method AeadOpen(key: bytes, nonce: bytes, ciphertext: bytes) returns (ok: bool, plaintext: bytes)

    /** length cryptographically random bytes. */
    method RandomBytes(length: nat) returns (data: bytes)
  }

  /** One HTTP transaction, the only native state (the request and response handles, the body readers, the
      outcome). EmitPlaintext is here because the plaintext goes to the caller of this exchange. */
  trait Http extends object {
    /** Starts the transaction: ok is false when it failed before a head; redirected when the stack followed a
        redirect on its own. With hasBody, the Writes that follow feed the body. */
    method Send(verb: string, url: string, headers: Headers, hasBody: bool) returns (ok: bool, status: int, head: Headers, redirected: bool)

    /** Feeds data to the request body and leaves it as end says; ok false means the upload sink is gone and the
        upload lane ends. */
    method Write(data: bytes, end: BodyEnd) returns (ok: bool)

    /** The next bytes of stream, eof once it has ended; ok is false when the read failed. */
    method Read(stream: Stream) returns (ok: bool, data: bytes, eof: bool)

    /** Releases the stream. */
    method Close(stream: Stream)

    /** Hands decrypted plaintext to the caller. */
    method EmitPlaintext(data: bytes)
  }

  /** A mutex around one SessionStore; each method applies the SessionAction of the same name verbatim (SPEC 6.3). */
  trait Session extends object {
    /** Applies Begin: a new generation, the token cleared; returns the generation. */
    method BeginSession() returns (generation: uint64)

    /** Applies Publish: stores the token when generation is current. */
    method PublishToken(generation: uint64, exportedSecret: bytes, requestEnc: bytes)

    /** Applies Clear: drops the token when generation is current. */
    method ClearToken(generation: uint64)
  }

  /** Which object performs an action; the KTerminal ones are the pump loop's. */
  datatype Kind = KCrypto | KHttp | KSession | KTerminal

  /** The Kind of every action; it matches every constructor, so a new action fails to compile here instead of
      being silently ignored by a port. */
  function KindOf(a: Action): Kind
  {
    match a
    case X25519(_, _) => KCrypto
    case HmacSha256(_, _) => KCrypto
    case AeadSeal(_, _, _) => KCrypto
    case AeadOpen(_, _, _) => KCrypto
    case RandomBytes(_) => KCrypto
    case Send(_, _, _, _) => KHttp
    case Write(_, _) => KHttp
    case Read(_) => KHttp
    case Close(_) => KHttp
    case EmitPlaintext(_) => KHttp
    case BeginSession => KSession
    case PublishToken(_, _, _) => KSession
    case ClearToken(_) => KSession
    case Passthrough(_, _, _) => KTerminal
    case Done(_, _) => KTerminal
    case Finished => KTerminal
    case Discovered(_) => KTerminal
    case Fail(_, _) => KTerminal
  }

  /** Performs a crypto action on c and returns its result event. */
  method PerformCrypto(c: Crypto, a: Action) returns (r: Performed)
    requires KindOf(a) == KCrypto
  {
    match a
    case X25519(scalar, point) =>
      var shared := c.X25519(scalar, point);
      return Got(X25519Result(shared));
    case HmacSha256(key, data) =>
      var mac := c.HmacSha256(key, data);
      return Got(HmacResult(mac));
    case AeadSeal(key, nonce, plaintext) =>
      var ciphertext := c.AeadSeal(key, nonce, plaintext);
      return Got(AeadSealResult(ciphertext));
    case AeadOpen(key, nonce, ciphertext) =>
      var ok, plaintext := c.AeadOpen(key, nonce, ciphertext);
      return Got(AeadOpenResult(ok, plaintext));
    case RandomBytes(length) =>
      var data := c.RandomBytes(length);
      return Got(RandomResult(data));
  }

  /** Performs an HTTP action on h: a Send or Read yields its event, a failed Write stops the upload lane, the
      rest are quiet. */
  method PerformHttp(h: Http, a: Action) returns (r: Performed)
    requires KindOf(a) == KHttp
  {
    match a
    case Send(verb, url, headers, hasBody) =>
      var ok, status, head, redirected := h.Send(verb, url, headers, hasBody);
      return Got(if ok then ResponseHead(status, head, redirected) else StreamFailed(ResponseBody));
    case Write(data, end) =>
      var ok := h.Write(data, end);
      return if ok then Quiet else Stop;
    case Read(stream) =>
      var ok, data, eof := h.Read(stream);
      return Got(if ok then Chunk(stream, data, eof) else StreamFailed(stream));
    case Close(stream) =>
      h.Close(stream);
      return Quiet;
    case EmitPlaintext(data) =>
      h.EmitPlaintext(data);
      return Quiet;
  }

  /** Performs a session action on s; only BeginSession yields an event. */
  method PerformSession(s: Session, a: Action) returns (r: Performed)
    requires KindOf(a) == KSession
  {
    match a
    case BeginSession =>
      var generation := s.BeginSession();
      return Got(SessionBegun(generation));
    case PublishToken(generation, exportedSecret, requestEnc) =>
      s.PublishToken(generation, exportedSecret, requestEnc);
      return Quiet;
    case ClearToken(generation) =>
      s.ClearToken(generation);
      return Quiet;
  }

  /** The whole dispatch for a port whose three objects implement the traits; a port that must await inside its
      HTTP bindings hands Crypto and Session actions here and writes the Http cases itself. A terminal action is
      the loop's and does nothing here. */
  method Perform(c: Crypto, h: Http, s: Session, a: Action) returns (r: Performed)
  {
    match KindOf(a)
    case KCrypto => r := PerformCrypto(c, a);
    case KHttp => r := PerformHttp(h, a);
    case KSession => r := PerformSession(s, a);
    // The terminal actions are the loop's: they settle the exchange's outcome.
    case KTerminal => r := Quiet;
  }

  // ---------------------------------------------------------------------------
  // HKDF-SHA256 (RFC 5869) is the kit's job machine (Kit.Hkdf): the HMAC a job
  // waits on, as the port's action. A job's result event is fed to JobStep with
  // the MAC; any other event is the Transport fault "unexpected event".

  /** The HmacSha256 action an HKDF job waits on; its HmacResult goes to JobStep. */
  function JobAction(j: Job): Action
  {
    var (key, data) := JobHmac(j);
    HmacSha256(key, data)
  }

  // ---------------------------------------------------------------------------
  // HPKE (RFC 9180) base mode, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
  // AES-256-GCM, as a state machine over RandomBytes, X25519 and HmacSha256.

  /** The "HPKE-v1" prefix of every labeled extract and expand (RFC 9180 section 4). */
  const HpkeVersion: bytes := Ascii("HPKE-v1")

  /** The KEM suite_id: "KEM" then the KEM identifier. */
  const KemSuiteId: bytes := Ascii("KEM") + BE16(KemX25519)

  /** The HPKE suite_id: "HPKE" then the KEM, KDF and AEAD identifiers. */
  const HpkeSuiteId: bytes := Ascii("HPKE") + BE16(KemX25519) + BE16(KdfHkdfSha256) + BE16(AeadAes256Gcm)

  /** The X25519 base point, from which the ephemeral public key is derived. */
  const BasePoint: bytes := [9] + Seq.Repeat(0, 31)

  /** Holds for a byte sequence of zeros: the X25519 output of a low-order point, which RFC 9180 section 7.1.1
      requires refusing. */
  predicate AllZero(b: bytes) { forall i :: 0 <= i < |b| ==> b[i] == 0 }

  /** The largest sequence number; a lane at it refuses to seal or number another frame (SEQUENCE_OVERFLOW). */
  const MaxSeq: uint64 := 0xFFFF_FFFF_FFFF_FFFF

  /** LabeledExtract of RFC 9180 section 4 as an HKDF job. */
  function LabeledExtract(suite: bytes, salt: bytes, tag: string, ikm: bytes): Job
    requires IsAscii(tag)
  {
    Extract(salt, HpkeVersion + suite + Ascii(tag) + ikm)
  }

  /** LabeledExpand of RFC 9180 section 4 as an HKDF job; requires length below 2^16. */
  function LabeledExpand(suite: bytes, prk: bytes, tag: string, info: bytes, length: nat): Job
    requires IsAscii(tag) && length < 0x1_0000
  {
    Expand(prk, BE16(length as uint16) + HpkeVersion + suite + Ascii(tag) + info, length)
  }

  /** A 32-byte AES-256 key. */
  type Key = b: bytes | |b| == KeyLength witness seq(32, i => 0)

  /** A 12-byte AEAD nonce base. */
  type NonceBase = b: bytes | |b| == NonceLength witness seq(12, i => 0)

  /** A sender or recipient context: the key, the base nonce, the exporter secret and the next sequence number
      (a frame's nonce is baseNonce XOR seqNo). */
  datatype Ctx = Ctx(key: Key, baseNonce: NonceBase, exporterSecret: bytes, seqNo: uint64)

  /** The HPKE setup in progress (RFC 9180 section 5.1): HRandom awaits the ephemeral scalar, HEnc its public
      key, HDh the shared secret, HSchedule runs the key schedule one HKDF job per stage. */
  datatype Hpke =
    | HRandom(pkR: bytes, info: bytes)
    | HEnc(skE: bytes, pkR: bytes, info: bytes)
    | HDh(enc: bytes, pkR: bytes, info: bytes)
    | HSchedule(stage: nat, job: Job, enc: bytes, pkR: bytes, info: bytes, shared: bytes, pskIdHash: bytes, infoHash: bytes, secret: bytes, key: bytes, baseNonce: bytes)

  /** What an HPKE step yields: HContinue with the next action, HReady with the context and the encapsulated
      key, or HFailed. */
  datatype HpkeOut = HContinue(h: Hpke, action: Action) | HReady(ctx: Ctx, enc: bytes) | HFailed(code: Code, message: string)

  /** Begins SetupBaseS to pkR with info; the first action asks for the ephemeral scalar. */
  function SenderStart(pkR: bytes, info: bytes): (Hpke, Action) { (HRandom(pkR, info), RandomBytes(32)) }

  /** Begins SetupBaseR with skR on enc; the first action is the DH with enc. */
  function RecipientStart(skR: bytes, pkR: bytes, enc: bytes, info: bytes): (Hpke, Action) { (HDh(enc, pkR, info), X25519(skR, enc)) }

  /** Moves the key schedule on to job and asks for its HMAC. */
  function Schedule(h: Hpke, job: Job): HpkeOut
    requires h.HSchedule?
  {
    HContinue(h.(job := job), JobAction(job))
  }

  /** Feeds the setup its result event: a result of the wrong length, or an all-zero X25519 output (a low-order
      point, RFC 9180 section 7.1.1), is HPKE_SETUP_FAILED, any other event a Transport fault; the schedule
      yields the key, the base nonce and the exporter secret in turn. */
  function HpkeStep(h: Hpke, e: Event): HpkeOut
  {
    match h {
      case HRandom(pkR, info) =>
        if !e.RandomResult? then HFailed(Transport, "unexpected event")
        else if |e.data| != 32 then HFailed(HpkeSetupFailed, "random bytes have the wrong length")
        else HContinue(HEnc(e.data, pkR, info), X25519(e.data, BasePoint))
      case HEnc(skE, pkR, info) =>
        if !e.X25519Result? then HFailed(Transport, "unexpected event")
        else if |e.point| != 32 || AllZero(e.point) then HFailed(HpkeSetupFailed, "X25519 failed")
        else HContinue(HDh(e.point, pkR, info), X25519(skE, pkR))
      case HDh(enc, pkR, info) =>
        if !e.X25519Result? then HFailed(Transport, "unexpected event")
        else if |e.point| != 32 || AllZero(e.point) then HFailed(HpkeSetupFailed, "X25519 failed")
        else Schedule(HSchedule(0, Extract([], []), enc, pkR, info, [], [], [], [], [], []), LabeledExtract(KemSuiteId, [], "eae_prk", e.point))
      case HSchedule(stage, job, enc, pkR, info, shared, pskIdHash, infoHash, secret, key, baseNonce) =>
        if !e.HmacResult? then HFailed(Transport, "unexpected event")
        else match JobStep(job, e.mac) {
          case JobFailed(message) => HFailed(HpkeSetupFailed, message)
          case Pending(next) => HContinue(h.(job := next), JobAction(next))
          case Output(out) =>
            var ksc := [0] + pskIdHash + infoHash;
            if stage == 0 then Schedule(h.(stage := 1), LabeledExpand(KemSuiteId, out, "shared_secret", enc + pkR, HashLength))
            else if stage == 1 then Schedule(h.(stage := 2, shared := out), LabeledExtract(HpkeSuiteId, [], "psk_id_hash", []))
            else if stage == 2 then Schedule(h.(stage := 3, pskIdHash := out), LabeledExtract(HpkeSuiteId, [], "info_hash", info))
            else if stage == 3 then Schedule(h.(stage := 4, infoHash := out), LabeledExtract(HpkeSuiteId, shared, "secret", []))
            else if stage == 4 then Schedule(h.(stage := 5, secret := out), LabeledExpand(HpkeSuiteId, out, "key", ksc, KeyLength))
            else if stage == 5 then Schedule(h.(stage := 6, key := out), LabeledExpand(HpkeSuiteId, secret, "base_nonce", ksc, NonceLength))
            else if stage == 6 then Schedule(h.(stage := 7, baseNonce := out), LabeledExpand(HpkeSuiteId, secret, "exp", ksc, HashLength))
            else if stage == 7 && |key| == KeyLength && |baseNonce| == NonceLength then
              var k: Key := key;
              var n: NonceBase := baseNonce;
              HReady(Ctx(k, n, out, 0), enc)
            else HFailed(HpkeSetupFailed, "key schedule produced the wrong lengths")
        }
    }
  }

  /** The AeadSeal of plaintext under ctx at its current sequence number. */
  function SealAction(ctx: Ctx, plaintext: bytes): Action { AeadSeal(ctx.key, ComputeNonce(ctx.baseNonce, ctx.seqNo), plaintext) }

  /** The AeadOpen of ciphertext under ctx at its current sequence number. */
  function OpenAction(ctx: Ctx, ciphertext: bytes): Action { AeadOpen(ctx.key, ComputeNonce(ctx.baseNonce, ctx.seqNo), ciphertext) }

  /** ctx with its sequence number advanced; requires it below MaxSeq. */
  function Bump(ctx: Ctx): Ctx requires ctx.seqNo < MaxSeq { ctx.(seqNo := ctx.seqNo + 1) }

  /** The job computing ctx.Export(context, length) (RFC 9180 section 5.3). */
  function ExportJob(ctx: Ctx, context: bytes, length: nat): Job
    requires length < 0x1_0000
  {
    LabeledExpand(HpkeSuiteId, ctx.exporterSecret, "sec", context, length)
  }

  // ---------------------------------------------------------------------------
  // The response key derivation (SPEC 4.4.1 steps 3 and 4), one job machine
  // shared by the client and the server: Extract(enc + nonce, secret), then
  // the "key" and "nonce" expansions, one HKDF job per stage.

  /** The derivation in progress: stage 0 extracts, 1 expands the key, 2 the nonce base; prk and key hold the
      outputs so far. Holds key material and is redacted by dafny/patch-runtime.py. */
  datatype RespKdf = RespKdf(stage: nat, job: Job, prk: bytes, key: bytes)

  /** What a derivation step yields: KContinue with the next HMAC action, KReady with the response context at
      sequence number 0, or KFailed. */
  datatype RespKdfOut = KContinue(k: RespKdf, action: Action) | KReady(ctx: Ctx) | KFailed(message: string)

  /** Begins the derivation over enc, nonce and secret: salt = enc || nonce (SPEC 4.4.1 step 3); the first action
      is the Extract's HMAC. */
  function RespKdfStart(enc: bytes, nonce: bytes, secret: bytes): (RespKdf, Action)
  {
    var job := Extract(enc + nonce, secret);
    (RespKdf(0, job, [], []), JobAction(job))
  }

  /** Feeds the derivation its HMAC result: the next job, or the context from the two expansions. */
  function RespKdfStep(k: RespKdf, mac: bytes): RespKdfOut
  {
    match JobStep(k.job, mac) {
      case JobFailed(message) => KFailed(message)
      case Pending(next) => KContinue(k.(job := next), JobAction(next))
      case Output(out) =>
        if k.stage == 0 then
          var next := Expand(out, Ascii(ResponseKeyLabel), KeyLength);
          KContinue(RespKdf(1, next, out, []), JobAction(next))
        else if k.stage == 1 then
          var next := Expand(k.prk, Ascii(ResponseNonceLabel), NonceLength);
          KContinue(RespKdf(2, next, k.prk, out), JobAction(next))
        else if |k.key| == KeyLength && |out| == NonceLength then
          var key: Key := k.key;
          var n: NonceBase := out;
          KReady(Ctx(key, n, [], 0))
        else KFailed("HKDF expand returned the wrong length")
    }
  }

  /** Holds when the derivation is the three stages in order: an extraction, then the "key" and "nonce"
      expansions of its PRK, the key 32 bytes once expanded. */
  ghost predicate RespKdfInv(k: RespKdf)
  {
    && k.stage <= 2
    && (k.stage == 0 ==> k.job.JExtract?)
    && (k.stage == 1 ==> Continues(k.job, Expand(k.prk, Ascii(ResponseKeyLabel), KeyLength)))
    && (k.stage == 2 ==> Continues(k.job, Expand(k.prk, Ascii(ResponseNonceLabel), NonceLength)) && |k.key| == KeyLength)
  }

  /** RespKdfStart satisfies RespKdfInv and RespKdfStep preserves it. */
  lemma RespKdfStepInv(k: RespKdf, mac: bytes)
    requires RespKdfInv(k)
    ensures forall enc, nonce, secret :: RespKdfInv(RespKdfStart(enc, nonce, secret).0)
    ensures RespKdfStep(k, mac).KContinue? ==> RespKdfInv(RespKdfStep(k, mac).k)
  {
    if JobStep(k.job, mac).Pending? {
      if k.stage == 1 { JobStepContinues(k.job, mac, Expand(k.prk, Ascii(ResponseKeyLabel), KeyLength)); }
      else if k.stage == 2 { JobStepContinues(k.job, mac, Expand(k.prk, Ascii(ResponseNonceLabel), NonceLength)); }
    }
  }

  // ---------------------------------------------------------------------------
  // The two JSON documents the protocol carries, read with the kit's parser
  // (Kit.Json) over its lenient UTF-8 (Kit.Utf8): an invalid byte or surrogate
  // escape decodes to U+FFFD, a duplicate member resolves to its last
  // occurrence, as Go's encoding/json does.

  /** Reads a 422 problem document (SPEC 5.4.2): whether it is a JSON object, its type and its title; isObject
      is false for anything else, including null, arrays and malformed text. */
  function ParseProblem(body: bytes): (bool, Option<string>, Option<string>)
  {
    match ParseJson(Utf8.Decode(body)) {
      case Some(JObject(members)) => (true, StringMember(members, "type"), StringMember(members, "title"))
      case _ => (false, None, None)
    }
  }

  /** The exportedSecret and requestEnc string members of a token document (SPEC 6.1.1), each None when absent
      or not a string. */
  function ParseToken(json: string): (Option<string>, Option<string>)
  {
    match ParseJson(json) {
      case Some(JObject(members)) => (StringMember(members, "exportedSecret"), StringMember(members, "requestEnc"))
      case _ => (None, None)
    }
  }

  /** The token document of SPEC 6.1.1 with these two hex fields. */
  function FormatToken(exportedSecretHex: string, requestEncHex: string): string
  {
    "{\"exportedSecret\":\"" + Escape(exportedSecretHex) + "\",\"requestEnc\":\"" + Escape(requestEncHex) + "\"}"
  }

  // ---------------------------------------------------------------------------
  // Session recovery token rules (SPEC 6): the native Session is a mutex
  // around one SessionStore value and applies these transitions verbatim.

  /** The native session's one value: the current generation and the published token, if any. */
  datatype SessionStore = SessionStore(generation: uint64, token: Option<Token>)

  /** The three transitions of SessionApply: Begin a generation, Publish a token under one, Clear it under one. */
  datatype SessionAction = Begin | Publish(generation: uint64, token: Token) | Clear(generation: uint64)

  /** The store before any exchange: generation 0, no token. */
  const NewSession: SessionStore := SessionStore(0, None)

  /** The session rules of SPEC 6.3: Begin advances the generation and drops the token; Publish and Clear apply
      only under the current generation, so a stale exchange cannot touch a newer one's token. */
  function SessionApply(store: SessionStore, action: SessionAction): SessionStore
  {
    match action
    case Begin => SessionStore(if store.generation == MaxSeq then 0 else store.generation + 1, None)
    case Publish(generation, token) => if generation == store.generation then store.(token := Some(token)) else store
    case Clear(generation) => if generation == store.generation then store.(token := None) else store
  }

  // ---------------------------------------------------------------------------
  // Pure frame decoder (the value form of EHBP.Decoder). `pending` is the
  // incomplete frame carried from earlier chunks: a chunk is scanned once by
  // offset, and only the frame straddling two chunks is ever concatenated, so
  // the work and the copies are linear in the chunk whatever its size.

  /** The frame decoder's state: the incomplete frame carried from earlier chunks, the next sequence number,
      whether a complete non-empty frame was framed (parsed; its AEAD open comes after), and whether one is
      required (a success must carry a frame). */
  datatype Dec = Dec(pending: bytes, next: uint64, framed: bool, requireFrame: bool)

  /** The complete frames in buf from offset i, numbered from d.next; what is left becomes pending.
      CHUNK_TOO_LARGE on a length above MaxChunkBytes, SEQUENCE_OVERFLOW at MaxSeq; a zero-length frame is
      skipped and not numbered (SPEC 4.3). */
  function Frames(d: Dec, buf: bytes, i: nat, acc: seq<Framed>): (seq<Framed>, Dec, Option<Code>)
    requires i <= |buf|
    decreases |buf| - i
  {
    if |buf| - i < 4 then (acc, d.(pending := buf[i..]), None)
    else
      var length := U32(buf, i);
      if length == 0 then Frames(d, buf, i + 4, acc)
      else if length > MaxChunkBytes then (acc, d, Some(ChunkTooLarge))
      else if |buf| - i < 4 + length as nat then (acc, d.(pending := buf[i..]), None)
      else if d.next == MaxSeq then (acc, d, Some(SequenceOverflow))
      else Frames(Dec([], d.next + 1, true, d.requireFrame), buf, i + 4 + length as nat, acc + [Framed(d.next, buf[i + 4 .. i + 4 + length as nat])])
  }

  /** How many more bytes an incomplete frame needs: the rest of its length prefix, then the rest of its body;
      never zero, so Push makes progress. */
  function FrameNeed(pending: bytes): (n: nat)
    ensures n >= 1
  {
    if |pending| < 4 then 4 - |pending|
    else var whole := 4 + U32(pending, 0) as nat; if whole > |pending| then whole - |pending| else 1
  }

  /** Feeds a chunk to the decoder: the frames it completes, the next state, or the first error. A chunk is
      scanned once by offset and only the frame straddling two chunks is ever concatenated, so the work is
      linear in the chunk. */
  function Push(d: Dec, data: bytes): (seq<Framed>, Dec, Option<Code>) { PushFrom(d, data, 0, []) }

  /** Helper for Push from offset i: completes the pending frame first, taking only the bytes it needs, then
      scans the rest in place. */
  function PushFrom(d: Dec, data: bytes, i: nat, acc: seq<Framed>): (seq<Framed>, Dec, Option<Code>)
    requires i <= |data|
    decreases |data| - i
  {
    if |d.pending| == 0 then Frames(d, data, i, acc)
    else if i == |data| then (acc, d, None)
    else
      var take := Math.Min(|data| - i, FrameNeed(d.pending));
      var (frames, next, err) := Frames(d, d.pending + data[i .. i + take], 0, acc);
      if err.Some? then (frames, next, err) else PushFrom(next, data, i + take, frames)
  }

  /** The error at the end of a body: FRAMING_TRUNCATED on an incomplete frame, or when a frame was required and
      none was framed. */
  function Finish(d: Dec): Option<Code>
  {
    if |d.pending| != 0 || (d.requireFrame && !d.framed) then Some(FramingTruncated) else None
  }

  // ---------------------------------------------------------------------------
  // Driver state. After Send with a body, the upload and the response are two
  // independent lanes: the response may arrive while the body is still going out.

  /** A chunk the port read, below 2^32 bytes: the compiled runtimes index sequences with 32 bits, so a longer
      one is refused on arrival and the per-frame offsets stay fixed-width. */
  type Chunk = b: bytes | |b| < 0x1_0000_0000 witness []

  /** The largest chunk a port may hand over, 2^32 - 1. */
  const MaxReadBytes: nat := 0xFFFF_FFFF

  /** The upload lane: NoUpload; Sealing one caller chunk frame by frame from offset (each frame is written as
      it is sealed, so memory is one chunk plus one frame); UpReading the next chunk (empty counts reads with no
      progress); UpDone. */
  datatype Upload =
    | NoUpload
    // One caller chunk being sealed frame by frame from `offset`; each frame is
    // written as it is sealed, so memory is one chunk plus one frame and the
    // work is linear in the chunk whatever size the port reads.
    | Sealing(plaintext: Chunk, offset: uint32, eof: bool)
    | UpReading(empty: nat)
    | UpDone

  /** The response lane: AwaitHead; ProblemReading a bounded 422 body; AwaitKeys running the response derivation
      (RespKdf); Body ready for the caller's read; BodyReading; Opening the frames of a chunk one by one (chunks
      is their plaintext so far, released together); RespEnded. */
  datatype Response =
    | AwaitHead(encrypted: bool)
    | ProblemReading(status: int, headers: Headers, data: bytes)
    | AwaitKeys(status: int, headers: Headers, requireFrame: bool, kdf: RespKdf)
    | Body(keys: Ctx, dec: Dec, done: bool)
    | BodyReading(keys: Ctx, dec: Dec)
    // `chunks`: the plaintext of the frames opened so far, released together.
    | Opening(keys: Ctx, dec: Dec, frames: seq<Framed>, chunks: seq<bytes>, eof: bool)
    | RespEnded

  /** Where an exchange is: Idle; AwaitSession a generation; Peeking at the first body chunk; AwaitSetup (HPKE);
      AwaitExport (the token's secret); Exchanging on two lanes; DiscAwaitHead and DiscReading for discovery;
      Ended. */
  datatype Phase =
    | Idle
    | AwaitSession(hasBody: bool)
    | Peeking(empty: nat)
    | AwaitSetup(first: Chunk, firstEof: bool, hpke: Hpke)
    | AwaitExport(first: Chunk, firstEof: bool, enc: bytes, job: Job)
    | Exchanging(upload: Upload, response: Response)
    | DiscAwaitHead
    | DiscReading(data: bytes)
    | Ended

  /** The driver's state: the phase, the configured origin and server key, the request being sent, the session
      generation, whether a token is published, the token, and the HPKE context. */
  datatype State = State(phase: Phase, origin: Origin, publicKey: bytes, verb: string, url: string, headers: Headers,
    generation: uint64, published: bool, token: Token, ctx: Ctx)

  /** The context before any setup: a zero key and base nonce. */
  const NoCtx: Ctx := Ctx(Seq.Repeat(0, 32), Seq.Repeat(0, 12), [], 0)

  /** The state of a new exchange against origin with the server's public key. */
  function Initial(origin: Origin, publicKey: bytes): State
  {
    State(Idle, origin, publicKey, "", "", [], 0, false, Token([], []), NoCtx)
  }

  /** The state that decrypts a response from a token alone (SPEC 6.2): feed ResponseHead, then
      Chunk(ResponseBody) and CallerRead events as for a normal exchange; nothing is published, so no ClearToken
      is emitted. */
  function ResponseOnly(origin: Origin, token: Token): State
  {
    State(Exchanging(UpDone, AwaitHead(true)), origin, [], "", "", [], 0, false, token, NoCtx)
  }

  /** The placeholder origin of the token-only helpers. */
  const NoOrigin: Origin := Origin("https", "", 443)

  /** The first step of decrypting a response with a token (SPEC 6.2): the real response head fed to
      ResponseOnly; the pump runs the rest like any exchange. */
  function DecryptStart(token: Token, status: int, headers: Headers): (State, seq<Action>)
  {
    Step(ResponseOnly(NoOrigin, token), ResponseHead(status, headers, false))
  }

  /** The first step of deriving the response keys from a token and nonce: a synthetic 200 carrying the nonce
      fed to ResponseOnly; the pump stops at Done, where KeysOf reads the material. */
  function DeriveStart(token: Token, responseNonce: bytes): (State, seq<Action>)
  {
    Step(ResponseOnly(NoOrigin, token), ResponseHead(200, [(ResponseNonceHeader, EncodeHex(responseNonce))], false))
  }

  /** The derived AES key and nonce base once the driver has emitted Done. */
  function KeysOf(s: State): Option<(bytes, bytes)>
  {
    if s.phase.Exchanging? && s.phase.response.Body? then Some((s.phase.response.keys.key, s.phase.response.keys.baseNonce)) else None
  }

  /** Holds when every plaintext the list releases is the plaintext of the successful AeadOpenResult the step
      consumed in Opening, or one of the chunks Opening had already authenticated. */
  predicate EmitsOpened(s: State, e: Event, acts: seq<Action>)
  {
    forall i :: 0 <= i < |acts| && acts[i].EmitPlaintext? ==>
      e.AeadOpenResult? && e.ok && s.phase.Exchanging? && s.phase.response.Opening?
      && (acts[i].data == e.plaintext || acts[i].data in s.phase.response.chunks)
  }

  /** Holds when the chunks of an Opening state after the step are empty (a chunk just started) or the chunks
      Opening held before it, extended at most by the plaintext of the successful open the step consumed. */
  predicate ChunksFromOpens(s: State, e: Event, r: State)
  {
    r.phase.Exchanging? && r.phase.response.Opening? ==>
      || r.phase.response.chunks == []
      || (s.phase.Exchanging? && s.phase.response.Opening?
          && (|| r.phase.response.chunks == s.phase.response.chunks
              || (e.AeadOpenResult? && e.ok && r.phase.response.chunks == s.phase.response.chunks + [e.plaintext])))
  }

  /** What every Step guarantees: a list that ends leaves the token unpublished and clears it exactly once when
      one was published, never otherwise; a list that does not end never clears it; plaintext is released only
      by the step whose event is a successful AeadOpenResult in Opening, and only that open's plaintext or a
      chunk the lane had already authenticated (EmitsOpened); the chunks it holds grow only by such plaintexts
      (ChunksFromOpens). */
  predicate Contract(s: State, e: Event, r: (State, seq<Action>))
  {
    && (Ends(r.1) ==> !r.0.published && (if s.published then ClearsOnce(r.1, s.generation) else NoClear(r.1)))
    && (!Ends(r.1) ==> NoClear(r.1))
    && EmitsOpened(s, e, r.1)
    && ChunksFromOpens(s, e, r.0)
  }

  /** Holds when r ends the exchange: the last action ends it; a published token is cleared exactly once, by the
      action just before the last, so the pump has performed the clear when it returns on the last; the token is
      unpublished; nothing is emitted. */
  predicate Ending(s: State, r: (State, seq<Action>))
  {
    && |r.1| > 0 && EndsExchange(r.1[|r.1| - 1]) && !r.0.published && NoEmit(r.1)
    && (if s.published then |r.1| >= 2 && r.1[|r.1| - 2] == ClearToken(s.generation) && ClearsOnce(r.1, s.generation) else NoClear(r.1))
  }

  /** Ends the response lane: optionally Close the native body, ClearToken when one is published, then the
      action that ends the exchange last. */
  function End(s: State, close: bool, last: Action): (r: (State, seq<Action>))
    requires EndsExchange(last)
    ensures Ending(s, r)
  {
    var phase := match s.phase case Exchanging(up, _) => Exchanging(up, RespEnded) case _ => Ended;
    var g := s.generation;
    var acts :=
      if close && s.published then [Close(ResponseBody), ClearToken(g), last]
      else if close then [Close(ResponseBody), last]
      else if s.published then [ClearToken(g), last]
      else [last];
    (s.(phase := phase, published := false), acts)
  }

  /** Ends the exchange with Fail(code, message). */
  function Abort(s: State, close: bool, code: Code, message: string): (r: (State, seq<Action>))
    ensures Ending(s, r)
  {
    End(s, close, Action.Fail(code, message))
  }

  /** Ends the exchange with the Transport fault "unexpected event": the port fed an event no phase consumes, a
      bug in the glue rather than a protocol failure, so it carries the code SPEC 5.5 leaves to the native side. */
  function Unexpected(s: State): (r: (State, seq<Action>))
    ensures Ending(s, r)
  {
    Abort(s, false, Transport, "unexpected event")
  }

  /** The next frame's plaintext: n bytes of chunk from at. A chunk no longer than a frame is sealed as it is,
      without the copy a slice costs in most runtimes. */
  function Piece(chunk: Chunk, at: uint32, n: uint32): bytes
    requires at as nat + n as nat <= |chunk|
    ensures Piece(chunk, at, n) == chunk[at .. at + n]
  {
    if at == 0 && n as nat == |chunk| then chunk else chunk[at .. at + n]
  }

  /** One frame on the wire (SPEC 4.3) as two writes, the length prefix then the ciphertext, so no runtime
      concatenates them; end rides on the last. */
  function FrameWrites(ciphertext: bytes, end: BodyEnd): seq<Action>
    requires |ciphertext| < 0x1_0000_0000
  {
    [Write(BE32(|ciphertext| as uint32), More), Write(ciphertext, end)]
  }

  /** s with its upload lane replaced. */
  function WithUpload(s: State, up: Upload): State
    requires s.phase.Exchanging?
  {
    s.(phase := Exchanging(up, s.phase.response))
  }

  /** s with its response lane replaced. */
  function WithResponse(s: State, rs: Response): State
    requires s.phase.Exchanging?
  {
    s.(phase := Exchanging(s.phase.upload, rs))
  }

  /** Sends the request in plaintext with no body (SPEC 7.4: a bodyless request is not encrypted). */
  function SendPlain(s: State): (State, seq<Action>)
  {
    (s.(phase := Exchanging(NoUpload, AwaitHead(false))), [Send(s.verb, s.url, s.headers, false)])
  }

  /** Holds for the events the upload lane consumes once the exchange is under way: request-body chunks and
      failures, and seal results. */
  predicate ForUpload(e: Event) { ((e.Chunk? || e.StreamFailed?) && e.stream.RequestBody?) || e.AeadSealResult? }

  /** Aborts the upload only, with Write([], Aborted(code)); the response lane goes on. */
  function AbortUpload(s: State, code: Code): (State, seq<Action>)
    requires s.phase.Exchanging?
  {
    (WithUpload(s, UpDone), [Write([], Aborted(code))])
  }

  // ---------------------------------------------------------------------------
  // The step function.

  /** The step function: the next state and the actions to perform for event e in state s; ensures Contract.
      CallerClose ends any phase; otherwise the phase decides. */
  function Step(s: State, e: Event): (r: (State, seq<Action>))
    ensures Contract(s, e, r)
  {
    if e.CallerClose? then End(s, false, Close(ResponseBody))
    else match s.phase {
      case Idle =>
        if e.Start? then StepStart(s, e)
        else if e.DiscoverStart? then (s.(phase := DiscAwaitHead), [Send("GET", OriginUrl(s.origin) + KeysPath, [], false)])
        else Unexpected(s)
      case AwaitSession(hasBody) =>
        if !e.SessionBegun? then Unexpected(s)
        else
          var begun := s.(generation := e.generation);
          if hasBody then (begun.(phase := Peeking(0)), [Read(RequestBody)]) else SendPlain(begun)
      case Peeking(empty) =>
        match e {
          case StreamFailed(RequestBody) => Abort(s, false, Transport, "failed to read request body")
          case Chunk(RequestBody, data, eof) =>
            if |data| > MaxReadBytes then Abort(s, false, Transport, "request body chunk too large")
            else if |data| > 0 then
              var (h, a) := SenderStart(s.publicKey, Ascii(HpkeRequestInfo));
              (s.(phase := AwaitSetup(data, eof, h)), [a])
            else if eof then SendPlain(s)
            else if empty + 1 == MaxEmptyReads then Abort(s, false, Transport, "request body made no progress")
            else (s.(phase := Peeking(empty + 1)), [Read(RequestBody)])
          case _ => Unexpected(s)
        }
      case AwaitSetup(first, firstEof, h) =>
        match HpkeStep(h, e) {
          case HFailed(code, message) => Abort(s, false, code, message)
          case HContinue(next, a) => (s.(phase := AwaitSetup(first, firstEof, next)), [a])
          case HReady(ctx, enc) =>
            var job := ExportJob(ctx, Ascii(ExportLabel), ExportLength);
            (s.(phase := AwaitExport(first, firstEof, enc, job), ctx := ctx), [JobAction(job)])
        }
      case AwaitExport(first, firstEof, enc, job) =>
        if !e.HmacResult? then Unexpected(s)
        else match JobStep(job, e.mac) {
          case JobFailed(message) => Abort(s, false, HpkeSetupFailed, message)
          case Pending(next) => (s.(phase := AwaitExport(first, firstEof, enc, next)), [JobAction(next)])
          case Output(secret) =>
            if |enc| != RequestEncLength then Abort(s, false, HpkeSetupFailed, "HPKE sender setup failed")
            else if |secret| != ExportLength then Abort(s, false, HpkeSetupFailed, "HPKE export failed")
            else
              var token := Token(secret, enc);
              var headers := s.headers + [(EncapsulatedKeyHeader, EncodeHex(enc))];
              (s.(phase := Exchanging(Sealing(first, 0, firstEof), AwaitHead(true)), published := true, token := token),
               [PublishToken(s.generation, secret, enc), Send(s.verb, s.url, headers, true), SealAction(s.ctx, Piece(first, 0, Min32(|first| as uint32, RequestFrameBytes)))])
        }
      case Exchanging(up, rs) =>
        if ForUpload(e) then StepUpload(s, up, e) else StepResponse(s, rs, e)
      case DiscAwaitHead =>
        match e {
          case StreamFailed(ResponseBody) => Abort(s, false, Transport, "failed to get server public key")
          case ResponseHead(status, headers, redirected) =>
            if status < 100 || status > 599 then Abort(s, true, Transport, "failed to get server public key")
            else match ClassifyDiscovery(Head(status, headers, redirected)) {
              case Failure(Fault(code, message)) => Abort(s, true, code, message)
              case Success(_) => (s.(phase := DiscReading([])), [Read(ResponseBody)])
            }
          case _ => Unexpected(s)
        }
      case DiscReading(data) =>
        match e {
          case StreamFailed(ResponseBody) => Abort(s, true, Transport, "failed to read key configuration")
          case Chunk(ResponseBody, chunk, eof) =>
            var grown := data + chunk;
            if |grown| <= MaxKeyConfigBytes && !eof then (s.(phase := DiscReading(grown)), [Read(ResponseBody)])
            else match ParseConfig(grown) {
              case Success(pk) => End(s, true, Discovered(pk))
              case Failure(Fault(code, message)) => Abort(s, true, code, message)
            }
          case _ => Unexpected(s)
        }
      case Ended => Unexpected(s)
    }
  }

  /** The SPEC 5.1 request guards (origin, credentials, reserved headers), then a fresh session generation. */
  function StepStart(s: State, e: Event): (r: (State, seq<Action>))
    requires e.Start?
    ensures Contract(s, e, r)
  {
    var target := MakeOrigin(e.scheme, e.host, if e.hasPort then Some(e.port) else None, e.hasUserinfo);
    match ValidateRequest(s.origin, target, e.headers) {
      case Failure(Fault(code, message)) => Abort(s, false, code, message)
      case Success(_) =>
        (s.(phase := AwaitSession(e.hasBody), verb := e.verb, url := e.url, headers := DropFraming(e.headers)), [BeginSession])
    }
  }

  /** The upload lane (what the Go reference calls EncryptingSource.Read): seals one frame per RequestFrameBytes
      and writes it as it is sealed; an unexpected event here aborts the body, not the exchange. */
  function StepUpload(s: State, up: Upload, e: Event): (r: (State, seq<Action>))
    requires s.phase.Exchanging? && up == s.phase.upload
    ensures Contract(s, e, r)
  {
    match up {
      case Sealing(plaintext, offset, eof) =>
        var size := |plaintext| as uint32;
        var at := Min32(offset, size);
        var n := Min32(size - at, RequestFrameBytes);
        if !e.AeadSealResult? then AbortUpload(s, Transport)
        else if |e.ciphertext| != n as nat + AeadTagLength then AbortUpload(s, HpkeSetupFailed)
        else if s.ctx.seqNo == MaxSeq then AbortUpload(s, SequenceOverflow)
        else
          var bumped := s.(ctx := Bump(s.ctx));
          var next := at + n;
          if next < size then
            (WithUpload(bumped, Sealing(plaintext, next, eof)),
             FrameWrites(e.ciphertext, More) + [SealAction(bumped.ctx, Piece(plaintext, next, Min32(size - next, RequestFrameBytes)))])
          else if eof then (WithUpload(bumped, UpDone), FrameWrites(e.ciphertext, BodyEnd.Last))
          else (WithUpload(bumped, UpReading(0)), FrameWrites(e.ciphertext, More) + [Read(RequestBody)])
      case UpReading(empty) =>
        match e {
          case StreamFailed(RequestBody) => AbortUpload(s, Transport)
          case Chunk(RequestBody, data, eof) =>
            if |data| > MaxReadBytes then AbortUpload(s, Transport)
            else if |data| > 0 then (WithUpload(s, Sealing(data, 0, eof)), [SealAction(s.ctx, Piece(data, 0, Min32(|data| as uint32, RequestFrameBytes)))])
            else if eof then (WithUpload(s, UpDone), [Write([], BodyEnd.Last)])
            else if empty + 1 == MaxEmptyReads then AbortUpload(s, Transport)
            else (WithUpload(s, UpReading(empty + 1)), [Read(RequestBody)])
          case _ => AbortUpload(s, Transport)
        }
      case _ => AbortUpload(s, Transport)
    }
  }

  /** The response lane (the Go reference's Client.Open, DeriveResponseKeys and DecryptingSource): classifies
      the head (SPEC 5.1, 5.3), reads a 422 problem document, derives the response keys (SPEC 4.4.1), then
      decodes and opens frames as the caller reads. */
  function StepResponse(s: State, rs: Response, e: Event): (r: (State, seq<Action>))
    requires s.phase.Exchanging? && rs == s.phase.response
    ensures Contract(s, e, r)
  {
    match rs {
      case AwaitHead(encrypted) =>
        match e {
          case StreamFailed(ResponseBody) => Abort(s, false, Transport, "failed to make request")
          case ResponseHead(status, headers, redirected) =>
            // A browser's opaque redirect carries status 0: the redirect is the finding, not the status.
            if !redirected && (status < 100 || status > 599) then Abort(s, true, Transport, "transport reported an impossible status")
            else match Classify(encrypted, Head(status, headers, redirected)) {
              case Passthrough => End(s, false, Action.Passthrough(status, headers, []))
              case Refuse(code, message) => Abort(s, true, code, message)
              case NeedProblemBody => (WithResponse(s, ProblemReading(status, headers, [])), [Read(ResponseBody)])
              case Decrypt(nonce, requireFrame) =>
                if !ValidToken(s.token) then Abort(s, true, InvalidInput, "token fields must be 32 bytes")
                else
                  var (k, a) := RespKdfStart(s.token.requestEnc, nonce, s.token.exportedSecret);
                  (WithResponse(s, AwaitKeys(status, headers, requireFrame, k)), [a])
            }
          case _ => Unexpected(s)
        }
      case ProblemReading(status, headers, data) =>
        match e {
          case StreamFailed(ResponseBody) => Abort(s, true, Transport, "failed to read problem response")
          case Chunk(ResponseBody, chunk, eof) =>
            var grown := data + chunk;
            if |grown| <= MaxProblemBytes + 1 && !eof then (WithResponse(s, ProblemReading(status, headers, grown)), [Read(ResponseBody)])
            else
              var oversized := |grown| > MaxProblemBytes;
              var (isObject, typeValue, title) := if oversized then (false, None, None) else ParseProblem(grown);
              var d := ClassifyProblem(oversized, isObject, typeValue, title);
              if d.Refuse? then Abort(s, true, d.code, d.message) else End(s, false, Action.Passthrough(status, headers, grown))
          case _ => Unexpected(s)
        }
      case AwaitKeys(status, headers, requireFrame, kdf) =>
        if !e.HmacResult? then Abort(s, true, Transport, "unexpected event")
        else match RespKdfStep(kdf, e.mac) {
          case KFailed(message) => Abort(s, true, HpkeSetupFailed, message)
          case KContinue(next, a) => (WithResponse(s, AwaitKeys(status, headers, requireFrame, next)), [a])
          case KReady(ctx) => (WithResponse(s, Body(ctx, Dec([], 0, false, requireFrame), false)), [Done(status, DropFraming(headers))])
        }
      case Body(keys, dec, done) =>
        if !e.CallerRead? then Unexpected(s)
        else if done then End(s, false, Finished)
        else (WithResponse(s, BodyReading(keys, dec)), [Read(ResponseBody)])
      case BodyReading(keys, dec) =>
        match e {
          // SPEC 5.5: a transport failure inside the body is a truncation.
          case StreamFailed(ResponseBody) => Abort(s, false, FramingTruncated, "response body failed")
          case Chunk(ResponseBody, data, eof) =>
            if |data| > MaxReadBytes then Abort(s, false, Transport, "response body chunk too large")
            else
              var (frames, next, err) := Push(dec, data);
              if err.Some? then Abort(s, false, err.value, "invalid response framing")
              else OpenNext(s, keys, next, frames, [], eof)
          case _ => Unexpected(s)
        }
      case Opening(keys, dec, frames, chunks, eof) =>
        if !e.AeadOpenResult? || |frames| == 0 then Unexpected(s)
        else if !e.ok then Abort(s, false, AeadDecryptFailed, "frame failed to authenticate")
        else if |e.plaintext| + AeadTagLength != |frames[0].ciphertext| then Abort(s, false, AeadDecryptFailed, "AEAD returned the wrong length")
        else OpenNext(s, keys, dec, frames[1..], if |e.plaintext| > 0 then chunks + [e.plaintext] else chunks, eof)
      case RespEnded => Unexpected(s)
    }
  }

  /** One EmitPlaintext per opened frame, in order; no concatenation. */
  function Emits(chunks: seq<bytes>): (acts: seq<Action>)
    ensures |acts| == |chunks| && forall i :: 0 <= i < |acts| ==> acts[i] == EmitPlaintext(chunks[i])
  {
    seq(|chunks|, i requires 0 <= i < |chunks| => EmitPlaintext(chunks[i]))
  }

  /** Opens the next frame of the chunk, or releases what authenticated: plaintext is released only once every
      frame of the chunk has authenticated, and the token is cleared on the read after the last. */
  function OpenNext(s: State, keys: Ctx, dec: Dec, frames: seq<Framed>, chunks: seq<bytes>, eof: bool): (r: (State, seq<Action>))
    requires s.phase.Exchanging?
    ensures Ends(r.1) ==> Ending(s, r)
    ensures !Ends(r.1) ==> NoClear(r.1)
    ensures forall i :: 0 <= i < |r.1| && r.1[i].EmitPlaintext? ==> r.1[i].data in chunks
    ensures r.0.phase.Exchanging? && r.0.phase.response.Opening? ==> r.0.phase.response.chunks == chunks
  {
    if |frames| > 0 then
      // SPEC 4.3: a complete frame shorter than the tag is an authentication failure.
      if |frames[0].ciphertext| < AeadTagLength then Abort(s, false, AeadDecryptFailed, "frame shorter than the AEAD tag")
      else (WithResponse(s, Opening(keys, dec, frames, chunks, eof)), [AeadOpen(keys.key, ComputeNonce(keys.baseNonce, frames[0].seqNo), frames[0].ciphertext)])
    else if eof then
      match Finish(dec) {
        case Some(code) => Abort(s, false, code, "truncated response frame")
        case None => if |chunks| > 0 then (WithResponse(s, Body(keys, dec, true)), Emits(chunks)) else End(s, false, Finished)
      }
    else if |chunks| > 0 then (WithResponse(s, Body(keys, dec, false)), Emits(chunks))
    else (WithResponse(s, BodyReading(keys, dec)), [Read(ResponseBody)])
  }

  // ---------------------------------------------------------------------------
  // Port self-check: the five primitives through known-answer vectors. The
  // handler performs SelfCheckActions in order and hands the result events to
  // SelfCheckJudge, which names every failed check.

  /** DecodeHex for the vector constants, empty on bad input. */
  function FromHex(s: string): bytes { match DecodeHex(s) case Some(b) => b case None => [] }

  /** The AES-256-GCM known-answer key, bytes 0 to 31. */
  const GcmKey: bytes := Iota(32)

  /** The AES-256-GCM known-answer nonce, bytes 0 to 11. */
  const GcmNonce: bytes := Iota(12)

  /** The AES-256-GCM ciphertext of "ehbp" under GcmKey and GcmNonce. */
  const GcmCt: bytes := FromHex("226ab46b72d4be2b87fabbe9dbe0bfc2adbce017")

  /** Alice's private key of RFC 7748 section 6.1. */
  const AliceSk: bytes := FromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")

  /** Alice's public key of RFC 7748 section 6.1. */
  const AlicePk: bytes := FromHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

  /** Bob's public key of RFC 7748 section 6.1. */
  const BobPk: bytes := FromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

  /** The shared secret of RFC 7748 section 6.1. */
  const AliceBobShared: bytes := FromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

  /** The key of RFC 4231 test case 1. */
  const HmacKey: bytes := Seq.Repeat(0x0b, 20)

  /** The HMAC-SHA256 of "Hi There" under HmacKey (RFC 4231 test case 1). */
  const HmacTag: bytes := FromHex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

  /** The actions of the port self-check, in order: the five primitives on known-answer vectors, a tampered tag,
      a frame shorter than the tag, two random draws. */
  const SelfCheckActions: seq<Action> := [
    HmacSha256(HmacKey, Ascii("Hi There")),
    X25519(AliceSk, BasePoint),
    X25519(AliceSk, BobPk),
    AeadSeal(GcmKey, GcmNonce, Ascii("ehbp")),
    AeadOpen(GcmKey, GcmNonce, GcmCt),
    AeadOpen(GcmKey, GcmNonce, GcmCt[.. |GcmCt| - 1] + [((GcmCt[|GcmCt| - 1] as bv8) ^ 1) as uint8]),
    AeadOpen(GcmKey, GcmNonce, GcmCt[.. 8]),
    RandomBytes(32),
    RandomBytes(32)]

  /** Names every failed self-check given the result events of SelfCheckActions in order; empty when all pass. */
  function SelfCheckJudge(results: seq<Event>): seq<string>
  {
    if |results| != |SelfCheckActions| then ["self-check: wrong number of results"]
    else
      (if results[0] != HmacResult(HmacTag) then ["HmacSha256: RFC 4231 test case 1"] else []) +
      (if results[1] != X25519Result(AlicePk) then ["X25519: RFC 7748 base point"] else []) +
      (if results[2] != X25519Result(AliceBobShared) then ["X25519: RFC 7748 shared secret"] else []) +
      (if results[3] != AeadSealResult(GcmCt) then ["AeadSeal: known answer"] else []) +
      (if results[4] != AeadOpenResult(true, Ascii("ehbp")) then ["AeadOpen: known answer"] else []) +
      (if !results[5].AeadOpenResult? || results[5].ok then ["AeadOpen: accepted a tampered tag"] else []) +
      (if !results[6].AeadOpenResult? || results[6].ok then ["AeadOpen: accepted a frame shorter than the tag"] else []) +
      (if !results[7].RandomResult? || !results[8].RandomResult? || |results[7].data| != 32 || |results[8].data| != 32 then ["RandomBytes: length"] else []) +
      (if results[7] == results[8] then ["RandomBytes: repeated output"] else [])
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only; nothing below is compiled): the frame decoder as a
  // stream, the ghost invariant over State, nonce uniqueness per lane, result
  // validation and key binding. spec_rules.dfy states the SPEC rules on top.

  // ---- The decoder numbers frames consecutively from d.next (SPEC 4.3, 6.2.1).

  /** Holds when fs extends acc by frames numbered from .. upto-1 in order. */
  ghost predicate Consecutive(fs: seq<Framed>, acc: seq<Framed>, from: uint64, upto: uint64)
  {
    && |fs| >= |acc| && fs[..|acc|] == acc && upto as nat == from as nat + |fs| - |acc|
    && forall k :: |acc| <= k < |fs| ==> fs[k].seqNo as nat == from as nat + k - |acc|
  }

  /** Consecutive composes: from a to b then from b to c is from a to c. */
  lemma ConsecutiveTrans(fs: seq<Framed>, mid: seq<Framed>, acc: seq<Framed>, a: uint64, b: uint64, c: uint64)
    requires Consecutive(mid, acc, a, b) && Consecutive(fs, mid, b, c)
    ensures Consecutive(fs, acc, a, c)
  {
    assert fs[..|acc|] == fs[..|mid|][..|acc|];
  }

  /** Frames numbers the frames it yields consecutively from d.next. */
  lemma FramesConsecutive(d: Dec, buf: bytes, i: nat, acc: seq<Framed>)
    requires i <= |buf|
    ensures var r := Frames(d, buf, i, acc); Consecutive(r.0, acc, d.next, r.1.next)
    decreases |buf| - i
  {
    if |buf| - i >= 4 {
      var length := U32(buf, i);
      if length == 0 { FramesConsecutive(d, buf, i + 4, acc); }
      else if length <= MaxChunkBytes && |buf| - i >= 4 + length as nat && d.next != MaxSeq {
        var acc' := acc + [Framed(d.next, buf[i + 4 .. i + 4 + length as nat])];
        var d2 := Dec([], d.next + 1, true, d.requireFrame);
        FramesConsecutive(d2, buf, i + 4 + length as nat, acc');
        var r := Frames(d2, buf, i + 4 + length as nat, acc');
        assert Consecutive(acc', acc, d.next, d2.next);
        ConsecutiveTrans(r.0, acc', acc, d.next, d2.next, r.1.next);
      }
    }
  }

  /** Proof helper for PushConsecutive. */
  lemma PushFromConsecutive(d: Dec, data: bytes, i: nat, acc: seq<Framed>)
    requires i <= |data|
    ensures var r := PushFrom(d, data, i, acc); Consecutive(r.0, acc, d.next, r.1.next)
    decreases |data| - i
  {
    if |d.pending| == 0 { FramesConsecutive(d, data, i, acc); }
    else if i == |data| {}
    else {
      var take := Math.Min(|data| - i, FrameNeed(d.pending));
      FramesConsecutive(d, d.pending + data[i .. i + take], 0, acc);
      var fr := Frames(d, d.pending + data[i .. i + take], 0, acc);
      if fr.2.None? {
        PushFromConsecutive(fr.1, data, i + take, fr.0);
        var r := PushFrom(fr.1, data, i + take, fr.0);
        ConsecutiveTrans(r.0, fr.0, acc, d.next, fr.1.next, r.1.next);
      }
    }
  }

  /** Push numbers the frames it yields consecutively from d.next (SPEC 4.3, 6.2.1). */
  lemma PushConsecutive(d: Dec, data: bytes)
    ensures var r := Push(d, data); Consecutive(r.0, [], d.next, r.1.next)
  { PushFromConsecutive(d, data, 0, []); }

  // ---- The decoder is a stream: any chunking yields the one-shot result.

  /** Holds for what Frames leaves pending: never a complete, oversized or empty frame. */
  ghost predicate WFPending(p: bytes)
  {
    |p| < 4 || (var n := U32(p, 0); n != 0 && n <= MaxChunkBytes && |p| < 4 + n as nat)
  }

  /** Frames from offset i equals Frames from 0 over the suffix. */
  lemma FramesShift(d: Dec, buf: bytes, i: nat, acc: seq<Framed>)
    requires i <= |buf|
    ensures Frames(d, buf, i, acc) == Frames(d, buf[i..], 0, acc)
    decreases |buf| - i
  {
    if |buf| - i >= 4 {
      U32Slice(buf, i);
      var length := U32(buf, i);
      if length == 0 {
        FramesShift(d, buf, i + 4, acc);
        FramesShift(d, buf[i..], 4, acc);
        assert buf[i..][4..] == buf[i + 4..];
      } else if length <= MaxChunkBytes && |buf| - i >= 4 + length as nat && d.next != MaxSeq {
        var n := 4 + length as nat;
        assert buf[i..][4 .. n] == buf[i + 4 .. i + n];
        var acc' := acc + [Framed(d.next, buf[i + 4 .. i + n])];
        var d2 := Dec([], d.next + 1, true, d.requireFrame);
        FramesShift(d2, buf, i + n, acc');
        FramesShift(d2, buf[i..], n, acc');
        assert buf[i..][n..] == buf[i + n..];
      }
    }
  }

  /** What Frames leaves pending is WFPending. */
  lemma FramesPendingWF(d: Dec, buf: bytes, i: nat, acc: seq<Framed>)
    requires i <= |buf|
    ensures var r := Frames(d, buf, i, acc); r.2.None? ==> WFPending(r.1.pending)
    decreases |buf| - i
  {
    if |buf| - i >= 4 {
      U32Slice(buf, i);
      var length := U32(buf, i);
      if length == 0 { FramesPendingWF(d, buf, i + 4, acc); }
      else if length <= MaxChunkBytes && |buf| - i >= 4 + length as nat && d.next != MaxSeq {
        FramesPendingWF(Dec([], d.next + 1, true, d.requireFrame), buf, i + 4 + length as nat, acc + [Framed(d.next, buf[i + 4 .. i + 4 + length as nat])]);
      }
    }
  }

  /** An incomplete frame alone yields nothing and stays pending. */
  lemma WFPendingNoFrame(d: Dec, p: bytes, acc: seq<Framed>)
    requires WFPending(p)
    ensures Frames(d, p, 0, acc) == (acc, d.(pending := p), None)
  {}

  /** The input's pending bytes only show in what an error returns. */
  lemma FramesPendingIrrelevant(d: Dec, p: bytes, buf: bytes, i: nat, acc: seq<Framed>)
    requires i <= |buf|
    ensures var a := Frames(d, buf, i, acc); var b := Frames(d.(pending := p), buf, i, acc);
      a.0 == b.0 && a.2 == b.2 && (a.2.None? ==> a.1 == b.1)
    decreases |buf| - i
  {
    if |buf| - i >= 4 {
      var length := U32(buf, i);
      if length == 0 { FramesPendingIrrelevant(d, p, buf, i + 4, acc); }
    }
  }

  /** Frames over buf1 then buf2 equals Frames over buf1 + buf2. */
  lemma FramesAppend(d: Dec, buf1: bytes, buf2: bytes, i: nat, acc: seq<Framed>)
    requires i <= |buf1| && |d.pending| == 0
    ensures var L := Frames(d, buf1, i, acc); var R := Frames(d, buf1 + buf2, i, acc);
      && (L.2.Some? ==> R == L)
      && (L.2.None? ==> R == Frames(L.1.(pending := []), L.1.pending + buf2, 0, L.0))
    decreases |buf1| - i
  {
    var whole := buf1 + buf2;
    if |buf1| - i < 4 {
      FramesShift(d, whole, i, acc);
      assert whole[i..] == buf1[i..] + buf2;
    } else {
      assert U32(whole, i) == U32(buf1, i);
      var length := U32(buf1, i);
      if length == 0 { FramesAppend(d, buf1, buf2, i + 4, acc); }
      else if length > MaxChunkBytes {}
      else if |buf1| - i < 4 + length as nat {
        FramesShift(d, whole, i, acc);
        assert whole[i..] == buf1[i..] + buf2;
      } else if d.next == MaxSeq {}
      else {
        var n := 4 + length as nat;
        assert whole[i + 4 .. i + n] == buf1[i + 4 .. i + n];
        FramesAppend(Dec([], d.next + 1, true, d.requireFrame), buf1, buf2, i + n, acc + [Framed(d.next, buf1[i + 4 .. i + n])]);
      }
    }
  }

  /** Push over a chunk yields what Frames yields over the pending bytes plus the chunk. */
  lemma PushIsOneShot(d: Dec, data: bytes, i: nat, acc: seq<Framed>)
    requires i <= |data| && WFPending(d.pending)
    ensures var P := PushFrom(d, data, i, acc); var One := Frames(d.(pending := []), d.pending + data[i..], 0, acc);
      P.0 == One.0 && P.2 == One.2 && (One.2.None? ==> P.1 == One.1)
    decreases |data| - i
  {
    hide *;
    reveal PushFrom;
    var d0 := d.(pending := []);
    if |d.pending| == 0 {
      FramesShift(d, data, i, acc);
      assert d0 == d && d.pending + data[i..] == data[i..];
    } else if i == |data| {
      assert d.pending + data[i..] == d.pending;
      WFPendingNoFrame(d0, d.pending, acc);
    } else {
      reveal Math.Min;
      var take := Math.Min(|data| - i, FrameNeed(d.pending));
      var buf1 := d.pending + data[i .. i + take];
      var rest := data[i + take ..];
      assert buf1 + rest == d.pending + data[i..];
      FramesPendingIrrelevant(d, [], buf1, 0, acc);
      var fr := Frames(d, buf1, 0, acc);
      assert PushFrom(d, data, i, acc) == (if fr.2.Some? then fr else PushFrom(fr.1, data, i + take, fr.0));
      FramesAppend(d0, buf1, rest, 0, acc);
      if fr.2.None? {
        FramesPendingWF(d, buf1, 0, acc);
        PushIsOneShot(fr.1, data, i + take, fr.0);
      }
    }
  }

  /** Frames with an accumulator is the accumulator plus Frames without one. */
  lemma FramesAcc(d: Dec, buf: bytes, i: nat, acc: seq<Framed>)
    requires i <= |buf|
    ensures var a := Frames(d, buf, i, acc); var b := Frames(d, buf, i, []); a == (acc + b.0, b.1, b.2)
    decreases |buf| - i
  {
    if |buf| - i >= 4 {
      var length := U32(buf, i);
      if length == 0 { FramesAcc(d, buf, i + 4, acc); }
      else if length <= MaxChunkBytes && |buf| - i >= 4 + length as nat && d.next != MaxSeq {
        var f := Framed(d.next, buf[i + 4 .. i + 4 + length as nat]);
        var d2 := Dec([], d.next + 1, true, d.requireFrame);
        var j := i + 4 + length as nat;
        FramesAcc(d2, buf, j, acc + [f]);
        FramesAcc(d2, buf, j, [f]);
        var b := Frames(d2, buf, j, []);
        assert Frames(d, buf, i, acc) == Frames(d2, buf, j, acc + [f]) == (acc + [f] + b.0, b.1, b.2);
        assert [] + [f] == [f];
        assert Frames(d, buf, i, []) == Frames(d2, buf, j, [f]) == ([f] + b.0, b.1, b.2);
        assert acc + [f] + b.0 == acc + ([f] + b.0);
        var c := Frames(d, buf, i, []);
        assert Frames(d, buf, i, acc) == (acc + c.0, c.1, c.2);
      } else { assert acc + [] == acc; }
    } else { assert acc + [] == acc; }
  }

  /** Push over the chunks in turn, stopping at the first error. */
  ghost function PushAll(d: Dec, chunks: seq<bytes>): (seq<Framed>, Dec, Option<Code>)
    decreases |chunks|
  {
    if |chunks| == 0 then ([], d, None)
    else
      var p := Push(d, chunks[0]);
      if p.2.Some? then p
      else var q := PushAll(p.1, chunks[1..]); (p.0 + q.0, q.1, q.2)
  }

  /** Push over any chunking yields the frames, decoder and error of Frames over the concatenation. */
  lemma PushAllIsOneShot(d: Dec, chunks: seq<bytes>)
    requires WFPending(d.pending)
    ensures var All := PushAll(d, chunks); var One := Frames(d.(pending := []), d.pending + Seq.Flatten(chunks), 0, []);
      All.0 == One.0 && All.2 == One.2 && (One.2.None? ==> All.1 == One.1)
    decreases |chunks|
  {
    var d0 := d.(pending := []);
    if |chunks| == 0 {
      assert d.pending + Seq.Flatten(chunks) == d.pending;
      WFPendingNoFrame(d0, d.pending, []);
    } else {
      var c0 := chunks[0];
      var rest := Seq.Flatten(chunks[1..]);
      assert d.pending + Seq.Flatten(chunks) == (d.pending + c0) + rest;
      PushIsOneShot(d, c0, 0, []);
      var p := Push(d, c0);
      FramesAppend(d0, d.pending + c0, rest, 0, []);
      if p.2.None? {
        FramesPendingWF(d0, d.pending + c0, 0, []);
        PushAllIsOneShot(p.1, chunks[1..]);
        FramesAcc(p.1.(pending := []), p.1.pending + rest, 0, p.0);
      }
    }
  }

  // ---- The wire: Frame(ct_0) + ... + Frame(ct_m-1) decodes to those frames numbered from d.next.

  /** The wire bytes of these ciphertexts: Frame(ct_0) + ... + Frame(ct_m-1). */
  ghost function Wire(cts: seq<bytes>): bytes
    requires forall c <- cts :: |c| < 0x1_0000_0000
  {
    if |cts| == 0 then [] else Frame(cts[0]) + Wire(cts[1..])
  }

  /** The ciphertexts as frames numbered consecutively from from. */
  ghost function Numbered(cts: seq<bytes>, from: uint64): seq<Framed>
    requires from as nat + |cts| <= MaxSeq as nat
  {
    seq(|cts|, k requires 0 <= k < |cts| => Framed(from + k as uint64, cts[k]))
  }

  /** One complete frame at the front of the buffer is taken and numbered d.next. */
  lemma FramesOneFrame(d: Dec, c0: bytes, rest: bytes, acc: seq<Framed>)
    requires |d.pending| == 0 && 0 < |c0| <= MaxChunkBytes as nat && d.next != MaxSeq
    ensures Frames(d, Frame(c0) + rest, 0, acc) == Frames(Dec([], d.next + 1, true, d.requireFrame), rest, 0, acc + [Framed(d.next, c0)])
  {
    var buf := Frame(c0) + rest;
    var n := 4 + |c0|;
    U32BE32(|c0| as uint32, c0 + rest);
    assert buf == BE32(|c0| as uint32) + (c0 + rest);
    assert U32(buf, 0) == |c0| as uint32;
    assert buf[4 .. n] == c0;
    var d2 := Dec([], d.next + 1, true, d.requireFrame);
    assert Frames(d, buf, 0, acc) == Frames(d2, buf, n, acc + [Framed(d.next, c0)]);
    FramesShift(d2, buf, n, acc + [Framed(d.next, c0)]);
    assert buf[n..] == rest;
  }

  /** Proof helper for WireFrames. */
  lemma NumberedCons(cts: seq<bytes>, from: uint64)
    requires |cts| > 0 && from as nat + |cts| <= MaxSeq as nat
    ensures Numbered(cts, from) == [Framed(from, cts[0])] + Numbered(cts[1..], from + 1)
  {
    var l, r := Numbered(cts, from), [Framed(from, cts[0])] + Numbered(cts[1..], from + 1);
    assert |l| == |r|;
    assert forall k :: 0 <= k < |l| ==> l[k] == r[k];
  }

  /** Frames over Wire(cts) yields exactly the frames Numbered from d.next, with no error. */
  lemma WireFrames(d: Dec, cts: seq<bytes>, acc: seq<Framed>)
    requires |d.pending| == 0
    requires forall c <- cts :: 0 < |c| <= MaxChunkBytes as nat
    requires d.next as nat + |cts| <= MaxSeq as nat
    ensures Frames(d, Wire(cts), 0, acc) == (acc + Numbered(cts, d.next), d.(next := d.next + |cts| as uint64, framed := d.framed || |cts| > 0), None)
    decreases |cts|
  {
    hide *; reveal TWO_TO_THE_32;
    reveal Wire;
    if |cts| == 0 {
      reveal Frames, Numbered;
      assert acc + Numbered(cts, d.next) == acc;
    } else {
      var c0 := cts[0];
      var d2 := Dec([], d.next + 1, true, d.requireFrame);
      var acc' := acc + [Framed(d.next, c0)];
      FramesOneFrame(d, c0, Wire(cts[1..]), acc);
      WireFrames(d2, cts[1..], acc');
      NumberedCons(cts, d.next);
      assert acc' + Numbered(cts[1..], d2.next) == acc + Numbered(cts, d.next);
    }
  }

  /** Framing is lossless (SPEC 4.3): the wire of these ciphertexts, split at any chunk boundaries, decodes to
      exactly those frames in order, numbered from d.next, with no error. */
  lemma FramingRoundTrip(d: Dec, cts: seq<bytes>, chunks: seq<bytes>)
    requires |d.pending| == 0
    requires forall c <- cts :: 0 < |c| <= MaxChunkBytes as nat
    requires d.next as nat + |cts| <= MaxSeq as nat
    requires Seq.Flatten(chunks) == Wire(cts)
    ensures PushAll(d, chunks) == (Numbered(cts, d.next), d.(next := d.next + |cts| as uint64, framed := d.framed || |cts| > 0), None)
  {
    hide *; reveal TWO_TO_THE_32;
    PushAllIsOneShot(d, chunks);
    assert d.pending + Seq.Flatten(chunks) == Wire(cts);
    assert d.(pending := []) == d;
    WireFrames(d, cts, []);
    assert [] + Numbered(cts, d.next) == Numbered(cts, d.next);
  }

  // ---- The ghost invariant over the client state.

  /** Holds when frames carry the consecutive sequence numbers just before next. */
  ghost predicate FramesEndAt(frames: seq<Framed>, next: uint64)
  {
    |frames| <= next as nat && forall k :: 0 <= k < |frames| ==> frames[k].seqNo as nat == next as nat - |frames| + k
  }

  /** Holds when the response derivation in rs is RespKdf over this exchange's token and a 32-byte nonce (SPEC
      4.4.1, 6.2): Extract(requestEnc + nonce, exportedSecret), then the "key" and "nonce" expansions. */
  ghost predicate AwaitKeysInv(rs: Response, token: Token)
    requires rs.AwaitKeys?
  {
    && RespKdfInv(rs.kdf)
    && (rs.kdf.stage == 0 ==> rs.kdf.job.ikm == token.exportedSecret && |rs.kdf.job.salt| == RequestEncLength + ResponseNonceLength && rs.kdf.job.salt[..RequestEncLength] == token.requestEnc)
  }

  /** The ghost invariant over the client state: encryption is committed to only with a plaintext byte in hand
      (SPEC 5.1, 7.4); the export and response jobs are this exchange's; Opening frames end at dec.next; no kept
      header is reserved. */
  ghost predicate Inv(s: State)
  {
    // encryption is committed to only once a plaintext byte was read (SPEC 5.1, 7.4)
    && (s.phase.AwaitSetup? ==> |s.phase.first| > 0)
    && (s.phase.AwaitExport? ==> |s.phase.first| > 0 && Continues(s.phase.job, ExportJob(s.ctx, Ascii(ExportLabel), ExportLength)))
    && (s.phase.Exchanging? && s.phase.response.AwaitKeys? ==> AwaitKeysInv(s.phase.response, s.token))
    && (s.phase.Exchanging? && s.phase.response.Opening? ==>
          |s.phase.response.frames| > 0 && FramesEndAt(s.phase.response.frames, s.phase.response.dec.next) && forall c <- s.phase.response.chunks :: |c| > 0)
    && (forall i :: 0 <= i < |s.headers| ==> !ReservedHeader(s.headers[i].0))
  }

  /** Inv holds of Initial and ResponseOnly. */
  lemma InitialInv(origin: Origin, publicKey: bytes, token: Token)
    ensures Inv(Initial(origin, publicKey)) && Inv(ResponseOnly(origin, token))
  {}

  /** OpenNext preserves Inv. */
  lemma OpenNextInv(s: State, keys: Ctx, dec: Dec, frames: seq<Framed>, chunks: seq<bytes>, eof: bool)
    requires s.phase.Exchanging? && Inv(s) && FramesEndAt(frames, dec.next) && forall c <- chunks :: |c| > 0
    ensures Inv(OpenNext(s, keys, dec, frames, chunks, eof).0)
  {}

  /** Proof helper for StepInv: Inv in Idle (the request guards keep no reserved header). */
  lemma InvStart(s: State, e: Event)
    requires Inv(s) && s.phase.Idle?
    ensures Inv(Step(s, e).0)
  {
    if e.Start? {
      var target := MakeOrigin(e.scheme, e.host, if e.hasPort then Some(e.port) else None, e.hasUserinfo);
      if ValidateRequest(s.origin, target, e.headers).Success? {
        ValidateHeadersOk(e.headers, 0);
        DropFramingKeeps(e.headers);
      }
    }
  }

  /** Proof helper for StepInv: Inv in AwaitExport (the export job continues). */
  lemma InvExport(s: State, e: Event)
    requires Inv(s) && s.phase.AwaitExport?
    ensures Inv(Step(s, e).0)
  {
    if e.HmacResult? && JobStep(s.phase.job, e.mac).Pending? { JobStepContinues(s.phase.job, e.mac, ExportJob(s.ctx, Ascii(ExportLabel), ExportLength)); }
  }

  /** Proof helper for StepInv: Inv on the response lane (the derivation continues, the frames stay consecutive). */
  lemma InvResponse(s: State, e: Event)
    requires Inv(s) && s.phase.Exchanging? && !ForUpload(e)
    ensures Inv(Step(s, e).0)
  {
    var rs := s.phase.response;
    if e.CallerClose? {
    } else if rs.AwaitKeys? && e.HmacResult? {
      RespKdfStepInv(rs.kdf, e.mac);
    } else if rs.BodyReading? && e.Chunk? && e.stream.ResponseBody? {
      PushConsecutive(rs.dec, e.data);
      var p := Push(rs.dec, e.data);
      if p.2.None? { OpenNextInv(s, rs.keys, p.1, p.0, [], e.eof); }
    } else if rs.Opening? && e.AeadOpenResult? && |rs.frames| > 0 && e.ok && |e.plaintext| + AeadTagLength == |rs.frames[0].ciphertext| {
      OpenNextInv(s, rs.keys, rs.dec, rs.frames[1..], if |e.plaintext| > 0 then rs.chunks + [e.plaintext] else rs.chunks, rs.eof);
    }
  }

  /** Proof helper for StepInv: Inv in every other phase. */
  lemma InvElsewhere(s: State, e: Event)
    requires Inv(s) && !s.phase.Idle? && !s.phase.AwaitExport? && !(s.phase.Exchanging? && !ForUpload(e))
    ensures Inv(Step(s, e).0)
  {}

  /** Step preserves Inv. */
  lemma StepInv(s: State, e: Event)
    requires Inv(s)
    ensures Inv(Step(s, e).0)
  {
    if s.phase.Idle? { InvStart(s, e); }
    else if s.phase.AwaitExport? { InvExport(s, e); }
    else if s.phase.Exchanging? && !ForUpload(e) { InvResponse(s, e); }
    else { InvElsewhere(s, e); }
  }

  // ---- Nonce uniqueness: one lane of AEAD calls, seen as a view of the state.
  //
  // A lane is live once its context exists, dead once it can issue no more
  // calls, and has a call outstanding (`out`) between issuing one and seeing
  // its result. `mark` is the sequence number the next call uses; the lane's
  // nonces are ComputeNonce(base, mark).

  /** One lane of AEAD calls as seen from the state: (live, dead, out, mark, key, base). A lane is live once its
      context exists, dead once it can issue no more calls, out while a call is outstanding; mark is the
      sequence number the next call uses, so the lane's nonces are ComputeNonce(base, mark). A synonym, so
      nothing is compiled. */
  type View = (bool, bool, bool, nat, bytes, bytes)

  /** Whether the lane's context exists. */
  ghost function Live(v: View): bool { v.0 }

  /** Whether the lane can issue no more calls. */
  ghost function Dead(v: View): bool { v.1 }

  /** Whether a call is outstanding. */
  ghost function Out(v: View): bool { v.2 }

  /** The sequence number the lane's next call uses. */
  ghost function Mark(v: View): nat { v.3 }

  /** The lane's key. */
  ghost function VKey(v: View): bytes { v.4 }

  /** The lane's nonce base. */
  ghost function Base(v: View): bytes { v.5 }

  /** Builds a View. */
  ghost function MkView(live: bool, dead: bool, out: bool, mark: nat, key: bytes, base: bytes): View { (live, dead, out, mark, key, base) }

  /** Holds when w is a view one step may produce from v: a live lane stays live and, unless dead, keeps its key
      and base with a non-decreasing mark; a dead lane stays dead and issues nothing; an issuing step leaves a
      call outstanding, and a mark that does not move keeps the call outstanding. */
  ghost predicate ViewStep(v: View, w: View, issued: bool)
  {
    && (issued ==> Live(w) && Out(w) && !Dead(w))
    && (Live(v) ==> Live(w) && (Dead(w) || (Mark(w) >= Mark(v) && VKey(w) == VKey(v) && Base(w) == Base(v))))
    && (Live(v) && Out(v) && !Dead(w) && Mark(w) == Mark(v) ==> !issued && Out(w))
    && (Dead(v) ==> Dead(w) && !issued)
  }

  /** Along any run of views, the marks of the steps that issue a call strictly increase under one key and base. */
  lemma MarksIncrease(views: seq<View>, issued: seq<bool>, i: nat, j: nat)
    requires |views| == |issued| + 1
    requires forall k :: 0 <= k < |issued| ==> ViewStep(views[k], views[k + 1], issued[k])
    requires i < j < |issued| && issued[i] && issued[j]
    ensures Mark(views[i + 1]) < Mark(views[j + 1]) && VKey(views[i + 1]) == VKey(views[j + 1]) && Base(views[i + 1]) == Base(views[j + 1])
  {
    var m, key, base := Mark(views[i + 1]), VKey(views[i + 1]), Base(views[i + 1]);
    var k := i + 1;
    while k < j
      invariant i + 1 <= k <= j
      invariant Live(views[k]) && (Dead(views[k]) || (Mark(views[k]) >= m && VKey(views[k]) == key && Base(views[k]) == base && (Mark(views[k]) == m ==> Out(views[k]))))
    {
      assert ViewStep(views[k], views[k + 1], issued[k]);
      k := k + 1;
    }
    assert ViewStep(views[j], views[j + 1], issued[j]);
  }

  /** Holds when the list issues an AeadSeal. */
  ghost predicate HasSeal(acts: seq<Action>) { exists k :: 0 <= k < |acts| && acts[k].AeadSeal? }

  /** Holds when the list issues at most one AeadSeal. */
  ghost predicate OneSeal(acts: seq<Action>) { forall k, l :: 0 <= k < |acts| && 0 <= l < |acts| && acts[k].AeadSeal? && acts[l].AeadSeal? ==> k == l }

  /** Holds when the list issues an AeadOpen. */
  ghost predicate HasOpen(acts: seq<Action>) { exists k :: 0 <= k < |acts| && acts[k].AeadOpen? }

  /** Holds when the list issues at most one AeadOpen. */
  ghost predicate OneOpen(acts: seq<Action>) { forall k, l :: 0 <= k < |acts| && 0 <= l < |acts| && acts[k].AeadOpen? && acts[l].AeadOpen? ==> k == l }

  /** The request lane as a View: the HPKE sender context seals frames in sequence, outstanding while Sealing. */
  ghost function SealView(s: State): View
  {
    var ex := s.phase.Exchanging?;
    MkView(ex, ex && !s.phase.upload.Sealing? && !s.phase.upload.UpReading?, ex && s.phase.upload.Sealing?, s.ctx.seqNo as nat, s.ctx.key, s.ctx.baseNonce)
  }

  /** Holds when Step from s on e moves the seal view as ViewStep allows, issues at most one seal, and seals
      under the context's key and ComputeNonce(baseNonce, seqNo), at most RequestFrameBytes of plaintext (SPEC
      4.3). */
  ghost predicate SealFacts(s: State, e: Event)
  {
    var r := Step(s, e);
    && ViewStep(SealView(s), SealView(r.0), HasSeal(r.1)) && OneSeal(r.1)
    && forall k :: 0 <= k < |r.1| && r.1[k].AeadSeal? ==>
         r.1[k].key == r.0.ctx.key && r.1[k].nonce == ComputeNonce(r.0.ctx.baseNonce, r.0.ctx.seqNo) && |r.1[k].plaintext| <= RequestFrameBytes as nat
  }

  /** Proof helper for StepSealView: SealFacts in AwaitExport. */
  lemma SealFactsExport(s: State, e: Event)
    requires s.phase.AwaitExport?
    ensures SealFacts(s, e)
  {}

  /** Proof helper for StepSealView: SealFacts on the upload lane. */
  lemma SealFactsUpload(s: State, e: Event)
    requires s.phase.Exchanging? && ForUpload(e)
    ensures SealFacts(s, e)
  {}

  /** Proof helper for StepSealView: SealFacts in every other phase. */
  lemma SealFactsElsewhere(s: State, e: Event)
    requires !s.phase.AwaitExport? && !(s.phase.Exchanging? && ForUpload(e))
    ensures SealFacts(s, e)
  {}

  /** Every step satisfies SealFacts. */
  lemma StepSealView(s: State, e: Event)
    ensures SealFacts(s, e)
  {
    if s.phase.AwaitExport? { SealFactsExport(s, e); }
    else if s.phase.Exchanging? && ForUpload(e) { SealFactsUpload(s, e); }
    else { SealFactsElsewhere(s, e); }
  }

  /** The response lane as a View: the derived context opens the frames the decoder numbered; mark is the frame
      being opened, else dec.next. */
  ghost function OpenView(s: State): View
  {
    if !s.phase.Exchanging? then MkView(false, false, false, 0, [], [])
    else
      var rs := s.phase.response;
      if rs.Opening? then MkView(true, false, true, if |rs.frames| > 0 then rs.frames[0].seqNo as nat else rs.dec.next as nat, rs.keys.key, rs.keys.baseNonce)
      else if rs.Body? || rs.BodyReading? then MkView(true, false, false, rs.dec.next as nat, rs.keys.key, rs.keys.baseNonce)
      else if rs.RespEnded? then MkView(true, true, false, 0, [], [])
      else MkView(false, false, false, 0, [], [])
  }

  /** Holds when Step from s on e moves the open view as ViewStep allows, issues at most one open, and opens
      under the lane's key and ComputeNonce(base, mark). */
  ghost predicate OpenFacts(s: State, e: Event)
  {
    var r := Step(s, e); var w := OpenView(r.0);
    && ViewStep(OpenView(s), w, HasOpen(r.1)) && OneOpen(r.1)
    && forall k :: 0 <= k < |r.1| && r.1[k].AeadOpen? ==> r.1[k].key == VKey(w) && r.1[k].nonce == ComputeNonce(Base(w), Mark(w) as uint64)
  }

  /** Proof helper for StepOpenView: OpenFacts on the response lane. */
  lemma OpenFactsResponse(s: State, e: Event)
    requires Inv(s) && s.phase.Exchanging? && !ForUpload(e)
    ensures OpenFacts(s, e)
  {
    if e.Chunk? && s.phase.response.BodyReading? { PushConsecutive(s.phase.response.dec, e.data); }
  }

  /** Proof helper for StepOpenView: OpenFacts in every other phase. */
  lemma OpenFactsElsewhere(s: State, e: Event)
    requires Inv(s) && !(s.phase.Exchanging? && !ForUpload(e))
    ensures OpenFacts(s, e)
  {}

  /** Every step satisfies OpenFacts. */
  lemma StepOpenView(s: State, e: Event)
    requires Inv(s)
    ensures OpenFacts(s, e)
  {
    if s.phase.Exchanging? && !ForUpload(e) { OpenFactsResponse(s, e); } else { OpenFactsElsewhere(s, e); }
  }

  // ---- A run of the client: states[k+1] is Step(states[k], events[k]).0.

  /** Holds when states is a run of Step over events: states[k+1] is Step(states[k], events[k]).0. */
  ghost predicate IsRun(states: seq<State>, events: seq<Event>)
  {
    |states| == |events| + 1 && forall k :: 0 <= k < |events| ==> states[k + 1] == Step(states[k], events[k]).0
  }

  /** The actions of step k of a run. */
  ghost function Acts(states: seq<State>, events: seq<Event>, k: nat): seq<Action>
    requires IsRun(states, events) && k < |events|
  {
    Step(states[k], events[k]).1
  }

  /** Inv holds at every state of a run that starts in it. */
  lemma RunInv(states: seq<State>, events: seq<Event>, k: nat)
    requires IsRun(states, events) && Inv(states[0]) && k < |states|
    ensures Inv(states[k])
  { if k > 0 { RunInv(states, events, k - 1); StepInv(states[k - 1], events[k - 1]); } }

  /** Nonces never repeat on the request lane (SPEC 4.4.1): two AeadSeal actions of one run use the same key and
      different nonces. */
  lemma RequestNoncesDistinct(states: seq<State>, events: seq<Event>, i: nat, j: nat, ki: nat, kj: nat)
    requires IsRun(states, events) && i < j < |events|
    requires ki < |Acts(states, events, i)| && Acts(states, events, i)[ki].AeadSeal?
    requires kj < |Acts(states, events, j)| && Acts(states, events, j)[kj].AeadSeal?
    ensures var a, b := Acts(states, events, i)[ki], Acts(states, events, j)[kj]; a.key == b.key && a.nonce != b.nonce
  {
    var views := seq(|states|, k requires 0 <= k < |states| => SealView(states[k]));
    var issued := seq(|events|, k requires 0 <= k < |events| => HasSeal(Acts(states, events, k)));
    forall k | 0 <= k < |events| ensures ViewStep(views[k], views[k + 1], issued[k]) { StepSealView(states[k], events[k]); }
    MarksIncrease(views, issued, i, j);
    StepSealView(states[i], events[i]);
    StepSealView(states[j], events[j]);
    ComputeNonceInjective(states[i + 1].ctx.baseNonce, states[i + 1].ctx.seqNo, states[j + 1].ctx.seqNo);
  }

  /** Nonces never repeat on the response lane (SPEC 4.4.1): two AeadOpen actions of one run use the same key
      and different nonces. */
  lemma ResponseNoncesDistinct(states: seq<State>, events: seq<Event>, i: nat, j: nat, ki: nat, kj: nat)
    requires IsRun(states, events) && Inv(states[0]) && i < j < |events|
    requires ki < |Acts(states, events, i)| && Acts(states, events, i)[ki].AeadOpen?
    requires kj < |Acts(states, events, j)| && Acts(states, events, j)[kj].AeadOpen?
    ensures var a, b := Acts(states, events, i)[ki], Acts(states, events, j)[kj]; a.key == b.key && a.nonce != b.nonce
  {
    var views := seq(|states|, k requires 0 <= k < |states| => OpenView(states[k]));
    var issued := seq(|events|, k requires 0 <= k < |events| => HasOpen(Acts(states, events, k)));
    forall k | 0 <= k < |events| ensures ViewStep(views[k], views[k + 1], issued[k]) { RunInv(states, events, k); StepOpenView(states[k], events[k]); }
    MarksIncrease(views, issued, i, j);
    RunInv(states, events, i); StepOpenView(states[i], events[i]);
    RunInv(states, events, j); StepOpenView(states[j], events[j]);
    var vi, vj := views[i + 1], views[j + 1];
    ComputeNonceInjective(Base(vi), Mark(vi) as uint64, Mark(vj) as uint64);
  }

  // ---- Result validation: a native result of the wrong shape is refused before any use.

  /** Holds for a native crypto result event. */
  ghost predicate IsResult(e: Event) { e.RandomResult? || e.X25519Result? || e.HmacResult? || e.AeadSealResult? || e.AeadOpenResult? }

  /** The plaintext length of the seal outstanding in up. */
  ghost function SealLen(up: Upload): nat
    requires up.Sealing?
  {
    var size := |up.plaintext| as uint32;
    var at := Min32(up.offset, size);
    Min32(size - at, RequestFrameBytes) as nat
  }

  /** Holds for a native result of the shape the core may use: 32 random bytes, 32 X25519 bytes that are not
      all zero, a 32-byte MAC, a ciphertext of the outstanding plaintext plus the tag, a successful open of the
      outstanding ciphertext minus the tag. */
  ghost predicate WellFormed(s: State, e: Event)
  {
    if e.RandomResult? then |e.data| == 32
    else if e.X25519Result? then |e.point| == 32 && !AllZero(e.point)
    else if e.HmacResult? then |e.mac| == HashLength
    else if e.AeadSealResult? then s.phase.Exchanging? && s.phase.upload.Sealing? && |e.ciphertext| == SealLen(s.phase.upload) + AeadTagLength
    else if e.AeadOpenResult? then e.ok && s.phase.Exchanging? && s.phase.response.Opening? && |s.phase.response.frames| > 0 && |e.plaintext| + AeadTagLength == |s.phase.response.frames[0].ciphertext|
    else true
  }

  /** Holds when the list issues no crypto action. */
  ghost predicate NoCrypto(acts: seq<Action>)
  {
    forall k :: 0 <= k < |acts| ==> !(acts[k].AeadSeal? || acts[k].AeadOpen? || acts[k].HmacSha256? || acts[k].X25519? || acts[k].RandomBytes?)
  }

  /** Holds when the step ended the exchange or aborted the upload lane. */
  ghost predicate Refused(acts: seq<Action>) { Ends(acts) || (|acts| == 1 && acts[0].Write? && acts[0].end.Aborted?) }

  /** The response context, once the response lane has one. */
  ghost function RespKeys(s: State): Option<Ctx>
  {
    if s.phase.Exchanging? && (s.phase.response.Body? || s.phase.response.BodyReading? || s.phase.response.Opening?) then Some(s.phase.response.keys) else None
  }

  /** A lying port cannot poison the key schedule with a wrong-length or all-zero result: it is refused; nothing
      is sealed, opened, derived or emitted with it, and no context is created or changed. */
  lemma {:isolate_assertions} MalformedResultRefused(s: State, e: Event)
    requires IsResult(e) && !WellFormed(s, e)
    ensures var r := Step(s, e);
      Refused(r.1) && NoCrypto(r.1) && NoEmit(r.1) && r.0.ctx == s.ctx && (RespKeys(r.0).Some? ==> RespKeys(r.0) == RespKeys(s))
  {}

  // ---- Key binding: the contexts and the token of an exchange come from that exchange only.

  /** The request context is created once, by this exchange's HPKE setup at sequence number 0, and afterwards
      only advanced. */
  ghost predicate CtxSetOnce(s: State, e: Event)
  {
    var r := Step(s, e);
    r.0.ctx != s.ctx ==>
      || (s.phase.AwaitSetup? && r.0.phase.AwaitExport? && HpkeStep(s.phase.hpke, e).HReady? && r.0.ctx == HpkeStep(s.phase.hpke, e).ctx && r.0.ctx.seqNo == 0)
      || (s.phase.Exchanging? && s.ctx.seqNo < MaxSeq && r.0.ctx == Bump(s.ctx))
  }

  /** The token is set once, when it is published, and never changes during the exchange. */
  ghost predicate TokenSetOnce(s: State, e: Event)
  {
    var r := Step(s, e);
    && (r.0.token != s.token ==> s.phase.AwaitExport? && r.0.published && r.0.phase.Exchanging?)
    && (s.phase.Exchanging? ==> r.0.token == s.token)
  }

  /** What is published is this exchange's export and encapsulated key, as action 0 of the step that completes
      the export job, before the Send (action 1) that carries the key header, under the current generation. */
  ghost predicate PublishShape(s: State, e: Event)
  {
    var r := Step(s, e);
    forall k :: 0 <= k < |r.1| && r.1[k].PublishToken? ==>
      && s.phase.AwaitExport? && k == 0 && |r.1| == 3 && r.1[1].Send? && r.1[1].hasBody && r.1[2].AeadSeal?
      && r.1[0].generation == s.generation && r.1[0].requestEnc == s.phase.enc
      && e.HmacResult? && JobStep(s.phase.job, e.mac) == Output(r.1[0].exportedSecret)
      && Continues(s.phase.job, ExportJob(s.ctx, Ascii(ExportLabel), ExportLength))
      && r.0.token == Token(r.1[0].exportedSecret, r.1[0].requestEnc) && ValidToken(r.0.token) && r.0.published
      && r.1[1].headers == s.headers + [(EncapsulatedKeyHeader, EncodeHex(r.1[0].requestEnc))]
  }

  /** The response derivation starts from the token in flight and the nonce Classify returned for this head. */
  ghost predicate RespDerivationStart(s: State, e: Event)
  {
    var r := Step(s, e);
    r.0.phase.Exchanging? && r.0.phase.response.AwaitKeys? && r.0.phase.response.kdf.stage == 0 && !(s.phase.Exchanging? && s.phase.response.AwaitKeys?) ==>
      && s.phase.Exchanging? && s.phase.response.AwaitHead? && e.ResponseHead?
      && var d := Classify(s.phase.response.encrypted, Head(e.status, e.headers, e.redirected));
        d.Decrypt? && |d.nonce| == ResponseNonceLength && ValidToken(s.token)
        && r.0.phase.response.kdf == RespKdfStart(s.token.requestEnc, d.nonce, s.token.exportedSecret).0
  }

  /** The response context is created once, from the two expansions of that derivation, at sequence number 0. */
  ghost predicate RespCtxOnce(s: State, e: Event)
  {
    var r := Step(s, e);
    RespKeys(r.0).Some? && RespKeys(r.0) != RespKeys(s) ==>
      && s.phase.Exchanging? && s.phase.response.AwaitKeys? && s.phase.response.kdf.stage == 2
      && e.HmacResult? && JobStep(s.phase.response.kdf.job, e.mac).Output?
      && RespKeys(r.0) == Some(Ctx(s.phase.response.kdf.key, JobStep(s.phase.response.kdf.job, e.mac).data, [], 0))
  }

  /** The five key-binding facts together. */
  ghost predicate KeyFacts(s: State, e: Event)
  {
    CtxSetOnce(s, e) && TokenSetOnce(s, e) && PublishShape(s, e) && RespDerivationStart(s, e) && RespCtxOnce(s, e)
  }

  /** Proof helper for StepKeyFacts: KeyFacts in AwaitSetup (the context is created by HReady). */
  lemma KeyFactsSetup(s: State, e: Event)
    requires Inv(s) && s.phase.AwaitSetup?
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts in AwaitExport (the token is published). */
  lemma KeyFactsExport(s: State, e: Event)
    requires Inv(s) && s.phase.AwaitExport?
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts on the upload lane (the context is bumped). */
  lemma KeyFactsUpload(s: State, e: Event)
    requires Inv(s) && s.phase.Exchanging? && ForUpload(e)
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts on the response lane (the derivation starts and the response
      context is created). */
  lemma KeyFactsResponse(s: State, e: Event)
    requires Inv(s) && s.phase.Exchanging? && !ForUpload(e)
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts in every other phase (nothing is set). */
  lemma KeyFactsElsewhere(s: State, e: Event)
    requires Inv(s) && !s.phase.AwaitSetup? && !s.phase.AwaitExport? && !s.phase.Exchanging?
    ensures KeyFacts(s, e)
  {}

  /** Key binding across the exchange: every step satisfies KeyFacts. */
  lemma StepKeyFacts(s: State, e: Event)
    requires Inv(s)
    ensures KeyFacts(s, e)
  {
    if s.phase.AwaitSetup? { KeyFactsSetup(s, e); }
    else if s.phase.AwaitExport? { KeyFactsExport(s, e); }
    else if s.phase.Exchanging? && ForUpload(e) { KeyFactsUpload(s, e); }
    else if s.phase.Exchanging? { KeyFactsResponse(s, e); }
    else { KeyFactsElsewhere(s, e); }
  }

  /** Every step satisfies CtxSetOnce. */
  lemma StepCtxSetOnce(s: State, e: Event) requires Inv(s) ensures CtxSetOnce(s, e) { StepKeyFacts(s, e); }

  /** Every step satisfies TokenSetOnce. */
  lemma StepTokenSetOnce(s: State, e: Event) requires Inv(s) ensures TokenSetOnce(s, e) { StepKeyFacts(s, e); }

  /** Every step satisfies PublishShape. */
  lemma StepPublishShape(s: State, e: Event) requires Inv(s) ensures PublishShape(s, e) { StepKeyFacts(s, e); }

  /** Every step satisfies RespDerivationStart. */
  lemma StepRespDerivationStart(s: State, e: Event) requires Inv(s) ensures RespDerivationStart(s, e) { StepKeyFacts(s, e); }

  /** Every step satisfies RespCtxOnce. */
  lemma StepRespCtxOnce(s: State, e: Event) requires Inv(s) ensures RespCtxOnce(s, e) { StepKeyFacts(s, e); }
}

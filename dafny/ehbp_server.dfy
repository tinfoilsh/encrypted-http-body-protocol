// The server side (SPEC 5.2) as the same kind of pure machine as the client
// of ehbp_events.dfy. The native middleware feeds the request head, the body
// chunks it reads, the crypto results and what the application handler reads
// and writes; ServerStep answers with the actions. The HPKE recipient, HKDF,
// the frame decoder and the response key derivation are the client's.
// Translated for Go only (the middleware): the client bundles of every other
// language are built from ehbp_events.dfy and never contain this module.
include "ehbp_events.dfy"

module EHBPServer {
  import opened EHBP
  import opened Std.Wrappers
  import opened Std.BoundedInts
  import opened Kit.Bytes
  import opened Kit.Hex
  import opened Kit.Hkdf
  import Kit.Json
  import EV = EHBPEvents

  /** What the middleware tells the server machine: the request head, a crypto result, a request body chunk or
      failure, and the handler's reads, status, writes and return. */
  datatype SEvent =
    | RequestStart(headers: Headers, hasBody: bool)
    | RandomResult(data: bytes)
    | X25519Result(point: bytes)
    | HmacResult(mac: bytes)
    | AeadSealResult(ciphertext: bytes)
    | AeadOpenResult(ok: bool, plaintext: bytes)
    // The result of Read: the next request body bytes, or the read failed.
    | Chunk(data: bytes, eof: bool)
    | StreamFailed
    // The handler pulls plaintext, writes its status, writes bytes, returns.
    | HandlerRead
    | HandlerHead(status: int)
    | HandlerChunk(data: bytes)
    | HandlerDone

  /** What the middleware performs: the five crypto primitives, PassRequest (the client's Passthrough names a
      response handed to the caller as is; this hands the plaintext request on to the next handler), a plaintext
      Respond, Read, EmitPlaintext, Close, Dispatch the handler, StartResponse, Write a frame, or Fail the
      handler's next read. */
  datatype SAction =
    | RandomBytes(length: nat)
    | X25519(scalar: bytes, point: bytes)
    | HmacSha256(key: bytes, data: bytes)
    | AeadSeal(key: bytes, nonce: bytes, plaintext: bytes)
    | AeadOpen(key: bytes, nonce: bytes, ciphertext: bytes)
    // No encapsulated key: the request reaches the handler unchanged.
    | PassRequest
    // A plaintext answer (400, 422 or 500); code and message name the API error.
    | Respond(status: int, code: Code, message: string, headers: Headers, body: bytes)
    | Read(stream: EV.Stream)
    | EmitPlaintext(data: bytes)
    // RequestBody: the decrypted body ended; ResponseBody: the response is complete.
    | Close(stream: EV.Stream)
    // Run the handler; its reads and writes arrive as Handler* events.
    | Dispatch
    // The response head, with the headers the protocol owns.
    | StartResponse(status: int, headers: Headers)
    // One encrypted frame (More), or abort the response (Aborted).
    | Write(data: bytes, end: EV.BodyEnd)
    // The handler's next read fails with this error; the exchange cannot complete.
    | Fail(code: Code, message: string)

  /** The client's event of a crypto result; the crypto machines are the client's, so events and actions map one
      to one. */
  function ToEvent(e: SEvent): EV.Event
  {
    match e
    case RandomResult(d) => EV.RandomResult(d)
    case X25519Result(p) => EV.X25519Result(p)
    case HmacResult(m) => EV.HmacResult(m)
    case AeadSealResult(c) => EV.AeadSealResult(c)
    case AeadOpenResult(ok, p) => EV.AeadOpenResult(ok, p)
    case _ => EV.CallerClose // never a crypto result: the machines report it as unexpected
  }

  /** The server's action of a client crypto action. */
  function ToAction(a: EV.Action): SAction
  {
    match a
    case RandomBytes(n) => RandomBytes(n)
    case X25519(s, p) => X25519(s, p)
    case HmacSha256(k, d) => HmacSha256(k, d)
    case AeadSeal(k, n, p) => AeadSeal(k, n, p)
    case AeadOpen(k, n, c) => AeadOpen(k, n, c)
    case _ => SAction.Fail(Transport, "unexpected action")
  }

  // ---------------------------------------------------------------------------
  // State. Before Dispatch one lane runs: decapsulate, then read until the
  // first plaintext byte (SPEC 5.2), then derive the response keys. After it
  // the request lane (what the handler reads) and the response lane (what it
  // writes) are independent.

  /** The request lane: Waiting for a handler read; Reading the body; Opening frames; ReqDone; or ReqFailed with
      the status a plaintext answer would carry, 422 only when no frame had authenticated (SPEC 5.4.2). */
  datatype Req =
    | Waiting
    | Reading(empty: nat)
    | Opening(frames: seq<Framed>, eof: bool, emitted: bool)
    | ReqDone
    // status: 422 only when no frame had authenticated (SPEC 5.4.2).
    | ReqFailed(status: int, code: Code, message: string)

  /** The seal outstanding on the response lane: one handler chunk from offset, final when the handler has
      returned. */
  datatype Sealing = NoSeal | Sealing(plaintext: EV.Chunk, offset: uint32, final: bool)

  /** The response lane: the derived keys, the response nonce, whether the head was sent and with which status,
      whether a frame was sent, and the outstanding seal. */
  datatype Resp = Resp(keys: EV.Ctx, nonce: bytes, started: bool, status: int, framed: bool, seal: Sealing)

  /** Where a request is: Idle; Decap, the HPKE recipient setup; Peek, reading until the first plaintext byte
      (SPEC 5.2); Exporting the response secret; AwaitNonce, the random response nonce; Deriving the response
      keys (RespKdf); Running the handler on two lanes; Ended. */
  datatype Phase =
    | Idle
    | Decap(hpke: EV.Hpke)
    | Peek(req: Req)
    | Exporting(job: Job, req: Req)
    | AwaitNonce(secret: bytes, req: Req)
    | Deriving(keys: EV.RespKdf, nonce: bytes, req: Req)
    | Running(req: Req, resp: Resp)
    | Ended

  /** The server machine's state: the phase, the server key pair, this request's encapsulated key, the recipient
      context, the frame decoder, and whether a plaintext byte has authenticated. */
  datatype SState = SState(phase: Phase, sk: bytes, pk: bytes, enc: bytes, ctx: EV.Ctx, dec: EV.Dec, payload: bool)

  /** The state of a new request under the server key pair. */
  function ServerInitial(sk: bytes, pk: bytes): (s: SState)
    ensures Inv(s)
  {
    SState(Idle, sk, pk, [], EV.NoCtx, EV.Dec([], 0, false, false), false)
  }

  /** Holds when keys are derived and the handler runs only once a plaintext byte authenticated (SPEC 5.2, 7.4). */
  predicate Inv(s: SState) { s.phase.Exporting? || s.phase.AwaitNonce? || s.phase.Deriving? || s.phase.Running? ==> s.payload }

  /** Holds when the list releases no plaintext. */
  ghost predicate NoEmit(acts: seq<SAction>) { forall i :: 0 <= i < |acts| ==> !acts[i].EmitPlaintext? }

  /** Holds when the list runs the handler. */
  predicate Dispatches(acts: seq<SAction>) { exists i :: 0 <= i < |acts| && acts[i].Dispatch? }

  /** Holds for an action after which the middleware stops performing the list: PassRequest, Respond, Dispatch,
      Close(ResponseBody), an aborting Write. */
  predicate Terminal(a: SAction) { a.PassRequest? || a.Respond? || a.Dispatch? || (a.Close? && a.stream.ResponseBody?) || (a.Write? && a.end.Aborted?) }

  /** Holds when a terminal action, if any, is the last of the list. */
  predicate TerminalLast(acts: seq<SAction>) { forall i :: 0 <= i < |acts| && Terminal(acts[i]) ==> i == |acts| - 1 }

  /** The server's native glue (internal/native/server.go): one object next to the client's Crypto, dispatched
      by SPerform as Perform does for the client. */
  trait SHttp extends object {
    /** Hands the plaintext request to the handler unchanged. */
    method PassRequest()

    /** Sends a plaintext answer; code and message name the API error. */
    method Respond(status: int, code: Code, message: string, headers: Headers, body: bytes)

    /** The next bytes of stream, eof once it has ended; ok is false when the read failed. */
    method Read(stream: EV.Stream) returns (ok: bool, data: bytes, eof: bool)

    /** Hands decrypted plaintext to the handler's body reader. */
    method EmitPlaintext(data: bytes)

    /** RequestBody: the decrypted body has ended; ResponseBody: the response is complete. */
    method Close(stream: EV.Stream)

    /** Runs the handler; ran is true when it ran to completion (HandlerDone), false when only recorded. */
    method Dispatch() returns (ran: bool)

    /** Sends the response head with the headers the protocol owns. */
    method StartResponse(status: int, headers: Headers)

    /** Sends one encrypted frame (More), or aborts the response (Aborted). */
    method Write(data: bytes, end: EV.BodyEnd)

    /** Makes the handler's next read fail with this error; the exchange cannot complete. */
    method Fail(code: Code, message: string)
  }

  /** Which object performs a server action. */
  datatype SKind = SKCrypto | SKHttp

  /** The SKind of every server action. */
  function SKindOf(a: SAction): SKind
  {
    match a
    case RandomBytes(_) => SKCrypto
    case X25519(_, _) => SKCrypto
    case HmacSha256(_, _) => SKCrypto
    case AeadSeal(_, _, _) => SKCrypto
    case AeadOpen(_, _, _) => SKCrypto
    case PassRequest => SKHttp
    case Respond(_, _, _, _, _) => SKHttp
    case Read(_) => SKHttp
    case EmitPlaintext(_) => SKHttp
    case Close(_) => SKHttp
    case Dispatch => SKHttp
    case StartResponse(_, _) => SKHttp
    case Write(_, _) => SKHttp
    case Fail(_, _) => SKHttp
  }

  /** Performs a crypto action on c and returns its result event. */
  method SPerformCrypto(c: EV.Crypto, a: SAction) returns (r: Option<SEvent>)
    requires SKindOf(a) == SKCrypto
  {
    match a
    case RandomBytes(length) =>
      var data := c.RandomBytes(length);
      return Some(RandomResult(data));
    case X25519(scalar, point) =>
      var shared := c.X25519(scalar, point);
      return Some(X25519Result(shared));
    case HmacSha256(key, data) =>
      var mac := c.HmacSha256(key, data);
      return Some(HmacResult(mac));
    case AeadSeal(key, nonce, plaintext) =>
      var ciphertext := c.AeadSeal(key, nonce, plaintext);
      return Some(AeadSealResult(ciphertext));
    case AeadOpen(key, nonce, ciphertext) =>
      var ok, plaintext := c.AeadOpen(key, nonce, ciphertext);
      return Some(AeadOpenResult(ok, plaintext));
  }

  /** Performs a middleware action on h; a Read, or a Dispatch that ran to completion, yields an event. */
  method SPerformHttp(h: SHttp, a: SAction) returns (r: Option<SEvent>)
    requires SKindOf(a) == SKHttp
  {
    match a
    case PassRequest =>
      h.PassRequest();
      return None;
    case Respond(status, code, message, headers, body) =>
      h.Respond(status, code, message, headers, body);
      return None;
    case Read(stream) =>
      var ok, data, eof := h.Read(stream);
      return Some(if ok then Chunk(data, eof) else StreamFailed);
    case EmitPlaintext(data) =>
      h.EmitPlaintext(data);
      return None;
    case Close(stream) =>
      h.Close(stream);
      return None;
    case Dispatch =>
      var ran := h.Dispatch();
      return if ran then Some(HandlerDone) else None;
    case StartResponse(status, headers) =>
      h.StartResponse(status, headers);
      return None;
    case Write(data, end) =>
      h.Write(data, end);
      return None;
    case Fail(code, message) =>
      h.Fail(code, message);
      return None;
  }

  /** The whole dispatch for the Go middleware. */
  method SPerform(c: EV.Crypto, h: SHttp, a: SAction) returns (r: Option<SEvent>)
  {
    match SKindOf(a)
    case SKCrypto => r := SPerformCrypto(c, a);
    case SKHttp => r := SPerformHttp(h, a);
  }

  /** Holds when a payload byte is first recorded only by a step that consumed a successful open of a non-empty
      plaintext (SPEC 5.2: at least one byte). */
  predicate PayloadOnlyFromPlaintext(s: SState, e: SEvent, r: SState)
  {
    r.payload && !s.payload ==> e.AeadOpenResult? && e.ok && |e.plaintext| > 0
  }

  /** What every ServerStep guarantees: plaintext is released only by the step that authenticated the frame, and
      only that frame's plaintext; the payload flag is set only by a non-empty authenticated plaintext; the
      handler runs only in Running with a payload byte; a terminal action ends its list; Inv holds. */
  predicate Contract(s: SState, e: SEvent, r: (SState, seq<SAction>))
  {
    && (forall i :: 0 <= i < |r.1| && r.1[i].EmitPlaintext? ==> e.AeadOpenResult? && e.ok && r.1[i].data == e.plaintext)
    && PayloadOnlyFromPlaintext(s, e, r.0)
    && (Dispatches(r.1) ==> r.0.phase.Running? && r.0.payload)
    && TerminalLast(r.1)
    && Inv(r.0)
  }

  // ---------------------------------------------------------------------------
  // Plaintext answers, as net/http's Error and the SPEC 5.4.2 problem document.

  /** The bytes of a string, non-ASCII characters replaced by '?'. */
  function Text(s: string): bytes { seq(|s|, i requires 0 <= i < |s| => if s[i] as int < 0x80 then s[i] as int as uint8 else 0x3f) }

  /** The headers of a plaintext error answer, as net/http's Error sends them. */
  const TextHeaders: Headers := [("Content-Type", "text/plain; charset=utf-8"), ("X-Content-Type-Options", "nosniff")]

  /** The body of a plaintext answer when decryption failed, and the title of every 422 (SPEC 5.4.4). */
  const DecryptText: string := "failed to decrypt request"

  /** The body of a plaintext answer when the decrypted body could not be read. */
  const ReadText: string := "failed to read decrypted request body"

  /** The body of a plaintext answer when the response keys could not be derived. */
  const SetupText: string := "failed to setup response encryption"

  /** Ends the request with a plaintext answer: a 422 carries the SPEC 5.4.2 problem document with the one
      stable title (SPEC 5.4.4), any other status the text as net/http's Error does. */
  function Answer(s: SState, status: int, code: Code, message: string, text: string): (r: (SState, seq<SAction>))
    ensures r.0.phase.Ended? && |r.1| == 1 && r.1[0].Respond? && r.1[0].status == status && r.1[0].code == code
  {
    var ended := s.(phase := Ended);
    // SPEC 5.4.4: every 422 carries the same title, whatever failed.
    if status == 422 then
      (ended, [Respond(status, code, message, [("Content-Type", ProblemJsonMediaType)],
        Text("{\"type\":\"" + Json.Escape(KeyConfigProblemType) + "\",\"title\":\"" + Json.Escape(DecryptText) + "\"}\n"))])
    else (ended, [Respond(status, code, message, TextHeaders, Text(text + "\n"))])
  }

  /** A 400 answer with DecryptText. */
  function Refuse(s: SState, code: Code, message: string): (r: (SState, seq<SAction>))
    ensures r.0.phase.Ended? && |r.1| == 1 && r.1[0].Respond? && r.1[0].status == 400 && r.1[0].code == code
  {
    Answer(s, 400, code, message, DecryptText)
  }

  /** Aborts the response with Write([], Aborted(code)) and ends. */
  function AbortResponse(s: SState, code: Code): (r: (SState, seq<SAction>))
    ensures r.0.phase.Ended? && r.1 == [Write([], EV.Aborted(code))]
  {
    (s.(phase := Ended), [Write([], EV.Aborted(code))])
  }

  // ---------------------------------------------------------------------------
  // The request lane: the frame decoder and the HPKE opener. One frame is
  // opened at a time and its plaintext released as soon as it authenticates.

  /** What one request-lane step yields: the next Req, the decoder, whether a payload byte has authenticated,
      and the actions. */
  datatype Lane = Lane(req: Req, dec: EV.Dec, payload: bool, acts: seq<SAction>)

  /** The AeadOpen of frame f under keys at the frame's sequence number. */
  function OpenFrame(keys: EV.Ctx, f: Framed): SAction { AeadOpen(keys.key, ComputeNonce(keys.baseNonce, f.seqNo), f.ciphertext) }

  /** Opens the next frame of the chunk, or the chunk is done: at eof the body ends, cleanly or truncated;
      otherwise plaintext was handed over or the body is read on. */
  function NextFrame(s: SState, dec: EV.Dec, frames: seq<Framed>, eof: bool, emitted: bool, payload: bool, emits: seq<SAction>): (l: Lane)
    ensures l.payload == payload && |l.acts| >= |emits| && l.acts[.. |emits|] == emits && (forall i :: |emits| <= i < |l.acts| ==> !l.acts[i].EmitPlaintext? && !Terminal(l.acts[i]))
  {
    if |frames| > 0 then
      // SPEC 4.3: a complete frame shorter than the tag is an authentication failure.
      if |frames[0].ciphertext| < AeadTagLength then Lane(ReqFailed(if frames[0].seqNo == 0 then 422 else 400, AeadDecryptFailed, "frame shorter than the AEAD tag"), dec, payload, emits)
      else Lane(Opening(frames, eof, emitted), dec, payload, emits + [OpenFrame(s.ctx, frames[0])])
    else if eof then
      Lane(if EV.Finish(dec).Some? then ReqFailed(400, FramingTruncated, "truncated request frame") else ReqDone, dec, payload, emits)
    else if emitted then Lane(Waiting, dec, payload, emits)
    else Lane(Reading(0), dec, payload, emits + [Read(EV.RequestBody)])
  }

  /** The request lane on one of its events (Chunk, StreamFailed, AeadOpenResult): decodes, opens one frame at a
      time and releases its plaintext as soon as it authenticates; a failure before any plaintext is a 422,
      after it a 400 (SPEC 5.4.2). */
  function LaneStep(s: SState, req: Req, e: SEvent): (l: Lane)
    ensures forall i :: 0 <= i < |l.acts| && l.acts[i].EmitPlaintext? ==> e.AeadOpenResult? && e.ok && l.acts[i].data == e.plaintext
    ensures s.payload ==> l.payload
    ensures l.payload && !s.payload ==> e.AeadOpenResult? && e.ok && |e.plaintext| > 0
    ensures forall i :: 0 <= i < |l.acts| ==> !Terminal(l.acts[i])
  {
    var unexpected := Lane(ReqFailed(500, Transport, "unexpected event"), s.dec, s.payload, []);
    match req {
      case Reading(empty) =>
        match e {
          case StreamFailed => Lane(ReqFailed(400, FramingTruncated, "failed to read request body"), s.dec, s.payload, [])
          case Chunk(data, eof) =>
            var (frames, dec, err) := EV.Push(s.dec, data);
            if err.Some? then Lane(ReqFailed(400, err.value, "invalid request framing"), dec, s.payload, [])
            else if |frames| == 0 && |data| == 0 && !eof then
              if empty + 1 == MaxEmptyReads then Lane(ReqFailed(400, FramingTruncated, "request body made no progress"), dec, s.payload, [])
              else Lane(Reading(empty + 1), dec, s.payload, [Read(EV.RequestBody)])
            else NextFrame(s, dec, frames, eof, false, s.payload, [])
          case _ => unexpected
        }
      case Opening(frames, eof, emitted) =>
        if !e.AeadOpenResult? || |frames| == 0 then unexpected
        else if !e.ok || |e.plaintext| + AeadTagLength != |frames[0].ciphertext| then
          Lane(ReqFailed(if frames[0].seqNo == 0 then 422 else 400, AeadDecryptFailed, "frame failed to authenticate"), s.dec, s.payload, [])
        else
          var got := |e.plaintext| > 0;
          NextFrame(s, s.dec, frames[1..], eof, emitted || got, s.payload || got, if got then [EmitPlaintext(e.plaintext)] else [])
      case _ => unexpected
    }
  }

  // ---------------------------------------------------------------------------
  // The response lane: the response head and the derived-key sealer, one
  // frame of at most RequestFrameBytes per handler write.

  /** The headers the protocol owns on an encrypted response: the nonce as hex (SPEC 4.2) and chunked transfer. */
  function RespHeaders(nonce: bytes): Headers { [(ResponseNonceHeader, EncodeHex(nonce)), ("Transfer-Encoding", "chunked")] }

  /** Starts the response with the handler's status: one outside 100 to 599 is a handler bug sent as 500; an
      informational one is forwarded without starting it; 204 and 205 cannot carry the frame a client needs to
      authenticate a success (SPEC 5.2), so they are sent as 200. */
  function Head(resp: Resp, status: int): (r: (Resp, seq<SAction>))
    ensures forall i :: 0 <= i < |r.1| ==> r.1[i].StartResponse? && 100 <= r.1[i].status <= 599
    ensures r.0.framed == resp.framed && r.0.seal == resp.seal && r.0.keys == resp.keys
  {
    if resp.started then (resp, [])
    else if 100 <= status < 200 && status != 101 then (resp, [StartResponse(status, [])])
    else
      var final := if status == 204 || status == 205 then 200 else if 100 <= status <= 599 then status else 500;
      (resp.(started := true, status := final), [StartResponse(final, RespHeaders(resp.nonce))])
  }

  /** Seals the next frame of plaintext from at, at most RequestFrameBytes, under the response keys. */
  function SealNext(resp: Resp, plaintext: EV.Chunk, at: uint32, final: bool): (r: (Resp, seq<SAction>))
    requires at as nat <= |plaintext|
    ensures |r.1| == 1 && r.1[0].AeadSeal?
  {
    var n := Min32(|plaintext| as uint32 - at, RequestFrameBytes);
    (resp.(seal := Sealing(plaintext, at, final)), [AeadSeal(resp.keys.key, ComputeNonce(resp.keys.baseNonce, resp.keys.seqNo), EV.Piece(plaintext, at, n))])
  }

  /** Holds for the events the request lane consumes: the handler's read, body chunks and failures, open results. */
  predicate ForRequest(e: SEvent) { e.HandlerRead? || e.Chunk? || e.StreamFailed? || e.AeadOpenResult? }

  // ---------------------------------------------------------------------------
  // The step function.

  /** The server step function (SPEC 5.2): the next state and the middleware's actions for event e in state s;
      ensures Contract. */
  function ServerStep(s: SState, e: SEvent): (r: (SState, seq<SAction>))
    requires Inv(s)
    ensures Contract(s, e, r)
  {
    match s.phase {
      case Idle => if e.RequestStart? then StepStart(s, e) else Answer(s, 500, Transport, "unexpected event", DecryptText)
      case Decap(h) =>
        match EV.HpkeStep(h, ToEvent(e)) {
          // A failed decapsulation recovers like a stale client key: 422 (SPEC 5.4.2).
          case HFailed(code, message) => Answer(s, if code == Transport then 500 else 422, code, message, DecryptText)
          case HContinue(next, a) => (s.(phase := Decap(next)), [ToAction(a)])
          case HReady(ctx, _) => (s.(phase := Peek(Reading(0)), ctx := ctx), [Read(EV.RequestBody)])
        }
      case Peek(req) =>
        var l := LaneStep(s, req, e);
        var s' := s.(dec := l.dec, payload := l.payload);
        match l.req {
          case ReqFailed(status, code, message) =>
            if l.payload then Derive(s', l.req, l.acts) else Answer(s', status, code, message, ReadText)
          case ReqDone =>
            if l.payload then Derive(s', ReqDone, l.acts) else Answer(s', 400, FramingTruncated, "encrypted request ended before any plaintext", ReadText)
          case Waiting =>
            if l.payload then Derive(s', Waiting, l.acts) else (s'.(phase := Peek(Reading(0))), l.acts + [Read(EV.RequestBody)])
          case _ => (s'.(phase := Peek(l.req)), l.acts)
        }
      case Exporting(job, req) =>
        if !e.HmacResult? then Answer(s, 500, Transport, "unexpected event", SetupText)
        else match JobStep(job, e.mac) {
          case JobFailed(message) => Answer(s, 500, HpkeSetupFailed, message, SetupText)
          case Pending(next) => (s.(phase := Exporting(next, req)), [ToAction(EV.JobAction(next))])
          case Output(secret) => (s.(phase := AwaitNonce(secret, req)), [RandomBytes(ResponseNonceLength)])
        }
      case AwaitNonce(secret, req) =>
        if !e.RandomResult? then Answer(s, 500, Transport, "unexpected event", SetupText)
        else if |e.data| != ResponseNonceLength then Answer(s, 500, HpkeSetupFailed, "random bytes have the wrong length", SetupText)
        else
          var (k, a) := EV.RespKdfStart(s.enc, e.data, secret);
          (s.(phase := Deriving(k, e.data, req)), [ToAction(a)])
      case Deriving(keys, nonce, req) =>
        if !e.HmacResult? then Answer(s, 500, Transport, "unexpected event", SetupText)
        else match EV.RespKdfStep(keys, e.mac) {
          case KFailed(message) => Answer(s, 500, HpkeSetupFailed, message, SetupText)
          case KContinue(next, a) => (s.(phase := Deriving(next, nonce, req)), [ToAction(a)])
          case KReady(ctx) => (s.(phase := Running(req, Resp(ctx, nonce, false, 0, false, NoSeal))), [Dispatch])
        }
      case Running(req, resp) => if ForRequest(e) then StepRequest(s, req, resp, e) else StepResponse(s, req, resp, e)
      case Ended => (s, if e.HandlerRead? then [Close(EV.RequestBody)] else [])
    }
  }

  /** The request head (SPEC 4.1, 5.2): the encapsulated key must be single-valued, strict hex of the KEM's
      length, with a body; an absent key passes the request through. */
  function StepStart(s: SState, e: SEvent): (r: (SState, seq<SAction>))
    requires e.RequestStart?
    ensures Contract(s, e, r)
  {
    var keys := HeaderValues(e.headers, EncapsulatedKeyHeader);
    if |keys| == 0 then (s.(phase := Ended), [PassRequest])
    else if |keys| > 1 then Refuse(s, InvalidEncapsulatedKey, "duplicate " + EncapsulatedKeyHeader + " header")
    else if keys[0] == "" then Refuse(s, InvalidEncapsulatedKey, "missing " + EncapsulatedKeyHeader + " header")
    else match DecodeHex(keys[0]) {
      case None => Refuse(s, InvalidEncapsulatedKey, "invalid encapsulated key")
      case Some(enc) =>
        if |enc| != RequestEncLength then Refuse(s, InvalidEncapsulatedKey, "encapsulated key has the wrong length")
        else if !e.hasBody then Refuse(s, FramingTruncated, "encrypted request has no frame")
        else
          var (h, a) := EV.RecipientStart(s.sk, s.pk, enc, Ascii(HpkeRequestInfo));
          (s.(phase := Decap(h), enc := enc), [ToAction(a)])
    }
  }

  /** The first plaintext byte authenticated: export the response secret, then derive the response keys (SPEC
      4.4.1). */
  function Derive(s: SState, req: Req, emits: seq<SAction>): (r: (SState, seq<SAction>))
    requires s.payload
    ensures r.0.phase.Exporting? && r.0.payload && |r.1| == |emits| + 1 && r.1[.. |emits|] == emits && r.1[|emits|].HmacSha256?
  {
    var job := EV.ExportJob(s.ctx, Ascii(ExportLabel), ExportLength);
    (s.(phase := Exporting(job, req)), emits + [ToAction(EV.JobAction(job))])
  }

  /** The request lane while the handler runs: its reads pull the body or surface the lane's failure; chunks and
      open results go through LaneStep. */
  function StepRequest(s: SState, req: Req, resp: Resp, e: SEvent): (r: (SState, seq<SAction>))
    requires s.phase == Running(req, resp) && s.payload
    ensures Contract(s, e, r)
  {
    if e.HandlerRead? then
      match req {
        case Waiting => (s.(phase := Running(Reading(0), resp)), [Read(EV.RequestBody)])
        case ReqDone => (s, [Close(EV.RequestBody)])
        case ReqFailed(_, code, message) => (s, [SAction.Fail(code, message)])
        case _ => (s.(phase := Running(ReqFailed(400, Transport, "unexpected event"), resp)), [SAction.Fail(Transport, "unexpected event")])
      }
    else
      var l := LaneStep(s, req, e);
      var s' := s.(dec := l.dec, payload := l.payload, phase := Running(l.req, resp));
      match l.req {
        case ReqFailed(_, code, message) => (s', l.acts + [SAction.Fail(code, message)])
        case ReqDone => (s', l.acts + [Close(EV.RequestBody)])
        case _ => (s', l.acts)
      }
  }

  /** The response lane while the handler runs: its status starts the response, its writes are sealed one frame
      per RequestFrameBytes, and its return ends the response (a response with no frame gets one sealing empty
      plaintext, SPEC 5.3). */
  function StepResponse(s: SState, req: Req, resp: Resp, e: SEvent): (r: (SState, seq<SAction>))
    requires s.phase == Running(req, resp) && s.payload && !ForRequest(e)
    ensures Contract(s, e, r)
  {
    match e {
      case HandlerHead(status) =>
        var (r, acts) := Head(resp, status);
        (s.(phase := Running(req, r)), acts)
      case HandlerChunk(data) =>
        if !resp.seal.NoSeal? || |data| > EV.MaxReadBytes then AbortResponse(s, Transport)
        else
          var (r, acts) := Head(resp, 200);
          if |data| == 0 then (s.(phase := Running(req, r)), acts)
          else
            var (r2, acts2) := SealNext(r, data, 0, false);
            (s.(phase := Running(req, r2)), acts + acts2)
      case AeadSealResult(ct) =>
        match resp.seal {
          case Sealing(plaintext, offset, final) =>
            var size := |plaintext| as uint32;
            var at := Min32(offset, size);
            var n := Min32(size - at, RequestFrameBytes);
            if |ct| != n as nat + AeadTagLength then AbortResponse(s, HpkeSetupFailed)
            else if resp.keys.seqNo == EV.MaxSeq then AbortResponse(s, SequenceOverflow)
            else
              var bumped := resp.(keys := EV.Bump(resp.keys), framed := true, seal := NoSeal);
              var frame := Write(Frame(ct), EV.More);
              if at + n < size then
                var (r, acts) := SealNext(bumped, plaintext, at + n, final);
                (s.(phase := Running(req, r)), [frame] + acts)
              else if final then (s.(phase := Ended), [frame, Close(EV.ResponseBody)])
              else (s.(phase := Running(req, bumped)), [frame])
          case NoSeal => AbortResponse(s, Transport)
        }
      case HandlerDone =>
        if !resp.seal.NoSeal? then AbortResponse(s, Transport)
        else match req {
          // SPEC 5.2: a frame that failed after the handler started. Nothing
          // sent yet: the protocol status; otherwise abort the response.
          case ReqFailed(status, code, message) =>
            if resp.started then AbortResponse(s, code) else Answer(s, status, code, message, ReadText)
          case _ =>
            // SPEC 5.3: a response with no frame gets one sealing empty
            // plaintext, unless its status cannot carry a body at all.
            var (r, acts) := Head(resp, 200);
            if r.framed || r.status == 101 || r.status == 304 then (s.(phase := Ended), acts + [Close(EV.ResponseBody)])
            else
              var (r2, acts2) := SealNext(r, [], 0, true);
              (s.(phase := Running(req, r2)), acts + acts2)
        }
      case _ => AbortResponse(s, Transport)
    }
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only): the server's invariant, lanes, result validation and
  // key binding, as EHBPEvents does for the client.

  /** The request lane of s, if its phase has one. */
  ghost function ReqOf(s: SState): Option<Req>
  {
    match s.phase
    case Peek(req) => Some(req)
    case Exporting(_, req) => Some(req)
    case AwaitNonce(_, req) => Some(req)
    case Deriving(_, _, req) => Some(req)
    case Running(req, _) => Some(req)
    case _ => None
  }

  /** Holds when the derivation in progress is RespKdf over this request's enc and a fresh 32-byte nonce (SPEC
      4.4.1). */
  ghost predicate DerivingInv(s: SState)
    requires s.phase.Deriving?
  {
    var p := s.phase;
    && EV.RespKdfInv(p.keys) && |p.nonce| == ResponseNonceLength
    && (p.keys.stage == 0 ==> p.keys.job.salt == s.enc + p.nonce)
  }

  /** The ghost invariant over the server state: Inv; Opening frames consecutive before dec.next and at sequence
      number 1 or more once a payload byte authenticated; a 422 only before any plaintext (SPEC 5.4.2);
      DerivingInv; a 32-byte nonce while Running. */
  ghost predicate SInv(s: SState)
  {
    && Inv(s)
    && (ReqOf(s).Some? && ReqOf(s).value.Opening? ==> var fr := ReqOf(s).value.frames; |fr| > 0 && EV.FramesEndAt(fr, s.dec.next) && (s.payload ==> fr[0].seqNo >= 1))
    && (s.payload ==> s.dec.next >= 1)
    && (s.phase.Idle? || s.phase.Decap? ==> !s.payload)
    // a 422 names a failure before any plaintext (SPEC 5.4.2)
    && (ReqOf(s).Some? && ReqOf(s).value.ReqFailed? && ReqOf(s).value.status == 422 ==> !s.payload)
    && (s.phase.Exporting? ==> Continues(s.phase.job, EV.ExportJob(s.ctx, Ascii(ExportLabel), ExportLength)))
    && (s.phase.Deriving? ==> DerivingInv(s))
    && (s.phase.Running? ==> |s.phase.resp.nonce| == ResponseNonceLength)
  }

  /** SInv holds of ServerInitial. */
  lemma ServerInitialInv(sk: bytes, pk: bytes)
    ensures SInv(ServerInitial(sk, pk))
  {}

  /** LaneStep keeps the lane facts of SInv and never moves the decoder back. */
  lemma LaneStepInv(s: SState, req: Req, e: SEvent)
    requires SInv(s) && ReqOf(s) == Some(req)
    ensures var l := LaneStep(s, req, e);
      && (l.req.Opening? ==> |l.req.frames| > 0 && EV.FramesEndAt(l.req.frames, l.dec.next) && (l.payload ==> l.req.frames[0].seqNo >= 1))
      && (l.req.ReqFailed? && l.req.status == 422 ==> !l.payload)
      && (l.payload ==> l.dec.next >= 1)
      && l.dec.next >= s.dec.next
  {
    match req {
      case Reading(empty) =>
        match e {
          case Chunk(data, eof) => EV.PushConsecutive(s.dec, data);
          case _ =>
        }
      case _ =>
    }
  }

  /** Proof helper for ServerStepInv: SInv in Peek (the lane facts). */
  lemma SInvPeek(s: SState, e: SEvent)
    requires SInv(s) && s.phase.Peek?
    ensures SInv(ServerStep(s, e).0)
  { LaneStepInv(s, s.phase.req, e); }

  /** Proof helper for ServerStepInv: SInv while the response keys are derived (the jobs continue). */
  lemma SInvDerive(s: SState, e: SEvent)
    requires SInv(s) && (s.phase.Exporting? || s.phase.AwaitNonce? || s.phase.Deriving?)
    ensures SInv(ServerStep(s, e).0)
  {
    if s.phase.Exporting? && e.HmacResult? && JobStep(s.phase.job, e.mac).Pending? { JobStepContinues(s.phase.job, e.mac, EV.ExportJob(s.ctx, Ascii(ExportLabel), ExportLength)); }
    if s.phase.Deriving? && e.HmacResult? { EV.RespKdfStepInv(s.phase.keys, e.mac); }
  }

  /** Proof helper for ServerStepInv: SInv while Running (the lane facts on the request lane). */
  lemma SInvRunning(s: SState, e: SEvent)
    requires SInv(s) && s.phase.Running?
    ensures SInv(ServerStep(s, e).0)
  { if ForRequest(e) && !e.HandlerRead? { LaneStepInv(s, s.phase.req, e); } }

  /** Proof helper for ServerStepInv: SInv in Idle, Decap and Ended. */
  lemma SInvElsewhere(s: SState, e: SEvent)
    requires SInv(s) && (s.phase.Idle? || s.phase.Decap? || s.phase.Ended?)
    ensures SInv(ServerStep(s, e).0)
  {}

  /** ServerStep preserves SInv. */
  lemma ServerStepInv(s: SState, e: SEvent)
    requires SInv(s)
    ensures SInv(ServerStep(s, e).0)
  {
    match s.phase {
      case Peek(_) => SInvPeek(s, e);
      case Exporting(_, _) => SInvDerive(s, e);
      case AwaitNonce(_, _) => SInvDerive(s, e);
      case Deriving(_, _, _) => SInvDerive(s, e);
      case Running(_, _) => SInvRunning(s, e);
      case _ => SInvElsewhere(s, e);
    }
  }

  // ---- Nonce uniqueness on the server: the response lane seals, the request lane opens.

  /** Holds when the list issues an AeadSeal. */
  ghost predicate HasSeal(acts: seq<SAction>) { exists k :: 0 <= k < |acts| && acts[k].AeadSeal? }

  /** Holds when the list issues at most one AeadSeal. */
  ghost predicate OneSeal(acts: seq<SAction>) { forall k, l :: 0 <= k < |acts| && 0 <= l < |acts| && acts[k].AeadSeal? && acts[l].AeadSeal? ==> k == l }

  /** Holds when the list issues an AeadOpen. */
  ghost predicate HasOpen(acts: seq<SAction>) { exists k :: 0 <= k < |acts| && acts[k].AeadOpen? }

  /** Holds when the list issues at most one AeadOpen. */
  ghost predicate OneOpen(acts: seq<SAction>) { forall k, l :: 0 <= k < |acts| && 0 <= l < |acts| && acts[k].AeadOpen? && acts[l].AeadOpen? ==> k == l }

  /** The response lane as a view (EHBPEvents.View): the derived keys seal the handler's writes in sequence. */
  ghost function SealView(s: SState): EV.View
  {
    match s.phase
    case Running(_, resp) => EV.MkView(true, false, resp.seal.Sealing?, resp.keys.seqNo as nat, resp.keys.key, resp.keys.baseNonce)
    case Ended => EV.MkView(true, true, false, 0, [], [])
    case _ => EV.MkView(false, false, false, 0, [], [])
  }

  /** Holds when ServerStep from s on e moves the seal view as ViewStep allows, issues at most one seal, and seals
      under the lane's key and ComputeNonce(base, mark), at most RequestFrameBytes of plaintext (SPEC 4.3). */
  ghost predicate SealFacts(s: SState, e: SEvent)
    requires Inv(s)
  {
    var r := ServerStep(s, e); var w := SealView(r.0);
    && EV.ViewStep(SealView(s), w, HasSeal(r.1)) && OneSeal(r.1)
    && forall k :: 0 <= k < |r.1| && r.1[k].AeadSeal? ==>
         r.1[k].key == EV.VKey(w) && r.1[k].nonce == ComputeNonce(EV.Base(w), EV.Mark(w) as uint64) && |r.1[k].plaintext| <= RequestFrameBytes as nat
  }

  /** Proof helper for StepSealView: SealFacts on the response lane. */
  lemma SealFactsResponse(s: SState, e: SEvent)
    requires SInv(s) && s.phase.Running? && !ForRequest(e)
    ensures SealFacts(s, e)
  {}

  /** Proof helper for StepSealView: SealFacts everywhere else (no seal is issued). */
  lemma SealFactsElsewhere(s: SState, e: SEvent)
    requires SInv(s) && !(s.phase.Running? && !ForRequest(e))
    ensures SealFacts(s, e)
  {}

  /** Every server step satisfies SealFacts. */
  lemma StepSealView(s: SState, e: SEvent)
    requires SInv(s)
    ensures SealFacts(s, e)
  { if s.phase.Running? && !ForRequest(e) { SealFactsResponse(s, e); } else { SealFactsElsewhere(s, e); } }

  /** The request lane as a view: the recipient context opens the frames the decoder numbered. */
  ghost function OpenView(s: SState): EV.View
  {
    var req := ReqOf(s);
    var out := req.Some? && req.value.Opening?;
    EV.MkView(s.phase.Peek? || s.phase.Exporting? || s.phase.AwaitNonce? || s.phase.Deriving? || s.phase.Running? || s.phase.Ended?,
      s.phase.Ended? || (req.Some? && (req.value.ReqDone? || req.value.ReqFailed?)),
      out,
      if out && |req.value.frames| > 0 then req.value.frames[0].seqNo as nat else s.dec.next as nat,
      s.ctx.key, s.ctx.baseNonce)
  }

  /** Holds when ServerStep from s on e moves the open view as ViewStep allows, issues at most one open, and opens
      under the lane's key and ComputeNonce(base, mark). */
  ghost predicate OpenFacts(s: SState, e: SEvent)
    requires Inv(s)
  {
    var r := ServerStep(s, e); var w := OpenView(r.0);
    && EV.ViewStep(OpenView(s), w, HasOpen(r.1)) && OneOpen(r.1)
    && forall k :: 0 <= k < |r.1| && r.1[k].AeadOpen? ==> r.1[k].key == EV.VKey(w) && r.1[k].nonce == ComputeNonce(EV.Base(w), EV.Mark(w) as uint64)
  }

  /** Proof helper for StepOpenView: OpenFacts on the request lane (Peek, or Running on a request-lane event). */
  lemma OpenFactsLane(s: SState, e: SEvent)
    requires SInv(s) && (s.phase.Peek? || (s.phase.Running? && ForRequest(e)))
    ensures OpenFacts(s, e)
  {
    if e.Chunk? { EV.PushConsecutive(s.dec, e.data); }
    if !e.HandlerRead? { LaneStepInv(s, ReqOf(s).value, e); }
  }

  /** Proof helper for StepOpenView: OpenFacts everywhere else (no open is issued). */
  lemma OpenFactsElsewhere(s: SState, e: SEvent)
    requires SInv(s) && !(s.phase.Peek? || (s.phase.Running? && ForRequest(e)))
    ensures OpenFacts(s, e)
  {}

  /** Every server step satisfies OpenFacts. */
  lemma StepOpenView(s: SState, e: SEvent)
    requires SInv(s)
    ensures OpenFacts(s, e)
  { if s.phase.Peek? || (s.phase.Running? && ForRequest(e)) { OpenFactsLane(s, e); } else { OpenFactsElsewhere(s, e); } }

  /** Holds when states is a run of ServerStep over events from states[0]. */
  ghost predicate IsRun(states: seq<SState>, events: seq<SEvent>)
  {
    |states| == |events| + 1 && forall k :: 0 <= k < |events| ==> Inv(states[k]) && states[k + 1] == ServerStep(states[k], events[k]).0
  }

  /** The actions of step k of a run. */
  ghost function Acts(states: seq<SState>, events: seq<SEvent>, k: nat): seq<SAction>
    requires IsRun(states, events) && k < |events|
  {
    ServerStep(states[k], events[k]).1
  }

  /** SInv holds at every state of a run that starts in it. */
  lemma RunInv(states: seq<SState>, events: seq<SEvent>, k: nat)
    requires IsRun(states, events) && SInv(states[0]) && k < |states|
    ensures SInv(states[k])
  { if k > 0 { RunInv(states, events, k - 1); ServerStepInv(states[k - 1], events[k - 1]); } }

  /** Nonces never repeat on the server's response lane (SPEC 4.4.1): two AeadSeal actions of one run use the
      same key and different nonces. */
  lemma ResponseNoncesDistinct(states: seq<SState>, events: seq<SEvent>, i: nat, j: nat, ki: nat, kj: nat)
    requires IsRun(states, events) && SInv(states[0]) && i < j < |events|
    requires ki < |Acts(states, events, i)| && Acts(states, events, i)[ki].AeadSeal?
    requires kj < |Acts(states, events, j)| && Acts(states, events, j)[kj].AeadSeal?
    ensures var a, b := Acts(states, events, i)[ki], Acts(states, events, j)[kj]; a.key == b.key && a.nonce != b.nonce
  {
    var views := seq(|states|, k requires 0 <= k < |states| => SealView(states[k]));
    var issued := seq(|events|, k requires 0 <= k < |events| => HasSeal(Acts(states, events, k)));
    forall k | 0 <= k < |events| ensures EV.ViewStep(views[k], views[k + 1], issued[k]) { RunInv(states, events, k); StepSealView(states[k], events[k]); }
    EV.MarksIncrease(views, issued, i, j);
    RunInv(states, events, i); StepSealView(states[i], events[i]);
    RunInv(states, events, j); StepSealView(states[j], events[j]);
    var vi, vj := views[i + 1], views[j + 1];
    ComputeNonceInjective(EV.Base(vi), EV.Mark(vi) as uint64, EV.Mark(vj) as uint64);
  }

  /** Nonces never repeat on the server's request lane (SPEC 4.4.1): two AeadOpen actions of one run use the
      same key and different nonces. */
  lemma RequestNoncesDistinct(states: seq<SState>, events: seq<SEvent>, i: nat, j: nat, ki: nat, kj: nat)
    requires IsRun(states, events) && SInv(states[0]) && i < j < |events|
    requires ki < |Acts(states, events, i)| && Acts(states, events, i)[ki].AeadOpen?
    requires kj < |Acts(states, events, j)| && Acts(states, events, j)[kj].AeadOpen?
    ensures var a, b := Acts(states, events, i)[ki], Acts(states, events, j)[kj]; a.key == b.key && a.nonce != b.nonce
  {
    var views := seq(|states|, k requires 0 <= k < |states| => OpenView(states[k]));
    var issued := seq(|events|, k requires 0 <= k < |events| => HasOpen(Acts(states, events, k)));
    forall k | 0 <= k < |events| ensures EV.ViewStep(views[k], views[k + 1], issued[k]) { RunInv(states, events, k); StepOpenView(states[k], events[k]); }
    EV.MarksIncrease(views, issued, i, j);
    RunInv(states, events, i); StepOpenView(states[i], events[i]);
    RunInv(states, events, j); StepOpenView(states[j], events[j]);
    var vi, vj := views[i + 1], views[j + 1];
    ComputeNonceInjective(EV.Base(vi), EV.Mark(vi) as uint64, EV.Mark(vj) as uint64);
  }

  // ---- Result validation on the server.

  /** Holds for a native crypto result event. */
  ghost predicate IsResult(e: SEvent) { e.RandomResult? || e.X25519Result? || e.HmacResult? || e.AeadSealResult? || e.AeadOpenResult? }

  /** The plaintext length of the outstanding seal. */
  ghost function SealLen(seal: Sealing): nat
    requires seal.Sealing?
  {
    var size := |seal.plaintext| as uint32;
    var at := Min32(seal.offset, size);
    Min32(size - at, RequestFrameBytes) as nat
  }

  /** Holds for a native result of the shape the server may use: a 32-byte nonce, 32 X25519 bytes that are not
      all zero, a 32-byte MAC, a ciphertext of the outstanding plaintext plus the tag, a successful open of the
      outstanding ciphertext minus the tag. */
  ghost predicate WellFormed(s: SState, e: SEvent)
  {
    match e
    case RandomResult(data) => |data| == ResponseNonceLength
    case X25519Result(point) => |point| == 32 && !EV.AllZero(point)
    case HmacResult(mac) => |mac| == HashLength
    case AeadSealResult(ct) => s.phase.Running? && s.phase.resp.seal.Sealing? && |ct| == SealLen(s.phase.resp.seal) + AeadTagLength
    case AeadOpenResult(ok, pt) => ok && ReqOf(s).Some? && ReqOf(s).value.Opening? && |ReqOf(s).value.frames| > 0 && |pt| + AeadTagLength == |ReqOf(s).value.frames[0].ciphertext|
    case _ => true
  }

  /** Holds when the list issues no AEAD, X25519 or random action (HMAC excepted: a failed request lane still
      derives the response keys so the handler's next read can fail, SPEC 5.2). */
  ghost predicate NoCrypto(acts: seq<SAction>)
  {
    forall k :: 0 <= k < |acts| ==> !(acts[k].AeadSeal? || acts[k].AeadOpen? || acts[k].X25519? || acts[k].RandomBytes?)
  }

  /** The response context, once Running. */
  ghost function RespKeys(s: SState): Option<EV.Ctx> { if s.phase.Running? then Some(s.phase.resp.keys) else None }

  /** A lying middleware cannot poison the key schedule: a malformed result ends the exchange or fails the
      request lane for good; nothing is opened, sealed or emitted with it, the handler is not dispatched, and no
      context is created or changed. */
  lemma {:isolate_assertions} MalformedResultRefused(s: SState, e: SEvent)
    requires SInv(s) && IsResult(e) && !WellFormed(s, e)
    ensures var r := ServerStep(s, e);
      && (r.0.phase.Ended? || (ReqOf(r.0).Some? && ReqOf(r.0).value.ReqFailed?))
      && NoCrypto(r.1) && NoEmit(r.1) && !Dispatches(r.1)
      && r.0.ctx == s.ctx && (RespKeys(r.0).Some? ==> RespKeys(r.0) == RespKeys(s))
  {}

  // ---- Key binding on the server.

  /** The recipient context is created once, at sequence number 0, by decapsulating this request's enc, which
      is itself set once, from the request head. */
  ghost predicate CtxSetOnce(s: SState, e: SEvent)
    requires Inv(s)
  {
    var r := ServerStep(s, e);
    && (r.0.ctx != s.ctx ==> s.phase.Decap? && r.0.phase.Peek? && EV.HpkeStep(s.phase.hpke, ToEvent(e)).HReady? && r.0.ctx == EV.HpkeStep(s.phase.hpke, ToEvent(e)).ctx && r.0.ctx.seqNo == 0)
    && (r.0.enc != s.enc ==> s.phase.Idle? && r.0.phase.Decap? && |r.0.enc| == RequestEncLength && r.0.phase.hpke == EV.HDh(r.0.enc, s.pk, Ascii(HpkeRequestInfo)))
  }

  /** The response context is created once, from the last expansion of the derivation over this request's enc
      and nonce, and afterwards only advanced; its key, base nonce and the nonce are constant while Running. */
  ghost predicate RespCtxOnce(s: SState, e: SEvent)
    requires Inv(s)
  {
    var r := ServerStep(s, e);
    && (RespKeys(r.0).Some? && RespKeys(r.0) != RespKeys(s) ==>
          || (&& s.phase.Deriving? && s.phase.keys.stage == 2 && e.HmacResult? && JobStep(s.phase.keys.job, e.mac).Output?
              && RespKeys(r.0) == Some(EV.Ctx(s.phase.keys.key, JobStep(s.phase.keys.job, e.mac).data, [], 0))
              && r.0.phase.Running? && r.0.phase.resp.nonce == s.phase.nonce && DerivingInv(s))
          || (s.phase.Running? && s.phase.resp.keys.seqNo < EV.MaxSeq && RespKeys(r.0) == Some(EV.Bump(s.phase.resp.keys))))
    && (s.phase.Running? && r.0.phase.Running? ==> r.0.phase.resp.nonce == s.phase.resp.nonce && r.0.phase.resp.keys.key == s.phase.resp.keys.key && r.0.phase.resp.keys.baseNonce == s.phase.resp.keys.baseNonce)
  }

  /** The response head carries the nonce the keys were derived from. */
  ghost predicate HeadCarriesNonce(s: SState, e: SEvent)
    requires Inv(s)
  {
    var r := ServerStep(s, e);
    forall k :: 0 <= k < |r.1| && r.1[k].StartResponse? && |r.1[k].headers| > 0 ==> s.phase.Running? && r.1[k].headers == RespHeaders(s.phase.resp.nonce)
  }

  /** The three key-binding facts together. */
  ghost predicate KeyFacts(s: SState, e: SEvent)
    requires Inv(s)
  { CtxSetOnce(s, e) && RespCtxOnce(s, e) && HeadCarriesNonce(s, e) }

  /** Proof helper for StepKeyFacts: KeyFacts in Idle and Decap (enc and the recipient context are set). */
  lemma KeyFactsStart(s: SState, e: SEvent)
    requires SInv(s) && (s.phase.Idle? || s.phase.Decap?)
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts while the response keys are derived (the response context is
      created). */
  lemma KeyFactsDerive(s: SState, e: SEvent)
    requires SInv(s) && (s.phase.Exporting? || s.phase.AwaitNonce? || s.phase.Deriving?)
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts while Running (the response context is bumped, the head sent). */
  lemma KeyFactsRunning(s: SState, e: SEvent)
    requires SInv(s) && s.phase.Running?
    ensures KeyFacts(s, e)
  {}

  /** Proof helper for StepKeyFacts: KeyFacts in Peek and Ended (nothing is set). */
  lemma KeyFactsElsewhere(s: SState, e: SEvent)
    requires SInv(s) && (s.phase.Peek? || s.phase.Ended?)
    ensures KeyFacts(s, e)
  {}

  /** Key binding on the server: every step satisfies KeyFacts. */
  lemma StepKeyFacts(s: SState, e: SEvent)
    requires SInv(s)
    ensures KeyFacts(s, e)
  {
    match s.phase {
      case Idle => KeyFactsStart(s, e);
      case Decap(_) => KeyFactsStart(s, e);
      case Running(_, _) => KeyFactsRunning(s, e);
      case Peek(_) => KeyFactsElsewhere(s, e);
      case Ended => KeyFactsElsewhere(s, e);
      case _ => KeyFactsDerive(s, e);
    }
  }

  /** Every server step satisfies CtxSetOnce. */
  lemma StepCtxSetOnce(s: SState, e: SEvent) requires SInv(s) ensures CtxSetOnce(s, e) { StepKeyFacts(s, e); }

  /** Every server step satisfies RespCtxOnce. */
  lemma StepRespCtxOnce(s: SState, e: SEvent) requires SInv(s) ensures RespCtxOnce(s, e) { StepKeyFacts(s, e); }

  /** Every server step satisfies HeadCarriesNonce. */
  lemma StepHeadCarriesNonce(s: SState, e: SEvent) requires SInv(s) ensures HeadCarriesNonce(s, e) { StepKeyFacts(s, e); }
}

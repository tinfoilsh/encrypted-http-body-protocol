// pump: docs/ports.md section 2, written by hand because fetch and WebCrypto
// are asynchronous: `perform` awaits inside, `run` is the loop; then the
// conversions at the runtime boundary and the mapping of the core's codes.
// Nothing here decides anything about the protocol; the layout mirrors the Go
// reference (internal/native/pump.go). (Older text called this the residue.)
import {
  type Action, type Bytes, type Code as CoreCode, type Event as CoreEvent, type HeadersSeq,
  type Origin, type Result, type Str,
  EHBP, EMPTY, Event, Option, Seq, Std_Wrappers, Stream, Tuple, core, ev, int, kitHex, num,
} from '../bundle.js';
import {
  type EhbpError, AeadDecryptFailedError, ChunkTooLargeError, Code, DuplicateResponseNonceError, FramingTruncatedError,
  HpkeSetupFailedError, InvalidEncapsulatedKeyError, InvalidInputError, InvalidKeyConfigError, InvalidResponseNonceError,
  InvalidTokenError, KeyConfigMismatchError, MissingResponseNonceError, SequenceOverflowError, UnexpectedRedirectError,
  UnsupportedSuiteError,
} from '../errors.js';
import { aeadOpen, aeadSeal, hmacSha256, randomBytes, x25519 } from './crypto.js';
import { Http } from './http.js';
import { Session } from './session.js';

/** Maps one action to one binding call and returns the result event; undefined for none, null when the upload sink is gone and this lane ends. Session actions go through the core's PerformSession; crypto awaits, so its five cases and the four HTTP ones are written here. */
export async function perform(x: Http, a: Action): Promise<CoreEvent | undefined | null> {
  let E = Event;
  if (ev.KindOf(a).is_KSession) { let r = ev.PerformSession(x.session, a); return r.is_Got ? r.dtor_e : undefined; }
  if (a.is_RandomBytes) return E.create_RandomResult(seq(randomBytes(num(a.dtor_length))));
  if (a.is_X25519) return E.create_X25519Result(seq(x25519(bytes(a.dtor_scalar), bytes(a.dtor_point))));
  if (a.is_HmacSha256) return E.create_HmacResult(seq(await hmacSha256(bytes(a.dtor_key), bytes(a.dtor_data))));
  if (a.is_AeadSeal) return E.create_AeadSealResult(seq(await aeadSeal(bytes(a.dtor_key), bytes(a.dtor_nonce), bytes(a.dtor_plaintext))));
  if (a.is_AeadOpen) { let [ok, plaintext] = await aeadOpen(bytes(a.dtor_key), bytes(a.dtor_nonce), bytes(a.dtor_ciphertext)); return E.create_AeadOpenResult(ok, seq(plaintext)); }
  if (a.is_Send) { let [ok, status, headers, redirected] = await x.send(string(a.dtor_verb), string(a.dtor_url), headerPairs(a.dtor_headers), a.dtor_hasBody); return ok ? E.create_ResponseHead(int(status), headerSeq(headers), redirected) : E.create_StreamFailed(Stream.create_ResponseBody()); }
  if (a.is_Write) return (await x.write(bytes(a.dtor_data), a.dtor_end)) ? undefined : null;
  if (a.is_Read) { let [data, eof, ok] = await x.read(a.dtor_stream); return ok ? E.create_Chunk(a.dtor_stream, seq(data), eof) : E.create_StreamFailed(a.dtor_stream); }
  if (a.is_Close) return void x.close(a.dtor_stream);
  return undefined;
}

/** Feeds events to Step until a terminal action. A Send with a body hands the rest of its action list, the upload, to a second lane (an unawaited promise) so the transaction can await the response head; this lane stops there. */
async function run(x: Http, acts: Action[]): Promise<void> {
  let events: CoreEvent[] = [];
  do {
    for (let i = 0; i < acts.length; i++) {
      let a = acts[i];
      if (a.is_EmitPlaintext) { x.plain.push(bytes(a.dtor_data)); continue; }
      if (a.is_Passthrough) { x.passthrough = true; x.prefix = bytes(a.dtor_prefix); return; }
      if (a.is_Done) { x.done = true; x.headers = new Headers(headerPairs(a.dtor_headers)); return; }
      if (a.is_Finished) { x.finished = true; return; }
      if (a.is_Discovered) { x.publicKey = bytes(a.dtor_publicKey); return; }
      if (a.is_Fail) { x.failure = error(a.dtor_code, string(a.dtor_message), x.sendErr ?? x.respErr ?? x.bodyErr); return; }
      if (a.is_Send && a.dtor_hasBody) { x.handed = true; void run(x, acts.slice(i + 1)); }
      let e = await perform(x, a);
      if (e === null) return;
      if (e) events.push(e);
      if (a.is_Send && a.dtor_hasBody) break;
    }
    if (events.length === 0) return;
    acts = step(x, events.pop()!);
  } while (true);
}

function step(x: Http, e: CoreEvent): Action[] {
  let [state, acts] = ev.Step(x.state, e);
  x.state = state;
  return Array.from(acts);
}

/** Runs the pump on one caller event: Start, DiscoverStart, CallerRead or CallerClose. */
export async function feed(x: Http, e: CoreEvent): Promise<void> {
  await run(x, step(x, e));
  if (!x.handed) x.close(Stream.create_RequestBody()); // the core never asked for it
}

/** A pass-through body: the bytes the core read ahead, then the rest of the native body. */
export function prefixed(x: Http): ReadableStream<Uint8Array> {
  let prefix: Uint8Array | undefined = x.prefix;
  return new ReadableStream<Uint8Array>({
    async pull(c) {
      if (prefix) { c.enqueue(prefix); prefix = undefined; return; }
      let [chunk, eof, ok] = await x.read(Stream.create_ResponseBody());
      if (!ok) return c.error(new Error('response body failed'));
      if (chunk.length > 0) c.enqueue(chunk);
      if (eof) c.close();
    },
    cancel: () => x.close(Stream.create_ResponseBody()),
  });
}

/** The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails; cancel releases it. */
export function decrypted(x: Http): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    async pull(c) {
      await feed(x, Event.create_CallerRead());
      for (let chunk of x.plain.splice(0)) c.enqueue(chunk);
      if (x.finished) c.close();
      if (!x.failure) return;
      c.error(x.failure);
      await feed(x, Event.create_CallerClose()); // an errored stream is never cancelled by its consumer: release the native body now
    },
    cancel: () => feed(x, Event.create_CallerClose()),
  });
}

// conversions: the runtime boundary only.

export function seq(b: Uint8Array): Bytes {
  let s = new Seq<number>(b.length);
  for (let i = 0; i < b.length; i++) s[i] = b[i];
  return s;
}
export function bytes(s: Bytes): Uint8Array {
  let b = new Uint8Array(s.length);
  for (let i = 0; i < b.length; i++) b[i] = s[i];
  return b;
}
export const str = (s: string): Str => Seq.UnicodeFromString(s);
export const string = (s: Str): string => s.toVerbatimString(false);
/** Native headers to the core's seq<(string, string)>, one entry per value. */
export function headerSeq(h: Headers): HeadersSeq {
  let s = new Seq<[Str, Str]>();
  for (let [name, value] of h) s.push(Tuple.of(str(name), str(value)) as [Str, Str]);
  return s;
}
/** The core's header list back to name/value pairs (a `Headers` init). */
export function headerPairs(s: HeadersSeq): [string, string][] {
  return Array.from(s, ([name, value]) => [string(name), string(value)]);
}

export const hex = (b: Uint8Array): string => string(kitHex.EncodeHex(seq(b)));
/** The parsed parts of a URL for MakeOrigin; a URL the platform cannot parse is InvalidInput. */
export function originOf(url: string, base?: string): Result<Origin> {
  let u: URL;
  try { u = new URL(url, base); } catch { return Std_Wrappers.Result.create_Failure(EHBP.Fault.create_Fault(EHBP.Code.create_InvalidInput(), str(`invalid URL: ${url}`))); }
  return core.MakeOrigin(str(u.protocol.slice(0, -1)), str(u.hostname), u.port ? Option.create_Some(int(Number(u.port))) : Option.create_None(), Boolean(u.username || u.password));
}

// mapping: from the core's CodeString; no table of strings.

/** The canonical code of a core code; "" for Transport, which has none. */
export const code = (c: CoreCode): string => string(core.CodeString(c));
const classes: Record<string, new (detail: string, options?: { cause?: unknown }) => EhbpError> = {
  [Code.INVALID_KEY_CONFIG]: InvalidKeyConfigError,
  [Code.UNSUPPORTED_SUITE]: UnsupportedSuiteError,
  [Code.INVALID_ENCAPSULATED_KEY]: InvalidEncapsulatedKeyError,
  [Code.HPKE_SETUP_FAILED]: HpkeSetupFailedError,
  [Code.MISSING_RESPONSE_NONCE]: MissingResponseNonceError,
  [Code.UNEXPECTED_REDIRECT]: UnexpectedRedirectError,
  [Code.INVALID_RESPONSE_NONCE]: InvalidResponseNonceError,
  [Code.DUPLICATE_RESPONSE_NONCE]: DuplicateResponseNonceError,
  [Code.KEY_CONFIG_MISMATCH]: KeyConfigMismatchError,
  [Code.FRAMING_TRUNCATED]: FramingTruncatedError,
  [Code.CHUNK_TOO_LARGE]: ChunkTooLargeError,
  [Code.AEAD_DECRYPT_FAILED]: AeadDecryptFailedError,
  [Code.SEQUENCE_OVERFLOW]: SequenceOverflowError,
  [Code.INVALID_TOKEN]: InvalidTokenError,
  [Code.INVALID_INPUT]: InvalidInputError,
};
/** A coded error for `c`; a Transport failure is the native cause itself. */
export function error(c: CoreCode, message: string, cause?: unknown): Error {
  let cls = classes[code(c)];
  if (cls) return new cls(message, { cause });
  return cause instanceof Error ? cause : new Error(message, { cause });
}

export function unwrap<T>(r: Result<T>, cause?: unknown): T {
  if (r.is_Failure) throw error(r.dtor_error.dtor_code, string(r.dtor_error.dtor_message), cause);
  return r.dtor_value;
}

// Self-check: the core's primitive vectors through this port's crypto.

export async function selfCheck(): Promise<string[]> {
  let x = new Http(null!, new Session(), null!, {}, null); // the vectors never step the core
  let results: CoreEvent[] = [];
  for (let a of ev.SelfCheckActions) results.push((await perform(x, a)) as CoreEvent);
  return Array.from(ev.SelfCheckJudge(Seq.of(...results)), string);
}

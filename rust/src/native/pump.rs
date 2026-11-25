//! pump: docs/ports.md section 2. `Step` is pure, so an exchange is an
//! ordinary async task: `perform` awaits inside, `run` is the loop, nothing
//! blocks a thread. Then the conversions at the runtime boundary and the
//! mapping of the core's codes.
#![allow(clippy::manual_async_fn)]

use std::{future::Future, pin::Pin, sync::Arc};

use bytes::Bytes;
use dafny_runtime::DafnyType;
use ehbp_core::{
    EHBPEvents as ev,
    Std::Wrappers as wrappers,
    EHBP::{self as core, string_of, DafnyChar, DafnyInt, Sequence},
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use super::{
    crypto::Crypto,
    http::{BodyStream, Http},
    session::Session,
};
use crate::{Code, Error, Result};

pub(crate) type Headers = Sequence<(Sequence<DafnyChar>, Sequence<DafnyChar>)>;

pub(crate) enum Control {
    None,                  // no result event
    Event(Arc<ev::Event>), // feed the event back
    Stop,                  // the upload sink is gone; this lane ends
}

#[rustfmt::skip]
impl Http {
    /// Maps one action to one binding call and returns the result event.
    /// Crypto and Session actions go through the core's PerformCrypto and
    /// PerformSession; the four HTTP bindings await, so their cases are here.
    fn perform<'a>(&'a self, a: &'a Arc<ev::Action>) -> impl Future<Output = Control> + 'a {
        use ev::{Action as A, Event as E, Kind as K, Performed as P};
        let ev = |e: E| Control::Event(Arc::new(e));
        async move {
            let performed = match ev::_default::KindOf(a).as_ref() {
                K::KCrypto {} => ev::_default::PerformCrypto(&self.crypto, a),
                K::KSession {} => {
                    let r = ev::_default::PerformSession(&Session::object(&self.session), a);
                    if let P::Got { e } = r.as_ref() { self.out.lock().unwrap().generation = Some(*e.generation()); } // BeginSession: for cancellation
                    r
                }
                _ => return match a.as_ref() {
                    A::Send { .. } => match self.send(string(a.verb()), string(a.url()), header_pairs(a.headers()), *a.hasBody()).await {
                        Some((status, headers, redirected)) => ev(E::ResponseHead { status: DafnyInt::from(status), headers: header_seq(&headers), redirected }),
                        None => ev(E::StreamFailed { stream: Arc::new(ev::Stream::ResponseBody {}) }),
                    },
                    A::Write { .. } => if self.write(bytes(a.data()), a.end()).await { Control::None } else { Control::Stop },
                    A::Read { .. } => match self.read(a.stream()).await {
                        Some((data, eof)) => ev(E::Chunk { stream: a.stream().clone(), data: seq(&data), eof }),
                        None => ev(E::StreamFailed { stream: a.stream().clone() }),
                    },
                    A::Close { .. } => { self.close(a.stream()).await; Control::None }
                    _ => Control::None,
                },
            };
            match performed.as_ref() {
                P::Got { e } => Control::Event(e.clone()),
                P::Quiet {} => Control::None,
                P::Stop {} => Control::Stop,
            }
        }
    }

    /// Feeds events to Step until a terminal action. A Send with a body hands
    /// the rest of its action list, the upload, to a second lane (a tokio task)
    /// so the transaction can await the response head; this lane stops there.
    fn run(self: Arc<Self>, mut acts: Vec<Arc<ev::Action>>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        use ev::Action as A;
        Box::pin(async move {
            let mut events = Vec::new();
            loop {
                for i in 0..acts.len() {
                    let a = &acts[i];
                    let settled = {
                        let mut out = self.out.lock().unwrap();
                        match a.as_ref() {
                            A::EmitPlaintext { .. } => { out.plain.extend_from_slice(&bytes(a.data())); continue }
                            A::Passthrough { .. } => { (out.passthrough, out.status) = (true, u16::from(*a.status())); (out.headers, out.prefix) = (header_pairs(a.headers()), bytes(a.prefix())); true }
                            A::Done { .. } => { (out.done, out.status, out.headers) = (true, u16::from(*a.status()), header_pairs(a.headers())); true }
                            A::Finished { .. } => { out.finished = true; true }
                            A::Discovered { .. } => { out.public_key = bytes(a.publicKey()); true }
                            A::Fail { .. } => { let cause = out.cause.take(); out.failure = Some(error(a.code(), &string(a.message()), cause)); true }
                            A::Send { hasBody: true, .. } => {
                                let lane = tokio::spawn(self.clone().run(acts[i + 1..].to_vec()));
                                out.lane = Some(lane.abort_handle());
                                false
                            }
                            _ => false,
                        }
                    };
                    if settled { return }
                    match self.perform(a).await {
                        Control::Stop => return,
                        Control::Event(e) => events.push(e),
                        Control::None => {}
                    }
                    if matches!(a.as_ref(), A::Send { hasBody: true, .. }) { break }
                }
                let Some(e) = events.pop() else { return };
                acts = self.step(e);
            }
        })
    }

    fn step(&self, e: Arc<ev::Event>) -> Vec<Arc<ev::Action>> {
        let mut state = self.state.lock().unwrap();
        let (next, acts) = ev::_default::Step(&state, &e);
        *state = next;
        acts.iter().collect()
    }

    /// Runs the pump on one caller event: Start, DiscoverStart, CallerRead or CallerClose.
    pub fn feed(self: &Arc<Self>, e: ev::Event) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let acts = self.step(Arc::new(e));
        self.clone().run(acts)
    }
}

/// Held by the caller's future or stream for one exchange; dropping it is cancellation.
pub(crate) struct Guard(pub(crate) Arc<Http>);
#[rustfmt::skip]
impl Drop for Guard { fn drop(&mut self) { self.0.cancel(); } }

/// The pass-through body: the bytes the core read ahead, then the rest of the native response.
#[rustfmt::skip]
pub(crate) fn passthrough(prefix: Vec<u8>, response: Option<reqwest::Response>, guard: Guard) -> BodyStream {
    Box::pin(async_stream::stream! {
        let _guard = guard;
        if !prefix.is_empty() { yield Ok(Bytes::from(prefix)); }
        if let Some(mut response) = response {
            while let Some(chunk) = response.chunk().await.transpose() {
                let failed = chunk.is_err();
                yield chunk.map_err(Error::from);
                if failed { break; }
            }
        }
    })
}

/// The decrypted body after Done: each pull drives the core with CallerRead until it emits plaintext, finishes or fails.
#[rustfmt::skip]
pub(crate) fn plaintext(guard: Guard) -> BodyStream {
    Box::pin(async_stream::stream! {
        loop {
            guard.0.feed(ev::Event::CallerRead {}).await;
            let (plain, failure, finished) = {
                let mut out = guard.0.out.lock().unwrap();
                (std::mem::take(&mut out.plain), out.failure.take(), out.finished)
            };
            if !plain.is_empty() { yield Ok(Bytes::from(plain)); }
            if let Some(err) = failure { yield Err(err); break; }
            if finished { break; }
        }
    })
}

// conversions: the runtime boundary only.

#[rustfmt::skip]
pub(crate) fn seq(b: &[u8]) -> Sequence<u8> {
    Sequence::from_array_owned(b.to_vec())
}

#[rustfmt::skip]
pub(crate) fn bytes(s: &Sequence<u8>) -> Vec<u8> {
    s.to_array().to_vec()
}

#[rustfmt::skip]
pub(crate) fn str(s: &str) -> Sequence<DafnyChar> {
    string_of(s)
}

#[rustfmt::skip]
pub(crate) fn string(s: &Sequence<DafnyChar>) -> String {
    s.iter().map(|c| c.0).collect()
}

/// The core's header list, one entry per value.
#[rustfmt::skip]
pub(crate) fn header_seq(headers: &HeaderMap) -> Headers {
    headers.iter().map(|(name, value)| (str(name.as_str()), str(&String::from_utf8_lossy(value.as_bytes())))).collect()
}

/// The core's header list back as native name/value pairs; a name or value
/// the native stack cannot hold is dropped.
#[rustfmt::skip]
pub(crate) fn header_pairs(headers: &Headers) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers.iter() {
        let (name, value) = (string(&name), string(&value));
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(&value)) {
            map.append(name, value);
        }
    }
    map
}

pub(crate) fn core_token(exported_secret: &[u8], request_enc: &[u8]) -> Arc<core::Token> {
    Arc::new(core::Token::Token {
        exportedSecret: seq(exported_secret),
        requestEnc: seq(request_enc),
    })
}

// mapping: from the core's CodeString; no table of strings.

/// The canonical code of a core code; Transport has none.
#[rustfmt::skip]
pub(crate) fn code(c: &Arc<core::Code>) -> Option<Code> {
    let name = string(&core::_default::CodeString(c));
    Code::ALL.into_iter().find(|k| k.as_str() == name)
}

/// A core failure as a Rust error: a coded protocol error, or the native
/// cause of a Transport failure.
#[rustfmt::skip]
pub(crate) fn error(c: &Arc<core::Code>, message: &str, cause: Option<Error>) -> Error {
    match (code(c), cause) {
        (Some(code), Some(cause)) => Error::Coded(code, format!("{message}: {cause}")),
        (Some(code), None) => Error::Coded(code, message.to_owned()),
        (None, Some(cause)) => cause,
        (None, None) => Error::Protocol(message.to_owned()),
    }
}

/// Unwraps a core result.
pub(crate) fn result<T: DafnyType>(r: &Arc<wrappers::Result<T, Arc<core::Fault>>>) -> Result<T> {
    match r.as_ref() {
        wrappers::Result::Success { value } => Ok(value.clone()),
        wrappers::Result::Failure { error: f } => Err(error(f.code(), &string(f.message()), None)),
    }
}

// Self-check: the core's primitive vectors through this port's Crypto.

pub(crate) async fn self_check() -> Vec<String> {
    let crypto = Crypto::object();
    let mut results = Vec::new();
    for a in ev::_default::SelfCheckActions().iter() {
        if let ev::Performed::Got { e } = ev::_default::PerformCrypto(&crypto, &a).as_ref() {
            results.push(e.clone());
        }
    }
    let failures = ev::_default::SelfCheckJudge(&results.into_iter().collect());
    failures.iter().map(|line| string(&line)).collect()
}

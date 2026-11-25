//! The impl is hand-formatted so each binding stays the few lines the matrix
//! compares across languages.
#![allow(clippy::manual_async_fn)]

use std::{
    future::{poll_fn, Future},
    pin::Pin,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use dafny_runtime::Object;
use ehbp_core::EHBPEvents as ev;
use futures_core::Stream;
use reqwest::header::HeaderMap;
use tokio::{sync::mpsc, task::AbortHandle};

use super::{crypto::Crypto, pump::error, session::Session};
use crate::{Error, Result};

pub(crate) type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes>> + Send>>;

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods. This impl and the pump are
// hand-formatted so each binding stays the few lines the native-file matrix
// compares across languages.

pub(crate) struct Http {
    pub(super) state: Mutex<Arc<ev::State>>,
    pub crypto: Object<dyn ev::Crypto>,
    pub session: Object<Session>,
    client: reqwest::Client,
    body: tokio::sync::Mutex<Option<BodyStream>>, // the caller's request body, None when absent
    tx: Mutex<Option<mpsc::Sender<Result<Bytes>>>>, // the encrypted upload, fed by write
    rx: Mutex<Option<mpsc::Receiver<Result<Bytes>>>>,
    pub response: tokio::sync::Mutex<Option<reqwest::Response>>, // the native response
    pub out: Mutex<Outcome>,
}

/// The outcome, written by the terminal actions and read by the shim.
#[derive(Default)]
pub(crate) struct Outcome {
    pub failure: Option<Error>,
    pub passthrough: bool,
    pub done: bool,
    pub finished: bool,
    pub status: u16,
    pub headers: HeaderMap,
    pub prefix: Vec<u8>,
    pub public_key: Vec<u8>,
    pub plain: Vec<u8>,                   // EmitPlaintext since the last Read
    pub(super) cause: Option<Error>,      // the native error behind a Transport failure
    pub(super) generation: Option<u64>,   // what begin_session handed out, for cancellation
    pub(super) lane: Option<AbortHandle>, // the upload lane
}

#[rustfmt::skip]
impl Http {
    /// Binds a core state to the native pieces: `client` performs one HTTP
    /// transaction; `body` is the caller's body or None.
    pub fn new(state: Arc<ev::State>, session: Object<Session>, client: reqwest::Client, body: Option<BodyStream>) -> Arc<Self> {
        let (tx, rx) = body.as_ref().map(|_| mpsc::channel(1)).unzip();
        Arc::new(Http {
            state: Mutex::new(state), crypto: Crypto::object(), session, client, body: tokio::sync::Mutex::new(body),
            tx: Mutex::new(tx), rx: Mutex::new(rx), response: Default::default(), out: Default::default(),
        })
    }

    // http: the four performers over reqwest (send, write, read, close), written by hand.
    /// Performs the transaction and reports its head; with a body the upload
    /// lane feeds the channel meanwhile. `redirected` is whether the final
    /// URL differs from the one sent: a caller-supplied client may follow.
    pub(super) fn send(&self, verb: String, url: String, headers: HeaderMap, has_body: bool) -> impl Future<Output = Option<(u16, HeaderMap, bool)>> + '_ {
        async move {
            let method = reqwest::Method::from_bytes(verb.as_bytes()).ok()?;
            let mut request = self.client.request(method, url.as_str()).headers(headers);
            if has_body {
                let mut rx = self.rx.lock().unwrap().take()?;
                let upload = async_stream::stream! { while let Some(item) = rx.recv().await { yield item; } };
                request = request.body(reqwest::Body::wrap_stream(upload));
            }
            match request.send().await {
                Ok(response) => {
                    let head = (response.status().as_u16(), response.headers().clone(), response.url().as_str() != url);
                    *self.response.lock().await = Some(response);
                    Some(head)
                }
                Err(err) => { self.out.lock().unwrap().cause = Some(err.into()); None }
            }
        }
    }

    /// Feeds one encrypted chunk and, by `end`, ends the upload: Last closes
    /// the channel, Aborted fails it with the code; false once the transport
    /// is gone. The abort cause is taken before the await so no lock guard
    /// lives across it.
    pub(super) fn write(&self, data: Vec<u8>, end: &ev::BodyEnd) -> impl Future<Output = bool> + '_ {
        let more = matches!(end, ev::BodyEnd::More {});
        let tx = if more { self.tx.lock().unwrap().clone() } else { self.tx.lock().unwrap().take() };
        let reason = match end {
            ev::BodyEnd::Aborted { code } => { let cause = self.out.lock().unwrap().cause.take(); Some(error(code, "request body failed", cause)) }
            _ => None,
        };
        async move {
            let Some(tx) = tx else { return false };
            if !data.is_empty() && tx.send(Ok(Bytes::from(data))).await.is_err() { return false }
            if let Some(reason) = reason { let _ = tx.send(Err(reason)).await; }
            if !more { drop(tx); self.body.lock().await.take(); }
            true
        }
    }

    /// Reads once from the caller's body or the native response: the chunk and eof; None on a failure, kept as the cause.
    pub(super) fn read(&self, stream: &ev::Stream) -> impl Future<Output = Option<(Bytes, bool)>> + '_ {
        let request = matches!(stream, ev::Stream::RequestBody {});
        async move {
            let next = if request {
                let mut guard = self.body.lock().await;
                let body = guard.as_mut()?;
                poll_fn(|cx| body.as_mut().poll_next(cx)).await
            } else {
                self.response.lock().await.as_mut()?.chunk().await.map_err(Error::from).transpose()
            };
            match next {
                Some(Ok(data)) => Some((data, false)),
                None => Some((Bytes::new(), true)),
                Some(Err(err)) => { self.out.lock().unwrap().cause = Some(err); None }
            }
        }
    }

    /// Releases the native stream.
    pub(super) fn close(&self, stream: &ev::Stream) -> impl Future<Output = ()> + '_ {
        let request = matches!(stream, ev::Stream::RequestBody {});
        async move { if request { self.body.lock().await.take(); } else { self.response.lock().await.take(); } }
    }

    /// Cancellation: the upload lane stops and the token this exchange
    /// published, if still current, is cleared.
    pub fn cancel(&self) {
        let mut out = self.out.lock().unwrap();
        if let Some(lane) = out.lane.take() { lane.abort(); }
        if let Some(generation) = out.generation.take() { self.session.as_ref().clear_token(generation); }
    }
}

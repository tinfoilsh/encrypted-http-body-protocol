//! Rust client for the encrypted HTTP body protocol: an API shim over the
//! shared event-driven Dafny core (dafny/ehbp_events.dfy) through the
//! native glue in `native/` (docs/ports.md section 1).

mod client;
mod error;
mod native;
mod protocol;

pub use client::{Body, Client, KeySource, Response};
pub use error::{Code, Error, Result};
pub use protocol::*;

/// Helpers over the pure core, for the conformance adapter and tests only
/// (docs/ports.md section 3); not part of the client API.
pub mod core;

/// Runs the core's shared known-answer vectors (dafny/ehbp_events.dfy
/// `SelfCheckActions`) through this crate's crypto bindings, judged by the
/// core's `SelfCheckJudge`; the failed checks, empty on pass.
pub async fn self_check() -> Vec<String> {
    native::pump::self_check().await
}

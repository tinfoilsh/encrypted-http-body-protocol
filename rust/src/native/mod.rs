//! The Rust native glue of the event-driven core (dafny/ehbp_events.dfy),
//! laid out as docs/ports.md section 1: `crypto`, `http` and `session` are
//! the three objects the core's actions drive (one Dafny trait each; `Crypto`
//! and `Session` implement theirs, `Http` awaits so the pump dispatches its
//! four cases by hand), `pump` the loop of section 2 and the conversions at
//! the runtime boundary. Nothing here decides anything about the protocol;
//! the files mirror Go's internal/native. (Older text called this the residue.)
pub(crate) mod crypto;
pub(crate) mod http;
pub(crate) mod pump;
pub(crate) mod session;

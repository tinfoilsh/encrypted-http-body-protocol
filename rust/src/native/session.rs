use std::sync::{Arc, Mutex};

use dafny_runtime::{DynAny, Object, UpcastObject, UpcastObjectFn};
use ehbp_core::{
    EHBPEvents as ev,
    Std::Wrappers as wrappers,
    EHBP::{self as core, Sequence},
};

use super::pump::{bytes, core_token};

// session: a mutex around one SessionStore value; every rule is SessionApply.

#[rustfmt::skip]
pub(crate) struct Session {
    store: Mutex<Arc<ev::SessionStore>>,
}

#[rustfmt::skip]
impl Default for Session {
    fn default() -> Self {
        Session { store: Mutex::new(ev::_default::NewSession()) }
    }
}

#[rustfmt::skip]
impl Session {
    fn apply(&self, a: ev::SessionAction) -> Arc<ev::SessionStore> {
        let mut store = self.store.lock().unwrap();
        *store = ev::_default::SessionApply(&store, &Arc::new(a));
        store.clone()
    }

    pub fn begin_session(&self) -> u64 {
        *self.apply(ev::SessionAction::Begin {}).generation()
    }

    pub fn publish_token(&self, generation: u64, exported_secret: &[u8], request_enc: &[u8]) {
        let token = core_token(exported_secret, request_enc);
        self.apply(ev::SessionAction::Publish { generation, token });
    }

    pub fn clear_token(&self, generation: u64) {
        self.apply(ev::SessionAction::Clear { generation });
    }

    /// The stored token, or none; never computes anything.
    pub fn token(&self) -> Option<Arc<core::Token>> {
        match self.store.lock().unwrap().token().as_ref() {
            wrappers::Option::Some { value } => Some(value.clone()),
            wrappers::Option::None {} => None,
        }
    }

    /// The handle `PerformSession` takes.
    pub fn object(this: &Object<Session>) -> Object<dyn ev::Session> { UpcastObject::<dyn ev::Session>::upcast(this.as_ref()) }
}

/// The core's Session trait: each method converts at the runtime boundary and calls one binding.
#[rustfmt::skip]
impl ev::Session for Session {
    fn BeginSession(&self) -> u64 { self.begin_session() }
    fn PublishToken(&self, generation: u64, exported_secret: &Sequence<u8>, request_enc: &Sequence<u8>) { self.publish_token(generation, &bytes(exported_secret), &bytes(request_enc)) }
    fn ClearToken(&self, generation: u64) { self.clear_token(generation) }
}

impl UpcastObject<DynAny> for Session {
    UpcastObjectFn!(DynAny);
}
impl UpcastObject<dyn ev::Session> for Session {
    UpcastObjectFn!(dyn ev::Session);
}

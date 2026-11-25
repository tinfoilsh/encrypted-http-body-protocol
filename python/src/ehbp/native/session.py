"""session: a mutex around one SessionStore value, and Session, the core's trait over it."""

from __future__ import annotations

import threading
from typing import Optional

from . import pump
from .._gen import EHBP, _dafny
from .._gen import EHBPEvents as ev

# session: a mutex around one SessionStore value; every rule is SessionApply.


class Session(ev.Session):
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.store = ev.default__.NewSession

    def apply(self, action: ev.SessionAction) -> ev.SessionStore:
        with self.lock:
            self.store = ev.default__.SessionApply(self.store, action)
            return self.store

    def begin_session(self) -> int:
        return self.apply(ev.SessionAction_Begin()).generation

    def publish_token(self, generation: int, exported_secret: bytes, request_enc: bytes) -> None:
        token = EHBP.Token_Token(pump.seq(exported_secret), pump.seq(request_enc))
        self.apply(ev.SessionAction_Publish(generation, token))

    def clear_token(self, generation: int) -> None:
        self.apply(ev.SessionAction_Clear(generation))

    def token(self) -> Optional[EHBP.Token]:
        """The stored token, or None."""
        with self.lock:
            return self.store.token.value if self.store.token.is_Some else None

    # The core's Session: each method converts at the runtime boundary and calls one binding.
    def BeginSession(self) -> int:
        return self.begin_session()

    def PublishToken(self, generation: int, exported_secret: _dafny.Seq, request_enc: _dafny.Seq) -> None:
        self.publish_token(generation, pump.bytes_(exported_secret), pump.bytes_(request_enc))

    def ClearToken(self, generation: int) -> None:
        self.clear_token(generation)

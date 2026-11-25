"""pump: the loop of docs/ports.md section 2 over the core's Perform, the
conversions at the runtime boundary and the mapping of the core's codes."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any, Optional, Union

from .. import errors
from .._gen import EHBP, Std_Wrappers, _dafny
from .._gen import EHBPEvents as ev
from .crypto import Crypto
from .http import Http

CRYPTO = Crypto()  # stateless: one for every exchange


def run(x: Http, acts: list) -> Iterator[bytes]:
    """Feeds events to Step until a terminal action. run is a generator, so the
    actions after a Send with a body, the upload, become the request body that
    httpx pulls while this lane waits inside send for the response head."""
    events: list = []
    while True:
        for i, a in enumerate(acts):
            if a.is_Passthrough:
                x.passthrough, x.prefix = True, bytes_(a.prefix)
                x.status, x.headers = a.status, header_pairs(a.headers)
                return
            if a.is_Done:
                x.done, x.status, x.headers = True, a.status, header_pairs(a.headers)
                return
            if a.is_Finished:
                x.finished = True
                return
            if a.is_Discovered:
                x.public_key = bytes_(a.publicKey)
                return
            if a.is_Fail:
                x.failure = error(a.code, string(a.message), cause(x))
                return
            if a.is_Send and a.hasBody:
                x.lane = run(x, acts[i + 1:])
            r = ev.default__.Perform(CRYPTO, x, x.session, a)
            while x.pipe:
                item = x.pipe.popleft()
                if item is None:
                    return
                if isinstance(item, BaseException):
                    raise item
                yield item
            if r.is_Stop:
                return
            if r.is_Got:
                events.append(r.e)
            if a.is_Send and a.hasBody:
                break  # the lane owns the rest
        if not events:
            return
        acts = step(x, events.pop())


def step(x: Http, e: ev.Event) -> list:
    x.state, acts = ev.default__.Step(x.state, e)
    return list(acts.Elements)


def cause(x: Http) -> Optional[BaseException]:
    """The native error behind a Transport failure, if any."""
    return x.send_err or x.resp_err or x.body_err


def feed(x: Http, e: ev.Event) -> None:
    """Runs the pump on one caller event: Start, DiscoverStart, CallerRead or CallerClose."""
    for _ in run(x, step(x, e)):
        pass

# conversions: the runtime boundary only.


def seq(items: Union[bytes, Iterable[Any]]) -> _dafny.Seq:
    return _dafny.Seq(items, isStr=None)


def bytes_(s: _dafny.Seq) -> bytes:
    return bytes(s.Elements)


def str_(s: str) -> _dafny.Seq:
    return _dafny.Seq(map(_dafny.CodePoint, s), isStr=None)


def string(s: _dafny.Seq) -> str:
    return "".join(s.Elements)


def header_seq(pairs: Iterable[tuple[str, str]]) -> _dafny.Seq:
    return seq([(str_(k), str_(v)) for k, v in pairs])


def header_pairs(s: _dafny.Seq) -> list[tuple[str, str]]:
    return [(string(k), string(v)) for k, v in s.Elements]

# mapping: from the core's CodeString; no table of strings.


def code(c: EHBP.Code) -> Optional[errors.Code]:
    """The canonical code of a core code; Transport has none."""
    name = string(EHBP.default__.CodeString(c))
    return errors.Code(name) if name else None


_BY_CODE = {cls.code: cls for cls in errors.EHBPError.__subclasses__()}


def error(c: EHBP.Code, message: str, cause: Optional[BaseException] = None) -> BaseException:
    """A coded failure becomes the protocol error; Transport the native cause."""
    cls = _BY_CODE.get(code(c))
    if cls is None:
        return cause or errors.EHBPError(message)
    err = cls(message)
    err.__cause__ = cause
    return err


def unwrap(result: Std_Wrappers.Result) -> Any:
    if result.is_Failure:
        raise error(result.error.code, string(result.error.message))
    return result.value

# Self-check: the core's primitive vectors through this port's Crypto.


def self_check() -> list[str]:
    results = seq([ev.default__.PerformCrypto(CRYPTO, a).e for a in ev.default__.SelfCheckActions.Elements])
    return [string(f) for f in ev.default__.SelfCheckJudge(results).Elements]

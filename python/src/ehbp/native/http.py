"""http: one HTTP transaction over httpx, the only block holding native state, and Http, the core's trait over it."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from typing import Optional

import httpx

from . import pump
from .._gen import EHBPEvents as ev
from .._gen import _dafny
from .session import Session

# http: the only block holding native state. One Http per request or
# discovery; the bindings are its methods.


class Http(ev.Http):
    def __init__(self, state: ev.State, session: Session, http: httpx.Client,
                 body: Optional[Iterator[bytes]]) -> None:
        self.state, self.session, self.http = state, session, http
        self.body = bounded(body) if body is not None else None  # the caller's request body, None when absent
        self.lane: Optional[Iterator[bytes]] = None  # the upload: run over the actions after Send
        self.pipe: deque = deque()  # fed by write, pulled by httpx via run
        self.response: Optional[httpx.Response] = None
        self.chunks: Optional[Iterator[bytes]] = None  # the native response body
        self.send_err = self.resp_err = self.body_err = None  # native causes behind Transport
        # The outcome, written by the terminal actions and read by the shim.
        self.failure: Optional[BaseException] = None
        self.passthrough = self.done = self.finished = False
        self.status, self.headers, self.prefix, self.public_key = 0, [], b"", b""
        self.plain = bytearray()  # EmitPlaintext since the last Read

    # http: the four performers over httpx (send, write, read, close), written by hand.
    def send(self, verb: str, url: str, headers: list, has_body: bool) -> tuple[bool, int, list]:
        """One transaction, never following a redirect; with a body httpx pulls
        the upload lane while it waits for the head."""
        try:
            request = self.http.build_request(verb, url, headers=headers,
                                              content=self.lane if has_body else None)
            self.response = self.http.send(request, stream=True, follow_redirects=False)
        except Exception as err:  # noqa: BLE001 - the shim re-raises the cause
            self.send_err = err
            return False, 0, []
        self.chunks = self.response.iter_bytes()
        return True, self.response.status_code, self.response.headers.multi_items()

    def write(self, data: bytes, end: ev.BodyEnd) -> None:
        """Feeds one encrypted chunk; Last ends the upload, Aborted fails it with the code."""
        if data:
            self.pipe.append(data)
        if end.is_Last:
            self.pipe.append(None)
        elif end.is_Aborted:
            self.pipe.append(pump.error(end.code, "request body failed", self.body_err))

    def read(self, stream: ev.Stream) -> tuple[bytes, bool, bool]:
        """Reads once from the caller's body or the native response: chunk, eof, ok."""
        if stream.is_RequestBody:
            chunk, eof, self.body_err = read_chunk(self.body)
            return chunk, eof, self.body_err is None
        chunk, eof, self.resp_err = read_chunk(self.chunks)
        return chunk, eof, self.resp_err is None

    def close(self, stream: ev.Stream) -> None:
        """Releases the native response; the caller's iterator is dropped with the exchange."""
        if stream.is_ResponseBody and self.response is not None:
            self.response.close()

    # The core's Http: each method converts at the runtime boundary and calls one binding.
    def Send(self, verb: _dafny.Seq, url: _dafny.Seq, headers: _dafny.Seq, has_body: bool) -> tuple[bool, int, _dafny.Seq, bool]:
        ok, status, head = self.send(pump.string(verb), pump.string(url), pump.header_pairs(headers), has_body)
        return ok, status, pump.header_seq(head), False

    def Write(self, data: _dafny.Seq, end: ev.BodyEnd) -> bool:
        self.write(pump.bytes_(data), end)
        return True

    def Read(self, stream: ev.Stream) -> tuple[bool, _dafny.Seq, bool]:
        data, eof, ok = self.read(stream)
        return ok, pump.seq(data), eof

    def Close(self, stream: ev.Stream) -> None:
        self.close(stream)

    def EmitPlaintext(self, data: _dafny.Seq) -> None:
        self.plain += pump.bytes_(data)


def bounded(chunks: Iterator[bytes], limit: int = 64 * 1024) -> Iterator[bytes]:
    """Re-slices the caller's chunks to at most `limit` bytes: the runtime holds a
    chunk as a list of ints, so a 1 MiB chunk would cost ~40 MiB per copy."""
    for chunk in chunks:
        chunk = bytes(chunk)
        for offset in range(0, len(chunk), limit):
            yield chunk[offset:offset + limit]


def read_chunk(chunks: Iterator[bytes]) -> tuple[bytes, bool, Optional[BaseException]]:
    try:
        return bytes(next(chunks)), False, None
    except StopIteration:
        return b"", True, None
    except Exception as err:  # noqa: BLE001
        return b"", False, err

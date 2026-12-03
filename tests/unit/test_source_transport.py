"""Transport regression: a fully received body on ``Connection: close`` must be
accepted, even though ``http.client`` closes the socket object in getresponse().

The pinned HTTPS layer keeps a reference to ``connection.sock`` so it can re-arm
the read deadline on every chunk. When the response carries ``Connection: close``
``HTTPConnection.getresponse()`` calls ``self.close()``; ``socket.close()`` only
marks the object closed while the response keeps the fd alive through
``socket._io_refs``, so reads still work but ``settimeout`` raises
``OSError(EBADF)``. That used to abort an already complete body and yield an
incomplete Capture (receipt PAUSED). These tests pin the fix without weakening
the byte budget, the Content-Length check or the public-address guard.

No network is used: DNS, the connection and the response are all synthetic.
"""

from __future__ import annotations

import errno
import socket
from email.message import Message
from typing import Any

import pytest

from pipeline.sources import http as http_mod
from pipeline.sources.http import Endpoint, capture

PUBLIC_IP = "93.184.216.34"


class _FakeSocket:
    """Mimics a real socket after ``close()`` with a live ``makefile`` ref: the
    object rejects ``settimeout`` with EBADF while reads would still succeed."""

    def __init__(self, closed_errno: int = errno.EBADF) -> None:
        self.closed = False
        self.closed_errno = closed_errno
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        if self.closed:
            raise OSError(self.closed_errno, "Closed socket")
        self.timeouts.append(value)


class _FakeResponse:
    def __init__(self, body: bytes, headers: Message, status: int = 200) -> None:
        self._body = body
        self._pos = 0
        self.headers = headers
        self.status = status
        self.closed = False

    def read1(self, n: int) -> bytes:
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class _FakeConnection:
    """Stand-in for ``_PinnedHTTPS``. ``request`` opens ``.sock``; when
    ``will_close`` the getresponse mirror closes that socket object first."""

    def __init__(
        self, body: bytes, headers: Message, *, will_close: bool, closed_errno: int = errno.EBADF
    ) -> None:
        self._body = body
        self._headers = headers
        self._will_close = will_close
        self._closed_errno = closed_errno
        self.sock: _FakeSocket | None = None
        self.closed = False

    def request(self, method: str, target: str, headers: dict[str, Any] | None = None) -> None:
        self.sock = _FakeSocket(self._closed_errno)

    def getresponse(self) -> _FakeResponse:
        if self._will_close and self.sock is not None:
            # Mirrors HTTPConnection.getresponse() -> self.close() -> sock.close().
            self.sock.closed = True
        return _FakeResponse(self._body, self._headers)

    def close(self) -> None:
        self.closed = True


def _endpoint(max_bytes: int = 2_000_000) -> Endpoint:
    return Endpoint(
        "https://feeds.example.com/atom.xml",
        frozenset({"feeds.example.com"}),
        max_bytes,
    )


def _install(monkeypatch: pytest.MonkeyPatch, conn: _FakeConnection) -> None:
    monkeypatch.setattr(
        http_mod.socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 443))],
    )
    monkeypatch.setattr(http_mod, "_PinnedHTTPS", lambda hostname, address, family: conn)


def _headers(body_len: int, *, content_type: str = "application/atom+xml") -> Message:
    m = Message()
    m["Content-Length"] = str(body_len)
    m["Content-Type"] = f"{content_type}; charset=utf-8"
    return m


@pytest.mark.parametrize("closed_errno", [errno.EBADF, 10038, 10009])
def test_connection_close_with_complete_body_is_complete(
    monkeypatch: pytest.MonkeyPatch, closed_errno: int
) -> None:
    body = b"<feed>" + b"x" * 5000 + b"</feed>"
    conn = _FakeConnection(body, _headers(len(body)), will_close=True, closed_errno=closed_errno)
    _install(monkeypatch, conn)

    cap = capture(_endpoint(), live=True)

    assert cap.complete is True
    assert cap.error_type is None
    assert cap.content == body
    assert cap.status == 200
    assert cap.content_type == "application/atom+xml"


@pytest.mark.parametrize("closed_errno", [errno.EBADF, 10038, 10009])
def test_connection_close_with_short_body_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, closed_errno: int
) -> None:
    body = b"short"
    conn = _FakeConnection(body, _headers(len(body) + 10), will_close=True, closed_errno=closed_errno)
    _install(monkeypatch, conn)

    cap = capture(_endpoint(), live=True)

    # The Content-Length guard must still reject a truncated body.
    assert cap.complete is False
    assert cap.error_type == "ValueError"


def test_unrelated_socket_error_is_not_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    body = b"complete but socket failed"
    conn = _FakeConnection(body, _headers(len(body)), will_close=True, closed_errno=errno.EACCES)
    _install(monkeypatch, conn)

    cap = capture(_endpoint(), live=True)

    assert cap.complete is False
    assert cap.error_type == "PermissionError"


def test_kept_alive_connection_is_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    body = b"y" * 100
    conn = _FakeConnection(body, _headers(len(body)), will_close=False)
    _install(monkeypatch, conn)

    cap = capture(_endpoint(), live=True)

    assert cap.complete is True
    assert cap.content == body


def test_byte_budget_still_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    body = b"z" * 200
    conn = _FakeConnection(body, _headers(len(body)), will_close=True)
    _install(monkeypatch, conn)

    cap = capture(_endpoint(max_bytes=64), live=True)

    assert cap.complete is False
    assert cap.error_type == "ValueError"

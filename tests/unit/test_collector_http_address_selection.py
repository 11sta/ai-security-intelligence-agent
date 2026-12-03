"""Regression tests for address selection in ``pipeline.sources.http``.

The registered sources failed with ``TimeoutError`` because ``getaddrinfo``
returns the IPv6 address first on dual-stack hosts while only the IPv4 route
works. ``_reachable_addresses`` must therefore probe candidates in IPv4-first
order and pick a routable one without ever issuing a second HTTP request.
"""

from __future__ import annotations

import socket
import time

import pytest

from pipeline.sources import http


class _Recorder:
    def __init__(self, *, ok: set[tuple[str, int]], errors: dict[str, int]) -> None:
        self.ok = ok
        self.errors = errors
        self.connected: list[tuple[str, int]] = []
        self.timeouts: list[float] = []

    def __call__(self, family: int, socktype: int, proto: int) -> socket.socket:
        recorder = self

        class _FakeSocket:
            def __init__(self) -> None:
                self._target: tuple[str, int] | None = None

            def settimeout(self, value: float) -> None:
                recorder.timeouts.append(value)

            def connect(self, sockaddr: tuple[str, int]) -> None:
                assert self._target is None, "one probe socket must connect once"
                self._target = sockaddr
                recorder.connected.append(sockaddr)
                if sockaddr not in recorder.ok:
                    raise OSError(recorder.errors.get(sockaddr[0], 113), "unreachable")

            def close(self) -> None:
                return None

        return _FakeSocket()  # type: ignore[return-value]


def _row(family: int, host: str) -> tuple:
    return (family, socket.SOCK_STREAM, 6, "", (host, 443))


def test_ipv4_is_probed_before_ipv6(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _Recorder(ok={("198.51.100.7", 443)}, errors={})
    monkeypatch.setattr(socket, "socket", recorder)
    rows = [_row(socket.AF_INET6, "2602:fd3f:2:ff01::2b"), _row(socket.AF_INET, "198.51.100.7")]

    chosen = http._reachable_addresses(rows, started_at=time.monotonic(), budget_seconds=6)

    assert chosen == [rows[1]]
    assert recorder.connected == [("198.51.100.7", 443)]


def test_unreachable_preferred_family_falls_through(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _Recorder(ok={("198.51.100.7", 443)}, errors={"2602:fd3f:2:ff01::2b": 113})
    monkeypatch.setattr(socket, "socket", recorder)
    rows = [_row(socket.AF_INET6, "2602:fd3f:2:ff01::2b"), _row(socket.AF_INET, "198.51.100.7")]

    chosen = http._reachable_addresses(rows, started_at=time.monotonic(), budget_seconds=6)

    assert chosen == [rows[1]]


def test_exhausted_budget_probes_nothing_and_keeps_ipv4_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder(ok=set(), errors={})
    monkeypatch.setattr(socket, "socket", recorder)
    rows = [_row(socket.AF_INET6, "2602:fd3f:2:ff01::2b"), _row(socket.AF_INET, "198.51.100.7")]

    chosen = http._reachable_addresses(rows, started_at=time.monotonic(), budget_seconds=0)

    assert chosen == [rows[1], rows[0]]
    assert recorder.connected == []


def test_no_probe_sends_http_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    """The probe must only open and close a socket, never send a request."""
    recorder = _Recorder(ok={("198.51.100.7", 443)}, errors={})
    monkeypatch.setattr(socket, "socket", recorder)
    rows = [_row(socket.AF_INET, "198.51.100.7")]

    http._reachable_addresses(rows, started_at=time.monotonic(), budget_seconds=6)

    assert recorder.connected == [("198.51.100.7", 443)]
    assert all(timeout <= 5 for timeout in recorder.timeouts)

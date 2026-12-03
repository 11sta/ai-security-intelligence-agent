"""Regression tests for the collector HTTPS helper.

The proxy pin is a security property, not a preference: ``build_opener`` installs
a ``ProxyHandler`` by default and reads ``HTTP_PROXY``/``HTTPS_PROXY`` from the
environment. These tests fail if that default is ever restored, and they also pin
the allow-list behaviour that shares the same call site.
"""

from __future__ import annotations

import urllib.request

import pytest

from pipeline.sources.errors import ConfigCollectorError
from pipeline.sources.legacy.net import (
    allowed_hosts_for,
    open_https,
    validate_https_url,
)


class _FakeResponse:
    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return b"ok"


class _RecordingOpener:
    """Captures the handler list the module passes to ``build_opener``."""

    def __init__(self, handlers: list[object]) -> None:
        self.handlers = handlers

    def open(self, request: object, timeout: float) -> _FakeResponse:
        return _FakeResponse()


@pytest.fixture
def capture_build_opener(monkeypatch: pytest.MonkeyPatch) -> list[list[object]]:
    captured: list[list[object]] = []

    def fake_build_opener(*handlers: object) -> _RecordingOpener:
        captured.append(list(handlers))
        return _RecordingOpener(handlers)

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    return captured


def test_proxy_environment_never_tunnels_collector_requests(
    monkeypatch: pytest.MonkeyPatch, capture_build_opener: list[list[object]]
) -> None:
    """Ambient proxy variables must not redirect a registered collector endpoint."""
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")

    open_https(
        "https://example.test/data",
        {},
        timeout=5,
        allowed_hosts=frozenset({"example.test"}),
    )

    handlers = capture_build_opener[0]
    proxy_handlers = [h for h in handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1, "collector must install exactly one explicit ProxyHandler"
    assert proxy_handlers[0].proxies == {}, "proxy map must be empty; ambient env is ignored"


def test_redirect_allow_list_handler_is_still_installed(
    capture_build_opener: list[list[object]],
) -> None:
    open_https(
        "https://example.test/data",
        {},
        timeout=5,
        allowed_hosts=frozenset({"example.test"}),
    )

    names = [type(h).__name__ for h in capture_build_opener[0]]
    assert "ProxyHandler" in names
    assert "_AllowlistedRedirect" in names, "SSRF redirect allow-list must be preserved"


def test_non_https_scheme_is_refused() -> None:
    with pytest.raises(ConfigCollectorError):
        validate_https_url("file:///etc/passwd", frozenset({"example.test"}))


def test_host_outside_allow_list_is_refused() -> None:
    with pytest.raises(ConfigCollectorError):
        validate_https_url("https://evil.test/x", frozenset({"example.test"}))


def test_allowed_hosts_derives_lowercase_single_host() -> None:
    assert allowed_hosts_for("https://Services.NVD.nist.gov/rest/json") == frozenset(
        {"services.nvd.nist.gov"}
    )


def test_endpoint_without_host_is_refused() -> None:
    with pytest.raises(ConfigCollectorError):
        allowed_hosts_for("https:///rest/json")

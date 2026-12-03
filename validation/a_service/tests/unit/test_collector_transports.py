"""Unit tests for the real HTTP transports and window/pagination guards.

The collectors' happy paths are covered by the integration layer with injected fakes;
these tests pin the *error mapping* of the real transports (which HTTP status is
retryable, which is a config error) plus the NVD collector's parameter and window
boundaries — all without touching the network.

``open_https`` is monkeypatched so the transport code runs for real while the socket
never does.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Self
from urllib import error as urlerror

import pytest

from app.collectors import kev_catalog, nvd_api
from app.collectors.errors import (
    ConfigCollectorError,
    DataCollectorError,
    TransientCollectorError,
)
from app.collectors.kev_catalog import _make_default_transport
from app.collectors.nvd_api import NvdApiV2Collector, NvdHttpResult, _make_default_nvd_transport

ALLOWED = frozenset({"example.invalid"})


class _FakeResponse:
    """Minimal stand-in for the urllib response used by the transports."""

    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def _patch_open(monkeypatch, module, outcome) -> list[dict]:
    """Patch ``module.open_https``; ``outcome`` is a response or an exception to raise."""
    seen: list[dict] = []

    def _open(url, headers, *, timeout, allowed_hosts):
        seen.append({"url": url, "headers": dict(headers), "timeout": timeout})
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(module, "open_https", _open)
    return seen


# -- KEV transport -----------------------------------------------------------


def test_kev_transport_maps_200_with_etag(monkeypatch) -> None:
    response = _FakeResponse(200, b"{catalog}", {"ETag": '"v1"', "Last-Modified": "Mon"})
    _patch_open(monkeypatch, kev_catalog, response)

    result = _make_default_transport(ALLOWED)("https://example.invalid/kev.json", None)

    assert result.status == 200
    assert result.body == b"{catalog}"
    assert result.etag == '"v1"'
    assert result.last_modified == "Mon"


def test_kev_transport_sends_if_none_match(monkeypatch) -> None:
    response = _FakeResponse(200, b"{}", {})
    seen = _patch_open(monkeypatch, kev_catalog, response)

    _make_default_transport(ALLOWED)("https://example.invalid/kev.json", '"v9"')

    assert seen[0]["headers"]["If-None-Match"] == '"v9"'


def test_kev_transport_maps_304_to_empty_body(monkeypatch) -> None:
    _patch_open(monkeypatch, kev_catalog, urlerror.HTTPError("u", 304, "Not Modified", None, None))

    result = _make_default_transport(ALLOWED)("https://example.invalid/kev.json", '"v1"')

    assert result.status == 304
    assert result.body == b""


@pytest.mark.parametrize("code", [400, 403, 404, 410])
def test_kev_transport_maps_4xx_to_config_error(monkeypatch, code: int) -> None:
    _patch_open(monkeypatch, kev_catalog, urlerror.HTTPError("u", code, "err", None, None))

    with pytest.raises(ConfigCollectorError, match=f"HTTP {code}"):
        _make_default_transport(ALLOWED)("https://example.invalid/kev.json", None)


@pytest.mark.parametrize("code", [500, 502, 503])
def test_kev_transport_maps_5xx_to_transient(monkeypatch, code: int) -> None:
    _patch_open(monkeypatch, kev_catalog, urlerror.HTTPError("u", code, "err", None, None))

    with pytest.raises(TransientCollectorError, match=f"HTTP {code}"):
        _make_default_transport(ALLOWED)("https://example.invalid/kev.json", None)


def test_kev_transport_maps_url_error_to_transient(monkeypatch) -> None:
    _patch_open(monkeypatch, kev_catalog, urlerror.URLError("dns failure"))

    with pytest.raises(TransientCollectorError, match="unreachable"):
        _make_default_transport(ALLOWED)("https://example.invalid/kev.json", None)


# -- NVD transport -----------------------------------------------------------


def test_nvd_transport_maps_200(monkeypatch) -> None:
    _patch_open(monkeypatch, nvd_api, _FakeResponse(200, b"{}"))

    result = _make_default_nvd_transport(ALLOWED)("https://example.invalid/cves", {})

    assert result == NvdHttpResult(status=200, body=b"{}")


@pytest.mark.parametrize("code", [403, 429])
def test_nvd_transport_maps_rate_limit_to_transient(monkeypatch, code: int) -> None:
    _patch_open(monkeypatch, nvd_api, urlerror.HTTPError("u", code, "slow down", None, None))

    with pytest.raises(TransientCollectorError, match="rate limited"):
        _make_default_nvd_transport(ALLOWED)("https://example.invalid/cves", {})


@pytest.mark.parametrize("code", [400, 404])
def test_nvd_transport_maps_other_4xx_to_config_error(monkeypatch, code: int) -> None:
    _patch_open(monkeypatch, nvd_api, urlerror.HTTPError("u", code, "bad", None, None))

    with pytest.raises(ConfigCollectorError, match=f"HTTP {code}"):
        _make_default_nvd_transport(ALLOWED)("https://example.invalid/cves", {})


@pytest.mark.parametrize("code", [500, 503])
def test_nvd_transport_maps_5xx_to_transient(monkeypatch, code: int) -> None:
    _patch_open(monkeypatch, nvd_api, urlerror.HTTPError("u", code, "err", None, None))

    with pytest.raises(TransientCollectorError, match=f"HTTP {code}"):
        _make_default_nvd_transport(ALLOWED)("https://example.invalid/cves", {})


def test_nvd_transport_maps_url_error_to_transient(monkeypatch) -> None:
    _patch_open(monkeypatch, nvd_api, urlerror.URLError("reset"))

    with pytest.raises(TransientCollectorError, match="unreachable"):
        _make_default_nvd_transport(ALLOWED)("https://example.invalid/cves", {})


# -- NVD parameter validation ------------------------------------------------


@pytest.mark.parametrize("results_per_page", [0, -1, 2001])
def test_nvd_rejects_out_of_range_page_size(results_per_page: int) -> None:
    with pytest.raises(ConfigCollectorError, match="results_per_page"):
        NvdApiV2Collector("https://example.invalid/cves", results_per_page=results_per_page)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"overlap_seconds": -1},
        {"bootstrap_hours": 0},
        {"max_pages": 0},
    ],
)
def test_nvd_rejects_invalid_window_parameters(kwargs: dict) -> None:
    with pytest.raises(ConfigCollectorError, match="invalid NVD window"):
        NvdApiV2Collector("https://example.invalid/cves", **kwargs)


# -- NVD window boundaries ---------------------------------------------------


def _collector(**kwargs) -> NvdApiV2Collector:
    defaults = {
        "transport": lambda url, headers: NvdHttpResult(
            status=200, body=b'{"vulnerabilities": []}'
        ),
        "results_per_page": 2000,
        "overlap_seconds": 600,
        "bootstrap_hours": 24,
        "max_pages": 20,
        "min_interval_seconds": 0,
        "now": lambda: datetime(2026, 9, 27, 12, 0, 0, tzinfo=UTC),
    }
    defaults.update(kwargs)
    return NvdApiV2Collector("https://example.invalid/cves", **defaults)


@pytest.mark.asyncio
async def test_nvd_rejects_malformed_committed_cursor() -> None:
    with pytest.raises(DataCollectorError, match="not an ISO-8601"):
        await _collector().collect("last tuesday")


@pytest.mark.asyncio
async def test_nvd_clamps_a_stale_cursor_to_120_days() -> None:
    stale = (datetime(2026, 9, 27, 12, 0, 0, tzinfo=UTC) - timedelta(days=200)).isoformat()

    batch = await _collector().collect(stale)

    assert batch.candidate_checkpoint.window_start is not None
    assert batch.candidate_checkpoint.window_end is not None
    span = batch.candidate_checkpoint.window_end - batch.candidate_checkpoint.window_start
    assert span == timedelta(days=120)


@pytest.mark.asyncio
async def test_nvd_future_cursor_is_a_noop_without_any_request() -> None:
    calls: list[str] = []

    def transport(url: str, headers: dict[str, str]) -> NvdHttpResult:
        calls.append(url)
        return NvdHttpResult(status=200, body=b'{"vulnerabilities": []}')

    future = (datetime(2026, 9, 27, 12, 0, 0, tzinfo=UTC) + timedelta(days=3)).isoformat()

    batch = await _collector(transport=transport).collect(future)

    assert batch.successful_noop is True
    assert batch.items == ()
    assert calls == []


@pytest.mark.asyncio
async def test_nvd_non_200_status_is_transient() -> None:
    collector = _collector(transport=lambda url, headers: NvdHttpResult(status=503, body=b""))

    with pytest.raises(TransientCollectorError, match="HTTP 503"):
        await collector.collect(None)


@pytest.mark.asyncio
async def test_nvd_page_without_vulnerabilities_is_noop() -> None:
    batch = await _collector().collect(None)

    assert batch.successful_noop is True
    assert batch.items == ()


@pytest.mark.asyncio
async def test_nvd_fetcher_rejects_item_it_did_not_fetch() -> None:
    collector = _collector()
    await collector.collect(None)

    class _Item:
        native_id = "CVE-2026-9999"

    with pytest.raises(TransientCollectorError, match="was not fetched"):
        await nvd_api.NvdApiFetcher(collector).fetch(_Item())  # type: ignore[arg-type]


# -- KEV fetcher -------------------------------------------------------------


@pytest.mark.asyncio
async def test_kev_fetcher_rejects_missing_body() -> None:
    collector = kev_catalog.KevCatalogCollector("https://example.invalid/kev.json")

    class _Item:
        native_id = "catalog"

    with pytest.raises(TransientCollectorError, match="was not fetched"):
        await kev_catalog.KevCatalogFetcher(collector).fetch(_Item())  # type: ignore[arg-type]

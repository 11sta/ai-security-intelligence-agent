"""Unit tests for the HTTPS + allow-list fetch guard (no network, no database).

These pin the security contract every HTTP collector relies on: only ``https`` URLs on
the source's allow-listed host may ever reach ``urlopen``.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.collectors import net
from app.collectors.errors import ConfigCollectorError

ALLOWED = frozenset({"services.nvd.nist.gov"})


def test_allowed_hosts_for_derives_host_from_endpoint() -> None:
    assert net.allowed_hosts_for("https://services.nvd.nist.gov/rest/json/cves/2.0") == frozenset(
        {"services.nvd.nist.gov"}
    )


def test_allowed_hosts_for_lowercases_and_rejects_hostless() -> None:
    assert net.allowed_hosts_for("https://Example.COM/x") == frozenset({"example.com"})
    with pytest.raises(ConfigCollectorError, match="has no host"):
        net.allowed_hosts_for("mailto:someone@example.com")


@pytest.mark.parametrize(
    "url",
    [
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0",
    ],
)
def test_validate_accepts_https_on_allowed_host(url: str) -> None:
    net.validate_https_url(url, ALLOWED)  # does not raise


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://services.nvd.nist.gov/x", "non-https"),
        ("ftp://services.nvd.nist.gov/x", "non-https"),
        ("file:///etc/passwd", "non-https"),
        ("gopher://services.nvd.nist.gov/x", "non-https"),
        ("//services.nvd.nist.gov/x", "no scheme"),
        ("https://evil.example.com/x", "not allow-listed"),
        ("https://nvd.nist.gov/x", "lookalike host"),
        ("https://services.nvd.nist.gov.evil.com/x", "suffix attack"),
        ("https:///no-host-path", "no host"),
    ],
)
def test_validate_rejects_unsafe_urls(url: str, reason: str) -> None:
    with pytest.raises(ConfigCollectorError):
        net.validate_https_url(url, ALLOWED)


def test_open_https_opens_valid_url(monkeypatch) -> None:
    calls: list[tuple[str, dict]] = []

    def fake_urlopen(request, timeout):
        calls.append((request.full_url, {"timeout": timeout}))
        return "response-sentinel"

    monkeypatch.setattr(
        net.urlrequest, "build_opener", lambda *_args: SimpleNamespace(open=fake_urlopen)
    )

    result = net.open_https(
        "https://services.nvd.nist.gov/x",
        {"Accept": "application/json"},
        timeout=30,
        allowed_hosts=ALLOWED,
    )

    assert result == "response-sentinel"
    assert calls == [("https://services.nvd.nist.gov/x", {"timeout": 30})]


def test_open_https_never_calls_urlopen_for_disallowed_url(monkeypatch) -> None:
    def explode(*_args, **_kwargs):
        raise AssertionError("urlopen must not be reached for a disallowed URL")

    monkeypatch.setattr(net.urlrequest, "build_opener", explode)

    with pytest.raises(ConfigCollectorError):
        net.open_https(
            "file:///etc/passwd",
            {},
            timeout=30,
            allowed_hosts=ALLOWED,
        )


@pytest.mark.parametrize("target", ["http://services.nvd.nist.gov/x", "https://evil.example.com/x"])
def test_redirect_cannot_escape_https_or_source_allowlist(target: str) -> None:
    handler = net._AllowlistedRedirect(ALLOWED)
    with pytest.raises(ConfigCollectorError):
        handler.redirect_request(
            net.urlrequest.Request("https://services.nvd.nist.gov/x"),
            None,
            302,
            "Found",
            {},
            target,
        )


def test_redirect_within_source_host_is_allowed() -> None:
    handler = net._AllowlistedRedirect(ALLOWED)
    result = handler.redirect_request(
        net.urlrequest.Request("https://services.nvd.nist.gov/x"),
        None,
        302,
        "Found",
        {},
        "https://services.nvd.nist.gov/new",
    )
    assert result.full_url == "https://services.nvd.nist.gov/new"

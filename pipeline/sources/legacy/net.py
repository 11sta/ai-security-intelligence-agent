"""Central HTTPS-only, allow-listed fetch helper shared by HTTP collectors.

Every outbound HTTP request a collector makes goes through this module so two
security invariants are enforced in exactly one place:

* the URL scheme **must** be ``https`` — ``file:``, ``ftp:`` and custom schemes are
  refused, so a tampered locator can never read a local file or reach a non-HTTP
  resource; and
* the URL host **must** be on an explicit allow-list derived from the Source
  Registry endpoint, so a polluted locator cannot redirect a collector to an
  arbitrary host (SSRF containment).

``urllib.request.urlopen`` is only ever reached from :func:`open_https`, after both
checks have passed. Static analysers (bandit B310) cannot see those checks, so the
single call site carries a justified ``# nosec``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib import parse as urlparse
from urllib import request as urlrequest

from pipeline.sources.errors import ConfigCollectorError


def allowed_hosts_for(endpoint: str) -> frozenset[str]:
    """Derive the allow-listed host set from a registry endpoint.

    A collector may only talk to the host its Source Registry entry points at; the
    endpoint is the single source of truth, so there is no second place to desync.
    """
    host = urlparse.urlsplit(endpoint).hostname
    if not host:
        raise ConfigCollectorError(f"source endpoint has no host: {endpoint!r}")
    return frozenset({host.lower()})


def validate_https_url(url: str, allowed_hosts: frozenset[str]) -> None:
    """Raise :class:`ConfigCollectorError` unless ``url`` is https on an allowed host."""
    parts = urlparse.urlsplit(url)
    if parts.scheme.lower() != "https":
        raise ConfigCollectorError(
            f"refusing to fetch a non-https URL ({parts.scheme or 'no scheme'}): {url!r}"
        )
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise ConfigCollectorError(f"refusing to fetch host {host!r}; allow-list is {sorted(allowed_hosts)}")


def open_https(
    url: str,
    headers: Mapping[str, str],
    *,
    timeout: float,
    allowed_hosts: frozenset[str],
) -> Any:
    """Validate ``url`` against the allow-list, then perform the HTTPS GET.

    Returns the raw ``urllib`` response (a context manager). Callers must not pass an
    unchecked URL to this function; the validation and the actual open are kept in one
    place deliberately.

    Proxies are disabled explicitly. ``build_opener`` would otherwise install the
    default :class:`~urllib.request.ProxyHandler`, which silently reads
    ``HTTP_PROXY``/``HTTPS_PROXY`` from the environment and tunnels every collector
    request through whatever proxy happens to be configured. That made collection
    depend on ambient machine state (a proxy tunnel returning 502 took down the
    vulnerability sources entirely) and let an environment variable, not the Source
    Registry, decide the real destination. Pinning an empty proxy map keeps the
    registered endpoint authoritative and matches the pinned-socket design in
    ``pipeline.sources.http``.
    """
    validate_https_url(url, allowed_hosts)
    request = urlrequest.Request(url, headers=dict(headers))
    # Validate every redirect as well as the first URL. urllib's default opener
    # follows redirects without reapplying our source allow-list.
    opener = urlrequest.build_opener(
        urlrequest.ProxyHandler({}),
        _AllowlistedRedirect(allowed_hosts),
    )
    return opener.open(request, timeout=timeout)


class _AllowlistedRedirect(urlrequest.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(
        self,
        req: urlrequest.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urlrequest.Request | None:
        validate_https_url(newurl, self.allowed_hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


__all__ = ["allowed_hosts_for", "open_https", "validate_https_url"]

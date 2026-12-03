"""One pinned HTTPS connection; no redirects, proxy, credentials or retries."""

from __future__ import annotations

import errno
import hashlib
import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

# Error numbers that mean "the socket object no longer wraps a live handle", as
# raised by ``transport_socket.settimeout`` when the connection has already been
# closed underneath us. POSIX uses ``EBADF``; Windows/Winsock uses
# ``WSAENOTSOCK`` (10038) or ``WSAEBADF`` (10009). Treating only the POSIX value
# as stale makes Windows reject fully received bodies, so the whole family is
# recognised here instead of encoded at the single call site.
_STALE_SOCKET_ERRNOS = frozenset({errno.EBADF, 10038, 10009})


@dataclass(frozen=True)
class Endpoint:
    url: str
    allowed_hosts: frozenset[str]
    max_bytes: int = 2_000_000


@dataclass(frozen=True)
class Capture:
    content: bytes
    sha256: str
    received_at: datetime
    content_type: str
    status: int = 200
    charset: str = "utf-8"
    link: str = ""
    complete: bool = True
    error_type: str | None = None


def validate_endpoint(endpoint: Endpoint, *, resolve: bool = False) -> None:
    parts = urlsplit(endpoint.url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.hostname.lower() not in endpoint.allowed_hosts
        or parts.username is not None
        or parts.password is not None
        or parts.port not in {None, 443}
        or parts.fragment
        or not endpoint.url.isascii()
        or "\\" in endpoint.url
        or any(char.isspace() or ord(char) < 32 for char in endpoint.url)
        or not 1 <= endpoint.max_bytes <= 64_000_000
    ):
        raise ValueError("unregistered or unsafe capture endpoint")
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        literal = None
    if literal is not None and not literal.is_global:
        raise ValueError("nonpublic endpoint is forbidden")
    if resolve:
        addresses = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(row[4][0]).is_global for row in addresses):
            raise ValueError("endpoint resolves to nonpublic addresses")


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: tuple, family: int) -> None:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        super().__init__(hostname, timeout=20, context=context)
        self.address = address
        self.family = family
        self.tls_context = context

    def connect(self) -> None:
        # Use the exact validated sockaddr, never resolve the hostname a second
        # time. TLS still checks the registered hostname and supplies its SNI.
        sock = socket.socket(self.family, socket.SOCK_STREAM)
        sock.settimeout(20)
        started = time.monotonic()
        try:
            sock.connect(self.address)
            remaining = 20 - (time.monotonic() - started)
            if remaining <= 0:
                raise TimeoutError("connection budget exceeded")
            sock.settimeout(remaining)
            self.sock = self.tls_context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def _reachable_addresses(addresses: list[tuple], *, started_at: float, budget_seconds: float) -> list[tuple]:
    """Order resolved addresses so a routable one is used for the single request.

    ``getaddrinfo`` returns whatever the resolver prefers, which on dual-stack
    hosts is commonly the IPv6 address first. A host without a working IPv6 route
    then times out even though its IPv4 address is immediately reachable, which
    reads as "upstream unavailable" and made several registered sources fail
    permanently. Probing the TCP connect before the real request keeps the
    "exactly one request" invariant intact: the probe opens and closes a socket
    without sending any HTTP byte, so this is address selection, not a retry.
    """
    ordered = sorted(addresses, key=lambda row: row[0] != socket.AF_INET)
    for row in ordered:
        family, socktype, proto, sockaddr = row[0], row[1], row[2], row[4]
        remaining = budget_seconds - (time.monotonic() - started_at)
        if remaining <= 0:
            break
        probe = socket.socket(family, socktype, proto)
        try:
            probe.settimeout(min(remaining, 5))
            probe.connect(sockaddr)
        except OSError:
            continue
        finally:
            probe.close()
        # The first routable candidate wins; the remaining budget stays unused.
        return [row]
    return ordered


def capture(endpoint: Endpoint, *, live: bool = False) -> Capture:
    if not live:
        raise PermissionError("network capture requires explicit live opt-in")
    validate_endpoint(endpoint)
    parts = urlsplit(endpoint.url)
    assert parts.hostname is not None  # Established by endpoint validation.
    addresses = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
    if not addresses or any(
        row[0] not in {socket.AF_INET, socket.AF_INET6} or not ipaddress.ip_address(row[4][0]).is_global
        for row in addresses
    ):
        raise ValueError("endpoint resolves to nonpublic addresses")
    # Choose ONE reachable resolved address. Fallback HTTP requests would be
    # hidden retries; only the address is selected here.
    address = _reachable_addresses(addresses, started_at=time.monotonic(), budget_seconds=6)[0]
    connection = _PinnedHTTPS(parts.hostname, address[4], address[0])
    target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    deadline = time.monotonic() + 25
    chunks: list[bytes] = []
    response = None
    try:
        connection.request(
            "GET",
            target,
            headers={
                "User-Agent": "ai-security-pipeline/0.1",
                "Accept-Encoding": "identity",
                "Accept": "application/json, application/atom+xml, text/html, */*",
                "Connection": "close",
            },
        )
        transport_socket = connection.sock
        if transport_socket is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("response budget exceeded")
            transport_socket.settimeout(min(remaining, 20))
        response = connection.getresponse()
        size = 0
        while size <= endpoint.max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("response budget exceeded")
            # HTTPConnection can detach its socket on Connection: close while
            # the response still owns it. Keep the verified transport reference,
            # but tolerate that socket object being closed during reading.
            # socket.close() only marks the object closed while the response
            # keeps the fd alive (socket._io_refs), so reads still succeed yet a
            # further settimeout raises a stale-socket error (EBADF on POSIX;
            # WSAENOTSOCK/WSAEBADF on Windows). Drop the stale reference instead
            # of discarding a fully received body; the deadline check above and
            # the Content-Length check below still bound and validate the read.
            if transport_socket is not None:
                try:
                    transport_socket.settimeout(min(remaining, 20))
                except OSError as exc:
                    if exc.errno not in _STALE_SOCKET_ERRNOS:
                        raise
                    transport_socket = None
            chunk = response.read1(min(65536, endpoint.max_bytes + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        content = b"".join(chunks)
        if size > endpoint.max_bytes:
            raise ValueError("capture exceeds byte budget")
        lengths = response.headers.get_all("Content-Length", [])
        if lengths and (
            len(lengths) != 1
            or not lengths[0].isdigit()
            or int(lengths[0]) != size
            or response.headers.get("Transfer-Encoding")
        ):
            raise ValueError("response length/header is incomplete or ambiguous")
        # Error/redirect/encoded response bytes are evidence, NOT valid documents.
        # The review flow retains them and blocks parsing; never follow Location.
        encoding = response.headers.get("Content-Encoding", "identity").lower()
        status = response.status if encoding == "identity" else 0
        link = response.headers.get("Link", "")
        if len(link) > 8192:
            raise ValueError("pagination header exceeds budget")
        return Capture(
            content,
            hashlib.sha256(content).hexdigest(),
            datetime.now(UTC),
            response.headers.get_content_type(),
            status,
            response.headers.get_content_charset() or "utf-8",
            link,
        )
    except (OSError, ValueError, http.client.HTTPException) as exc:
        # A received prefix is still evidence, but must never masquerade as a
        # complete body or advance a processing checkpoint. Kill/interruption
        # before this return can leave only the reserved attempt, not all bytes.
        partial = b"".join(chunks)[: endpoint.max_bytes]
        return Capture(
            partial,
            hashlib.sha256(partial).hexdigest(),
            datetime.now(UTC),
            "application/octet-stream",
            response.status if response else 0,
            complete=False,
            error_type=type(exc).__name__,
        )
    finally:
        if response is not None:
            response.close()
        connection.close()

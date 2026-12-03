"""Bounded FIRST EPSS daily CSV snapshot collector for the A ingestion runner."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from urllib import error as urlerror

from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.legacy.net import allowed_hosts_for, open_https
from pipeline.sources.registry import SOURCES

MAX_EPSS_BYTES = 64_000_000


@dataclass(frozen=True)
class EpssHttpResult:
    status: int
    body: bytes
    last_modified: str | None = None


EpssTransport = Callable[[str], EpssHttpResult]


def _make_transport(allowed_hosts: frozenset[str]) -> EpssTransport:
    def fetch(url: str) -> EpssHttpResult:
        try:
            with open_https(
                url,
                {"User-Agent": "ai-sec-intel/0.1 (EPSS daily snapshot)"},
                timeout=60,
                allowed_hosts=allowed_hosts,
            ) as response:
                body = response.read(MAX_EPSS_BYTES + 1)
                if len(body) > MAX_EPSS_BYTES:
                    raise ConfigCollectorError("EPSS compressed response exceeds byte budget")
                return EpssHttpResult(
                    status=response.status,
                    body=body,
                    last_modified=response.headers.get("Last-Modified"),
                )
        except urlerror.HTTPError as exc:
            if exc.code == 429:
                raise TransientCollectorError("EPSS rate limited; explicit recovery required") from exc
            if 400 <= exc.code < 500:
                raise ConfigCollectorError(f"EPSS endpoint returned HTTP {exc.code}") from exc
            raise TransientCollectorError(f"EPSS endpoint returned HTTP {exc.code}") from exc
        except urlerror.URLError as exc:
            raise TransientCollectorError("EPSS endpoint unreachable") from exc
        except (TimeoutError, OSError) as exc:
            raise TransientCollectorError("EPSS transport interrupted") from exc

    return fetch


class EpssCsvCollector(BaseCollector):
    """Fetch one complete gzip CSV and use its content digest as the checkpoint."""

    cursor_type = "daily_snapshot"

    def __init__(
        self,
        source_code: str,
        endpoint: str,
        *,
        transport: EpssTransport | None = None,
        allowed_hosts: frozenset[str] | None = None,
    ) -> None:
        registered = SOURCES["first_epss"].endpoint
        if (
            source_code != "first_epss"
            or endpoint != registered.url
            or (allowed_hosts is not None and allowed_hosts != registered.allowed_hosts)
        ):
            raise ConfigCollectorError("EPSS collector must match its fixed registration")
        self.source_code = source_code
        self.endpoint = endpoint
        self._allowed_hosts = allowed_hosts or allowed_hosts_for(endpoint)
        self._transport = transport or _make_transport(self._allowed_hosts)
        self._last_body = b""

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None) -> CollectionBatch:
        del etag  # EPSS's stable current-file URL uses content, not HTTP validators.
        self._last_body = b""
        result = self._transport(self.endpoint)
        if result.status != 200 or not result.body or not result.body.startswith(b"\x1f\x8b"):
            raise TransientCollectorError("EPSS endpoint returned an empty or unexpected response")
        if len(result.body) > MAX_EPSS_BYTES:
            raise ConfigCollectorError("EPSS compressed response exceeds byte budget")
        digest = "sha256:" + hashlib.sha256(result.body).hexdigest()
        checkpoint = CollectorCheckpoint(
            cursor_type=self.cursor_type,
            value=digest,
            last_modified=result.last_modified,
            changed=committed_cursor != digest,
        )
        if committed_cursor == digest:
            return CollectionBatch(
                candidate_checkpoint=checkpoint,
                successful_noop=True,
            )
        self._last_body = result.body
        return CollectionBatch(
            items=(
                CollectedItem(
                    source_code=self.source_code,
                    native_id="daily-snapshot",
                    operation="snapshot",
                    source_locator=self.endpoint,
                    metadata={"last_modified": result.last_modified},
                ),
            ),
            candidate_checkpoint=checkpoint,
        )


class EpssCsvFetcher:
    """Return the one captured body without a second network request."""

    def __init__(self, collector: EpssCsvCollector) -> None:
        self._collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        if (
            item.source_code != self._collector.source_code
            or item.native_id != "daily-snapshot"
            or item.operation != "snapshot"
            or item.source_locator != self._collector.endpoint
            or not self._collector._last_body
        ):
            raise TransientCollectorError("EPSS snapshot body is unavailable")
        return self._collector._last_body, "application/gzip"


__all__ = ["EpssCsvCollector", "EpssCsvFetcher", "EpssHttpResult", "EpssTransport"]

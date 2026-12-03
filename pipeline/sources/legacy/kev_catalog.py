"""CISA KEV catalog collector + fetcher (single-file snapshot over HTTPS).

The KEV catalog is a *single* JSON document; there is no per-file diff. The
incremental strategy is **content-hash comparison**, not HTTP conditional requests:

* **bootstrap** (no committed cursor): unconditional ``GET``, parse everything.
* **incremental**: ``GET`` (optionally with ``If-None-Match``) and then compare a
  ``sha256`` of the body against the previously committed digest. If the digests
  match the upstream is unchanged → a no-op batch. If they differ → re-emit a single
  snapshot item whose raw bytes are content-addressed, so unchanged entries are
  deduplicated by hash while new/updated entries flow through.

Why hash, not ETag/304: the live CISA endpoint returns ``ETag`` but does **not**
honour ``If-None-Match`` (it always replies ``200`` + full body, verified against the
real endpoint). Relying on ``304`` would therefore never detect "unchanged" in
production. Content-hash comparison is robust to such servers and to the ETag being
absent or unstable. The ETag is still captured on the checkpoint for audit/optional
conditional requests, but it is no longer the change signal.

The collector only discovers change; the shared runner owns raw persistence, parsing,
and checkpoint advance. The committed cursor value is ``sha256:<digest>``; the ETag is
persisted on the checkpoint's ``etag`` column for audit only.
"""

from __future__ import annotations

import hashlib
import logging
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

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class HttpResult:
    """Outcome of one conditional HTTP GET against the catalog endpoint."""

    status: int
    body: bytes
    etag: str | None
    last_modified: str | None


# A pluggable transport so tests can inject deterministic ETag/304/error responses
# without touching the network. Mirrors ``urllib.request.urlopen`` semantics.
HttpTransport = Callable[[str, str | None], HttpResult]


def _make_default_transport(allowed_hosts: frozenset[str]) -> HttpTransport:
    """Build a real HTTPS transport bound to the source's allow-listed host."""

    def _transport(url: str, etag: str | None) -> HttpResult:
        headers = {"User-Agent": "ai-sec-intel/0.1 (KEV catalog collector)"}
        if etag:
            headers["If-None-Match"] = etag
        try:
            with open_https(url, headers, timeout=60, allowed_hosts=allowed_hosts) as resp:
                return HttpResult(
                    status=resp.status,
                    body=resp.read(),
                    etag=resp.headers.get("ETag"),
                    last_modified=resp.headers.get("Last-Modified"),
                )
        except urlerror.HTTPError as exc:
            if exc.code == 304:
                return HttpResult(
                    status=304,
                    body=b"",
                    etag=exc.headers.get("ETag") if exc.headers else None,
                    last_modified=exc.headers.get("Last-Modified") if exc.headers else None,
                )
            if 400 <= exc.code < 500:
                raise ConfigCollectorError(f"KEV endpoint returned HTTP {exc.code}") from exc
            raise TransientCollectorError(f"KEV endpoint returned HTTP {exc.code}") from exc
        except urlerror.URLError as exc:
            raise TransientCollectorError(f"KEV endpoint unreachable: {exc}") from exc

    return _transport


class KevCatalogCollector(BaseCollector):
    """Discover changes in the CISA KEV catalog via content-hash comparison."""

    source_code = "cisa_kev"
    cursor_type = "catalog_etag"

    def __init__(
        self,
        endpoint: str,
        *,
        transport: HttpTransport | None = None,
        allowed_hosts: frozenset[str] | None = None,
    ) -> None:
        self.endpoint = endpoint
        # The host allow-list is derived from the registry endpoint unless a caller
        # (e.g. a test) supplies one explicitly.
        self._allowed_hosts = allowed_hosts or allowed_hosts_for(endpoint)
        self._transport = transport or _make_default_transport(self._allowed_hosts)
        # The most recent successful GET's body is cached so the fetcher can hand it
        # to the runner without a second network round-trip.
        self._last_body: bytes = b""

    async def collect(
        self,
        committed_cursor: str | None,
        *,
        etag: str | None = None,
    ) -> CollectionBatch:
        result = self._transport(self.endpoint, etag)

        # A genuine 304 means unchanged (honoured only by some servers).
        if result.status == 304:
            return CollectionBatch(
                items=(),
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type,
                    value=committed_cursor or "",
                    etag=result.etag or etag,
                    last_modified=result.last_modified,
                    changed=False,
                ),
                successful_noop=True,
            )

        # The live CISA endpoint does NOT honour If-None-Match, so the change
        # signal must be the content digest rather than the HTTP status.
        digest = "sha256:" + hashlib.sha256(result.body).hexdigest()

        # The previous digest is carried in the committed cursor (value is
        # always ``sha256:<digest>``). Compare before deciding whether anything
        # changed; equal bodies mean the upstream is unchanged.
        previous_digest = committed_cursor or ""
        if previous_digest and previous_digest == digest:
            return CollectionBatch(
                items=(),
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type,
                    value=previous_digest,
                    etag=result.etag,
                    last_modified=result.last_modified,
                    changed=False,
                ),
                successful_noop=True,
            )

        self._last_body = result.body

        # We cannot know the catalogVersion until the body is parsed, but the runner
        # parses *after* collection. The candidate cursor value is the content digest
        # so it is stable and monotonic for a snapshot source; the parser derives the
        # catalogVersion separately during ingestion.
        item = CollectedItem(
            source_code=self.source_code,
            native_id="catalog",
            operation="snapshot",
            source_locator=self.endpoint,
            metadata={"etag": result.etag, "last_modified": result.last_modified},
        )

        return CollectionBatch(
            items=(item,),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type,
                value=digest,
                etag=result.etag,
                last_modified=result.last_modified,
                changed=True,
            ),
            successful_noop=False,
        )


class KevCatalogFetcher:
    """Hands the already-fetched catalog body to the runner (no second GET)."""

    def __init__(self, collector: KevCatalogCollector) -> None:
        self._collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        # The collector always GETs during collect(); by the time the runner fetches,
        # the body is cached. If somehow empty (e.g. a 304 that slipped through), the
        # collector would have returned a no-op and the runner would not fetch.
        body = self._collector._last_body
        if not body:
            raise TransientCollectorError("KEV catalog body was not fetched")
        return body, "application/json"


__all__ = [
    "HttpResult",
    "HttpTransport",
    "KevCatalogCollector",
    "KevCatalogFetcher",
]

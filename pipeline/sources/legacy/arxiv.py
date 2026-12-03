"""One HTTPS request per narrowly registered, complete Atom snapshot; no auto retry."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit

from pipeline.parsers.arxiv import MAX_FEED_BYTES
from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.legacy.net import allowed_hosts_for, open_https, validate_https_url

AtomTransport = Callable[[str], bytes]


class ArxivCollector(BaseCollector):
    source_code = "arxiv_ai_security"
    cursor_type = "atom_snapshot"

    def __init__(
        self,
        endpoint: str,
        *,
        query: str,
        max_results: int = 100,
        transport: AtomTransport | None = None,
        source_code: str = "arxiv_ai_security",
    ) -> None:
        self.hosts = allowed_hosts_for(endpoint)
        validate_https_url(endpoint, self.hosts)
        parts = urlsplit(endpoint)
        if parts.query or parts.fragment or parts.username or parts.password:
            raise ConfigCollectorError("arXiv endpoint must not include query or credentials")
        if not query.strip() or len(query) > 500 or not 1 <= max_results <= 200:
            raise ConfigCollectorError("invalid bounded arXiv query/options")
        self.url = (
            endpoint
            + "?"
            + urlencode(
                {
                    "search_query": query,
                    "start": 0,
                    "max_results": max_results,
                    "sortBy": "lastUpdatedDate",
                    "sortOrder": "descending",
                }
            )
        )
        self.transport = transport or self._get
        self.source_code = source_code
        self.body = b""

    def _get(self, url: str) -> bytes:
        try:
            with open_https(
                url,
                {
                    "User-Agent": "ai-sec-intel/0.1 (metadata-only arXiv collector)",
                    "Accept": "application/atom+xml",
                },
                timeout=20,
                allowed_hosts=self.hosts,
            ) as response:
                body: bytes = response.read(MAX_FEED_BYTES + 1)
                if not body or len(body) > MAX_FEED_BYTES:
                    raise TransientCollectorError("arXiv response exceeds byte budget or is empty")
                return body
        except HTTPError as exc:
            if exc.code in {408, 429} or exc.code >= 500:
                raise TransientCollectorError(f"arXiv HTTP {exc.code}; no automatic retry") from exc
            raise ConfigCollectorError(f"arXiv HTTP {exc.code}") from exc
        except (URLError, TimeoutError) as exc:
            raise TransientCollectorError("arXiv request unavailable; no automatic retry") from exc

    async def collect(
        self,
        committed_cursor: str | None,
        *,
        etag: str | None = None,
    ) -> CollectionBatch:
        self.body = self.transport(self.url)
        digest = "sha256:" + hashlib.sha256(self.body).hexdigest()
        unchanged = digest == committed_cursor
        return CollectionBatch(
            items=()
            if unchanged
            else (
                CollectedItem(
                    source_code=self.source_code,
                    native_id="search-snapshot",
                    operation="snapshot",
                    source_locator=self.url,
                    metadata={"snapshot_sha256": digest},
                ),
            ),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type,
                value=digest,
                changed=not unchanged,
            ),
            successful_noop=unchanged,
        )


class ArxivFetcher:
    def __init__(self, collector: ArxivCollector) -> None:
        self.collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        if item.source_locator != self.collector.url or not self.collector.body:
            raise ConfigCollectorError("arXiv fetch must use the collected snapshot")
        digest = "sha256:" + hashlib.sha256(self.collector.body).hexdigest()
        if item.metadata.get("snapshot_sha256") != digest:
            raise ConfigCollectorError("arXiv snapshot changed after discovery; no stale fetch")
        return self.collector.body, "application/atom+xml"

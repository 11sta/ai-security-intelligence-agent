"""Complete fixed repository advisory snapshots, never truncated page cursors."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.http import Capture, Endpoint, capture, validate_endpoint
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

AdvisoryTransport = Callable[[Endpoint], Capture]


def _capture(endpoint: Endpoint) -> Capture:
    store = EvidenceStore(Path.cwd())
    prefix = "advisory-pages/" + uuid4().hex
    store.write_json(prefix + ".attempt.json", {"url": endpoint.url})
    response = capture(endpoint, live=True)
    relative, digest = store.put_raw(response.content)
    store.write_json(
        prefix + ".receipt.json",
        {
            "url": endpoint.url,
            "raw_relative": relative,
            "raw_sha256": digest,
            "status": response.status,
            "complete": response.complete,
            "error_type": response.error_type,
            "content_type": response.content_type,
            "link": response.link,
            "received_at": response.received_at.isoformat(),
        },
    )
    return response


def next_endpoint(link: str, source_code: str) -> Endpoint | None:
    """Only fixed repository routes and unchanged filters; never follow redirects."""
    definition = SOURCES[source_code]
    allowed_paths = {urlsplit(definition.endpoint.url).path}
    # Observed upstream canonical route, pinned to this repository, not any ID.
    if source_code == "vllm_vendor":
        allowed_paths.add("/repositories/599547518/security-advisories")
    expected = dict(parse_qsl(urlsplit(definition.endpoint.url).query))
    target = None
    relations: set[str] = set()
    for part in link.split(",") if link else ():
        match = re.fullmatch(r'\s*<([^<>]+)>;\s*rel="(next|prev|first|last)"\s*', part)
        if match is None or match[2] in relations:
            raise TransientCollectorError("ambiguous advisory pagination")
        relations.add(match[2])
        url = match[1]
        endpoint = Endpoint(url, definition.endpoint.allowed_hosts, definition.endpoint.max_bytes)
        validate_endpoint(endpoint)
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        query = dict(pairs)
        cursors = set(query) - set(expected)
        if (
            parts.netloc != "api.github.com"
            or parts.path not in allowed_paths
            or len(pairs) != len(query)
            or any(query.get(key) != value for key, value in expected.items())
            or cursors not in ({"after"}, {"before"})
            or any(not query[key] or len(query[key]) > 1024 for key in cursors)
            or (match[2] == "next" and cursors != {"after"})
        ):
            raise TransientCollectorError("advisory pagination left fixed scope")
        if match[2] == "next":
            target = endpoint
    return target


class AdvisoryCollector(BaseCollector):
    cursor_type = "advisory_snapshot"

    def __init__(self, source_code: str, *, transport: AdvisoryTransport | None = None) -> None:
        if source_code not in {"ollama_vendor", "vllm_vendor"}:
            raise ConfigCollectorError("unregistered repository advisory source")
        self.source_code = source_code
        self.definition = SOURCES[source_code]
        self.transport = transport or _capture
        self.response: Capture | None = None
        self.pages: dict[str, Capture] = {}

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None) -> CollectionBatch:
        self.pages = {}
        endpoint: Endpoint | None = self.definition.endpoint
        visited: set[str] = set()
        ids: set[str] = set()
        total = 0
        started = time.monotonic()
        previous_updated: datetime | None = None
        while endpoint is not None:
            if len(self.pages) >= 5 or endpoint.url in visited or time.monotonic() - started >= 125:
                raise TransientCollectorError("advisory page/cycle/time budget exceeded")
            visited.add(endpoint.url)
            response = self.transport(endpoint)
            self.response = response
            self._validate_response(response)
            total += len(response.content)
            if total > 6_000_000 or time.monotonic() - started > 125:
                raise TransientCollectorError("advisory snapshot byte/time budget exceeded")
            self.pages[endpoint.url] = response
            try:
                following = next_endpoint(response.link, self.source_code)
                # Single-page parser failures still retain runner raw as before.
                if response.link or len(self.pages) > 1:
                    rows = json.loads(response.content)
                    if not isinstance(rows, list) or len(rows) > 100:
                        raise ValueError("invalid page shape")
                    for row in rows:
                        identity = row["ghsa_id"]
                        updated = datetime.fromisoformat(row["updated_at"]).astimezone(UTC)
                        if identity in ids or previous_updated is not None and updated > previous_updated:
                            raise ValueError("duplicate or unstable page order")
                        ids.add(identity)
                        previous_updated = updated
            except (ValueError, TypeError, KeyError) as exc:
                raise TransientCollectorError("invalid advisory page/link; no cursor advance") from exc
            endpoint = following
        hashes = [page.sha256 for page in self.pages.values()]
        snapshot_hash = (
            hashes[0]
            if len(hashes) == 1
            else hashlib.sha256(json.dumps(hashes, separators=(",", ":")).encode()).hexdigest()
        )
        digest = "sha256:" + snapshot_hash
        unchanged = digest == committed_cursor
        return CollectionBatch(
            items=()
            if unchanged
            else tuple(
                CollectedItem(
                    source_code=self.source_code,
                    native_id="published-snapshot" if index == 0 else f"published-page-{index + 1}",
                    operation="snapshot",
                    source_locator=url,
                    metadata={"snapshot_sha256": digest, "page_sha256": page.sha256},
                )
                for index, (url, page) in enumerate(self.pages.items())
            ),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type, value=digest, changed=not unchanged
            ),
            successful_noop=unchanged,
        )

    def _validate_response(self, response: Capture) -> None:
        # Validate transport/enumeration BEFORE digest no-op: a familiar body with
        # an error or new pagination header is not proof of complete enumeration.
        if (
            response.status != 200
            or not response.complete
            or response.error_type is not None
            or response.content_type != "application/json"
            or len(response.content) > self.definition.endpoint.max_bytes
            or hashlib.sha256(response.content).hexdigest() != response.sha256
        ):
            raise TransientCollectorError(
                "advisory transport/page incomplete; retained capture required, no cursor advance"
            )


class AdvisoryFetcher:
    def __init__(self, collector: AdvisoryCollector) -> None:
        self.collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        response = self.collector.pages.get(item.source_locator)
        if response is None or item.metadata.get("page_sha256") != response.sha256:
            raise TransientCollectorError("advisory snapshot missing or changed after discovery")
        return response.content, response.content_type

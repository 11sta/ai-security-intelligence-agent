"""One fixed registered text snapshot; no discovery/links/history/withdrawals."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.http import Capture, Endpoint, capture
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

TEXT_SOURCES = frozenset(
    {
        "hf_community",
        "hf_blog",
        "cac_genai_2023",
        "checkpoint_ai_research",
        "nist_aml_2025",
        "langchain_forum",
    }
)


def _capture(endpoint: Endpoint) -> Capture:
    store = EvidenceStore(Path.cwd())
    prefix = "text-captures/" + uuid4().hex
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
            "charset": response.charset,
            "link": response.link,
            "received_at": response.received_at.isoformat(),
        },
    )
    return response


class TextDocumentCollector(BaseCollector):
    cursor_type = "text_snapshot"

    def __init__(self, source_code: str, *, transport: Callable[[Endpoint], Capture] | None = None) -> None:
        if source_code not in TEXT_SOURCES:
            raise ConfigCollectorError("unregistered text source")
        self.source_code = source_code
        self.definition = SOURCES[source_code]
        self.transport = transport or _capture
        self.response: Capture | None = None

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None) -> CollectionBatch:
        self.response = self.transport(self.definition.endpoint)
        response = self.response
        types = (
            {"application/pdf"}
            if self.definition.parser == "standard_pdf"
            else {"text/html"}
            if self.source_code == "cac_genai_2023"
            else {"application/rss+xml", "application/atom+xml", "application/xml", "text/xml"}
        )
        if (
            response.status != 200
            or not response.complete
            or response.error_type is not None
            or response.content_type not in types
            or self.definition.parser != "standard_pdf"
            and response.charset.lower() != "utf-8"
            or not self.definition.accepts_response_link(response.link)
            or not response.content
            or len(response.content) > self.definition.endpoint.max_bytes
            or hashlib.sha256(response.content).hexdigest() != response.sha256
        ):
            raise TransientCollectorError("text capture incomplete/unvalidated; no cursor advance")
        cursor = "sha256:" + response.sha256
        unchanged = committed_cursor == cursor
        return CollectionBatch(
            items=()
            if unchanged
            else (
                CollectedItem(
                    source_code=self.source_code,
                    native_id="visible-snapshot",
                    operation="snapshot",
                    source_locator=self.definition.endpoint.url,
                    metadata={"snapshot_sha256": response.sha256},
                ),
            ),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type, value=cursor, changed=not unchanged
            ),
            successful_noop=unchanged,
        )


class TextDocumentFetcher:
    def __init__(self, collector: TextDocumentCollector) -> None:
        self.collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        response = self.collector.response
        if (
            response is None
            or item.source_code != self.collector.source_code
            or item.source_locator != self.collector.definition.endpoint.url
            or item.metadata.get("snapshot_sha256") != response.sha256
            or hashlib.sha256(response.content).hexdigest() != response.sha256
        ):
            raise TransientCollectorError("text snapshot missing or changed after discovery")
        return response.content, response.content_type

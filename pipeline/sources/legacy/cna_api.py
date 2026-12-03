"""Explicit CVE Program dependency snapshot, never whole-catalog enumeration."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from uuid import uuid4

from pipeline.enrich.cve import parse_cna
from pipeline.sources.collection import BaseCollector, CollectedItem, CollectionBatch, CollectorCheckpoint
from pipeline.sources.errors import ConfigCollectorError, TransientCollectorError
from pipeline.sources.http import Capture, Endpoint, capture
from pipeline.storage import EvidenceStore

CNA_CODE = "cve_project"
CNA_ENDPOINT = "https://cveawg.mitre.org/api/cve/"
MAX_DEPENDENCIES = 10


def checked_identities(identities: tuple[str, ...]) -> tuple[str, ...]:
    if (
        not isinstance(identities, tuple)
        or not 1 <= len(identities) <= MAX_DEPENDENCIES
        or any(
            not isinstance(value, str) or re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value) is None
            for value in identities
        )
        or identities != tuple(sorted(set(identities)))
    ):
        raise ConfigCollectorError("explicit sorted unique bounded CVE dependency scope required")
    return identities


class CnaApiCollector(BaseCollector):
    source_code = CNA_CODE
    cursor_type = "cna_dependency_snapshot"

    def __init__(
        self,
        identities: tuple[str, ...],
        *,
        store: EvidenceStore | None = None,
        transport: Callable[[Endpoint], Capture] | None = None,
    ) -> None:
        self.identities = checked_identities(identities)
        self.store = store or EvidenceStore(Path.cwd())
        self.transport = transport or (lambda endpoint: capture(endpoint, live=True))
        self.responses: dict[str, Capture] = {}
        self.capture_receipts: dict[str, tuple[str, str]] = {}
        self.total_bytes = 0

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None) -> CollectionBatch:
        self.responses = {}
        self.capture_receipts = {}
        self.total_bytes = 0
        prefix = f"cna-captures/{uuid4().hex}"
        items = []
        versions = {}
        for identity in self.identities:
            endpoint = Endpoint(CNA_ENDPOINT + identity, frozenset({"cveawg.mitre.org"}))
            path = f"{prefix}/{identity}"
            self.store.write_json(path + ".attempt.json", {"source_id": CNA_CODE, "url": endpoint.url})
            response = self.transport(endpoint)
            relative, digest = self.store.put_raw(response.content)
            receipt = self.store.write_json(
                path + ".receipt.json",
                {
                    "source_id": CNA_CODE,
                    "url": endpoint.url,
                    "raw_relative": relative,
                    "raw_sha256": digest,
                    "status": response.status,
                    "complete": response.complete,
                    "error_type": response.error_type,
                    "received_at": response.received_at.isoformat(),
                    "content_type": response.content_type,
                },
            )
            self.capture_receipts[identity] = (
                path + ".receipt.json",
                hashlib.sha256(receipt.read_bytes()).hexdigest(),
            )
            if (
                response.status != 200
                or not response.complete
                or response.error_type is not None
                or response.link
                or response.content_type != "application/json"
                or response.charset.lower() != "utf-8"
                or not response.content
                or len(response.content) > endpoint.max_bytes
                or response.sha256 != digest
            ):
                raise TransientCollectorError("CNA dependency response rejected; retained evidence required")
            self.total_bytes += len(response.content)
            if self.total_bytes > 16_000_000:
                raise TransientCollectorError("CNA dependency evidence budget exceeded")
            try:
                fact = parse_cna(response.content)
                if fact.cve_id != identity:
                    raise ValueError("CNA identity differs")
            except (ValueError, TypeError, KeyError, AttributeError) as exc:
                # Unknown format/conflicting metrics/withdrawals need review,
                # not fabricated dossiers or deterministic quarantine success.
                raise TransientCollectorError("CNA dependency facts unavailable") from exc
            self.responses[identity] = response
            versions[identity] = digest
            items.append(
                CollectedItem(
                    source_code=CNA_CODE,
                    native_id=identity,
                    operation="snapshot",
                    source_locator=endpoint.url,
                    modified_at=fact.modified_at,
                    metadata={"snapshot_sha256": digest},
                )
            )
        digest = hashlib.sha256(json.dumps(versions, sort_keys=True).encode()).hexdigest()
        cursor = "sha256:" + digest
        unchanged = committed_cursor == cursor
        return CollectionBatch(
            items=() if unchanged else tuple(items),
            successful_noop=unchanged,
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type, value=cursor, changed=not unchanged
            ),
        )


class CnaApiFetcher:
    def __init__(self, collector: CnaApiCollector) -> None:
        self.collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        response = self.collector.responses.get(item.native_id)
        if (
            response is None
            or item.source_code != CNA_CODE
            or item.native_id not in self.collector.identities
            or item.source_locator != CNA_ENDPOINT + item.native_id
            or item.metadata.get("snapshot_sha256") != response.sha256
            or hashlib.sha256(response.content).hexdigest() != response.sha256
        ):
            raise TransientCollectorError("CNA dependency changed after discovery")
        return response.content, response.content_type

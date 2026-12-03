"""Explicit NVD identity snapshots, separate from the rolling-window cursor."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from uuid import uuid4

from pipeline.parsers.nvd import parse_nvd_page, vulnerability_cve_id
from pipeline.sources.collection import CollectedItem, CollectionBatch, CollectorCheckpoint
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.http import Capture, Endpoint, capture
from pipeline.sources.legacy.cna_api import checked_identities
from pipeline.sources.legacy.nvd_api import NvdApiV2Collector, _canonical_json
from pipeline.storage import EvidenceStore

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdDependencyCollector(NvdApiV2Collector):
    """Reuse NVD pacing/fetcher and the existing runner; no window truncation."""

    def __init__(
        self,
        identities: tuple[str, ...],
        *,
        store: EvidenceStore,
        transport: Callable[[Endpoint], Capture] | None = None,
        min_interval_seconds: float = 6.0,
    ) -> None:
        self.identities = checked_identities(identities)
        super().__init__(NVD_ENDPOINT, min_interval_seconds=min_interval_seconds)
        scope_sha = hashlib.sha256(json.dumps(identities).encode()).hexdigest()
        self.cursor_type = "nvd_dependency_" + scope_sha[:32]
        self.store = store
        self.capture_transport = transport or (lambda endpoint: capture(endpoint, live=True))
        self.dispositions: dict[str, dict[str, str]] = {}

    async def collect(self, committed_cursor: str | None, *, etag: str | None = None) -> CollectionBatch:
        self._bodies = {}
        self.dispositions = {}
        versions: dict[str, str | None] = {}
        items = []
        for identity in self.identities:
            url = NVD_ENDPOINT + "?cveId=" + identity
            prefix = f"nvd-captures/{uuid4().hex}/{identity}"
            self.store.write_json(prefix + ".attempt.json", {"cve_id": identity, "url": url})
            self._pace()
            response = self.capture_transport(Endpoint(url, frozenset({"services.nvd.nist.gov"})))
            raw_path, raw_sha = self.store.put_raw(response.content)
            receipt = self.store.write_json(
                prefix + ".receipt.json",
                {
                    "cve_id": identity,
                    "url": url,
                    "status": response.status,
                    "complete": response.complete,
                    "error_type": response.error_type,
                    "raw_path": raw_path,
                    "raw_sha256": raw_sha,
                    "received_at": response.received_at.isoformat(),
                },
            )
            row = {
                "capture_receipt_path": prefix + ".receipt.json",
                "capture_receipt_sha256": hashlib.sha256(receipt.read_bytes()).hexdigest(),
            }
            self.dispositions[identity] = row
            if (
                response.status != 200
                or not response.complete
                or response.error_type is not None
                or response.link
                or response.content_type != "application/json"
                or response.charset.lower() != "utf-8"
                or len(response.content) > 2_000_000
                or response.sha256 != raw_sha
            ):
                raise TransientCollectorError("NVD dependency capture rejected; evidence retained")
            page = parse_nvd_page(response.content)
            envelope = json.loads(response.content)
            if (
                page.start_index != 0
                or page.total_results not in (0, 1)
                or len(page.vulnerabilities) != page.total_results
                or len(envelope["vulnerabilities"]) != page.total_results
                or any(
                    type(envelope.get(key)) is not int
                    for key in ("startIndex", "resultsPerPage", "totalResults")
                )
                or page.results_per_page < page.total_results
            ):
                raise TransientCollectorError("NVD identity result must be a complete zero-or-one response")
            if not page.vulnerabilities:
                versions[identity] = None
                row["state"] = "NOT_FOUND_AT_CAPTURE"
                continue
            vuln = page.vulnerabilities[0]
            if vulnerability_cve_id(vuln) != identity:
                raise TransientCollectorError("NVD returned a different CVE; evidence retained")
            body = _canonical_json(vuln)
            self._bodies[identity] = body
            versions[identity] = hashlib.sha256(body).hexdigest()
            row["state"] = "CAPTURED"
            items.append(
                CollectedItem(
                    source_code="nvd",
                    native_id=identity,
                    operation="snapshot",
                    source_locator=url,
                    metadata={"snapshot_sha256": versions[identity]},
                )
            )
        cursor = "sha256:" + hashlib.sha256(json.dumps(versions, sort_keys=True).encode()).hexdigest()
        unchanged = cursor == committed_cursor
        return CollectionBatch(
            items=() if unchanged else tuple(items),
            successful_noop=unchanged or not items,
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type, value=cursor, changed=not unchanged
            ),
        )

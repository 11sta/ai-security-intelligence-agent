import hashlib
import json
from datetime import UTC, datetime

import pytest

from pipeline.sources.errors import DataCollectorError, TransientCollectorError
from pipeline.sources.http import Capture
from pipeline.sources.legacy.nvd_api import NvdApiFetcher
from pipeline.sources.legacy.nvd_dependency import NvdDependencyCollector
from pipeline.storage import EvidenceStore

ID = "CVE-2026-12345"


def collector(tmp_path, payload, *, status=200):
    content = json.dumps(payload).encode()
    calls = []

    def transport(endpoint):
        calls.append(endpoint.url)
        return Capture(
            content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "application/json", status=status
        )

    value = NvdDependencyCollector(
        (ID,), store=EvidenceStore(tmp_path), transport=transport, min_interval_seconds=0
    )
    return value, calls


@pytest.mark.asyncio
async def test_exact_capture_retains_envelope_reuses_fetcher_and_distinct_cursor(tmp_path):
    payload = {
        "startIndex": 0,
        "resultsPerPage": 1,
        "totalResults": 1,
        "vulnerabilities": [{"cve": {"id": ID}}],
    }
    c, calls = collector(tmp_path, payload)
    batch = await c.collect(None)
    assert c.cursor_type != "modified_window" and len(c.cursor_type) <= 50
    assert calls == [f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={ID}"]
    content, kind = await NvdApiFetcher(c).fetch(batch.items[0])
    assert json.loads(content) == payload["vulnerabilities"][0] and kind == "application/json"
    repeated = await c.collect(batch.candidate_checkpoint.value)
    assert repeated.successful_noop and not repeated.items
    assert c._bodies[ID] == content
    assert c.dispositions[ID]["capture_receipt_sha256"]


@pytest.mark.asyncio
async def test_empty_result_is_time_bounded_absence_with_retained_receipt(tmp_path):
    c, _ = collector(
        tmp_path, {"startIndex": 0, "resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}
    )
    batch = await c.collect(None)
    assert not batch.items and batch.successful_noop
    assert c.dispositions[ID]["state"] == "NOT_FOUND_AT_CAPTURE"
    assert c.dispositions[ID]["capture_receipt_path"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {
            "startIndex": 0,
            "resultsPerPage": 1,
            "totalResults": 1,
            "vulnerabilities": [{"cve": {"id": "CVE-2026-99999"}}],
        },
        {"startIndex": 0, "resultsPerPage": 1, "totalResults": 2, "vulnerabilities": [{"cve": {"id": ID}}]},
        {"startIndex": 0, "resultsPerPage": 0, "totalResults": 0, "vulnerabilities": [None]},
        {"startIndex": 0, "resultsPerPage": 0, "totalResults": False, "vulnerabilities": []},
        {"error": "bad"},
    ],
)
async def test_mismatch_or_incomplete_response_never_becomes_empty_success(tmp_path, payload):
    c, _ = collector(tmp_path, payload)
    with pytest.raises((TransientCollectorError, DataCollectorError)):
        await c.collect(None)
    assert list(c.store.review_root.glob("nvd-captures/*/*.receipt.json"))

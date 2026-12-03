"""Smoke-test the NVD API 2.0 collector against the live endpoint.

Drives the real ``_default_nvd_transport`` for a short window and proves the
pagination + per-CVE slicing + parse flow works against real data. Uses the
production transport, so a pass validates the real collector path.

Network note: the collector uses ``urllib``; export ``HTTPS_PROXY`` if required.
NVD is rate limited (5 requests/30s without a key) — this smoke only makes 1-2 calls.

Run::

    python scripts/smoke_nvd.py
"""

from __future__ import annotations

import asyncio
import uuid

from app.collectors.nvd_api import NvdApiFetcher, NvdApiV2Collector
from app.parsers.nvd import parse_nvd_cve_bytes

ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


async def main() -> int:
    collector = NvdApiV2Collector(ENDPOINT, bootstrap_hours=1, overlap_seconds=0, max_pages=2)
    fetcher = NvdApiFetcher(collector)

    print("[1/3] bootstrap scan (last 1 hour, no key) ...")
    batch = await collector.collect(None)
    start, end = collector.last_window or (None, None)
    print(f"      window: {start} .. {end}")
    print(f"      items={len(batch.items)}  cursor={batch.candidate_checkpoint.value}")

    if not batch.items:
        print("      endpoint reached, but no CVEs were modified in this window")
        print("smoke OK")
        return 0

    print("[2/3] fetch + parse first CVE ...")
    item = batch.items[0]
    content, content_type = await fetcher.fetch(item)
    parsed = parse_nvd_cve_bytes(content, uuid.uuid4())
    print(
        f"      {parsed.identifiers[0].identifier_value} | {content_type} {len(content)} bytes | "
        f"cvss={len(parsed.metrics)} cwe={len(parsed.cwes)} cpe={len(parsed.products)} "
        f"refs={len(parsed.references)} status={parsed.metadata.get('vuln_status')}"
    )

    print("[3/3] sample second item ...")
    if len(batch.items) > 1:
        print(f"      {batch.items[1].native_id}")

    print("smoke OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

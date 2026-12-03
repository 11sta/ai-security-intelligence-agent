"""Smoke-test the CISA KEV catalog against the real CISA endpoint.

Unlike the unit tests (which inject a fake transport), this drives the real
``_default_transport`` against the live endpoint and proves the content-hash
incremental flow works end-to-end against real data.

Network note: the collector uses ``urllib`` (the production path), so if this smoke
passes the real collector path is validated. If the endpoint is not reachable from
Python directly (some proxies only honour the system TLS stack), export a proxy
first, e.g.::

    export HTTPS_PROXY=http://127.0.0.1:7890

Run::

    python scripts/smoke_cve_kev.py
"""

from __future__ import annotations

import asyncio
import hashlib

from app.collectors.kev_catalog import KevCatalogCollector
from app.parsers.kev import parse_kev_bytes

ENDPOINT = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


async def main() -> int:
    collector = KevCatalogCollector(ENDPOINT)

    print("[1/3] unconditional GET (bootstrap) ...")
    batch = await collector.collect(None)
    if batch.successful_noop or not batch.items:
        print("FAIL: expected a snapshot item on first fetch")
        return 1

    body = collector._last_body
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    catalog = parse_kev_bytes(body)
    print(
        f"      catalogVersion={catalog.meta.catalog_version} "
        f"count={catalog.meta.count} entries={len(catalog.entries)}"
    )
    print(f"      cursor digest={digest}")

    print("[2/3] second fetch with committed cursor (expect content-hash no-op) ...")
    batch2 = await collector.collect(batch.candidate_checkpoint.value)
    if not batch2.successful_noop:
        print("FAIL: expected a no-op when the catalog digest is unchanged")
        return 1
    print("      content-hash no-op confirmed")

    print("[3/3] sample first entry ...")
    if catalog.entries:
        e = catalog.entries[0]
        print(
            f"      {e.cve_id} | {e.vendor_project} {e.product} | "
            f"ransomware={e.known_ransomware} due={e.due_date}"
        )

    print("smoke OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

"""Smoke test for the CVE List V5 Git collector against the real upstream repo.

This is deliberately NOT part of the pytest suite (it needs network + a potentially
large clone). Run it manually:

    python scripts/smoke_cve_git.py

It proves three things against the real CVEProject/cvelistV5 repository:

1. ``clone --filter=blob:none`` + ``fetch`` succeed and ``origin/HEAD`` resolves.
2. ``bootstrap_mode="recent_years"`` enumerates only the most recent year's CVE files
   (so the first import stays small instead of pulling hundreds of thousands).
3. The parser handles a real CVE v5 record pulled from the tree.

The repository URL and work directory are configurable via env vars; no DB is touched.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
import uuid

from app.collectors.cve_list_v5 import CVEListV5Collector
from app.collectors.git_fetcher import GitBlobFetcher
from app.collectors.git_workspace import GitWorkspace
from app.parsers.cve5 import parse_cve_bytes

REPO_URL = os.environ.get("CVE_REPO_URL", "https://github.com/CVEProject/cvelistV5.git")


async def main() -> None:
    root = os.environ.get("CVE_SMOKE_WORKDIR", tempfile.mkdtemp(prefix="cve-smoke-"))
    ws = GitWorkspace(REPO_URL, root, name="cvelistV5")

    print(f"[1/3] cloning {REPO_URL} (metadata only, blobs lazy) ...")
    await ws.ensure_cloned()
    await ws.fetch()
    head = await ws.upstream_head_sha()
    print(f"      upstream head = {head}")

    print("[2/3] bootstrap recent_years ...")
    collector = CVEListV5Collector(ws, bootstrap_mode="recent_years", bootstrap_years=1)
    batch = await collector.collect(None)
    print(f"      enumerated {len(batch.items)} CVE files in the most recent year")
    if not batch.items:
        print("      WARNING: no items — inspect the repo layout.")
        return
    sample = batch.items[0]
    print(f"      sample item: {sample.native_id} op={sample.operation}")

    print("[3/3] parse one real CVE record ...")
    content, content_type = await GitBlobFetcher(ws).fetch(sample)
    assert content_type == "application/json"
    parsed = parse_cve_bytes(content, source_record_id=uuid.uuid4())
    print(
        f"      parsed {parsed.identifiers[0].identifier_value}: "
        f"state={parsed.metadata['state']} products={len(parsed.products)} "
        f"cwes={len(parsed.cwes)} metrics={len(parsed.metrics)}"
    )

    print("SMOKE OK")


if __name__ == "__main__":
    asyncio.run(main())

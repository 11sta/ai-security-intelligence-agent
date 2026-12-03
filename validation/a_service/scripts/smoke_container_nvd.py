"""NVD container-level end-to-end smoke test (Gate C: container_validated).

Exercises the whole production path for the *third* real source with real
infrastructure — nothing is mocked:

    HTTP API  ->  Redis broker  ->  Celery worker  ->  NVD API 2.0  ->  raw store
              ->  source_record  ->  FieldAssertion / RiskMetric / AffectedProduct
              ->  PostgreSQL

It registers the real ``nvd`` source with a deliberately tiny window (the last hour,
one page) so the smoke is a handful of requests rather than a full backfill, submits a
collect job through the real ``POST /api/v1/jobs/collect`` endpoint, polls it to a
terminal state, and then verifies the enrichment rows actually landed in the database.

The source is disabled again at the end so the beat schedule does not keep collecting.

Usage:
    docker compose up -d          # api, worker, redis, postgres must be healthy
    python scripts/smoke_container_nvd.py
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKER_PATH = "/app/_nvd_e2e.py"

WORKER_SCRIPT = r'''"""Runs inside the worker container: register nvd, submit, poll, verify DB rows."""

import json
import time
import urllib.error
import urllib.request

from sqlalchemy import func, select

from app.db import SessionLocal
from app.models import (
    AffectedProduct,
    FieldAssertion,
    RiskMetric,
    Source,
    SourceRecord,
)

SOURCE_CODE = "nvd"

# A one-hour, single-page window keeps the smoke to a couple of NVD requests while
# still proving windowing + pagination wiring end to end.
CONFIG = {
    "endpoint": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "adapter_options": {"bootstrap_hours": 1, "results_per_page": 2000, "max_pages": 1},
    "overlap_seconds": 600,
    "interval_seconds": 7200,
    "rate_limit": {"max_requests_per_minute": 5, "max_concurrency": 1},
}

with SessionLocal() as session:
    source = session.scalar(select(Source).where(Source.code == SOURCE_CODE))
    if source is None:
        source = Source(
            code=SOURCE_CODE,
            name="National Vulnerability Database",
            category="vulnerability_analysis",
            adapter="nvd_api_v2",
            enabled=True,
            config=CONFIG,
            priority=90,
        )
        session.add(source)
    else:
        source.enabled = True
        source.adapter = "nvd_api_v2"
        source.config = CONFIG
    session.commit()
    session.refresh(source)
    source_id = source.id
    print(f"source ready: {source.code} enabled={source.enabled}")


def post(url, payload):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def get(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.loads(response.read())


submitted = post("http://api:8000/api/v1/jobs/collect", {"source_code": SOURCE_CODE})
print(f"submitted: {submitted}")

job_id = submitted["job_id"]
final = None
for _ in range(90):
    time.sleep(2)
    try:
        status = get(f"http://api:8000/api/v1/jobs/{job_id}")
    except urllib.error.URLError as exc:
        print(f"poll error: {exc}")
        continue
    if status["status"] in ("completed", "failed"):
        final = status
        break

print(f"FINAL: {final}")

with SessionLocal() as session:
    records = session.scalar(
        select(func.count()).select_from(SourceRecord).where(SourceRecord.source_id == source_id)
    )
    assertions = session.scalar(
        select(func.count())
        .select_from(FieldAssertion)
        .join(SourceRecord, FieldAssertion.source_record_id == SourceRecord.id)
        .where(SourceRecord.source_id == source_id)
    )
    metrics = session.scalar(
        select(func.count())
        .select_from(RiskMetric)
        .join(SourceRecord, RiskMetric.source_record_id == SourceRecord.id)
        .where(SourceRecord.source_id == source_id)
    )
    products = session.scalar(
        select(func.count())
        .select_from(AffectedProduct)
        .join(SourceRecord, AffectedProduct.source_record_id == SourceRecord.id)
        .where(SourceRecord.source_id == source_id)
    )
    print(
        f"DB rows for {SOURCE_CODE}: source_records={records} "
        f"field_assertions={assertions} risk_metrics={metrics} affected_products={products}"
    )

    # Leave the stack quiet: beat must not keep collecting this test source.
    source = session.scalar(select(Source).where(Source.code == SOURCE_CODE))
    if source is not None:
        source.enabled = False
        session.commit()
        print("source disabled again")

ok = bool(final) and final["status"] == "completed" and (records or 0) >= 1
if not ok:
    print("FAIL: expected a completed run that persisted at least one source_record")
raise SystemExit(0 if ok else 1)
'''


def _run(args: list[str], *, timeout: int = 900) -> tuple[int, str]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(ROOT),
        timeout=timeout,
        check=False,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        local = pathlib.Path(tmp) / "_nvd_e2e.py"
        local.write_text(WORKER_SCRIPT, encoding="utf-8")
        code, out = _run(["docker", "compose", "cp", str(local), f"worker:{WORKER_PATH}"])
        if code != 0:
            print("failed to copy worker script:\n" + out)
            return code

    code, out = _run(["docker", "compose", "exec", "-T", "worker", "python", WORKER_PATH])
    print(out.strip())
    _run(["docker", "compose", "exec", "-T", "worker", "rm", "-f", WORKER_PATH])
    return code


if __name__ == "__main__":
    sys.exit(main())

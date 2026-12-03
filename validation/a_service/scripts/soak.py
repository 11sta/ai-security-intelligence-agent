"""Ingestion-core soak test.

Drives the real production path in a loop for a configurable duration and watches for
*drift* rather than mere liveness:

    POST /api/v1/jobs/collect  ->  Redis  ->  Celery worker  ->  git fixture
    ->  parser  ->  upsert  ->  PostgreSQL

To make the soak meaningful the fixture repository is mutated before every round
(one new CVE file is committed), so each round exercises the real incremental diff ->
parse -> upsert path instead of a cheap no-op. Every round then records the terminal
job status plus a set of cross-table invariants. One failed round — a job that does not
reach ``completed`` or an invariant that breaks — fails the whole soak.

The default source is the local ``cve_fixture`` Git repository, so a soak needs no
network. Point ``--source-code`` at a real source to soak a live collector instead
(in that case no fixture mutation happens).

Designed to run *inside* a container so it uses the production database and code and
keeps running independently of any interactive session:

    docker compose up -d
    docker compose exec -T worker python scripts/soak.py --minutes 60
    docker compose exec -T worker python scripts/soak.py --minutes 360 --interval-seconds 60

The report is written to ``/app/data/soak_report.json`` (copy it out with
``docker compose cp worker:/app/data/soak_report.json .``) and a summary is printed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

from sqlalchemy import func, select

# Allow running as a plain script (`python scripts/soak.py`) from inside /app: the
# script directory (``/app/scripts``) becomes sys.path[0], which would hide the
# ``tests`` fixture helpers the soak reuses.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.db import SessionLocal
from app.models import Identifier, Source, SourceCheckpoint, Vulnerability

API = "http://api:8000"
FIXTURE_ROOT = pathlib.Path("/app/data/fixtures")
REPORT_PATH = pathlib.Path("/app/data/soak_report.json")


def _post(path: str, payload: dict) -> dict:
    request = urllib.request.Request(
        API + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def _get(path: str) -> dict:
    with urllib.request.urlopen(API + path, timeout=30) as response:
        return json.loads(response.read())


def _git(repo_dir: pathlib.Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _ensure_fixture_source(code: str) -> pathlib.Path:
    """Register (or re-enable) the local Git fixture source; return its repo path."""
    from tests.fixtures.git_fixture import build_fixture_repo

    FIXTURE_ROOT.mkdir(parents=True, exist_ok=True)
    repo_dir = FIXTURE_ROOT / "cvelist"
    if not (repo_dir / ".git").exists():
        # First run in this container: create the fixture repo. Later runs reuse it,
        # because rebuilding it would re-commit identical content and fail with
        # "nothing to commit" — the soak mutates it commit by commit instead.
        repo_dir, _ = build_fixture_repo(FIXTURE_ROOT)
    config = {
        "endpoint": str(repo_dir),
        "adapter_options": {"bootstrap_mode": "full"},
        # A long interval keeps the beat schedule from double-dispatching while we
        # submit jobs by hand.
        "interval_seconds": 86400,
    }
    with SessionLocal() as session:
        source = session.scalar(select(Source).where(Source.code == code))
        if source is None:
            source = Source(
                code=code,
                name="CVE List V5 (soak fixture)",
                category="vulnerability_database",
                adapter="cve_git",
                enabled=True,
                config=config,
            )
            session.add(source)
        else:
            source.enabled = True
            source.adapter = "cve_git"
            source.config = config
        session.commit()
    return repo_dir


def _mutate_fixture(repo_dir: pathlib.Path, index: int) -> str:
    """Commit one new CVE file so the next round has a real increment to ingest."""
    from tests.fixtures.git_fixture import _cve_json

    folder = repo_dir / "cves" / "2025" / "1xxx"
    number = index
    # Skip ids that already exist so a restarted soak never re-commits identical
    # content (git would refuse with "nothing to commit").
    while (folder / f"CVE-2025-9{number:04d}.json").exists():
        number += 1
    cve_id = f"CVE-2025-9{number:04d}"
    target = folder / f"{cve_id}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(_cve_json(cve_id)), encoding="utf-8")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-q", "-m", f"soak round {index}")
    return cve_id


def _invariants() -> dict[str, int]:
    """Cross-table consistency snapshot; every value must be zero for a healthy run."""
    with SessionLocal() as session:
        duplicate_identifiers = session.scalar(
            select(func.count()).select_from(
                select(Identifier.identifier_value)
                .group_by(Identifier.identifier_value)
                .having(func.count() > 1)
                .subquery()
            )
        )
        vulnerabilities_without_identifier = session.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .outerjoin(Identifier, Identifier.vulnerability_id == Vulnerability.id)
            .where(Identifier.id.is_(None))
        )
        negative_failures = session.scalar(
            select(func.count())
            .select_from(SourceCheckpoint)
            .where(SourceCheckpoint.consecutive_failures < 0)
        )
    return {
        "duplicate_identifiers": int(duplicate_identifiers or 0),
        "vulnerabilities_without_identifier": int(vulnerabilities_without_identifier or 0),
        "negative_consecutive_failures": int(negative_failures or 0),
    }


def _run_round(code: str, poll_seconds: int) -> dict:
    started = time.monotonic()
    submitted = _post("/api/v1/jobs/collect", {"source_code": code})
    job_id = submitted["job_id"]

    final: dict | None = None
    deadline = time.monotonic() + poll_seconds
    while time.monotonic() < deadline:
        time.sleep(2)
        try:
            status = _get(f"/api/v1/jobs/{job_id}")
        except urllib.error.URLError:
            continue
        if status.get("status") in ("completed", "failed"):
            final = status
            break

    return {
        "job_id": job_id,
        "status": (final or {}).get("status", "timeout"),
        "records_fetched": (final or {}).get("records_fetched"),
        "records_new": (final or {}).get("records_new"),
        "records_failed": (final or {}).get("records_failed"),
        "error_type": (final or {}).get("error_type"),
        "seconds": round(time.monotonic() - started, 2),
        "invariants": _invariants(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingestion-core soak test")
    parser.add_argument("--minutes", type=float, default=60.0, help="total soak duration")
    parser.add_argument("--interval-seconds", type=float, default=30.0, help="pause between rounds")
    parser.add_argument("--poll-seconds", type=int, default=180, help="per-round job poll budget")
    parser.add_argument("--source-code", default="cve_fixture", help="source to soak")
    args = parser.parse_args()

    repo_dir = None
    if args.source_code == "cve_fixture":
        from app.config import require_isolated_test_database

        require_isolated_test_database()
        repo_dir = _ensure_fixture_source(args.source_code)

    deadline = time.monotonic() + args.minutes * 60
    rounds: list[dict] = []
    failures: list[str] = []
    print(f"soak start: source={args.source_code} duration={args.minutes}min", flush=True)

    index = 0
    while time.monotonic() < deadline:
        index += 1
        try:
            if repo_dir is not None:
                _mutate_fixture(repo_dir, index)
            record = _run_round(args.source_code, args.poll_seconds)
        except Exception as exc:  # noqa: BLE001 - one bad round must not kill the soak
            record = {"job_id": None, "status": f"error:{type(exc).__name__}", "seconds": 0.0}

        rounds.append(record)
        broken = {k: v for k, v in (record.get("invariants") or {}).items() if v}
        if record.get("status") != "completed" or broken:
            failures.append(json.dumps(record))
        print(
            f"[round {index:03d}] status={record.get('status')} "
            f"new={record.get('records_new')} secs={record.get('seconds')} "
            f"invariants={record.get('invariants')}",
            flush=True,
        )

        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(args.interval_seconds, remaining))

    report = {
        "source_code": args.source_code,
        "requested_minutes": args.minutes,
        "rounds": len(rounds),
        "failed_rounds": len(failures),
        "failures": failures,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"soak done: rounds={len(rounds)} failed={len(failures)} report={REPORT_PATH}", flush=True
    )
    if failures:
        print("FAILED rounds:\n" + "\n".join(failures), flush=True)
        return 1
    print("SOAK PASS", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

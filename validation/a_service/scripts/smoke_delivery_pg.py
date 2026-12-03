"""One-shot A MVP smoke: real API/broker/worker/PG and B/C consumer contracts.

Run inside the isolated docker-compose.e2e.yml worker (through pytest).
Synthetic fixtures are explicitly labelled and disabled after the run. Their
records remain as auditable test evidence. No real upstream or B/C RAG is claimed.
Waits for Redis task completion once with a 45-second bound; never polls jobs.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.request import Request, urlopen

from sqlalchemy import select

from app.config import get_settings, require_isolated_test_database
from app.db import SessionLocal
from app.models import Source
from app.tasks.celery_app import celery_app


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, timeout=20)


def _request(path: str, payload: dict | None = None, *, include_test_data: bool = False):
    if include_test_data:
        path += ("&" if "?" in path else "?") + "include_test_data=true"
    key = get_settings().service_api_key
    headers = {"Content-Type": "application/json"}
    if key:
        headers["X-API-Key"] = key.get_secret_value()
    request = Request(
        f"http://api:8000{path}",
        headers=headers,
        data=json.dumps(payload).encode() if payload is not None else None,
    )
    with urlopen(request, timeout=15) as response:
        return json.loads(response.read())


def _fixture_request(path: str, payload: dict | None = None):
    return _request(path, payload, include_test_data=True)


def _collect(code: str) -> dict:
    submitted = _request("/api/v1/jobs/collect", {"source_code": code})
    # Redis result backend uses completion notifications, not HTTP job polling.
    result = celery_app.AsyncResult(submitted["job_id"]).get(timeout=45)
    status = _request(f"/api/v1/jobs/{submitted['job_id']}")
    assert result["status"] == status["status"] == "completed", status
    assert status["records_failed"] == status["records_quarantined"] == 0, status
    return status


def main() -> int:
    require_isolated_test_database()
    suffix = uuid.uuid4().hex[:10]
    code = f"mvp_fixture_{suffix}"
    cve = f"CVE-2099-{int(suffix, 16):012d}"
    print("Synthetic fixture only; real infrastructure and A HTTP contracts.")
    try:
        with tempfile.TemporaryDirectory(prefix="a-mvp-fixture-") as directory:
            repo = Path(directory)
            _git(repo, "init")
            _git(repo, "config", "user.email", "fixture@example.invalid")
            _git(repo, "config", "user.name", "A MVP fixture")
            record_file = repo / "cves" / "2099" / "fixture" / f"{cve}.json"
            record_file.parent.mkdir(parents=True)
            record = {
                "dataType": "CVE_RECORD",
                "dataVersion": "5.1",
                "cveMetadata": {
                    "cveId": cve,
                    "state": "PUBLISHED",
                    "dateUpdated": "2099-01-01T00:00:00Z",
                },
                "containers": {
                    "cna": {
                        "title": "Synthetic MVP fixture v1",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": "Synthetic vLLM fixture. Not an actual vulnerability.",
                            }
                        ],
                        "affected": [
                            {
                                "vendor": "fixture",
                                "product": "vLLM",
                                "versions": [{"version": "0.0.0", "status": "affected"}],
                            }
                        ],
                        "problemTypes": [{"descriptions": [{"type": "CWE", "value": "CWE-79"}]}],
                        "metrics": [
                            {
                                "cvssV3_1": {
                                    "version": "3.1",
                                    "baseScore": 8.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                }
                            }
                        ],
                        "references": [{"url": "https://github.com/vllm-project/vllm"}],
                    }
                },
            }
            record_file.write_text(json.dumps(record), encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "synthetic fixture v1")
            with SessionLocal.begin() as session:
                session.add(
                    Source(
                        code=code,
                        name="Synthetic A MVP fixture",
                        category="test_fixture",
                        adapter="cve_git",
                        enabled=True,
                        config={
                            "endpoint": str(repo),
                            "adapter_options": {"bootstrap_mode": "full"},
                            "interval_seconds": 86400,
                        },
                    )
                )
            first = _collect(code)
            assert not _request(f"/api/v1/vulnerabilities?identifier={cve}")["items"]
            page = _fixture_request(f"/api/v1/vulnerabilities?identifier={cve}")
            entity = page["items"][0]["id"]
            detail = _fixture_request(f"/api/v1/vulnerabilities/{entity}")
            assert detail["ai"]["relevant"] is True
            assert detail["metrics"][0]["score"] == 8.8
            assert detail["affected"] and detail["claims"]
            evidence = _fixture_request(f"/api/v1/vulnerabilities/{entity}/evidence")["items"][0]
            key = get_settings().service_api_key
            headers = {"X-API-Key": key.get_secret_value()} if key else {}
            with urlopen(
                Request(
                    f"http://api:8000/api/v1/evidence/{evidence['id']}/raw?include_test_data=true",
                    headers=headers,
                ),
                timeout=15,
            ) as response:
                assert hashlib.sha256(response.read()).hexdigest() == evidence["content_hash"]
            path = f"/api/v1/consumers/b/events?entity_id={entity}"
            assert not _request(path)["items"]
            events = _fixture_request(path)["items"]
            assert events and events == _fixture_request(path)["items"]
            ids = [event["event_id"] for event in events]
            _fixture_request("/api/v1/consumers/b/acks", {"event_ids": ids})
            _fixture_request("/api/v1/consumers/b/acks", {"event_ids": ids})
            assert _fixture_request(path)["items"] == []
            assert (
                _fixture_request(f"/api/v1/consumers/c/events?entity_id={entity}")["items"]
                == events
            )
            record["cveMetadata"]["dateUpdated"] = "2099-01-02T00:00:00Z"
            record["containers"]["cna"]["title"] = "Synthetic MVP fixture v2"
            record_file.write_text(json.dumps(record), encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "synthetic fixture v2")
            updated = _collect(code)
            detail2 = _fixture_request(f"/api/v1/vulnerabilities/{entity}")
            assert detail2["title"] == "Synthetic MVP fixture v2"
            assert detail2["entity_version"] > detail["entity_version"]
            assert _fixture_request(path)["items"]
            noop = _collect(code)
            assert noop["records_new"] == 0
            print(
                json.dumps(
                    {
                        "status": "PASS",
                        "fixture_source": code,
                        "entity_id": entity,
                        "jobs": [first["job_id"], updated["job_id"], noop["job_id"]],
                        "entity_versions": [detail["entity_version"], detail2["entity_version"]],
                        "checks": [
                            "HTTP→Redis→worker→PostgreSQL",
                            "CNA enrichment",
                            "raw checksum",
                            "independent B/C ACK",
                            "default fixture isolation",
                            "update",
                            "noop",
                        ],
                    },
                    ensure_ascii=False,
                )
            )
    finally:
        with SessionLocal.begin() as session:
            source = session.scalar(select(Source).where(Source.code == code))
            if source:
                source.enabled = False
        print(f"fixture source disabled: {code}; test evidence retained")
    return 0


if __name__ == "__main__":
    sys.exit(main())

import hashlib
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from pipeline.collect import checked_source_fact
from pipeline.kev_cycle import prepare_kev_cycle
from pipeline.missing_cna import capture_missing_cna
from pipeline.persistence.models import Source, SourceRecord
from pipeline.sources.http import Capture
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_kev_cycle import options_for
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import cna_payload


def waiting(session, tmp_path, setup):
    _, args = options_for(session, tmp_path, setup, missing=True)
    source = session.scalar(select(Source).where(Source.code == "cve_project"))
    source.config = {"endpoint": "https://github.com/CVEProject/cvelistV5.git"}
    session.commit()
    args["source"] = checked_source_fact(session, "cve_project")
    url = session.get_bind().engine.url
    target = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    path, sha = prepare_kev_cycle(**args, target_sha256=target)
    return dict(
        session=session,
        manifest_path=path,
        manifest_sha256=sha,
        target_sha256=target,
        cve_ids=("CVE-2026-12346",),
        raw_store=args["raw_store"],
        store=args["store"],
        live=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode,expected",
    [
        ("ok", "RAW_CAPTURED_PENDING_INTAKE"),
        ("missing", "NOT_FOUND_AT_CAPTURE"),
        ("invalid", "RESPONSE_REQUIRES_REVIEW"),
        ("unavailable", "FETCH_UNRESOLVED"),
        ("wrong_identity", "RESPONSE_REQUIRES_REVIEW"),
    ],
)
async def test_capture_accounts_for_every_result_without_database_writes(
    session, tmp_path, setup, mode, expected
):
    args = waiting(session, tmp_path, setup)
    payload = cna_payload()
    if mode != "wrong_identity":
        payload["cveMetadata"]["cveId"] = "CVE-2026-12346"
    content = b"{}" if mode == "invalid" else json.dumps(payload).encode()
    status = 404 if mode == "missing" else 503 if mode == "unavailable" else 200
    calls = []

    def transport(endpoint):
        calls.append(endpoint.url)
        return Capture(
            content, hashlib.sha256(content).hexdigest(), datetime.now(UTC), "application/json", status=status
        )

    before = list(session.scalars(select(SourceRecord.id)))
    path, sha = await capture_missing_cna(**args, transport=transport)
    report = json.loads(args["store"].read_review(path, sha))
    row = report["records"][0]
    assert row["state"] == expected
    assert report["database_written"] is False and report["waiting_completed"] is False
    assert calls == ["https://cveawg.mitre.org/api/cve/CVE-2026-12346"]
    assert list(session.scalars(select(SourceRecord.id))) == before
    receipt = json.loads(
        args["store"].read_review(row["capture_receipt_path"], row["capture_receipt_sha256"])
    )
    assert args["store"].read_raw(receipt["raw_relative"], receipt["raw_sha256"]) == content
    if mode == "ok":
        assert args["raw_store"].root in __import__("pathlib").Path(row["retained_input"]["raw_uri"]).parents
    assert not session.new and not session.dirty


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["target", "not_waiting", "consent"])
async def test_reject_before_network(session, tmp_path, setup, change):
    args = waiting(session, tmp_path, setup)
    if change == "target":
        args["target_sha256"] = "f" * 64
    if change == "not_waiting":
        args["cve_ids"] = ("CVE-2026-12345",)
    if change == "consent":
        args["live"] = False

    def forbidden(_):
        pytest.fail("must reject before network")

    with pytest.raises((ValueError, PermissionError)):
        await capture_missing_cna(**args, transport=forbidden)


@pytest.mark.asyncio
async def test_unknown_failure_keeps_attempt_and_does_not_retry(session, tmp_path, setup):
    args = waiting(session, tmp_path, setup)
    calls = []

    def broken(_):
        calls.append(1)
        raise RuntimeError("synthetic unknown")

    with pytest.raises(RuntimeError):
        await capture_missing_cna(**args, transport=broken)
    assert calls == [1]
    failed = list(args["store"].review_root.glob("missing-cna/*.failed.json"))
    assert len(failed) == 1
    assert json.loads(failed[0].read_bytes())["failed_cve_id"] == "CVE-2026-12346"

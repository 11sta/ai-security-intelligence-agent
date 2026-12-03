"""Synthetic capture-only blog dependencies; no network or business database."""

import hashlib
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select

from pipeline.missing_cna import capture_blog_missing_cna
from pipeline.persistence.models import Document, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.text_document import TextDocumentParser
from pipeline.sources.errors import ConfigCollectorError
from pipeline.sources.http import Capture
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from tests.fixtures.feed_capture import rss
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import STAMP, cna_payload


def options(session, tmp_path):
    code = "checkpoint_ai_research"
    blog = Source(
        code=code,
        name="Synthetic blog",
        category="blog",
        adapter="registered_document",
        config={"endpoint": SOURCES[code].endpoint.url},
    )
    primary = Source(
        code="cve_project",
        name="Synthetic CNA",
        category="cve",
        adapter="cve_git",
        config={"endpoint": "https://github.com/CVEProject/cvelistV5.git"},
    )
    session.add_all([blog, primary])
    session.flush()
    raw = RawEvidenceStore(tmp_path / "raw")
    content = rss(code)
    ref = raw.put(source_code=code, native_id="snapshot", content=content, content_type="application/rss+xml")
    record = SourceRecord(
        source_id=blog.id,
        native_id="snapshot",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        processed=True,
        status="processed",
        first_seen_at=STAMP,
    )
    session.add(record)
    session.flush()
    TextDocumentParser(code).parse_and_upsert(session, content, record)
    session.commit()
    doc = session.scalar(select(Document))
    url = session.get_bind().engine.url
    target = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    return dict(
        session=session,
        document_id=doc.id,
        source_raw_sha256=ref.sha256,
        target_sha256=target,
        cve_ids=("CVE-2026-12345",),
        raw_store=raw,
        store=EvidenceStore(tmp_path),
        live=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,invalid,expected",
    [
        (200, False, "RAW_CAPTURED_PENDING_INTAKE"),
        (404, False, "NOT_FOUND_AT_CAPTURE"),
        (503, False, "FETCH_UNRESOLVED"),
        (200, True, "RESPONSE_REQUIRES_REVIEW"),
    ],
)
async def test_capture_blog_without_kev_membership(session, tmp_path, status, invalid, expected):
    args = options(session, tmp_path)
    calls = []
    payload = b"{}" if invalid else json.dumps(cna_payload()).encode()

    def transport(endpoint):
        calls.append(endpoint.url)
        return Capture(
            payload, hashlib.sha256(payload).hexdigest(), datetime.now(UTC), "application/json", status=status
        )

    before = list(session.scalars(select(SourceRecord.id)))
    path, sha = await capture_blog_missing_cna(**args, transport=transport)
    report = json.loads(args["store"].read_review(path, sha))
    assert report["schema_version"] == "a-blog-missing-cna-capture-v1"
    assert report["records"][0]["state"] == expected
    assert report["blog_quality_approved"] is False and report["database_written"] is False
    assert calls == ["https://cveawg.mitre.org/api/cve/CVE-2026-12345"]
    assert list(session.scalars(select(SourceRecord.id))) == before
    assert not session.new and not session.dirty and not session.deleted


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "target",
        "raw_sha",
        "missing_doc",
        "unmentioned",
        "duplicate",
        "too_many",
        "consent",
        "fixture",
        "body",
        "endpoint",
        "unprocessed",
        "raw_bytes",
    ],
)
async def test_rejects_before_network(session, tmp_path, change):
    args = options(session, tmp_path)
    doc = session.get(Document, args["document_id"])
    source = session.get(Source, doc.source_id)
    record = session.get(SourceRecord, doc.source_record_id)
    if change == "target":
        args["target_sha256"] = "0" * 64
    elif change == "raw_sha":
        args["source_raw_sha256"] = "0" * 64
    elif change == "missing_doc":
        args["document_id"] = uuid4()
    elif change == "unmentioned":
        args["cve_ids"] = ("CVE-2026-99999",)
    elif change == "duplicate":
        args["cve_ids"] = args["cve_ids"] * 2
    elif change == "too_many":
        args["cve_ids"] = tuple(f"CVE-2026-{n:05d}" for n in range(11))
    elif change == "consent":
        args["live"] = False
    elif change == "fixture":
        source.config = {**source.config, "test_data": True}
    elif change == "body":
        doc.body_text = "tampered body"
    elif change == "endpoint":
        source.config = {"endpoint": "https://example.com"}
    elif change == "unprocessed":
        record.processed = False
    elif change == "raw_bytes":
        __import__("pathlib").Path(record.raw_object_uri).write_bytes(b"changed")
    session.commit()

    def forbidden(_):
        pytest.fail("network must not be called")

    expected = ConfigCollectorError if change in {"duplicate", "too_many"} else (ValueError, PermissionError)
    with pytest.raises(expected):
        await capture_blog_missing_cna(**args, transport=forbidden)


@pytest.mark.asyncio
async def test_unknown_failure_keeps_single_attempt(session, tmp_path):
    args = options(session, tmp_path)
    calls = []

    def broken(_):
        calls.append(1)
        raise RuntimeError("synthetic failure")

    with pytest.raises(RuntimeError, match="synthetic failure"):
        await capture_blog_missing_cna(**args, transport=broken)
    assert calls == [1]
    assert len(list(args["store"].review_root.glob("missing-cna/*.failed.json"))) == 1

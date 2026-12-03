"""Synthetic repository advisory processing; no upstream requests."""

import hashlib
import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from pipeline.persistence.advisory import AdvisorySourceParser
from pipeline.persistence.execution import execute_source
from pipeline.persistence.models import (
    Document,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.http import Capture
from pipeline.sources.legacy.advisory import AdvisoryCollector, AdvisoryFetcher
from pipeline.sources.legacy.factory import SourcePipeline, UnsupportedAdapterError, build_pipeline
from pipeline.sources.registry import SOURCES


def advisory_body(version=1):
    return json.dumps(
        [
            {
                "ghsa_id": "GHSA-2345-6789-cfgh",
                "state": "published",
                "html_url": "https://github.com/ollama/ollama/security/advisories/GHSA-2345-6789-cfgh",
                "summary": "Synthetic advisory",
                "description": f"Synthetic markdown v{version}",
                "published_at": "2026-01-01T00:00:00Z",
                "updated_at": f"2026-01-0{version}T00:00:00Z",
                "cve_id": "CVE-2026-12345",
                "vulnerabilities": [],
            }
        ]
    ).encode()


def source_row():
    return Source(
        code="ollama_vendor",
        name="Synthetic vendor",
        category="test_fixture",
        adapter="repository_advisory",
        enabled=True,
        config={
            "endpoint": SOURCES["ollama_vendor"].endpoint.url,
            "test_data": True,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )


def components(content, **kwargs):
    response = Capture(
        content,
        hashlib.sha256(content).hexdigest(),
        datetime.now(UTC),
        "application/json",
        **kwargs,
    )
    collector = AdvisoryCollector("ollama_vendor", transport=lambda _: response)
    return SourcePipeline(
        collector, AdvisoryFetcher(collector), AdvisorySourceParser("ollama_vendor")
    )


async def run(session, raw_root, selected):
    return await execute_source(
        session,
        "ollama_vendor",
        raw_store=RawEvidenceStore(raw_root),
        repo_root=str(raw_root),
        live=True,
        write_local=True,
        include_test_data=True,
        components=selected,
    )


async def test_advisory_create_repeat_update_old_and_empty(session, tmp_path):
    session.add(source_row())
    session.commit()
    assert (
        build_pipeline(session.scalar(select(Source)), repo_root=str(tmp_path)).parser is not None
    )
    result = await run(session, tmp_path, components(advisory_body()))
    assert result.status == "completed"
    doc = session.scalar(select(Document))
    assert doc.body_kind == "full_text" and doc.version == 1
    assert doc.document_metadata["cve_ids"] == ["CVE-2026-12345"]
    assert doc.document_metadata["relevance"]["decision"] == "review"
    repeated = await run(session, tmp_path, components(advisory_body()))
    assert repeated.successful_noop
    assert (await run(session, tmp_path, components(advisory_body(2)))).status == "completed"
    assert session.scalar(select(func.count()).select_from(Document)) == 2
    assert (await run(session, tmp_path, components(advisory_body()))).status == "completed"
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2
    empty = await run(session, tmp_path, components(b"[]"))
    assert empty.status == "completed"
    checkpoint = session.scalar(select(SourceCheckpoint))
    assert checkpoint.committed_cursor == "sha256:" + hashlib.sha256(b"[]").hexdigest()
    assert session.scalar(select(func.count()).select_from(Document)) == 2


@pytest.mark.parametrize(
    "change",
    [
        {"status": 403},
        {"link": '<x>; rel="next"'},
        {"complete": False},
        {"error_type": "TimeoutError"},
    ],
)
async def test_incomplete_response_never_noops_or_commits(session, tmp_path, change):
    session.add(source_row())
    session.commit()
    await run(session, tmp_path, components(advisory_body()))
    checkpoint = session.scalar(select(SourceCheckpoint))
    before = (checkpoint.committed_cursor, checkpoint.last_success_at)
    result = await run(session, tmp_path, components(advisory_body(), **change))
    assert result.status == "failed" and not result.successful_noop
    session.refresh(checkpoint)
    assert (checkpoint.committed_cursor, checkpoint.last_success_at) == before
    assert session.scalar(select(func.count()).select_from(Document)) == 1


async def test_bad_snapshot_raw_retained_not_quarantined(session, tmp_path):
    session.add(source_row())
    session.commit()
    result = await run(session, tmp_path, components(b'{"message":"drift"}'))
    assert result.status == "failed" and result.records_quarantined == 0
    record = session.scalar(select(SourceRecord))
    assert not record.processed and record.status == "stored"
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None
    assert session.scalar(select(func.count()).select_from(Document)) == 0


async def test_unknown_upsert_error_rolls_back_documents_and_events(session, tmp_path, monkeypatch):
    from pipeline.persistence import advisory

    session.add(source_row())
    session.commit()
    original = advisory.upsert_document

    def broken(*args):
        original(*args)
        raise RuntimeError("synthetic unknown failure")

    monkeypatch.setattr(advisory, "upsert_document", broken)
    result = await run(session, tmp_path, components(advisory_body()))
    assert result.status == "failed" and result.records_quarantined == 0
    assert session.scalar(select(func.count()).select_from(Document)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0
    assert not session.scalar(select(SourceRecord)).processed


def test_factory_rejects_changed_endpoint(tmp_path):
    source = source_row()
    source.config = {**source.config, "endpoint": "https://evil.invalid/"}
    with pytest.raises(UnsupportedAdapterError):
        build_pipeline(source, repo_root=str(tmp_path))


def paged_components(*, second_status=200, second_link="", duplicate=False):
    first = advisory_body(2)
    rows = json.loads(advisory_body())
    if not duplicate:
        rows[0]["ghsa_id"] = "GHSA-cfgh-jmpq-rvwx"
        rows[0]["html_url"] = (
            "https://github.com/ollama/ollama/security/advisories/GHSA-cfgh-jmpq-rvwx"
        )
    second = json.dumps(rows).encode()
    endpoint = SOURCES["ollama_vendor"].endpoint.url
    next_url = endpoint + "&after=cursor2"
    calls = []

    def transport(request):
        calls.append(request.url)
        assert request.url in {endpoint, next_url}
        body = first if request.url == endpoint else second
        return Capture(
            body,
            hashlib.sha256(body).hexdigest(),
            datetime.now(UTC),
            "application/json",
            status=200 if request.url == endpoint else second_status,
            link=f'<{next_url}>; rel="next"' if request.url == endpoint else second_link,
        )

    collector = AdvisoryCollector("ollama_vendor", transport=transport)
    return SourcePipeline(
        collector, AdvisoryFetcher(collector), AdvisorySourceParser("ollama_vendor")
    ), calls


async def test_complete_pages_process_all_and_repeat_without_duplicate_events(session, tmp_path):
    session.add(source_row())
    session.commit()
    selected, calls = paged_components()
    result = await run(session, tmp_path, selected)
    assert result.status == "completed" and len(calls) == 2
    assert session.scalar(select(func.count()).select_from(Document)) == 2
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2
    assert all(record.processed for record in session.scalars(select(SourceRecord)))
    before = session.scalar(select(SourceCheckpoint)).committed_cursor
    repeated, repeated_calls = paged_components()
    assert (await run(session, tmp_path, repeated)).successful_noop
    assert len(repeated_calls) == 2
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == before
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 2


@pytest.mark.parametrize(
    "change",
    [
        {"second_status": 403},
        {"duplicate": True},
        {"second_link": '<https://evil.invalid/>; rel="next"'},
    ],
)
async def test_failed_later_page_never_commits_partial_snapshot(session, tmp_path, change):
    session.add(source_row())
    session.commit()
    selected, calls = paged_components(**change)
    result = await run(session, tmp_path, selected)
    assert result.status == "failed" and len(calls) == 2
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None
    assert session.scalar(select(func.count()).select_from(Document)) == 0
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0


@pytest.mark.parametrize(
    "suffix",
    [
        "&after=a&after=b",
        "&before=x",
        "&after=",
        "&after=x&state=closed",
    ],
)
def test_pagination_rejects_changed_filters_duplicate_queries_and_wrong_cursor(suffix):
    from pipeline.sources.errors import TransientCollectorError
    from pipeline.sources.legacy.advisory import next_endpoint

    url = SOURCES["ollama_vendor"].endpoint.url + suffix
    with pytest.raises(TransientCollectorError):
        next_endpoint(f'<{url}>; rel="next"', "ollama_vendor")


def test_vllm_canonical_route_is_pinned_to_observed_repository():
    from pipeline.sources.legacy.advisory import next_endpoint

    url = (
        SOURCES["vllm_vendor"].endpoint.url.replace(
            "/repos/vllm-project/vllm/", "/repositories/599547518/"
        )
        + "&after=cursor"
    )
    assert next_endpoint(f'<{url}>; rel="next"', "vllm_vendor").url == url

"""One-source execution integration; synthetic data, no upstream connections."""

import pytest
from sqlalchemy import func, select

from pipeline.persistence.execution import execute_source
from pipeline.persistence.kev_parser_adapter import KevSourceParser
from pipeline.persistence.models import (
    IngestRun,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.errors import DataCollectorError
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.sources.legacy.kev_catalog import HttpResult, KevCatalogCollector, KevCatalogFetcher
from tests.integration.test_kev_catalog import _catalog, _entry


@pytest.fixture
def admitted(session):
    source = Source(
        code="cisa_kev",
        name="Synthetic KEV",
        category="test_fixture",
        adapter="cisa_kev_json",
        enabled=True,
        config={
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "test_data": True,
        },
    )
    session.add(source)
    session.commit()
    return source


def components(body, parser=None):
    collector = KevCatalogCollector(
        "https://example.invalid/kev.json",
        transport=lambda *_: HttpResult(200, body, None, None),
    )
    return SourcePipeline(collector, KevCatalogFetcher(collector), parser or KevSourceParser())


async def run(session, tmp_path, selected, **kwargs):
    return await execute_source(
        session,
        "cisa_kev",
        raw_store=RawEvidenceStore(tmp_path),
        repo_root=str(tmp_path),
        live=True,
        write_local=True,
        include_test_data=True,
        components=selected,
        **kwargs,
    )


async def test_entry_connects_real_parser_raw_events_and_cursor(session, admitted, tmp_path):
    body = _catalog([_entry("CVE-2024-1708")])
    queued = IngestRun(source_id=admitted.id, status="queued")
    session.add(queued)
    session.commit()
    result = await run(session, tmp_path, components(body), job_id=queued.id)
    assert result.status == "completed" and result.run_id == str(queued.id)
    record = session.scalar(select(SourceRecord))
    assert record.processed and record.parser_version == "kev-v2"
    from pathlib import Path

    assert Path(record.raw_object_uri).read_bytes() == body
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) > 0
    cursor = session.scalar(select(SourceCheckpoint))
    assert cursor.observed_cursor == cursor.committed_cursor == result.committed_cursor
    before = session.scalar(select(func.count()).select_from(OutboxEvent))
    noop = await run(session, tmp_path, components(body))
    assert noop.successful_noop and noop.status == "completed"
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == before
    with pytest.raises(ValueError, match="queued"):
        await run(session, tmp_path, components(body), job_id=queued.id)


@pytest.mark.parametrize(
    "error,quarantined",
    [(DataCollectorError("bad shape"), True), (RuntimeError("temporary"), False)],
)
async def test_entry_preserves_error_classification(
    session, admitted, tmp_path, error, quarantined
):
    class Parser:
        def parse_and_upsert(self, session, content, record):
            raise error

    result = await run(session, tmp_path, components(_catalog([]), Parser()))
    assert result.status == ("completed" if quarantined else "failed")
    record = session.scalar(select(SourceRecord))
    assert record.processed == quarantined
    assert record.status == ("quarantined" if quarantined else "stored")
    cursor = session.scalar(select(SourceCheckpoint))
    assert bool(cursor.committed_cursor) == quarantined
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == 0


@pytest.mark.parametrize(
    "field,value",
    [
        ("enabled", False),
        ("implementation_status", "planned"),
        ("verification_status", "unvalidated"),
    ],
)
async def test_entry_rejects_unadmitted_source(session, admitted, tmp_path, field, value):
    if field == "enabled":
        admitted.enabled = value
    else:
        admitted.config = {**admitted.config, field: value}
    session.commit()
    with pytest.raises(PermissionError):
        await run(session, tmp_path, components(_catalog([])))
    assert session.scalar(select(func.count()).select_from(IngestRun)) == 0


async def test_consent_and_fixture_fail_closed(session, admitted, tmp_path):
    for consent in ({}, {"live": True}, {"live": True, "write_local": True}):
        with pytest.raises(PermissionError):
            await execute_source(
                session,
                "cisa_kev",
                raw_store=RawEvidenceStore(tmp_path),
                repo_root=str(tmp_path),
                components=components(_catalog([])),
                **consent,
            )
    assert session.scalar(select(func.count()).select_from(IngestRun)) == 0


async def test_raw_failure_never_marks_processed_or_advances(session, admitted, tmp_path):
    class BrokenStore(RawEvidenceStore):
        def put(self, **kwargs):
            raise OSError("synthetic disk failure")

    result = await execute_source(
        session,
        "cisa_kev",
        raw_store=BrokenStore(tmp_path),
        repo_root=str(tmp_path),
        live=True,
        write_local=True,
        include_test_data=True,
        components=components(_catalog([])),
    )
    assert result.status == "failed" and result.records_failed == 1
    assert result.records_quarantined == 0
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 0
    assert session.scalar(select(SourceCheckpoint)).committed_cursor is None


async def test_unknown_adapter_is_not_silently_accepted(session, admitted, tmp_path):
    admitted.adapter = "not_registered"
    session.commit()
    with pytest.raises(DataCollectorError):
        await execute_source(
            session,
            "cisa_kev",
            raw_store=RawEvidenceStore(tmp_path),
            repo_root=str(tmp_path),
            live=True,
            write_local=True,
            include_test_data=True,
        )
    assert session.scalar(select(func.count()).select_from(IngestRun)) == 0


@pytest.mark.parametrize("code", ["../escape", "a/b", "a\\b", "--option", "a:b", "a" * 101])
async def test_source_path_components_rejected_before_work(session, tmp_path, code):
    with pytest.raises(ValueError, match="component"):
        await execute_source(
            session,
            code,
            raw_store=RawEvidenceStore(tmp_path),
            repo_root=str(tmp_path),
            live=True,
            write_local=True,
        )
    assert session.scalar(select(func.count()).select_from(IngestRun)) == 0


async def test_repository_escape_is_rejected(session, admitted, tmp_path, monkeypatch):
    from pathlib import Path

    admitted.adapter = "cve_git"
    session.commit()
    original = Path.resolve

    def escaped(path, *args, **kwargs):
        if path.name == "cisa_kev":
            return tmp_path.parent / "outside"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", escaped)
    with pytest.raises(ValueError, match="owned root"):
        await run(session, tmp_path, components(_catalog([])))
    assert session.scalar(select(func.count()).select_from(IngestRun)) == 0

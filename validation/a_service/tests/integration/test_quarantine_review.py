import json
from uuid import uuid4

import pytest
from sqlalchemy import select

from pipeline.persistence.models import Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.quarantine_review import inspect_quarantine, prepare_quarantine_plan
from pipeline.sources.errors import DataCollectorError
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.storage import EvidenceStore
from tests.integration.test_kev_catalog import _catalog
from tests.integration.test_pipeline_execution import components
from tests.integration.test_processing_cycles import cycle


@pytest.fixture
async def quarantined(session, tmp_path):
    source = Source(
        code="cisa_kev",
        name="Synthetic",
        category="test_fixture",
        adapter="cisa_kev_json",
        enabled=True,
        config={"implementation_status": "ready", "verification_status": "sample_validated"},
    )
    session.add(source)
    session.commit()
    selected = components(_catalog([]))

    class Parser:
        def parse_and_upsert(self, *args):
            raise DataCollectorError("secret-deterministic-error")

    receipt, _, _ = await cycle(
        session, tmp_path, SourcePipeline(selected.collector, selected.fetcher, Parser())
    )
    assert receipt["result"]["status"] == "completed"
    record = session.scalar(select(SourceRecord))
    return record


def review(session, tmp_path, record, **kwargs):
    return inspect_quarantine(
        session,
        source_code="cisa_kev",
        record_id=record.id,
        target_sha256="a" * 64,
        raw_store=RawEvidenceStore(tmp_path / "raw"),
        include_test_data=True,
        **kwargs,
    )


async def test_real_quarantine_review_keeps_unknown_version_and_cursor(
    session, tmp_path, quarantined
):
    cp = session.scalar(select(SourceCheckpoint))
    before = (cp.committed_cursor, cp.observed_cursor, cp.version)
    first = review(session, tmp_path, quarantined)
    assert first["state"] == "REVIEW_CANDIDATE" and first["raw_verified"]
    assert first["historical_parser_version"] is None
    assert not first["historical_parser_version_known"]
    assert first["record_sha256"] == review(session, tmp_path, quarantined)["record_sha256"]
    assert not first["replay_authorized"] and not first["database_written"]
    assert (cp.committed_cursor, cp.observed_cursor, cp.version) == before
    assert quarantined.status == "quarantined" and quarantined.processed
    assert "secret-deterministic-error" not in json.dumps(first)
    assert quarantined.raw_object_uri not in json.dumps(first)


@pytest.mark.parametrize("status", ["stored", "processed"])
async def test_non_quarantine_is_refused(session, tmp_path, quarantined, status):
    quarantined.status = status
    session.commit()
    assert review(session, tmp_path, quarantined)["state"] == "REFUSED"


@pytest.mark.parametrize("change", ["corrupt", "missing", "outside", "oversized"])
async def test_raw_damage_is_refused_and_retained(session, tmp_path, quarantined, change):
    from pathlib import Path

    original = Path(quarantined.raw_object_uri)
    if change == "corrupt":
        original.write_bytes(b"synthetic corruption")
    elif change == "missing":
        original.unlink()
    elif change == "outside":
        outside = tmp_path / "outside.bin"
        outside.write_bytes(original.read_bytes())
        quarantined.raw_object_uri = str(outside)
        session.commit()
    else:
        original.write_bytes(b"x" * 2_000_001)
    result = review(session, tmp_path, quarantined)
    assert result["state"] == "REFUSED" and not result["raw_verified"]
    assert quarantined.status == "quarantined"
    if change != "missing":
        assert original.exists()


async def test_fixture_and_dirty_session_and_wrong_record_refused(session, tmp_path, quarantined):
    with pytest.raises(ValueError, match="unavailable"):
        inspect_quarantine(
            session,
            source_code="cisa_kev",
            record_id=quarantined.id,
            target_sha256="a" * 64,
            raw_store=RawEvidenceStore(tmp_path / "raw"),
        )
    with pytest.raises(ValueError, match="belong"):
        inspect_quarantine(
            session,
            source_code="cisa_kev",
            record_id=uuid4(),
            target_sha256="a" * 64,
            raw_store=RawEvidenceStore(tmp_path / "raw"),
            include_test_data=True,
        )
    quarantined.status = "pending"
    with pytest.raises(ValueError, match="pending changes"):
        review(session, tmp_path, quarantined)


async def test_plan_is_immutable_and_never_a_permit(session, tmp_path, quarantined):
    store = EvidenceStore(tmp_path)
    snapshot = review(session, tmp_path, quarantined)
    paths = prepare_quarantine_plan(snapshot, request="review-one", store=store)
    plan = json.loads(store.read_review(paths["plan"], paths["plan_sha256"]))
    assert plan["state"] == "REVIEW_ONLY" and not plan["replay_authorized"]
    assert plan["record_id"] == str(quarantined.id)
    assert json.loads(store.read_review(paths["snapshot"], paths["snapshot_sha256"])) == snapshot
    with pytest.raises(FileExistsError):
        prepare_quarantine_plan(snapshot, request="review-one", store=store)
    with pytest.raises(ValueError, match="request"):
        prepare_quarantine_plan(snapshot, request="../escape", store=store)

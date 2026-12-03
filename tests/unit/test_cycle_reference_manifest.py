import hashlib
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pipeline.cycle import (
    _load_cycle_record_map,
    _read_record_references,
    _write_record_references,
    run_cycle,
)
from pipeline.persistence.base import Base
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunResult
from pipeline.storage import EvidenceStore


def _references(count: int) -> list[dict[str, object]]:
    return [
        {
            "id": str(uuid4()),
            "sha256": hashlib.sha256(f"retained-raw-{index}".encode()).hexdigest(),
            "status": "processed",
            "processed": True,
        }
        for index in range(count)
    ]


def test_small_cycle_reference_list_keeps_legacy_receipt_shape(tmp_path):
    store = EvidenceStore(tmp_path)
    rows = _references(500)
    fields = _write_record_references(
        store,
        source_code="nvd",
        target_sha256="a" * 64,
        batch="small-cycle",
        references=rows,
    )
    receipt = {
        "source_code": "nvd",
        "target_sha256": "a" * 64,
        "batch": "small-cycle",
        **fields,
    }

    assert fields == {"records": rows}
    assert _read_record_references(store, receipt) == rows


def test_large_cycle_reference_list_roundtrips_as_bounded_hashed_shards(tmp_path):
    store = EvidenceStore(tmp_path)
    rows = _references(1001)
    fields = _write_record_references(
        store,
        source_code="nvd",
        target_sha256="b" * 64,
        batch="large-cycle",
        references=rows,
    )
    receipt = {
        "source_code": "nvd",
        "target_sha256": "b" * 64,
        "batch": "large-cycle",
        **fields,
    }

    assert fields["records"] == []
    descriptor = fields["record_manifest"]
    manifest = json.loads(store.read_review(descriptor["path"], descriptor["sha256"]))
    assert [shard["count"] for shard in manifest["shards"]] == [500, 500, 1]
    assert _read_record_references(store, receipt) == rows


def test_large_cycle_reference_list_rejects_manifest_binding_tampering(tmp_path):
    store = EvidenceStore(tmp_path)
    fields = _write_record_references(
        store,
        source_code="nvd",
        target_sha256="c" * 64,
        batch="bound-cycle",
        references=_references(501),
    )
    receipt = {
        "source_code": "nvd",
        "target_sha256": "d" * 64,
        "batch": "bound-cycle",
        **fields,
    }

    with pytest.raises(ValueError, match="binding mismatch"):
        _read_record_references(store, receipt)


def test_large_cycle_reference_list_rejects_tampered_shard_and_duplicate_id(tmp_path):
    tampered_store = EvidenceStore(tmp_path / "tampered")
    fields = _write_record_references(
        tampered_store,
        source_code="nvd",
        target_sha256="e" * 64,
        batch="tampered-cycle",
        references=_references(501),
    )
    receipt = {
        "source_code": "nvd",
        "target_sha256": "e" * 64,
        "batch": "tampered-cycle",
        **fields,
    }
    manifest = json.loads(
        tampered_store.read_review(fields["record_manifest"]["path"], fields["record_manifest"]["sha256"])
    )
    shard_path = tampered_store.review_root / manifest["shards"][0]["path"]
    shard_path.write_bytes(shard_path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="review hash mismatch"):
        _read_record_references(tampered_store, receipt)

    duplicate_store = EvidenceStore(tmp_path / "duplicate")
    duplicate_rows = _references(501)
    duplicate_rows[500]["id"] = duplicate_rows[0]["id"]
    duplicate_fields = _write_record_references(
        duplicate_store,
        source_code="nvd",
        target_sha256="f" * 64,
        batch="duplicate-cycle",
        references=duplicate_rows,
    )
    duplicate_receipt = {
        "source_code": "nvd",
        "target_sha256": "f" * 64,
        "batch": "duplicate-cycle",
        **duplicate_fields,
    }
    with pytest.raises(ValueError, match="duplicate cycle record reference"):
        _read_record_references(duplicate_store, duplicate_receipt)


def test_large_cycle_reference_list_rejects_missing_shard(tmp_path):
    store = EvidenceStore(tmp_path)
    fields = _write_record_references(
        store,
        source_code="nvd",
        target_sha256="1" * 64,
        batch="missing-cycle",
        references=_references(501),
    )
    receipt = {
        "source_code": "nvd",
        "target_sha256": "1" * 64,
        "batch": "missing-cycle",
        **fields,
    }
    manifest = json.loads(
        store.read_review(fields["record_manifest"]["path"], fields["record_manifest"]["sha256"])
    )
    (store.review_root / manifest["shards"][0]["path"]).unlink()

    with pytest.raises(FileNotFoundError):
        _read_record_references(store, receipt)


def test_cycle_record_map_loads_more_than_one_query_batch(tmp_path):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            source = Source(
                code="manifest_test",
                name="Manifest test",
                category="cve",
                adapter="cve_git",
            )
            session.add(source)
            session.flush()
            records = _references(401)
            for index, reference in enumerate(records):
                session.add(
                    SourceRecord(
                        id=UUID(reference["id"]),
                        source_id=source.id,
                        native_id=f"CVE-2026-{index + 1:04d}",
                        content_type="application/json",
                        content_hash=reference["sha256"],
                        raw_object_uri=f"raw/{reference['sha256']}",
                        status="processed",
                        processed=True,
                    )
                )
            session.flush()

            loaded = _load_cycle_record_map(session, records)

            assert len(loaded) == len(records)
            assert all(
                loaded[UUID(reference["id"])].content_hash == reference["sha256"] for reference in records
            )
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_run_cycle_writes_and_reads_large_record_manifest(tmp_path, monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    store = EvidenceStore(tmp_path)
    references = _references(501)
    component_stub = SimpleNamespace(collector=SimpleNamespace(cursor_type="manifest-test"))
    tracker_stub = SimpleNamespace(
        references={
            (f"CVE-2026-{index + 1:04d}", reference["sha256"]) for index, reference in enumerate(references)
        },
        complete=True,
        replayable_fetch_failures=0,
    )
    result_stub = IngestionRunResult(
        source_code="manifest_test",
        run_id="synthetic-run-id",
        status="completed",
        records_fetched=501,
        records_new=501,
        error_type=None,
    )

    async def collected(*_args, **_kwargs):
        return result_stub, tracker_stub, ["completed"]

    monkeypatch.setattr("pipeline.cycle._collect_with_bounded_retry", collected)
    try:
        with Session(engine) as session:
            source = Source(
                code="manifest_test",
                name="Manifest test",
                category="cve",
                adapter="cve_git",
            )
            session.add(source)
            session.flush()
            for index, reference in enumerate(references):
                session.add(
                    SourceRecord(
                        id=UUID(reference["id"]),
                        source_id=source.id,
                        native_id=f"CVE-2026-{index + 1:04d}",
                        content_type="application/json",
                        content_hash=reference["sha256"],
                        raw_object_uri=f"raw/{reference['sha256']}",
                        status="processed",
                        processed=True,
                    )
                )
            session.commit()

            receipt, relative, receipt_sha = await run_cycle(
                session,
                source_code="manifest_test",
                batch="manifest-run",
                target_sha256="9" * 64,
                raw_store=RawEvidenceStore(tmp_path / "raw"),
                repo_root=str(tmp_path),
                store=store,
                live=True,
                write_local=True,
                components=component_stub,
            )

            reread_receipt = json.loads(store.read_review(relative, receipt_sha))
            reread = _read_record_references(store, reread_receipt)
            assert receipt["references_complete"] is True
            assert receipt["record_manifest"]["record_count"] == 501
            assert len(reread) == 501
            assert len(_load_cycle_record_map(session, reread)) == 501
    finally:
        engine.dispose()

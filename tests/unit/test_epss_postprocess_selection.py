"""Explicit offline EPSS selection through publisher postprocessing and CLI."""

import json
from pathlib import Path

import pytest
from sqlalchemy import select

from pipeline.collect import main
from pipeline.delivery import DeliveryJob
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.epss import upsert_epss_snapshot
from pipeline.persistence.models import FieldAssertion, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from pipeline.postprocess import prepare_cycle_quality
from tests.unit.test_cycle_postprocess import CNA_CODE, TARGET, cna_components, run_article
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import IDENTITY, STAMP, cna_payload

CODE = "synthetic_epss_postprocess"


def seed(db, raw, score=0.25):
    # Use the actual CNA parser/upsert so the pre-existing CVE has its required
    # Identifier/provenance, just as EPSS ingestion expects in a real A database.
    cna = db.scalar(select(Source).where(Source.code == CNA_CODE))
    if cna is None:
        cna = Source(code=CNA_CODE, name="Synthetic CNA", category="cve", adapter="cve_api_v5")
        db.add(cna)
        db.flush()
    content = json.dumps(cna_payload()).encode()
    cna_ref = raw.put(
        source_code=CNA_CODE, native_id=IDENTITY, content=content, content_type="application/json"
    )
    cna_record = SourceRecord(
        source_id=cna.id,
        native_id=IDENTITY,
        canonical_url="https://fixture.invalid/cna",
        raw_object_uri=cna_ref.uri,
        content_hash=cna_ref.sha256,
        content_type="application/json",
        parser_version="cve5-v1",
        source_modified_at=STAMP,
        first_seen_at=STAMP,
    )
    db.add(cna_record)
    db.flush()
    upsert_cve(db, parse_cve_bytes(content, source_record_id=cna_record.id), cna_record)
    cna_record.processed, cna_record.status = True, "processed"
    source = Source(
        code=CODE,
        name="Synthetic EPSS",
        category="vulnerability",
        adapter="epss_csv",
        config={"epss_cve_ids": [IDENTITY]},
    )
    db.add(source)
    db.flush()
    body = (
        "#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\n"
        + (f"{IDENTITY},{score},0.8\n" if score is not None else "CVE-2026-99999,0.5,0.8\n")
    ).encode()
    ref = raw.put(source_code=CODE, native_id="snapshot", content=body, content_type="text/csv")
    record = SourceRecord(
        source_id=source.id,
        native_id="snapshot",
        canonical_url="https://fixture.invalid/epss",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type="text/csv",
        first_seen_at=STAMP,
    )
    db.add(record)
    db.flush()
    upsert_epss_snapshot(db, body, record, include_ids=frozenset([IDENTITY]))
    record.processed, record.status = True, "processed"
    db.commit()
    return source, record


async def prepare(db, tmp_path, store, raw, relative, digest, **kwargs):
    return await prepare_cycle_quality(
        db,
        store=store,
        raw_store=raw,
        repo_root=str(tmp_path),
        relative=relative,
        receipt_sha256=digest,
        target_sha256=TARGET,
        request="epss-explicit",
        cna_source_code=CNA_CODE,
        live=True,
        write_local=True,
        cna_components=cna_components(store),
        epss_source_code=kwargs.pop("source", CODE),
        **kwargs,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("score", [0.25, 0.0, None])
async def test_selected_epss_reaches_checked_job_without_inventing_missing_score(session, tmp_path, score):
    store, raw, relative, digest = await run_article(session, tmp_path)
    seed(session, raw, score)
    result = await prepare(session, tmp_path, store, raw, relative, digest)
    assert result["state"] == "QUALITY_JOB_READY"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    binding = report["epss_selection"]
    selected = json.loads(store.read_review(binding["receipt"], binding["receipt_sha256"]))
    assert selected["scope"] == [IDENTITY] and selected["human_quality"] is None
    job = DeliveryJob.model_validate_json(store.read_review(report["job"], report["job_sha256"]))
    assert job.quality_gate is not None
    cve = job.batch.cves[0]
    if score is None:
        assert cve.epss is None and "epss_score" not in cve.c_projection
        assert selected["records"][0]["state"] == "NO_CURRENT_A_FACT"
    else:
        assert cve.epss.score == score and cve.c_projection["epss_score"] == score
        assert selected["records"][0]["state"] == "SUPPORTED"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["unknown", "adapter", "fixture", "raw", "fact"])
async def test_bad_epss_is_rejected_before_cna_collection(session, tmp_path, monkeypatch, change):
    store, raw, relative, digest = await run_article(session, tmp_path)
    source, record = seed(session, raw)
    if change == "adapter":
        source.adapter = "other"
    elif change == "fixture":
        source.config = {"test_data": True}
    elif change == "raw":
        Path(record.raw_object_uri).write_bytes(b"corrupt")
    elif change == "fact":
        row = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == "epss"))
        value = json.loads(json.dumps(row.value_json))
        value["fact"]["score"] = 0.9
        row.value_json = value
    session.commit()
    monkeypatch.setattr(
        "pipeline.postprocess.run_cycle", lambda *_a, **_k: pytest.fail("unexpected collection")
    )
    with pytest.raises((ValueError, PermissionError)):
        await prepare(
            session, tmp_path, store, raw, relative, digest, source="missing" if change == "unknown" else CODE
        )
    assert not list(store.review_root.glob("deliveries/*.job.json"))


@pytest.mark.asyncio
async def test_epss_drift_during_cna_collection_refuses_job(session, tmp_path, monkeypatch):
    from pipeline.postprocess import run_cycle as original

    store, raw, relative, digest = await run_article(session, tmp_path)
    seed(session, raw)

    async def changed(*args, **kwargs):
        result = await original(*args, **kwargs)
        row = session.scalar(select(FieldAssertion).where(FieldAssertion.field_name == "epss"))
        value = json.loads(json.dumps(row.value_json))
        value["fact"]["score"] = 0.9
        row.value_json = value
        session.commit()
        return result

    monkeypatch.setattr("pipeline.postprocess.run_cycle", changed)
    with pytest.raises(PermissionError):
        await prepare(session, tmp_path, store, raw, relative, digest)
    assert not list(store.review_root.glob("deliveries/*.job.json"))


@pytest.mark.asyncio
async def test_epss_without_cve_scope_remains_awaiting_evidence(session, tmp_path):
    store, raw, relative, digest = await run_article(session, tmp_path, include_cve=False)
    seed(session, raw)
    result = await prepare(session, tmp_path, store, raw, relative, digest)
    assert result["state"] == "AWAITING_EVIDENCE"
    report = json.loads(store.read_review(result["receipt"], result["receipt_sha256"]))
    assert report["reason"] == "EPSS_REQUIRES_STRUCTURED_CVE_SCOPE"


@pytest.mark.parametrize("valid", [True, False])
def test_collect_cli_preflights_and_forwards_epss_before_collection(
    session, tmp_path, monkeypatch, capsys, valid
):
    raw = RawEvidenceStore(tmp_path / "data/raw")
    seed(session, raw)
    session.rollback()
    calls = []

    async def collected(*args, **kwargs):
        assert valid
        calls.append("collect")
        return ({"result": {"status": "completed", "run_id": "synthetic"}}, "cycles/fake.json", "a" * 64)

    async def prepared(*args, **kwargs):
        assert kwargs["epss_source_code"] == CODE
        calls.append("quality")
        return {"state": "NO_NEW_DATA"}

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "A_PIPELINE_DATABASE_URL", "postgresql+psycopg://synthetic:synthetic@127.0.0.1:1/synthetic"
    )
    engine = session.get_bind()
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *_a, **_k: engine)
    monkeypatch.setattr("pipeline.collect.validate_target", lambda *_a, **_k: None)
    monkeypatch.setattr("pipeline.collect.validate_session", lambda *_a, **_k: None)
    monkeypatch.setattr("pipeline.collect.run_cycle", collected)
    monkeypatch.setattr("pipeline.postprocess.prepare_cycle_quality", prepared)
    code = main(
        [
            "--source",
            "checkpoint_ai_research",
            "--database",
            "synthetic",
            "--role",
            "synthetic",
            "--raw-root",
            "data/raw",
            "--repo-root",
            "data/repos",
            "--live",
            "--write-local",
            "--batch",
            "synthetic-epss-cli",
            "--quality-cna-source",
            CNA_CODE,
            "--quality-epss-source",
            CODE if valid else "unknown",
        ]
    )
    assert code == (0 if valid else 1)
    assert calls == (["collect", "quality"] if valid else [])
    assert json.loads(capsys.readouterr().out)


def test_epss_cli_requires_explicit_quality_mode(monkeypatch):
    monkeypatch.setattr("pipeline.collect.create_engine", lambda *_a, **_k: pytest.fail("DB opened"))
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "--source",
                "checkpoint_ai_research",
                "--database",
                "local",
                "--role",
                "role",
                "--raw-root",
                "data/raw",
                "--repo-root",
                "data/repos",
                "--live",
                "--write-local",
                "--batch",
                "synthetic",
                "--quality-epss-source",
                CODE,
            ]
        )
    assert exc.value.code == 2

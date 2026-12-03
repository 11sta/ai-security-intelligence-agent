"""Read-only legacy plan coverage; these tests do not claim PG write safety."""

import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from pipeline.field_reprocessing import plan_digest, prepare_field_reprocessing
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.parsers.nvd import parse_nvd_cve_bytes
from pipeline.persistence.models import (
    FieldAssertion,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.nvd_upsert import upsert_nvd_item
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from tests.unit.test_field_review_chain import IDENTITY, STAMP, content
from tests.unit.test_persistent_quality import session as session


def seed(db, path, format="cna", *, score=9.8, raw_override=None):
    store = RawEvidenceStore(path / "r")
    raw = content(format, score=score) if raw_override is None else raw_override
    source = Source(
        code="synthetic_legacy",
        name="Synthetic legacy only",
        adapter="cve_git" if format == "cna" else "nvd_api_v2",
        category="test_fixture",
        config={"test_data": True},
    )
    db.add(source)
    db.flush()
    ref = store.put(source_code=source.code, native_id=IDENTITY, content=raw, content_type="application/json")
    record = SourceRecord(
        source_id=source.id,
        native_id=IDENTITY,
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        source_modified_at=STAMP,
        first_seen_at=STAMP,
        parser_version="cve5-v1" if format == "cna" else "nvd-v1",
        processed=True,
        status="processed",
    )
    db.add(record)
    db.flush()
    if format == "cna":
        upsert_cve(db, parse_cve_bytes(raw, source_record_id=record.id), record)
    else:
        upsert_nvd_item(db, parse_nvd_cve_bytes(raw, record.id), record)
    db.add(
        SourceCheckpoint(
            source_id=source.id,
            cursor_type="synthetic",
            observed_cursor="known-observed",
            committed_cursor="known-committed",
        )
    )
    db.commit()
    return record, store


def prepare(db, record, store, **kwargs):
    return prepare_field_reprocessing(
        db, record_id=record.id, raw_store=store, include_test_data=True, **kwargs
    )


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_plan_keeps_raw_old_projection_and_machine_projection_without_write(session, tmp_path, format):
    record, store = seed(session, tmp_path, format)
    plan = prepare(session, record, store)
    assert plan["state"] == "READY_FOR_CONTROLLED_BACKFILL"
    assert plan["original_state_sha256"] == plan_digest(plan["original_state"])
    assert plan["desired_projection_sha256"] == plan_digest(plan["desired_projection"])
    assert plan["review"]["quality_state"] == "STRUCTURED_FIELDS_VALIDATED"
    assert plan["desired_projection"]["cwes"] == ["CWE-79"]
    if format == "cna":
        assert plan["desired_projection"]["version_declarations"]
    assert plan == json.loads(json.dumps(plan))
    assert prepare(session, record, store) == plan
    assert record.parser_version == ("cve5-v1" if format == "cna" else "nvd-v1")
    assert record.processed and record.status == "processed"
    assert session.scalar(select(SourceCheckpoint)).committed_cursor == "known-committed"
    assert not session.new and not session.dirty and not session.deleted
    assert plan["database_written"] is False and plan["checked_delivery_authorized"] is False
    assert plan["human_quality"] is None


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_invalid_original_cvss_is_retained_but_not_promoted(session, tmp_path, format):
    record, store = seed(session, tmp_path, format, score=1.1)
    plan = prepare(session, record, store)
    assert plan["state"] == "MACHINE_REVIEW_REQUIRED"
    assert plan["review"]["metrics"][0]["reason"] == "BASE_SCORE_VECTOR_MISMATCH"
    assert 1.1 in [m["score"] for m in plan["original_state"]["facts"]["risk_metrics"]]
    assert 1.1 not in [m["score"] for m in plan["desired_projection"]["metrics"]]
    assert plan["cvss_projection_changed"]


@pytest.mark.parametrize(
    ("time_offset", "expected"),
    [(1, "OLDER_SOURCE_VERSION"), (0, "SAME_VERSION_CONFLICT"), (None, "UNORDERABLE_SOURCE_VERSION")],
)
def test_siblings_prevent_false_head_readiness(session, tmp_path, time_offset, expected):
    record, store = seed(session, tmp_path)
    session.add(
        SourceRecord(
            source_id=record.source_id,
            native_id=record.native_id,
            content_hash="a" * 64,
            content_type=record.content_type,
            raw_object_uri="unused-other-version",
            source_modified_at=None if time_offset is None else STAMP + timedelta(days=time_offset),
            processed=False,
            status="pending",
        )
    )
    session.commit()
    plan = prepare(session, record, store)
    assert plan["state"] == plan["source_version_disposition"] == expected
    assert len(plan["original_state"]["source_versions"]) == 2


@pytest.mark.parametrize("change", ["fact", "cursor", "entity"])
def test_plan_digest_tracks_preexisting_state_changes(session, tmp_path, change):
    record, store = seed(session, tmp_path)
    before = prepare(session, record, store)
    if change == "fact":
        session.scalar(select(RiskMetric)).score = 2.0
    elif change == "cursor":
        session.scalar(select(SourceCheckpoint)).committed_cursor = "different"
    else:
        session.scalar(select(Vulnerability)).entity_version += 1
    session.commit()
    after = prepare(session, record, store)
    assert before["original_state_sha256"] != after["original_state_sha256"]
    assert plan_digest(before) != plan_digest(after)


def test_fixture_is_not_implicitly_permitted(session, tmp_path, monkeypatch):
    record, store = seed(session, tmp_path)
    monkeypatch.setattr("pipeline.field_reprocessing._target", lambda *args, **kwargs: "a" * 64)
    with pytest.raises(PermissionError, match="fixture"):
        prepare_field_reprocessing(session, record_id=record.id, raw_store=store)


def test_sqlite_without_explicit_test_opt_in_is_rejected(session, tmp_path):
    record, store = seed(session, tmp_path)
    with pytest.raises(ValueError, match="local PostgreSQL"):
        prepare_field_reprocessing(session, record_id=record.id, raw_store=store)


@pytest.mark.parametrize("change", ["raw", "root", "parser", "dirty", "association", "checkpoint"])
def test_invalid_plan_inputs_are_rejected(session, tmp_path, change):
    record, store = seed(session, tmp_path)
    if change == "raw":
        from pathlib import Path

        Path(record.raw_object_uri).write_bytes(b"{}")
    elif change == "root":
        store = RawEvidenceStore(tmp_path / "other")
    elif change == "parser":
        record.parser_version = "unregistered-v99"
        session.commit()
    elif change == "dirty":
        record.native_id = "CVE-2026-99999"
    elif change == "association":
        other = Vulnerability(canonical_cve="CVE-2026-99999", status="active")
        session.add(other)
        session.flush()
        session.scalar(select(RiskMetric)).vulnerability_id = other.id
        session.commit()
    else:
        session.delete(session.scalar(select(SourceCheckpoint)))
        session.commit()
    with pytest.raises(ValueError):
        prepare(session, record, store)


def test_existing_review_is_not_given_a_second_legacy_plan(session, tmp_path):
    record, store = seed(session, tmp_path)
    claim = session.scalar(select(FieldAssertion))
    claim.field_name = "structured_field_review"
    session.commit()
    with pytest.raises(ValueError, match="already has a review"):
        prepare(session, record, store)


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_absent_cvss_stays_empty_instead_of_becoming_zero(session, tmp_path, format):
    payload = json.loads(content(format))
    if format == "cna":
        payload["containers"]["cna"]["metrics"] = []
    else:
        payload["cve"]["metrics"] = {}
    record, store = seed(session, tmp_path, format, raw_override=json.dumps(payload).encode())
    plan = prepare(session, record, store)
    assert plan["review"]["metrics"] == []
    assert plan["desired_projection"]["metrics"] == []
    assert plan["checked_delivery_authorized"] is False


def test_withdrawal_cannot_become_active_backfill(session, tmp_path):
    payload = json.loads(content("cna"))
    payload["cveMetadata"]["state"] = "REJECTED"
    record, store = seed(session, tmp_path, raw_override=json.dumps(payload).encode())
    plan = prepare(session, record, store)
    assert plan["state"] == "WITHDRAWAL_SEPARATE" and plan["review"] is None
    assert plan["checked_delivery_authorized"] is False


def test_equal_ssvc_values_and_timezones_are_not_reported_as_missing(session, tmp_path):
    from tests.unit.test_cna_ssvc_reprocessing import raw_cna

    payload = json.loads(raw_cna())
    payload["cveMetadata"]["cveId"] = IDENTITY
    payload["containers"]["adp"][0]["metrics"][0]["other"]["content"]["id"] = IDENTITY
    record, store = seed(session, tmp_path, raw_override=json.dumps(payload).encode())
    plan = prepare(session, record, store)
    assert plan["projection_differences"]["ssvc"] is False
    metric = session.scalar(select(RiskMetric).where(RiskMetric.metric_type == "SSVC"))
    metric.vector = "different-preserved-value"
    session.commit()
    assert prepare(session, record, store)["projection_differences"]["ssvc"] is True


def test_inactive_entity_is_never_marked_ready(session, tmp_path):
    record, store = seed(session, tmp_path)
    session.scalar(select(Vulnerability)).status = "withdrawn"
    session.commit()
    assert prepare(session, record, store)["state"] == "ENTITY_NOT_ACTIVE"


def test_cli_invalid_target_never_connects_or_prints_credentials(tmp_path, monkeypatch, capsys):
    from pipeline.field_reprocessing_cli import main

    monkeypatch.setenv("A_PIPELINE_DATABASE_URL", "postgresql+psycopg://user:secret@outside.invalid:5432/db")
    monkeypatch.setattr(
        "pipeline.field_reprocessing_cli.create_engine", lambda *a, **k: pytest.fail("unexpected connection")
    )
    result = main(
        [
            "--prepare",
            "--record-id",
            "11111111-1111-1111-1111-111111111111",
            "--database",
            "db",
            "--role",
            "user",
            "--raw-root",
            str(tmp_path),
        ]
    )
    output = capsys.readouterr().out
    assert result == 1 and json.loads(output)["database_written"] is False
    assert "secret" not in output and "outside.invalid" not in output

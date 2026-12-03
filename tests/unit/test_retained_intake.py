"""Local retained-byte discovery; SQLite is not the PostgreSQL concurrency gate."""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select

from pipeline.kev_reprocessing import digest
from pipeline.persistence.models import (
    FieldAssertion,
    Identifier,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.retained_intake import (
    AUDIT,
    RetainedInput,
    RetainedPermit,
    apply_retained_intake,
    prepare_retained_intake,
    verify_retained_intake,
)
from tests.unit.test_field_review_chain import IDENTITY, content
from tests.unit.test_persistent_quality import session as session


def case(db, path, format="cna", *, score=9.8, withdrawn=False, delivery=False):
    source = Source(
        code=("cve_project" if format == "cna" else "nvd") if delivery else "retained_fixture",
        name="Synthetic retained input",
        adapter="cve_git" if format == "cna" else "nvd_api_v2",
        category="cve" if delivery else "test_fixture",
        enabled=True,
        config={
            "test_data": not delivery,
            "endpoint": "https://github.com/CVEProject/cvelistV5.git"
            if format == "cna"
            else "https://services.nvd.nist.gov/rest/json/cves/2.0",
            "implementation_status": "ready",
            "verification_status": "sample_validated",
        },
    )
    db.add(source)
    db.flush()
    db.add(
        SourceCheckpoint(
            source_id=source.id,
            cursor_type="git_commit",
            observed_cursor="observed",
            committed_cursor="committed",
        )
    )
    db.commit()
    raw = content(format, score=score)
    if withdrawn:
        value = json.loads(raw)
        value["cveMetadata"]["state"] = "REJECTED"
        raw = json.dumps(value).encode()
    store = RawEvidenceStore(path / "raw")
    ref = store.put(source_code=source.code, native_id=IDENTITY, content=raw, content_type="application/json")
    item = RetainedInput(source_code=source.code, cve_id=IDENTITY, raw_uri=ref.uri, raw_sha256=ref.sha256)
    plan = prepare_retained_intake(db, item=item, raw_store=store, include_test_data=True)
    now = datetime.now(UTC)
    permit = RetainedPermit(
        request="synthetic-intake",
        action="process_locally_discovered_raw",
        target_sha256=plan["target_sha256"],
        plan_sha256=digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    return item, store, plan, permit


def apply(db, sample, **kwargs):
    _, store, plan, permit = sample
    return apply_retained_intake(
        db, plan=plan, permit=permit, raw_store=store, write_local=True, include_test_data=True, **kwargs
    )


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_discovery_uses_reviewed_parser_and_preserves_cursor_and_original_time_unknown(
    session, tmp_path, format
):
    sample = case(session, tmp_path, format)
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 0
    result = apply(session, sample)
    assert result["state"] == "PENDING_COMMIT" and result["database_written"] is None
    session.commit()
    record = session.get(SourceRecord, UUID(result["record_id"]))
    assert record.processed and record.status == "processed"
    assert record.parser_version == ("cve5-v5" if format == "cna" else "nvd-v2")
    assert record.first_seen_at.year == datetime.now(UTC).year
    event = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type == AUDIT))
    assert event.payload["historical_capture_time"] is None
    assert event.payload["acquisition_provenance"] == "UNVERIFIED_RETAINED_RAW"
    assert session.scalar(
        select(FieldAssertion).where(FieldAssertion.field_name == "structured_field_review")
    )
    checkpoint = session.scalar(select(SourceCheckpoint))
    assert (checkpoint.observed_cursor, checkpoint.committed_cursor) == ("observed", "committed")
    count = session.scalar(select(func.count()).select_from(OutboxEvent))
    assert apply(session, sample)["state"] == "ALREADY_RETAINED"
    assert session.scalar(select(func.count()).select_from(OutboxEvent)) == count
    plan = prepare_retained_intake(session, item=sample[0], raw_store=sample[1], include_test_data=True)
    assert plan["state"] == "EXISTING_RECORD_INSPECT_ONLY"


def test_outer_rollback_removes_record_review_business_and_audit(session, tmp_path):
    sample = case(session, tmp_path)
    # sqlite3 legacy mode does not emit BEGIN for SELECT; without this, its
    # first SAVEPOINT is the outer transaction. PostgreSQL starts on SELECT.
    session.connection().exec_driver_sql("BEGIN")
    apply(session, sample)
    session.rollback()
    for model in (SourceRecord, Vulnerability, OutboxEvent, FieldAssertion):
        assert session.scalar(select(func.count()).select_from(model)) == 0


def test_parser_error_rolls_back_registration_and_keeps_raw(session, tmp_path, monkeypatch):
    sample = case(session, tmp_path)

    def fail(*args, **kwargs):
        raise RuntimeError("unknown transient error")

    monkeypatch.setattr("pipeline.retained_intake.CVE5SourceParser.parse_and_upsert", fail)
    with pytest.raises(RuntimeError, match="unknown transient"):
        apply(session, sample)
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 0
    assert (
        sample[0].raw_sha256
        == __import__("hashlib")
        .sha256(__import__("pathlib").Path(sample[0].raw_uri).read_bytes())
        .hexdigest()
    )


def test_withdrawal_remains_withdrawn_not_active_review(session, tmp_path):
    sample = case(session, tmp_path, withdrawn=True)
    apply(session, sample)
    assert session.scalar(select(Vulnerability)).status == "withdrawn"
    assert (
        session.scalar(
            select(func.count())
            .select_from(FieldAssertion)
            .where(FieldAssertion.field_name == "structured_field_review")
        )
        == 0
    )


@pytest.mark.parametrize("change", ["approved", "maintenance_confirmed", "target", "expired"])
def test_bad_permit_never_registers(session, tmp_path, change):
    item, store, plan, permit = case(session, tmp_path)
    update = {
        "approved": {"approved": False},
        "maintenance_confirmed": {"maintenance_confirmed": False},
        "target": {"target_sha256": "a" * 64},
        "expired": {"expires_at": datetime.now(UTC) - timedelta(seconds=1)},
    }[change]
    with pytest.raises(PermissionError):
        apply(session, (item, store, plan, permit.model_copy(update=update)))
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 0


def test_changed_raw_and_fixture_without_opt_in_refused(session, tmp_path):
    sample = case(session, tmp_path)
    with pytest.raises(ValueError, match="explicit local PostgreSQL"):
        prepare_retained_intake(session, item=sample[0], raw_store=sample[1])
    from pathlib import Path

    Path(sample[0].raw_uri).write_bytes(b"changed")
    with pytest.raises(ValueError):
        apply(session, sample)
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 0


def test_machine_review_is_saved_without_becoming_quality_approval(session, tmp_path):
    sample = case(session, tmp_path, score=1.1)
    apply(session, sample)
    review = session.scalar(
        select(FieldAssertion).where(FieldAssertion.field_name == "structured_field_review")
    )
    assert review is not None
    assert "REVIEW" in json.dumps(review.value_json)


@pytest.mark.parametrize("change", ["fact", "audit", "record", "missing_audit"])
def test_readback_rejects_changed_or_missing_committed_evidence(session, tmp_path, change):
    sample = case(session, tmp_path)
    apply(session, sample)
    session.commit()
    item, raw, plan, permit = sample
    assert (
        verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw, include_test_data=True)[
            "state"
        ]
        == "VERIFIED"
    )
    event = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type == AUDIT))
    if change == "fact":
        row = session.scalar(select(FieldAssertion))
        row.value_json = {"tampered": True}
    elif change == "audit":
        event.payload = {**event.payload, "historical_capture_time": "invented"}
    elif change == "record":
        session.scalar(select(SourceRecord)).processed = False
    else:
        session.delete(event)
    session.commit()
    with pytest.raises(PermissionError):
        verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw, include_test_data=True)


def test_older_retained_version_does_not_regress_current_entity(session, tmp_path):
    from tests.unit.test_field_review_chain import STAMP

    sample = case(session, tmp_path)
    apply(session, sample)
    session.commit()
    entity = session.scalar(select(Vulnerability))
    baseline = (entity.title, entity.summary, entity.entity_version, entity.source_modified_at)
    item, raw, _, permit = sample
    ref = raw.put(
        source_code=item.source_code,
        native_id=item.cve_id,
        content=content("cna", score=9.8, when=STAMP - timedelta(days=1)),
        content_type="application/json",
    )
    older = item.model_copy(update={"raw_uri": ref.uri, "raw_sha256": ref.sha256})
    plan = prepare_retained_intake(session, item=older, raw_store=raw, include_test_data=True)
    permit = permit.model_copy(update={"request": "older-retained", "plan_sha256": digest(plan)})
    result = apply(session, (older, raw, plan, permit))
    session.commit()
    assert (entity.title, entity.summary, entity.entity_version, entity.source_modified_at) == baseline
    assert (
        verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw, include_test_data=True)[
            "record_id"
        ]
        == result["record_id"]
    )
    events = list(
        session.scalars(select(OutboxEvent).where(OutboxEvent.event_type == "vulnerability.updated"))
    )
    assert not events


@pytest.mark.parametrize("offset_minutes", [480, -330])
def test_readback_normalizes_database_timezone_without_accepting_changed_instant(
    session, tmp_path, offset_minutes
):
    from datetime import timezone

    from sqlalchemy.orm.attributes import set_committed_value

    sample = case(session, tmp_path)
    result = apply(session, sample)
    session.commit()
    record = session.get(SourceRecord, UUID(result["record_id"]))
    audit = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type == AUDIT))
    original = datetime.fromisoformat(audit.payload["discovered_at"])
    # Model a PG timestamptz read in a non-UTC session, without mutating the DB.
    local = original.astimezone(timezone(timedelta(minutes=offset_minutes)))
    set_committed_value(record, "first_seen_at", local)
    _, raw, plan, permit = sample
    assert (
        verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw, include_test_data=True)[
            "state"
        ]
        == "VERIFIED"
    )
    set_committed_value(record, "first_seen_at", local + timedelta(seconds=1))
    with pytest.raises(PermissionError, match="facts, provenance or audit differs"):
        verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw, include_test_data=True)


@pytest.mark.parametrize("missing_readback", [False, True])
def test_cli_commit_and_unknown_receipt_recovery_never_repeat_write(
    session, tmp_path, monkeypatch, capsys, missing_readback
):
    from sqlalchemy.orm import Session as RealSession

    import pipeline.retained_intake_cli as cli
    from pipeline.kev_reprocessing import _json
    from pipeline.storage import EvidenceStore

    sample = case(session, tmp_path / "data")
    engine = session.get_bind()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("A_PIPELINE_DATABASE_URL", "sqlite://")
    monkeypatch.setattr(cli, "validate_target", lambda *a: None)
    monkeypatch.setattr(cli, "create_engine", lambda *a, **kw: engine)
    monkeypatch.setattr(engine, "dispose", lambda: None)

    class SQLiteCliSession(RealSession):
        def execute(self, statement, *args, **kwargs):
            # Driver double only: SQLite has no SET TRANSACTION READ ONLY.
            # PG read-only enforcement must be tested by the real PG gate.
            if str(statement) == "SET TRANSACTION READ ONLY":
                return None
            return super().execute(statement, *args, **kwargs)

    monkeypatch.setattr(cli, "Session", SQLiteCliSession)
    base = ["--database", "synthetic", "--role", "synthetic", "--raw-root", "data/raw", "--include-test-data"]
    item, raw, _, _ = sample
    assert (
        cli.main(
            [
                "--prepare",
                *base,
                "--source-code",
                item.source_code,
                "--cve-id",
                item.cve_id,
                "--raw-file",
                item.raw_uri,
                "--raw-sha256",
                item.raw_sha256,
            ]
        )
        == 0
    )
    prepared = json.loads(capsys.readouterr().out)
    store = EvidenceStore(tmp_path)
    plan = json.loads(store.read_review(prepared["plan"], prepared["plan_sha256"]))
    now = datetime.now(UTC)
    permit = RetainedPermit(
        request="cli-retained",
        action="process_locally_discovered_raw",
        target_sha256=plan["target_sha256"],
        plan_sha256=prepared["plan_sha256"],
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    value = permit.model_dump(mode="json")
    path = "retained-intake/cli.permit.json"
    store.write_new(path, _json(value).encode())
    execution = [
        *base,
        "--plan-sha256",
        prepared["plan_sha256"],
        "--permit",
        path,
        "--permit-sha256",
        digest(value),
    ]
    verify = cli.verify_retained_intake
    if missing_readback:

        def fail(*a, **kw):
            raise RuntimeError("simulated readback unavailable after commit")

        monkeypatch.setattr(cli, "verify_retained_intake", fail)
    assert cli.main(["--write-local", *execution]) == (1 if missing_readback else 0)
    response = json.loads(capsys.readouterr().out)
    assert response["state"] == ("UNKNOWN_COMMIT_OR_RECEIPT" if missing_readback else "COMMITTED")
    monkeypatch.setattr(cli, "verify_retained_intake", verify)
    assert cli.main(["--recover-uncertain", *execution]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "VERIFIED"
    assert cli.main(["--write-local", *execution]) == 1
    capsys.readouterr()
    assert session.scalar(select(func.count()).select_from(SourceRecord)) == 1


@pytest.fixture
def sqlite_checked_target(monkeypatch):
    from pipeline.kev_reprocessing import target_identity

    # Only the target-identity driver boundary is replaced. Fixture admission,
    # discovery audit, raw and result checks remain the production code paths.
    monkeypatch.setattr(
        "pipeline.retained_intake.target_identity",
        lambda db, **kwargs: target_identity(db, include_test_data=True),
    )


def checked_case(db, path, format="cna", *, score=9.8):
    from pipeline.cve_delivery import prepare_cves
    from pipeline.delivery import DeliveryJob
    from pipeline.ingest import SourceFact
    from pipeline.storage import EvidenceStore

    sample = case(db, path, format, score=score, delivery=True)
    result = apply(db, sample)
    db.commit()
    source = db.scalar(select(Source))
    store = EvidenceStore(path)
    job_path, sha = prepare_cves(
        db,
        source=SourceFact(
            id=source.code,
            name="Synthetic source only",
            kind="api",
            category="cve",
            base_url=source.config["endpoint"],
        ),
        source_record_ids=(UUID(result["record_id"]),),
        raw_store=sample[1],
        store=store,
        require_quality=True,
        include_source_documents=True,
    )
    job = DeliveryJob.model_validate_json(store.read_review(job_path, sha))
    return sample, store, job


@pytest.mark.parametrize("format", ["cna", "nvd"])
def test_checked_preserves_unknown_capture_and_validates_discovery(
    session, tmp_path, format, sqlite_checked_target
):
    from pipeline.delivery import recompute_quality_report

    sample, store, job = checked_case(session, tmp_path, format)
    report = recompute_quality_report(store, job)
    assert report["state"] == "AUTOMATED_READY"
    assert report["a_retained_intake"]["records"] == 1
    value = job.cve_versions[0]["a_retained_intake"]
    assert value["historical_capture_time"] is None
    assert value["upstream_authenticity_verified"] is False
    assert (
        job.batch.documents[0].metadata["a_retained_intake"]["timestamp_semantics"]
        == "LOCAL_DISCOVERY_NOT_ORIGINAL_CAPTURE"
    )
    assert "a_retained_intake_policy" in job.model_dump(mode="json")


@pytest.mark.parametrize("change", ["missing_audit", "audit_forged", "facts_forged"])
def test_checked_rejects_half_or_tampered_database_discovery(
    session, tmp_path, change, sqlite_checked_target
):
    from pipeline.cve_delivery import prepare_cves
    from pipeline.ingest import SourceFact
    from pipeline.storage import EvidenceStore

    sample = case(session, tmp_path, delivery=True)
    result = apply(session, sample)
    session.commit()
    event = session.scalar(select(OutboxEvent).where(OutboxEvent.event_type == AUDIT))
    if change == "missing_audit":
        session.delete(event)
    elif change == "audit_forged":
        event.payload = {**event.payload, "historical_capture_time": "invented"}
    else:
        session.scalar(select(FieldAssertion)).value_json = {"tampered": True}
    session.commit()
    reason = (
        "exactly one retained discovery audit" if change == "missing_audit" else "committed discovery facts"
    )
    with pytest.raises(PermissionError, match=reason):
        prepare_cves(
            session,
            source=SourceFact(
                id="cve_project",
                name="Synthetic only",
                kind="api",
                category="cve",
                base_url="https://github.com/CVEProject/cvelistV5.git",
            ),
            source_record_ids=(UUID(result["record_id"]),),
            raw_store=sample[1],
            store=EvidenceStore(tmp_path),
            require_quality=True,
        )


@pytest.mark.parametrize("change", ["policy", "metadata", "historical_time", "document"])
def test_offline_checked_rejects_provenance_downgrade(session, tmp_path, change, sqlite_checked_target):
    import copy

    from pipeline.delivery import recompute_quality_report

    _, store, job = checked_case(session, tmp_path)
    changed = copy.deepcopy(job)
    if change == "policy":
        changed = changed.model_copy(update={"a_retained_intake_policy": None})
    elif change == "metadata":
        changed.cve_versions[0].pop("a_retained_intake")
    elif change == "historical_time":
        changed.cve_versions[0]["a_retained_intake"]["historical_capture_time"] = "invented"
    else:
        changed.batch.documents[0].metadata.pop("a_retained_intake")
    report = recompute_quality_report(store, changed)
    assert report["state"] == "REJECT"
    assert any(x["code"] == "RETAINED_INTAKE_INVALID" for x in report["issues"])


def test_legacy_job_omits_new_discovery_policy():
    from pipeline.delivery import DeliveryJob
    from pipeline.ingest import DeliveryBatch, SourceFact

    job = DeliveryJob(
        batch=DeliveryBatch(
            source=SourceFact(
                id="synthetic",
                name="Synthetic",
                kind="api",
                category="cve",
                base_url="https://fixture.invalid",
            )
        ),
        document_versions=(),
    )
    assert "a_retained_intake_policy" not in job.model_dump(mode="json")


def test_cna_discovery_completes_kev_only_entity_without_replacing_kev_evidence(session, tmp_path):
    from sqlalchemy import event

    sample = case(session, tmp_path)
    entity = Vulnerability(canonical_cve=IDENTITY, title="KEV placeholder", entity_version=1)
    session.add(entity)
    session.flush()
    kev_source = Source(
        code="kev_stub_fixture",
        name="Synthetic KEV fixture",
        adapter="cisa_kev_json",
        category="test_fixture",
        config={"test_data": True},
    )
    session.add(kev_source)
    session.flush()
    kev_ref = sample[1].put(
        source_code=kev_source.code,
        native_id=IDENTITY,
        content=b'{"synthetic":true}',
        content_type="application/json",
    )
    kev_record = SourceRecord(
        source_id=kev_source.id,
        native_id=IDENTITY,
        raw_object_uri=kev_ref.uri,
        content_hash=kev_ref.sha256,
        content_type="application/json",
        processed=True,
        status="processed",
    )
    session.add(kev_record)
    session.flush()
    identifier = Identifier(
        vulnerability_id=entity.id,
        identifier_type="CVE",
        identifier_value=IDENTITY,
        source_record_id=kev_record.id,
    )
    kev = FieldAssertion(
        vulnerability_id=entity.id,
        field_name="kev_entry",
        value_json={"cveID": IDENTITY, "requiredAction": "Synthetic fixture only"},
        source_name="cisa_kev",
        source_record_id=kev_record.id,
        extraction_method="parser",
        is_current=False,
    )
    session.add_all([identifier, kev])
    session.commit()
    original_id = entity.id
    original_kev = (kev.id, dict(kev.value_json), kev.is_current)
    item, raw, _, permit = sample
    plan = prepare_retained_intake(session, item=item, raw_store=raw, include_test_data=True)
    permit = permit.model_copy(update={"plan_sha256": digest(plan)})
    updates = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("UPDATE VULNERABILITIES"):
            updates.append(statement)

    engine = session.get_bind()
    event.listen(engine, "before_cursor_execute", capture)
    try:
        result = apply(session, (item, raw, plan, permit))
        session.commit()
    finally:
        event.remove(engine, "before_cursor_execute", capture)
    assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
    assert entity.id == original_id and entity.entity_version == 2
    assert entity.title != "KEV placeholder" and entity.source_modified_at is not None
    assert (kev.id, kev.value_json, kev.is_current) == original_kev
    assert session.scalar(select(func.count()).select_from(Identifier)) == 1
    assert updates and "updated_at=" in updates[0]
    assert identifier.source_record_id == kev_record.id
    assert (
        verify_retained_intake(session, plan=plan, permit=permit, raw_store=raw, include_test_data=True)[
            "record_id"
        ]
        == result["record_id"]
    )

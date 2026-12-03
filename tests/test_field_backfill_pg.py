"""Opt-in fresh A-only PostgreSQL: no real data, C tables, network or model."""

import json
import os
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

import pipeline.field_backfill as backfill
from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.field_reprocessing import canonical, plan_digest, prepare_field_reprocessing
from pipeline.field_reprocessing_cli import main as cli
from pipeline.ingest import SourceFact
from pipeline.persistence.models import FieldAssertion, OutboxEvent, Source, SourceRecord, Vulnerability
from pipeline.persistence.write_gate import IngestionBusyError
from pipeline.storage import EvidenceStore
from tests.test_cna_ssvc_pg import isolated_engine as isolated_engine
from tests.unit.test_field_backfill import apply
from tests.unit.test_field_reprocessing import seed

pytestmark = pytest.mark.skipif(
    not os.environ.get("SSVC_PG_DATABASE_URL"),
    reason="explicit fresh A-only PostgreSQL fixture opt-in required",
)


def test_field_backfill_real_pg_transactions_and_checked(isolated_engine, tmp_path, monkeypatch):
    # Reuse the fresh-only PG fixture (SSVC_PG_* env), not an existing A database.
    engine = isolated_engine
    with Session(engine) as db:
        record, raw = seed(db, tmp_path.parent / "data" / "synthetic")
        source = db.get(Source, record.source_id)
        source.category = "cve"
        source.config = {}
        record.canonical_url = "https://fixture.invalid/retained.json"
        db.commit()
        plan = prepare_field_reprocessing(db, record_id=record.id, raw_store=raw)
        now = datetime.now(UTC)
        permit = backfill.FieldBackfillPermit(
            request="synthetic-pg-fields",
            action="retain_legacy_field_projection",
            record_id=record.id,
            target_sha256=plan["target_sha256"],
            plan_sha256=plan_digest(plan),
            operator="synthetic",
            approved=True,
            maintenance_confirmed=True,
            issued_at=now,
            expires_at=now + timedelta(seconds=120),
        )
        record_id = record.id
    sample = (record, raw, plan, permit)
    checks = []

    def unchanged():
        with Session(engine) as db:
            assert prepare_field_reprocessing(db, record_id=record_id, raw_store=raw) == plan
            assert not backfill.has_field_backfill(db, record_id)

    with Session(engine) as reader:
        reader.execute(text("SET TRANSACTION READ ONLY"))
        assert prepare_field_reprocessing(reader, record_id=record_id, raw_store=raw) == plan
    checks.append("readonly_plan")
    with Session(engine) as writer, Session(engine) as competitor:
        assert apply(writer, sample)["state"] == "PENDING_COMMIT"
        assert writer.scalar(text("SELECT pg_backend_pid()")) != competitor.scalar(
            text("SELECT pg_backend_pid()")
        )
        started = time.monotonic()
        with pytest.raises(IngestionBusyError):
            apply(competitor, sample)
        assert time.monotonic() - started < 2
        competitor.rollback()
        unchanged()
        writer.rollback()
    unchanged()
    checks.extend(["two_transaction_busy", "uncommitted_invisible", "outer_rollback"])
    original = backfill.verify_field_backfill

    def fail_after_flush(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("synthetic after flush")

    with monkeypatch.context() as patch:
        patch.setattr(backfill, "verify_field_backfill", fail_after_flush)
        with Session(engine) as writer:
            with pytest.raises(RuntimeError, match="after flush"):
                apply(writer, sample)
            assert not backfill.has_field_backfill(writer, record_id)
            writer.rollback()
    unchanged()
    checks.append("post_flush_savepoint_rollback")
    for model in (SourceRecord, Vulnerability):
        with Session(engine) as blocker, Session(engine) as writer:
            blocker.scalar(select(model).with_for_update())
            started = time.monotonic()
            with pytest.raises(OperationalError) as caught:
                apply(writer, sample)
            assert getattr(caught.value.orig, "sqlstate", None) == "55P03"
            assert time.monotonic() - started < 2
            writer.rollback()
            blocker.rollback()
        unchanged()
        checks.append(model.__tablename__ + "_nowait_release")
    cli_store = EvidenceStore(tmp_path.parent)
    plan_sha = plan_digest(plan)
    permit_json = permit.model_dump(mode="json")
    permit_sha = plan_digest(permit_json)
    cli_store.write_new(f"field-reprocessing/{plan_sha}.plan.json", canonical(plan).encode())
    cli_store.write_new("field-reprocessing/synthetic.permit.json", canonical(permit_json).encode())
    base_args = [
        "--record-id",
        str(record_id),
        "--database",
        engine.url.database,
        "--role",
        "a_proc",
        "--raw-root",
        str(raw.root),
    ]
    write_args = [
        "--write-local",
        *base_args,
        "--plan-sha256",
        plan_sha,
        "--permit",
        "field-reprocessing/synthetic.permit.json",
        "--permit-sha256",
        permit_sha,
    ]
    with monkeypatch.context() as patch:
        patch.chdir(tmp_path.parent)
        patch.setenv("A_PIPELINE_DATABASE_URL", os.environ["SSVC_PG_DATABASE_URL"])
        assert cli(write_args) == 0
        assert cli([*write_args, "--recover-uncertain"]) == 0
        assert cli(["--verify", *base_args]) == 0
    checks.extend(["production_cli_commit", "readonly_uncertain_recovery", "production_cli_verify"])
    with Session(engine) as fresh:
        receipt = backfill.verify_field_backfill(fresh, record_id=record_id, raw_store=raw)
        assert receipt["legacy_facts_preserved"]
        assert receipt["projection"] == plan["desired_projection"]
        assert apply(fresh, sample)["state"] == "ALREADY_RETAINED"
        assert (
            len(
                list(
                    fresh.scalars(
                        select(FieldAssertion).where(FieldAssertion.field_name == "structured_field_backfill")
                    )
                )
            )
            == 1
        )
        assert (
            len(
                list(
                    fresh.scalars(
                        select(OutboxEvent).where(OutboxEvent.event_type == "structured.fields.retained")
                    )
                )
            )
            == 1
        )
        fresh.commit()
    checks.extend(["commit_fresh_session_verified", "same_permit_no_duplicate", "legacy_baseline_preserved"])
    store = EvidenceStore(tmp_path)
    with Session(engine) as reader:
        reader.execute(text("SET TRANSACTION READ ONLY"))
        source = SourceFact(
            id="synthetic_legacy",
            name="Synthetic legacy only",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid",
        )
        path, sha = prepare_cves(
            reader,
            source=source,
            source_record_ids=(record_id,),
            raw_store=raw,
            store=store,
            require_quality=True,
        )
    job = DeliveryJob.model_validate_json(store.read_review(path, sha))
    assert recompute_quality_report(store, job)["state"] == "AUTOMATED_READY"
    assert job.a_field_backfill_policy is not None
    checks.append("readonly_checked_full_projection")
    (tmp_path / "checks.json").write_text(json.dumps(checks, indent=2), encoding="utf-8")

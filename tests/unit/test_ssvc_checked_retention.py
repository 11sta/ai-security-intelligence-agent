"""Synthetic, isolated DB facts must back A-only SSVC checked retention."""

import copy
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from pipeline.cna_ssvc_reprocessing import (
    CnaSsvcReprocessingPermit,
    apply_cna_ssvc_reprocessing,
    digest,
    prepare_cna_ssvc_reprocessing,
)
from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, recompute_quality_report, save_checked_job, save_job
from pipeline.enrich.selection import read_selection
from pipeline.ingest import SourceFact
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.models import RiskMetric, Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from pipeline.quality import audit_saved_job
from pipeline.ssvc_retention import SSVC_RETENTION_POLICY
from pipeline.storage import EvidenceStore
from tests.unit.test_cna_ssvc_reprocessing import STAMP, raw_cna
from tests.unit.test_persistent_quality import session as session


def seed(db, root, *, legacy=False, supplied=True):
    # Non-fixture admission metadata exists only inside this in-memory unit DB.
    # No real database, C writer, source collection or index is involved.
    source = Source(code="cve_project", name="Synthetic isolated CNA", category="cve", adapter="cve_git")
    db.add(source)
    db.flush()
    value = json.loads(raw_cna())
    if not supplied:
        value["containers"].pop("adp")
    content = json.dumps(value).encode()
    raw = RawEvidenceStore(root / "raw")
    ref = raw.put(
        source_code=source.code,
        native_id=value["cveMetadata"]["cveId"],
        content=content,
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id=value["cveMetadata"]["cveId"],
        canonical_url="https://fixture.invalid/cna.json",
        raw_object_uri=ref.uri,
        content_hash=ref.sha256,
        content_type=ref.content_type,
        first_seen_at=STAMP,
        source_modified_at=STAMP,
        parser_version="cve5-v4" if legacy else "cve5-v5",
        processed=True,
        status="processed",
    )
    db.add(record)
    db.flush()
    if legacy:
        parsed = parse_cve_bytes(content, source_record_id=record.id)
        upsert_cve(
            db,
            parsed.model_copy(
                update={"metrics": tuple(m for m in parsed.metrics if m.metric_type != "SSVC")}
            ),
            record,
        )
    else:
        CVE5SourceParser().parse_and_upsert(db, content, record)
    db.add(
        SourceCheckpoint(
            source_id=source.id, cursor_type="synthetic", observed_cursor="one", committed_cursor="one"
        )
    )
    db.commit()
    return record, raw, EvidenceStore(root)


def prepare(db, case, **options):
    record, raw, store = case
    relative, fingerprint = prepare_cves(
        db,
        source=SourceFact(
            id="cve_project",
            name="Synthetic isolated CNA",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid",
        ),
        source_record_ids=(record.id,),
        raw_store=raw,
        store=store,
        require_quality=True,
        include_source_documents=True,
        **options,
    )
    return DeliveryJob.model_validate_json(store.read_review(relative, fingerprint))


def test_ssvc_checked_snapshot_has_real_ids_raw_recheck_and_no_c_projection(session, tmp_path):
    case = seed(session, tmp_path)
    job = prepare(session, case)
    record, _, store = case
    retained = job.cve_versions[0]["a_ssvc_retention"]
    risk = session.scalar(select(RiskMetric).where(RiskMetric.metric_type == "SSVC"))
    assert job.a_retention_policy == SSVC_RETENTION_POLICY
    assert retained["source_record_id"] == str(record.id)
    assert retained["metrics"][0]["risk_metric_id"] == str(risk.id)
    assert retained["raw_sha256"] == record.content_hash
    assert retained["c_projection_included"] is False
    report = recompute_quality_report(store, job)
    assert report["state"] == "AUTOMATED_READY"
    assert report["a_ssvc_retention"]["metric_count"] == 1
    assert "ssvc" not in job.batch.cves[0].c_projection
    relative, fingerprint = save_job(store, job)
    audit = audit_saved_job(store, relative=relative, job_sha256=fingerprint)
    reread = json.loads(store.read_review(audit["output"], audit["report_sha256"]))
    assert reread["a_ssvc_retention"] == report["a_ssvc_retention"]


@pytest.mark.parametrize(
    "mutation", ["missing", "duplicate", "provider", "time", "vector", "entity", "record", "score"]
)
def test_checked_preparation_refuses_missing_or_wrong_persisted_ssvc(session, tmp_path, mutation):
    case = seed(session, tmp_path)
    row = session.scalar(select(RiskMetric).where(RiskMetric.metric_type == "SSVC"))
    if mutation == "missing":
        session.delete(row)
    elif mutation == "duplicate":
        session.add(
            RiskMetric(
                **{
                    column.name: getattr(row, column.key)
                    for column in row.__table__.columns
                    if column.name != "id"
                }
            )
        )
    elif mutation == "provider":
        row.source = "Other ADP"
    elif mutation == "time":
        row.effective_date += timedelta(days=1)
    elif mutation == "vector":
        row.vector = row.vector.replace('"none"', '"active"')
    elif mutation == "entity":
        row.vulnerability_id = uuid4()
    elif mutation == "record":
        row.source_record_id = uuid4()
    else:
        row.score = 1.0
    session.flush()
    with pytest.raises(ValueError, match="SSVC"):
        prepare(session, case)
    assert not list(case[2].review_root.glob("deliveries/*.job.json"))


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "duplicate",
        "provider",
        "vector",
        "count",
        "record",
        "source",
        "hash",
        "projection",
        "consumer",
        "no_policy",
        "no_record",
        "no_version",
    ],
)
def test_offline_gate_rejects_retention_tampering(session, tmp_path, mutation):
    case = seed(session, tmp_path)
    job = prepare(session, case)
    versions = copy.deepcopy(job.cve_versions)
    retained = versions[0]["a_ssvc_retention"]
    updates = {"cve_versions": versions, "quality_gate": None}
    if mutation == "missing":
        retained["metrics"].clear()
    elif mutation == "duplicate":
        retained["metrics"].append(copy.deepcopy(retained["metrics"][0]))
    elif mutation == "provider":
        retained["metrics"][0]["fact"]["source"] = "Other ADP"
    elif mutation == "vector":
        retained["metrics"][0]["fact"]["vector"] = "invented"
    elif mutation == "count":
        retained["metric_count"] = True
    elif mutation == "record":
        retained["source_record_id"] = str(uuid4())
    elif mutation == "source":
        retained["source_id"] = "nvd"
    elif mutation == "hash":
        retained["raw_sha256"] = "0" * 64
    elif mutation == "projection":
        retained["c_projection_included"] = True
    elif mutation == "consumer":
        retained["consumer"] = "C_ANSWER"
    elif mutation == "no_policy":
        updates["a_retention_policy"] = None
    elif mutation == "no_record":
        versions[0].pop("a_ssvc_retention")
    else:
        updates["cve_versions"] = ()
    changed = job.model_copy(update=updates)
    report = recompute_quality_report(case[2], changed)
    assert report["state"] == "REJECT"
    assert any(issue["code"] == "SSVC_RETENTION_INVALID" for issue in report["issues"])
    with pytest.raises(PermissionError, match="no deliverable"):
        save_checked_job(case[2], changed)


def test_bound_job_cannot_strip_both_policy_and_snapshot(session, tmp_path):
    case = seed(session, tmp_path)
    job = prepare(session, case)
    versions = copy.deepcopy(job.cve_versions)
    versions[0].pop("a_ssvc_retention")
    with pytest.raises(PermissionError, match="differs"):
        save_job(case[2], job.model_copy(update={"a_retention_policy": None, "cve_versions": versions}))


def test_absent_ssvc_is_explicit_not_invented(session, tmp_path):
    case = seed(session, tmp_path, supplied=False)
    job = prepare(session, case)
    retained = job.cve_versions[0]["a_ssvc_retention"]
    assert retained["state"] == "SOURCE_NOT_PROVIDED" and retained["metrics"] == []
    assert recompute_quality_report(case[2], job)["state"] == "AUTOMATED_READY"


def test_related_selection_declares_structured_adp_retention(session, tmp_path):
    case = seed(session, tmp_path)
    job = prepare(session, case, include_related_evidence=True)
    selection = read_selection(case[2], job.enrichment_selection)
    assert selection["retained_facts"][0]["a_retained_ssvc"] == job.cve_versions[0]["a_ssvc_retention"]
    assert "CISA ADP SSVC is verified" in selection["retained_facts"][0]["raw_only_boundary"]
    assert recompute_quality_report(case[2], job)["state"] == "AUTOMATED_READY"


def test_unsupplemented_v4_preserves_legacy_bytes_and_no_ssvc_claim(session, tmp_path):
    case = seed(session, tmp_path, legacy=True)
    job = prepare(session, case)
    assert job.a_retention_policy is None
    assert "a_retention_policy" not in job.model_dump(mode="json")
    assert "a_ssvc_retention" not in job.cve_versions[0]
    assert "a_ssvc_retention" not in recompute_quality_report(case[2], job)
    assert save_job(case[2], job) == save_job(case[2], job)


def test_supplemented_v4_must_use_checked_retention(session, tmp_path):
    case = seed(session, tmp_path, legacy=True)
    record, raw, store = case
    plan = prepare_cna_ssvc_reprocessing(session, record_id=record.id, raw_store=raw, include_test_data=True)
    now = datetime.now(UTC)
    permit = CnaSsvcReprocessingPermit(
        request="synthetic-checked-ssvc",
        action="supplement_cna_ssvc_metrics",
        record_id=record.id,
        target_sha256=plan["target_sha256"],
        plan_sha256=digest(plan),
        operator="synthetic",
        approved=True,
        maintenance_confirmed=True,
        issued_at=now,
        expires_at=now + timedelta(seconds=120),
    )
    apply_cna_ssvc_reprocessing(
        session, plan=plan, permit=permit, raw_store=raw, write_local=True, include_test_data=True
    )
    session.commit()
    job = prepare(session, case)
    assert job.a_retention_policy == SSVC_RETENTION_POLICY
    assert job.cve_versions[0]["a_ssvc_retention"]["reprocessing"]["state"] == "VERIFIED"
    assert recompute_quality_report(store, job)["state"] == "AUTOMATED_READY"
    changed_versions = copy.deepcopy(job.cve_versions)
    changed_versions[0]["a_ssvc_retention"]["reprocessing"]["metrics_sha256"] = "0" * 64
    changed = job.model_copy(update={"cve_versions": changed_versions, "quality_gate": None})
    assert recompute_quality_report(store, changed)["state"] == "REJECT"
    with pytest.raises(PermissionError, match="checked"):
        prepare_cves(
            session, source=job.batch.source, source_record_ids=(record.id,), raw_store=raw, store=store
        )

import hashlib
import json

import pytest
from sqlalchemy import select

from pipeline.cycle import run_checked_cycle
from pipeline.ingest import SourceFact
from pipeline.kev_cycle import prepare_kev_cycle
from pipeline.persistence.models import Identifier, Vulnerability
from tests.unit.test_cve_related_selection import setup as setup
from tests.unit.test_kev_field_retention import catalog, persist
from tests.unit.test_persistent_quality import session as session


def options_for(session, tmp_path, setup, *, missing=False):
    options, *_ = setup
    entity = session.scalar(select(Vulnerability))
    session.add(
        Identifier(vulnerability_id=entity.id, identifier_type="CVE", identifier_value=entity.canonical_cve)
    )
    session.flush()
    content = json.loads(catalog())
    if missing:
        other = dict(content["vulnerabilities"][0], cveID="CVE-2026-12346")
        content["vulnerabilities"].append(other)
        content["count"] = 2
    record, _ = persist(
        session, tmp_path, raw_store=options["raw_store"], content=json.dumps(content).encode()
    )
    session.commit()
    return record, dict(
        session=session,
        record_id=record.id,
        source=options["source"],
        raw_store=options["raw_store"],
        store=options["store"],
        cycle_receipt_sha256="a" * 64,
        contextual_cvss=True,
    )


def test_catalog_accounts_for_missing_cna_and_reuses_ready_child(session, tmp_path, setup):
    _, args = options_for(session, tmp_path, setup, missing=True)
    ref = prepare_kev_cycle(**args)
    manifest = json.loads(args["store"].read_review(*ref))
    assert manifest["state"] == "INCOMPLETE"
    assert manifest["counts"] == {"CHECKED_JOB_READY": 1, "WAITING_FOR_CNA": 1}
    assert len(manifest["records"]) == 2
    assert prepare_kev_cycle(**args) == ref


@pytest.mark.parametrize("quality_state", ["REVIEW", "REJECT"])
def test_quality_disposition_keeps_report_and_accounts_for_following_inputs(
    session, tmp_path, setup, monkeypatch, quality_state
):
    import pipeline.delivery as delivery

    _, args = options_for(session, tmp_path, setup, missing=True)
    original = delivery._quality_report

    def quality(store, job):
        report = original(store, job)
        report["state"] = quality_state
        report["issues"].append({"level": quality_state, "code": "SYNTHETIC_COHORT_QUALITY_CASE"})
        return report

    monkeypatch.setattr(delivery, "_quality_report", quality)
    manifest = json.loads(args["store"].read_review(*prepare_kev_cycle(**args)))
    assert manifest["state"] == "INCOMPLETE"
    assert manifest["counts"] == {quality_state: 1, "WAITING_FOR_CNA": 1}
    first, missing = manifest["records"]
    assert first["state"] == first["quality_state"] == quality_state
    report = json.loads(
        args["store"].read_review(first["quality_report_path"], first["quality_report_sha256"])
    )
    assert report["state"] == quality_state
    assert missing["state"] == "WAITING_FOR_CNA"
    assert all(r["state"] != "PENDING" for r in manifest["records"])
    assert not list(args["store"].review_root.glob("kev-triggers/*.failed.json"))


def test_permission_failure_is_not_a_quality_disposition(session, tmp_path, setup, monkeypatch):
    _, args = options_for(session, tmp_path, setup, missing=True)

    def forbidden(*args, **kwargs):
        raise PermissionError("synthetic authorization failure")

    monkeypatch.setattr("pipeline.kev_cycle.prepare_cves", forbidden)
    with pytest.raises(PermissionError, match="authorization"):
        prepare_kev_cycle(**args)
    failed = list(args["store"].review_root.glob("kev-triggers/*.failed.json"))
    assert len(failed) == 1
    data = json.loads(failed[0].read_bytes())
    assert data["error_type"] == "PermissionError"
    assert len(data["records"]) == 2  # Unattempted inputs remain visible in failure evidence.


def test_explicit_scope_preserves_catalog_and_accounts_for_exclusions(session, tmp_path, setup):
    _, args = options_for(session, tmp_path, setup, missing=True)
    ref = prepare_kev_cycle(**args, cve_scope=("CVE-2026-12345",))
    manifest = json.loads(args["store"].read_review(*ref))
    assert manifest["counts"] == {"CHECKED_JOB_READY": 1}
    assert manifest["scope"] == {
        "kind": "EXPLICIT_CVE_SUBSET",
        "cve_ids": ["CVE-2026-12345"],
        "catalog_count": 2,
        "outside_scope_count": 1,
        "whole_catalog_processed": False,
    }
    assert prepare_kev_cycle(**args, cve_scope=("CVE-2026-12345",)) == ref


@pytest.mark.parametrize("scope", [(), ("bad",), ("CVE-2026-12345",) * 2, ("CVE-2026-99999",)])
def test_invalid_scope_creates_no_attempt(session, tmp_path, setup, scope):
    _, args = options_for(session, tmp_path, setup)
    with pytest.raises(ValueError):
        prepare_kev_cycle(**args, cve_scope=scope)
    assert not list(args["store"].review_root.glob("kev-triggers/*"))


@pytest.mark.parametrize("tamper", [None, "record", "hash", "target"])
def test_retained_snapshot_binds_current_target_without_relabeling_history(session, tmp_path, setup, tamper):
    record, args = options_for(session, tmp_path, setup, missing=True)
    receipt = {
        "target_sha256": "b" * 64,
        "source_code": "cisa_kev",
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": [
            {"id": str(record.id), "sha256": record.content_hash, "status": "processed", "processed": True}
        ],
    }
    if tamper == "record":
        receipt["records"][0]["id"] = "00000000-0000-0000-0000-000000000001"
    if tamper == "hash":
        receipt["records"][0]["sha256"] = "f" * 64
    path = args["store"].write_json("cycles/historical.completed.json", receipt)
    original = path.read_bytes()
    args["cycle_receipt_sha256"] = hashlib.sha256(original).hexdigest()
    url = session.get_bind().engine.url
    target = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    args.update(
        target_sha256="c" * 64 if tamper == "target" else target,
        retained_receipt_path="cycles/historical.completed.json",
        cve_scope=("CVE-2026-12346",),
    )
    if tamper:
        with pytest.raises(ValueError):
            prepare_kev_cycle(**args)
        assert not list(args["store"].review_root.glob("kev-waiting/*/*"))
    else:
        manifest = json.loads(args["store"].read_review(*prepare_kev_cycle(**args)))
        assert manifest["origin"]["historical_target_sha256"] == "b" * 64
        assert manifest["origin"]["current_target_sha256"] == target
        assert manifest["origin"]["new_collection_performed"] is False
        assert manifest["counts"] == {"WAITING_FOR_CNA": 1}
        assert len(list(args["store"].review_root.glob("kev-waiting/*/*"))) == 1
    assert path.read_bytes() == original


def test_pending_primary_is_retained_and_can_be_completed_later(session, tmp_path, setup):
    cna = setup[1]
    _, args = options_for(session, tmp_path, setup)
    cna.processed = False
    session.commit()
    report = json.loads(args["store"].read_review(*prepare_kev_cycle(**args)))
    assert report["counts"] == {"REVIEW": 1}
    assert report["records"][0]["selection_report_sha256"]
    cna.processed = True
    session.commit()
    completed = json.loads(args["store"].read_review(*prepare_kev_cycle(**args)))
    assert completed["state"] == "READY"


def test_unknown_error_preserves_pending_scope_and_propagates(session, tmp_path, setup, monkeypatch):
    _, args = options_for(session, tmp_path, setup, missing=True)

    def broken(*args, **kwargs):
        raise RuntimeError("synthetic unknown failure")

    monkeypatch.setattr("pipeline.kev_cycle.prepare_cves", broken)
    with pytest.raises(RuntimeError):
        prepare_kev_cycle(**args)
    failed = list(args["store"].review_root.glob("kev-triggers/*.failed.json"))
    assert len(failed) == 1
    assert len(json.loads(failed[0].read_bytes())["records"]) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("contextual_cpe", [False, True])
async def test_checked_kev_cycle_drives_primary_channel(
    session, tmp_path, setup, monkeypatch, contextual_cpe
):
    record, args = options_for(session, tmp_path, setup, missing=True)
    receipt = {
        "target_sha256": "a" * 64,
        "source_code": "cisa_kev",
        "outcome": "A_TRANSACTION_COMMITTED",
        "result": {"status": "completed"},
        "references_complete": True,
        "records": [
            {"id": str(record.id), "sha256": record.content_hash, "status": "processed", "processed": True}
        ],
    }
    path = args["store"].write_json("cycles/kev.completed.json", receipt)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()

    async def committed(*_args, **_kwargs):
        return receipt, "cycles/kev.completed.json", sha

    monkeypatch.setattr("pipeline.cycle.run_cycle", committed)
    result = await run_checked_cycle(
        session,
        source_code="cisa_kev",
        source=SourceFact(
            id="cisa_kev", name="KEV", kind="api", category="cve", base_url="https://fixture.invalid/kev"
        ),
        batch="kev",
        target_sha256="a" * 64,
        raw_store=args["raw_store"],
        store=args["store"],
        repo_root=".",
        delivery_source=args["source"],
        contextual_cvss=True,
        contextual_cpe=contextual_cpe,
    )
    assert result["state"] == "CHECKED_PREPARATION_INCOMPLETE"
    assert result["checked_job"] is None
    assert result["dispositions"] == {"CHECKED_JOB_READY": 1, "WAITING_FOR_CNA": 1}
    assert result["checked_delivery_set"]
    ref = result["checked_delivery_set"]
    manifest = json.loads(args["store"].read_review(ref["path"], ref["sha256"]))
    assert manifest["preparation_options"].get("contextual_cpe", False) is contextual_cpe

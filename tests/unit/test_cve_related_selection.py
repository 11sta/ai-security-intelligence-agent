"""Same-target incremental enrichment, accountable exclusions and bound quality."""

import hashlib
import json
from datetime import datetime, timedelta

import pytest

from pipeline.cve_delivery import prepare_cves
from pipeline.cve_selection import select_related_records
from pipeline.cycle import prepare_cycle_delivery
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.enrich.selection import (
    EvidenceSelectionError,
    SelectionBinding,
    field_dispositions,
    read_selection,
    retain_selection,
)
from pipeline.ingest import SourceFact
from pipeline.persistence.models import FieldAssertion, Source, SourceRecord, Vulnerability
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.quality import audit_saved_job
from pipeline.storage import EvidenceStore
from tests.unit.test_persistent_quality import session as session
from tests.unit.test_pipeline_quality import IDENTITY, STAMP, cna_payload


@pytest.fixture
def setup(session, tmp_path):
    raw = RawEvidenceStore(tmp_path / "raw")
    store = EvidenceStore(tmp_path)
    cna = Source(code="cve_project", name="Synthetic CNA", category="vulnerability", adapter="cve_git")
    nvd = Source(code="nvd", name="Synthetic NVD", category="vulnerability", adapter="nvd_api_v2")
    session.add_all([cna, nvd])
    session.flush()
    entity = Vulnerability(canonical_cve=IDENTITY, status="active")
    session.add(entity)
    session.flush()

    def add(source, payload, *, processed=True, status="processed"):
        content = json.dumps(payload).encode()
        ref = raw.put(
            source_code=source.code, native_id=IDENTITY, content=content, content_type="application/json"
        )
        modified = payload.get("cveMetadata", {}).get("dateUpdated") or payload["cve"]["lastModified"]
        record = SourceRecord(
            source_id=source.id,
            native_id=IDENTITY,
            canonical_url="https://fixture.invalid/raw",
            raw_object_uri=ref.uri,
            content_hash=ref.sha256,
            content_type=ref.content_type,
            source_modified_at=datetime.fromisoformat(modified),
            first_seen_at=STAMP,
            parser_version="cve5-v1" if source.adapter == "cve_git" else "nvd-v1",
            processed=processed,
            status=status,
        )
        session.add(record)
        session.flush()
        session.add(
            FieldAssertion(
                vulnerability_id=entity.id,
                source_record_id=record.id,
                field_name="synthetic_link",
                value_json={"synthetic": True},
                source_name=source.code,
                extraction_method="parser",
            )
        )
        session.commit()
        return record

    cna_record = add(cna, cna_payload())
    nvd_payload = {
        "cve": {
            "id": IDENTITY,
            "published": STAMP.isoformat(),
            "lastModified": (STAMP + timedelta(days=1)).isoformat(),
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-20"}]}],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:synthetic:package:*:*:*:*:*:*:*:*",
                                }
                            ]
                        }
                    ]
                }
            ],
        }
    }
    nvd_record = add(nvd, nvd_payload)
    channel = SourceFact(
        id=cna.code, name=cna.name, kind="api", category="cve", base_url="https://fixture.invalid/cna"
    )
    options = dict(
        source=channel,
        source_record_ids=(cna_record.id,),
        raw_store=raw,
        store=store,
        require_quality=True,
        include_related_evidence=True,
    )
    return options, cna_record, nvd_record, nvd, nvd_payload, add


def load(options, reference):
    return DeliveryJob.model_validate_json(options["store"].read_review(*reference))


def test_discovers_complementary_source_and_accounts_for_each_field(session, setup):
    options, cna, nvd, *_ = setup
    ref = prepare_cves(session, **options)
    job = load(options, ref)
    assert len(job.batch.cves[0].assertions) == 2
    assert job.batch.cves[0].c_projection["cwe_ids"] == ["CWE-20"]
    assert datetime.fromisoformat(job.batch.cves[0].c_projection["modified_at"]) == STAMP
    assert len(job.batch.documents) == 1
    assert job.batch.documents[0].evidence.source_id == options["source"].id
    report = read_selection(options["store"], job.enrichment_selection)
    assert report["fields"] == field_dispositions(job.batch.cves)
    assert set(report["selected_record_ids"]) == {str(cna.id), str(nvd.id)}
    assert any(
        r["source_id"] == "nvd" and r["field"] == "cwe_ids" and r["disposition"] == "ADOPTED_OR_EQUAL"
        for r in report["fields"]
    )
    assert any(
        r["source_id"] == "nvd"
        and r["field"] == "modified_at"
        and r["disposition"] == "RETAINED_SOURCE_CLOCK_NOT_CANONICAL_IDENTITY"
        for r in report["fields"]
    )
    assert recompute_quality_report(options["store"], job)["state"] == "AUTOMATED_READY"
    assert recompute_quality_report(options["store"], job)["enrichment_utilization"]["denominator"] == 17
    assert audit_saved_job(options["store"], relative=ref[0], job_sha256=ref[1])["state"] == "AUTOMATED_READY"
    assert prepare_cves(session, **options) == ref


def test_selects_newest_and_retains_exclusion_of_old_seed(session, setup):
    options, _, old, source, payload, add = setup
    newer = json.loads(json.dumps(payload))
    newer["cve"]["lastModified"] = (STAMP + timedelta(days=2)).isoformat()
    head = add(source, newer)
    plan = select_related_records(session, (old.id,))
    assert str(head.id) in plan["selected_record_ids"] and str(old.id) not in plan["selected_record_ids"]
    assert (
        next(r for r in plan["records"] if r["record_id"] == str(old.id))["disposition"]
        == "OLDER_SOURCE_VERSION"
    )
    assert load(options, prepare_cves(session, **options)).batch.cves[
        0
    ].selected_nvd.modified_at == STAMP + timedelta(days=2)


@pytest.mark.parametrize("pending_status", ["stored", "quarantined"])
def test_unprocessed_related_evidence_blocks_instead_of_disappearing(session, setup, pending_status):
    options, _, _, source, payload, add = setup
    changed = json.loads(json.dumps(payload))
    changed["cve"]["lastModified"] = (STAMP + timedelta(days=2)).isoformat()
    add(source, changed, processed=False, status=pending_status)
    with pytest.raises(EvidenceSelectionError) as exc:
        prepare_cves(session, **options)
    report = read_selection(options["store"], SelectionBinding(report_sha256=exc.value.report_sha256))
    assert report["state"] == "REVIEW"
    assert any(r["disposition"] == "AWAITING_PROCESSING_OR_QUARANTINE_REVIEW" for r in report["records"])
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))


def test_same_version_different_content_is_not_arbitrarily_selected(session, setup):
    options, _, _, source, payload, add = setup
    changed = json.loads(json.dumps(payload))
    changed["cve"]["descriptions"] = [{"lang": "en", "value": "Conflicting bytes"}]
    add(source, changed)
    with pytest.raises(EvidenceSelectionError):
        prepare_cves(session, **options)
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))


def test_missing_same_target_cna_and_wrong_channel_are_explicit(session, setup):
    options, cna, nvd, source, _, _ = setup
    cna.processed = False
    session.commit()
    with pytest.raises(EvidenceSelectionError):
        prepare_cves(session, **options)
    cna.processed = True
    session.commit()
    wrong = {
        **options,
        "source": SourceFact(
            id=source.code,
            name=source.name,
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/nvd",
        ),
        "source_record_ids": (nvd.id,),
    }
    with pytest.raises(EvidenceSelectionError):
        prepare_cves(session, **wrong)


def test_nvd_cycle_can_explicitly_reuse_primary_channel(session, setup):
    options, _, nvd, source, _, _ = setup
    store = options["store"]
    receipt = store.write_json(
        "cycles/nvd.completed.json",
        {
            "target_sha256": "a" * 64,
            "source_code": source.code,
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": {"status": "completed"},
            "references_complete": True,
            "records": [
                {
                    "id": str(nvd.id),
                    "sha256": nvd.content_hash,
                    "status": "processed",
                    "processed": True,
                }
            ],
        },
    )
    ref = prepare_cycle_delivery(
        session,
        relative="cycles/nvd.completed.json",
        receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
        target_sha256="a" * 64,
        source=SourceFact(
            id=source.code,
            name=source.name,
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/nvd",
        ),
        delivery_source=options["source"],
        raw_store=options["raw_store"],
        store=store,
    )
    assert load(options, ref).batch.source.id == "cve_project"


def test_bound_selection_cannot_be_missing_changed_or_stripped(session, setup):
    options, *_ = setup
    job = load(options, prepare_cves(session, **options))
    store = options["store"]
    with pytest.raises(PermissionError):
        from pipeline.delivery import _verify_quality

        _verify_quality(store, job.model_copy(update={"enrichment_selection": None}), required=True)
    report = read_selection(store, job.enrichment_selection)
    report["selected_record_ids"] = []
    forged = job.model_copy(update={"enrichment_selection": retain_selection(store, report)})
    with pytest.raises(PermissionError):
        recompute_quality_report(store, forged)
    report = read_selection(store, job.enrichment_selection)
    report["fields"][0]["disposition"] = "FAKE_ALL_SUPPORTED"
    forged = job.model_copy(update={"enrichment_selection": retain_selection(store, report)})
    with pytest.raises(PermissionError):
        recompute_quality_report(store, forged)
    (store.review_root / "enrichment-selection" / f"{job.enrichment_selection.report_sha256}.json").unlink()
    with pytest.raises(OSError):
        recompute_quality_report(store, job)


def test_legacy_low_level_export_stays_unchanged_and_opt_in_is_checked(session, setup):
    options, *_ = setup
    legacy = {k: v for k, v in options.items() if k not in {"require_quality", "include_related_evidence"}}
    before = prepare_cves(session, **legacy)
    assert "enrichment_selection" not in json.loads(options["store"].read_review(*before))
    prepare_cves(session, **options)
    assert prepare_cves(session, **legacy) == before
    with pytest.raises(ValueError, match="checked"):
        prepare_cves(session, **legacy, include_related_evidence=True)


def test_fixture_related_source_is_accounted_for_but_never_used(session, setup):
    options, _, nvd_record, source, _, _ = setup
    source.config = {"test_data": True}
    session.commit()
    job = load(options, prepare_cves(session, **options))
    report = read_selection(options["store"], job.enrichment_selection)
    assert len(job.batch.cves[0].assertions) == 1
    assert (
        next(r for r in report["records"] if r["record_id"] == str(nvd_record.id))["disposition"]
        == "EXCLUDED_TEST_SOURCE"
    )


def test_corrupt_new_source_never_creates_partial_job(session, setup):
    from pathlib import Path

    options, _, nvd_record, _, _, _ = setup
    Path(nvd_record.raw_object_uri).write_bytes(b"corrupt synthetic raw")
    with pytest.raises(EvidenceSelectionError) as exc:
        prepare_cves(session, **options)
    report = read_selection(options["store"], SelectionBinding(report_sha256=exc.value.report_sha256))
    assert report["state"] == "REVIEW" and report["build_error_type"] == "RawEvidenceIntegrityError"
    assert not list(options["store"].review_root.glob("deliveries/*.job.json"))


def test_valid_publisher_cwe_difference_retains_union_and_bound_evidence(session, setup):
    options, cna_record, _, _, _, add = setup
    payload = cna_payload()
    payload["cveMetadata"]["dateUpdated"] = (STAMP + timedelta(days=3)).isoformat()
    payload["containers"]["cna"]["problemTypes"] = [
        {"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}
    ]
    add(session.get(Source, cna_record.source_id), payload)
    job = load(options, prepare_cves(session, **options))
    report = recompute_quality_report(options["store"], job)
    assert report["state"] == "AUTOMATED_READY"
    assert job.batch.cves[0].c_projection["cwe_ids"] == ["CWE-20", "CWE-79"]
    view = next(o for o in report["objects"] if o["scope"] == "cve")["cwe_classifications"]
    assert view["source_divergence"] is True
    assert {r["cwe_id"] for r in view["declarations"]} == {"CWE-20", "CWE-79"}
    assert all(r["evidence"]["raw_sha256"] for r in view["declarations"])
    assert job.enrichment_selection is not None

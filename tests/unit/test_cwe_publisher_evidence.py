"""Synthetic declaration evidence; no taxonomy verdicts, database or network."""

import copy

import pytest

from pipeline.delivery import DeliveryJob, QualityReviewRequired, _verify_quality, save_checked_job
from pipeline.enrich.cve import parse_cna, parse_nvd
from pipeline.enrich.cwe_evidence import context_from_raw
from pipeline.enrich.resolver import FactAssertion, cwe_classifications, resolve_cve
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import STAMP, batch_from, cna_payload, retain


def payload(*, adp="CWE-78", identity="CVE-2099-10001"):
    data = cna_payload()
    data["cveMetadata"]["cveId"] = identity
    cna = data["containers"]["cna"]
    cna["providerMetadata"] = {"orgId": "synthetic-cna", "shortName": "Synthetic CNA"}
    cna["problemTypes"] = [{"descriptions": [{"cweId": value} for value in ["CWE-20", "CWE-94"]]}]
    data["containers"]["adp"] = [
        {
            "providerMetadata": {"orgId": "synthetic-adp", "shortName": "Synthetic ADP"},
            "problemTypes": [{"descriptions": [{"cweId": adp}]}],
        }
    ]
    return data


def assertion(store, data, *, format="cna", enabled=True):
    raw, evidence = retain(
        store,
        data,
        source="synthetic_" + format,
        parser="pipeline-cna-patch-v2" if format == "cna" else "pipeline-nvd-v1",
    )
    fact = parse_cna(raw) if format == "cna" else parse_nvd(raw)
    return FactAssertion(
        fact=fact,
        evidence=evidence,
        cwe_context=context_from_raw(raw, format=format, evidence=evidence) if enabled else None,
    )


def test_distinct_cna_adp_ids_are_valid_and_raw_locatable(tmp_path):
    store = EvidenceStore(tmp_path)
    row = assertion(store, payload())
    record = resolve_cve((row,))
    result = cwe_classifications(record)
    assert result["state"] == "VALID_MULTI_SOURCE" and result["source_divergence"]
    assert record.c_projection["cwe_ids"] == ["CWE-20", "CWE-78", "CWE-94"]
    assert [r["role"] for r in result["declarations"]] == ["CNA", "CNA", "ADP"]
    assert result["declarations"][2]["provider_name"] == "Synthetic ADP"
    assert result["declarations"][2]["json_pointer"] == "/containers/adp/0/problemTypes/0/descriptions/0"
    assert all(r["evidence"]["raw_sha256"] == row.evidence.raw_sha256 for r in result["declarations"])
    assert audit_batch(store, batch_from(row), assess_utilization=True)["state"] == "AUTOMATED_READY"


def test_duplicate_id_keeps_both_providers(tmp_path):
    store = EvidenceStore(tmp_path)
    data = payload(adp="CWE-20")
    data["containers"]["cna"]["problemTypes"][0]["descriptions"] = [{"cweId": "CWE-20"}]
    record = resolve_cve((assertion(store, data),))
    result = cwe_classifications(record)
    assert record.c_projection["cwe_ids"] == ["CWE-20"]
    assert len(result["declarations"]) == 2
    assert not result["source_divergence"]


@pytest.mark.parametrize("fault", ["invalid_id", "missing_provider"])
def test_invalid_adp_is_rejected_while_valid_declarations_remain(tmp_path, fault):
    store = EvidenceStore(tmp_path)
    data = payload(adp="CWE-invalid" if fault == "invalid_id" else "CWE-78")
    if fault == "missing_provider":
        data["containers"]["adp"][0]["providerMetadata"] = {}
    row = assertion(store, data)
    result = cwe_classifications(resolve_cve((row,)))
    assert result["state"] == "INVALID_ASSERTION"
    assert {"CWE-20", "CWE-94"} <= set(result["normalized_cwe_ids"])
    assert audit_batch(store, batch_from(row))["state"] == "REJECT"


def test_nvd_secondary_is_retained_as_declared_not_assumed_adp(tmp_path):
    store = EvidenceStore(tmp_path)
    cna = assertion(store, payload())
    nvd = assertion(
        store,
        {
            "cve": {
                "id": cna.fact.cve_id,
                "lastModified": STAMP.isoformat(),
                "weaknesses": [
                    {
                        "source": "synthetic-secondary",
                        "type": "Secondary",
                        "description": [{"value": "CWE-78"}],
                    }
                ],
            }
        },
        format="nvd",
    )
    result = cwe_classifications(resolve_cve((cna, nvd)))
    row = next(r for r in result["declarations"] if r["provider_id"] == "synthetic-secondary")
    assert row["role"] == "NVD_WEAKNESS" and row["source_type"] == "Secondary"
    assert audit_batch(store, batch_from(cna, nvd), scoped_sources=True)["state"] == "AUTOMATED_READY"


@pytest.mark.parametrize("mutation", ["cwe_id", "provider_name", "json_pointer"])
def test_invented_adp_declaration_and_provider_changes_are_rejected(tmp_path, mutation):
    store = EvidenceStore(tmp_path)
    row = assertion(store, payload())
    claims = copy.deepcopy(row.cwe_context.declarations)
    claims[-1][mutation] = {
        "cwe_id": "CWE-999",
        "provider_name": "Invented publisher",
        "json_pointer": "/invented",
    }[mutation]
    forged = row.model_copy(
        update={"cwe_context": row.cwe_context.model_copy(update={"declarations": claims})}
    )
    report = audit_batch(store, batch_from(forged))
    assert report["state"] == "REJECT"
    assert any(i["code"] == "CWE_DECLARATIONS_DIFFER_FROM_RAW" for i in report["issues"])


def test_five_cve_job_accepts_valid_difference_and_refuses_real_error_atomically(tmp_path):
    store = EvidenceStore(tmp_path)
    rows = tuple(
        assertion(store, payload(adp="CWE-78" if i == 2 else "CWE-20", identity=f"CVE-2099-1000{i}"))
        for i in range(5)
    )
    batch = batch_from(rows[0]).model_copy(update={"cves": tuple(resolve_cve((r,)) for r in rows)})
    report = audit_batch(store, batch)
    assert report["state"] == "AUTOMATED_READY"
    assert all(o["state"] == "AUTOMATED_READY" for o in report["objects"])
    path, digest = save_checked_job(store, DeliveryJob(batch=batch, document_versions=()))
    job = DeliveryJob.model_validate_json(store.read_review(path, digest))
    assert len(job.batch.cves) == 5
    _verify_quality(store, job, required=True)
    stripped = job.batch.cves[2].assertions[0].model_copy(update={"cwe_context": None})
    changed = job.batch.cves[2].model_copy(update={"assertions": (stripped,)})
    altered = job.model_copy(
        update={
            "batch": job.batch.model_copy(
                update={"cves": (*job.batch.cves[:2], changed, *job.batch.cves[3:])}
            )
        }
    )
    with pytest.raises((ValueError, PermissionError)):
        _verify_quality(store, altered, required=True)
    invalid = assertion(store, payload(adp="bad-id", identity="CVE-2099-10002"))
    bad_batch = batch.model_copy(update={"cves": (*batch.cves[:2], resolve_cve((invalid,)), *batch.cves[3:])})
    report = audit_batch(store, bad_batch)
    assert report["state"] == "REJECT"
    assert sum(o["state"] == "AUTOMATED_READY" for o in report["objects"]) == 4
    with pytest.raises(QualityReviewRequired):
        save_checked_job(store, DeliveryJob(batch=bad_batch, document_versions=()))


def test_legacy_assertions_keep_default_bytes_and_cna_priority(tmp_path):
    store = EvidenceStore(tmp_path)
    row = assertion(store, payload(), enabled=False)
    assert "cwe_context" not in row.model_dump(mode="json")
    assert resolve_cve((row,)).c_projection["cwe_ids"] == ["CWE-20", "CWE-94"]

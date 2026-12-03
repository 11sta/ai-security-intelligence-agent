"""Processing observations cannot manufacture atomic admission or source truth."""

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evaluation.processing import _packed_path, build_ledger, capture_snapshot, write_bundle


def fixture_data():
    manifest = {
        "pack_sha256": "pack",
        "samples": [
            {
                "sample_id": "S",
                "cve_id": "CVE-2026-1234",
                "job_relative_path": "jobs/j.json",
                "evidence_sha256": ["h"],
            }
        ],
    }
    record = {
        "id": "R",
        "content_hash": "h",
        "native_id": "CVE-2026-1234",
        "parser_version": "v1",
        "processed": True,
        "status": "processed",
    }
    snapshot = {
        "pack_sha256": "pack",
        "tables": {
            "source_records": [record],
            "vulnerabilities": [{"canonical_cve": "CVE-2026-1234", "id": "V", "entity_version": 9}],
            "field_assertions": [],
            "risk_metrics": [],
            "a_documents": [],
        },
    }
    predictions = [{"sample_id": "S", "field": "title", "raw_sha256": "h", "admitted": True}]
    jobs = {
        "jobs/j.json": {"quality_gate": {"state": "PASS"}, "enrichment_selection": {"report_sha256": "r"}}
    }
    reports = {
        "r": {"fields": [{"cve_id": "CVE-2026-1234", "field": "title", "disposition": "ADOPTED_OR_EQUAL"}]}
    }
    return manifest, predictions, snapshot, jobs, reports


def test_saved_projection_and_processed_are_not_fact_admission():
    rows = build_ledger(*fixture_data())
    assert rows[0]["admitted"] is None
    assert rows[0]["saved_field_dispositions"][0]["disposition"] == "ADOPTED_OR_EQUAL"
    assert rows[0]["entity_version_at_snapshot"] == 9
    assert rows[0]["persistence_state"] == "EXACT_SOURCE_VERSION_FOUND"


def test_other_source_version_does_not_substitute():
    args = fixture_data()
    args[2]["tables"]["source_records"][0]["content_hash"] = "newer"
    row = build_ledger(*args)[0]
    assert row["source_record_ids"] == []
    assert row["persistence_state"] == "SOURCE_VERSION_NOT_FOUND"


def test_missing_hash_is_unknown_not_sample_fallback():
    args = fixture_data()
    args[1][0].pop("raw_sha256")
    row = build_ledger(*args)[0]
    assert row["source_record_ids"] == []
    assert row["source_binding"] == "UNKNOWN_NO_SOURCE_HASH"


def test_snapshot_pack_mismatch_rejected():
    args = fixture_data()
    args[2]["pack_sha256"] = "other"
    with pytest.raises(ValueError, match="mismatch"):
        build_ledger(*args)


@pytest.mark.parametrize(
    "url",
    [
        "sqlite://",
        "postgresql+psycopg://x@127.0.0.1:25434/aisi",
        "postgresql+psycopg://x@example.com:25432/cp_monitor_20261018",
    ],
)
def test_unknown_target_rejected_before_connect(url):
    with pytest.raises(ValueError, match="confirmed"):
        capture_snapshot(url, {})


def test_bundle_hashes_and_no_overwrite(tmp_path):
    output = tmp_path / "bundle"
    receipt = write_bundle(output, {"snapshot": "one"}, [{"admitted": None}], {})
    for name, digest in receipt["artifacts"].items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest
    assert json.loads((output / "processing_ledger.jsonl").read_text())["admitted"] is None
    with pytest.raises(FileExistsError):
        write_bundle(output, {}, [], {})


def test_pack_path_escape(tmp_path: Path):
    with pytest.raises(ValueError, match="escapes"):
        _packed_path(tmp_path, "../outside")


def test_document_raw_binding_uses_source_record_not_normalized_hash():
    manifest, _, snapshot, _, reports = fixture_data()
    manifest["samples"][0].update(cve_id=None, doc_external_id="paper-one")
    record = snapshot["tables"]["source_records"][0]
    record["source_id"] = "source-uuid"
    snapshot["tables"]["a_sources"] = [{"id": "source-uuid", "code": "arxiv_ai_security"}]
    snapshot["tables"]["a_documents"] = [
        {
            "id": "D1",
            "native_id": "paper-one",
            "source_id": "source-uuid",
            "source_record_id": "R",
            "content_hash": "normalized-not-raw",
        },
        {
            "id": "D2",
            "native_id": "paper-two",
            "source_id": "source-uuid",
            "source_record_id": "R",
            "content_hash": "other-normalized",
        },
    ]
    jobs = {
        "jobs/j.json": {
            "batch": {
                "documents": [{"external_id": "paper-one", "evidence": {"source_id": "arxiv_ai_security"}}]
            }
        }
    }
    prediction = [{"sample_id": "S", "field": "title", "raw_sha256": "h"}]
    row = build_ledger(manifest, prediction, snapshot, jobs, reports)[0]
    assert [d["id"] for d in row["persisted_documents"]] == ["D1"]
    assert row["document_binding"] == "EXACT_SOURCE_VERSION_FOUND"
    assert row["admitted"] is None

    record["content_hash"] = "different-snapshot"
    row = build_ledger(manifest, prediction, snapshot, jobs, reports)[0]
    assert row["persisted_documents"] == []
    assert [d["id"] for d in row["alternate_source_documents"]] == ["D1"]
    assert row["document_binding"] == "OTHER_SOURCE_SNAPSHOT_REQUIRES_REPARSE"
    assert row["admitted"] is None

    snapshot["tables"]["a_sources"][0]["code"] = "other-source"
    row = build_ledger(manifest, prediction, snapshot, jobs, reports)[0]
    assert row["persisted_documents"] == row["alternate_source_documents"] == []
    assert row["document_binding"] == "DOCUMENT_NOT_MATCHED"

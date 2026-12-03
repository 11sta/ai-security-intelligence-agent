"""Audit integrity and current-policy drift stay distinct; no gate is relaxed."""

import json

import pytest

import scripts.check_epss_binding as audit
from pipeline.delivery import prepare_documents
from tests.unit.test_persistent_quality import paper
from tests.unit.test_persistent_quality import session as session


def setup_audit(db, root, monkeypatch, *, checked=True):
    source, _, doc, raw, store = paper(db, root)
    path, fingerprint = prepare_documents(
        db, source=source, document_ids=(doc.id,), raw_store=raw, store=store, require_quality=checked
    )
    monkeypatch.setattr(audit, "ROOT", root)
    monkeypatch.setattr(audit, "DELIVERIES", store.review_root / "deliveries")
    return path, fingerprint, store


def test_audit_checks_original_hashes_and_current_match(session, tmp_path, monkeypatch):
    _, fingerprint, _ = setup_audit(session, tmp_path, monkeypatch)
    result = audit.check(job=fingerprint + ".job.json")
    row = result["jobs"][0]
    assert result["all_match"] is True
    assert row["assessment"] == "CURRENT_REPORT_MATCH"
    assert row["job_hash_verified"] and row["retained_report_hash_verified"]
    assert row["payload_binding_match"] and row["issue_counts"] == {}


def test_raw_failure_reports_cause_without_rewriting_old_approval(session, tmp_path, monkeypatch):
    path, fingerprint, store = setup_audit(session, tmp_path, monkeypatch)
    job_before = store.read_review(path, fingerprint)
    job = json.loads(job_before)
    gate = job["quality_gate"]
    report_path = (
        store.review_root / "quality" / gate["report_sha256"][:2] / (gate["report_sha256"] + ".json")
    )
    report_before = report_path.read_bytes()
    raw_path = next(store.raw_root.glob("*/*.bin"))
    raw_path.write_bytes(b"synthetic deliberately corrupted raw")
    result = audit.check()
    row = result["jobs"][0]
    assert result["all_match"] is False and row["match"] is False
    assert row["assessment"] == "CURRENT_RECHECK_REJECTS"
    assert row["retained_state"] == "AUTOMATED_READY" and row["state"] == "REJECT"
    assert row["payload_binding_match"] is True
    assert row["issue_counts"] == {"DOCUMENT_RAW_UNAVAILABLE_OR_INVALID": 1}
    assert store.read_review(path, fingerprint) == job_before
    assert report_path.read_bytes() == report_before


@pytest.mark.parametrize("object", ["job", "report"])
def test_audit_refuses_changed_content_addressed_artifacts(session, tmp_path, monkeypatch, object):
    path, fingerprint, store = setup_audit(session, tmp_path, monkeypatch)
    target = store.review_root / path
    if object == "report":
        gate = json.loads(target.read_bytes())["quality_gate"]
        target = store.review_root / "quality" / gate["report_sha256"][:2] / (gate["report_sha256"] + ".json")
    target.write_bytes(target.read_bytes() + b" ")
    with pytest.raises(ValueError, match="hash mismatch"):
        audit.check(job=fingerprint + ".job.json")


def test_legacy_unbound_job_is_not_labelled_current_checked(session, tmp_path, monkeypatch):
    _, fingerprint, _ = setup_audit(session, tmp_path, monkeypatch, checked=False)
    row = audit.check(job=fingerprint + ".job.json")["jobs"][0]
    assert row["bound"] is False and row["assessment"] == "UNBOUND_LEGACY_NOT_CHECKED"
    assert "match" not in row and "state" not in row


@pytest.mark.parametrize("path", ["../outside.job.json", "/outside.job.json", "not-a-hash.job.json"])
def test_explicit_audit_job_stays_in_its_content_addressed_directory(path):
    with pytest.raises(ValueError, match="filename"):
        audit.check(job=path)

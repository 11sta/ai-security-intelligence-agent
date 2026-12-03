"""Synthetic local evidence only: never human labels, network or a C database."""

import hashlib
import json
import os
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.delivery import DeliveryJob, save_job
from pipeline.enrich.cve import CveFact, parse_cna, parse_nvd
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.github_patch import parse_github_patch
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact, batch_digest
from pipeline.quality import audit_batch, audit_saved_job
from pipeline.quality_cli import main
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

STAMP = datetime(2026, 1, 1, tzinfo=UTC)
IDENTITY = "CVE-2026-12345"


def retain(store, content, *, source="cna_source", parser=CNA_PROJECTION_PARSER):
    raw = json.dumps(content).encode()
    _, digest = store.put_raw(raw)
    return raw, Evidence(
        source_id=source,
        raw_sha256=digest,
        captured_at=STAMP,
        parser_version=parser,
        locator="https://fixture.invalid/raw",
    )


def cna_payload(*, cpes=False):
    product = {
        "vendor": "synthetic",
        "product": "package",
        "versions": [{"status": "affected", "version": "<3.14.0"}],
    }
    if cpes:
        product["cpes"] = ["cpe:2.3:a:synthetic:package:*:*:*:*:*:*:*:*"]
    return {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": IDENTITY, "state": "PUBLISHED", "dateUpdated": STAMP.isoformat()},
        "containers": {
            "cna": {
                "title": "Synthetic title",
                "descriptions": [{"lang": "en", "value": "This issue is fixed in 0.8.0."}],
                "affected": [product],
            }
        },
    }


def batch_from(*assertions, documents=(), source="vllm_vendor"):
    return DeliveryBatch(
        source=SourceFact(
            id=source,
            name="Synthetic local test input",
            kind="api",
            category="advisory",
            base_url="https://fixture.invalid/source",
        ),
        documents=documents,
        cves=(resolve_cve(tuple(assertions)),) if assertions else (),
    )


def cna_batch(store, *, cpes=False):
    raw, evidence = retain(store, cna_payload(cpes=cpes))
    return batch_from(FactAssertion(fact=parse_cna(raw), evidence=evidence))


def field(report, name, *, scope="cve"):
    return next(
        f for row in report["objects"] if row["scope"] == scope for f in row["fields"] if f["field"] == name
    )


def advisory(store):
    payload = [
        {
            "ghsa_id": "GHSA-2222-3333-4444",
            "state": "published",
            "html_url": "https://github.com/vllm-project/vllm/security/advisories/GHSA-2222-3333-4444",
            "summary": "Synthetic GH title",
            "description": "Synthetic GH body",
            "cve_id": IDENTITY,
            "published_at": STAMP.isoformat(),
            "updated_at": STAMP.isoformat(),
        }
    ]
    raw, evidence = retain(store, payload, source="vllm_vendor", parser="pipeline-review-v1")
    evidence = evidence.model_copy(update={"locator": SOURCES["vllm_vendor"].endpoint.url})
    return parse_advisories(raw, repository="vllm-project/vllm", evidence=evidence)[0]


def test_cna_raw_recheck_preserves_unknowns_and_prerelease(tmp_path):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    before = batch_digest(batch)
    report = audit_batch(store, batch)
    assert report["state"] == "AUTOMATED_READY"
    assert field(report, "kev_listed")["reason"] == "CATALOG_NOT_CHECKED"
    assert field(report, "cpe_matches")["reason"] == "NVD_NOT_PROVIDED"
    assert "PRERELEASE_NOT_PROMOTED" in field(report, "fixed_versions")["reason"]
    assert batch.cves[0].c_projection["fixed_versions"] == ["package: 0.8.0"]
    assert report["human_quality"] is None and report["publisher_authenticity_verified"] is False
    assert report["database_written"] is False and batch_digest(batch) == before


def test_cna_declared_cpe_reason_is_not_blame_nvd(tmp_path):
    store = EvidenceStore(tmp_path)
    report = audit_batch(store, cna_batch(store, cpes=True))
    cpe = field(report, "cpe_matches")
    assert cpe["status"] == "UNKNOWN"
    assert cpe["reason"] == "CNA_DECLARED_CPE_NOT_MAPPED_BY_CURRENT_PARSER"
    assert report["state"] == "AUTOMATED_READY"


def test_github_prerelease_and_cna_range_conflict_keep_separate_evidence(tmp_path):
    store = EvidenceStore(tmp_path)
    cna = cna_batch(store).cves[0].assertions[0]
    payload = {
        "cve_id": IDENTITY,
        "ghsa_id": "GHSA-2222-3333-4444",
        "withdrawn_at": None,
        "updated_at": STAMP.isoformat(),
        "vulnerabilities": [
            {"package": {"name": "package", "ecosystem": "pip"}, "first_patched_version": "3.13.0rc0"}
        ],
    }
    raw, evidence = retain(store, payload, source="github", parser="pipeline-github-patch-v1")
    fact = parse_github_patch(raw, cve_id=IDENTITY, ghsa_id=payload["ghsa_id"])
    batch = batch_from(cna, FactAssertion(fact=fact, evidence=evidence))
    report = audit_batch(store, batch)
    assert report["state"] == "REVIEW"
    assert field(report, "fixed_versions")["evidence_indices"] == [1]
    assert field(report, "fixed_versions")["status"] == "CONFLICT_RETAINED"
    assert batch.cves[0].c_projection["fixed_versions"] == ["package: 3.13.0rc0"]
    assert "<3.14.0" in batch.cves[0].c_projection["affected_versions"][0]
    assert field(report, "title")["evidence_indices"] == [0]


@pytest.mark.parametrize("member", [True, False])
def test_kev_history_is_not_a_real_world_exploitation_verdict(tmp_path, member):
    store = EvidenceStore(tmp_path)
    cna = cna_batch(store).cves[0].assertions[0]
    raw, evidence = retain(
        store,
        {
            "catalogVersion": "historical-v1",
            "dateReleased": "2026-01-01T00:00:00Z",
            "count": int(member),
            "vulnerabilities": [{"cveID": IDENTITY}] if member else [],
        },
        source="kev",
        parser="pipeline-kev-catalog-v2",
    )
    fact = CveFact(
        cve_id=IDENTITY,
        authority="KEV",
        kev_listed=member,
        kev_catalog_version="historical-v1",
        kev_released_at=STAMP,
    )
    report = audit_batch(store, batch_from(cna, FactAssertion(fact=fact, evidence=evidence)))
    assert report["state"] == "AUTOMATED_READY"
    assert field(report, "kev_listed")["evidence_indices"] == [1]
    assert "NOT_REAL_WORLD_EXPLOIT_STATUS" in field(report, "kev_listed")["reason"]


def test_document_and_dossier_provenance_are_separate(tmp_path):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store).model_copy(update={"documents": (advisory(store),)})
    report = audit_batch(store, batch)
    assert report["state"] == "AUTOMATED_READY"
    assert [(r["scope"], r["evidence"][0]["source_id"]) for r in report["objects"]] == [
        ("document", "vllm_vendor"),
        ("cve", "cna_source"),
    ]
    assert field(report, "title", scope="document")["status"] == "SUPPORTED"
    assert field(report, "modified_at")["evidence_indices"] == [0]


def test_legacy_ambiguous_gh_cna_metadata_requires_review(tmp_path):
    store = EvidenceStore(tmp_path)
    doc = advisory(store).model_copy(update={"metadata": {"field_provenance": {"title": "CNA"}}})
    report = audit_batch(store, cna_batch(store).model_copy(update={"documents": (doc,)}))
    assert report["state"] == "REVIEW"
    assert any("UNSCOPED" in r["code"] for r in report["issues"])


@pytest.mark.parametrize(
    "fault", [None, "source_id", "raw_sha256", "source_url", "captured_at", "scope", "json_pointer"]
)
def test_approved_object_scoped_v2_is_recognized_and_wrong_evidence_rejected(tmp_path, fault):
    store = EvidenceStore(tmp_path)
    doc = advisory(store)
    trace = {
        "source_id": doc.evidence.source_id,
        "raw_sha256": doc.evidence.raw_sha256,
        "source_url": doc.evidence.locator,
        "captured_at": STAMP.isoformat(),
        "publisher": "GitHub Advisory Database",
    }
    provenance = {
        "schema_version": "object-scoped-v2",
        "document_fields": {
            "title": {**trace, "json_pointer": "/0/summary"},
            "body_text": {**trace, "json_pointer": "/0/description"},
        },
        "dossier_fields": {"title": {"object_scope": "cves", "cve_id": IDENTITY, "authority": "CNA"}},
    }
    if fault == "scope":
        provenance["dossier_fields"]["title"]["object_scope"] = "documents"
    elif fault:
        provenance["document_fields"]["title"][fault] = "synthetic-wrong-value"
    doc = doc.model_copy(update={"metadata": {**doc.metadata, "field_provenance": provenance}})
    report = audit_batch(store, cna_batch(store).model_copy(update={"documents": (doc,)}))
    assert report["state"] == ("AUTOMATED_READY" if fault is None else "REJECT")


@pytest.mark.parametrize("change", [{"title": "wrong"}, {"body_kind": "abstract"}, {"author": "invented"}])
def test_document_factual_or_scope_changes_are_rejected(tmp_path, change):
    store = EvidenceStore(tmp_path)
    doc = advisory(store).model_copy(update=change)
    report = audit_batch(store, batch_from(documents=(doc,)))
    assert report["state"] == "REJECT"


def test_unresolved_mentions_are_not_silent_join_losses(tmp_path):
    store = EvidenceStore(tmp_path)
    report = audit_batch(store, batch_from(documents=(advisory(store),)))
    assert report["state"] == "REVIEW"
    assert any(r["code"] == "MENTION_DOSSIER_NOT_IN_BATCH_REQUIRES_TARGET_CHECK" for r in report["issues"])


@pytest.mark.parametrize("fault", ["missing", "corrupt", "copied_projection", "unknown_parser"])
def test_fail_closed_evidence_and_unsupported_parser(tmp_path, fault):
    store = EvidenceStore(tmp_path)
    batch = cna_batch(store)
    row = batch.cves[0].assertions[0]
    if fault in {"missing", "corrupt"}:
        digest = row.evidence.raw_sha256
        raw_path = store.raw_root / digest[:2] / (digest + ".bin")
        if fault == "missing":
            raw_path.unlink()
        else:
            raw_path.write_bytes(b"synthetic corruption")
    elif fault == "copied_projection":
        batch = batch.model_copy(
            update={"cves": (batch.cves[0].model_copy(update={"c_projection": {"title": "forged"}}),)}
        )
    else:
        row = row.model_copy(
            update={"evidence": row.evidence.model_copy(update={"parser_version": "unknown-v1"})}
        )
        batch = batch_from(row)
    report = audit_batch(store, batch)
    assert report["state"] == ("REVIEW" if fault == "unknown_parser" else "REJECT")


def test_conflicting_publishers_are_retained_not_averaged(tmp_path):
    store = EvidenceStore(tmp_path)
    cna = cna_batch(store).cves[0].assertions[0]
    payload = {
        "cve": {
            "id": IDENTITY,
            "lastModified": STAMP.isoformat(),
            "weaknesses": [{"description": [{"value": "CWE-79"}]}],
        }
    }
    raw, evidence = retain(store, payload, source="nvd", parser="pipeline-nvd-v1")
    nvd = FactAssertion(fact=parse_nvd(raw), evidence=evidence)
    # Real CNA input supplies a different CWE, not an unverified edited fact.
    payload = cna_payload()
    payload["containers"]["cna"]["problemTypes"] = [{"descriptions": [{"cweId": "CWE-89"}]}]
    raw, evidence = retain(store, payload)
    cna = FactAssertion(fact=parse_cna(raw), evidence=evidence)
    batch = batch_from(cna, nvd)
    report = audit_batch(store, batch)
    assert report["state"] == "REVIEW"
    assert field(report, "cwe_ids")["status"] == "CONFLICT_RETAINED"
    assert batch.cves[0].c_projection["cwe_ids"] == ["CWE-89"]


def test_same_publisher_old_version_is_not_cross_publisher_conflict(tmp_path):
    store = EvidenceStore(tmp_path)
    old = cna_batch(store).cves[0].assertions[0]
    payload = cna_payload()
    payload["cveMetadata"]["dateUpdated"] = "2026-01-02T00:00:00+00:00"
    payload["containers"]["cna"]["title"] = "Synthetic updated title"
    raw, evidence = retain(store, payload)
    newer = FactAssertion(fact=parse_cna(raw), evidence=evidence)
    report = audit_batch(store, batch_from(old, newer))
    assert report["state"] == "AUTOMATED_READY"
    assert field(report, "title")["evidence_indices"] == [1]
    assert report["objects"][0]["evidence"][0]["authority"] == "CNA"


def test_saved_job_report_is_bound_immutable_and_no_write_authority(tmp_path):
    store = EvidenceStore(tmp_path)
    job = DeliveryJob(batch=cna_batch(store), document_versions=())
    relative, digest = save_job(store, job)
    before = store.read_review(relative, digest)
    result = audit_saved_job(store, relative=relative, job_sha256=digest)
    again = audit_saved_job(store, relative=relative, job_sha256=digest)
    assert result == again and result["state"] == "AUTOMATED_READY"
    assert store.read_review(relative, digest) == before
    report = json.loads(store.read_review(result["output"], result["report_sha256"]))
    assert report["job_sha256"] == digest and report["human_quality"] is None
    assert hashlib.sha256(before).hexdigest() == digest
    with pytest.raises(ValueError, match="path"):
        audit_saved_job(store, relative="../escape", job_sha256=digest)


def test_cli_default_refuses_and_check_is_side_effect_free(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["quality"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    monkeypatch.setattr("sys.argv", ["quality", "--check"])
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["human_quality"] is None
    assert list(tmp_path.iterdir()) == []


def test_quality_import_does_not_load_c_or_create_files(tmp_path):
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(root)
    code = (
        "import sys,pathlib; import pipeline.quality,pipeline.quality_cli; "
        "assert not any(n=='app' or n.startswith('app.') or n=='shared' or n.startswith('shared.') "
        "for n in sys.modules); assert list(pathlib.Path.cwd().iterdir())==[]"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, timeout=20, check=False
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")

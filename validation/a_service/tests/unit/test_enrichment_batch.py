"""Synthetic retained evidence only; no requests, SQL, human labels or real batch."""

import hashlib
import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import DocumentFact, Evidence
from pipeline.enrich.batch import (
    EnrichmentPlan,
    RawReference,
    StructuredReference,
    enrich_plan,
    process_enrichment_plan,
)
from pipeline.enrich.cve import parse_kev_catalog
from pipeline.ingest import DeliveryBatch, SourceFact, prepare_delivery
from pipeline.storage import EvidenceStore
from pipeline.worker import main


def retained(store, content, source):
    relative, digest = store.put_raw(content)
    return RawReference(
        raw_relative=relative,
        evidence=Evidence(
            source_id=source,
            raw_sha256=digest,
            captured_at=datetime(2026, 3, 1, tzinfo=UTC),
            parser_version="synthetic-capture-v1",
            locator=f"https://fixture.invalid/{source}",
        ),
    )


def example(store):
    cna = {
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": "CVE-2026-12345",
            "state": "PUBLISHED",
            "dateUpdated": "2026-01-01T00:00:00Z",
        },
        "containers": {
            "cna": {
                "title": "Synthetic CNA identity",
                "descriptions": [{"lang": "en", "value": "Synthetic description"}],
            }
        },
    }
    nvd = {
        "cve": {
            "id": "CVE-2026-12345",
            "lastModified": "2026-02-01T00:00:00Z",
            "weaknesses": [{"description": [{"value": "CWE-79"}]}],
        }
    }
    first = retained(store, json.dumps(cna).encode(), "synthetic_cna")
    second = retained(store, json.dumps(nvd).encode(), "synthetic_nvd")
    paper = retained(store, b"Synthetic retained article snapshot", "synthetic_paper")
    document = DocumentFact(
        external_id="synthetic-document",
        doc_type="paper",
        title="Synthetic paper",
        body_text="Synthetic discussion of CVE-2026-12345 and CVE-2026-67890",
        body_kind="abstract",
        url="https://fixture.invalid/paper",
        evidence=paper.evidence,
        cve_ids=("CVE-2026-12345", "CVE-2026-67890"),
    )
    source = SourceFact(
        id="synthetic_paper",
        name="Synthetic paper source",
        kind="api",
        category="paper",
        base_url="https://fixture.invalid/api",
    )
    kev = retained(
        store,
        json.dumps(
            {
                "catalogVersion": "synthetic-v1",
                "count": 1,
                "vulnerabilities": [{"cveID": "CVE-2026-12345"}],
            }
        ).encode(),
        "synthetic_kev",
    )
    epss = retained(
        store,
        b"#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\nCVE-2026-12345,0.25,0.8\n",
        "synthetic_epss",
    )
    return EnrichmentPlan(
        source=source,
        documents=(document,),
        structured=(
            StructuredReference(**first.model_dump(), format="cna"),
            StructuredReference(**second.model_dump(), format="nvd"),
        ),
        kev=kev,
        epss=epss,
    )


def test_enrichment_composes_real_bytes_and_preserves_cna_identity_and_missing(tmp_path):
    store = EvidenceStore(tmp_path)
    result = enrich_plan(store, example(store))
    assert len(result["c_documents"]) == 1 and len(result["c_cves"]) == 1
    cve = result["c_cves"][0]
    assert cve["title"] == "Synthetic CNA identity"
    assert cve["modified_at"].startswith("2026-01-01")
    assert cve["cwe_ids"] == ["CWE-79"] and cve["kev_listed"] is True
    assert "epss" not in cve and result["epss_private"][0]["fact"]["score"] == 0.25
    assert result["epss_missing"] == result["unresolved_mentions"] == ["CVE-2026-67890"]
    assert result["kev_catalog_version"] == "synthetic-v1"
    assert result["human_approval"] is None and not result["provenance_verified"]
    assert not result["database_written"] and not result["index_triggered"]
    assert result["committed_cursor"] is None
    batch = DeliveryBatch.model_validate(result["delivery_batch"])
    assert prepare_delivery(batch)["batch_sha256"] == result["batch_sha256"]
    assert batch.cves[0].assertions[0].evidence.parser_version == "pipeline-cna-patch-v2"


def test_no_structured_evidence_does_not_invent_mentioned_dossiers(tmp_path):
    store = EvidenceStore(tmp_path)
    plan = example(store).model_copy(update={"structured": ()})
    result = enrich_plan(store, plan)
    assert result["c_cves"] == [] and len(result["epss_private"]) == 1
    assert result["unresolved_mentions"] == ["CVE-2026-12345", "CVE-2026-67890"]


def test_enrichment_cli_never_imports_c_runtime_or_calls_writer(tmp_path, monkeypatch, capsys):
    store = EvidenceStore(tmp_path)
    plan = example(store)
    path = store.write_json("plans/synthetic.json", plan.model_dump(mode="json"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.chdir(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("offline compiler imported C runtime")

    monkeypatch.setattr("pipeline.ingest.importlib.import_module", forbidden)
    assert main(["--enrich-plan", "plans/synthetic.json", "--enrich-plan-sha256", digest]) == 0
    output = json.loads(capsys.readouterr().out)
    assert not output["database_written"] and "AWAITING" in output["status"]
    result = json.loads((store.review_root / output["output"]).read_bytes())
    assert result["plan_sha256"] == digest and result["human_approval"] is None
    with pytest.raises(FileExistsError):
        process_enrichment_plan(store, relative="plans/synthetic.json", plan_sha256=digest)


def test_damaged_raw_prevents_any_successful_enrichment_file(tmp_path):
    store = EvidenceStore(tmp_path)
    plan = example(store)
    reference = plan.structured[0]
    (store.raw_root / reference.raw_relative).write_bytes(b"synthetic corruption")
    path = store.write_json("plans/damaged.json", plan.model_dump(mode="json"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="hash mismatch"):
        process_enrichment_plan(store, relative="plans/damaged.json", plan_sha256=digest)
    assert list(store.review_root.glob("enrichment/*.attempt.json"))
    assert not list(store.review_root.glob("enrichment/*.review.json"))


def test_plan_tamper_and_path_escape_never_generate_success(tmp_path):
    store = EvidenceStore(tmp_path)
    plan = example(store)
    store.write_json("plans/valid.json", plan.model_dump(mode="json"))
    with pytest.raises(ValueError, match="review hash mismatch"):
        process_enrichment_plan(store, relative="plans/valid.json", plan_sha256="0" * 64)
    with pytest.raises(ValueError, match="unsafe evidence path"):
        process_enrichment_plan(store, relative="../secret", plan_sha256="1" * 64)
    assert not list(store.review_root.glob("enrichment/*.review.json"))


def test_enrichment_refuses_fixture_delivery_and_cross_source_identity(tmp_path):
    store = EvidenceStore(tmp_path)
    plan = example(store)
    with pytest.raises(ValueError, match="synthetic evidence forbidden"):
        enrich_plan(
            store,
            plan.model_copy(
                update={"documents": (plan.documents[0].model_copy(update={"synthetic": True}),)}
            ),
        )
    with pytest.raises(ValueError, match="document/source identity mismatch"):
        enrich_plan(
            store,
            plan.model_copy(update={"source": plan.source.model_copy(update={"id": "wrong"})}),
        )


def test_supplements_are_unknown_when_not_checked_and_empty_plans_refuse(tmp_path):
    store = EvidenceStore(tmp_path)
    plan = example(store).model_copy(update={"kev": None, "epss": None})
    result = enrich_plan(store, plan)
    assert "kev_listed" not in result["c_cves"][0]
    assert result["epss_missing"] is None and result["epss_private"] == []
    with pytest.raises(ValueError, match="no empty success"):
        enrich_plan(store, plan.model_copy(update={"documents": (), "structured": ()}))


def test_kev_catalog_uses_registration_budget_and_rejects_boolean_count():
    payload = {
        "catalogVersion": "synthetic-v1",
        "count": 0,
        "vulnerabilities": [],
        "padding": "x" * 4_100_000,
    }
    assert parse_kev_catalog(json.dumps(payload).encode()).members == ()
    payload["padding"] = "x" * 6_000_000
    with pytest.raises(ValueError, match="response size"):
        parse_kev_catalog(json.dumps(payload).encode())
    payload = {
        "catalogVersion": "synthetic-v1",
        "count": True,
        "vulnerabilities": [{"cveID": "CVE-2026-12345"}],
    }
    with pytest.raises(ValueError, match="incomplete KEV"):
        parse_kev_catalog(json.dumps(payload).encode())


def test_enrichment_cannot_mix_live_or_input_modes(monkeypatch):
    for extra in (["--live"], ["--capture-source", "cisa_kev"], ["--input", "data/raw/x"]):
        with pytest.raises(SystemExit) as exc:
            main(["--enrich-plan", "plans/x.json", "--enrich-plan-sha256", "0" * 64, *extra])
        assert exc.value.code == 2

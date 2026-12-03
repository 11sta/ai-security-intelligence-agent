"""EPSS source re-check and C projection: synthetic bytes only, no zero fill."""

import json
from datetime import UTC, datetime

from pipeline.contracts import Evidence
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.epss import PARSER_VERSION as EPSS_PARSER_VERSION
from pipeline.enrich.epss import parse_epss
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore

STAMP = datetime(2026, 1, 1, tzinfo=UTC)
IDENTITY = "CVE-2026-12345"
EPSS_CSV = (
    b"#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\nCVE-2026-12345,0.25,0.8\n"
)
OTHER_CSV = (
    b"#model_version:synthetic-v1,score_date:2026-02-01\ncve,epss,percentile\nCVE-2026-99999,0.5,0.9\n"
)


def source():
    return SourceFact(
        id="vllm_vendor",
        name="Synthetic local test input",
        kind="api",
        category="advisory",
        base_url="https://fixture.invalid/source",
    )


def cna_assertion(store):
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": IDENTITY, "state": "PUBLISHED", "dateUpdated": STAMP.isoformat()},
        "containers": {
            "cna": {
                "title": "Synthetic title",
                "descriptions": [{"lang": "en", "value": "Synthetic description"}],
            }
        },
    }
    raw = json.dumps(payload).encode()
    _, digest = store.put_raw(raw)
    return FactAssertion(
        fact=parse_cna(raw),
        evidence=Evidence(
            source_id="cna_source",
            raw_sha256=digest,
            captured_at=STAMP,
            parser_version=CNA_PROJECTION_PARSER,
            locator="https://fixture.invalid/cna",
        ),
    )


def epss_evidence(store, content=EPSS_CSV, parser=EPSS_PARSER_VERSION):
    _, digest = store.put_raw(content)
    return Evidence(
        source_id="epss_source",
        raw_sha256=digest,
        captured_at=STAMP,
        parser_version=parser,
        locator="https://fixture.invalid/epss",
    )


def batch(store, *, asserted=None, evidence_content=EPSS_CSV, parser=EPSS_PARSER_VERSION):
    fact, proof = asserted, epss_evidence(store, evidence_content, parser)
    if fact is None:
        fact = parse_epss(EPSS_CSV, include_ids=frozenset({IDENTITY}))[0]
    return DeliveryBatch(
        source=source(),
        documents=(),
        cves=(resolve_cve((cna_assertion(store),), epss=fact, epss_evidence=proof),),
    )


def test_epss_fact_is_reparsed_and_projected_to_c(tmp_path):
    store = EvidenceStore(tmp_path)
    report = audit_batch(store, batch(store))
    entry = report["objects"][0]
    assert report["state"] == "AUTOMATED_READY"
    assert entry["epss"]["state"] == "SUPPORTED"
    assert entry["epss"]["reparsed_fact"]["score"] == 0.25
    assert entry["epss"]["c_projection_included"] is True
    assert entry["epss"]["consumer"] == "C_CVE_NULLABLE_COLUMNS"
    assert all(field["field"] != "epss" for field in entry["fields"])
    binding = report["epss_binding"]
    assert binding["checked"] == binding["supported"] == 1
    assert binding["c_projection_included"] is True
    assert binding["c_consumer_fields"] == [
        "epss_score",
        "epss_percentile",
        "epss_score_date",
        "epss_model_version",
        "epss_checked_at",
    ]
    assert binding["reason"] == "EPSS_PROJECTED_TO_C_CVE_NULLABLE_COLUMNS"


def test_epss_score_not_reproducible_from_retained_bytes_rejects(tmp_path):
    store = EvidenceStore(tmp_path)
    tampered = parse_epss(EPSS_CSV, include_ids=frozenset({IDENTITY}))[0]
    tampered = tampered.model_copy(update={"score": 0.99})
    report = audit_batch(store, batch(store, asserted=tampered))
    assert report["state"] == "REJECT"
    assert report["objects"][0]["epss"]["state"] == "MISMATCH"
    assert {"level": "REJECT", "code": "EPSS_FACT_DIFFERS_FROM_RAW"} in report["issues"]


def test_epss_assertion_absent_from_its_snapshot_is_not_a_zero_score(tmp_path):
    store = EvidenceStore(tmp_path)
    asserted = parse_epss(EPSS_CSV, include_ids=frozenset({IDENTITY}))[0]
    report = audit_batch(store, batch(store, asserted=asserted, evidence_content=OTHER_CSV))
    entry = report["objects"][0]
    assert report["state"] == "REJECT"
    assert entry["epss"]["state"] == "ABSENT_FROM_SNAPSHOT"
    assert entry["epss"]["reparsed_fact"] is None
    assert {"level": "REJECT", "code": "EPSS_FACT_ABSENT_FROM_RETAINED_SNAPSHOT"} in report["issues"]


def test_epss_parser_version_must_match_the_binding_contract(tmp_path):
    store = EvidenceStore(tmp_path)
    report = audit_batch(store, batch(store, parser="epss-csv-v0"))
    assert report["state"] == "REJECT"
    assert report["objects"][0]["epss"]["state"] == "UNSUPPORTED_PARSER_VERSION"
    assert {"level": "REJECT", "code": "EPSS_PARSER_VERSION_NOT_RECHECKABLE"} in report["issues"]


def test_unavailable_raw_rejects_but_reports_the_c_projection_contract(tmp_path):
    store = EvidenceStore(tmp_path)
    record = batch(store).cves[0]
    missing_evidence = record.epss_evidence.model_copy(update={"raw_sha256": "b" * 64})
    missing_record = record.model_copy(update={"epss_evidence": missing_evidence})
    report = audit_batch(store, DeliveryBatch(source=source(), documents=(), cves=(missing_record,)))

    assert report["state"] == "REJECT"
    epss_row = report["objects"][0]["epss"]
    assert epss_row["state"] == "RAW_UNAVAILABLE"
    assert epss_row["c_projection_included"] is True
    assert epss_row["consumer"] == "C_CVE_NULLABLE_COLUMNS"
    assert {"level": "REJECT", "code": "EPSS_RAW_UNAVAILABLE_OR_INVALID"} in report["issues"]


def test_batch_without_epss_keeps_its_historical_report_shape(tmp_path):
    store = EvidenceStore(tmp_path)
    resolved = resolve_cve((cna_assertion(store),))
    report = audit_batch(store, DeliveryBatch(source=source(), documents=(), cves=(resolved,)))
    assert report["state"] == "AUTOMATED_READY"
    assert "epss_binding" not in report
    assert "epss" not in report["objects"][0]

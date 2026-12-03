"""Source-preserving URI derivation; synthetic/standard examples, not human truth."""

import json
from datetime import UTC, datetime

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.batch import EnrichmentPlan, StructuredReference, enrich_plan
from pipeline.enrich.cpe import CNA_CPE_URI_PROJECTION_PARSER, CnaCpeUriDeclaration, uri_to_formatted
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.enrich.selection import field_dispositions
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore


@pytest.mark.parametrize(
    ("uri", "formatted"),
    [
        ("cpe:/a:synthetic:package:2", "cpe:2.3:a:synthetic:package:2:*:*:*:*:*:*:*"),
        (
            "cpe:/o:synthetic:system:10::fastdatapath",
            "cpe:2.3:o:synthetic:system:10:*:fastdatapath:*:*:*:*:*",
        ),
        (
            "cpe:/a:hp:insight_diagnostics:7.4.0.1570:-:~~online~win2003~x64~",
            "cpe:2.3:a:hp:insight_diagnostics:7.4.0.1570:-:*:*:online:win2003:x64:*",
        ),
        (
            "cpe:/a:hp:openview_network_manager:7.51::~~~linux~~",
            "cpe:2.3:a:hp:openview_network_manager:7.51:*:*:*:*:linux:*:*",
        ),
        ("cpe:/a:synthetic:widget%3Apro:8.%02:sp%01", r"cpe:2.3:a:synthetic:widget\:pro:8.*:sp?:*:*:*:*:*:*"),
        ("cpe:/a:foo~bar:big%7emoney", r"cpe:2.3:a:foo\~bar:big\~money:*:*:*:*:*:*:*:*"),
        (
            "cpe:/a:synthetic:widget%2Apro:::edition:en-US",
            r"cpe:2.3:a:synthetic:widget\*pro:*:*:edition:en-US:*:*:*:*",
        ),
        ("cpe:/", "cpe:2.3:*:*:*:*:*:*:*:*:*:*:*"),
        ("cpe:/a:synthetic:p%2520", r"cpe:2.3:a:synthetic:p\%20:*:*:*:*:*:*:*:*"),
    ],
)
def test_standard_binding_examples(uri, formatted):
    assert uri_to_formatted(uri) == formatted


@pytest.mark.parametrize(
    "uri",
    [
        None,
        "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*",
        "cpe:/x:synthetic:p",
        "cpe:/a:synthetic:p:1:up:ed:en:extra",
        "cpe:/a:synthetic:p%",
        "cpe:/a:synthetic:p%0g",
        "cpe:/a:synthetic:p%07",
        "cpe:/a:synthetic:p%00",
        "cpe:/a:synthetic:p%41",
        "cpe:/a:synthetic:p%20",
        "cpe:/a:synthetic:p\n",
        "cpe:/a:synthetic:p:1::~too~few",
        "cpe:/a:synthetic:p:1:::english",
        "cpe:/a:synthetic:p%02x",
        "cpe:/a:synthetic:%02",
        "cpe:/a:synthetic:p" + "a" * 2048,
    ],
)
def test_invalid_or_unsupported_uri_is_not_guessed(uri):
    with pytest.raises((ValueError, TypeError)):
        uri_to_formatted(uri)


def fixture(store):
    uri = "cpe:/a:synthetic:package:2::el9"
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2026-12345"},
        "containers": {
            "cna": {
                "title": "Synthetic",
                "affected": [
                    {
                        "vendor": "synthetic",
                        "product": "package",
                        "cpes": [uri, uri, "cpe:2.3:a:synthetic:other:*:*:*:*:*:*:*:*"],
                    }
                ],
            }
        },
    }
    raw = json.dumps(payload).encode()
    relative, sha = store.put_raw(raw)
    evidence = Evidence(
        source_id="cna",
        raw_sha256=sha,
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version=CNA_CPE_URI_PROJECTION_PARSER,
        locator="https://fixture.invalid/raw",
    )
    return raw, relative, evidence, uri


def test_uri_retained_per_position_and_quality_replays_exact_derivation(tmp_path):
    store = EvidenceStore(tmp_path)
    raw, relative, evidence, uri = fixture(store)
    assert parse_cna(raw).cpe_matches == ()
    assert "cna_cpe_uri_declarations" not in parse_cna(raw).model_dump(mode="json")
    with pytest.raises(ValueError):
        parse_cna(raw, include_cpe_evidence=True)  # v3 stays strict; old negative remains.
    fact = parse_cna(raw, include_cpe_evidence=True, include_cpe_uri_evidence=True)
    assert len(fact.cpe_matches) == 2 and len(fact.cna_cpe_uri_declarations) == 2
    assert [d.uri for d in fact.cna_cpe_uri_declarations] == [uri, uri]
    assert [d.cpe_index for d in fact.cna_cpe_uri_declarations] == [0, 1]
    assertion = FactAssertion(fact=fact, evidence=evidence)
    resolved = resolve_cve((assertion,))
    source = SourceFact(
        id="cna", name="Synthetic", kind="api", category="cve", base_url="https://fixture.invalid"
    )
    batch = DeliveryBatch(source=source, cves=(resolved,))
    report = audit_batch(store, batch, scoped_sources=True, assess_utilization=True)
    assert report["state"] == "AUTOMATED_READY"
    trace = next(t for t in field_dispositions((resolved,)) if t["field"] == "cpe_matches")
    assert trace["uri_derivations"][1]["json_pointer"] == "/containers/cna/affected/0/cpes/1"
    assert trace["uri_derivations"][0]["uri"] == uri
    assert (
        store.read_raw(evidence.raw_sha256[:2] + "/" + evidence.raw_sha256 + ".bin", evidence.raw_sha256)
        == raw
    )
    forged = fact.model_copy(update={"cna_cpe_uri_declarations": ()})
    fake_batch = batch.model_copy(
        update={
            "cves": (
                resolved.model_copy(update={"assertions": (assertion.model_copy(update={"fact": forged}),)}),
            )
        }
    )
    assert audit_batch(store, fake_batch)["state"] == "REJECT"
    with pytest.raises(ValueError, match="differs"):
        CnaCpeUriDeclaration(
            affected_index=0, cpe_index=0, uri=uri, formatted_string="cpe:2.3:a:other:other:*:*:*:*:*:*:*:*"
        )
    plan = EnrichmentPlan(
        source=source,
        structured=(StructuredReference(raw_relative=relative, evidence=evidence, format="cna"),),
        preflight_all_fields=True,
    )
    enriched = enrich_plan(store, plan)
    assert enriched["quality_state"] == "AUTOMATED_READY"
    assert (
        enriched["delivery_batch"]["cves"][0]["assertions"][0]["fact"]["cna_cpe_uri_declarations"][0]["uri"]
        == uri
    )

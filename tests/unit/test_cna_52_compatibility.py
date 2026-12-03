"""Known CVE 5.2 additions do not change established projected fact semantics."""

import json
from copy import deepcopy
from uuid import uuid4

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.quality import audit_batch
from pipeline.storage import EvidenceStore
from tests.unit.test_pipeline_quality import STAMP, cna_payload


def payload(version):
    value = cna_payload()
    value.update(dataType="CVE_RECORD", dataVersion=version)
    return value


@pytest.mark.parametrize("version", ["5.0", "5.1", "5.1.0", "5.2"])
def test_known_versions_keep_identical_projection(version):
    assert parse_cna(json.dumps(payload(version)).encode()) == parse_cna(json.dumps(payload("5.1")).encode())


def test_optional_purl_retained_raw_and_neutral_metadata_not_guessed_as_cpe(tmp_path):
    value = payload("5.2")
    product = value["containers"]["cna"]["affected"][0]
    product["packageURL"] = "pkg:pypi/synthetic-package"
    original = deepcopy(value)
    content = json.dumps(value).encode()
    neutral = parse_cve_bytes(content, source_record_id=uuid4())
    assert neutral.metadata["containers"] == value["containers"]
    assert neutral.metadata["data_version"] == "5.2"
    fact = parse_cna(content)
    assert fact == parse_cna(json.dumps(payload("5.1")).encode())
    assert fact.cpe_matches == () and fact.kev_listed is None
    assert value == original
    store = EvidenceStore(tmp_path)
    relative, digest = store.put_raw(content)
    evidence = Evidence(
        source_id="cve_project",
        raw_sha256=digest,
        captured_at=STAMP,
        parser_version=CNA_PROJECTION_PARSER,
        locator="https://fixture.invalid/official-cna-record",
    )
    batch = DeliveryBatch(
        source=SourceFact(
            id="cve_project",
            name="Synthetic CNA",
            kind="api",
            category="cve",
            base_url="https://fixture.invalid/cna",
        ),
        cves=(resolve_cve((FactAssertion(fact=fact, evidence=evidence),)),),
    )
    assert audit_batch(store, batch)["state"] == "AUTOMATED_READY"
    assert store.read_raw(relative, digest) == content


@pytest.mark.parametrize("version", [None, "", "5.3", "6.0", "5.2-rc1", True, 5.2])
def test_unreviewed_versions_remain_rejected(version):
    with pytest.raises(ValueError, match="unsupported CVE record format"):
        parse_cna(json.dumps(payload(version)).encode())


@pytest.mark.parametrize("state", ["REJECTED", "RESERVED", None])
def test_52_does_not_bypass_published_requirement(state):
    value = payload("5.2")
    value["cveMetadata"]["state"] = state
    with pytest.raises(ValueError, match="nonpublished"):
        parse_cna(json.dumps(value).encode())


def test_52_still_rejects_invalid_version_ranges():
    value = payload("5.2")
    value["containers"]["cna"]["affected"][0]["versions"] = [
        {"version": "1.0", "status": "affected", "lessThan": "2.0"}
    ]
    with pytest.raises(ValueError, match="explicit versionType"):
        parse_cna(json.dumps(value).encode())

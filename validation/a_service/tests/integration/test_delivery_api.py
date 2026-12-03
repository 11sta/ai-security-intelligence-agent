"""A delivery contract: evidence, independent acknowledgements and versions."""

import hashlib
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import func, select

from app.api import dependencies, intelligence
from app.api.dependencies import get_session
from app.config import get_settings
from app.contracts.intel import AffectedProduct, IdentifierInput, Metric, ParsedIntelItem
from app.ingestion.kev_upsert import upsert_kev_entry
from app.ingestion.nvd_upsert import upsert_nvd_item
from app.ingestion.upsert import upsert_cve
from app.main import app
from app.models import EventReceipt, FieldAssertion, OutboxEvent, Source, SourceRecord
from app.storage.raw_store import RawEvidenceStore


@pytest.fixture()
def client(session, tmp_path, monkeypatch):
    settings = get_settings().model_copy(
        update={
            "service_api_key": None,
            "raw_store_root": str(tmp_path),
            "environment": "test",
            "allow_anonymous_api": True,
        }
    )
    monkeypatch.setattr(dependencies, "get_settings", lambda: settings)
    monkeypatch.setattr(intelligence, "get_settings", lambda: settings)
    app.dependency_overrides[get_session] = lambda: session
    # No application lifespan: the isolated database already contains test data.
    api = TestClient(app)
    yield api, settings
    api.close()
    app.dependency_overrides.clear()


def _record(session, tmp_path, code="cve_project", content=b'{"cve":"test"}'):
    source = session.scalar(select(Source).where(Source.code == code))
    if source is None:
        source = Source(code=code, name=code, category="test", adapter="fake", enabled=False)
        session.add(source)
        session.flush()
    raw = RawEvidenceStore(tmp_path).put(
        source_code=code,
        native_id="CVE-2026-45678",
        content=content,
        content_type="application/json",
    )
    record = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-45678",
        content_hash=raw.sha256,
        raw_object_uri=raw.uri,
        content_type="application/json",
        processed=True,
        status="processed",
        source_modified_at=datetime(2026, 10, 8, tzinfo=UTC),
    )
    session.add(record)
    session.flush()
    return record


def _item(record, score=8.8):
    return ParsedIntelItem(
        identifiers=(IdentifierInput(identifier_type="CVE", identifier_value="CVE-2026-45678"),),
        source_record_id=record.id,
        title="vLLM test fixture",
        summary="Fixture only",
        modified_at=record.source_modified_at,
        cwes=("CWE-79",),
        products=(AffectedProduct(ecosystem="PyPI", package_name="vllm", purl="pkg:pypi/vllm"),),
        metrics=(Metric(metric_type="CVSS", metric_version="3.1", score=score, source="fixture"),),
    )


def test_cve_claims_detail_and_checksum_download(session, tmp_path, client):
    api, _ = client
    record = _record(session, tmp_path)
    vuln = upsert_cve(session, _item(record), record)
    session.commit()
    page = api.get("/api/v1/vulnerabilities", params={"identifier": "cve-2026-45678"}).json()
    assert page["items"][0]["id"] == str(vuln.id)
    detail = api.get(f"/api/v1/vulnerabilities/{vuln.id}").json()
    assert detail["affected"][0]["purl"] == "pkg:pypi/vllm"
    assert detail["metrics"][0]["score"] == 8.8
    assert detail["claims"][0]["source_record_id"] == str(record.id)
    assert detail["epss"] is None
    assert detail["kev"]["listed"] is None
    assert detail["ai"]["relevant"] is None
    evidence = api.get(f"/api/v1/vulnerabilities/{vuln.id}/evidence").json()
    assert evidence["items"][0]["content_hash"] == record.content_hash
    raw = api.get(f"/api/v1/evidence/{record.id}/raw")
    assert raw.status_code == 200
    assert hashlib.sha256(raw.content).hexdigest() == record.content_hash
    assert "attachment" in raw.headers["content-disposition"]


def test_consumer_retry_duplicate_ack_and_independence(session, tmp_path, client):
    api, _ = client
    record = _record(session, tmp_path)
    upsert_cve(session, _item(record), record)
    session.commit()
    events = api.get("/api/v1/consumers/b/events").json()["items"]
    assert events
    assert api.get("/api/v1/consumers/b/events").json()["items"] == events
    event_ids = [event["event_id"] for event in events]
    assert api.post("/api/v1/consumers/b/acks", json={"event_ids": event_ids}).status_code == 200
    assert api.post("/api/v1/consumers/b/acks", json={"event_ids": event_ids}).status_code == 200
    assert api.get("/api/v1/consumers/b/events").json()["items"] == []
    assert api.get("/api/v1/consumers/c/events").json()["items"] == events
    assert session.scalar(select(func.count()).select_from(EventReceipt)) == len(event_ids)
    assert api.get("/api/v1/consumers/arbitrary/events").status_code == 404
    assert (
        api.post(
            "/api/v1/consumers/c/acks", json={"event_ids": event_ids + [str(uuid4())]}
        ).status_code
        == 404
    )
    assert api.get("/api/v1/consumers/c/events").json()["items"] == events


def test_enrichment_advances_versions_and_preserves_other_source_claims(session, tmp_path, client):
    api, _ = client
    cve_record = _record(session, tmp_path)
    vuln = upsert_cve(session, _item(cve_record), cve_record)
    nvd_record = _record(session, tmp_path, code="nvd")
    upsert_nvd_item(session, _item(nvd_record, score=9.0), nvd_record)
    kev_record = _record(session, tmp_path, code="cisa_kev")
    upsert_kev_entry(
        session,
        cve_id=vuln.canonical_cve,
        vendor="fixture",
        product="vllm",
        date_added=None,
        due_date=None,
        known_ransomware=None,
        required_action=None,
        source_record=kev_record,
    )
    session.commit()
    events = session.scalars(select(OutboxEvent).order_by(OutboxEvent.entity_version)).all()
    assert [event.entity_version for event in events] == [1, 2, 3]
    assert session.scalar(
        select(FieldAssertion).where(FieldAssertion.source_name == "cve_project")
    ).is_current
    detail = api.get(f"/api/v1/vulnerabilities/{vuln.id}").json()
    assert detail["entity_version"] == 3
    assert detail["kev"]["listed"] is True


def test_auth_validation_and_raw_path_boundary(session, tmp_path, client):
    api, settings = client
    settings.service_api_key = SecretStr("test-only-service-key")
    assert api.get("/api/v1/sources").status_code == 401
    assert api.get("/api/v1/sources", headers={"X-API-Key": "wrong"}).status_code == 401
    headers = {"X-API-Key": "test-only-service-key"}
    assert api.get("/api/v1/sources", headers=headers).status_code == 200
    assert api.get("/api/v1/vulnerabilities?limit=201", headers=headers).status_code == 422
    assert api.get(f"/api/v1/vulnerabilities/{uuid4()}", headers=headers).status_code == 404
    record = _record(session, tmp_path)
    record.raw_object_uri = str(tmp_path.parent / "outside.json")
    session.commit()
    assert api.get(f"/api/v1/evidence/{record.id}/raw", headers=headers).status_code == 409


def test_unconfigured_auth_is_closed_on_all_routers(client):
    api, settings = client
    settings.allow_anonymous_api = False
    for path in ("/api/v1/sources", "/api/v1/consumers/b/events", f"/api/v1/jobs/{uuid4()}"):
        assert api.get(path).status_code == 503
    assert api.post("/api/v1/jobs/collect", json={"source_code": "cve_project"}).status_code == 503
    # Defence in depth even if an unchecked model_copy/mutation bypasses validation.
    settings.allow_anonymous_api = True
    settings.environment = "production"
    assert api.get("/api/v1/sources").status_code == 503


@pytest.mark.parametrize("code", ["cve_fixture", "mvp_fixture_legacy"])
def test_fixture_hidden_from_all_default_delivery_surfaces(session, tmp_path, client, code):
    api, _ = client
    record = _record(session, tmp_path, code=code)
    vuln = upsert_cve(session, _item(record), record)
    session.commit()
    base = f"/api/v1/vulnerabilities/{vuln.id}"
    assert api.get("/api/v1/vulnerabilities").json()["items"] == []
    for path in (
        base,
        base + "/evidence",
        base + "/history",
        f"/api/v1/evidence/{record.id}",
        f"/api/v1/evidence/{record.id}/raw",
    ):
        assert api.get(path).status_code == 404
        assert api.get(path, params={"include_test_data": True}).status_code == 200
    assert api.get("/api/v1/sources").json()["items"] == []
    assert api.get("/api/v1/sources/health").json()["items"] == []
    assert api.get("/api/v1/consumers/b/events").json()["items"] == []
    events = api.get("/api/v1/consumers/b/events?include_test_data=true").json()["items"]
    assert events
    ack = {"event_ids": [event["event_id"] for event in events]}
    assert api.post("/api/v1/consumers/b/acks", json=ack).status_code == 404
    assert api.post("/api/v1/consumers/b/acks?include_test_data=true", json=ack).status_code == 200


def test_mixed_fixture_claim_conservatively_hides_entity(session, tmp_path, client):
    api, _ = client
    record = _record(session, tmp_path)
    vuln = upsert_cve(session, _item(record), record)
    fixture = _record(session, tmp_path, code="mvp_fixture_mix")
    upsert_nvd_item(session, _item(fixture), fixture)
    session.commit()
    assert api.get(f"/api/v1/vulnerabilities/{vuln.id}").status_code == 404
    assert api.get("/api/v1/vulnerabilities").json()["items"] == []
    assert api.get("/api/v1/consumers/b/events").json()["items"] == []


def test_similar_source_prefix_is_not_misclassified(session, tmp_path, client):
    api, _ = client
    record = _record(session, tmp_path, code="mvpXfixtureYreal")
    vuln = upsert_cve(session, _item(record), record)
    session.commit()
    assert api.get(f"/api/v1/vulnerabilities/{vuln.id}").status_code == 200


@pytest.mark.parametrize("native_id", ["../escape", "..", "C:\\secret", "a/b", "a\\b"])
def test_raw_store_rejects_path_escape(tmp_path, native_id):
    with pytest.raises(ValueError):
        RawEvidenceStore(tmp_path).put(
            source_code="test", native_id=native_id, content=b"x", content_type="application/json"
        )

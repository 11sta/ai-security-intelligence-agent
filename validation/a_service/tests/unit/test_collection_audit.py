import json
from pathlib import Path

import pytest

from app.collectors.arxiv import ArxivCollector, ArxivFetcher
from app.collectors.errors import ConfigCollectorError
from app.parsers.arxiv import ArxivFeedError
from scripts.audit_document_collection import audit_sample, main
from scripts.collect_document_sample import capture, process_saved_sample
from tests.fixtures.arxiv_fixture import atom_feed
from tests.fixtures.document_capture import save_receipt, saved_capture


def test_collection_gate_valid_capture_not_delivery_or_human_truth(tmp_path, monkeypatch):
    raw, receipt, _ = saved_capture(tmp_path, monkeypatch, atom_feed())
    audit = audit_sample(raw.uri, raw.sha256, receipt.uri)
    assert audit["status"] == "PASS_COLLECTION" and audit["documents"] == 1
    assert audit["unique_native_ids"] == 1 and audit["needs_relevance_review"] == 1
    assert not audit["c_delivery_ready"] and not audit["continuous_monitoring_verified"]
    assert main(["--raw-uri", raw.uri, "--sha256", raw.sha256, "--receipt-uri", receipt.uri]) == 0


def test_legacy_receipt_missing_blocks_processing_not_retroactive_fabrication(
    tmp_path, monkeypatch
):
    raw, _, _ = saved_capture(tmp_path, monkeypatch, atom_feed())
    assert audit_sample(raw.uri, raw.sha256)["status"] == "REVIEW"
    assert main(["--raw-uri", raw.uri, "--sha256", raw.sha256]) == 2
    with pytest.raises(ValueError, match="requires review"):
        process_saved_sample(raw.uri, raw.sha256)
    assert not Path("data/processed").exists()


@pytest.mark.parametrize(
    "change",
    [
        {"source_code": "mvp_fixture_wrong"},
        {"request_url": "https://evil.invalid/query"},
        {"request_url": "https://export.arxiv.org/api/query?search_query=changed"},
        {"raw_uri": "data/raw/other.json"},
        {"raw_sha256": "f" * 64},
        {"raw_bytes": -1},
        {"request_count": 2},
        {"request_count": True},
        {"database_written": 0},
        {"started_at": "2026-10-09"},
        {"received_at": "2026-10-08T00:00:00+00:00"},
        {"raw_uri": []},
        {"received_at": {}},
    ],
)
def test_receipt_contract_tampering_rejected(tmp_path, monkeypatch, change):
    raw, _, payload = saved_capture(tmp_path, monkeypatch, atom_feed())
    receipt = save_receipt({**payload, **change})
    assert main(["--raw-uri", raw.uri, "--sha256", raw.sha256, "--receipt-uri", receipt.uri]) == 1
    assert not Path("data/processed").exists()


def test_receipt_hash_raw_hash_path_and_size_budgets(tmp_path, monkeypatch):
    raw, receipt, _ = saved_capture(tmp_path, monkeypatch, atom_feed())
    Path(receipt.uri).write_bytes(b'{"secret":"never printed"}')
    with pytest.raises(ValueError, match="SHA256"):
        audit_sample(raw.uri, raw.sha256, receipt.uri)
    with pytest.raises(ValueError, match="inside data/collection"):
        audit_sample(raw.uri, raw.sha256, str(tmp_path / "outside.json"))
    Path(raw.uri).write_bytes(b"changed")
    with pytest.raises(ValueError, match="SHA256"):
        audit_sample(raw.uri, raw.sha256, receipt.uri)


@pytest.mark.parametrize("payload", [atom_feed(total=2), b"<html>changed format</html>"])
def test_incomplete_capture_never_processed(tmp_path, monkeypatch, payload):
    raw, receipt, _ = saved_capture(tmp_path, monkeypatch, payload)
    with pytest.raises(ArxivFeedError):
        process_saved_sample(raw.uri, raw.sha256, receipt.uri)
    assert Path(raw.uri).read_bytes() == payload and not Path("data/processed").exists()


def test_empty_snapshot_valid_but_not_processing_sample(tmp_path, monkeypatch):
    raw, receipt, _ = saved_capture(tmp_path, monkeypatch, atom_feed(total=0))
    audit = audit_sample(raw.uri, raw.sha256, receipt.uri)
    assert audit["status"] == "REVIEW" and audit["documents"] == 0


async def test_snapshot_fetch_cannot_use_new_bytes_for_old_discovery():
    body = [atom_feed()]
    collector = ArxivCollector(
        "https://export.arxiv.org/api/query", query="fixture", transport=lambda _: body[0]
    )
    old = await collector.collect(None)
    body[0] = atom_feed(abstract="New body")
    await collector.collect(None)
    with pytest.raises(ConfigCollectorError, match="snapshot changed"):
        await ArxivFetcher(collector).fetch(old.items[0])


async def test_capture_retains_bad_bytes_without_parsing_or_database(tmp_path, monkeypatch):
    saved_capture(tmp_path, monkeypatch, atom_feed())
    collector = ArxivCollector(
        "https://export.arxiv.org/api/query",
        query="fixture",
        transport=lambda _: b"<html>bad</html>",
    )
    from app.collectors.factory import SourcePipeline

    monkeypatch.setattr(
        "scripts.collect_document_sample.build_pipeline",
        lambda *args, **kwargs: SourcePipeline(collector, ArxivFetcher(collector), None),
    )
    result = await capture()
    assert result["status"] == "CAPTURED_UNAUDITED" and not result["sample_validated"]
    assert Path(result["raw_uri"]).read_bytes() == b"<html>bad</html>"
    receipt = json.loads(Path(result["receipt_uri"]).read_bytes())
    assert receipt["request_count"] == 1 and receipt["database_written"] is False

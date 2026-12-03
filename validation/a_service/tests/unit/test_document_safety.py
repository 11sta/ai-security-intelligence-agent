import hashlib
import io
import json
from contextlib import nullcontext
from urllib.error import HTTPError, URLError

import pytest

from app.collectors.arxiv import ArxivCollector
from app.collectors.errors import ConfigCollectorError, TransientCollectorError
from app.parsers.arxiv import MAX_FEED_BYTES, ArxivFeedError, parse_arxiv_feed
from scripts import audit_database
from scripts.collect_document_sample import process_saved_sample
from tests.fixtures.arxiv_fixture import atom_feed
from tests.fixtures.document_capture import saved_capture


@pytest.mark.parametrize("status", [401, 403, 408, 429, 500, 503])
def test_arxiv_http_failure_no_hidden_retry(monkeypatch, status):
    calls = []

    def failed(*args, **kwargs):
        calls.append(args)
        raise HTTPError(args[0], status, "fixture", {}, None)

    monkeypatch.setattr("app.collectors.arxiv.open_https", failed)
    collector = ArxivCollector("https://export.arxiv.org/api/query", query="fixture")
    expected = (
        TransientCollectorError if status >= 500 or status in {408, 429} else ConfigCollectorError
    )
    with pytest.raises(expected):
        collector._get(collector.url)
    assert len(calls) == 1


def test_arxiv_size_budget_network_error_and_full_feed_validation(monkeypatch):
    collector = ArxivCollector("https://export.arxiv.org/api/query", query="fixture")
    monkeypatch.setattr(
        "app.collectors.arxiv.open_https",
        lambda *args, **kwargs: nullcontext(io.BytesIO(b"x" * (MAX_FEED_BYTES + 1))),
    )
    with pytest.raises(TransientCollectorError):
        collector._get(collector.url)
    with pytest.raises(ArxivFeedError):
        parse_arxiv_feed(b"x" * (MAX_FEED_BYTES + 1))

    def unavailable(*args, **kwargs):
        raise URLError("fixture transport details")

    monkeypatch.setattr("app.collectors.arxiv.open_https", unavailable)
    with pytest.raises(TransientCollectorError, match="unavailable"):
        collector._get(collector.url)
    entry = atom_feed().split(b"<entry>")[1].split(b"</entry>")[0]
    duplicate = atom_feed(total=2).replace(b"</feed>", b"<entry>" + entry + b"</entry></feed>")
    with pytest.raises(ArxivFeedError):
        parse_arxiv_feed(duplicate)


def test_offline_sample_path_and_hash_fail_closed(tmp_path, monkeypatch):
    ref, receipt, _ = saved_capture(tmp_path, monkeypatch, atom_feed())
    raw = tmp_path / ref.uri
    with pytest.raises(ValueError, match="SHA256"):
        process_saved_sample(str(raw), "b" * 64)
    with pytest.raises(ValueError, match="inside data/raw"):
        process_saved_sample(str(tmp_path / "outside.xml"), "a" * 64)
    digest = hashlib.sha256(raw.read_bytes()).hexdigest()
    result = process_saved_sample(str(raw), digest, receipt.uri)
    assert result["documents"] == 1 and result["database_written"] is False
    assert result["collection_audit_status"] == "PASS_COLLECTION"


def test_audit_export_masks_password(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_database, "create_engine", lambda *args, **kwargs: object())
    monkeypatch.setattr(audit_database, "run_audit", lambda *args, **kwargs: [])
    target = tmp_path / "audit.json"
    url = "postgresql+psycopg://fixture:synthetic-password@localhost/fixture"
    assert audit_database.main(["--database-url", url, "--json", str(target)]) == 0
    exported = json.loads(target.read_text())
    assert "synthetic-password" not in exported["database_url"]
    assert "***" in exported["database_url"]

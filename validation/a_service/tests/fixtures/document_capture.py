"""Synthetic local capture receipts, never production evidence or human labels."""

import json

from app.collectors.arxiv import ArxivCollector
from app.source_registry import load_registry
from app.storage.raw_store import RawEvidenceStore
from scripts import audit_document_collection, collect_document_sample
from scripts.audit_document_collection import RECEIPT_SCHEMA


def saved_capture(tmp_path, monkeypatch, content):
    registry = load_registry()
    definition = next(s for s in registry.sources if s.code == "arxiv_ai_security")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(audit_document_collection, "load_registry", lambda: registry)
    monkeypatch.setattr(collect_document_sample, "load_registry", lambda: registry)
    raw = RawEvidenceStore("data/raw").put(
        source_code=definition.code,
        native_id="snapshot",
        content=content,
        content_type="application/atom+xml",
    )
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "source_code": definition.code,
        "adapter": definition.adapter,
        "request_url": ArxivCollector(str(definition.endpoint), **definition.adapter_options).url,
        "started_at": "2026-10-09T00:00:00+00:00",
        "received_at": "2026-10-09T00:00:01+00:00",
        "raw_uri": raw.uri,
        "raw_sha256": raw.sha256,
        "raw_bytes": raw.size,
        "content_type": "application/atom+xml",
        "request_count": 1,
        "database_written": False,
    }
    return raw, save_receipt(receipt), receipt


def save_receipt(payload):
    return RawEvidenceStore("data/collection").put(
        source_code="arxiv_ai_security",
        native_id="snapshot",
        content=json.dumps(payload, sort_keys=True).encode(),
        content_type="application/json",
    )

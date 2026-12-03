"""Opt-in, one-shot live metadata capture; no database writes or source activation."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
from datetime import UTC, datetime

from app.collectors.errors import CollectorError
from app.collectors.factory import build_pipeline
from app.models import Source
from app.parsers.arxiv import parse_arxiv_feed
from app.source_registry import load_registry
from app.storage.raw_store import RawEvidenceStore
from scripts.audit_document_collection import RECEIPT_SCHEMA, audit_sample, read_sample


async def capture() -> dict:
    definition = next(s for s in load_registry().sources if s.code == "arxiv_ai_security")
    source = Source(
        code=definition.code, adapter=definition.adapter, config=definition.storage_config()
    )
    pipeline = build_pipeline(source, repo_root="data/repos")
    started = datetime.now(UTC)
    batch = await pipeline.collector.collect(None)
    item = batch.items[0]
    content, media_type = await pipeline.fetcher.fetch(item)
    received = datetime.now(UTC)
    # Save exact upstream bytes before validating XML/completeness. Invalid samples
    # remain evidence; no cursor/source/business state is advanced by this script.
    raw = RawEvidenceStore("data/raw").put(
        source_code=definition.code,
        native_id=item.native_id,
        content=content,
        content_type=media_type,
    )
    receipt = RawEvidenceStore("data/collection").put(
        source_code=definition.code,
        native_id="search-snapshot",
        content=json.dumps(
            {
                "schema": RECEIPT_SCHEMA,
                "source_code": definition.code,
                "adapter": definition.adapter,
                "request_url": item.source_locator,
                "started_at": started.isoformat(),
                "received_at": received.isoformat(),
                "raw_uri": raw.uri,
                "raw_sha256": raw.sha256,
                "raw_bytes": raw.size,
                "content_type": media_type,
                "request_count": 1,
                "database_written": False,
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode(),
        content_type="application/json",
    )
    return {
        "status": "CAPTURED_UNAUDITED",
        "raw_uri": raw.uri,
        "sha256": raw.sha256,
        "bytes": raw.size,
        "receipt_uri": receipt.uri,
        "receipt_sha256": receipt.sha256,
        "source": definition.code,
        "sample_validated": False,
        "database_written": False,
        "source_enabled": False,
        "scope": "complete narrow registered topic snapshot; not full AI paper coverage",
    }


def process_saved_sample(raw_uri: str, expected_hash: str, receipt_uri: str | None = None) -> dict:
    """Offline normalized artifact, not a database/cursor or C delivery projection."""
    audit = audit_sample(raw_uri, expected_hash, receipt_uri)
    if audit["status"] != "PASS_COLLECTION":
        raise ValueError("collection audit requires review; no processing artifact written")
    path, content = read_sample(raw_uri, expected_hash)
    documents = parse_arxiv_feed(content)
    payload = {
        "schema": "a-document-sample-v1",
        "source_code": "arxiv_ai_security",
        "parser_version": "arxiv-atom-v1",
        "raw_uri": str(path),
        "raw_sha256": expected_hash,
        "collection_receipt_uri": receipt_uri,
        "collection_audit": audit,
        "scope": "offline sample artifact; no business DB/cursor/C write; no human labels",
        "documents": [
            {
                **d.model_dump(mode="json"),
                "body_sha256": hashlib.sha256(d.body_text.encode()).hexdigest(),
            }
            for d in documents
        ],
    }
    artifact = RawEvidenceStore("data/processed").put(
        source_code="arxiv_ai_security",
        native_id="search-snapshot",
        content=json.dumps(payload, ensure_ascii=False, sort_keys=True).encode(),
        content_type="application/json",
    )
    return {
        "artifact_uri": artifact.uri,
        "artifact_sha256": artifact.sha256,
        "documents": len(documents),
        "database_written": False,
        "source_enabled": False,
        "collection_audit_status": audit["status"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="explicitly allow one external request")
    mode.add_argument("--raw-uri", help="process an already captured raw sample; no network")
    parser.add_argument("--sha256", help="expected SHA256 of --raw-uri")
    parser.add_argument("--receipt-uri", help="capture receipt, required to pass collection gate")
    args = parser.parse_args()
    if args.raw_uri and not args.sha256:
        parser.error("--sha256 is required with --raw-uri")
    try:
        result = (
            asyncio.run(capture())
            if args.live
            else process_saved_sample(args.raw_uri, args.sha256, args.receipt_uri)
        )
        print(json.dumps(result))
    except (CollectorError, OSError, TypeError, ValueError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

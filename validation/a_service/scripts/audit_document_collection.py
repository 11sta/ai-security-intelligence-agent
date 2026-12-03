"""Offline collection gate: integrity/completeness/provenance, NOT relevance accuracy."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from app.collectors.arxiv import ArxivCollector
from app.collectors.errors import CollectorError
from app.parsers.arxiv import MAX_FEED_BYTES, parse_arxiv_feed
from app.source_registry import load_registry

RECEIPT_SCHEMA = "a-arxiv-capture-receipt-v1"


def read_sample(raw_uri: str, expected_hash: str) -> tuple[Path, bytes]:
    path = Path(raw_uri).resolve()
    if not path.is_relative_to(Path("data/raw").resolve()) or not path.is_file():
        raise ValueError("sample must be an existing file inside data/raw")
    if re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None:
        raise ValueError("expected SHA256 must be a lowercase hex digest")
    with path.open("rb") as stream:
        content = stream.read(MAX_FEED_BYTES + 1)
    if len(content) > MAX_FEED_BYTES or hashlib.sha256(content).hexdigest() != expected_hash:
        raise ValueError("raw sample size/SHA256 mismatch")
    return path, content


def _verify_receipt(receipt_uri: str, raw_path: Path, digest: str, size: int) -> dict:
    path = Path(receipt_uri).resolve()
    if not path.is_relative_to(Path("data/collection").resolve()) or not path.is_file():
        raise ValueError("receipt must be an existing file inside data/collection")
    with path.open("rb") as stream:
        content = stream.read(32_001)
    if len(content) > 32_000 or hashlib.sha256(content).hexdigest() != path.stem:
        raise ValueError("receipt content-addressed SHA256 mismatch")
    receipt = json.loads(content)
    if not isinstance(receipt, dict):
        raise TypeError("invalid collection receipt")
    definition = next(s for s in load_registry().sources if s.code == "arxiv_ai_security")
    expected_url = ArxivCollector(
        str(definition.endpoint),
        query=definition.adapter_options["query"],
        max_results=definition.adapter_options["max_results"],
    ).url
    required = {
        "schema": RECEIPT_SCHEMA,
        "source_code": definition.code,
        "adapter": definition.adapter,
        "request_url": expected_url,
        "raw_sha256": digest,
        "raw_bytes": size,
        "content_type": "application/atom+xml",
        "request_count": 1,
        "database_written": False,
    }
    if any(
        type(receipt.get(key)) is not type(value) or receipt.get(key) != value
        for key, value in required.items()
    ):
        raise ValueError("receipt differs from registered source/capture contract")
    if not all(
        isinstance(receipt.get(key), str) for key in ("raw_uri", "started_at", "received_at")
    ):
        raise ValueError("invalid receipt path/time types")
    if Path(receipt.get("raw_uri", "")).resolve() != raw_path:
        raise ValueError("receipt refers to another raw object")
    try:
        started = datetime.fromisoformat(receipt["started_at"])
        received = datetime.fromisoformat(receipt["received_at"])
        if started.tzinfo is None or received.tzinfo is None or received < started:
            raise ValueError("invalid capture time bounds")
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid capture time bounds") from exc
    return receipt


def audit_sample(raw_uri: str, expected_hash: str, receipt_uri: str | None = None) -> dict:
    path, content = read_sample(raw_uri, expected_hash)
    # Parser checks XML entity/DTD safety, totalResults == entries, startIndex=0,
    # bounded complete result set, native-ID uniqueness and aware publication/update.
    documents = parse_arxiv_feed(content)
    receipt = (
        _verify_receipt(receipt_uri, path, expected_hash, len(content)) if receipt_uri else None
    )
    hashes = Counter(hashlib.sha256(d.body_text.encode()).hexdigest() for d in documents)
    duplicate_bodies = sum(count - 1 for count in hashes.values())
    warnings = []
    if receipt is None:
        warnings.append("legacy sample lacks capture receipt; origin/query/time not verified")
    if not documents:
        warnings.append("complete empty response is valid but supplies no usable documents")
    if duplicate_bodies:
        warnings.append("duplicate bodies require C global-content-hash/provenance handling")
    if receipt and any(
        d.modified_at > datetime.fromisoformat(receipt["received_at"]) for d in documents
    ):
        warnings.append("upstream update later than receipt; clock/source time requires review")
    return {
        "status": "REVIEW" if warnings else "PASS_COLLECTION",
        "source_code": "arxiv_ai_security",
        "raw_sha256": expected_hash,
        "raw_bytes": len(content),
        "documents": len(documents),
        "unique_native_ids": len({d.native_id for d in documents}),
        "duplicate_bodies": duplicate_bodies,
        "body_kind": "abstract",
        "needs_relevance_review": sum(
            d.metadata["relevance"]["decision"] == "review" for d in documents
        ),
        "receipt_verified": receipt is not None,
        "warnings": warnings,
        "scope": "single registered narrow topic; structural checks, not human truth/coverage",
        "continuous_monitoring_verified": False,
        "c_delivery_ready": False,
        "database_written": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-uri", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--receipt-uri")
    args = parser.parse_args(argv)
    try:
        result = audit_sample(args.raw_uri, args.sha256, args.receipt_uri)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result["status"] == "PASS_COLLECTION" else 2
    except (CollectorError, OSError, TypeError, ValueError) as exc:
        # Do not print untrusted XML, full Pydantic dump or arbitrary receipt data.
        print(json.dumps({"status": "FAIL_COLLECTION", "error_type": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

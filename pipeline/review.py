"""Capture -> retained raw -> receipt audit -> offline C-shaped review output.

No business DB, index, quarantine or committed cursor. Errors retain evidence
and pause this attempt. A new attempt is never launched implicitly.
"""

from __future__ import annotations

import hashlib
import json
import re
from csv import Error as CsvError
from datetime import UTC, datetime
from http.client import HTTPException
from typing import Any, Literal
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from pydantic import AwareDatetime, Field, model_validator

from pipeline.contracts import DocumentFact, Evidence, FactModel, document_projection
from pipeline.enrich.cve import kev_membership
from pipeline.enrich.epss import parse_epss
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.arxiv import parse_arxiv
from pipeline.sources.feed import parse_feed
from pipeline.sources.http import capture
from pipeline.sources.policy import parse_policy_html
from pipeline.sources.registry import SOURCES
from pipeline.sources.standard_pdf import PDF_PARSER, parse_standard_pdf
from pipeline.storage import EvidenceStore


class Receipt(FactModel):
    source_id: str = Field(min_length=1, max_length=64)
    request_url: str = Field(max_length=4096)
    started_at: AwareDatetime
    completed_at: AwareDatetime
    received_at: AwareDatetime | None = None
    state: Literal["CAPTURED_UNAUDITED", "PAUSED"]
    http_status: int = Field(ge=0, le=599)
    raw_relative: str | None = Field(default=None, max_length=512)
    raw_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0, le=64_000_000)
    content_type: str = Field(max_length=255)
    charset: str = Field(max_length=64)
    link: str = Field(default="", max_length=8192)
    error_type: str | None = Field(default=None, max_length=100)
    body_complete: bool = True

    @model_validator(mode="after")
    def coherent(self) -> Receipt:
        definition = SOURCES.get(self.source_id)
        if definition is None or self.request_url != definition.endpoint.url:
            raise ValueError("receipt does not match a registered source endpoint")
        if (
            self.completed_at < self.started_at
            or self.received_at is not None
            and not self.started_at <= self.received_at <= self.completed_at
        ):
            raise ValueError("receipt timestamps are inconsistent")
        if bool(self.raw_relative) != bool(self.raw_sha256):
            raise ValueError("raw reference is incomplete")
        if self.raw_relative is None and self.size:
            raise ValueError("bytes claimed without raw evidence")
        if self.state == "CAPTURED_UNAUDITED" and (
            self.http_status != 200
            or self.received_at is None
            or self.raw_relative is None
            or self.size == 0
            or self.error_type
            or not self.body_complete
        ):
            raise ValueError("successful capture receipt is incomplete")
        return self


def _batch(value: str) -> str:
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", value) is None:
        raise ValueError("invalid capture batch")
    return value


def capture_source(
    store: EvidenceStore, *, batch: str, source_id: str, live: bool = False
) -> tuple[Receipt, str, str]:
    if not live:
        raise PermissionError("capture requires explicit network opt-in")
    definition = SOURCES.get(source_id)
    if definition is None:
        raise ValueError("unknown source key")
    prefix = f"{_batch(batch)}/{source_id}"
    started = datetime.now(UTC)
    # Fail before networking on reuse, including interrupted/failed attempts.
    store.write_json(
        prefix + ".attempt.json",
        {
            "source_id": source_id,
            "started_at": started.isoformat(),
            "database_written": False,
        },
    )
    values: dict[str, Any] = {
        "source_id": source_id,
        "request_url": definition.endpoint.url,
        "started_at": started,
        "state": "PAUSED",
        "http_status": 0,
        "size": 0,
        "content_type": "application/octet-stream",
        "charset": "utf-8",
    }
    retained: dict[str, Any] = {}
    try:
        response = capture(definition.endpoint, live=True)
        raw_relative, raw_hash = store.put_raw(response.content)
        retained = {
            "raw_relative": raw_relative,
            "raw_sha256": raw_hash,
            "size": len(response.content),
        }
        if raw_hash != response.sha256:
            raise ValueError("transport hash differs from retained bytes")
        values.update(
            raw_relative=raw_relative,
            raw_sha256=raw_hash,
            size=len(response.content),
            received_at=response.received_at,
            http_status=response.status,
            content_type=response.content_type,
            charset=response.charset,
            link=response.link,
            body_complete=response.complete,
            error_type=response.error_type,
            state="CAPTURED_UNAUDITED"
            if response.status == 200
            and response.content
            and response.complete
            and response.error_type is None
            else "PAUSED",
        )
    except (ValueError, OSError, HTTPException) as exc:
        # Exception messages can contain URLs, upstream body or local paths.
        values["error_type"] = type(exc).__name__
    values["completed_at"] = datetime.now(UTC)
    try:
        receipt = Receipt.model_validate(values)
    except ValueError as exc:
        # Malformed/oversized response metadata must not strand retained bytes
        # without a paused receipt. Do not fabricate valid headers/timestamps.
        receipt = Receipt(
            source_id=source_id,
            request_url=definition.endpoint.url,
            started_at=started,
            completed_at=datetime.now(UTC),
            state="PAUSED",
            http_status=0,
            content_type="application/octet-stream",
            charset="utf-8",
            error_type=type(exc).__name__,
            body_complete=False,
            **({"size": 0} if not retained else retained),
        )
    if receipt.state == "PAUSED" and retained and receipt.raw_relative is None:
        receipt = Receipt.model_validate({**receipt.model_dump(), **retained})
    relative = prefix + ".receipt.json"
    path = store.write_json(relative, receipt.model_dump(mode="json"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return receipt, relative, digest


def audit_receipt(
    store: EvidenceStore,
    *,
    relative: str,
    receipt_sha256: str,
    epss_ids: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Read only; full parser validation before any processed output exists."""
    receipt = Receipt.model_validate_json(store.read_review(relative, receipt_sha256))
    if (
        receipt.state != "CAPTURED_UNAUDITED"
        or receipt.raw_relative is None
        or receipt.raw_sha256 is None
        or receipt.received_at is None
    ):
        raise ValueError("capture not successful; retained attempt is paused")
    definition = SOURCES[receipt.source_id]
    content = store.read_raw(receipt.raw_relative, receipt.raw_sha256)
    if len(content) != receipt.size or len(content) > definition.endpoint.max_bytes:
        raise ValueError("receipt size mismatch")
    evidence = Evidence(
        source_id=receipt.source_id,
        raw_sha256=receipt.raw_sha256,
        captured_at=receipt.received_at,
        locator=receipt.request_url,
        parser_version="pipeline-review-v1",
    )
    documents: tuple[DocumentFact, ...] = ()
    private_facts: Any = None
    if definition.parser == "arxiv":
        if receipt.content_type not in {"application/atom+xml", "text/xml", "application/xml"}:
            raise ValueError("unexpected arXiv content type")
        documents = parse_arxiv(content, evidence=evidence)
    elif definition.parser == "feed":
        if receipt.content_type not in {
            "application/rss+xml",
            "application/atom+xml",
            "application/xml",
            "text/xml",
        }:
            raise ValueError("unexpected registered feed content type")
        if not definition.accepts_response_link(receipt.link) or definition.feed_policy is None:
            raise ValueError("unvalidated feed pagination/publisher policy")
        evidence = evidence.model_copy(update={"parser_version": "pipeline-feed-v3"})
        documents = parse_feed(
            content,
            evidence=evidence,
            doc_type=definition.feed_policy.doc_type,
            policy=definition.feed_policy,
        )
    elif definition.parser == "cac_policy":
        if receipt.content_type != "text/html" or receipt.link:
            raise ValueError("unexpected policy type or unvalidated pagination")
        evidence = evidence.model_copy(update={"parser_version": "pipeline-cac-html-v1"})
        documents = parse_policy_html(content, evidence=evidence, charset=receipt.charset)
    elif definition.parser == "advisory":
        if receipt.content_type != "application/json":
            raise ValueError("unexpected advisory content type")
        # Any pagination Link is conservative: complete enumeration is required.
        # Do not assume a malformed/unknown header is safe just because no regex matches.
        documents = parse_advisories(
            content,
            repository=definition.repository,
            evidence=evidence,
            has_next_page=bool(receipt.link),
        )
    elif definition.parser == "standard_pdf":
        if receipt.content_type != "application/pdf" or receipt.link:
            raise ValueError("unexpected standard PDF type or unvalidated pagination")
        evidence = evidence.model_copy(update={"parser_version": PDF_PARSER})
        documents = parse_standard_pdf(content, evidence=evidence)
    elif definition.parser == "epss":
        if epss_ids is None:
            raise ValueError("EPSS processing requires an explicit local CVE scope")
        private_facts = [fact.model_dump(mode="json") for fact in parse_epss(content, include_ids=epss_ids)]
    elif definition.parser == "kev":
        payload = json.loads(content)
        if len(content) > 6_000_000 or not isinstance(payload, dict):
            raise ValueError("invalid KEV catalog")
        rows = payload.get("vulnerabilities")
        if not isinstance(rows, list):
            raise ValueError("invalid KEV catalog entries")
        # Calling once establishes the integrity of the full catalog even empty.
        kev_membership(content, "CVE-2000-0000")
        private_facts = {
            "catalog_version": payload["catalogVersion"],
            "listed_ids": [row["cveID"] for row in rows],
            "meaning": "not listed does not mean not exploited",
        }
    else:
        raise ValueError("source processing unvalidated; retain raw and pause")
    # No invented summary, probability, human classification or quality metric.
    return {
        "status": "PASS_COLLECTION",
        "receipt_sha256": receipt_sha256,
        "source_id": receipt.source_id,
        "raw_sha256": receipt.raw_sha256,
        "evidence": evidence.model_dump(mode="json"),
        "documents": [fact.model_dump(mode="json") for fact in documents],
        "private_facts": private_facts,
        "epss_scope": sorted(epss_ids) if definition.parser == "epss" and epss_ids is not None else None,
        "epss_missing": sorted(epss_ids - {row["cve_id"] for row in private_facts})
        if definition.parser == "epss" and epss_ids is not None
        else None,
        "database_written": False,
        "index_triggered": False,
        "committed_cursor": None,
        "human_approval": None,
    }


def process_receipt(
    store: EvidenceStore,
    *,
    relative: str,
    receipt_sha256: str,
    epss_ids: frozenset[str] | None = None,
) -> tuple[dict[str, Any], str]:
    try:
        audit = audit_receipt(store, relative=relative, receipt_sha256=receipt_sha256, epss_ids=epss_ids)
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        EOFError,
        CsvError,
        DefusedXmlException,
        ParseError,
    ) as exc:
        paused = {
            "status": "PAUSED_REVIEW",
            "error_type": type(exc).__name__,
            "receipt_sha256": receipt_sha256,
            "database_written": False,
            "index_triggered": False,
            "committed_cursor": None,
        }
        # A bad input path/hash must not become an arbitrary output path either.
        if re.fullmatch(r"[0-9a-f]{64}", receipt_sha256) is None:
            raise ValueError("invalid receipt hash") from exc
        destination = f"results/{receipt_sha256}.paused.json"
        store.write_json(destination, paused)
        return paused, destination
    result = dict(audit)
    result.update(
        status="PROCESSED_OFFLINE_AWAITING_APPROVAL",
        c_documents=[document_projection(DocumentFact.model_validate(fact)) for fact in audit["documents"]],
        # CVEs/EPSS need the separate fact resolver/writer; do not fabricate rows.
        c_cves=[],
    )
    # Pydantic timestamps become ISO values before JSON serialization.
    result = json.loads(json.dumps(result, default=_timestamp, allow_nan=False))
    processing_hash = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    # The result hash already covers the receipt SHA and processing scope.
    # Do not repeat a 64-char receipt directory: Windows/test workspaces can
    # otherwise exceed legacy path limits before an exclusive file is created.
    destination = f"results/{processing_hash}.processed.json"
    store.write_json(destination, result)
    return result, destination


def _timestamp(value: Any) -> str:
    if not isinstance(value, datetime):
        raise TypeError("unsupported review serialization type")
    return value.isoformat()

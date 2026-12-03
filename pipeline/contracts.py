"""Validated A-side facts and existing-C document projections, without ORM imports."""

from __future__ import annotations

import hashlib
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

DocType = Literal["cve", "advisory", "community", "blog", "paper", "standard", "regulation", "poc", "other"]
AICategory = Literal["infra", "model_data", "app_agent", "supply_chain", "none", "unknown"]
Severity = Literal["critical", "high", "medium", "low", "none", "unknown"]


def web_url(value: str) -> str:
    """Validate reference syntax only; this does NOT authorize an HTTP request."""
    parts = urlsplit(value)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.port not in {None, 80, 443}
        or any(ord(char) < 32 or char.isspace() for char in value)
    ):
        raise ValueError("invalid credential-free web reference")
    return value


class ArxivAuthorLimitError(ValueError):
    """Source authors are valid but cannot fit the existing C display field."""


def arxiv_author(metadata: dict[str, Any]) -> str | None:
    """Project the complete ordered author list; never silently truncate names."""
    authors = metadata.get("authors", [])
    if not isinstance(authors, list) or any(
        not isinstance(name, str) or not name.strip() or "\x00" in name for name in authors
    ):
        raise ValueError("invalid arXiv authors")
    author = "; ".join(authors)
    if len(author) > 255:
        raise ArxivAuthorLimitError("arXiv authors exceed C author limit; explicit review required")
    return author or None


class FactModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


class Evidence(FactModel):
    source_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    raw_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    captured_at: AwareDatetime
    parser_version: str = Field(min_length=1, max_length=64)
    locator: str = Field(min_length=1, max_length=2048)

    @field_validator("locator")
    @classmethod
    def credential_free_locator(cls, value: str) -> str:
        if any(ord(char) < 32 for char in value):
            raise ValueError("control characters in evidence locator")
        parsed = urlsplit(value)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("credentials forbidden in evidence locator")
        if parsed.scheme in {"http", "https"}:
            web_url(value)
        return value


class Classification(FactModel):
    category: AICategory = "unknown"
    confidence: float | None = Field(default=None, ge=0, le=1)
    method: Literal["unclassified", "deterministic", "model_candidate", "human"] = "unclassified"
    reason: str = Field(default="not classified", min_length=1, max_length=4000)
    needs_review: bool = True

    @model_validator(mode="after")
    def honest_status(self) -> Classification:
        if self.category == "unknown" and not self.needs_review:
            raise ValueError("unknown classification must remain reviewable")
        if self.method == "unclassified" and self.category != "unknown":
            raise ValueError("unclassified facts cannot claim a category")
        if self.method == "model_candidate" and not self.needs_review:
            raise ValueError("model output cannot impersonate human confirmation")
        return self


class DocumentFact(FactModel):
    external_id: str = Field(min_length=1, max_length=512)
    doc_type: DocType
    title: str = Field(min_length=1, max_length=10000)
    body_text: str = Field(min_length=1, max_length=1_000_000)
    body_kind: Literal["abstract", "excerpt", "full_text"]
    url: str = Field(min_length=1, max_length=4096)
    evidence: Evidence
    summary: str | None = Field(default=None, max_length=1000)
    lang: str = Field(default="en", min_length=1, max_length=8)
    author: str | None = Field(default=None, max_length=255)
    published_at: AwareDatetime | None = None
    modified_at: AwareDatetime | None = None
    cve_ids: tuple[str, ...] = ()
    vendors: tuple[str, ...] = ()
    products: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    severity: Severity = "unknown"
    classification: Classification = Field(default_factory=Classification)
    metadata: dict[str, Any] = Field(default_factory=dict)
    synthetic: bool = False

    @field_validator("url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        return web_url(value)

    @field_validator("title", "body_text", "external_id")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip() or "\x00" in value:
            raise ValueError("blank or NUL-containing document field")
        return value

    @field_validator("cve_ids")
    @classmethod
    def valid_cves(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        import re

        if any(re.fullmatch(r"CVE-\d{4}-\d{4,}", value) is None for value in values):
            raise ValueError("invalid CVE identifier")
        return tuple(sorted(set(values)))

    @field_validator("vendors", "products")
    @classmethod
    def lowercase_names(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any("\x00" in value for value in values):
            raise ValueError("NUL in vendor/product")
        return tuple(sorted({value.strip().lower() for value in values if value.strip()}))

    @model_validator(mode="after")
    def dates(self) -> DocumentFact:
        if self.published_at and self.modified_at and self.modified_at < self.published_at:
            raise ValueError("modification precedes publication")
        return self


def document_projection(fact: DocumentFact) -> dict[str, Any]:
    """C-owned fields are deliberately absent; C receives normalized body hash."""
    from pipeline.processing import normalize_text

    body = normalize_text(fact.body_text)
    metadata = dict(fact.metadata)
    # Upstream metadata must not override locally established provenance or status.
    metadata.update(
        evidence=fact.evidence.model_dump(mode="json"),
        body_kind=fact.body_kind,
        source_modified_at=fact.modified_at.isoformat() if fact.modified_at else None,
        ai_reason=fact.classification.reason,
        classification_method=fact.classification.method,
        classification_candidate=fact.classification.category if fact.classification.needs_review else None,
        needs_review=fact.classification.needs_review,
        synthetic=fact.synthetic,
    )
    return {
        "id": str(uuid5(NAMESPACE_URL, f"a-c:{fact.evidence.source_id}:{fact.external_id}")),
        "source_id": fact.evidence.source_id,
        "external_id": fact.external_id,
        "doc_type": fact.doc_type,
        "title": fact.title,
        "summary": fact.summary,
        "body_text": body,
        "url": fact.url,
        "lang": fact.lang,
        "author": fact.author,
        "published_at": fact.published_at,
        "content_hash": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "cve_ids": list(fact.cve_ids),
        "vendors": list(fact.vendors),
        "products": list(fact.products),
        "tags": list(fact.tags),
        "severity": fact.severity,
        # C has no review-status column/filter. Do not publish an unconfirmed
        # model/other candidate as an established classification. Its original
        # category is retained in existing meta, without changing the C schema.
        "ai_security_category": "unknown"
        if fact.classification.needs_review
        else fact.classification.category,
        "ai_security_confidence": fact.classification.confidence,
        "meta": metadata,
    }

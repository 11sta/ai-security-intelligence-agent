"""Bounded Atom metadata parser; abstracts are never represented as PDF full text."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import urlsplit
from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring
from pydantic import ValidationError

from pipeline.neutral.documents import ParsedDocument
from pipeline.sources.errors import TransientCollectorError

ATOM = "{http://www.w3.org/2005/Atom}"
OPEN_SEARCH = "{http://a9.com/-/spec/opensearch/1.1/}"
MAX_FEED_BYTES = 2_000_000
_ARXIV_ID = re.compile(r"^(\d{4}\.\d{4,5}|[a-zA-Z.-]+/\d{7})v([1-9]\d*)$")


class ArxivFeedError(TransientCollectorError):
    """An incomplete/changed feed must be retained unprocessed, not quarantined away."""


def _text(element: Element, name: str) -> str:
    child = element.find(ATOM + name)
    return " ".join("".join(child.itertext()).split()) if child is not None else ""


def _timestamp(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError("arXiv timestamps must have a timezone")
    return result.astimezone(UTC)


def _relevance(text: str) -> dict[str, str]:
    lowered = text.casefold()
    ai = any(term in lowered for term in ("language model", "llm", "artificial intelligence"))
    injection = "prompt injection" in lowered
    # Transparent deterministic suggestion, not a human label or measured accuracy.
    return {
        # Text terms are candidates, not verified product identity / human truth.
        "decision": "review",
        "candidate_decision": "include" if ai and injection else "unknown",
        "risk_category": "model_data" if ai and injection else "unknown",
        "mechanism": "prompt_injection" if injection else "unknown",
        "rule_version": "document-relevance-v2",
        "reason": "AI and prompt-injection terms" if ai and injection else "requires review",
    }


def parse_arxiv_feed(content: bytes) -> tuple[ParsedDocument, ...]:
    """Accept only a complete, bounded search response; never commit a truncated prefix.

    A narrowly registered topic is re-read in full, including old-paper revisions.
    Pagination/large topic harvesting is deliberately not claimed by this adapter.
    Missing entries are not withdrawal evidence.
    """
    if not content or len(content) > MAX_FEED_BYTES:
        raise ArxivFeedError("arXiv feed exceeds bounded size or is empty")
    try:
        root = fromstring(content, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        if root.tag != ATOM + "feed":
            raise ValueError("expected an Atom feed")
        total = int(root.findtext(OPEN_SEARCH + "totalResults") or "-1")
        start = int(root.findtext(OPEN_SEARCH + "startIndex") or "-1")
        entries = root.findall(ATOM + "entry")
        if total < 0 or start != 0 or total != len(entries) or total > 200:
            raise ValueError("incomplete result set; refine registered query or add bounded paging")
        documents = []
        seen = set()
        for entry in entries:
            original_id = _text(entry, "id")
            parts = urlsplit(original_id)
            if parts.scheme not in {"http", "https"} or parts.hostname != "arxiv.org":
                raise ValueError("invalid arXiv identifier origin")
            if parts.username or parts.password or parts.port not in {None, 80, 443}:
                raise ValueError("invalid arXiv identifier authority")
            if not parts.path.startswith("/abs/") or parts.query or parts.fragment:
                raise ValueError("invalid arXiv identifier path")
            match = _ARXIV_ID.fullmatch(parts.path.removeprefix("/abs/"))
            if match is None:
                raise ValueError("missing explicit arXiv article version")
            native_id, article_version = match.groups()
            if native_id in seen:
                raise ValueError("duplicate article in feed")
            seen.add(native_id)
            title, abstract = _text(entry, "title"), _text(entry, "summary")
            published = _timestamp(_text(entry, "published"))
            modified = _timestamp(_text(entry, "updated"))
            if modified < published:
                raise ValueError("updated timestamp precedes publication")
            documents.append(
                ParsedDocument(
                    native_id=native_id,
                    document_type="paper",
                    title=title,
                    summary=abstract,
                    body_text=abstract,
                    body_kind="abstract",
                    canonical_url=f"https://arxiv.org/abs/{native_id}v{article_version}",
                    published_at=published,
                    modified_at=modified,
                    metadata={
                        "original_id": original_id,
                        "article_version": int(article_version),
                        "authors": [_text(author, "name") for author in entry.findall(ATOM + "author")],
                        "categories": [c.get("term") for c in entry.findall(ATOM + "category")],
                        "relevance": _relevance(title + " " + abstract),
                    },
                )
            )
        return tuple(documents)
    except (ParseError, DefusedXmlException, ValueError, ValidationError) as exc:
        # Do not echo the entire upstream abstract or a Pydantic input dump into logs.
        raise ArxivFeedError(f"arXiv feed rejected ({type(exc).__name__}); inspect retained raw") from exc

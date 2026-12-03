"""Complete bounded arXiv metadata/abstract snapshot; versions share identity."""

from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import urlsplit

from defusedxml.ElementTree import fromstring

from pipeline.contracts import DocumentFact, Evidence
from pipeline.processing import extract_cves, normalize_text
from pipeline.sources.feed import ATOM, MAX_FEED_BYTES, OPEN_SEARCH


def parse_arxiv(content: bytes, *, evidence: Evidence) -> tuple[DocumentFact, ...]:
    if not content or len(content) > MAX_FEED_BYTES:
        raise ValueError("empty or oversized arXiv feed")
    root = fromstring(content, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    entries = root.findall(ATOM + "entry")
    if (
        root.tag != ATOM + "feed"
        or root.findtext(OPEN_SEARCH + "startIndex") != "0"
        or int(root.findtext(OPEN_SEARCH + "totalResults") or "-1") != len(entries)
        or len(entries) > 200
        or any(link.attrib.get("rel") == "next" for link in root.iter(ATOM + "link"))
    ):
        raise ValueError("incomplete arXiv result set; no processing checkpoint")
    documents = []
    seen = set()
    for entry in entries:
        original = entry.findtext(ATOM + "id") or ""
        parts = urlsplit(original)
        if (
            parts.hostname != "arxiv.org"
            or parts.scheme not in {"http", "https"}
            or parts.username
            or parts.password
            or parts.port not in {None, 80, 443}
            or parts.query
            or parts.fragment
            or not parts.path.startswith("/abs/")
        ):
            raise ValueError("invalid arXiv ID origin")
        match = re.fullmatch(
            r"(\d{4}\.\d{4,5}|[a-zA-Z.-]+/\d{7})v([1-9]\d*)", parts.path.removeprefix("/abs/")
        )
        if match is None or match[1] in seen:
            raise ValueError("missing version or duplicate arXiv identity")
        native_id, version = match.groups()
        seen.add(native_id)
        body = normalize_text(entry.findtext(ATOM + "summary") or "")
        title = " ".join((entry.findtext(ATOM + "title") or "").split())
        authors = [author.findtext(ATOM + "name") or "" for author in entry.findall(ATOM + "author")]
        documents.append(
            DocumentFact(
                external_id=native_id,
                doc_type="paper",
                title=title,
                body_text=body,
                body_kind="abstract",
                summary=None,
                url=f"https://arxiv.org/abs/{native_id}v{version}",
                evidence=evidence,
                published_at=datetime.fromisoformat(entry.findtext(ATOM + "published") or ""),
                modified_at=datetime.fromisoformat(entry.findtext(ATOM + "updated") or ""),
                cve_ids=extract_cves(title + "\n" + body),
                metadata={
                    "original_id": original,
                    "article_version": int(version),
                    "authors": authors,
                    "categories": [
                        category.attrib.get("term") for category in entry.findall(ATOM + "category")
                    ],
                    "enumeration_scope": "complete registered narrow query, not all arXiv",
                    "withdrawal_status": "not checked; absence is not withdrawal",
                },
            )
        )
    return tuple(documents)

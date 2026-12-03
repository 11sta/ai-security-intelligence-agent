"""Fixed NIST standard PDF text-layer pages, retaining exact physical locators."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

from pipeline.contracts import DocumentFact, Evidence
from pipeline.processing import normalize_text

PDF_PARSER = "nist-pdf-text-v1-pypdf6.21.1"
PDF_SOURCE = "nist_aml_2025"
PDF_URL = "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf"
PDF_METADATA_FIELDS = (
    "pdf_page",
    "pdf_pages",
    "pages_without_text",
    "standard_identifier",
    "page_text_sha256",
    "content_scope",
)


@lru_cache(maxsize=2)
def _extract(content: bytes) -> tuple[str, tuple[str, ...]]:
    # A raw PDF is replayed once per batch even when it yields many page objects.
    # The two-entry cache holds at most 12 MB input plus bounded extracted text.
    try:
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).with_name("pdf_worker.py"))],
            input=content,
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("PDF text extraction unavailable or timed out") from exc
    if result.returncode != 0 or len(result.stdout) > 8_000_000:
        raise ValueError("PDF text extraction failed; retain raw and pause")
    payload = json.loads(result.stdout)
    title, pages = payload.get("title"), payload.get("pages")
    if (
        not isinstance(title, str)
        or not 1 <= len(title) <= 800
        or "\x00" in title
        or not isinstance(pages, list)
        or not 1 <= len(pages) <= 200
        or any(not isinstance(page, str) or len(page) > 100_000 for page in pages)
        or sum(map(len, pages)) > 1_000_000
    ):
        raise ValueError("invalid bounded PDF extraction response")
    return title, tuple(pages)


def parse_standard_pdf(content: bytes, *, evidence: Evidence) -> tuple[DocumentFact, ...]:
    if (
        evidence.source_id != PDF_SOURCE
        or evidence.locator != PDF_URL
        or evidence.parser_version != PDF_PARSER
        or not content.startswith(b"%PDF-")
        or not content.rstrip().endswith(b"%%EOF")
        or not 1 <= len(content) <= 6_000_000
        or hashlib.sha256(content).hexdigest() != evidence.raw_sha256
    ):
        raise ValueError("fixed standard source, complete PDF and exact evidence required")
    title, pages = _extract(content)
    if re.search(r"NIST[.\s]+AI[.\s]+100[-\s]2e2025", "\n".join(pages[:3]), re.I) is None:
        raise ValueError("PDF standard identity not found in opening pages")
    empty = [index for index, page in enumerate(pages, 1) if not page.strip()]
    facts = []
    for index, text in enumerate(pages, 1):
        if not text.strip():
            continue
        body = normalize_text(text)
        cves = tuple(sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,}\b", body))))
        facts.append(
            DocumentFact(
                external_id=f"NIST.AI.100-2e2025:page:{index:04d}",
                doc_type="standard",
                title=f"{title} — PDF page {index}",
                body_text=body,
                body_kind="excerpt",
                url=f"{PDF_URL}#page={index}",
                evidence=evidence,
                cve_ids=cves,
                metadata={
                    "pdf_page": index,
                    "pdf_pages": len(pages),
                    "pages_without_text": empty,
                    "standard_identifier": "NIST.AI.100-2e2025",
                    "page_text_sha256": hashlib.sha256(body.encode()).hexdigest(),
                    "content_scope": "PDF page text layer only; images, layout and table interpretation unverified",
                    "title_scope": "PDF metadata title with local physical-page locator",
                    "date_scope": "publication and revision dates not extracted; unknown retained",
                },
            )
        )
    if not facts:
        raise ValueError("no text layer; OCR is not implemented")
    return tuple(facts)

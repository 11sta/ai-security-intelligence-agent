"""Replayable upstream JSON documents for the existing C document consumer.

This is a representation of one retained source, not a merged dossier or a claim
that the source supports every field contributed by other authorities.
"""

from __future__ import annotations

import hashlib
import json

from pipeline.contracts import DocumentFact, Evidence
from pipeline.enrich.cve import parse_cna, parse_nvd

SOURCE_DOCUMENT_PARSER = "pipeline-cve-source-json-v1"
SOURCE_DOCUMENT_METADATA = ("source_representation", "source_authority", "source_scope")


def source_document(content: bytes, *, evidence: Evidence) -> DocumentFact:
    """Validate one raw record and render its complete JSON without fetching URLs."""
    if evidence.parser_version != SOURCE_DOCUMENT_PARSER:
        raise ValueError("explicit source document parser required")
    if hashlib.sha256(content).hexdigest() != evidence.raw_sha256:
        raise ValueError("source document raw hash differs")
    if not content or len(content) > 4_000_000:
        raise ValueError("source document raw budget exceeded")
    payload = json.loads(content)
    if not isinstance(payload, dict):
        raise ValueError("single structured source record required")
    if "cveMetadata" in payload:
        fact = parse_cna(content)
        url = f"https://www.cve.org/CVERecord?id={fact.cve_id}"
    elif "cve" in payload:
        fact = parse_nvd(content)
        url = f"https://nvd.nist.gov/vuln/detail/{fact.cve_id}"
    else:
        raise ValueError("CNA or NVD source record required")
    # Preserve all source declarations, including conflicts and ADP material.
    # Do not label the selected dossier values as this document's declarations.
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2)
    if len(body) > 1_000_000:
        raise ValueError("source document text budget exceeded; no truncation")
    return DocumentFact(
        external_id=f"cve-source:{fact.cve_id}",
        doc_type="cve",
        title=f"{fact.cve_id} — {fact.authority} source record",
        body_text=body,
        body_kind="full_text",
        url=url,
        evidence=evidence,
        published_at=fact.published_at,
        modified_at=fact.modified_at,
        cve_ids=(fact.cve_id,),
        vendors=fact.vendors,
        products=fact.products,
        tags=("source-json", fact.authority.lower()),
        metadata={
            "source_representation": "canonical-json",
            "source_authority": fact.authority,
            "source_scope": "single-upstream-record-not-merged-dossier",
        },
    )

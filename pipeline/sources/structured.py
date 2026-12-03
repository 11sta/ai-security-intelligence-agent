"""Structured CNA facts to a C document, retaining evidence and no fake narrative."""

from __future__ import annotations

import json

from pipeline.aisec import classify_products
from pipeline.contracts import AICategory, DocumentFact, Evidence
from pipeline.enrich.cve import CveFact, cve_projection


def cna_document(
    fact: CveFact, *, evidence: Evidence, reviewed_products: dict[str, AICategory] | None = None
) -> DocumentFact:
    if fact.authority != "CNA":
        raise ValueError("NVD/KEV supplements must not masquerade as canonical CVE documents")
    if not fact.description:
        raise ValueError("missing CNA description; do not fabricate a body")
    projection = cve_projection(fact)
    # This is an explicit structured-text rendering, not the original JSON or a
    # generated explanation. Stable ordering keeps content hashes reproducible.
    sections = [fact.description]
    if fact.version_facts:
        sections.append(
            "Affected product/version facts (CNA):\n"
            + json.dumps(
                fact.version_facts,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
        )
    return DocumentFact(
        external_id=fact.cve_id,
        doc_type="cve",
        title=fact.title or fact.cve_id,
        body_text="\n\n".join(sections),
        body_kind="excerpt",
        url=f"https://www.cve.org/CVERecord?id={fact.cve_id}",
        evidence=evidence,
        published_at=fact.published_at,
        modified_at=fact.modified_at,
        cve_ids=(fact.cve_id,),
        products=fact.products,
        vendors=fact.vendors,
        severity=projection.get("severity", "unknown"),
        classification=classify_products(fact.products, reviewed_products or {}),
        metadata={
            "body_representation": "deterministic CNA structured-text rendering",
            "title_missing": fact.title is None,
            "cna_facts": fact.model_dump(mode="json"),
        },
    )

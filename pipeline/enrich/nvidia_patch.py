"""Literal vendor repair extraction from an admitted commit-pinned bulletin."""

from __future__ import annotations

import re
from datetime import date

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact, NvidiaFix
from pipeline.parsers.nvidia_md import NVIDIA_PARSER, nvidia_document

NVIDIA_REPAIR_PARSER = "pipeline-nvidia-repair-v1"


def parse_nvidia_repairs(content: bytes, *, evidence: Evidence) -> tuple[CveFact, ...]:
    """Keep applicability literal; unknown updates do not become known fixes.

    Date-only version ordering never manufactures a source timestamp. Unknown
    syntax fails closed rather than silently dropping a product's repair row.
    """
    if evidence.parser_version not in {NVIDIA_PARSER, NVIDIA_REPAIR_PARSER}:
        raise ValueError("verified NVIDIA parser identity required")
    doc = nvidia_document(content, evidence=evidence.model_copy(update={"parser_version": NVIDIA_PARSER}))
    groups: dict[str, list[NvidiaFix]] = {}
    rows = doc.metadata["affected_rows"]
    if len(rows) > 100:
        raise ValueError("NVIDIA repair row budget exceeded")
    for row in rows:
        identities = re.findall(r"CVE-\d{4}-\d{4,}", row["cve_id"])
        # Do not expand a CVE range, aliases or free-form group declaration.
        remainder = re.sub(r"CVE-\d{4}-\d{4,}", "", row["cve_id"])
        if not identities or remainder.strip(" ,;") or len(set(identities)) != len(identities):
            raise ValueError("explicit unique NVIDIA repair CVE list required")
        if row["updated_version"].casefold() in {"", "n/a", "none", "not available", "pending"}:
            continue
        fix = NvidiaFix(
            product=row["affected_products"],
            platform=row["platform"],
            affected=row["affected_versions"],
            updated=row["updated_version"],
        )
        for identity in identities:
            groups.setdefault(identity, []).append(fix)
    updated = doc.metadata["updated_date"]
    if groups and updated is None:
        raise ValueError("NVIDIA repair needs explicit calendar update version")
    return tuple(
        CveFact(
            cve_id=identity,
            authority="NVIDIA",
            nvidia_bulletin=doc.external_id,
            nvidia_updated_on=date.fromisoformat(updated),
            nvidia_fixes=tuple(fixes),
            fixed_versions=tuple(sorted(fix.display() for fix in fixes)),
        )
        for identity, fixes in sorted(groups.items())
    )

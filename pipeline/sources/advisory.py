"""Published repository advisory parser, retaining markdown without executing it."""

from __future__ import annotations

import json
import re
from datetime import datetime

from pipeline.contracts import DocumentFact, Evidence
from pipeline.processing import extract_cves, normalize_text


def parse_advisories(
    content: bytes, *, repository: str, evidence: Evidence, has_next_page: bool = False
) -> tuple[DocumentFact, ...]:
    if has_next_page:
        raise ValueError("incomplete advisory enumeration; do not commit this page")
    if repository not in {"ollama/ollama", "vllm-project/vllm"}:
        raise ValueError("repository not in reviewed advisory registry")
    if len(content) > 6_000_000:
        raise ValueError("advisory response exceeds byte budget")
    payload = json.loads(content)
    if not isinstance(payload, list) or len(payload) > 100:
        raise ValueError("expected bounded advisory list, not an error response")
    documents: list[DocumentFact] = []
    seen: set[str] = set()
    for row in payload:
        ghsa = row["ghsa_id"]
        if re.fullmatch(r"GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}", ghsa) is None:
            raise ValueError("invalid GHSA identifier")
        expected = f"https://github.com/{repository}/security/advisories/{ghsa}"
        if row.get("state") != "published" or row.get("html_url") != expected or ghsa in seen:
            raise ValueError("advisory state, origin or identity mismatch")
        seen.add(ghsa)
        title = row["summary"]
        body = normalize_text(row["description"])
        cves = extract_cves(title + "\n" + body)
        if row.get("cve_id") is not None:
            supplied = row["cve_id"]
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", supplied) is None:
                raise ValueError("invalid upstream CVE identifier")
            cves = tuple(sorted({*cves, supplied}))
        documents.append(
            DocumentFact(
                external_id=ghsa,
                doc_type="advisory",
                title=title,
                body_text=body,
                body_kind="full_text",
                url=expected,
                evidence=evidence,
                published_at=datetime.fromisoformat(row["published_at"]),
                modified_at=datetime.fromisoformat(row["updated_at"]),
                cve_ids=cves,
                metadata={
                    "repository": repository,
                    "vulnerabilities": row.get("vulnerabilities", []),
                },
            )
        )
    return tuple(documents)

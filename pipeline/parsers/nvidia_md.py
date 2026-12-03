"""NVIDIA PSIRT Markdown bulletin parser (first stage: Markdown only).

Parses one NVIDIA security bulletin ``<id>.md`` into an ObservedDocument plus a
structured CVE list. It is a pure, deterministic parser: it only transcribes the
fields NVIDIA declared, and never invents CVSS scores, versions, or ranges.

First stage deliberately does NOT capture or parse CSAF/per-CVE record files.

Security invariants (mirror pipeline/sources/http.py):
  - content is validated by hash before this parser runs (caller's job).
  - no network access; this parser reads bytes only.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date

from pipeline.contracts import DocumentFact, Evidence
from pipeline.neutral.documents import ObservedDocument
from pipeline.processing import normalize_text
from pipeline.sources.errors import TransientCollectorError

MAX_BULLETIN_BYTES = 2_000_000
NVIDIA_PARSER = "nvidia-markdown-v2"
_RAW_URL = re.compile(
    r"https://raw\.githubusercontent\.com/NVIDIA/product-security/([0-9a-f]{40})/(20[0-9]{2})/([0-9]{4})/\3\.md"
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_TITLE_RE = re.compile(r"^###\s+Security Bulletin\s*[-:]\s*(.+?)\s*[-–]\s*\w+\s+\d{4}\s*$", re.MULTILINE)
_UPDATED_RE = re.compile(r"^\s*Updated\s+(\d{4}-\d{2}-\d{2})\s*$", re.MULTILINE)
_REVISION_ROW_RE = re.compile(r"^\|\s*([0-9]+\.[0-9]+\.[0-9]+)\s*\|\s*(\d{4}-\d{2}-\d{2})\s*\|", re.MULTILINE)


class NvidiaBulletinError(TransientCollectorError):
    """An incomplete/changed bulletin must be retained unprocessed."""


def _clean_cell(text: str) -> str:
    """Strip Markdown link/formatting, keeping the declared literal value."""
    # Remove <br> and HTML entities-ish noise, collapse whitespace.
    text = re.sub(r"<br\s*/?>", " ", text, flags=re.IGNORECASE)
    text = text.replace("&nbsp;", " ").replace("&trade;", "").replace("&reg;", "")
    # Strip markdown links, keeping the visible label (e.g. [CWE-502](url) -> CWE-502).
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    return " ".join(text.split())


def _extract_cwe(text: str) -> str:
    """Extract the CWE identifier from a cell like 'CWE-502' or '[CWE-502](url)'."""
    m = re.search(r"CWE-\d+", text)
    return m.group(0) if m else ""


def _parse_cve_table(body: str) -> list[dict[str, str]]:
    """Parse the 'Details' CVE table into a list of row dicts.

    Header: | CVE ID | Description | Vector | Base Score | Severity | CWE | Impacts |
    """
    rows: list[dict[str, str]] = []
    in_details = False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("| **CVE ID**"):
            in_details = True
            continue
        if stripped.startswith("| **CVE Addressed**"):
            in_details = False
            continue
        if not in_details or not stripped.startswith("|"):
            continue
        if set(stripped.replace("|", "").strip()) <= set("- "):
            continue  # separator row
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 6:
            raise NvidiaBulletinError("malformed CVE table row")
        cve = cells[0]
        m = _CVE_RE.search(cve)
        if not m:
            continue
        vector_raw = cells[2] if len(cells) > 2 else ""
        # Vector cell is a markdown link [CVSS:3.1<br>/AV:N/...](url); extract the
        # visible vector text and normalize to the canonical slash form.
        vector_text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", vector_raw)
        vector_text = _clean_cell(vector_text)
        # Collapse "CVSS:3.1 /AV:N /AC:L ..." -> "AV:N/AC:L/...".
        vector_text = vector_text.replace("CVSS:3.1", "").replace("CVSS:3.0", "")
        vector_text = re.sub(r"\s*/\s*", "/", vector_text).strip("/").replace(" ", "/")
        vector_text = re.sub(r"/+", "/", vector_text).strip("/")
        rows.append(
            {
                "cve_id": m.group(0),
                "description": _clean_cell(cells[1]) if len(cells) > 1 else "",
                "vector": vector_text,
                "base_score": _clean_cell(cells[3]) if len(cells) > 3 else "",
                "severity": _clean_cell(cells[4]) if len(cells) > 4 else "",
                "cwe": _extract_cwe(cells[5]) if len(cells) > 5 else "",
                "impacts": _clean_cell(cells[6]) if len(cells) > 6 else "",
            }
        )
    return rows


def _parse_affected_table(body: str) -> list[dict[str, str]]:
    """Parse the 'Security Updates' table (products/versions, verbatim).

    Header: | CVE Addressed | Affected Products | Platform or OS | Affected Versions | Updated Version |
    """
    rows: list[dict[str, str]] = []
    in_updates = False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("| **CVE Addressed**"):
            in_updates = True
            continue
        if in_updates and stripped.startswith("#"):
            in_updates = False
        if not in_updates or not stripped.startswith("|"):
            if in_updates and stripped and not stripped.startswith("#"):
                # End of table section on a non-table, non-heading line.
                if not stripped.startswith("|"):
                    in_updates = False
            continue
        if set(stripped.replace("|", "").strip()) <= set("- "):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 5:
            raise NvidiaBulletinError("malformed NVIDIA security update row")
        rows.append(
            {
                "cve_id": _clean_cell(cells[0]),
                "affected_products": _clean_cell(cells[1]),
                "platform": _clean_cell(cells[2]),
                "affected_versions": _clean_cell(cells[3]),
                "updated_version": _clean_cell(cells[4]),
            }
        )
    return rows


def parse_nvidia_bulletin(
    content: bytes,
) -> tuple[ObservedDocument, list[dict[str, str]], list[dict[str, str]]]:
    """Parse one bulletin ``.md`` into (document, cve_rows, affected_rows).

    ``cve_rows`` and ``affected_rows`` are raw transcriptions for enrichment;
    they are returned alongside the document so the caller can attach them to
    the document metadata / CVE entities without inventing values.
    """
    if not content or len(content) > MAX_BULLETIN_BYTES:
        raise NvidiaBulletinError("bulletin exceeds bounded size or is empty")
    text = content.decode("utf-8", errors="strict")

    m = _TITLE_RE.search(text)
    if not m:
        raise NvidiaBulletinError("bulletin title line missing or malformed")
    title = m.group(1).strip()

    u = _UPDATED_RE.search(text)
    updated_str = u.group(1) if u else None
    if updated_str:
        date.fromisoformat(updated_str)
    published_str = None
    rev_rows = _REVISION_ROW_RE.findall(text)
    for revision, stamp in rev_rows:
        date.fromisoformat(stamp)
        if revision == "1.0.0":
            if published_str is not None and stamp != published_str:
                raise NvidiaBulletinError("conflicting initial publication dates")
            published_str = stamp
    if published_str and updated_str and published_str > updated_str:
        raise NvidiaBulletinError("publication date follows update")

    cve_rows = _parse_cve_table(text)
    affected_rows = _parse_affected_table(text)

    if not cve_rows:
        raise NvidiaBulletinError("bulletin declares no CVE rows; retained unprocessed")

    cve_ids = tuple(dict.fromkeys(r["cve_id"] for r in cve_rows))
    products = tuple(dict.fromkeys(r["affected_products"] for r in affected_rows if r["affected_products"]))
    severities = {r["severity"].upper() for r in cve_rows if r["severity"]}
    severity_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "NONE": "none"}
    severity = (
        severity_map.get(
            min(severities, key=lambda s: list(severity_map).index(s) if s in severity_map else 99), "unknown"
        )
        if severities
        else "unknown"
    )

    # body_text = full verbatim bulletin (full_text), so downstream RAG sees the
    # complete advisory, not a truncated excerpt.
    doc = ObservedDocument(
        native_id=title.replace(" ", "_").lower()[:200] or "nvidia-bulletin",
        document_type="advisory",
        title=title,
        summary=None,
        body_text=normalize_text(text),
        body_kind="full_text",
        canonical_url="https://www.nvidia.com/security/",  # will be refined by caller with bulletin id
        published_at=None,
        modified_at=None,
        metadata={
            "bulletin_title": title,
            "updated_date": updated_str,
            "published_date": published_str,
            "date_scope": "publisher calendar dates; time and timezone unknown, no timestamp invented",
            "cve_ids": list(cve_ids),
            "products": list(products),
            "severity": severity,
            "source_role": "vendor_advisory",
            "withdrawal_status": "not checked; absence is not withdrawal",
        },
    )
    return doc, cve_rows, affected_rows


def nvidia_document(content: bytes, *, evidence: Evidence) -> DocumentFact:
    """Pure replay of the admitted, commit-pinned bulletin; no C ORM or IO."""
    match = _RAW_URL.fullmatch(evidence.locator)
    if (
        match is None
        or evidence.source_id != "nvidia_psirt"
        or evidence.parser_version != NVIDIA_PARSER
        or hashlib.sha256(content).hexdigest() != evidence.raw_sha256
    ):
        raise NvidiaBulletinError("exact NVIDIA raw identity and evidence required")
    document, cves, affected = parse_nvidia_bulletin(content)
    if len({row["cve_id"] for row in cves}) != len(cves):
        raise NvidiaBulletinError("duplicate NVIDIA CVE detail rows")
    known = {row["cve_id"] for row in cves}
    for row in affected:
        if not set(_CVE_RE.findall(row["cve_id"])).issubset(known):
            raise NvidiaBulletinError("affected table references undeclared CVE")
    return DocumentFact(
        external_id=f"nvidia-{match[2]}-{match[3]}",
        doc_type="advisory",
        title=document.title,
        body_text=document.body_text,
        body_kind="full_text",
        url=f"https://github.com/NVIDIA/product-security/blob/{match[1]}/{match[2]}/{match[3]}/{match[3]}.md",
        evidence=evidence,
        cve_ids=tuple(document.metadata["cve_ids"]),
        metadata={
            **document.metadata,
            "upstream_commit": match[1],
            "cve_rows": cves,
            "affected_rows": affected,
            "content_scope": "published NVIDIA bulletin Markdown",
        },
    )

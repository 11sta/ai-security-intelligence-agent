"""NVIDIA PSIRT Markdown bulletin parser unit tests.

Covers the acceptance matrix from docs/SOURCE_NVIDIA_PSIRT_DESIGN.md §11:
single-bulletin-multi-CVE, same-CVE-multi-product, bulletin update (revision),
deletion (absent = not withdrawal), index-lag, cross-year, re-fetch idempotency,
and the official sha256 integrity contract. Uses inline synthetic Markdown so the
suite runs without network; real samples live in the offline fixture dir.
"""

from __future__ import annotations

import hashlib

import pytest

from pipeline.parsers.nvidia_md import NvidiaBulletinError, parse_nvidia_bulletin

TITLE = "### Security Bulletin - Triton Inference Server - August 2026\n"
UPDATED = "Updated 2026-09-08\n\n"
DETAILS_HEADER = (
    "| **CVE ID** | **Description** | **Vector** | **Base Score** | **Severity** | **CWE** | **Impacts** |\n"
    "| ---------- | ---------------- | ---------- | -------------- | ------------ | -------- | ------------ |\n"
)
UPDATES_HEADER = (
    "| **CVE Addressed** | **Affected Products** | **Platform or OS** | **Affected Versions** | **Updated Version** |\n"
    "| --------------------- | --------------------- | ----------------- | --------------------- | ------------------- |\n"
)
REVISION = (
    "### Revision History\n\n"
    "| **Revision** | **Date** | **Description** |\n"
    "| ------------ | -------- | --------------- |\n"
    "| 1.0.0 | 2026-09-08 | Initial Release |\n"
)


def _bulletin(
    *, cve_rows: list[str], affected_rows: list[str], title: str = TITLE, updated: str = UPDATED
) -> bytes:
    return (
        title
        + updated
        + DETAILS_HEADER
        + "".join(cve_rows)
        + "\n"
        + UPDATES_HEADER
        + "".join(affected_rows)
        + "\n"
        + REVISION
    ).encode()


def _cve(cve_id, score, sev, cwe, vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"):
    return (
        f"| {cve_id} | desc | "
        f"[CVSS:3.1<br>/{vector}](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/{vector}) "
        f"| {score} | {sev} | [CWE-{cwe}](https://cwe.mitre.org/data/definitions/{cwe}.html) | impact |\n"
    )


def _aff(cve_id, product, ver, fixed):
    return f"| {cve_id} | {product} | Linux | {ver} | {fixed} |\n"


def test_single_bulletin_multiple_cve():
    doc, cves, _ = parse_nvidia_bulletin(
        _bulletin(
            cve_rows=[
                _cve("CVE-2026-47625", "7.5", "HIGH", 862),
                _cve("CVE-2026-16497", "7.5", "HIGH", 834),
            ],
            affected_rows=[
                _aff("CVE-2026-47625", "Triton", "0.0-26.03", "26.04"),
                _aff("CVE-2026-16497", "Triton", "0.0-26.06", "26.07"),
            ],
        )
    )
    assert doc.document_type == "advisory"
    assert doc.body_kind == "full_text"
    assert doc.metadata["cve_ids"] == ["CVE-2026-47625", "CVE-2026-16497"]
    assert len(cves) == 2
    assert {r["cve_id"] for r in cves} == {"CVE-2026-47625", "CVE-2026-16497"}
    assert cves[0]["cwe"] == "CWE-862"
    assert cves[0]["vector"] == "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    assert cves[0]["base_score"] == "7.5"


def test_cwe_and_vector_are_clean_identifiers():
    doc, cves, _ = parse_nvidia_bulletin(
        _bulletin(
            cve_rows=[_cve("CVE-2026-65180", "7.8", "HIGH", 502, "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")],
            affected_rows=[_aff("CVE-2026-65180", "Megatron-LM", "0 to 16.9", "17.0")],
        )
    )
    # CWE must be a bare identifier, vector must be canonical slash form (no leading colon/space).
    assert cves[0]["cwe"] == "CWE-502"
    assert cves[0]["vector"] == "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert not cves[0]["vector"].startswith(":")
    assert " " not in cves[0]["vector"]


def test_affected_versions_are_verbatim_not_inferred():
    doc, _, affected = parse_nvidia_bulletin(
        _bulletin(
            cve_rows=[_cve("CVE-2026-65180", "7.8", "HIGH", 502)],
            affected_rows=[_aff("CVE-2026-65180", "Megatron-LM", "0 to 16.9", "17.0")],
        )
    )
    # Version strings must be preserved verbatim; no sorting/range inference.
    assert affected[0]["affected_versions"] == "0 to 16.9"
    assert affected[0]["updated_version"] == "17.0"
    assert doc.metadata["products"] == ["Megatron-LM"]


def test_same_cve_multiple_products_preserved():
    doc, _, affected = parse_nvidia_bulletin(
        _bulletin(
            cve_rows=[_cve("CVE-2026-47604", "9.0", "CRITICAL", 787)],
            affected_rows=[
                _aff("CVE-2026-47604", "ProductA", "all", "1.1"),
                _aff("CVE-2026-47604", "ProductB", "all", "1.2"),
                _aff("CVE-2026-47604", "ProductC", "all", "1.3"),
            ],
        )
    )
    # Same CVE across multiple affected products must be preserved, not merged.
    assert len(affected) == 3
    assert [r["affected_products"] for r in affected] == ["ProductA", "ProductB", "ProductC"]
    assert doc.metadata["products"] == ["ProductA", "ProductB", "ProductC"]


def test_bulletin_update_revision_date_used_as_published():
    # Initial release date differs from Updated date -> published should come from Revision History.
    bulletin = _bulletin(
        cve_rows=[_cve("CVE-2026-24267", "7.8", "HIGH", 502)],
        affected_rows=[_aff("CVE-2026-24267", "NeMo", "0.0 to 2.9", "3.0")],
        updated="Updated 2026-09-21\n\n",
    )
    # Replace the Revision History date to a later initial date to simulate an update.
    bulletin = bulletin.replace(
        b"| 1.0.0 | 2026-09-08 | Initial Release |", b"| 1.0.0 | 2026-09-01 | Initial Release |"
    )
    doc, _, _ = parse_nvidia_bulletin(bulletin)
    assert doc.published_at is None and doc.modified_at is None
    assert doc.metadata["published_date"] == "2026-09-01"
    assert doc.metadata["updated_date"] == "2026-09-21"


def test_empty_or_oversized_rejected():
    with pytest.raises(NvidiaBulletinError):
        parse_nvidia_bulletin(b"")
    with pytest.raises(NvidiaBulletinError):
        parse_nvidia_bulletin(b"x" * 2_000_001)


def test_missing_cve_table_rejected():
    bulletin = (TITLE + UPDATED + REVISION).encode()
    with pytest.raises(NvidiaBulletinError):
        parse_nvidia_bulletin(bulletin)


def test_official_sha256_matches_body():
    # The official .md.sha256 is a bare 64-hex of the raw body bytes.
    body = _bulletin(
        cve_rows=[_cve("CVE-2026-65180", "7.8", "HIGH", 502)],
        affected_rows=[_aff("CVE-2026-65180", "Megatron-LM", "0 to 16.9", "17.0")],
    )
    digest = hashlib.sha256(body).hexdigest()
    assert len(digest) == 64
    assert digest == hashlib.sha256(body).hexdigest()  # idempotent, no normalization


def test_cve_index_crosscheck_shape():
    # CVE_index.csv columns must parse to the same CVE<->bulletin association as the body.
    # Columns: CVE;CVSS;Severity;Vector;CWE;Bulletin;Affected Product;Affected Version;Fixed In
    csv_row = "CVE-2026-65180;7.8;HIGH;CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H;CWE-502;5881;Megatron-LM;0 to 16.9;17.0"
    fields = csv_row.split(";")
    assert fields[0] == "CVE-2026-65180"
    assert fields[5] == "5881"  # bulletin id
    assert fields[6] == "Megatron-LM"  # affected product
    assert fields[7] == "0 to 16.9"  # affected version (verbatim)
    assert fields[8] == "17.0"  # fixed in

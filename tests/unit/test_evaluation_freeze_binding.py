"""Unit tests for field-level delivery evidence binding (A-EVAL-01 R-02).

The freezer must bind each delivered projection field to the source assertion
that actually carries its value, instead of anchoring every field to a single
CNA assertion, and must not fabricate evidence for empty/omitted fields.
"""

from __future__ import annotations

from typing import Any

from pipeline.evaluation.freeze import _delivery_claims

H_CNA = "a" * 64
H_NVD = "b" * 64
H_KEV = "c" * 64
H_EPSS = "d" * 64


def _evidence(source_id: str, digest: str, parser: str, locator: str) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "raw_sha256": digest,
        "captured_at": "2026-10-23T00:00:00Z",
        "parser_version": parser,
        "locator": locator,
    }


def _assertion(authority: str, digest: str, fact: dict[str, Any]) -> dict[str, Any]:
    source_id = {"CNA": "cve_project", "NVD": "nvd", "KEV": "cisa_kev"}[authority]
    parser = {"CNA": "pipeline-cna-patch-v2", "NVD": "pipeline-nvd-v1", "KEV": "pipeline-kev-catalog-v2"}[
        authority
    ]
    locator = {
        "CNA": "file:///raw/cna.json",
        "NVD": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2004-0001",
        "KEV": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    }[authority]
    return {
        "fact": {**fact, "authority": authority},
        "evidence": _evidence(source_id, digest, parser, locator),
    }


def _base_entry(
    projection: dict[str, Any],
    assertions: list[dict[str, Any]],
    epss: dict[str, Any] | None = None,
    epss_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "cve_id": "CVE-2004-0001",
        "assertions": assertions,
        "c_projection": projection,
        "epss": epss,
        "epss_evidence": epss_evidence,
    }


def _claims_by_field(entry: dict[str, Any]) -> dict[str, Any]:
    return {c.field: c for c in _delivery_claims("CVE-0001", entry)}


def test_identity_fields_bind_cna() -> None:
    entry = _base_entry(
        {
            "title": "t",
            "description": "d",
            "published_at": "2004-01-01T00:00:00Z",
            "modified_at": "2025-01-01T00:00:00Z",
            "vendors": ["v"],
            "products": ["p"],
            "affected_versions": ["v:1"],
            "fixed_versions": ["v:2"],
        },
        [
            _assertion(
                "CNA",
                H_CNA,
                {
                    "title": "t",
                    "description": "d",
                    "published_at": "2004-01-01T00:00:00Z",
                    "modified_at": "2025-01-01T00:00:00Z",
                    "vendors": ["v"],
                    "products": ["p"],
                    "affected_versions": ["v:1"],
                    "fixed_versions": ["v:2"],
                },
            )
        ],
    )
    by = _claims_by_field(entry)
    for field in (
        "title",
        "description",
        "published_at",
        "modified_at",
        "vendors",
        "products",
        "affected_versions",
        "fixed_versions",
    ):
        assert by[field].source_family == "CNA"
        assert by[field].raw_sha256 == H_CNA


def test_cwe_only_in_nvd_binds_nvd_not_cna() -> None:
    entry = _base_entry(
        {"cwe_ids": ["CWE-120"]},
        [
            _assertion("CNA", H_CNA, {"cwe_ids": []}),
            _assertion("NVD", H_NVD, {"cwe_ids": ["CWE-120"]}),
        ],
    )
    claim = _claims_by_field(entry)["cwe_ids"]
    assert claim.source_family == "NVD"
    assert claim.raw_sha256 == H_NVD
    assert [r.source_family for r in claim.evidence_refs] == ["NVD"]


def test_cwe_corroborated_by_both_sources_is_multi_evidence() -> None:
    entry = _base_entry(
        {"cwe_ids": ["CWE-79"]},
        [
            _assertion("CNA", H_CNA, {"cwe_ids": ["CWE-79"]}),
            _assertion("NVD", H_NVD, {"cwe_ids": ["CWE-79", "CWE-89"]}),
        ],
    )
    families = [r.source_family for r in _claims_by_field(entry)["cwe_ids"].evidence_refs]
    assert families == ["CNA", "NVD"]


def test_empty_cwe_projection_is_unresolved() -> None:
    entry = _base_entry(
        {"cwe_ids": []},
        [
            _assertion("CNA", H_CNA, {"cwe_ids": []}),
            _assertion("NVD", H_NVD, {"cwe_ids": ["CWE-120"]}),
        ],
    )
    claim = _claims_by_field(entry)["cwe_ids"]
    assert claim.source_family == "UNRESOLVED"
    assert claim.evidence_refs == ()
    assert claim.raw_sha256 is None and claim.locator is None


def test_cvss_projects_from_nvd_metric_when_cna_has_none() -> None:
    entry = _base_entry(
        {
            "cvss_score": 7.8,
            "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
        },
        [
            _assertion("CNA", H_CNA, {"metrics": []}),
            _assertion(
                "NVD",
                H_NVD,
                {
                    "metrics": [
                        {
                            "score": 7.8,
                            "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                            "version": "3.1",
                            "source": "nvd@nist.gov",
                        },
                    ]
                },
            ),
        ],
    )
    by = _claims_by_field(entry)
    for field in ("cvss_score", "cvss_vector", "cvss_version"):
        assert by[field].source_family == "NVD"
        assert by[field].raw_sha256 == H_NVD


def test_cvss_prefers_cna_metric_when_both_carry_value() -> None:
    entry = _base_entry(
        {"cvss_score": 6.9, "cvss_vector": "CVSS:4.0/X", "cvss_version": "4.0"},
        [
            _assertion(
                "CNA",
                H_CNA,
                {
                    "metrics": [
                        {"score": 6.9, "vector": "CVSS:4.0/X", "version": "4.0", "source": "cna-uuid"},
                    ]
                },
            ),
            _assertion(
                "NVD",
                H_NVD,
                {
                    "metrics": [
                        {"score": 6.9, "vector": "CVSS:3.1/Y", "version": "3.1", "source": "nvd@nist.gov"},
                    ]
                },
            ),
        ],
    )
    claim = _claims_by_field(entry)["cvss_vector"]
    assert claim.source_family == "CNA"
    assert claim.predicted_value == "CVSS:4.0/X"


def test_unadopted_cvss_null_is_unresolved() -> None:
    entry = _base_entry(
        {"cvss_score": None, "cvss_vector": None, "cvss_version": None, "severity": "unknown"},
        [
            _assertion("CNA", H_CNA, {"metrics": []}),
            _assertion(
                "NVD",
                H_NVD,
                {
                    "metrics": [
                        {"score": 7.8, "vector": "CVSS:3.1/Z", "version": "3.1", "source": "nvd@nist.gov"},
                    ]
                },
            ),
        ],
    )
    by = _claims_by_field(entry)
    assert by["cvss_score"].source_family == "UNRESOLVED"
    assert by["cvss_vector"].source_family == "UNRESOLVED"
    assert by["severity"].source_family == "UNRESOLVED"


def test_kev_membership_binds_kev_catalog_true_or_false() -> None:
    for listed in (True, False):
        entry = _base_entry(
            {"kev_listed": listed},
            [_assertion("CNA", H_CNA, {}), _assertion("KEV", H_KEV, {"kev_listed": listed})],
        )
        claim = _claims_by_field(entry)["kev_listed"]
        assert claim.source_family == "KEV"
        assert claim.raw_sha256 == H_KEV


def test_epss_fields_bind_epss_snapshot() -> None:
    entry = _base_entry(
        {
            "epss_score": 0.07214,
            "epss_percentile": 0.94272,
            "epss_score_date": "2026-10-25",
            "epss_model_version": "v2026.06.15",
            "epss_checked_at": "2026-10-26T10:47:51+08:00",
        },
        [_assertion("CNA", H_CNA, {})],
        epss={"score": 0.07214, "model_version": "v2026.06.15", "score_date": "2026-10-25"},
        epss_evidence=_evidence(
            "first_epss",
            H_EPSS,
            "epss-csv-v1",
            "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        ),
    )
    by = _claims_by_field(entry)
    for field in (
        "epss_score",
        "epss_percentile",
        "epss_score_date",
        "epss_model_version",
        "epss_checked_at",
    ):
        assert by[field].source_family == "EPSS"
        assert by[field].raw_sha256 == H_EPSS
        assert by[field].locator.startswith("https://epss.")


def test_unknown_field_is_unresolved_not_forged_cna() -> None:
    entry = _base_entry(
        {"patch_available": True},
        [_assertion("CNA", H_CNA, {})],
    )
    claim = _claims_by_field(entry)["patch_available"]
    assert claim.source_family == "UNRESOLVED"
    assert claim.evidence_refs == ()


def test_delivery_claims_not_admitted_until_fact_gate_read() -> None:
    entry = _base_entry(
        {"title": "t", "kev_listed": False},
        [_assertion("CNA", H_CNA, {"title": "t"}), _assertion("KEV", H_KEV, {"kev_listed": False})],
    )
    claims = list(_delivery_claims("CVE-0001", entry))
    assert claims
    assert all(c.admitted is None for c in claims)
    bound = [c for c in claims if c.source_family != "UNRESOLVED"]
    assert all(c.gate_state == "FACT_GATE_UNREAD" for c in bound)

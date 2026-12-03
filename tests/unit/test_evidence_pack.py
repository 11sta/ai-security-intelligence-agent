"""Unit tests for the immutable evidence pack builder (synthetic fixtures).

These tests construct a minimal frozen run + raw capture tree under tmp_path,
so they never touch real data, the database, network or models.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evaluation.evidence_pack import (
    EvidencePackManifest,
    build_evidence_pack,
)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _write_raw(repo: Path, family: str, content: dict[str, object]) -> tuple[str, Path]:
    h = _sha(json.dumps(content, sort_keys=True).encode("utf-8"))
    p = repo / "data" / "raw" / family / "2026" / "10" / "snapshot" / f"{h}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(content, sort_keys=True), encoding="utf-8")
    return h, p


def _cna_job(cna_h: str, kev_h: str) -> dict[str, object]:
    cve = "CVE-2026-0001"
    return {
        "enrichment_selection": {"report_sha256": "sel_report"},
        "batch": {
            "documents": [
                {
                    "external_id": f"cve-source:{cve}",
                    "doc_type": "cve",
                    "evidence": {
                        "source_id": "cve_project",
                        "raw_sha256": cna_h,
                        "captured_at": "2026-10-01T00:00:00Z",
                        "parser_version": "pipeline-cve-source-json-v1",
                        "locator": "file:///C:/raw/cna.json",
                    },
                }
            ],
            "cves": [
                {
                    "cve_id": cve,
                    "assertions": [
                        {
                            "fact": {
                                "authority": "CNA",
                                "cwe_ids": ["CWE-79"],
                                "metrics": [{"score": 5.4, "vector": "V", "version": "3.1"}],
                            },
                            "evidence": {
                                "source_id": "cve_project",
                                "raw_sha256": cna_h,
                                "captured_at": "2026-10-01T00:00:00Z",
                                "parser_version": "pipeline-cve-source-json-v1",
                                "locator": "file:///C:/raw/cna.json",
                            },
                        },
                        {
                            "fact": {"authority": "KEV"},
                            "evidence": {
                                "source_id": "cisa_kev",
                                "raw_sha256": kev_h,
                                "captured_at": "2026-10-01T00:00:00Z",
                                "parser_version": "pipeline-kev-catalog-v2",
                                "locator": "https://example/kev.json",
                            },
                        },
                    ],
                    "epss_evidence": None,
                    "c_projection": {
                        "title": "t",
                        "cwe_ids": ["CWE-79"],
                        "cvss_score": 5.4,
                        "cvss_vector": "V",
                        "cvss_version": "3.1",
                        "severity": "MEDIUM",
                        "kev_listed": True,
                    },
                }
            ],
        },
    }


def _build_tree(tmp_path: Path, *, omit_kev: bool = False) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    freeze = tmp_path / "freeze"
    cna_h, _ = _write_raw(repo, "cve_project", {"cveMetadata": {"cveId": "CVE-2026-0001"}})
    kev_h = _sha(b'{"catalog":1}')
    if not omit_kev:
        kp = repo / "data" / "raw" / "cisa_kev" / "2026" / "10" / "catalog" / f"{kev_h}.json"
        kp.parent.mkdir(parents=True, exist_ok=True)
        kp.write_text('{"catalog":1}', encoding="utf-8")

    job = _cna_job(cna_h, kev_h)
    job_h = _sha(json.dumps(job, sort_keys=True).encode("utf-8"))
    jp = repo / "data" / "pipeline-review" / "deliveries" / f"{job_h}.job.json"
    jp.parent.mkdir(parents=True, exist_ok=True)
    jp.write_text(json.dumps(job), encoding="utf-8")

    freeze.mkdir(parents=True, exist_ok=True)
    manifest = {
        "run_id": "test-run",
        "samples": [
            {
                "sample_id": "CVE-0001",
                "cve_id": "CVE-2026-0001",
                "doc_external_id": None,
                "job_relative": f"data/pipeline-review/deliveries/{job_h}.job.json",
                "job_sha256": job_h,
            }
        ],
    }
    (freeze / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return repo, freeze


def test_pack_copies_and_verifies_evidence(tmp_path: Path) -> None:
    repo, freeze = _build_tree(tmp_path)
    out = tmp_path / "pack"
    m = build_evidence_pack(
        freeze_dir=freeze, repo_root=repo, output_dir=out, created_at="2026-10-01T00:00:00Z"
    )
    assert isinstance(m, EvidencePackManifest)
    assert m.stats["samples"] == 1
    assert m.stats["missing"] == 0
    # CNA + KEV originals copied
    fams = {f.source_family for f in m.files}
    assert fams == {"CNA", "KEV"}
    # Source job copied
    assert m.stats["jobs"] == 1
    # Manifest written and self-digest valid
    written = json.loads((out / "evidence_manifest.json").read_text(encoding="utf-8"))
    assert written["pack_sha256"] == m.pack_sha256
    # Copied files exist on disk
    for f in m.files:
        assert (out / f.relative_path).exists()


def test_missing_original_is_recorded_not_fabricated(tmp_path: Path) -> None:
    repo, freeze = _build_tree(tmp_path, omit_kev=True)
    out = tmp_path / "pack"
    m = build_evidence_pack(
        freeze_dir=freeze, repo_root=repo, output_dir=out, created_at="2026-10-01T00:00:00Z"
    )
    assert len(m.missing) == 1
    assert m.missing[0].source_family == "KEV"
    assert m.missing[0].reason == "ORIGINAL_NOT_PRESENT_LOCALLY"
    # CNA still packed; KEV not
    assert {f.source_family for f in m.files} == {"CNA"}


def test_pack_refuses_overwrite_without_flag(tmp_path: Path) -> None:
    repo, freeze = _build_tree(tmp_path)
    out = tmp_path / "pack"
    build_evidence_pack(freeze_dir=freeze, repo_root=repo, output_dir=out, created_at="2026-10-01T00:00:00Z")
    with pytest.raises(FileExistsError):
        build_evidence_pack(
            freeze_dir=freeze, repo_root=repo, output_dir=out, created_at="2026-10-02T00:00:00Z"
        )


def test_pack_overwrite_flag_allows_rebuild(tmp_path: Path) -> None:
    repo, freeze = _build_tree(tmp_path)
    out = tmp_path / "pack"
    build_evidence_pack(freeze_dir=freeze, repo_root=repo, output_dir=out, created_at="2026-10-01T00:00:00Z")
    m2 = build_evidence_pack(
        freeze_dir=freeze, repo_root=repo, output_dir=out, created_at="2026-10-02T00:00:00Z", overwrite=True
    )
    assert m2.created_at == "2026-10-02T00:00:00Z"

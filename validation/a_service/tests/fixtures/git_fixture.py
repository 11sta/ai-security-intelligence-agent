"""Helpers to build a deterministic local Git fixture repo for CVE collector tests.

The fixture creates a small repository that reproduces the A/M/D/R lifecycle
against real ``git``, so the collector's diff/rename logic is exercised against the
actual tool rather than a mock. No network is involved.

Layout (relative to the repo root)::

    cves/2025/1xxx/CVE-2025-0001.json
    cves/2025/1xxx/CVE-2025-0002.json
    cves/2026/1xxx/CVE-2026-0001.json

Commit sequence:

* commit 1  — add CVE-2025-0001.json
* commit 2  — modify CVE-2025-0001.json, add CVE-2025-0002.json
* commit 3  — rename CVE-2025-0002.json -> CVE-2025-0009.json, delete CVE-2025-0001.json
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def _cve_json(
    cve_id: str, *, state: str = "PUBLISHED", version: str = "5.1", extra: dict | None = None
) -> dict:
    record = {
        "dataType": "CVE_RECORD",
        "dataVersion": version,
        "cveMetadata": {
            "cveId": cve_id,
            "state": state,
            "datePublished": "2026-01-02T03:04:05.000Z",
            "dateUpdated": "2026-01-03T03:04:05.000Z",
        },
        "containers": {
            "cna": {
                "providerMetadata": {"orgId": "fixture"},
                "title": f"Title {cve_id}",
                "descriptions": [{"lang": "en", "value": f"Description {cve_id}"}],
                "affected": [
                    {
                        "vendor": "acme",
                        "product": "widget",
                        "versions": [{"version": "1.0", "status": "affected"}],
                        "status": "affected",
                    }
                ],
                "problemTypes": [{"descriptions": [{"type": "CWE", "value": "CWE-79"}]}],
                "metrics": [
                    {
                        "cvssMetricV31": [
                            {
                                "source": "fixture",
                                "cvssV3_1": {"baseScore": 8.8, "vectorString": "AV:N/AC:L"},
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://example.com/ref", "name": "ref"}],
            }
        },
    }
    if extra:
        record.update(extra)
    return record


def build_fixture_repo(root: Path) -> tuple[Path, dict[str, str]]:
    """Create the fixture repo under ``root`` and return (repo_dir, {label: sha}).

    The returned shas map labels "c1"/"c2"/"c3" to the commit object ids, so tests
    can seed a committed cursor at a specific commit.
    """
    repo = root / "cvelist"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "fixture")

    def _write(rel: str, data: dict) -> None:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    # commit 1
    _write("cves/2025/1xxx/CVE-2025-0001.json", _cve_json("CVE-2025-0001"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "c1 add CVE-2025-0001")
    c1 = _rev_parse(repo, "HEAD")

    # commit 2
    _write(
        "cves/2025/1xxx/CVE-2025-0001.json",
        _cve_json("CVE-2025-0001", extra={"modified": True}),
    )
    _write("cves/2025/1xxx/CVE-2025-0002.json", _cve_json("CVE-2025-0002"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "c2 modify 0001 add 0002")
    c2 = _rev_parse(repo, "HEAD")

    # commit 3 — rename 0002 -> 0009 (content cveId updated to match), delete 0001.
    # `git mv` moves the *indexed* blob; stage the content edit first so the moved
    # file carries the corrected cveId.
    _write("cves/2025/1xxx/CVE-2025-0002.json", _cve_json("CVE-2025-0009"))
    _git(repo, "add", "cves/2025/1xxx/CVE-2025-0002.json")
    _git(repo, "mv", "cves/2025/1xxx/CVE-2025-0002.json", "cves/2025/1xxx/CVE-2025-0009.json")
    _git(repo, "rm", "-q", "cves/2025/1xxx/CVE-2025-0001.json")
    _git(repo, "commit", "-q", "-m", "c3 rename 0002 delete 0001")
    c3 = _rev_parse(repo, "HEAD")

    return repo, {"c1": c1, "c2": c2, "c3": c3}


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _rev_parse(repo: Path, ref: str) -> str:
    out = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", ref], check=True, capture_output=True, text=True
    )
    return out.stdout.strip()

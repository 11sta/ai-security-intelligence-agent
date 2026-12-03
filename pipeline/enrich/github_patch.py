"""Bounded GitHub repair declarations only; no upstream access or CNA impersonation."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from pipeline.enrich.cve import CveFact


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate GitHub JSON object field")
    return dict(pairs)


def parse_github_patch(content: bytes, *, cve_id: str, ghsa_id: str) -> CveFact:
    if not content or len(content) > 4_000_000 or re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id) is None:
        raise ValueError("bounded GitHub response and explicit CVE required")
    decoded = json.loads(content, object_pairs_hook=_unique_object)
    records = decoded if isinstance(decoded, list) else [decoded]
    if not 1 <= len(records) <= 100 or any(not isinstance(r, dict) for r in records):
        raise ValueError("bounded GitHub advisory list required")
    matched = [r for r in records if r.get("ghsa_id") == ghsa_id]
    if len(matched) != 1:
        raise ValueError("one explicitly identified GitHub advisory required")
    record = matched[0]
    if record.get("cve_id") != cve_id or "withdrawn_at" not in record or record["withdrawn_at"] is not None:
        raise ValueError("GitHub identity differs or declaration withdrawn; retain old facts")
    updated = record.get("updated_at")
    if not isinstance(updated, str):
        raise TypeError("GitHub publisher modification version must be a string")
    vulnerabilities = record.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not 1 <= len(vulnerabilities) <= 100:
        raise ValueError("bounded GitHub package declarations required")
    fixed = []
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("package"), dict):
            raise TypeError("GitHub package declaration must be an object")
        package = vulnerability["package"]
        name = package.get("name")
        version = vulnerability.get("first_patched_version")
        if (
            package.get("ecosystem") != "pip"
            or not isinstance(name, str)
            or not isinstance(version, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", name) is None
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,126}", version) is None
        ):
            raise ValueError("explicit pip package patch required; do not clear retained fixes")
        fixed.append(name + ": " + version)
    return CveFact(
        cve_id=cve_id,
        authority="GHSA",
        ghsa_id=ghsa_id,
        modified_at=datetime.fromisoformat(updated),
        fixed_versions=tuple(sorted(set(fixed))),
    )

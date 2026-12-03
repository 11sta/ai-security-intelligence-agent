"""CVE 5.1 CNA version shapes, not a generic version comparator or fix oracle.

Validate the source's declaration without rewriting its strings or order.
No network, DB, dependencies, range expansion or sorting by unknown schemes.
"""

from __future__ import annotations

import copy
import json
from typing import Any

FIELDS = frozenset({"version", "status", "versionType", "lessThan", "lessThanOrEqual", "changes"})
METADATA = frozenset({"vendor", "product", "default_status"})
STATUSES = frozenset({"affected", "unaffected", "unknown"})
CNA_VERSION_DECLARATIONS = "cna_version_declarations"
CNA_VERSION_FIELD = "cna_affected_versions"


def extract_version_declarations(affected: object) -> list[dict[str, Any]]:
    """Retain ordered product/version declarations, never flatten or infer fixes.

    This A-only view uses the existing field-assertion JSON, not a C schema change.
    Missing versions/defaultStatus stay absent; raw retains other product metadata.
    Array position is preserved so persistence can bind an exact original pointer.
    """
    if not isinstance(affected, list):
        raise TypeError("CNA affected declarations must be a list")
    if len(affected) > 1000:
        raise ValueError("CNA affected product budget exceeded")
    declarations: list[dict[str, Any]] = []
    total = 0
    for product in affected:
        if not isinstance(product, dict):
            raise TypeError("CNA affected product must be an object")
        for key in ("vendor", "product"):
            if key in product:
                _text(product[key], maximum=255)
        if "defaultStatus" in product:
            validate_status(product["defaultStatus"])
        if "versions" in product:
            entries = product["versions"]
            if not isinstance(entries, list):
                raise TypeError("CNA product versions must be a list")
            total += len(entries)
            if total > 5000:
                raise ValueError("CNA retained version budget exceeded")
            for entry in entries:
                validate_version_entry(entry)
        declarations.append(
            copy.deepcopy(
                {
                    key: product[key]
                    for key in ("vendor", "product", "defaultStatus", "versions")
                    if key in product
                }
            )
        )
    if len(json.dumps(declarations, ensure_ascii=False, allow_nan=False).encode()) > 2_000_000:
        raise ValueError("CNA retained declaration byte budget exceeded")
    return declarations


def _text(value: object, *, maximum: int = 1024) -> str:
    if not isinstance(value, str):
        raise TypeError("CNA version field must be text")
    if not 1 <= len(value) <= maximum or not value.strip() or any(ord(char) < 32 for char in value):
        raise ValueError("invalid bounded CNA version field")
    return value


def validate_status(value: object) -> None:
    if _text(value) not in STATUSES:
        raise ValueError("invalid CNA version status")


def validate_version_entry(value: object) -> None:
    """Require the source's comparison scheme for ranges; never infer semver.

    changes are retained in original order. Duplicate/conflicting at-points
    cannot be resolved here. A caller must not present this as range evaluation.
    """
    if not isinstance(value, dict):
        raise TypeError("CNA version entry must be an object")
    if not {"version", "status"} <= value.keys() or not value.keys() <= FIELDS:
        raise ValueError("invalid CNA version entry fields")
    _text(value["version"])
    validate_status(value["status"])
    upper = [key for key in ("lessThan", "lessThanOrEqual") if key in value]
    if len(upper) > 1:
        raise ValueError("CNA range cannot have two upper boundaries")
    if upper and "versionType" not in value:
        raise ValueError("CNA range requires explicit versionType")
    if "versionType" in value:
        _text(value["versionType"], maximum=128)
    for key in upper:
        _text(value[key])
    if "changes" not in value:
        return
    changes = value["changes"]
    if not isinstance(changes, list):
        raise TypeError("CNA status changes must be a list")
    if not upper or not 1 <= len(changes) <= 100:
        raise ValueError("bounded CNA changes require a version range")
    seen: set[str] = set()
    for change in changes:
        if not isinstance(change, dict):
            raise TypeError("CNA status change must be an object")
        if set(change) != {"at", "status"}:
            raise ValueError("invalid CNA status change fields")
        point = _text(change["at"])
        validate_status(change["status"])
        if point in seen:
            raise ValueError("duplicate or conflicting CNA status change point")
        seen.add(point)


def validate_version_facts(facts: tuple[dict[str, Any], ...]) -> None:
    """Recheck A-side retained CNA entries, excluding only known A metadata."""
    if len(facts) > 5000:
        raise ValueError("CNA retained version budget exceeded")
    for fact in facts:
        validate_version_entry({key: value for key, value in fact.items() if key not in METADATA})
        if fact.get("default_status") is not None:
            validate_status(fact["default_status"])

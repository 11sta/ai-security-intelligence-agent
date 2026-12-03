"""Evidence-bearing inventory screening, never an exploitability or exposure test.

Only exact vendor/product identities and numeric semver releases are evaluated.
Unsupported schemes, aliases, conflicting declarations and missing facts stay
unknown. No display strings, fixes, CPE substrings or LLM guesses are compared.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import Field, field_validator

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.resolver import FactAssertion, resolve_cve

Status = Literal["affected_candidate", "not_affected", "unknown", "different_product"]
_RELEASE = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,2}\Z")
_PLACEHOLDERS = frozenset({"", "n/a", "na", "unknown", "*", "-"})


class AssetIdentity(FactModel):
    id: str = Field(min_length=1, max_length=64)
    vendor: str | None = Field(default=None, max_length=128)
    product: str | None = Field(default=None, max_length=128)
    version: str | None = Field(default=None, max_length=64)

    @field_validator("id", "vendor", "product", "version")
    @classmethod
    def clean_text(cls, value: str | None) -> str | None:
        if value is not None and (value != value.strip() or any(ord(c) < 32 for c in value)):
            raise ValueError("bounded literal asset identity required")
        return value


class IdentityMapping(FactModel):
    """Operator-confirmed identity, never inferred from a name or an LLM."""

    asset_id: str | None = Field(default=None, min_length=1, max_length=64)
    asset_vendor: str = Field(min_length=1, max_length=128)
    asset_product: str = Field(min_length=1, max_length=128)
    source_vendor: str = Field(min_length=1, max_length=128)
    source_product: str = Field(min_length=1, max_length=128)
    basis: str = Field(min_length=1, max_length=1024)

    @field_validator("asset_vendor", "asset_product", "source_vendor", "source_product", "basis")
    @classmethod
    def literal_text(cls, value: str) -> str:
        if value != value.strip() or any(ord(c) < 32 for c in value):
            raise ValueError("literal operator identity mapping required")
        return value


class AssetAssessment(FactModel):
    asset_id: str
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    status: Status
    reason: str
    evidence: tuple[Evidence, ...] = ()
    declarations: tuple[dict[str, Any], ...] = ()
    identity_mapping: IdentityMapping | None = None
    method: Literal["cna-numeric-semver-v1"] = "cna-numeric-semver-v1"
    limitation: str = (
        "Inventory identity/version screening only; deployment, configuration, "
        "reachability, exploitability and inventory freshness are not verified."
    )


def _identity(value: str | None) -> str:
    return (value or "").strip().casefold()


def _release(value: object) -> tuple[int, int, int] | None:
    if not isinstance(value, str) or _RELEASE.fullmatch(value) is None:
        return None
    parts = [int(part) for part in value.split(".")]
    parts.extend([0] * (3 - len(parts)))
    return parts[0], parts[1], parts[2]


def _evaluate(entry: dict[str, Any], version: tuple[int, int, int]) -> str | None:
    """None means outside this explicit range; 'unknown' is not outside."""
    if entry.get("versionType") != "semver":
        return "unknown"
    lower = _release(entry.get("version"))
    upper_key = next((key for key in ("lessThan", "lessThanOrEqual") if key in entry), None)
    upper = _release(entry[upper_key]) if upper_key else lower
    if lower is None or upper is None or upper < lower:
        return "unknown"
    if upper == lower and upper_key == "lessThan":
        return "unknown"
    changes: list[tuple[tuple[int, int, int], str]] = []
    for change in entry.get("changes", []):
        point = _release(change["at"])
        if (
            point is None
            or point < lower
            or point > upper
            or (point == upper and upper_key == "lessThan")
            or any(prior == point for prior, _ in changes)
        ):
            return "unknown"
        changes.append((point, change["status"]))
    if version < lower or version > upper or (version == upper and upper_key == "lessThan"):
        return None
    status: str = entry["status"]
    for point, next_status in sorted(changes):
        if version >= point:
            status = next_status
    return status


def assess_asset(
    asset: AssetIdentity,
    cve_id: str,
    assertions: tuple[FactAssertion, ...],
    *,
    identity_mappings: tuple[IdentityMapping, ...] = (),
) -> AssetAssessment:
    """Use current CNA facts only; source metadata remains attached to results."""

    def result(status: Status, reason: str, **extra: Any) -> AssetAssessment:
        return AssetAssessment(asset_id=asset.id, cve_id=cve_id, status=status, reason=reason, **extra)

    if not assertions or len(assertions) > 100:
        return result("unknown", "missing_or_excessive_source_assertions")
    if any(assertion.fact.cve_id != cve_id for assertion in assertions):
        return result("unknown", "source_cve_identity_mismatch")
    try:
        selected = resolve_cve(assertions).selected_cna
    except (ValueError, TypeError):
        return result("unknown", "conflicting_or_invalid_source_assertions")
    if selected is None:
        return result("unknown", "no_cna_version_declarations")
    evidence = tuple(a.evidence for a in assertions if a.fact == selected)
    facts = selected.version_facts
    if not facts:
        return result("unknown", "no_cna_version_declarations", evidence=evidence)
    vendor, product = _identity(asset.vendor), _identity(asset.product)
    if vendor in _PLACEHOLDERS or product in _PLACEHOLDERS:
        return result("unknown", "incomplete_asset_identity", evidence=evidence)
    mapping: IdentityMapping | None = None
    if len(identity_mappings) > 100:
        return result("unknown", "excessive_identity_mappings", evidence=evidence)
    mappings = tuple(
        item
        for item in identity_mappings
        if item.asset_id in {None, asset.id}
        if (_identity(item.asset_vendor), _identity(item.asset_product)) == (vendor, product)
    )
    if len(mappings) > 1:
        return result("unknown", "ambiguous_identity_mappings", evidence=evidence)
    if mappings:
        mapping = mappings[0]
        vendor, product = _identity(mapping.source_vendor), _identity(mapping.source_product)
        if vendor in _PLACEHOLDERS or product in _PLACEHOLDERS:
            return result("unknown", "incomplete_mapped_identity", evidence=evidence)
    matching = tuple(
        entry
        for entry in facts
        if _identity(entry.get("vendor")) == vendor and _identity(entry.get("product")) == product
    )
    if not matching:
        # Vendor aliases are deliberately not guessed from a matching product.
        same_product = any(_identity(entry.get("product")) == product for entry in facts)
        incomplete = any(
            _identity(entry.get("vendor")) in _PLACEHOLDERS
            or _identity(entry.get("product")) in _PLACEHOLDERS
            for entry in facts
        )
        if same_product or incomplete:
            return result("unknown", "source_identity_requires_review", evidence=evidence)
        return result("different_product", "no_exact_product_identity", evidence=evidence)
    details = {"evidence": evidence, "declarations": matching, "identity_mapping": mapping}
    version = _release(asset.version)
    if version is None:
        return result("unknown", "unsupported_or_missing_asset_version", **details)
    evaluated = [_evaluate(entry, version) for entry in matching]
    statuses = {status for status in evaluated if status is not None}
    if "unknown" in statuses or len(statuses) > 1:
        return result("unknown", "unsupported_or_conflicting_version_declarations", **details)
    if statuses == {"affected"}:
        return result("affected_candidate", "explicit_cna_version_range", **details)
    if statuses == {"unaffected"}:
        return result("not_affected", "explicit_cna_unaffected_version", **details)
    defaults = {entry.get("default_status") for entry in matching}
    if defaults == {"unaffected"}:
        return result("not_affected", "explicit_cna_default_unaffected", **details)
    return result("unknown", "outside_ranges_without_explicit_unaffected_default", **details)

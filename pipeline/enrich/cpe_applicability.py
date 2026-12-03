"""Bounded applicability evidence and comparison; not an asset inference engine.

Only exact points and explicitly declared numeric semver ranges are compared.
Unknown aliases, custom versions and complex conditions stop inference. Complete
raw JSON remains bound to each source; no condition is removed to make a list.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from functools import lru_cache
from typing import Any, Literal

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cpe import uri_to_formatted, validate_cpe
from pipeline.enrich.versions import validate_version_entry

POLICY: Literal["cpe-applicability-v1"] = "cpe-applicability-v1"
MAX_BYTES = 2_000_000
MAX_CANDIDATES = 10_000


class CpeContextEvidence(FactModel):
    policy: Literal["cpe-applicability-v1"] = POLICY
    format: Literal["cna", "nvd"]
    evidence: Evidence
    payload: dict[str, Any]


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _identity(cpe: str) -> tuple[str, ...] | None:
    formatted = uri_to_formatted(cpe) if cpe.startswith("cpe:/") else validate_cpe(cpe)
    # Escaped separators/wildcards need the full name matcher, outside this policy.
    if "\\" in formatted:
        return None
    parts = formatted.split(":")[2:]
    if any("*" in p or "?" in p or p == "-" for p in parts[:3]):
        return None
    if parts[4] != "*":
        return None  # Hotfix/update semantics, including NA, are not generalized.
    return tuple(p.lower() for p in (*parts[:3], *parts[5:]))


def _tree(value: object, *, depth: int = 0, budget: list[int]) -> None:
    if not isinstance(value, dict) or depth > 12:
        raise ValueError("bounded applicability objects required")
    budget[0] += 1
    if budget[0] > 10_000:
        raise ValueError("applicability node budget exceeded")
    if "operator" in value and value["operator"] not in {"AND", "OR"}:
        raise ValueError("invalid applicability operator")
    if "negate" in value and type(value["negate"]) is not bool:
        raise ValueError("invalid applicability negation")
    if "cpeMatch" in value:
        if not isinstance(value["cpeMatch"], list):
            raise ValueError("applicability matches must be an array")
        for match in value["cpeMatch"]:
            budget[0] += 1
            if budget[0] > 10_000:
                raise ValueError("applicability match budget exceeded")
            if not isinstance(match, dict) or type(match.get("vulnerable")) is not bool:
                raise ValueError("invalid applicability match")
            validate_cpe(match["criteria"])
            for key in (
                "versionStartIncluding",
                "versionStartExcluding",
                "versionEndIncluding",
                "versionEndExcluding",
            ):
                if key in match and (not isinstance(match[key], str) or not match[key]):
                    raise ValueError("invalid applicability version bound")
    if "nodes" in value:
        if not isinstance(value["nodes"], list):
            raise ValueError("applicability nodes must be an array")
        for child in value["nodes"]:
            _tree(child, depth=depth + 1, budget=budget)


def context_from_raw(
    content: bytes, *, format: Literal["cna", "nvd"], evidence: Evidence
) -> CpeContextEvidence:
    if not content or len(content) > MAX_BYTES or hashlib.sha256(content).hexdigest() != evidence.raw_sha256:
        raise ValueError("applicability raw hash or budget differs")
    payload = json.loads(content)
    if not isinstance(payload, dict):
        raise ValueError("structured applicability object required")
    identity = (
        payload.get("cveMetadata", {}).get("cveId") if format == "cna" else payload.get("cve", {}).get("id")
    )
    if not isinstance(identity, str) or re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identity) is None:
        raise ValueError("applicability CVE identity required")
    if format == "cna":
        containers = payload["containers"]
        if (
            not isinstance(containers, dict)
            or not isinstance(containers.get("cna"), dict)
            or not isinstance(containers.get("adp", []), list)
            or len(containers.get("adp", [])) > 100
        ):
            raise ValueError("bounded CNA/ADP source containers required")
        sections = [containers["cna"], *containers.get("adp", [])]
        budget = [0]
        for section in sections:
            if not isinstance(section, dict):
                raise ValueError("applicability source container must be an object")
            affected = section.get("affected", [])
            if not isinstance(affected, list) or len(affected) > 1000:
                raise ValueError("bounded affected products required")
            for product in affected:
                if not isinstance(product, dict):
                    raise ValueError("invalid affected product")
                if (
                    not isinstance(product.get("cpes", []), list)
                    or len(product.get("cpes", [])) > 1000
                    or not isinstance(product.get("versions", []), list)
                    or len(product.get("versions", [])) > 5000
                ):
                    raise ValueError("bounded product CPEs and version declarations required")
                for cpe in product.get("cpes", []):
                    _identity(cpe)
                for version in product.get("versions", []):
                    validate_version_entry(version)
            for configuration in section.get("cpeApplicability", []):
                _tree(configuration, budget=budget)
    else:
        configurations = payload["cve"].get("configurations", [])
        if not isinstance(configurations, list) or len(configurations) > 1000:
            raise ValueError("bounded NVD configurations required")
        budget = [0]
        for configuration in configurations:
            _tree(configuration, budget=budget)
    # Entire JSON, including ADP, descriptions, AND/OR/negate, ranges and default
    # status, is retained. Raw bytes and their original hash remain separate.
    _json(payload)
    return CpeContextEvidence(format=format, evidence=evidence, payload=payload)


def _semver(value: object) -> tuple[int, ...] | None:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value) is None
    ):
        return None
    return tuple(int(part) for part in value.split("."))


def _claims(binding: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
    claims: list[dict[str, Any]] = []
    reasons: set[str] = set()
    if binding["format"] == "nvd":
        # NVD vulnerable=false is an environmental criterion, never an explicit
        # unaffected claim. This v1 retains its tree without evaluating it.
        if binding["payload"]["cve"].get("configurations"):
            reasons.add("NVD_CONDITIONAL_TREE_RETAINED_NOT_INFERRED")
        return claims, reasons | {"NVD_STATUS_NOT_VENDOR_UNAFFECTED"}
    containers = binding["payload"]["containers"]
    sections = [("/containers/cna", containers["cna"])] + [
        (f"/containers/adp/{i}", value) for i, value in enumerate(containers.get("adp", []))
    ]
    for pointer, section in sections:
        publisher = section.get("providerMetadata", {}).get("orgId")
        if not publisher:
            reasons.add("PUBLISHER_IDENTITY_UNKNOWN")
            continue
        if section.get("descriptions") or section.get("cpeApplicability"):
            reasons.add("UNMODELED_DESCRIPTION_OR_APPLICABILITY_CONDITIONS")
            continue
        for index, product in enumerate(section.get("affected", [])):
            identities = {_identity(cpe) for cpe in product.get("cpes", [])}
            identities.discard(None)
            unsupported = set(product) - {
                "vendor",
                "product",
                "cpes",
                "versions",
                "defaultStatus",
                "packageName",
            }
            if unsupported or not identities:
                reasons.add("PRODUCT_IDENTITY_OR_CONDITIONS_UNKNOWN")
                continue
            if product.get("defaultStatus"):
                reasons.add("DEFAULT_STATUS_OUTSIDE_EXPLICIT_RANGE_NOT_EXPANDED")
            if len(claims) + len(identities) * len(product.get("versions", [])) > 5000:
                reasons.add("PRODUCT_VERSION_ANALYSIS_BUDGET_EXCEEDED")
                continue
            for vi, version in enumerate(product.get("versions", [])):
                status = version.get("status")
                low = _semver(version.get("version"))
                upper_value = version.get("lessThan", version.get("lessThanOrEqual"))
                high = _semver(upper_value) if upper_value is not None else low
                if (
                    version.get("versionType") != "semver"
                    or version.get("changes")
                    or low is None
                    or high is None
                    or status not in {"affected", "unaffected"}
                    or low > high
                ):
                    reasons.add("CUSTOM_VERSION_OR_STATUS_NOT_COMPARABLE")
                    continue
                for identity in identities:
                    claims.append(
                        {
                            "identity": identity,
                            "low": low,
                            "high": high,
                            "high_inclusive": upper_value is None or "lessThanOrEqual" in version,
                            "status": status,
                            "publisher": publisher,
                            "pointer": f"{pointer}/affected/{index}/versions/{vi}",
                            "raw_sha256": binding["raw_sha256"],
                            "source_id": binding["source_id"],
                        }
                    )
    return claims, reasons


def _overlap(left: dict[str, Any], right: dict[str, Any]) -> bool:
    low, high = max(left["low"], right["low"]), min(left["high"], right["high"])
    if low < high:
        return True
    if low != high:
        return False
    return all(low < row["high"] or row["high_inclusive"] for row in (left, right))


@lru_cache(maxsize=16)
def _compare(encoded: str) -> str:
    bindings = tuple(json.loads(encoded))
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    reasons: set[str] = set()
    count = 0
    signatures = []
    for binding in bindings:
        claims, unknown = _claims(binding)
        if count + len(claims) > MAX_CANDIDATES:
            reasons.add("CLAIM_ANALYSIS_BUDGET_EXCEEDED")
            break
        signatures.append(
            {
                _json({key: row[key] for key in ("identity", "low", "high", "high_inclusive", "status")})
                for row in claims
            }
        )
        reasons.update(unknown)
        count += len(claims)
        for claim in claims:
            groups[claim["identity"]].append(claim)
    examined, overlapping = 0, 0
    conflicts = []
    vendor_names: dict[tuple[str, str], set[str]] = defaultdict(set)
    for identity in groups:
        vendor_names[(identity[0], identity[2])].add(identity[1])
    if any(len(names) > 1 for names in vendor_names.values()):
        reasons.add("UNVERIFIED_PRODUCT_ALIAS")
    for identity in sorted(groups):
        if len({row["publisher"] for row in groups[identity]}) < 2:
            continue
        # Sweep only potentially overlapping intervals within an identical
        # declared product identity. No Cartesian CNA x NVD enumeration.
        active: list[dict[str, Any]] = []
        for claim in sorted(groups[identity], key=lambda row: (row["low"], row["high"], row["pointer"])):
            active = [prior for prior in active if prior["high"] >= claim["low"]]
            for prior in active:
                examined += 1
                if examined > MAX_CANDIDATES:
                    reasons.add("CANDIDATE_BUDGET_EXCEEDED")
                    break
                if prior["publisher"] == claim["publisher"]:
                    continue
                if _overlap(prior, claim):
                    overlapping += 1
                    if prior["status"] != claim["status"]:
                        conflicts.append({"left": prior, "right": claim})
                        reasons.add("STOPPED_AFTER_PROVEN_CONTRADICTION")
                        break
            if examined > MAX_CANDIDATES or conflicts:
                break
            active.append(claim)
        if examined > MAX_CANDIDATES or conflicts:
            break
    if len(bindings) < 2:
        reasons.add("SINGLE_SOURCE_NO_CROSS_SOURCE_EQUIVALENCE_PROOF")
    if not count:
        reasons.add("NO_SUPPORTED_COMPARISON_CLAIMS")
    state = (
        "CONFLICT"
        if conflicts
        else "UNKNOWN"
        if reasons
        else "EQUIVALENT"
        if all(s == signatures[0] for s in signatures)
        else "DIFFERENT_SCOPE"
    )
    return _json(
        {
            "policy": POLICY,
            "evidence_quality": "VALID",
            "relation": state,
            "reasons": sorted(reasons),
            "conflicts": conflicts,
            "coverage": {
                "source_contexts": len(bindings),
                "source_contexts_examined": len(signatures),
                "supported_claims": count,
                "product_groups": len(groups),
                "candidate_pairs_examined": min(examined, MAX_CANDIDATES),
                "overlapping_pairs": overlapping,
                "complete": not reasons,
            },
            "projection": {
                "field": "cpe_matches",
                "operation": "CLEAR",
                "reason": "SOURCE_APPLICABILITY_RETAINED_NO_UNCONDITIONAL_ASSET_LIST",
            },
        }
    )


def compare_contexts(bindings: tuple[CpeContextEvidence, ...]) -> dict[str, Any]:
    if not bindings or len(bindings) > 100:
        raise ValueError("bounded applicability context set required")
    ids = {
        b.payload.get("cveMetadata", {}).get("cveId")
        if b.format == "cna"
        else b.payload.get("cve", {}).get("id")
        for b in bindings
    }
    if len(ids) != 1:
        raise ValueError("applicability contexts must describe one CVE")
    # Capture time/locator cannot order or change source applicability. Cache
    # only immutable source content + publisher identity + versioned policy.
    keys = sorted(
        {
            _json(
                {
                    "policy": b.policy,
                    "format": b.format,
                    "source_id": b.evidence.source_id,
                    "raw_sha256": b.evidence.raw_sha256,
                    "payload": b.payload,
                }
            )
            for b in bindings
        }
    )
    encoded = "[" + ",".join(keys) + "]"
    if len(encoded.encode()) > 16_000_000:
        raise ValueError("applicability comparison input budget exceeded")
    # Return a fresh object; callers cannot mutate cached policy output.
    return json.loads(_compare(encoded))


def comparison_cache_info() -> dict[str, int]:
    info = _compare.cache_info()
    return {"hits": info.hits, "misses": info.misses, "size": info.currsize}

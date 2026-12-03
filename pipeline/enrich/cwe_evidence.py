"""Raw-bound publisher CWE declarations; classifications are not exclusive labels."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cwe import extract_cwes, validate_cwe_id

POLICY: Literal["publisher-cwe-declarations-v1"] = "publisher-cwe-declarations-v1"


class CweContextEvidence(FactModel):
    policy: Literal["publisher-cwe-declarations-v1"] = POLICY
    cve_id: str
    evidence: Evidence
    declarations: tuple[dict[str, Any], ...]
    invalid_assertions: tuple[dict[str, str], ...] = ()


def context_from_raw(
    content: bytes, *, format: Literal["cna", "nvd"], evidence: Evidence
) -> CweContextEvidence:
    if len(content) > 4_000_000 or hashlib.sha256(content).hexdigest() != evidence.raw_sha256:
        raise ValueError("CWE evidence raw hash or byte budget differs")
    data = json.loads(content)
    rows: list[dict[str, Any]] = []
    invalid: list[dict[str, str]] = []
    total = 0

    def collect(
        groups: Any, pointer: str, *, cna: bool, provider: dict[str, Any], role: str, record_version: Any
    ) -> None:
        nonlocal total
        if not isinstance(groups, list) or len(groups) > 1000:
            raise ValueError("bounded CWE group list required")
        if not isinstance(provider, dict):
            invalid.append({"json_pointer": pointer, "reason": "INVALID_PROVIDER_METADATA"})
            provider = {}
        if role == "ADP" and groups and not (provider.get("orgId") or provider.get("shortName")):
            invalid.append({"json_pointer": pointer, "reason": "ADP_PROVIDER_NOT_DECLARED"})
        for gi, group in enumerate(groups):
            key = "descriptions" if cna else "description"
            if not isinstance(group, dict) or not isinstance(group.get(key), list):
                invalid.append({"json_pointer": f"{pointer}/{gi}", "reason": "INVALID_ASSERTION"})
                continue
            source = provider if cna else {"orgId": group.get("source")}
            source_type = None if cna else group.get("type")
            for name in ("orgId", "shortName", "dateUpdated"):
                value = source.get(name)
                if value is not None and (
                    not isinstance(value, str) or len(value) > 512 or any(ord(c) < 32 for c in value)
                ):
                    invalid.append({"json_pointer": f"{pointer}/{gi}", "reason": "INVALID_PROVIDER_METADATA"})
                    source = {**source, name: None}
            if source_type is not None and (not isinstance(source_type, str) or len(source_type) > 64):
                invalid.append({"json_pointer": f"{pointer}/{gi}", "reason": "INVALID_SOURCE_ROLE"})
                source_type = None

            for di, item in enumerate(group[key]):
                total += 1
                if total > 1000:
                    raise ValueError("CWE declaration budget exceeded")
                location = f"{pointer}/{gi}/{key}/{di}"
                try:
                    ids = extract_cwes([{key: [item]}], cna=cna)
                except (ValueError, TypeError):
                    invalid.append({"json_pointer": location, "reason": "INVALID_ASSERTION"})
                    continue
                for identity in ids:
                    rows.append(
                        {
                            "cwe_id": identity,
                            "json_pointer": location,
                            "provider_id": source.get("orgId"),
                            "provider_name": source.get("shortName"),
                            "role": role,
                            "source_type": source_type,
                            "record_version": record_version,
                            "provider_version": source.get("dateUpdated"),
                        }
                    )

    if format == "cna":
        identity = data["cveMetadata"]["cveId"]
        version = data["cveMetadata"].get("dateUpdated")
        containers = data["containers"]
        cna = containers["cna"]
        collect(
            cna.get("problemTypes", []),
            "/containers/cna/problemTypes",
            cna=True,
            provider=cna.get("providerMetadata", {}),
            role="CNA",
            record_version=version,
        )
        adp = containers.get("adp", [])
        if not isinstance(adp, list) or len(adp) > 100:
            raise ValueError("bounded ADP list required")
        for i, row in enumerate(adp):
            if not isinstance(row, dict):
                invalid.append({"json_pointer": f"/containers/adp/{i}", "reason": "INVALID_ASSERTION"})
                continue
            collect(
                row.get("problemTypes", []),
                f"/containers/adp/{i}/problemTypes",
                cna=True,
                provider=row.get("providerMetadata", {}),
                role="ADP",
                record_version=version,
            )
    else:
        cve = data.get("cve", data)
        identity = cve["id"]
        collect(
            cve.get("weaknesses", []),
            "/cve/weaknesses",
            cna=False,
            provider={},
            role="NVD_WEAKNESS",
            record_version=cve.get("lastModified"),
        )
    return CweContextEvidence(
        cve_id=identity, evidence=evidence, declarations=tuple(rows), invalid_assertions=tuple(invalid)
    )


def summarize(contexts: tuple[CweContextEvidence, ...]) -> dict[str, Any]:
    declarations: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    groups: dict[tuple[str, str, str], set[str]] = {}
    for context in contexts:
        for row in context.declarations:
            validate_cwe_id(row["cwe_id"])
            declarations.append(
                {**row, "cve_id": context.cve_id, "evidence": context.evidence.model_dump(mode="json")}
            )
            key = (context.evidence.source_id, str(row.get("provider_id")), row["role"])
            groups.setdefault(key, set()).add(row["cwe_id"])
        invalid.extend(
            {**row, "evidence": context.evidence.model_dump(mode="json")}
            for row in context.invalid_assertions
        )
    return {
        "policy": POLICY,
        "state": "INVALID_ASSERTION"
        if invalid
        else "VALID_MULTI_SOURCE"
        if len(groups) > 1
        else "VALID_SINGLE_SOURCE"
        if declarations
        else "NOT_DECLARED",
        "source_divergence": len({tuple(sorted(ids)) for ids in groups.values()}) > 1,
        "normalized_cwe_ids": sorted({row["cwe_id"] for row in declarations}),
        "declarations": declarations,
        "invalid_assertions": invalid,
        "boundary": "Publisher classifications, not independent corroboration or exclusive root-cause verdicts",
    }

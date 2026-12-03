"""CNA/NVD/KEV structured extraction with existing C output types.

Pure functions only. Raw payloads remain the evidence authority. Full version
entries are retained A-side; display strings do not replace their semantics.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime
from typing import Any, Literal

from pydantic import (
    AwareDatetime,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from pipeline.contracts import FactModel, Severity, web_url
from pipeline.enrich.cpe import CnaCpeUriDeclaration, uri_to_formatted, validate_cpe, validate_cpes
from pipeline.enrich.cvss2 import base_score as cvss2_base_score
from pipeline.enrich.cvss3 import base_score
from pipeline.enrich.cvss4 import base_score as cvss4_base_score
from pipeline.enrich.cvss4 import omit_undefined_optional
from pipeline.enrich.cwe import extract_cwes, validate_cwe_ids
from pipeline.enrich.fixes import FixedVersionClaim, extract_fixed_claims
from pipeline.enrich.versions import validate_status, validate_version_entry, validate_version_facts


class CvssFact(FactModel):
    score: float = Field(ge=0, le=10)
    # A retains complete CVSS4 declarations. C's 128-character projection is a
    # separate boundary; never use a database column width to discard evidence.
    vector: str = Field(min_length=1, max_length=255)
    version: Literal["2.0", "3.0", "3.1", "4.0"]
    source: str = Field(min_length=1, max_length=255)

    @field_validator("score", mode="before")
    @classmethod
    def not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise TypeError("boolean is not a CVSS score")
        return value

    @model_validator(mode="after")
    def score_scale(self) -> CvssFact:
        if self.version != "4.0" and len(self.vector) > 128:
            raise ValueError("CVSS2/3 vector exceeds the retained legacy budget")
        if round(self.score, 1) != self.score:
            raise ValueError("CVSS base score must use at most one decimal")
        if self.version != "2.0" and not self.vector.startswith(f"CVSS:{self.version}/"):
            raise ValueError("CVSS vector prefix and declared version disagree")
        if (
            self.version == "2.0"
            and self.vector.startswith("CVSS:")
            and not self.vector.startswith("CVSS:2.0/")
        ):
            raise ValueError("CVSS2 vector declares another version")
        if self.version in {"3.0", "3.1"} and base_score(self.vector, version=self.version) != self.score:
            raise ValueError("CVSS3 base score differs from its complete vector")
        if self.version == "2.0" and cvss2_base_score(self.vector, version=self.version) != self.score:
            raise ValueError("CVSS2 base score differs from its complete vector")
        # CNA/NVD JSON baseScore is the Base field, even when vectorString
        # also retains Threat/Environmental metrics. Those scores are distinct.
        if self.version == "4.0" and cvss4_base_score(self.vector) != self.score:
            raise ValueError("CVSS4 base score differs from its Base metrics")
        return self


class NvidiaFix(FactModel):
    """A scoped Updated Version declaration, not a first-patched verdict."""

    product: str = Field(min_length=1, max_length=160)
    platform: str = Field(min_length=1, max_length=80)
    affected: str = Field(min_length=1, max_length=160)
    updated: str = Field(pattern=r"^[0-9]+(?:\.[0-9A-Za-z]+)+(?:[-+][0-9A-Za-z.-]+)?$", max_length=80)

    @model_validator(mode="after")
    def literal_scope(self) -> NvidiaFix:
        if any(
            value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value)
            for value in (self.product, self.platform, self.affected, self.updated)
        ):
            raise ValueError("bounded literal NVIDIA repair scope required")
        return self

    def display(self) -> str:
        return f"{self.product} [{self.platform}; affected: {self.affected}]: {self.updated}"


class CveFact(FactModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    title: str | None = None
    description: str = ""
    published_at: AwareDatetime | None = None
    modified_at: AwareDatetime | None = None
    metrics: tuple[CvssFact, ...] = ()
    cwe_ids: tuple[str, ...] = ()
    cpe_matches: tuple[str, ...] = ()
    cna_cpe_uri_declarations: tuple[CnaCpeUriDeclaration, ...] = Field(default=(), max_length=1000)
    vendors: tuple[str, ...] = ()
    products: tuple[str, ...] = ()
    affected_versions: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    fixed_version_claims: tuple[FixedVersionClaim, ...] = ()
    patch_references: tuple[str, ...] = Field(default=(), max_length=1000)
    version_facts: tuple[dict[str, Any], ...] = ()
    kev_listed: bool | None = None
    kev_catalog_version: str | None = Field(default=None, min_length=1, max_length=64)
    kev_released_at: AwareDatetime | None = None
    authority: Literal["CNA", "NVD", "KEV", "GHSA", "NVIDIA"]
    nvidia_bulletin: str | None = Field(default=None, pattern=r"^nvidia-20[0-9]{2}-[0-9]{4}$")
    nvidia_updated_on: date | None = None
    nvidia_fixes: tuple[NvidiaFix, ...] = Field(default=(), max_length=100)
    ghsa_id: str | None = Field(
        default=None,
        pattern=r"^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$",
    )

    @model_validator(mode="after")
    def consistent_dates(self) -> CveFact:
        if self.authority == "NVIDIA":
            if not self.nvidia_bulletin or not self.nvidia_updated_on or not self.nvidia_fixes:
                raise ValueError(
                    "NVIDIA repairs require bulletin identity, calendar version and scoped fixes"
                )
            allowed = {
                "cve_id",
                "authority",
                "nvidia_bulletin",
                "nvidia_updated_on",
                "nvidia_fixes",
                "fixed_versions",
            }
            defaults = CveFact.model_construct(cve_id=self.cve_id, authority="NVIDIA")
            if self.model_dump(exclude=allowed) != defaults.model_dump(exclude=allowed):
                raise ValueError("NVIDIA assertion is restricted to repair declarations")
            expected_nvidia = tuple(sorted({fix.display() for fix in self.nvidia_fixes}))
            if len(expected_nvidia) != len(self.nvidia_fixes) or self.fixed_versions != expected_nvidia:
                raise ValueError("NVIDIA fixes must match unique scoped declarations")
        elif self.nvidia_bulletin is not None or self.nvidia_updated_on is not None or self.nvidia_fixes:
            raise ValueError("NVIDIA declaration belongs only to NVIDIA repair assertions")
        if self.authority == "GHSA":
            if self.ghsa_id is None or self.modified_at is None or not 1 <= len(self.fixed_versions) <= 100:
                raise ValueError("GHSA fixes require advisory identity, source version and explicit releases")
            if any(
                (
                    self.title,
                    self.description,
                    self.published_at,
                    self.metrics,
                    self.cwe_ids,
                    self.cpe_matches,
                    self.vendors,
                    self.products,
                    self.affected_versions,
                    self.fixed_version_claims,
                    self.patch_references,
                    self.version_facts,
                    self.kev_listed is not None,
                    self.kev_catalog_version,
                    self.kev_released_at,
                )
            ):
                raise ValueError("GHSA assertion is restricted to repair declarations")
            if tuple(sorted(set(self.fixed_versions))) != self.fixed_versions or any(
                not value.strip()
                or len(value) > 512
                or ": " not in value
                or any(ord(c) < 32 or ord(c) == 127 for c in value)
                for value in self.fixed_versions
            ):
                raise ValueError("bounded sorted explicit package fixes required")
        elif self.ghsa_id is not None:
            raise ValueError("GHSA identity belongs only to GHSA repair assertions")
        if (self.kev_catalog_version is None) != (self.kev_released_at is None):
            raise ValueError("KEV catalog version and release time must be paired")
        if self.kev_catalog_version is not None:
            if self.authority != "KEV" or self.modified_at is not None:
                raise ValueError("KEV release metadata must not replace CVE modification time")
            if self.kev_catalog_version != self.kev_catalog_version.strip() or any(
                ord(c) < 32 or ord(c) == 127 for c in self.kev_catalog_version
            ):
                raise ValueError("invalid KEV catalog version label")
        validate_cwe_ids(self.cwe_ids)
        validate_cpes(self.cpe_matches)
        if self.cna_cpe_uri_declarations:
            positions = [(d.affected_index, d.cpe_index) for d in self.cna_cpe_uri_declarations]
            if (
                self.authority != "CNA"
                or len(set(positions)) != len(positions)
                or any(d.formatted_string not in self.cpe_matches for d in self.cna_cpe_uri_declarations)
            ):
                raise ValueError("CNA CPE URI declarations require unique positions and projected bindings")
        if self.patch_references:
            if self.authority != "CNA" or self.patch_references != tuple(sorted(set(self.patch_references))):
                raise ValueError("patch references require unique sorted CNA declarations")
            for reference in self.patch_references:
                if len(reference) > 2048:
                    raise ValueError("patch reference exceeds budget")
                web_url(reference)
        if self.published_at and self.modified_at and self.modified_at < self.published_at:
            raise ValueError("CVE modification precedes publication")
        if self.authority == "CNA":
            validate_version_facts(self.version_facts)
        if self.fixed_version_claims:
            if self.authority != "CNA" or len(self.products) != 1:
                raise ValueError("fixed declarations require one CNA product")
            expected = extract_fixed_claims(self.description, product=self.products[0])
            if self.fixed_version_claims != expected or self.fixed_versions != tuple(
                f"{c.product}: {c.version}" for c in expected
            ):
                raise ValueError("fixed versions differ from literal source declarations")
        return self

    @model_serializer(mode="wrap")
    def legacy_bytes(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        values: dict[str, Any] = handler(self)
        if not self.cna_cpe_uri_declarations:
            values.pop("cna_cpe_uri_declarations", None)
        if self.ghsa_id is None:
            values.pop("ghsa_id", None)
        if not self.fixed_version_claims:
            values.pop("fixed_version_claims", None)
        if not self.patch_references:
            values.pop("patch_references", None)
        if self.kev_catalog_version is None and self.kev_released_at is None:
            values.pop("kev_catalog_version", None)
            values.pop("kev_released_at", None)
        if self.nvidia_bulletin is None and self.nvidia_updated_on is None and not self.nvidia_fixes:
            for field in ("nvidia_bulletin", "nvidia_updated_on", "nvidia_fixes"):
                values.pop(field, None)
        return values


def source_version_time(fact: CveFact) -> datetime | None:
    """Use the catalog release only for KEV; preserve legacy timestamp handling."""
    return fact.kev_released_at if fact.authority == "KEV" and fact.kev_released_at else fact.modified_at


def source_version_order(fact: CveFact) -> tuple[int, float] | None:
    """Comparable only within one authority; a calendar day is not a UTC instant."""
    if fact.authority == "NVIDIA":
        return (1, float(fact.nvidia_updated_on.toordinal())) if fact.nvidia_updated_on else None
    stamp = source_version_time(fact)
    return (0, stamp.timestamp()) if stamp else None


def severity(score: float | None, *, version: str = "3.1") -> Severity:
    """NVD v2 bands differ from v3/v4; the default preserves old callers.

    New projections always pass the selected metric's declared version. This
    categorises its base score, not exploit maturity or asset-specific risk.
    """
    if version not in {"2.0", "3.0", "3.1", "4.0"}:
        raise ValueError("explicit supported CVSS version required")
    if score is None:
        return "unknown"
    if isinstance(score, bool) or not 0 <= score <= 10:
        raise ValueError("invalid CVSS score")
    if score == 0 and version != "2.0":
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    return "high" if score < 9 or version == "2.0" else "critical"


def _object(content: bytes, *, max_bytes: int = 4_000_000) -> dict[str, Any]:
    if not content or len(content) > max_bytes:
        raise ValueError("invalid structured response size")
    payload = json.loads(content)
    if not isinstance(payload, dict):
        raise TypeError("structured response must be an object")
    return payload


def _date(value: Any, *, nvd: bool = False) -> datetime | None:
    if value is None:
        return None
    result = datetime.fromisoformat(str(value))
    if result.tzinfo is None:
        if not nvd:
            raise ValueError("source date needs a timezone")
        # NVD API timestamps are defined as UTC, sometimes without the suffix.
        result = result.replace(tzinfo=UTC)
    return result


def _unique(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted(set(values)))


def _name(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError("upstream vendor/product must be text, never coerced objects")
    return value.strip()


def parse_cna(
    content: bytes,
    *,
    include_patch_evidence: bool = True,
    include_cpe_evidence: bool = False,
    include_cpe_uri_evidence: bool = False,
) -> CveFact:
    if include_cpe_uri_evidence and not include_cpe_evidence:
        raise ValueError("CPE URI derivation requires explicit CPE evidence extraction")
    payload = _object(content)
    # CVE 5.2 adds optional product packageURL; existing fact fields retain
    # their meaning. Keep its bytes as evidence, not a guessed CPE/version.
    # This is bounded extraction, not full CVE JSON Schema validation.
    if payload.get("dataVersion") not in {"5.0", "5.1", "5.1.0", "5.2"}:
        raise ValueError("unsupported CVE record format")
    metadata = payload["cveMetadata"]
    if metadata.get("state") != "PUBLISHED":
        raise ValueError("nonpublished CVE needs separate withdrawal handling")
    cna = payload["containers"]["cna"]
    description = next(
        (item["value"] for item in cna.get("descriptions", []) if item.get("lang") == "en"), ""
    )
    metrics: list[CvssFact] = []
    for entry in cna.get("metrics", []):
        for key, version in (
            ("cvssV4_0", "4.0"),
            ("cvssV3_1", "3.1"),
            ("cvssV3_0", "3.0"),
            ("cvssV2_0", "2.0"),
        ):
            if key in entry:
                data = entry[key]
                if data.get("version") != version:
                    raise ValueError("CNA metric format/version disagree")
                metrics.append(
                    CvssFact(
                        score=data["baseScore"],
                        vector=data["vectorString"],
                        version=version,
                        source=str(cna.get("providerMetadata", {}).get("orgId") or "CNA"),
                    )
                )
    vendors: list[str] = []
    products: list[str] = []
    affected: list[str] = []
    fixed: list[str] = []
    versions: list[dict[str, Any]] = []
    cpes: list[str] = []
    uri_declarations: list[CnaCpeUriDeclaration] = []
    for affected_index, product in enumerate(cna.get("affected", [])):
        if include_cpe_evidence and "cpes" in product:
            declarations = product["cpes"]
            if not isinstance(declarations, list):
                raise TypeError("CNA product cpes must be a list")
            if len(cpes) + len(declarations) > 1000:
                raise ValueError("CNA CPE declaration budget exceeded")
            for cpe_index, value in enumerate(declarations):
                if include_cpe_uri_evidence and isinstance(value, str) and value.startswith("cpe:/"):
                    formatted = uri_to_formatted(value)
                    uri_declarations.append(
                        CnaCpeUriDeclaration(
                            affected_index=affected_index,
                            cpe_index=cpe_index,
                            uri=value,
                            formatted_string=formatted,
                        )
                    )
                    cpes.append(formatted)
                else:
                    cpes.append(validate_cpe(value))
        if "defaultStatus" in product:
            validate_status(product["defaultStatus"])
        name = _name(product.get("product"))
        vendor = _name(product.get("vendor"))
        if name:
            products.append(name.lower())
        if vendor:
            vendors.append(vendor.lower())
        for version in product.get("versions", []):
            validate_version_entry(version)
            if len(versions) >= 5000:
                raise ValueError("CNA retained version budget exceeded")
            versions.append(
                {
                    **version,
                    "vendor": vendor,
                    "product": name,
                    "default_status": product.get("defaultStatus"),
                }
            )
            status = version.get("status", "unknown")
            rendered = f"{name}: {json.dumps(version, sort_keys=True, ensure_ascii=False)}"
            if status == "affected":
                affected.append(rendered)
            # Unaffected entries are retained above, not guessed to be fixed releases.
    claims = (
        extract_fixed_claims(description, product=products[0].lower())
        if len(cna.get("affected", [])) == 1 and len(products) == 1
        else ()
    )
    fixed = [f"{claim.product}: {claim.version}" for claim in claims]
    cwes = extract_cwes(cna.get("problemTypes", []), cna=True)
    patch_references: list[str] = []
    if include_patch_evidence:
        references = cna.get("references", [])
        if not isinstance(references, list) or len(references) > 1000:
            raise ValueError("bounded CNA references required")
        for reference in references:
            if not isinstance(reference, dict):
                raise TypeError("CNA reference must be an object")
            tags = reference.get("tags", [])
            if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
                raise TypeError("CNA reference tags must be a string list")
            if "patch" in tags:
                url = reference.get("url")
                if not isinstance(url, str) or len(url) > 2048:
                    raise ValueError("explicit bounded CNA patch URL required")
                patch_references.append(web_url(url))
    return CveFact(
        cve_id=metadata["cveId"],
        title=cna.get("title"),
        description=description,
        published_at=_date(metadata.get("datePublished")),
        modified_at=_date(metadata.get("dateUpdated")),
        metrics=tuple(metrics),
        cwe_ids=cwes,
        cpe_matches=_unique(cpes),
        cna_cpe_uri_declarations=tuple(uri_declarations),
        vendors=_unique(vendors),
        products=_unique(products),
        affected_versions=_unique(affected),
        fixed_versions=_unique(fixed),
        fixed_version_claims=claims,
        patch_references=_unique(patch_references),
        version_facts=tuple(versions),
        authority="CNA",
    )


def parse_nvd(content: bytes) -> CveFact:
    data = _object(content)["cve"]
    metrics: list[CvssFact] = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in data.get("metrics", {}).get(key, []):
            metric = entry["cvssData"]
            if (
                key in {"cvssMetricV31", "cvssMetricV30", "cvssMetricV2"}
                and metric.get("version")
                != {"cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}[key]
            ):
                raise ValueError("NVD metric format/version disagree")
            if key == "cvssMetricV40" and metric.get("version") != "4.0":
                raise ValueError("NVD metric format/version disagree")
            metrics.append(
                CvssFact(
                    score=metric["baseScore"],
                    vector=metric["vectorString"],
                    version=metric["version"],
                    source=entry["source"],
                )
            )
    cpes, versions, affected = [], [], []
    for configuration in data.get("configurations", []):
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                versions.append(dict(match))
                if match.get("vulnerable") is True:
                    cpes.append(validate_cpe(match["criteria"]))
                    affected.append(json.dumps(match, sort_keys=True, ensure_ascii=False))
    cwes = extract_cwes(data.get("weaknesses", []), cna=False)
    return CveFact(
        cve_id=data["id"],
        published_at=_date(data.get("published"), nvd=True),
        modified_at=_date(data.get("lastModified"), nvd=True),
        metrics=tuple(metrics),
        cwe_ids=cwes,
        cpe_matches=_unique(cpes),
        affected_versions=_unique(affected),
        version_facts=tuple(versions),
        authority="NVD",
    )


class KevCatalog(FactModel):
    version: str = Field(min_length=1, max_length=64)
    members: tuple[str, ...]
    released_at: AwareDatetime | None = None


def parse_kev_catalog(content: bytes) -> KevCatalog:
    """Validate once for a whole local scope; same 6MB budget as registration."""
    payload = _object(content, max_bytes=6_000_000)
    entries = payload.get("vulnerabilities")
    count = payload.get("count")
    if (
        not isinstance(entries, list)
        or not isinstance(count, int)
        or isinstance(count, bool)
        or count != len(entries)
    ):
        raise ValueError("incomplete KEV catalog")
    ids = [entry["cveID"] for entry in entries]
    if len(set(ids)) != len(ids) or any(re.fullmatch(r"CVE-\d{4}-\d{4,}", value) is None for value in ids):
        raise ValueError("invalid or duplicate KEV identity")
    version = payload.get("catalogVersion")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("missing KEV catalog version")
    released = None
    if "dateReleased" in payload:
        stamp = payload["dateReleased"]
        if (
            not isinstance(stamp, str)
            or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", stamp) is None
        ):
            raise ValueError("invalid KEV catalog release timestamp")
        released = datetime.fromisoformat(stamp)
    return KevCatalog(version=version, members=tuple(sorted(ids)), released_at=released)


def kev_membership(content: bytes, cve_id: str) -> bool:
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id) is None:
        raise ValueError("invalid CVE identifier")
    # False is validated catalog nonmembership, never 'not exploited'.
    return cve_id in parse_kev_catalog(content).members


def cve_projection(fact: CveFact, *, include_patch_evidence: bool = True) -> dict[str, Any]:
    """Only existing C columns. Selection is explicit and deterministic, not averaging."""
    # model_copy/update is unchecked: validate again at the projection boundary,
    # including discarded versions, so copied facts cannot bypass field guards.
    fact = CveFact.model_validate_json(fact.model_dump_json())
    if fact.authority in {"GHSA", "NVIDIA"}:
        return {
            "cve_id": fact.cve_id,
            "fixed_versions": list(fact.fixed_versions),
            "patch_available": True,
            "enrichment_steps": {"fixed_versions": True},
        }
    validate_cwe_ids(fact.cwe_ids)
    validate_cpes(fact.cpe_matches)
    if fact.authority == "CNA":
        validate_version_facts(fact.version_facts)
    metrics = tuple(CvssFact.model_validate(metric.model_dump()) for metric in fact.metrics)
    rank = {"2.0": 0, "3.0": 1, "3.1": 2, "4.0": 3}
    latest = max((rank[metric.version] for metric in metrics), default=-1)
    candidates = [metric for metric in metrics if rank[metric.version] == latest]
    if len({(metric.score, metric.vector) for metric in candidates}) > 1:
        raise ValueError("conflicting same-version CVSS needs an explicit authority decision")
    selected = candidates[0] if candidates else None
    values: dict[str, Any] = {"cve_id": fact.cve_id}
    # Never overwrite absent facts with default empty strings/arrays/false.
    for key in (
        "published_at",
        "modified_at",
        "cwe_ids",
        "cpe_matches",
        "vendors",
        "products",
        "affected_versions",
        "fixed_versions",
        "kev_listed",
    ):
        value = getattr(fact, key)
        if value is not None and value != ():
            values[key] = list(value) if isinstance(value, tuple) else value
    if fact.authority == "CNA":
        if fact.title:
            values["title"] = fact.title
        if fact.description:
            values["description"] = fact.description
    if selected:
        projected_vector = selected.vector
        if len(projected_vector) > 128 and selected.version == "4.0":
            projected_vector = omit_undefined_optional(projected_vector)
        if len(projected_vector) > 128:
            raise ValueError("CVSS vector exceeds C contract after omitting undefined optional metrics")
        values.update(
            cvss_score=selected.score,
            cvss_vector=projected_vector,
            cvss_version=selected.version,
            severity=severity(selected.score, version=selected.version),
        )
    steps = {
        name: True
        for name, present in (
            ("cvss", bool(selected)),
            ("cwe", bool(fact.cwe_ids)),
            ("cpe", bool(fact.cpe_matches)),
            ("kev", fact.kev_listed is not None),
            ("fixed_versions", bool(fact.fixed_version_claims)),
        )
        if present
    }
    values["enrichment_steps"] = steps
    if selected and projected_vector != selected.vector:
        steps["cvss_vector_compacted"] = True
    if (
        include_patch_evidence
        and fact.authority == "CNA"
        and (fact.fixed_version_claims or fact.patch_references)
    ):
        values["patch_available"] = True
        steps["patch_available"] = True
    return values

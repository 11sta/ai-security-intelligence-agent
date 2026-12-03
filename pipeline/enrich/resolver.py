"""Evidence-bearing CVE merge policy; no averaging or undeclared C extensions."""

from __future__ import annotations

from datetime import date
from typing import Any

from pydantic import Field, SerializerFunctionWrapHandler, model_serializer, model_validator

from pipeline.contracts import Evidence, FactModel
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER, validate_cpes
from pipeline.enrich.cpe_applicability import CpeContextEvidence, compare_contexts
from pipeline.enrich.cve import CveFact, CvssFact, cve_projection, source_version_order
from pipeline.enrich.cvss_selection import (
    CvssContextEvidence,
    combined_contextual_projection,
    contextual_projection,
)
from pipeline.enrich.cwe import validate_cwe_ids
from pipeline.enrich.cwe_evidence import CweContextEvidence
from pipeline.enrich.cwe_evidence import summarize as summarize_cwes
from pipeline.enrich.epss import EpssFact
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.versions import validate_version_facts


class FactAssertion(FactModel):
    fact: CveFact
    evidence: Evidence
    cvss_context: CvssContextEvidence | None = None
    cpe_context: CpeContextEvidence | None = None
    cwe_context: CweContextEvidence | None = None

    @model_serializer(mode="wrap")
    def legacy_assertion(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if self.cvss_context is None:
            value.pop("cvss_context", None)
        if self.cpe_context is None:
            value.pop("cpe_context", None)
        if self.cwe_context is None:
            value.pop("cwe_context", None)
        return value


def assertion_projection(row: FactAssertion, *, include_patch_evidence: bool = True) -> dict[str, Any]:
    if row.cvss_context is None:
        return cve_projection(row.fact, include_patch_evidence=include_patch_evidence)
    if row.fact.authority not in {"CNA", "NVD"}:
        raise ValueError("CVSS context policy requires structured source evidence")
    if any(
        d.get("evidence") != row.evidence.model_dump(mode="json")
        for d in row.cvss_context.context.get("declarations", [])
    ):
        raise ValueError("CVSS context evidence differs from source assertion")
    return contextual_projection(row.fact, row.cvss_context, include_patch_evidence=include_patch_evidence)[0]


class EpssAssertion(FactModel):
    fact: EpssFact
    evidence: Evidence


def resolve_epss(assertions: tuple[EpssAssertion, ...]) -> EpssAssertion:
    """Select a daily fact, never by highest score, capture time or model name.

    Same-day disagreement is unorderable here, even with capture timestamps.
    The caller retains every original assertion; selection authorizes no write.
    """
    if not assertions or len(assertions) > 100:
        raise ValueError("bounded evidence-bearing EPSS assertions required")
    checked = tuple(EpssAssertion.model_validate(row.model_dump()) for row in assertions)
    if len({row.fact.cve_id for row in checked}) != 1:
        raise ValueError("cannot merge unrelated EPSS CVE identities")
    if len({row.evidence.source_id for row in checked}) != 1:
        raise ValueError("cannot order unrelated EPSS source histories")
    days: dict[date, EpssAssertion] = {}
    for row in checked:
        previous = days.get(row.fact.score_date)
        if previous is not None and previous.fact != row.fact:
            raise ValueError("conflicting same-day EPSS facts; retain evidence and review")
        days[row.fact.score_date] = row
    return max(checked, key=lambda row: row.fact.score_date)


class ResolvedCve(FactModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    assertions: tuple[FactAssertion, ...]
    selected_cna: CveFact | None = None
    selected_nvd: CveFact | None = None
    kev: CveFact | None = None
    epss: EpssFact | None = None
    epss_evidence: Evidence | None = None
    c_projection: dict[str, Any]
    decisions: tuple[str, ...]

    @model_validator(mode="after")
    def consistent(self) -> ResolvedCve:
        if any(assertion.fact.cve_id != self.cve_id for assertion in self.assertions):
            raise ValueError("cannot merge unrelated CVE identities")
        if self.epss is not None and (self.epss.cve_id != self.cve_id or not self.epss_evidence):
            raise ValueError("EPSS identity/evidence missing")
        if self.epss is None and self.epss_evidence is not None:
            raise ValueError("EPSS evidence without a score")
        return self


def cpe_applicability(record: ResolvedCve) -> dict[str, Any] | None:
    return _cpe_comparison(record.assertions, (record.selected_cna, record.selected_nvd))


def cwe_classifications(record: ResolvedCve) -> dict[str, Any] | None:
    selected = (record.selected_cna, record.selected_nvd)
    contexts = tuple(
        a.cwe_context for a in record.assertions if a.fact in selected and a.cwe_context is not None
    )
    return summarize_cwes(contexts) if contexts else None


def _cpe_comparison(
    assertions: tuple[FactAssertion, ...], heads: tuple[CveFact | None, ...]
) -> dict[str, Any] | None:
    if not any(a.cpe_context is not None for a in assertions):
        return None
    contexts = []
    for row in assertions:
        if row.fact.authority not in {"CNA", "NVD"}:
            if row.cpe_context is not None:
                raise ValueError("applicability context requires structured source")
            continue
        binding = row.cpe_context
        if (
            binding is None
            or binding.evidence != row.evidence
            or binding.format != ("cna" if row.fact.authority == "CNA" else "nvd")
        ):
            raise ValueError("complete source-bound applicability evidence required")
        identity = (
            binding.payload.get("cveMetadata", {}).get("cveId")
            if binding.format == "cna"
            else binding.payload.get("cve", {}).get("id")
        )
        if identity != row.fact.cve_id:
            raise ValueError("applicability identity differs from assertion")
        if row.fact in heads:
            contexts.append(binding)
    return compare_contexts(tuple(contexts))


def _latest(assertions: tuple[FactAssertion, ...], authority: str) -> CveFact | None:
    candidates = [row.fact for row in assertions if row.fact.authority == authority]
    if not candidates:
        return None
    # If multiple content versions lack timestamps, ordering is unknowable.
    versions: dict[str, CveFact] = {}
    for fact in candidates:
        if fact.kev_catalog_version is not None:
            prior = versions.get(fact.kev_catalog_version)
            if prior is not None and prior != fact:
                raise ValueError("same source version has conflicting content; preserve and review")
            versions[fact.kev_catalog_version] = fact
    if len(candidates) > 1 and any(source_version_order(fact) is None for fact in candidates):
        if any(fact != candidates[0] for fact in candidates[1:]):
            raise ValueError("missing source version; cannot choose a newest assertion")
        return candidates[0]
    newest = max(
        candidates,
        key=lambda fact: source_version_order(fact) or (-1, float("-inf")),
    )
    same_version = [fact for fact in candidates if source_version_order(fact) == source_version_order(newest)]
    if any(fact != newest for fact in same_version):
        raise ValueError("same source version has conflicting content; preserve and review")
    return newest


def resolve_cve(
    assertions: tuple[FactAssertion, ...],
    *,
    epss: EpssFact | None = None,
    epss_evidence: Evidence | None = None,
) -> ResolvedCve:
    if not assertions or len(assertions) > 100:
        raise ValueError("bounded evidence-bearing CVE assertions required")
    for row in assertions:
        CveFact.model_validate_json(row.fact.model_dump_json())
        validate_cwe_ids(row.fact.cwe_ids)
        validate_cpes(row.fact.cpe_matches)
        for metric in row.fact.metrics:
            CvssFact.model_validate(metric.model_dump())
        if row.fact.authority == "CNA":
            validate_version_facts(row.fact.version_facts)
    # Frozen objects can still be copied without validation; EPSS and its
    # evidence must be rechecked before an offline result or C preflight.
    if epss is not None:
        epss = EpssFact.model_validate(epss.model_dump())
    if epss_evidence is not None:
        epss_evidence = Evidence.model_validate(epss_evidence.model_dump())
    identities = {row.fact.cve_id for row in assertions}
    if len(identities) != 1:
        raise ValueError("aliases are not evidence to merge different CVE identities")
    cve_id = identities.pop()
    if any(a.cvss_context is not None for a in assertions) and any(
        a.cvss_context is None for a in assertions if a.fact.authority in {"CNA", "NVD"}
    ):
        raise ValueError("contextual CVSS requires complete structured source context coverage")
    if len({a.fact.ghsa_id for a in assertions if a.fact.authority == "GHSA"}) > 1:
        raise ValueError("multiple advisory identities need explicit repair-field coordination")
    if len({a.fact.nvidia_bulletin for a in assertions if a.fact.authority == "NVIDIA"}) > 1:
        raise ValueError("multiple NVIDIA bulletins need explicit repair-field coordination")
    cna, nvd, kev = (_latest(assertions, authority) for authority in ("CNA", "NVD", "KEV"))
    cpe_comparison = _cpe_comparison(assertions, (cna, nvd))
    cwe_enabled = any(a.cwe_context is not None for a in assertions)
    if cwe_enabled:
        for assertion in assertions:
            if assertion.fact.authority not in {"CNA", "NVD"}:
                if assertion.cwe_context is not None:
                    raise ValueError("CWE policy only supports structured assertions")
                continue
            context = assertion.cwe_context
            if context is None or context.evidence != assertion.evidence or context.cve_id != cve_id:
                raise ValueError("CWE policy requires complete same-source context coverage")
            primary = {
                r["cwe_id"]
                for r in context.declarations
                if r["role"] == ("CNA" if assertion.fact.authority == "CNA" else "NVD_WEAKNESS")
            }
            if primary != set(assertion.fact.cwe_ids):
                raise ValueError("CWE declarations differ from parsed source facts")

    ghsa = _latest(assertions, "GHSA")
    values: dict[str, Any] = {"cve_id": cve_id, "enrichment_steps": {}}
    decisions = []
    if cna:
        patch_evidence = any(
            row.fact == cna
            and row.evidence.parser_version
            in {CNA_PROJECTION_PARSER, CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER}
            for row in assertions
        )
        row = next(a for a in assertions if a.fact == cna)
        values.update(assertion_projection(row, include_patch_evidence=patch_evidence))
        decisions.append("identity/products/CNA ranges only from selected CNA version")
    if nvd:
        supplemental = assertion_projection(next(a for a in assertions if a.fact == nvd))
        # Source timestamps are not interchangeable. NVD is never the identity
        # version and cannot change CNA description/title/publication/modification.
        for field in (
            "cvss_score",
            "cvss_vector",
            "cvss_version",
            "severity",
            "cwe_ids",
            "cpe_matches",
        ):
            if field == "cwe_ids" and cwe_enabled:
                continue
            if field in supplemental:
                if field == "cpe_matches" and cpe_comparison is not None:
                    continue  # Applicability comparison owns this scoped field.
                if field in {"cvss_score", "cvss_vector", "cvss_version", "severity"} and any(
                    a.cvss_context is not None for a in assertions
                ):
                    # The versioned policy selects this group below; legacy
                    # fieldwise decisions would mislabel scenarios as conflicts.
                    continue
                if field in values and values[field] != supplemental[field]:
                    decisions.append(f"{field}: kept CNA, conflicting NVD evidence retained")
                else:
                    values[field] = supplemental[field]
        if "affected_versions" not in values and "affected_versions" in supplemental:
            values["affected_versions"] = supplemental["affected_versions"]
        values["enrichment_steps"] = {
            **supplemental["enrichment_steps"],
            **values["enrichment_steps"],
        }
        decisions.append("NVD only fills missing analysis; does not overwrite identity timestamps")
    if cpe_comparison is not None:
        # v1 deliberately exposes no unconditional asset applicability list.
        # Complete source facts/conditions remain in every context assertion.
        values["cpe_matches"] = []
        values["enrichment_steps"]["cpe"] = False
        decisions.append("cpe-applicability-v1:" + cpe_comparison["relation"] + ":CLEAR")
    if any(a.cvss_context is not None for a in assertions):
        group, selection = combined_contextual_projection(
            tuple(
                (a.fact, a.cvss_context)
                for a in assertions
                if a.fact in (cna, nvd) and a.cvss_context is not None
            )
        )
        values.update(group)
        values["enrichment_steps"]["cvss"] = selection.operation == "SET"
        decisions.append("cvss-context-projection-v1:" + selection.state)
    if kev and kev.kev_listed is not None:
        values["kev_listed"] = kev.kev_listed
        values["enrichment_steps"]["kev"] = True
        decisions.append("KEV result means catalog membership only")
    if cwe_enabled:
        contexts = tuple(
            a.cwe_context for a in assertions if a.fact in (cna, nvd) and a.cwe_context is not None
        )
        cwe_summary = summarize_cwes(contexts)
        if cwe_summary["normalized_cwe_ids"]:
            values["cwe_ids"] = cwe_summary["normalized_cwe_ids"]
            values["enrichment_steps"]["cwe"] = True
        decisions.append(
            "CWE publisher declarations retained; union is a classification list, not independent agreement"
        )
    if ghsa is not None:
        repair = cve_projection(ghsa)
        if values.get("fixed_versions") and values["fixed_versions"] != repair["fixed_versions"]:
            decisions.append(
                "fixed versions: distinct CNA/GitHub declarations retained, no unified applicability verdict"
            )
        values.update(fixed_versions=repair["fixed_versions"], patch_available=True)
        values["enrichment_steps"]["fixed_versions"] = True
        decisions.append("GitHub first-patched package declarations only; CNA identity/ranges unchanged")
    nvidia = _latest(assertions, "NVIDIA")
    if nvidia is not None:
        repair = cve_projection(nvidia)
        if not values.get("fixed_versions"):
            values.update(fixed_versions=repair["fixed_versions"], patch_available=True)
            values["enrichment_steps"]["fixed_versions"] = True
        elif values["fixed_versions"] != repair["fixed_versions"]:
            decisions.append("fixed versions: kept CNA/GitHub; distinct NVIDIA scoped declaration retained")
        decisions.append(
            "NVIDIA Updated Version applies only to declared product/platform/range; not first-patched"
        )
    if epss is not None:
        # EPSS 投影到 C 契约列（可空）。缺失不进投影、不写 0。checked_at 用
        # 证据采集时间作三态锚点（仅在有已验证事实时赋值，表示"已查验"）。
        values["epss_score"] = epss.score
        values["epss_percentile"] = epss.percentile
        values["epss_score_date"] = epss.score_date
        values["epss_model_version"] = epss.model_version
        values["enrichment_steps"]["epss"] = True
        if epss_evidence is not None:
            values["epss_checked_at"] = epss_evidence.captured_at
        decisions.append("EPSS projected to nullable C cves columns; absence never becomes zero")
    return ResolvedCve(
        cve_id=cve_id,
        assertions=assertions,
        selected_cna=cna,
        selected_nvd=nvd,
        kev=kev,
        epss=epss,
        epss_evidence=epss_evidence,
        c_projection=values,
        decisions=tuple(decisions),
    )

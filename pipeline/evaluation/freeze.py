"""Deterministic sample freezing and blind review template export (A-EVAL-00).

Read-only by construction: it consumes already checked DeliveryJob JSON files
and writes immutable artifacts under an evaluation output directory.  It never
connects to a database, reaches the network, invokes a model, or changes the
parser/selection policy under test.

Artifacts emitted by :func:`freeze_evaluation`:

* ``manifest.json``              -- the frozen FreezeManifest (strata, anchors)
* ``predictions.jsonl``          -- atomic system claims at the three checkpoints
* ``truth_template.jsonl``       -- blind field review slots (no predictions)
* ``support_review_template.jsonl`` -- blind atomic evidence support review
"""

from __future__ import annotations

import hashlib
import json
import random
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from pipeline.evaluation.schema import (
    CVE_REVIEW_FIELDS,
    DEFAULT_SAMPLING_SEED,
    DOC_QUOTAS,
    STRATUM_QUOTAS,
    DocSampleCategory,
    EvidenceRef,
    FreezeManifest,
    PredictionClaim,
    SampleEntry,
    Shortfall,
    Stratum,
    SupportReviewRow,
    TruthSlot,
    canonical_digest,
    stable_claim_id,
    stable_slot_id,
)

# Scalar CVE fields carried by a source assertion, in review order.
_SCALAR_FIELDS: tuple[str, ...] = (
    "title",
    "description",
    "published_at",
    "modified_at",
    "vendors",
    "products",
    "affected_versions",
    "fixed_versions",
    "cwe_ids",
    "cpe_matches",
    "kev_listed",
)

# Field-level provenance rules for the delivered (C-facing) projection.
# Identity fields are CNA-authoritative by the resolver hierarchy; KEV
# membership comes from the KEV catalog assertion; EPSS comes from the FIRST
# EPSS snapshot; CWE/CPE are located by value match across CNA/NVD assertions;
# CVSS fields are located to the metric that carries the projected value.
_CNA_IDENTITY_FIELDS: tuple[str, ...] = (
    "title",
    "description",
    "published_at",
    "modified_at",
    "vendors",
    "products",
    "affected_versions",
    "fixed_versions",
)
_EPSS_FIELDS: tuple[str, ...] = (
    "epss_score",
    "epss_percentile",
    "epss_score_date",
    "epss_model_version",
    "epss_checked_at",
)
_VALUE_MATCH_LIST_FIELDS: tuple[str, ...] = ("cwe_ids", "cpe_matches")
_CVSS_METRIC_FIELDS: dict[str, str] = {
    "cvss_score": "score",
    "cvss_vector": "vector",
    "cvss_version": "version",
}
# Fields whose enrichment source is not yet carried as a per-field assertion
# in the Job dossier; they must be reported unresolved rather than forged.
_UNRESOLVED_FIELDS: tuple[str, ...] = ("patch_available",)

# gate_state values: the per-field machine gate is read from the
# quality_gate / enrichment_selection report in a later step; until then the
# freezer must not claim admission on a per-fact basis (A-EVAL-01 issue 4).
_GATE_FACT_UNREAD = "FACT_GATE_UNREAD"
_GATE_UNRESOLVED = "UNRESOLVED_NO_FIELD_EVIDENCE"
_UNRESOLVED_SOURCE = "UNRESOLVED"

_DOC_TYPE_TO_CATEGORY: dict[str, str] = {
    "paper": "PAPER",
    "standard": "STANDARD",
    "regulation": "REGULATION",
    "advisory": "VENDOR_ADVISORY",
}


@dataclass(frozen=True)
class CveCandidate:
    """A CVE dossier gathered from one checked Job (deduplicated by CVE id)."""

    cve_id: str
    job_relative: str
    job_sha256: str
    entry: dict[str, Any]
    families: frozenset[str]
    features: dict[str, Any]
    eligible_strata: tuple[str, ...]


@dataclass(frozen=True)
class DocCandidate:
    """A non-CVE document gathered from one checked Job."""

    external_id: str
    doc_category: str
    job_relative: str
    job_sha256: str
    document: dict[str, Any]


# ---------------------------------------------------------------------------
# Job loading and feature extraction
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_jobs(job_paths: Iterable[Path]) -> list[tuple[Path, str, dict[str, Any]]]:
    """Load checked Job JSON files, returning (path, sha256, payload)."""
    loaded: list[tuple[Path, str, dict[str, Any]]] = []
    for path in job_paths:
        resolved = path.resolve()
        payload = json.loads(resolved.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or "batch" not in payload:
            raise ValueError(f"not a DeliveryJob payload: {resolved}")
        loaded.append((resolved, _sha256_file(resolved), payload))
    return loaded


def _assertion_metrics(entry: dict[str, Any]) -> list[dict[str, Any]]:
    metrics: list[dict[str, Any]] = []
    for assertion in entry.get("assertions", []):
        for index, metric in enumerate(assertion.get("fact", {}).get("metrics", [])):
            metrics.append(
                {
                    "authority": assertion.get("fact", {}).get("authority"),
                    "index": index,
                    "version": metric.get("version"),
                    "source": metric.get("source"),
                }
            )
    return metrics


def _features(entry: dict[str, Any]) -> dict[str, Any]:
    assertions = entry.get("assertions", [])
    families = {a.get("fact", {}).get("authority") for a in assertions}
    n_metrics = sum(len(a.get("fact", {}).get("metrics", [])) for a in assertions)
    n_cpe = sum(len(a.get("fact", {}).get("cpe_matches", [])) for a in assertions)
    n_cpe_uri = sum(len(a.get("fact", {}).get("cna_cpe_uri_declarations", [])) for a in assertions)
    n_version_facts = sum(len(a.get("fact", {}).get("version_facts", [])) for a in assertions)
    n_fixed = max((len(a.get("fact", {}).get("fixed_versions", [])) for a in assertions), default=0)
    projection = entry.get("c_projection", {}) or {}
    metric_versions = {m.get("version") for m in _assertion_metrics(entry)}
    return {
        "families": sorted(f for f in families if f),
        "n_metrics": n_metrics,
        "n_cpe": n_cpe,
        "n_cpe_uri": n_cpe_uri,
        "n_version_facts": n_version_facts,
        "n_fixed": n_fixed,
        "has_nvd": "NVD" in families,
        "has_cna": "CNA" in families,
        "has_kev": "KEV" in families,
        "has_epss": entry.get("epss") is not None,
        "missing_cvss": n_metrics == 0,
        "projection_cvss_null": projection.get("cvss_score") is None,
        "multi_metric_versions": len(metric_versions) > 1,
        "decisions": list(entry.get("decisions", [])),
    }


def _eligible_strata(features: dict[str, Any], legacy: bool) -> tuple[str, ...]:
    """Return strata a candidate satisfies; hard strata are evaluated first."""
    strata: list[str] = []
    if features["n_metrics"] >= 2 or features["multi_metric_versions"]:
        strata.append("MULTI_CVSS_CONFLICT")
    if (
        features["n_cpe"] >= 3
        or features["n_cpe_uri"] >= 3
        or features["n_version_facts"] >= 2
        or features["n_fixed"] >= 2
    ):
        strata.append("COMPLEX_CPE_VERSION")
    if legacy:
        strata.append("LEGACY_DUPLICATE_LATE")
    if features["missing_cvss"]:
        strata.append("MISSING_SOURCE_UNDECLARED")
    if not strata and not features["projection_cvss_null"]:
        strata.append("ORDINARY_COMPLETE")
    return tuple(strata)


def build_candidates(
    jobs: list[tuple[Path, str, dict[str, Any]]],
    *,
    review_root: Path,
    legacy_cve_ids: frozenset[str] = frozenset(),
) -> tuple[list[CveCandidate], list[DocCandidate]]:
    """Build deduplicated CVE candidates and non-CVE document candidates."""
    cve_best: dict[str, CveCandidate] = {}
    cve_job_count: dict[str, int] = {}
    docs: list[DocCandidate] = []
    seen_doc: set[str] = set()

    for path, digest, payload in jobs:
        job_relative = (
            path.resolve().relative_to(review_root.resolve()).as_posix()
            if _is_relative_to(path.resolve(), review_root.resolve())
            else path.name
        )
        batch = payload["batch"]
        for entry in batch.get("cves", []):
            cve_id = entry["cve_id"]
            cve_job_count[cve_id] = cve_job_count.get(cve_id, 0) + 1
            features = _features(entry)
            legacy = cve_id in legacy_cve_ids or cve_job_count[cve_id] >= 2
            candidate = CveCandidate(
                cve_id=cve_id,
                job_relative=job_relative,
                job_sha256=digest,
                entry=entry,
                families=frozenset(features["families"]),
                features=features,
                eligible_strata=_eligible_strata(features, legacy),
            )
            previous = cve_best.get(cve_id)
            if previous is None or len(candidate.families) > len(previous.families):
                cve_best[cve_id] = candidate
        for document in batch.get("documents", []):
            category = _DOC_TYPE_TO_CATEGORY.get(document.get("doc_type", ""))
            if category is None:
                continue
            external_id = document.get("external_id")
            if not external_id or external_id in seen_doc:
                continue
            seen_doc.add(external_id)
            docs.append(
                DocCandidate(
                    external_id=external_id,
                    doc_category=category,
                    job_relative=job_relative,
                    job_sha256=digest,
                    document=document,
                )
            )

    # Re-evaluate legacy for duplicates now that all jobs are counted.
    final_candidates: list[CveCandidate] = []
    for cve_id, candidate in cve_best.items():
        legacy = cve_id in legacy_cve_ids or cve_job_count[cve_id] >= 2
        features = dict(candidate.features)
        final_candidates.append(
            CveCandidate(
                cve_id=cve_id,
                job_relative=candidate.job_relative,
                job_sha256=candidate.job_sha256,
                entry=candidate.entry,
                families=candidate.families,
                features=features,
                eligible_strata=_eligible_strata(features, legacy),
            )
        )
    return final_candidates, docs


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Deterministic stratified sampling
# ---------------------------------------------------------------------------


# Hard strata are filled before the ordinary bucket; order matters.
_STRATUM_ORDER: tuple[Stratum, ...] = (
    "MULTI_CVSS_CONFLICT",
    "COMPLEX_CPE_VERSION",
    "LEGACY_DUPLICATE_LATE",
    "MISSING_SOURCE_UNDECLARED",
    "ORDINARY_COMPLETE",
)


def sample_cves(
    candidates: list[CveCandidate],
    *,
    seed: int,
    quotas: dict[str, int],
) -> tuple[dict[str, list[CveCandidate]], list[Shortfall]]:
    """Stratified, deterministic CVE sampling with a unique main stratum."""
    rng = random.Random(seed)
    chosen: dict[str, list[CveCandidate]] = {stratum: [] for stratum in quotas}
    chosen_ids: set[str] = set()
    shortfalls: list[Shortfall] = []

    for stratum in _STRATUM_ORDER:
        target = quotas.get(stratum, 0)
        pool = [
            candidate
            for candidate in candidates
            if stratum in candidate.eligible_strata and candidate.cve_id not in chosen_ids
        ]
        pool.sort(key=lambda c: c.cve_id)
        rng.shuffle(pool)
        take = pool[:target]
        chosen[stratum] = take
        chosen_ids.update(c.cve_id for c in take)
        if len(take) < target:
            shortfalls.append(
                Shortfall(
                    bucket=stratum,
                    target=target,
                    available=len(pool),
                    selected=len(take),
                    reason=(
                        f"only {len(pool)} eligible unselected candidate(s) in local evidence; "
                        "hard samples must not be replaced by ordinary successes"
                    ),
                )
            )
    return chosen, shortfalls


def sample_docs(
    docs: list[DocCandidate], *, seed: int, quotas: dict[str, int]
) -> tuple[dict[str, list[DocCandidate]], list[Shortfall]]:
    """Deterministic per-category non-CVE document sampling."""
    rng = random.Random(seed ^ 0xD0C)
    chosen: dict[str, list[DocCandidate]] = {}
    shortfalls: list[Shortfall] = []
    for category, target in quotas.items():
        pool = [doc for doc in docs if doc.doc_category == category]
        pool.sort(key=lambda d: d.external_id)
        rng.shuffle(pool)
        take = pool[:target]
        chosen[category] = take
        if len(take) < target:
            shortfalls.append(
                Shortfall(
                    bucket=category,
                    target=target,
                    available=len(pool),
                    selected=len(take),
                    reason="fewer non-CVE documents of this category in local evidence",
                )
            )
    return chosen, shortfalls


# ---------------------------------------------------------------------------
# Claim / slot expansion
# ---------------------------------------------------------------------------


def _source_version(assertion_fact: dict[str, Any]) -> str | None:
    if assertion_fact.get("kev_catalog_version"):
        return str(assertion_fact["kev_catalog_version"])
    modified = assertion_fact.get("modified_at")
    return str(modified) if modified else None


def _evidence_of(assertion: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], assertion.get("evidence", {}))


def _raw_claims(
    sample_id: str, entry: dict[str, Any]
) -> tuple[list[PredictionClaim], dict[str, list[dict[str, Any]]]]:
    """Expand source assertions to atomic RAW_EXTRACTION claims.

    Also returns the evidence list keyed by source id for downstream use.
    """
    claims: list[PredictionClaim] = []
    evidence_by_source: dict[str, list[dict[str, Any]]] = {}
    cve_id = entry["cve_id"]
    for assertion in entry.get("assertions", []):
        fact = assertion.get("fact", {})
        evidence = _evidence_of(assertion)
        source_id = str(evidence.get("source_id", fact.get("authority", "unknown")))
        source_version = _source_version(fact)
        evidence_by_source.setdefault(source_id, []).append(evidence)
        for field in _SCALAR_FIELDS:
            if field not in fact:
                continue
            claim_id = stable_claim_id(
                sample_id=sample_id,
                checkpoint="RAW_EXTRACTION",
                cve_id=cve_id,
                source_id=source_id,
                field=field,
                context="",
                source_version=source_version,
            )
            claims.append(
                PredictionClaim(
                    claim_id=claim_id,
                    sample_id=sample_id,
                    cve_id=cve_id,
                    checkpoint="RAW_EXTRACTION",
                    source_id=source_id,
                    source_family=str(fact.get("authority", "DOCUMENT")),
                    raw_sha256=str(evidence.get("raw_sha256", "")),
                    source_version=source_version,
                    parser_version=str(evidence.get("parser_version", "unknown")),
                    field=field,
                    context="",
                    locator=str(evidence.get("locator", "")),
                    predicted_value=fact.get(field),
                    admitted=None,
                )
            )
        for index, metric in enumerate(fact.get("metrics", [])):
            context = f"metric:{metric.get('version')}:{metric.get('source')}:{index}"
            for field, value in (
                ("cvss_score", metric.get("score")),
                ("cvss_vector", metric.get("vector")),
                ("cvss_version", metric.get("version")),
            ):
                claim_id = stable_claim_id(
                    sample_id=sample_id,
                    checkpoint="RAW_EXTRACTION",
                    cve_id=cve_id,
                    source_id=source_id,
                    field=field,
                    context=context,
                    source_version=source_version,
                )
                claims.append(
                    PredictionClaim(
                        claim_id=claim_id,
                        sample_id=sample_id,
                        cve_id=cve_id,
                        checkpoint="RAW_EXTRACTION",
                        source_id=source_id,
                        source_family=str(fact.get("authority", "DOCUMENT")),
                        raw_sha256=str(evidence.get("raw_sha256", "")),
                        source_version=source_version,
                        parser_version=str(evidence.get("parser_version", "unknown")),
                        field=field,
                        context=context,
                        locator=str(evidence.get("locator", "")),
                        predicted_value=value,
                        admitted=None,
                    )
                )
    return claims, evidence_by_source


def _disposition(value: Any) -> str:
    if value is None:
        return "UNKNOWN"
    if isinstance(value, (list, tuple, dict, str)) and len(value) == 0:
        return "CLEAR"
    return "SET"


def _norm_values(value: Any) -> set[str]:
    """Normalize a scalar/list field to a set of non-empty strings (value match)."""
    if value is None:
        return set()
    if isinstance(value, (list, tuple)):
        out: set[str] = set()
        for item in value:
            if item is None:
                continue
            text = str(item).strip()
            if text:
                out.add(text)
        return out
    text = str(value).strip()
    return {text} if text else set()


def _ref_from_assertion(assertion: dict[str, Any]) -> EvidenceRef:
    fact = cast(dict[str, Any], assertion.get("fact", {}))
    ev = _evidence_of(assertion)
    return EvidenceRef(
        source_id=str(ev.get("source_id", fact.get("authority", "unknown"))),
        source_family=str(fact.get("authority", "DOCUMENT")),
        raw_sha256=str(ev["raw_sha256"]) if ev.get("raw_sha256") else None,
        locator=str(ev["locator"]) if ev.get("locator") else None,
        parser_version=str(ev["parser_version"]) if ev.get("parser_version") else None,
        source_version=_source_version(fact),
    )


def _authority_index(entry: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(a.get("fact", {}).get("authority")): a
        for a in entry.get("assertions", [])
        if a.get("fact", {}).get("authority")
    }


def _epss_ref(entry: dict[str, Any]) -> EvidenceRef | None:
    ev = entry.get("epss_evidence")
    if not isinstance(ev, dict) or not ev.get("source_id"):
        return None
    epss_raw = entry.get("epss")
    epss = cast(dict[str, Any], epss_raw) if isinstance(epss_raw, dict) else {}
    version = str(epss.get("model_version") or epss.get("score_date") or "") or None
    return EvidenceRef(
        source_id=str(ev.get("source_id")),
        source_family="EPSS",
        raw_sha256=str(ev["raw_sha256"]) if ev.get("raw_sha256") else None,
        locator=str(ev["locator"]) if ev.get("locator") else None,
        parser_version=str(ev["parser_version"]) if ev.get("parser_version") else None,
        source_version=version,
    )


def _metric_refs(by_authority: dict[str, dict[str, Any]], projection: dict[str, Any]) -> list[EvidenceRef]:
    """Candidate provenance requires the score/vector/version from ONE metric.

    Matching a value is not proof the resolver adopted that source or scenario.
    Selection verification remains a separate, presently unread checkpoint.
    """
    if any(projection.get(name) is None for name in _CVSS_METRIC_FIELDS):
        return []
    for authority in ("CNA", "NVD"):
        assertion = by_authority.get(authority)
        if assertion is None:
            continue
        for metric in assertion.get("fact", {}).get("metrics", []):
            if all(metric.get(key) == projection[name] for name, key in _CVSS_METRIC_FIELDS.items()):
                return [_ref_from_assertion(assertion)]  # one selected metric
    return []


def _field_evidence_refs(entry: dict[str, Any], field: str, value: Any) -> list[EvidenceRef]:
    """Resolve the source evidence actually backing one delivered field.

    Read-only field-level provenance rebinding (A-EVAL-01 R-02): never attach a
    source whose record does not carry the projected value, and never fabricate
    a CNA pointer for fields the CNA dossier does not support.
    """
    by_authority = _authority_index(entry)

    if field in _EPSS_FIELDS:
        ref = _epss_ref(entry)
        return [ref] if ref is not None else []
    if field == "kev_listed":
        kev = by_authority.get("KEV")
        return [_ref_from_assertion(kev)] if kev is not None else []
    if field in _CNA_IDENTITY_FIELDS:
        cna = by_authority.get("CNA")
        return (
            [_ref_from_assertion(cna)]
            if cna is not None and cna.get("fact", {}).get(field) == value and value is not None
            else []
        )
    if field in _VALUE_MATCH_LIST_FIELDS:
        projected = _norm_values(value)
        if not projected:
            return []  # empty projection: nothing to attribute (CLEAR disposition)
        refs: list[EvidenceRef] = []
        for authority in ("CNA", "NVD"):  # both may corroborate -> multi-evidence
            assertion = by_authority.get(authority)
            if assertion is None:
                continue
            source_values = _norm_values(assertion.get("fact", {}).get(field))
            if projected <= source_values:
                refs.append(_ref_from_assertion(assertion))
        return refs
    if field in _CVSS_METRIC_FIELDS:
        return _metric_refs(by_authority, entry.get("c_projection", {}))
    if field == "severity":
        return _metric_refs(by_authority, entry.get("c_projection", {})) if value != "unknown" else []
    return []  # unknown / not-yet-carried field -> unresolved


_DELIVERY_FIELD_ORDER: tuple[str, ...] = (
    "title",
    "description",
    "published_at",
    "modified_at",
    "vendors",
    "products",
    "affected_versions",
    "fixed_versions",
    "cwe_ids",
    "cpe_matches",
    "cvss_score",
    "cvss_vector",
    "cvss_version",
    "severity",
    "kev_listed",
    "patch_available",
    "epss_score",
    "epss_percentile",
    "epss_score_date",
    "epss_model_version",
    "epss_checked_at",
)


def _delivery_field_order(projection: dict[str, Any]) -> list[str]:
    ordered = [f for f in _DELIVERY_FIELD_ORDER if f in projection]
    ordered.extend(
        f for f in projection if f not in _DELIVERY_FIELD_ORDER and f not in ("cve_id", "enrichment_steps")
    )
    return ordered


def _delivery_claims(sample_id: str, entry: dict[str, Any]) -> list[PredictionClaim]:
    """Atomic DELIVERY claims for the C-facing projection with field-level provenance.

    Each delivered field is bound to the source assertion(s) that actually carry
    its value (A-EVAL-01 R-02); fields that cannot be traced are emitted as
    UNRESOLVED rather than being anchored to an unrelated CNA assertion.
    admitted is not asserted per-fact until the quality_gate /
    enrichment_selection report is read (A-EVAL-01 issue 4), so it stays False.
    """
    cve_id = entry["cve_id"]
    projection = entry.get("c_projection", {}) or {}
    claims: list[PredictionClaim] = []
    for field in _delivery_field_order(projection):
        value = projection.get(field)
        refs = _field_evidence_refs(entry, field, value)
        if refs:
            primary = refs[0]
            source_id = primary.source_id
            source_family = primary.source_family
            raw_sha256 = primary.raw_sha256
            locator = primary.locator
            parser_version = primary.parser_version
            source_version = primary.source_version
            gate_state = _GATE_FACT_UNREAD
        else:
            source_id = _UNRESOLVED_SOURCE
            source_family = _UNRESOLVED_SOURCE
            raw_sha256 = locator = parser_version = source_version = None
            gate_state = _GATE_UNRESOLVED
        claim_id = stable_claim_id(
            sample_id=sample_id,
            checkpoint="DELIVERY",
            cve_id=cve_id,
            source_id=source_id,
            field=field,
            context="",
            source_version=source_version,
        )
        claims.append(
            PredictionClaim(
                claim_id=claim_id,
                sample_id=sample_id,
                cve_id=cve_id,
                checkpoint="DELIVERY",
                source_id=source_id,
                source_family=source_family,
                raw_sha256=raw_sha256,
                source_version=source_version,
                parser_version=parser_version,
                field=field,
                context="",
                locator=locator,
                evidence_refs=tuple(refs),
                predicted_value=value,
                disposition=_disposition(value),
                gate_state=gate_state,
                admitted=None,
                claim_status=(
                    "UNKNOWN_VALUE"
                    if value is None or value == "unknown"
                    else "EMPTY_PROJECTION"
                    if value == [] or value == ""
                    else "ASSERTED_VALUE"
                ),
                empty_reason=(
                    "NULL_OUTPUT_REASON_UNVERIFIED"
                    if value is None
                    else "UNKNOWN_OUTPUT"
                    if value == "unknown"
                    else "EMPTY_OUTPUT_SCOPE_UNVERIFIED"
                    if value == [] or value == ""
                    else None
                ),
            )
        )
    return claims


def _truth_slots(sample_id: str, entry: dict[str, Any]) -> list[TruthSlot]:
    """Blind review slots from the source field list and visible scenarios."""
    cve_id = entry["cve_id"]
    evidence_by_source: dict[str, list[dict[str, Any]]] = {}
    for assertion in entry.get("assertions", []):
        evidence = _evidence_of(assertion)
        authority = assertion.get("fact", {}).get("authority")
        evidence_by_source.setdefault(str(authority), []).append(evidence)

    def hints(authority: str | None) -> tuple[str | None, tuple[str, ...]]:
        ev_list = evidence_by_source.get(authority or "CNA") or []
        if not ev_list:
            # fall back to any available evidence
            ev_list = next(iter(evidence_by_source.values()), [])
        if not ev_list:
            return None, ()
        locator = str(ev_list[0].get("locator")) or None
        digests = tuple(sorted({str(e.get("raw_sha256")) for e in ev_list if e.get("raw_sha256")}))
        return locator, digests

    slots: list[TruthSlot] = []
    for field in CVE_REVIEW_FIELDS:
        if field in {"cvss_score", "cvss_vector", "cvss_version"}:
            continue  # emitted per scenario below
        locator, digests = hints("CNA")
        slot_id = stable_slot_id(
            sample_id=sample_id,
            cve_id=cve_id,
            field=field,
            context="",
            expected_source_family="CNA",
        )
        slots.append(
            TruthSlot(
                slot_id=slot_id,
                sample_id=sample_id,
                cve_id=cve_id,
                field=field,
                context="",
                expected_source_family="CNA",
                locator_hint=locator,
                raw_sha256_hint=digests,
            )
        )
    # One CVSS scenario triple per visible metric declaration.
    seen_scenarios: set[str] = set()
    for assertion in entry.get("assertions", []):
        fact = assertion.get("fact", {})
        authority = str(fact.get("authority"))
        for index, metric in enumerate(fact.get("metrics", [])):
            context = f"metric:{metric.get('version')}:{metric.get('source')}:{index}"
            if context in seen_scenarios:
                continue
            seen_scenarios.add(context)
            locator, digests = hints(authority)
            for field in ("cvss_score", "cvss_vector", "cvss_version"):
                slot_id = stable_slot_id(
                    sample_id=sample_id,
                    cve_id=cve_id,
                    field=field,
                    context=context,
                    expected_source_family=authority,
                )
                slots.append(
                    TruthSlot(
                        slot_id=slot_id,
                        sample_id=sample_id,
                        cve_id=cve_id,
                        field=field,
                        context=context,
                        expected_source_family=authority,
                        locator_hint=locator,
                        raw_sha256_hint=digests,
                    )
                )
    return slots


def _support_rows(sample_id: str, entry: dict[str, Any]) -> list[SupportReviewRow]:
    """Support review rows for the delivered (C-facing) projection."""
    rows: list[SupportReviewRow] = []
    for claim in _delivery_claims(sample_id, entry):
        rows.append(
            SupportReviewRow(
                claim_id=claim.claim_id,
                sample_id=sample_id,
                cve_id=claim.cve_id,
                checkpoint="DELIVERY",
                field=claim.field,
                context=claim.context,
                claim_value=claim.predicted_value,
                source_id=claim.source_id,
                source_family=claim.source_family,
                raw_sha256=claim.raw_sha256,
                parser_version=claim.parser_version,
                locator=claim.locator,
                machine_gate_state=None,  # per-item gate read from quality report later
                admitted=claim.admitted,
                evidence_refs=claim.evidence_refs,
            )
        )
    return rows


def _document_rows(
    sample_id: str, candidate: DocCandidate
) -> tuple[list[PredictionClaim], list[TruthSlot], list[SupportReviewRow]]:
    """Measure delivered document metadata, never invent a RAW/PG observation."""
    doc = candidate.document
    ev = doc.get("evidence", {})
    source_id = str(ev.get("source_id") or "UNRESOLVED")
    claims: list[PredictionClaim] = []
    slots: list[TruthSlot] = []
    supports: list[SupportReviewRow] = []
    for field in ("title", "body", "author", "published_at", "modified_at", "doc_type"):
        slots.append(
            TruthSlot(
                slot_id=stable_slot_id(
                    sample_id=sample_id,
                    cve_id=None,
                    field=field,
                    context="",
                    expected_source_family="DOCUMENT",
                ),
                sample_id=sample_id,
                doc_external_id=candidate.external_id,
                field=field,
                expected_source_family="DOCUMENT",
                locator_hint=ev.get("locator"),
                raw_sha256_hint=(ev["raw_sha256"],) if ev.get("raw_sha256") else (),
            )
        )
        if field not in doc:
            continue  # the truth slot still exposes this possible omission
        claim = PredictionClaim(
            claim_id=stable_claim_id(
                sample_id=sample_id,
                checkpoint="DELIVERY",
                cve_id=None,
                source_id=source_id,
                field=field,
                context="",
                source_version=None,
            ),
            sample_id=sample_id,
            doc_external_id=candidate.external_id,
            checkpoint="DELIVERY",
            source_id=source_id,
            source_family="DOCUMENT",
            raw_sha256=ev.get("raw_sha256"),
            parser_version=ev.get("parser_version"),
            locator=ev.get("locator"),
            field=field,
            predicted_value=doc[field],
            gate_state="FACT_GATE_UNREAD",
            admitted=None,
        )
        claims.append(claim)
        supports.append(
            SupportReviewRow(
                claim_id=claim.claim_id,
                sample_id=sample_id,
                checkpoint="DELIVERY",
                field=field,
                claim_value=claim.predicted_value,
                source_id=source_id,
                source_family="DOCUMENT",
                raw_sha256=claim.raw_sha256,
                parser_version=claim.parser_version,
                locator=claim.locator,
            )
        )
    return claims, slots, supports


# ---------------------------------------------------------------------------
# SampleEntry construction
# ---------------------------------------------------------------------------


def _sample_entry(
    sample_id: str,
    candidate: CveCandidate,
    review_root: Path,
    stratum: Stratum,
) -> SampleEntry:
    entry = candidate.entry
    raw_digests = tuple(
        sorted(
            {
                a.get("evidence", {}).get("raw_sha256")
                for a in entry.get("assertions", [])
                if a.get("evidence", {}).get("raw_sha256")
            }
        )
    )
    source_ids = tuple(
        sorted(
            {
                a.get("evidence", {}).get("source_id")
                for a in entry.get("assertions", [])
                if a.get("evidence", {}).get("source_id")
            }
        )
    )
    versions = tuple(
        sorted({v for a in entry.get("assertions", []) if (v := _source_version(a.get("fact", {})))})
    )
    path = review_root / candidate.job_relative
    try:
        relative = path.resolve().relative_to(review_root.resolve()).as_posix()
    except ValueError:
        relative = candidate.job_relative
    return SampleEntry(
        sample_id=sample_id,
        cve_id=candidate.cve_id,
        stratum=stratum,
        source_family="+".join(candidate.features["families"]) or "UNKNOWN",
        source_ids=source_ids,
        raw_sha256=raw_digests,
        job_relative=relative,
        job_sha256=candidate.job_sha256,
        source_versions=versions,
        selected_reason=(
            f"stratum={stratum}; families={candidate.features['families']}; "
            f"metrics={candidate.features['n_metrics']}; cpe={candidate.features['n_cpe']} "
            f"(uri={candidate.features['n_cpe_uri']}); version_facts={candidate.features['n_version_facts']}; "
            f"fixed={candidate.features['n_fixed']}"
        ),
        features=candidate.features,
    )


# ---------------------------------------------------------------------------
# Git freeze info
# ---------------------------------------------------------------------------


def collect_git_freeze_info(repo_root: Path) -> tuple[str, str | None]:
    """Return (HEAD sha, digest of dirty file contents). Read-only git calls."""

    def run(args: list[str]) -> str:
        completed = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        return completed.stdout

    head = run(["rev-parse", "HEAD"]).strip()
    paths = set(run(["diff", "--name-only", "-z", "HEAD"]).split("\0"))
    paths.update(run(["ls-files", "--others", "--exclude-standard", "-z"]).split("\0"))
    dirty: dict[str, str] = {}
    for path_text in sorted(paths):
        if not path_text or path_text.startswith(("data/", ".venv")):
            continue
        candidate_path = repo_root / path_text
        if not candidate_path.is_file():
            continue
        try:
            dirty[path_text] = _sha256_file(candidate_path)
        except OSError:
            dirty[path_text] = "UNREADABLE"
    digest = canonical_digest(dirty) if dirty else None
    return head, digest


# ---------------------------------------------------------------------------
# Artifact writing
# ---------------------------------------------------------------------------


def _write_jsonl(path: Path, rows: Iterable[Any]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            payload = row.model_dump(mode="json") if hasattr(row, "model_dump") else row
            stream.write(json.dumps(payload, ensure_ascii=False, allow_nan=False, sort_keys=True))
            stream.write("\n")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def freeze_evaluation(
    *,
    job_paths: Iterable[Path],
    review_root: Path,
    output_dir: Path,
    run_id: str,
    frozen_at: str | None = None,
    cutoff: str | None = None,
    seed: int = DEFAULT_SAMPLING_SEED,
    cve_quotas: dict[str, int] | None = None,
    doc_quotas: dict[str, int] = DOC_QUOTAS,
    legacy_cve_ids: frozenset[str] = frozenset(),
    git_sha: str | None = None,
    dirty_summary_sha256: str | None = None,
    notes: str = "",
    overwrite: bool = False,
) -> FreezeManifest:
    """Freeze samples and write the blind templates. Returns the manifest.

    A frozen or partial run is immutable. Use a new output directory even when
    the previous run has no manifest. ``overwrite`` is retained only to reject
    legacy callers explicitly; it cannot replace evidence.
    """
    if output_dir.exists() or overwrite:
        raise FileExistsError(f"freeze output must be a new directory: {output_dir}")
    jobs = load_jobs(job_paths)
    cve_candidates, doc_candidates = build_candidates(
        jobs, review_root=review_root, legacy_cve_ids=legacy_cve_ids
    )
    quotas = dict(STRATUM_QUOTAS if cve_quotas is None else cve_quotas)
    chosen_cves, cve_shortfalls = sample_cves(cve_candidates, seed=seed, quotas=quotas)
    chosen_docs, doc_shortfalls = sample_docs(doc_candidates, seed=seed, quotas=doc_quotas)

    timestamp = frozen_at or datetime.now().astimezone().isoformat(timespec="seconds")
    cutoff_text = cutoff or timestamp

    samples: list[SampleEntry] = []
    predictions: list[PredictionClaim] = []
    truth_slots: list[TruthSlot] = []
    support_rows: list[SupportReviewRow] = []
    cve_index = 0

    for stratum in _STRATUM_ORDER:
        for candidate in chosen_cves.get(stratum, []):
            cve_index += 1
            sample_id = f"CVE-{cve_index:04d}"
            samples.append(_sample_entry(sample_id, candidate, review_root, stratum))
            raw_claims, _ = _raw_claims(sample_id, candidate.entry)
            predictions.extend(raw_claims)
            predictions.extend(_delivery_claims(sample_id, candidate.entry))
            slots = _truth_slots(sample_id, candidate.entry)
            for slot in slots:
                slot.assert_exported_blind()
            truth_slots.extend(slots)
            rows = _support_rows(sample_id, candidate.entry)
            for row in rows:
                row.assert_exported_blind()
            support_rows.extend(rows)

    doc_index = 0
    doc_samples: list[SampleEntry] = []
    doc_category_order: tuple[DocSampleCategory, ...] = (
        "PAPER",
        "STANDARD",
        "REGULATION",
        "VENDOR_ADVISORY",
    )
    for category in doc_category_order:
        for doc in chosen_docs.get(category, []):
            doc_index += 1
            sample_id = f"DOC-{doc_index:04d}"
            evidence = doc.document.get("evidence", {})
            doc_claims, doc_slots, doc_supports = _document_rows(sample_id, doc)
            predictions.extend(doc_claims)
            truth_slots.extend(doc_slots)
            support_rows.extend(doc_supports)
            doc_samples.append(
                SampleEntry(
                    sample_id=sample_id,
                    doc_external_id=doc.external_id,
                    doc_category=category,
                    source_family="DOCUMENT",
                    source_ids=(str(evidence.get("source_id")),) if evidence.get("source_id") else (),
                    raw_sha256=(str(evidence.get("raw_sha256")),) if evidence.get("raw_sha256") else (),
                    job_relative=doc.job_relative,
                    job_sha256=doc.job_sha256,
                    selected_reason=f"non-CVE document category={category}",
                )
            )
    samples.extend(doc_samples)

    parser_versions: dict[str, int] = {}
    for _, _, payload in jobs:
        for cve in payload.get("batch", {}).get("cves", []):
            for assertion in cve.get("assertions", []):
                version = assertion.get("evidence", {}).get("parser_version")
                if version:
                    parser_versions[str(version)] = parser_versions.get(str(version), 0) + 1

    output_dir.mkdir(parents=True, exist_ok=False)
    manifest = FreezeManifest(
        run_id=run_id,
        frozen_at=timestamp,
        cutoff=cutoff_text,
        sampling_seed=seed,
        git_sha=git_sha or "0000000",
        dirty_summary_sha256=dirty_summary_sha256,
        parser_versions={k: str(v) for k, v in sorted(parser_versions.items())},
        targets={**quotas, **{f"DOC:{k}": v for k, v in doc_quotas.items()}},
        checkpoint_coverage={
            "RAW_EXTRACTION": "FROZEN_JOB_ASSERTIONS_ONLY",
            "ENRICHMENT_PERSISTED": "NOT_MEASURED_NO_DATABASE_SNAPSHOT",
            "DELIVERY": "FROZEN_JOB_PROJECTION_ONLY",
            "SAMPLING": "CHECKED_JOB_POOL_ONLY_FAILURE_COVERAGE_NOT_MEASURED",
        },
        samples=tuple(samples),
        shortfalls=tuple(cve_shortfalls + doc_shortfalls),
        notes=notes,
    ).with_digest()

    # Write the three data artifacts first and hash them. The manifest itself
    # is intentionally excluded from artifact_digests: it is self-referential
    # (it carries the digests), and its integrity is covered by manifest_sha256,
    # which is the canonical digest of the manifest with that field removed.
    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_targets: dict[str, list[Any]] = {
        "predictions.jsonl": predictions,
        "truth_template.jsonl": truth_slots,
        "support_review_template.jsonl": support_rows,
    }
    artifact_digests: dict[str, str] = {}
    for name, rows in artifact_targets.items():
        _write_jsonl(output_dir / name, rows)
        artifact_digests[name] = _sha256_file(output_dir / name)

    final_manifest = manifest.model_copy(update={"artifact_digests": artifact_digests}).with_digest()
    (output_dir / "manifest.json").write_text(
        json.dumps(
            final_manifest.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
            sort_keys=True,
        ),
        encoding="utf-8",
        newline="\n",
    )
    return final_manifest

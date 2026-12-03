"""Offline evidence-checked enrichment composition, with NO ingestion authority.

Reference metadata is supplied by the trusted caller, not recreated from file
mtime or publication dates. Hash checks establish retained bytes, not transport
authenticity/human approval: that provenance review remains a separate gate.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import Field, SerializerFunctionWrapHandler, model_serializer

from pipeline.contracts import DocumentFact, Evidence, FactModel
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER
from pipeline.enrich.cve import CveFact, KevCatalog, parse_cna, parse_kev_catalog, parse_nvd
from pipeline.enrich.cvss_review import REVIEW_PARSER, review_cve
from pipeline.enrich.epss import EpssFact, parse_epss
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.kev_check import KevCheckReceipt, check_retained_catalog
from pipeline.enrich.resolver import FactAssertion, ResolvedCve, resolve_cve
from pipeline.enrich.version_review import VERSION_REVIEW_PARSER, review_cna_versions
from pipeline.ingest import DeliveryBatch, SourceFact, prepare_delivery
from pipeline.storage import EvidenceStore


class RawReference(FactModel):
    raw_relative: str = Field(min_length=1, max_length=512)
    evidence: Evidence


class StructuredReference(RawReference):
    format: Literal["cna", "nvd"]


class EnrichmentPlan(FactModel):
    source: SourceFact
    documents: tuple[DocumentFact, ...] = Field(default=(), max_length=200)
    structured: tuple[StructuredReference, ...] = Field(default=(), max_length=500)
    kev: RawReference | None = None
    epss: RawReference | None = None
    track_kev_checks: bool = False
    review_cvss_fields: bool = False
    check_cvss_contexts: bool = False
    review_cna_version_fields: bool = False
    preflight_all_fields: bool = False
    contextual_cvss: bool = False
    contextual_cpe: bool = False

    @model_serializer(mode="wrap")
    def legacy_plan(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if not self.track_kev_checks:
            value.pop("track_kev_checks", None)
        if not self.review_cvss_fields:
            value.pop("review_cvss_fields", None)
        if not self.check_cvss_contexts:
            value.pop("check_cvss_contexts", None)
        if not self.review_cna_version_fields:
            value.pop("review_cna_version_fields", None)
        if not self.preflight_all_fields:
            value.pop("preflight_all_fields", None)
        if not self.contextual_cvss:
            value.pop("contextual_cvss", None)
        if not self.contextual_cpe:
            value.pop("contextual_cpe", None)
        return value


def _review_cvss_fields(store: EvidenceStore, plan: EnrichmentPlan) -> dict[str, Any]:
    """Explicit worker-accessible review, never a reduced checked delivery."""
    if not plan.structured or plan.documents or plan.kev or plan.epss or plan.track_kev_checks:
        raise ValueError(
            "CVSS field review requires structured-only inputs; no input may be silently skipped"
        )
    if plan.review_cna_version_fields and any(r.format != "cna" for r in plan.structured):
        raise ValueError("CNA version field review requires CNA-only inputs")
    rows: list[dict[str, Any]] = []
    raw_budget = 0
    for reference in plan.structured:
        content = store.read_raw(reference.raw_relative, reference.evidence.raw_sha256)
        raw_budget += len(content)
        if raw_budget > 16_000_000:
            raise ValueError("structured enrichment input budget exceeded")
        if plan.review_cna_version_fields:
            rows.append(review_cna_versions(content, evidence=reference.evidence).model_dump(mode="json"))
        else:
            review = review_cve(content, format=reference.format, evidence=reference.evidence)
            rows.append(
                {
                    **review.model_dump(mode="json"),
                    "handoff_state": review.handoff_state,
                    "projection_review": review.projection_review,
                    "score_context_review": review.score_context_review,
                }
            )
    result: dict[str, Any] = {
        "status": "OFFLINE_FIELD_REVIEW_AWAITING_PROVENANCE_AND_APPROVAL",
        "parser_version": VERSION_REVIEW_PARSER if plan.review_cna_version_fields else REVIEW_PARSER,
        "quality_state": "REVIEW"
        if any(r["handoff_state"] == "REVIEW" for r in rows)
        else "STRUCTURED_FIELDS_VALIDATED",
        "field_reviews": rows,
        "delivery_allowed": False,
        "provenance_verified": False,
        "human_approval": None,
        "database_written": False,
        "index_triggered": False,
        "committed_cursor": None,
    }
    if len(json.dumps(result, allow_nan=False).encode()) > 32_000_000:
        raise ValueError("enrichment review output exceeds budget")
    if plan.check_cvss_contexts:
        from pipeline.enrich.cvss_handoff import prepare_checked_contexts

        result["checked_cvss_context_evidence"] = prepare_checked_contexts(store, plan)
    return result


def enrich_plan(store: EvidenceStore, plan: EnrichmentPlan) -> dict[str, Any]:
    """Parse actual retained inputs -> resolve per CVE -> existing-C projections.

    No source-record processed mark, processing cursor, approval, DB, LLM or
    index work. File-only review output is not the A primary state machine.
    """
    if plan.contextual_cvss and (plan.review_cvss_fields or plan.review_cna_version_fields):
        raise ValueError("contextual projection and diagnostic field review are separate modes")
    if plan.check_cvss_contexts and not plan.review_cvss_fields:
        raise ValueError("checked CVSS context evidence requires explicit CVSS review mode")
    if plan.review_cvss_fields or plan.review_cna_version_fields:
        if plan.review_cvss_fields and plan.review_cna_version_fields:
            raise ValueError("select one field review mode")
        if plan.preflight_all_fields:
            raise ValueError("CVSS-only review cannot substitute full-field preflight")
        return _review_cvss_fields(store, plan)
    if sum(len(doc.body_text.encode()) for doc in plan.documents) > 8_000_000:
        raise ValueError("document enrichment budget exceeded")
    if not plan.documents and not plan.structured:
        raise ValueError("documents or structured evidence required; no empty success")
    groups: dict[str, list[FactAssertion]] = {}
    raw_budget = 0
    verified: set[str] = set()
    for document in plan.documents:
        digest = document.evidence.raw_sha256
        if digest not in verified:
            content = store.read_raw(f"{digest[:2]}/{digest}.bin", digest)
            raw_budget += len(content)
            verified.add(digest)
            if raw_budget > 16_000_000:
                raise ValueError("document evidence input budget exceeded")
    for reference in plan.structured:
        content = store.read_raw(reference.raw_relative, reference.evidence.raw_sha256)
        raw_budget += len(content)
        if raw_budget > 16_000_000:
            raise ValueError("structured enrichment input budget exceeded")
        fact = (
            parse_cna(
                content,
                include_cpe_evidence=plan.preflight_all_fields,
                include_cpe_uri_evidence=plan.preflight_all_fields,
            )
            if reference.format == "cna"
            else parse_nvd(content)
        )
        assertion = FactAssertion(
            fact=fact,
            evidence=reference.evidence.model_copy(
                update={
                    "parser_version": (
                        CNA_CPE_URI_PROJECTION_PARSER
                        if fact.cna_cpe_uri_declarations
                        else CNA_CPE_PROJECTION_PARSER
                        if fact.cpe_matches
                        else CNA_PROJECTION_PARSER
                    )
                    if reference.format == "cna"
                    else "pipeline-nvd-v1"
                }
            ),
        )
        if plan.contextual_cvss:
            from pipeline.enrich.cvss_selection import context_from_raw

            assertion = assertion.model_copy(
                update={
                    "cvss_context": context_from_raw(
                        content, format=reference.format, evidence=assertion.evidence
                    )
                }
            )
        if plan.contextual_cpe:
            from pipeline.enrich.cpe_applicability import context_from_raw as cpe_context_from_raw

            assertion = assertion.model_copy(
                update={
                    "cpe_context": cpe_context_from_raw(
                        content, format=reference.format, evidence=assertion.evidence
                    )
                }
            )
        groups.setdefault(fact.cve_id, []).append(assertion)
    scope = {identity for doc in plan.documents for identity in doc.cve_ids} | groups.keys()
    if len(scope) > 500:
        raise ValueError("C delivery CVE scope exceeds 500 identities")
    catalog: KevCatalog | None = None
    check: KevCheckReceipt | None = None
    if plan.track_kev_checks and plan.kev is None:
        raise ValueError("timestamped checks require complete KEV evidence")
    if plan.kev is not None:
        kev_content = store.read_raw(plan.kev.raw_relative, plan.kev.evidence.raw_sha256)
        catalog = parse_kev_catalog(kev_content)
        if plan.track_kev_checks:
            check = check_retained_catalog(
                kev_content,
                expected_sha256=plan.kev.evidence.raw_sha256,
                identities=tuple(sorted(groups)),
            )
    epss: dict[str, EpssFact] = {}
    if plan.epss is not None:
        scores = parse_epss(
            store.read_raw(plan.epss.raw_relative, plan.epss.evidence.raw_sha256),
            include_ids=frozenset(scope),
        )
        epss = {score.cve_id: score for score in scores}
    dossiers: list[ResolvedCve] = []
    members = set(catalog.members) if catalog else set()
    # A bare text mention, KEV membership or EPSS score does not fabricate a
    # structured dossier. Supplement only verified CNA/NVD structured records.
    for identity, assertions in sorted(groups.items()):
        if catalog is not None and plan.kev is not None:
            assertions.append(
                FactAssertion(
                    fact=CveFact(
                        cve_id=identity,
                        authority="KEV",
                        kev_listed=identity in members,
                        kev_catalog_version=catalog.version if catalog.released_at else None,
                        kev_released_at=catalog.released_at,
                    ),
                    evidence=plan.kev.evidence.model_copy(
                        update={"parser_version": "pipeline-kev-catalog-v2"}
                    )
                    if catalog.released_at
                    else plan.kev.evidence,
                )
            )
        score = epss.get(identity)
        dossiers.append(
            resolve_cve(
                tuple(assertions),
                epss=score,
                epss_evidence=plan.epss.evidence if score and plan.epss else None,
            )
        )
    batch = DeliveryBatch(source=plan.source, documents=plan.documents, cves=tuple(dossiers), kev_check=check)
    projection = prepare_delivery(batch)
    # Dossier projections carry EPSS into C's nullable CVE columns. Keep this
    # A-side sidecar for the complete mention scope, including mentions without
    # a CVE dossier; it preserves evidence and is not a second C consumer path.
    result = {
        "status": "OFFLINE_ENRICHED_AWAITING_PROVENANCE_AND_APPROVAL",
        "parser_version": "pipeline-enrichment-v1",
        "delivery_batch": batch.model_dump(mode="json"),
        "batch_sha256": projection["batch_sha256"],
        "c_documents": projection["documents"],
        "c_cves": projection["cves"],
        "epss_private": [
            {
                "fact": epss[identity].model_dump(mode="json"),
                "evidence": plan.epss.evidence.model_dump(mode="json"),
            }
            for identity in sorted(epss)
            if plan.epss is not None
        ],
        "epss_missing": sorted(scope - epss.keys()) if plan.epss else None,
        "unresolved_mentions": sorted(scope - groups.keys()),
        "kev_catalog_version": catalog.version if catalog else None,
        "provenance_verified": False,
        "human_approval": None,
        "database_written": False,
        "index_triggered": False,
        "committed_cursor": None,
        "limitations": projection["limitations"],
    }
    if plan.preflight_all_fields:
        from pipeline.quality import audit_batch

        result["quality_report"] = audit_batch(store, batch, scoped_sources=True, assess_utilization=True)
        result["quality_state"] = result["quality_report"]["state"]
        result["preflight_scope"] = "ALL_CHECKED_FIELDS_NOT_DATABASE_PROCESSING_PROOF"
        result["delivery_allowed"] = False
    # Serialize timestamps, without conflating DocumentFact with the C projection.
    encoded = json.dumps(result, default=_iso, allow_nan=False, sort_keys=True)
    if len(encoded.encode()) > 32_000_000:
        raise ValueError("enrichment review output exceeds budget")
    return json.loads(encoded)


def _iso(value: Any) -> str:
    from datetime import date, datetime

    if not isinstance(value, (date, datetime)):
        raise TypeError("unsupported enrichment serialization type")
    return value.isoformat()


def process_enrichment_plan(
    store: EvidenceStore, *, relative: str, plan_sha256: str
) -> tuple[dict[str, Any], str]:
    if re.fullmatch(r"[0-9a-f]{64}", plan_sha256) is None:
        raise ValueError("invalid enrichment plan hash")
    # Exclusive reservation also retains interrupted/failed attempts; never
    # silently replay a plan, nor overwrite somebody's review/approval files.
    prefix = f"enrichment/{plan_sha256}"
    store.write_json(prefix + ".attempt.json", {"plan_sha256": plan_sha256, "database_written": False})
    plan = EnrichmentPlan.model_validate_json(store.read_review(relative, plan_sha256))
    result = enrich_plan(store, plan)
    result["plan_sha256"] = plan_sha256
    destination = prefix + ".review.json"
    store.write_json(destination, result)
    return result, destination

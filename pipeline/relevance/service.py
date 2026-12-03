"""Persistence boundary for deterministic AI relevance assessments."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.neutral.intel import ParsedIntelItem
from pipeline.persistence.models import (
    AIRelevanceAssessment,
    OutboxEvent,
    SourceRecord,
    Vulnerability,
)
from pipeline.relevance.registry import AIProductRegistry
from pipeline.relevance.rules import RelevanceDecision, assess_relevance


class RelevanceService:
    def __init__(self, registry: AIProductRegistry) -> None:
        self.registry = registry

    def assess_and_persist(
        self,
        session: Session,
        item: ParsedIntelItem,
        source_record: SourceRecord,
        vulnerability: Vulnerability,
    ) -> RelevanceDecision:
        decision = assess_relevance(item, self.registry)
        existing = session.scalar(
            select(AIRelevanceAssessment).where(
                AIRelevanceAssessment.source_record_id == source_record.id,
                AIRelevanceAssessment.rule_version == decision.rule_version,
                AIRelevanceAssessment.decision_method == decision.decision_method,
            )
        )
        if existing is not None:
            return decision

        assessment = AIRelevanceAssessment(
            vulnerability_id=vulnerability.id,
            source_record_id=source_record.id,
            scope_status=decision.scope_status,
            primary_label=decision.primary_label,
            candidate_label=decision.candidate_label,
            candidate_reasons=[reason.model_dump(mode="json") for reason in decision.candidate_reasons],
            matched_product_ids=list(decision.matched_product_ids),
            mechanism_tags=list(decision.mechanism_tags),
            defect_component=decision.defect_component,
            affected_ai_products=list(decision.affected_ai_products),
            relevance_confidence=decision.relevance_confidence,
            classification_confidence=decision.classification_confidence,
            decision_method=decision.decision_method,
            rule_version=decision.rule_version,
            review_status=decision.review_status,
            evidence_refs=[str(source_record.id)],
        )
        session.add(assessment)

        changed = False
        if decision.scope_status == "include":
            if not vulnerability.ai_relevant:
                vulnerability.ai_relevant = True
                changed = True
            if decision.primary_label != "unknown" and vulnerability.ai_category is None:
                vulnerability.ai_category = decision.primary_label
                changed = True

        # A materialized current-view change is a new entity version. This keeps
        # downstream consumers from discarding the relevance event as a duplicate
        # of the create/update event emitted earlier in the same ingest transaction.
        if changed:
            vulnerability.entity_version = (vulnerability.entity_version or 1) + 1
            vulnerability.last_updated_at = datetime.now(UTC)

        session.add(
            OutboxEvent(
                event_type="relevance.assessed",
                entity_type="vulnerability",
                entity_id=vulnerability.id,
                entity_version=vulnerability.entity_version,
                changed_fields=["ai_relevance"] if changed else [],
                evidence_ids=[str(source_record.id)],
                payload={
                    "scope_status": decision.scope_status,
                    "primary_label": decision.primary_label,
                    "candidate_label": decision.candidate_label,
                    "matched_product_ids": list(decision.matched_product_ids),
                    "review_status": decision.review_status,
                    "rule_version": decision.rule_version,
                },
                schema_version="1.0",
            )
        )
        # The application's sessions disable autoflush. Flush here so a second
        # assessment in the same transaction observes this row and remains
        # idempotent instead of reaching the database unique constraint at commit.
        session.flush()
        return decision


__all__ = ["RelevanceService"]

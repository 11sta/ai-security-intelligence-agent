"""Conservative fixture isolation, including legacy sources retained for audit."""

from sqlalchemy import func, or_, select, union

from app.models import (
    AffectedProduct,
    AIRelevanceAssessment,
    Document,
    FieldAssertion,
    Identifier,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceRecord,
)


def fixture_source_condition():
    return or_(
        Source.code == "cve_fixture",
        Source.code.startswith("mvp_fixture_", autoescape=True),
        Source.category == "test_fixture",
        Source.config["test_data"].as_boolean().is_(True),
    )


def fixture_source_ids():
    return select(Source.id).where(fixture_source_condition())


def fixture_entity_ids():
    # Mixed real/fixture entities are conservatively hidden too; do not silently
    # leak a synthetic claim through an otherwise real entity. Preserve storage.
    return union(
        *[
            select(model.vulnerability_id)
            .join(SourceRecord, SourceRecord.id == model.source_record_id)
            .where(SourceRecord.source_id.in_(fixture_source_ids()))
            for model in (
                Identifier,
                FieldAssertion,
                RiskMetric,
                AffectedProduct,
                AIRelevanceAssessment,
            )
        ]
    )


def public_event_condition():
    return ~or_(
        (OutboxEvent.entity_type == "vulnerability")
        & OutboxEvent.entity_id.in_(fixture_entity_ids()),
        (OutboxEvent.entity_type == "document")
        & OutboxEvent.entity_id.in_(
            select(func.coalesce(Document.logical_id, Document.id)).where(
                Document.source_id.in_(fixture_source_ids())
            )
        ),
    )

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.contracts.intel import AffectedProduct, IdentifierInput, ParsedIntelItem
from app.models import AIRelevanceAssessment, OutboxEvent, Source, SourceRecord, Vulnerability
from app.relevance.registry import load_product_registry
from app.relevance.service import RelevanceService


def _entities(session: Session) -> tuple[SourceRecord, Vulnerability]:
    source = Source(code="test", name="Test", category="test", adapter="test")
    session.add(source)
    session.flush()
    record = SourceRecord(
        source_id=source.id,
        native_id="CVE-2026-9999",
        content_type="application/json",
        content_hash="a" * 64,
        raw_object_uri="raw/test.json",
        status="stored",
    )
    vulnerability = Vulnerability(canonical_cve="CVE-2026-9999")
    session.add_all([record, vulnerability])
    session.flush()
    return record, vulnerability


def _item(record: SourceRecord, *, exact: bool) -> ParsedIntelItem:
    products = (
        (
            AffectedProduct(
                ecosystem="PyPI",
                package_name="vllm",
                purl="pkg:pypi/vllm",
            ),
        )
        if exact
        else ()
    )
    return ParsedIntelItem(
        identifiers=(IdentifierInput(identifier_type="CVE", identifier_value="CVE-2026-9999"),),
        title="vLLM issue" if exact else "Generic database issue",
        products=products,
        source_record_id=record.id,
    )


def test_assessment_is_persisted_idempotently_and_updates_current_view(
    session: Session,
) -> None:
    record, vulnerability = _entities(session)
    registry = load_product_registry("configs/ai_products.yaml")
    service = RelevanceService(registry)
    item = _item(record, exact=True)

    first = service.assess_and_persist(session, item, record, vulnerability)
    second = service.assess_and_persist(session, item, record, vulnerability)
    session.commit()

    assert first == second
    assert vulnerability.ai_relevant is True
    assert vulnerability.ai_category == "AI-core"
    assert vulnerability.entity_version == 2
    assert session.scalar(select(func.count()).select_from(AIRelevanceAssessment)) == 1
    assert (
        session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.event_type == "relevance.assessed")
        )
        == 1
    )
    relevance_event = session.scalar(
        select(OutboxEvent).where(OutboxEvent.event_type == "relevance.assessed")
    )
    assert relevance_event.entity_version == 2


def test_unmatched_record_stays_reviewable_and_is_not_marked_non_ai(session: Session) -> None:
    record, vulnerability = _entities(session)
    service = RelevanceService(load_product_registry("configs/ai_products.yaml"))

    decision = service.assess_and_persist(
        session,
        _item(record, exact=False),
        record,
        vulnerability,
    )
    session.commit()

    assert decision.scope_status == "review"
    assert vulnerability.ai_relevant is False
    assessment = session.scalar(select(AIRelevanceAssessment))
    assert assessment is not None
    assert assessment.scope_status == "review"
    assert assessment.primary_label == "unknown"

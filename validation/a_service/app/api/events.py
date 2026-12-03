"""At-least-once HTTP pull delivery with independent B/C acknowledgements.

There is no timestamp watermark: concurrent transactions may commit events out of
creation order. Only an explicit receipt hides an event from one consumer.
"""

from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import exists, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from app.api.dependencies import SessionDep
from app.api.intelligence import Limit, event_payload
from app.api.visibility import public_event_condition
from app.config import get_settings
from app.models import EventReceipt, OutboxEvent

router = APIRouter(prefix="/api/v1/consumers", tags=["events"])


class EventAcknowledgement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_ids: list[UUID] = Field(min_length=1, max_length=200)


def _check_consumer(consumer: str) -> None:
    if consumer not in get_settings().event_consumers:
        raise HTTPException(status_code=404, detail="consumer not registered")


@router.get("/{consumer}/events")
def pending_events(
    consumer: str,
    session: SessionDep,
    limit: Limit = 50,
    entity_id: UUID | None = None,
    include_test_data: bool = False,
) -> dict:
    _check_consumer(consumer)
    acknowledged = exists().where(
        EventReceipt.consumer == consumer, EventReceipt.event_id == OutboxEvent.id
    )
    query = select(OutboxEvent).where(~acknowledged)
    if not include_test_data:
        query = query.where(public_event_condition())
    if entity_id is not None:
        query = query.where(OutboxEvent.entity_id == entity_id)
    rows = session.scalars(
        query.order_by(OutboxEvent.created_at, OutboxEvent.id).limit(limit + 1)
    ).all()
    return {
        "consumer": consumer,
        "items": [event_payload(row) for row in rows[:limit]],
        "has_more": len(rows) > limit,
    }


@router.post("/{consumer}/acks")
def acknowledge_events(
    consumer: str,
    request: EventAcknowledgement,
    session: SessionDep,
    include_test_data: bool = False,
) -> dict:
    _check_consumer(consumer)
    ids = set(request.event_ids)
    query = select(OutboxEvent.id).where(OutboxEvent.id.in_(ids))
    if not include_test_data:
        query = query.where(public_event_condition())
    found = set(session.scalars(query))
    if found != ids:
        raise HTTPException(status_code=404, detail="one or more events not found")
    dialect = session.get_bind().dialect.name
    # Database conflict handling makes repeated/concurrent acknowledgements safe.
    insert = pg_insert if dialect == "postgresql" else sqlite_insert
    statement = (
        insert(EventReceipt)
        # Stable unique-index lock order also matters for overlapping ACK batches.
        .values([{"consumer": consumer, "event_id": event_id} for event_id in sorted(ids, key=str)])
        .on_conflict_do_nothing(index_elements=["consumer", "event_id"])
    )
    session.execute(statement)
    session.commit()
    return {"consumer": consumer, "acknowledged": sorted(ids, key=str)}

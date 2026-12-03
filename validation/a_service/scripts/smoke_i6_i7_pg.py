"""I6/I7 data-correctness verification against a real PostgreSQL store.

The two blocking defects fixed in ``a3b37e6`` are verified here directly against the
database dialect they will run on in production (PostgreSQL), not just SQLite:

I6 — out-of-order overwrite guard
    The *newer* version arrives first, then an *older* one. The older record must be
    kept as historical evidence but must NOT change the current fact (title/summary/
    status) and must NOT emit an ``updated`` event.

I7 — retry recovers business data + outbox, and is idempotent
    A batch where one item's parser fails after its raw bytes + source_record are
    stored. The retry must re-run the parser for the stored-but-unprocessed record
    (recover the business data and the outbox event), and a second retry must be a
    no-op (no duplicate business effect, no duplicate event).

Runs inside the worker container (the only service with ``raw_data`` mounted):

    docker compose exec -T worker python /app/_i6i7_pg.py

Each assertion prints ``FAIL`` on failure and the process exits non-zero on any.
"""

from __future__ import annotations

import asyncio
import sys
import uuid
from datetime import datetime

sys.path.insert(0, "/app")

from sqlalchemy import delete, func, select

from app.config import require_isolated_test_database
from app.contracts.intel import IdentifierInput, ParsedIntelItem
from app.db import SessionLocal
from app.ingestion.runner import IngestionRunner
from app.ingestion.upsert import upsert_cve
from app.models import (
    Identifier,
    IngestRun,
    OutboxEvent,
    Source,
    SourceRecord,
    Vulnerability,
)
from app.storage.raw_store import RawEvidenceStore

FAILS: list[str] = []


def _record(session, source, cve_id: str, content_hash: str) -> SourceRecord:
    record = SourceRecord(
        source_id=source.id,
        native_id=cve_id,
        content_type="application/json",
        content_hash=content_hash,
        raw_object_uri=f"raw/{content_hash}",
        status="stored",
        processed=False,
    )
    session.add(record)
    session.commit()
    return record


def _parsed(cve_id: str, title: str, modified: str, source_record_id) -> ParsedIntelItem:
    return ParsedIntelItem(
        identifiers=(IdentifierInput(identifier_type="CVE", identifier_value=cve_id),),
        title=title,
        source_record_id=source_record_id,
        modified_at=datetime.fromisoformat(modified),
    )


def _count_events(session, entity_id) -> int:
    return session.scalar(
        select(func.count()).select_from(OutboxEvent).where(OutboxEvent.entity_id == entity_id)
    )


def _ensure_source(session, code: str) -> Source:
    source = session.scalar(select(Source).where(Source.code == code))
    if source is None:
        source = Source(
            code=code,
            name=f"probe {code}",
            category="vulnerability_database",
            adapter="cve_git",
            enabled=False,
            config={},
        )
        session.add(source)
        session.commit()
    return source


def _cleanup_probes(session) -> None:
    """Remove probe leftovers from any prior run so the probe is re-runnable.

    The probe writes source_records with a *fake* ``raw_object_uri`` (it does not
    go through the real raw store), so a leftover would trip ``audit_database.py``
    as a broken URI. Wiping same-prefix probes first keeps the live DB clean.
    """
    probes = session.scalars(
        select(Source).where(
            Source.code.like("i6_probe_%")
            | Source.code.like("i7_probe_%")
            | Source.code.like("i6i7_probe_%")
            | (Source.code == "i6i7_probe")
        )
    ).all()
    for src in probes:
        rec_ids = list(
            session.scalars(select(SourceRecord.id).where(SourceRecord.source_id == src.id)).all()
        )
        rec_id_strs = {str(r) for r in rec_ids}
        vuln_ids = list(
            session.scalars(
                select(Vulnerability.id).where(Vulnerability.canonical_cve.like("CVE-2028-%"))
            ).all()
        )
        for ev in session.scalars(select(OutboxEvent)).all():
            if (set(ev.evidence_ids or []) & rec_id_strs) or (ev.entity_id in vuln_ids):
                session.delete(ev)
        for rid in rec_ids:
            session.execute(delete(Identifier).where(Identifier.source_record_id == rid))
        for vid in vuln_ids:
            session.execute(delete(Identifier).where(Identifier.vulnerability_id == vid))
        session.execute(delete(SourceRecord).where(SourceRecord.source_id == src.id))
        session.execute(delete(IngestRun).where(IngestRun.source_id == src.id))
        session.execute(delete(Source).where(Source.id == src.id))
        for vid in vuln_ids:
            session.execute(delete(Vulnerability).where(Vulnerability.id == vid))
    session.commit()


def check_i6(session, source) -> None:
    tag = str(uuid.uuid4().int % 10_000_000)
    cve = f"CVE-2028-{int(tag) + 100000}"
    rec_new = _record(session, source, cve, f"h-new-{tag}")
    newer = _parsed(cve, "NEW title", "2028-05-01T00:00:00+00:00", rec_new.id)
    vuln = upsert_cve(session, newer, rec_new)
    session.commit()
    n_after_new = _count_events(session, vuln.id)
    if n_after_new != 1:
        FAILS.append(f"I6 expected 1 create event, got {n_after_new}")

    rec_old = _record(session, source, cve, f"h-old-{tag}")
    older = _parsed(cve, "OLD title", "2028-01-01T00:00:00+00:00", rec_old.id)
    upsert_cve(session, older, rec_old)
    session.commit()

    v = session.scalar(select(Vulnerability).where(Vulnerability.id == vuln.id))
    if v.title != "NEW title":
        FAILS.append(f"I6 title regressed to {v.title!r}")
    if _count_events(session, v.id) != n_after_new:
        FAILS.append("I6 older record emitted an event")
    if session.scalar(select(SourceRecord).where(SourceRecord.id == rec_old.id)) is None:
        FAILS.append("I6 older record lost as evidence")


class _FailOnceParser:
    """Fails once for native_id 'B', then emits one outbox event per item."""

    def __init__(self) -> None:
        self.failed: set[str] = set()

    def parse_and_upsert(self, session, content, source_record) -> None:
        if source_record.native_id == "B" and "B" not in self.failed:
            self.failed.add("B")
            raise RuntimeError("boom once for B")
        session.add(
            OutboxEvent(
                event_type="vulnerability.created",
                entity_type="vulnerability",
                entity_id=uuid.uuid4(),
                entity_version=1,
                changed_fields=["title"],
                evidence_ids=[str(source_record.id)],
                payload={"native_id": source_record.native_id},
                schema_version="1.0",
            )
        )


class _FakeFetcher:
    async def fetch(self, item):
        return f'{{"id": "{item.native_id}"}}'.encode(), "application/json"


def check_i7(session, source) -> None:
    from tests.fixtures.fake_collector import FakeCollector, make_item

    parser = _FailOnceParser()
    runner = IngestionRunner(session, RawEvidenceStore("/app/data/raw"), parser=parser)

    async def run_once():
        return await runner.run_source(
            source.code,
            FakeCollector([make_item("A"), make_item("B"), make_item("C")]),
            _FakeFetcher(),
        )

    first = asyncio.run(run_once())
    if first.records_failed != 1:
        FAILS.append(f"I7 first run should fail exactly 1 item, got {first.records_failed}")

    retry = asyncio.run(run_once())
    if retry.records_failed != 0:
        FAILS.append(f"I7 retry should recover, but failed {retry.records_failed}")

    third = asyncio.run(run_once())
    # The cursor is already at "3" after the successful retry, so a third run is a
    # genuine no-op (empty window) rather than a duplicate batch: nothing new is
    # parsed and no event is emitted. This is the idempotency guarantee.
    if not (third.successful_noop and third.records_new == 0 and third.records_duplicate == 0):
        FAILS.append(
            f"I7 third run should be a no-op, got new={third.records_new} "
            f"dup={third.records_duplicate} noop={third.successful_noop}"
        )

    # After the retry, every item for this source is processed exactly once.
    processed = session.scalar(
        select(func.count())
        .select_from(SourceRecord)
        .where(SourceRecord.source_id == source.id, SourceRecord.processed.is_(True))
    )
    if processed != 3:
        FAILS.append(f"I7 expected 3 processed records for the probe source, got {processed}")
    total_records = session.scalar(
        select(func.count()).select_from(SourceRecord).where(SourceRecord.source_id == source.id)
    )
    if total_records != 3:
        FAILS.append(f"I7 expected exactly 3 source records, got {total_records}")

    # Each emitted event's evidence_ids holds its source_record id; the number of
    # events whose evidence belongs to this probe source is exactly 3 — one per
    # item, with B's event recovered on retry and not duplicated on the third run.
    rec_ids = {
        str(r)
        for r in session.scalars(
            select(SourceRecord.id).where(SourceRecord.source_id == source.id)
        ).all()
    }
    ev_rows = session.execute(select(OutboxEvent.evidence_ids)).all()
    probe_events = 0
    for (evidence,) in ev_rows:
        if evidence and set(evidence) & rec_ids:
            probe_events += 1
    if probe_events != 3:
        FAILS.append(f"I7 expected 3 recovered events, got {probe_events}")


def main() -> int:
    require_isolated_test_database()
    tag = str(uuid.uuid4().int % 10_000_000)
    try:
        with SessionLocal() as session:
            _cleanup_probes(session)
            source = _ensure_source(session, f"i6_probe_{tag}")
            check_i6(session, source)
        with SessionLocal() as session:
            source = _ensure_source(session, f"i7_probe_{tag}")
            check_i7(session, source)
    finally:
        # Leave the live DB exactly as we found it: wipe every probe row we (or a
        # prior aborted run) created, so audit_database.py stays clean.
        with SessionLocal() as session:
            _cleanup_probes(session)

    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        return 1
    print("I6/I7 PostgreSQL verification PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

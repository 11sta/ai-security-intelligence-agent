"""Synthetic indexed-baseline checks, called only by the isolated C PG harness."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from pipeline.adoption import (
    _read,
    business_fingerprint,
    prepare_adoption,
    prepare_indexed_adoption,
)
from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact
from pipeline.enrich.kev_check import check_retained_catalog
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.handover import fingerprint
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    batch_digest,
    database_fingerprint,
    write_batch,
)


async def check_indexed_adoption(models: Any, database: Any, admin: Any, *, target: str) -> str:
    source = SourceFact(
        id="synthetic_indexed_adoption",
        name="Synthetic indexed approved baseline",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/indexed-adoption",
    )
    ids = ("CVE-2026-89201", "CVE-2026-89202")
    raw = json.dumps(
        {
            "catalogVersion": "fixture-indexed-v1",
            "dateReleased": "2026-01-02T00:00:00Z",
            "count": 1,
            "vulnerabilities": [{"cveID": ids[0]}],
        }
    ).encode()
    receipt = check_retained_catalog(
        raw, expected_sha256=hashlib.sha256(raw).hexdigest(), identities=ids
    )
    records = []
    for identity in ids:
        assertions = []
        for fact in (
            CveFact(
                cve_id=identity,
                authority="CNA",
                title="Synthetic approved title",
                modified_at=datetime(2026, 1, 1, tzinfo=UTC),
            ),
            CveFact(
                cve_id=identity,
                authority="KEV",
                kev_listed=receipt.members[identity],
                kev_catalog_version=receipt.catalog_version,
                kev_released_at=receipt.catalog_released_at,
            ),
        ):
            assertions.append(
                FactAssertion(
                    fact=fact,
                    evidence=Evidence(
                        source_id="synthetic_" + fact.authority.lower(),
                        raw_sha256=receipt.raw_sha256,
                        captured_at=receipt.started_at,
                        parser_version="synthetic-indexed-v1",
                        locator="https://fixture.invalid/raw",
                    ),
                )
            )
        records.append(resolve_cve(tuple(assertions)))
    batch = DeliveryBatch(source=source, cves=tuple(records), kev_check=receipt)
    document_id = str(uuid4())
    with Session(admin) as session, session.begin():
        session.add(
            models.Source(
                **source.model_dump(),
                enabled=False,
                doc_count=1,
                cursor={"offline_dataset": {"synthetic": True}},
                parser_config={},
            )
        )
        session.flush()
        session.add(
            models.Document(
                id=document_id,
                source_id=source.id,
                external_id="synthetic-indexed",
                doc_type="cve",
                title="Synthetic document",
                body_text="Synthetic indexed evidence",
                url="https://fixture.invalid/indexed",
                content_hash=hashlib.sha256(b"Synthetic indexed evidence").hexdigest(),
                meta={"synthetic": True},
                index_status="pending",
                chunk_count=0,
            )
        )
        for record in records:
            session.add(
                models.CveRecord(
                    **record.c_projection, enriched_at=datetime(2026, 1, 4, tzinfo=UTC)
                )
            )
        session.flush()
        session.execute(
            text(
                "UPDATE public.cves SET kev_checked_at=:stamp WHERE cve_id=ANY(CAST(:ids AS text[]))"
            ),
            {"stamp": receipt.checked_at, "ids": list(ids)},
        )

    async def snapshot():
        async with database.session_scope() as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            return await _read(session)

    async def prepare(baseline, *, indexed=True):
        async with database.session_scope() as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            kwargs = {
                "database_fingerprint": database_fingerprint(target),
                "source_id": source.id,
                "identities": ids,
                "approved_package_sha256": "b" * 64,
                "approved_rows": baseline,
            }
            if indexed:
                return await prepare_indexed_adoption(session, **kwargs, indexer_quiescent=True)
            return await prepare_adoption(session, **kwargs)

    def permit(plan):
        return WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(batch),
            database_fingerprint=database_fingerprint(target),
            indexer_quiescent=True,
            adoption_plan=plan,
            adoption_sha256=fingerprint(plan.model_dump(mode="json")),
        )

    async def refuse(plan, *, message):
        before = await snapshot()
        try:
            await write_batch(batch, permit=permit(plan))
        except ValueError as exc:
            assert message in str(exc)
        else:
            raise AssertionError("indexed acceptance accepted unexpected state")
        assert business_fingerprint(await snapshot()) == business_fingerprint(before)

    approved = await snapshot()
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE public.documents SET index_status='indexed',chunk_count=3,indexed_at=:stamp WHERE id=:id"
            ),
            {"stamp": datetime(2026, 1, 5, tzinfo=UTC), "id": document_id},
        )
    current = await snapshot()
    try:
        await prepare(approved, indexed=False)
    except ValueError as exc:
        assert "differs from approved" in str(exc)
    else:
        raise AssertionError("legacy strict preparation masked C index changes")
    for table, field, value in (
        ("documents", "body_text", "Unapproved"),
        ("cves", "title", "Unapproved"),
    ):
        changed = deepcopy(approved)
        row = next(
            r for r in changed[table] if r.get("id") == document_id or r.get("cve_id") == ids[0]
        )
        row[field] = value
        try:
            await prepare(changed)
        except ValueError as exc:
            assert "facts differ" in str(exc)
        else:
            raise AssertionError("indexed preparation masked an unapproved fact")
    plan = await prepare(approved)
    assert plan.business_snapshot_sha256 == business_fingerprint(approved)
    assert plan.execution_snapshot_sha256 == business_fingerprint(current)
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE public.documents SET index_error='changed after preparation' WHERE id=:id"
            ),
            {"id": document_id},
        )
    await refuse(plan, message="changed before acceptance")
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.documents SET index_error=NULL WHERE id=:id"), {"id": document_id}
        )
    assert business_fingerprint(await snapshot()) == business_fingerprint(current)

    blocker = admin.connect()
    transaction = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await write_batch(batch, permit=permit(plan))
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("indexed acceptance bypassed the other transaction")
        assert business_fingerprint(await snapshot()) == business_fingerprint(current)
    finally:
        transaction.rollback()
        blocker.close()

    # The core writer recomputes source doc_count after accepting the ledger.
    # A final full-state mismatch must roll back that ledger and all writes.
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.sources SET doc_count=0 WHERE id=:id"), {"id": source.id}
        )
    poisoned = deepcopy(approved)
    next(r for r in poisoned["sources"] if r["id"] == source.id)["doc_count"] = 0
    poisoned_plan = await prepare(poisoned)
    await refuse(poisoned_plan, message="altered an approved")
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.sources SET doc_count=1 WHERE id=:id"), {"id": source.id}
        )
    assert business_fingerprint(await snapshot()) == business_fingerprint(current)
    result = await write_batch(batch, permit=permit(plan))
    assert result["cve_unchanged"] == 2
    accepted = await snapshot()
    assert business_fingerprint(accepted, accepted_source=source.id) == business_fingerprint(
        current
    )
    cursor = next(r["cursor"] for r in accepted["sources"] if r["id"] == source.id)
    journal = cursor["a_approved_dataset_adoptions"][str(plan.adoption_id)]
    assert journal["mode"] == "explicit_approved_indexed_baseline"
    assert journal["business_snapshot_sha256"] == business_fingerprint(approved)
    assert journal["execution_snapshot_sha256"] == business_fingerprint(current)
    assert journal["approved_facts_sha256"] == plan.approved_facts_sha256
    await write_batch(batch, permit=permit(plan))
    assert business_fingerprint(await snapshot()) == business_fingerprint(accepted)
    return "indexed approved facts + full execution snapshot / legacy strict refusal / changed state refusal / atomic rollback / PG two transactions / replay"

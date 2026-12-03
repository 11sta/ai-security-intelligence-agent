"""Called inside the existing isolated pinned-C acceptance, never real C data."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import make_url

from pipeline.contracts import Evidence
from pipeline.delivery import DeliveryJob, deliver_job, save_job
from pipeline.enrich.cve import CveFact
from pipeline.enrich.kev_check import check_retained_catalog
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.handover import fingerprint, prepare_handover
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    batch_digest,
    database_fingerprint,
    write_batch,
)
from pipeline.storage import EvidenceStore


def require_isolated_schema_fixture(admin: Any, target: str) -> None:
    """Fail before SQL unless fault injection targets this E2E's disposable DB."""
    url = make_url(target)
    owner = admin.url
    if (
        os.environ.get("ENVIRONMENT") != "test"
        or url.drivername != "postgresql+asyncpg"
        or url.host != "postgres"
        or re.fullmatch(r"intel_cdelivery_[0-9a-f]{32}", url.database or "") is None
        or re.fullmatch(r"a_delivery_[0-9a-f]{32}", url.username or "") is None
        or owner.username != "e2e"
        or (owner.host, owner.port, owner.database) != (url.host, url.port, url.database)
    ):
        raise PermissionError("schema fault injection requires the isolated acceptance database")


async def check_kev_check_delivery(database: Any, admin: Any, *, target: str) -> str:
    """Same original writer/Job, member+timestamp atomicity and rollback on real PG."""
    require_isolated_schema_fixture(admin, target)
    source = SourceFact(
        id="synthetic_kev_checked",
        name="Synthetic KEV receipt acceptance",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/kev-checks",
    )
    identities = ("CVE-2026-89001", "CVE-2026-89002")
    raw = json.dumps(
        {
            "catalogVersion": "check-v1",
            "dateReleased": "2026-01-02T00:00:00Z",
            "count": 1,
            "vulnerabilities": [{"cveID": identities[0]}],
        }
    ).encode()
    stamp = datetime(2026, 1, 1, tzinfo=UTC)

    def batch_for(content: bytes, *, with_check: bool = True) -> DeliveryBatch:
        check = check_retained_catalog(
            content, expected_sha256=hashlib.sha256(content).hexdigest(), identities=identities
        )
        records = []
        for identity in identities:
            cna = CveFact(
                cve_id=identity,
                authority="CNA",
                title="Synthetic check dossier",
                description="Synthetic retained description",
                modified_at=stamp,
            )
            evidence = Evidence(
                source_id=source.id,
                raw_sha256="a" * 64,
                captured_at=stamp,
                parser_version="synthetic",
                locator="https://fixture.invalid/cna",
            )
            kev = CveFact(
                cve_id=identity,
                authority="KEV",
                kev_listed=check.members[identity],
                kev_catalog_version=check.catalog_version,
                kev_released_at=check.catalog_released_at,
            )
            kev_evidence = evidence.model_copy(
                update={"source_id": "synthetic_kev_raw", "raw_sha256": check.raw_sha256}
            )
            records.append(
                resolve_cve(
                    (
                        FactAssertion(fact=cna, evidence=evidence),
                        FactAssertion(fact=kev, evidence=kev_evidence),
                    )
                )
            )
        return DeliveryBatch(
            source=source, cves=tuple(records), kev_check=check if with_check else None
        )

    def permit(batch: DeliveryBatch) -> WritePermit:
        return WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(batch),
            database_fingerprint=database_fingerprint(target),
            indexer_quiescent=True,
        )

    def snapshot() -> list[Any]:
        with admin.connect() as connection:
            return list(
                connection.execute(
                    text(
                        "SELECT cve_id,kev_listed,kev_checked_at FROM public.cves WHERE cve_id=ANY(CAST(:ids AS text[])) ORDER BY cve_id"
                    ),
                    {"ids": list(identities)},
                )
            )

    first = batch_for(raw)
    with admin.connect() as connection:
        column = connection.execute(
            text(
                "SELECT data_type,is_nullable,column_default FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name='cves' AND column_name='kev_checked_at'"
            )
        ).one_or_none()
        saved_column = connection.execute(
            text(
                "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' "
                "AND table_name='cves' AND column_name='_a_acceptance_kev_checked_at'"
            )
        ).scalar_one()
    assert saved_column == 0
    assert column is None or tuple(column) == ("timestamp with time zone", "YES", None)

    def all_rows() -> dict[str, list[Any]]:
        with admin.connect() as connection:
            return {
                table: list(
                    connection.execute(
                        text(f"SELECT row_to_json(t) FROM {table} t ORDER BY {order}")
                    ).scalars()
                )
                for table, order in (
                    ("sources", "id"),
                    ("documents", "id"),
                    ("cves", "cve_id"),
                    ("cve_documents", "cve_id,document_id"),
                )
            }

    before_schema_probe = all_rows()
    # Preserve the current column and every value while exercising the historical
    # missing-column refusal. DDL transactions hold only the cves table lock and
    # finish before the independent writer transaction starts; no locks span it.
    renamed = False
    if column is not None:
        with admin.begin() as connection:
            connection.execute(text("SET LOCAL lock_timeout = '2s'"))
            connection.execute(
                text(
                    "ALTER TABLE public.cves RENAME COLUMN kev_checked_at TO _a_acceptance_kev_checked_at"
                )
            )
        renamed = True
    try:
        try:
            await write_batch(first, permit=permit(first))
        except ValueError as exc:
            assert "kev_checked_at column" in str(exc)
        else:
            raise AssertionError("new checks accepted against old C schema")
    finally:
        if renamed:
            with admin.begin() as connection:
                connection.execute(text("SET LOCAL lock_timeout = '2s'"))
                connection.execute(
                    text(
                        "ALTER TABLE public.cves RENAME COLUMN _a_acceptance_kev_checked_at TO kev_checked_at"
                    )
                )
    assert all_rows() == before_schema_probe
    with admin.begin() as connection:
        assert (
            connection.execute(
                text("SELECT count(*) FROM public.sources WHERE id=:id"), {"id": source.id}
            ).scalar_one()
            == 0
        )
        if column is None:
            connection.execute(
                text("ALTER TABLE public.cves ADD COLUMN kev_checked_at timestamptz")
            )
    store = EvidenceStore(Path("/app/data/kev-check-acceptance"))
    relative, digest = save_job(store, DeliveryJob(batch=first, document_versions=()))
    await deliver_job(
        store, relative=relative, job_sha256=digest, permit=permit(first), attempt="initial"
    )
    original = snapshot()
    assert all(row[2] == first.kev_check.checked_at for row in original)
    await deliver_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(first),
        attempt="replay",
        recover_uncertain=True,
    )
    assert snapshot() == original
    later = batch_for(raw)
    await write_batch(later, permit=permit(later))
    updated = snapshot()
    assert all(row[2] == later.kev_check.checked_at for row in updated)
    assert later.kev_check.checked_at > first.kev_check.checked_at
    # A legacy/no-receipt delivery cannot refresh a successful check time.
    legacy = batch_for(raw, with_check=False)
    await write_batch(legacy, permit=permit(legacy))
    assert snapshot() == updated
    new_raw = json.dumps(
        {
            "catalogVersion": "check-v2",
            "dateReleased": "2026-01-03T00:00:00Z",
            "count": 1,
            "vulnerabilities": [{"cveID": identities[1]}],
        }
    ).encode()
    newer = batch_for(new_raw)
    await write_batch(newer, permit=permit(newer))
    accepted = snapshot()
    old = batch_for(raw)
    await write_batch(old, permit=permit(old))
    assert snapshot() == accepted
    assert accepted[0][1] is False and accepted[1][1] is True
    # Poison only the second timestamp history; first attempted update must roll
    # back with all existing writer facts/source cursor in the same transaction.
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.cves SET kev_checked_at=NULL WHERE cve_id=:id"),
            {"id": identities[1]},
        )
    before_failure = snapshot()
    candidate = batch_for(new_raw)
    try:
        await write_batch(candidate, permit=permit(candidate))
    except ValueError:
        pass
    else:
        raise AssertionError("unknown second timestamp history accepted")
    assert snapshot() == before_failure
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE public.cves SET kev_checked_at=:stamp WHERE cve_id=:id"),
            {"stamp": accepted[1][2], "id": identities[1]},
        )
    # Real independent transaction holds original gate; no write can happen.
    blocker = admin.connect()
    tx = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        busy = batch_for(new_raw)
        try:
            await write_batch(busy, permit=permit(busy))
        except RuntimeError:
            pass
        else:
            raise AssertionError("gate contention accepted")
        assert snapshot() == accepted
    finally:
        tx.rollback()
        blocker.close()
    # Whole online ledger handover retains upstream assertions and KEV time;
    # this is not adoption of the separate real offline demo dataset.
    destination = source.model_copy(
        update={"id": "synthetic_kev_successor", "name": "Synthetic KEV successor acceptance"}
    )
    with admin.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO public.sources(id,name,kind,category,base_url,enabled,cursor,parser_config,"
                "consecutive_failures,doc_count) "
                "VALUES (:id,:name,'api','cve',:url,false,'{}'::jsonb,'{}'::jsonb,0,0)"
            ),
            {"id": destination.id, "name": destination.name, "url": destination.base_url},
        )
    async with database.session_scope() as session:
        await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        handover = await prepare_handover(
            session,
            database_fingerprint=database_fingerprint(target),
            previous_source=source.id,
            destination_source=destination.id,
            identities=identities,
        )
    handover_sha = fingerprint(handover.model_dump(mode="json"))
    moved = newer.model_copy(update={"source": destination})
    move_permit = permit(moved).model_copy(
        update={
            "handover_plan": handover,
            "handover_sha256": handover_sha,
        }
    )

    def ledger_snapshot():
        with admin.connect() as connection:
            return list(
                connection.execute(
                    text(
                        "SELECT id,cursor FROM public.sources WHERE id=ANY(CAST(:ids AS text[])) ORDER BY id"
                    ),
                    {"ids": [source.id, destination.id]},
                )
            )

    ledgers_before = ledger_snapshot()
    stale_plan = handover.model_copy(update={"snapshot_sha256": "0" * 64})
    try:
        await write_batch(
            moved,
            permit=move_permit.model_copy(
                update={
                    "handover_plan": stale_plan,
                    "handover_sha256": fingerprint(stale_plan.model_dump(mode="json")),
                }
            ),
        )
    except ValueError as exc:
        assert "snapshot changed" in str(exc)
    else:
        raise AssertionError("stale handover snapshot accepted")
    assert ledger_snapshot() == ledgers_before and snapshot() == accepted
    # A same-version conflict after the transfer must roll both cursors back.
    conflict_records = list(moved.cves)
    assertions = list(conflict_records[1].assertions)
    cna_index = next(i for i, a in enumerate(assertions) if a.fact.authority == "CNA")
    assertions[cna_index] = assertions[cna_index].model_copy(
        update={
            "fact": assertions[cna_index].fact.model_copy(
                update={"description": "conflicting same version"}
            ),
        }
    )
    conflict_records[1] = resolve_cve(tuple(assertions))
    conflict = moved.model_copy(update={"cves": tuple(conflict_records)})
    try:
        await write_batch(
            conflict,
            permit=move_permit.model_copy(
                update={
                    "approved_batch_sha256": batch_digest(conflict),
                }
            ),
        )
    except ValueError as exc:
        assert "conflicting content" in str(exc)
    else:
        raise AssertionError("handover plus conflicting delivery accepted")
    assert ledger_snapshot() == ledgers_before and snapshot() == accepted
    blocker = admin.connect()
    tx = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await write_batch(moved, permit=move_permit)
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("handover bypassed occupied gate")
        assert ledger_snapshot() == ledgers_before
    finally:
        tx.rollback()
        blocker.close()
    relative, digest = save_job(store, DeliveryJob(batch=moved, document_versions=()))
    await deliver_job(
        store, relative=relative, job_sha256=digest, permit=move_permit, attempt="handover"
    )
    after = ledger_snapshot()
    assert snapshot() == accepted
    old_cursor = dict(after)[source.id]
    new_cursor = dict(after)[destination.id]
    assert "a_cve_delivery_versions" not in old_cursor
    assert (
        new_cursor["a_cve_delivery_versions"]
        == dict(ledgers_before)[source.id]["a_cve_delivery_versions"]
    )
    assert (
        old_cursor["a_cve_handover_history"][str(handover.handover_id)]["previous_ledger"][
            "a_kev_check_heads"
        ]
        == new_cursor["a_kev_check_heads"]
    )
    await write_batch(moved, permit=move_permit)
    assert ledger_snapshot() == after and snapshot() == accepted
    try:
        await write_batch(newer, permit=permit(newer))
    except ValueError as exc:
        assert "another delivery channel" in str(exc)
    else:
        raise AssertionError("retired writer resumed after handover")
    assert ledger_snapshot() == after and snapshot() == accepted
    print(
        "PASS whole-ledger handover: read-only snapshot/Job/history/KEV time/replay/old writer refusal/atomic rollback/two transactions"
    )
    return "KEV successful independent check -> durable Job -> same-transaction member/time; replay/new check/stale/legacy/rollback/two-transactions"

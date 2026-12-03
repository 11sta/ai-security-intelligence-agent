"""Failed-index recovery in the parent's generated isolated C database only."""

from __future__ import annotations

import importlib
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text

from pipeline.index_recovery import (
    IndexRecoveryPermit,
    apply_index_recovery,
    prepare_index_recovery,
)
from pipeline.ingest import database_fingerprint
from pipeline.storage import EvidenceStore


async def check_index_recovery(admin: Any, *, target: str) -> str:
    database = importlib.import_module("shared.db")
    store = EvidenceStore(Path.cwd())
    source = "ollama_vendor"
    ids = ("GHSA-2222-5555-2222", "GHSA-2222-5555-3333")
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE documents SET index_status='failed',index_error='Synthetic retained failure' "
                "WHERE source_id=:source AND external_id=ANY(CAST(:ids AS text[]))"
            ),
            {"source": source, "ids": list(ids)},
        )

    def snapshot() -> dict[str, list[Any]]:
        with admin.connect() as connection:
            return {
                table: connection.execute(
                    text(f"SELECT to_jsonb(t) FROM {table} t ORDER BY {order}")
                )
                .scalars()
                .all()
                for table, order in (
                    ("sources", "id"),
                    ("documents", "id"),
                    ("cves", "cve_id"),
                    ("cve_documents", "cve_id,document_id"),
                )
            }

    async with database.session_scope() as session:
        plan, path, digest = await prepare_index_recovery(
            session,
            store=store,
            source_id=source,
            external_ids=ids,
            database_fingerprint=database_fingerprint(target),
        )
    store.read_review(path, digest)
    permit = IndexRecoveryPermit(
        approved=True,
        plan_sha256=digest,
        database_fingerprint=database_fingerprint(target),
        checked_at=datetime.now(UTC),
        operator="Synthetic isolated maintenance",
        all_indexers_stopped=True,
        indexing_entrypoints_blocked=True,
        all_writers_stopped=True,
    )
    before = snapshot()
    blocker = admin.connect()
    transaction = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            async with database.session_scope() as session:
                await apply_index_recovery(session, plan=plan, permit=permit)
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("index recovery bypassed original delivery gate")
        assert snapshot() == before
    finally:
        transaction.rollback()
        blocker.close()
    # Change only the second row after preparation; first update must roll back
    # even if a caller catches the refusal and commits its surrounding transaction.
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE documents SET revision=revision+1 WHERE source_id=:source AND external_id=:external"
            ),
            {"source": source, "external": ids[1]},
        )
    changed = snapshot()
    async with database.session_scope() as session:
        try:
            await apply_index_recovery(session, plan=plan, permit=permit)
        except ValueError as exc:
            assert "stale recovery document" in str(exc)
        else:
            raise AssertionError("stale second recovery target accepted")
    assert snapshot() == changed
    async with database.session_scope() as session:
        plan, _, digest = await prepare_index_recovery(
            session,
            store=store,
            source_id=source,
            external_ids=ids,
            database_fingerprint=database_fingerprint(target),
        )
    permit = permit.model_copy(update={"plan_sha256": digest, "checked_at": datetime.now(UTC)})
    async with database.session_scope() as session:
        result = await apply_index_recovery(session, plan=plan, permit=permit)
    assert result["requeued"] == 2 and result["indexing_verified"] is False
    accepted = snapshot()
    restored = deepcopy(accepted)
    previous_docs = {row["id"]: row for row in changed["documents"]}
    for row in accepted["documents"]:
        if row["source_id"] == source and row["external_id"] in ids:
            assert row == {**previous_docs[row["id"]], "index_status": "pending"}
    assert (
        accepted["cves"] == changed["cves"]
        and accepted["cve_documents"] == changed["cve_documents"]
    )
    for row in restored["documents"]:
        if row["source_id"] == source and row["external_id"] in ids:
            row["index_status"] = "failed"
    for row in restored["sources"]:
        if row["id"] == source:
            history = row["cursor"].pop("a_failed_index_recoveries")
            assert history[str(plan.recovery_id)]["record"]["plan_sha256"] == digest
            assert history[str(plan.recovery_id)]["maintenance"]["operator"] == permit.operator
    assert restored == changed
    async with database.session_scope() as session:
        replay = await apply_index_recovery(session, plan=plan, permit=permit)
    assert replay["unchanged"] == 2 and snapshot() == accepted
    print(
        "PASS failed-index recovery: exact target/maintenance/old rows; failed->pending only; retained errors; "
        "audit/replay; second-row savepoint rollback even when caught; original two-PG-transaction busy"
    )
    return "failed-index maintenance recovery/retained failure/exact target and state/whole rollback/replay/two PG transactions"

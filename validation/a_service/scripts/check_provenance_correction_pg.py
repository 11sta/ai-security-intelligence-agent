"""Provenance-only corrections in the existing generated isolated C database."""

from __future__ import annotations

import importlib
import json
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text

from pipeline.contracts import Evidence
from pipeline.delivery import (
    DeliveryJob,
    deliver_checked_job,
    deliver_job,
    save_checked_job,
    save_job,
)
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    batch_digest,
    database_fingerprint,
)
from pipeline.provenance_correction import plan_digest, prepare_provenance_correction
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore


async def check_provenance_correction(admin: Any, *, target: str) -> str:
    """No independent target discovery, schema change, business data or indexer."""
    database = importlib.import_module("shared.db")
    store = EvidenceStore(Path.cwd())
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    payload = [
        {
            "ghsa_id": identity,
            "state": "published",
            "html_url": f"https://github.com/ollama/ollama/security/advisories/{identity}",
            "summary": "Synthetic provenance title " + identity,
            "description": "Synthetic provenance original body " + identity,
            "published_at": stamp.isoformat(),
            "updated_at": stamp.isoformat(),
        }
        for identity in ("GHSA-2222-5555-2222", "GHSA-2222-5555-3333")
    ]
    content = json.dumps(payload).encode()
    _, raw_sha = store.put_raw(content)
    evidence = Evidence(
        source_id="ollama_vendor",
        raw_sha256=raw_sha,
        captured_at=stamp,
        parser_version="pipeline-review-v1",
        locator=SOURCES["ollama_vendor"].endpoint.url,
    )
    parsed = parse_advisories(content, repository="ollama/ollama", evidence=evidence)
    source = SourceFact(
        id="ollama_vendor",
        name="Synthetic provenance PG source",
        kind="api",
        category="advisory",
        base_url=evidence.locator,
    )
    old = DeliveryJob(
        batch=DeliveryBatch(
            source=source,
            documents=tuple(
                doc.model_copy(
                    update={"metadata": {**doc.metadata, "field_provenance": {"title": "CNA"}}}
                )
                for doc in parsed
            ),
        ),
        document_versions=(),
    )

    def permit(job: DeliveryJob, **extra: Any) -> WritePermit:
        return WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(job.batch),
            database_fingerprint=database_fingerprint(target),
            **extra,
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

    relative, digest = save_job(store, old)
    inserted = await deliver_job(
        store, relative=relative, job_sha256=digest, permit=permit(old), attempt="provenance-seed"
    )
    assert inserted["counts"]["inserted"] == 2
    # Preserve real C-owned index state, including non-default revision/status.
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE documents SET revision=7,index_status='indexed',chunk_count=11,"
                "indexed_at=TIMESTAMPTZ '2026-01-02T00:00:00Z' WHERE source_id='ollama_vendor'"
            )
        )

    def corrected(label: str) -> DeliveryJob:
        documents = []
        for index, doc in enumerate(parsed):
            trace = {
                "source_id": evidence.source_id,
                "source_url": evidence.locator,
                "raw_sha256": raw_sha,
                "captured_at": stamp.isoformat(),
                "publisher": label,
            }
            provenance = {
                "schema_version": "object-scoped-v2",
                "document_fields": {
                    "title": {**trace, "json_pointer": f"/{index}/summary"},
                    "body_text": {**trace, "json_pointer": f"/{index}/description"},
                },
                "dossier_fields": {},
            }
            documents.append(
                doc.model_copy(
                    update={"metadata": {**doc.metadata, "field_provenance": provenance}}
                )
            )
        return DeliveryJob(
            batch=DeliveryBatch(source=source, documents=tuple(documents)), document_versions=()
        )

    first = corrected("Synthetic GitHub publisher")
    relative, digest = save_checked_job(store, first)
    before = snapshot()
    ordinary = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(first),
        attempt="provenance-ordinary",
    )
    assert ordinary["counts"]["unchanged"] == 2 and snapshot() == before
    async with database.session_scope() as session:
        plan, path, approved_sha = await prepare_provenance_correction(
            session,
            store=store,
            relative=relative,
            job_sha256=digest,
            database_fingerprint=database_fingerprint(target),
        )
    assert json.loads(store.read_review(path, approved_sha))["job_sha256"] == digest
    approved = permit(first, provenance_plan=plan, provenance_sha256=approved_sha)

    # Original delivery gate, two real PG transactions, no partial audit/document write.
    blocker = admin.connect()
    transaction = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await deliver_checked_job(
                store,
                relative=relative,
                job_sha256=digest,
                permit=approved,
                attempt="provenance-busy",
                recover_uncertain=True,
            )
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("correction bypassed original transaction gate")
        assert snapshot() == before
    finally:
        transaction.rollback()
        blocker.close()

    result = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=approved,
        attempt="provenance-apply",
        recover_uncertain=True,
    )
    assert result["counts"]["updated"] == 2 and result["counts"]["cve_updated"] == 0
    assert result["provenance_correction"]["plan_sha256"] == approved_sha
    accepted = snapshot()
    restored = deepcopy(accepted)
    old_docs = {row["id"]: row for row in before["documents"]}
    for row in restored["documents"]:
        if row["source_id"] == source.id:
            assert row["meta"]["field_provenance"]["schema_version"] == "object-scoped-v2"
            row["meta"]["field_provenance"] = old_docs[row["id"]]["meta"]["field_provenance"]
    for row in restored["sources"]:
        if row["id"] == source.id:
            audit = row["cursor"].pop("a_document_provenance_corrections")
            assert audit[str(plan.correction_id)]["plan_sha256"] == approved_sha
            assert audit[str(plan.correction_id)]["plan"]["changes"][0]["old_provenance"] == {
                "title": "CNA"
            }
    assert restored == before
    replay = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=approved,
        attempt="provenance-replay",
        recover_uncertain=True,
    )
    assert replay["counts"]["unchanged"] == 2 and snapshot() == accepted

    # A separately prepared legitimate plan becomes stale on its second document.
    second = corrected("Synthetic GitHub publisher (explicit annotation)")
    relative, digest = save_checked_job(store, second)
    async with database.session_scope() as session:
        stale, _, stale_sha = await prepare_provenance_correction(
            session,
            store=store,
            relative=relative,
            job_sha256=digest,
            database_fingerprint=database_fingerprint(target),
        )
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE documents SET index_error='Synthetic C concurrent state' "
                "WHERE source_id=:source AND external_id=:external"
            ),
            {"source": source.id, "external": stale.changes[1].external_id},
        )
    externally_changed = snapshot()
    try:
        await deliver_checked_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=permit(second, provenance_plan=stale, provenance_sha256=stale_sha),
            attempt="provenance-rollback",
        )
    except ValueError as exc:
        assert "stale correction document" in str(exc)
    else:
        raise AssertionError("second stale row did not roll back the first correction")
    assert snapshot() == externally_changed
    assert plan_digest(stale) == stale_sha
    print(
        "PASS provenance-only correction: checked evidence/exact approval; ordinary no-op; whole-row preservation; "
        "replay/audit; second-document stale whole-transaction rollback; original two-PG-transaction busy"
    )
    return "provenance-only checked correction/audit/ordinary no-op/replay/whole-four-table preservation/second-row rollback/two PG transactions"

"""Synthetic checked-Job acceptance inside the existing isolated PG harness only."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from pipeline.contracts import Evidence
from pipeline.cycle import prepare_combined_delivery
from pipeline.delivery import DeliveryJob, deliver_checked_job, save_checked_job, save_job
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    batch_digest,
    database_fingerprint,
)
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.advisory import AdvisorySourceParser
from pipeline.persistence.models import Document, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore


async def check_quality_delivery(admin: Any, *, target: str) -> str:
    """No standalone entry or target inference; caller owns exact test DB and role."""
    store = EvidenceStore(Path.cwd())
    identity = "CVE-2026-89301"
    source = SourceFact(
        id="synthetic_quality_guarded",
        name="Synthetic checked delivery",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/quality-gate",
    )

    def job(day: int) -> DeliveryJob:
        payload = {
            "dataVersion": "5.1",
            "cveMetadata": {
                "cveId": identity,
                "state": "PUBLISHED",
                "dateUpdated": datetime(2026, 1, day, tzinfo=UTC).isoformat(),
            },
            "containers": {
                "cna": {
                    "title": f"Synthetic checked version {day}",
                    "descriptions": [{"lang": "en", "value": "Synthetic quality evidence"}],
                }
            },
        }
        content = json.dumps(payload).encode()
        _, raw_sha = store.put_raw(content)
        evidence = Evidence(
            source_id="synthetic_quality_cna",
            raw_sha256=raw_sha,
            captured_at=datetime(2026, 2, 1, tzinfo=UTC),
            parser_version=CNA_PROJECTION_PARSER,
            locator="https://fixture.invalid/cna",
        )
        resolved = resolve_cve((FactAssertion(fact=parse_cna(content), evidence=evidence),))
        return DeliveryJob(
            batch=DeliveryBatch(source=source, cves=(resolved,)), document_versions=()
        )

    def permit(value: DeliveryJob) -> WritePermit:
        return WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(value.batch),
            database_fingerprint=database_fingerprint(target),
            indexer_quiescent=True,
        )

    def snapshot() -> dict[str, list[Any]]:
        with admin.connect() as connection:
            return {
                table: connection.execute(
                    text(f"SELECT row_to_json(t) FROM {table} t ORDER BY {order}")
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

    first = job(1)
    relative, digest = save_checked_job(store, first)
    delivered = await deliver_checked_job(
        store, relative=relative, job_sha256=digest, permit=permit(first), attempt="quality-first"
    )
    assert delivered["counts"]["cve_inserted"] == 1 and delivered["human_quality"] is None
    assert delivered["quality_gate"]["policy"] == "a-quality-v1"
    accepted = snapshot()
    replay = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(first),
        attempt="quality-replay",
        recover_uncertain=True,
    )
    assert replay["counts"]["cve_unchanged"] == 1 and snapshot() == accepted

    newer = job(2)
    relative, digest = save_checked_job(store, newer)
    blocker = admin.connect()
    transaction = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await deliver_checked_job(
                store,
                relative=relative,
                job_sha256=digest,
                permit=permit(newer),
                attempt="quality-busy",
            )
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("quality-bound Job bypassed original PG transaction gate")
        assert snapshot() == accepted
    finally:
        transaction.rollback()
        blocker.close()
    updated = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(newer),
        attempt="quality-update",
        recover_uncertain=True,
    )
    assert updated["counts"]["cve_updated"] == 1
    accepted = snapshot()
    with admin.connect() as connection:
        assert (
            connection.scalar(text("SELECT title FROM cves WHERE cve_id=:id"), {"id": identity})
            == "Synthetic checked version 2"
        )

    unbound, unbound_sha = save_job(store, newer)
    try:
        await deliver_checked_job(
            store,
            relative=unbound,
            job_sha256=unbound_sha,
            permit=permit(newer),
            attempt="quality-legacy-refusal",
        )
    except PermissionError as exc:
        assert "legacy downgrade" in str(exc)
    else:
        raise AssertionError("new checked entry accepted an unbound legacy Job")
    assert snapshot() == accepted

    corrupted = job(3)
    relative, digest = save_checked_job(store, corrupted)
    raw_sha = corrupted.batch.cves[0].assertions[0].evidence.raw_sha256
    # Unique synthetic raw only; retain the corruption and failed job as evidence.
    (store.raw_root / raw_sha[:2] / (raw_sha + ".bin")).write_bytes(b"synthetic quality corruption")
    try:
        await deliver_checked_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=permit(corrupted),
            attempt="quality-raw-refusal",
        )
    except PermissionError as exc:
        assert "quality" in str(exc)
    else:
        raise AssertionError("changed raw passed the quality-bound delivery entry")
    assert snapshot() == accepted
    print(
        "PASS quality-bound Job: fresh raw/report/payload checks; restricted C insert/replay/update; "
        "legacy downgrade/raw corruption refusal; unchanged four tables on busy two-PG-transaction rollback"
    )
    return "quality-bound Job/restricted C/replay/update/fresh evidence/legacy refusal/atomic rollback/two transactions"


async def check_combined_delivery(admin: Any, *, target: str) -> str:
    """Actual persisted parsers -> one checked Job -> original restricted writer."""
    store = EvidenceStore(Path.cwd())
    raw = RawEvidenceStore(store.workspace / "data/raw/combined-persistent")

    def prepare(number: int) -> tuple[str, str, DeliveryJob]:
        identity = f"CVE-2026-893{number}"
        stamp = datetime(2026, 1, 1, tzinfo=UTC)
        ghsa = "GHSA-2222-4444-" + ("2222" if number == 22 else "3333")
        with Session(admin) as session:
            sources = []
            for code, adapter, category in (
                ("vllm_vendor", "repository_advisory", "advisory"),
                ("synthetic_combined_pg_cna", "cve_git", "vulnerability"),
            ):
                source = session.scalar(select(Source).where(Source.code == code))
                if source is None:
                    source = Source(
                        code=code,
                        name="Synthetic combined PG " + code,
                        category=category,
                        adapter=adapter,
                        config={"endpoint": "https://fixture.invalid/combined"},
                    )
                    session.add(source)
                    session.flush()
                sources.append(source)
            advisory = [
                {
                    "ghsa_id": ghsa,
                    "state": "published",
                    "html_url": f"https://github.com/vllm-project/vllm/security/advisories/{ghsa}",
                    "summary": f"Synthetic combined document {identity}",
                    "description": f"Synthetic combined PG original evidence {identity}",
                    "cve_id": identity,
                    "published_at": stamp.isoformat(),
                    "updated_at": stamp.isoformat(),
                }
            ]
            cna = {
                "dataVersion": "5.1",
                "cveMetadata": {
                    "cveId": identity,
                    "state": "PUBLISHED",
                    "dateUpdated": stamp.isoformat(),
                },
                "containers": {
                    "cna": {
                        "title": f"Synthetic combined dossier {identity}",
                        "descriptions": [
                            {"lang": "en", "value": "Synthetic independent CNA declaration"}
                        ],
                    }
                },
            }
            records = []
            for source, native, payload, parser in (
                (sources[0], "page-" + identity, advisory, "repository-advisory-v1"),
                (sources[1], identity, cna, "cve5-v1"),
            ):
                content = json.dumps(payload).encode()
                ref = raw.put(
                    source_code=source.code,
                    native_id=native,
                    content=content,
                    content_type="application/json",
                )
                record = SourceRecord(
                    source_id=source.id,
                    native_id=native,
                    raw_object_uri=ref.uri,
                    content_hash=ref.sha256,
                    content_type=ref.content_type,
                    canonical_url="https://fixture.invalid/combined",
                    processed=True,
                    status="processed",
                    parser_version=parser,
                    source_modified_at=stamp,
                    first_seen_at=stamp,
                )
                session.add(record)
                session.flush()
                if parser == "cve5-v1":
                    upsert_cve(
                        session, parse_cve_bytes(content, source_record_id=record.id), record
                    )
                else:
                    AdvisorySourceParser(source.code).parse_and_upsert(session, content, record)
                records.append(record)
            session.commit()
            document = session.scalar(
                select(Document).where(Document.source_record_id == records[0].id)
            )
            assert document is not None
            relative, digest = prepare_combined_delivery(
                session,
                source=SourceFact(
                    id=sources[0].code,
                    name=sources[0].name,
                    kind="api",
                    category="advisory",
                    base_url=SOURCES["vllm_vendor"].endpoint.url,
                ),
                document_ids=(document.id,),
                structured_source=SourceFact(
                    id=sources[1].code,
                    name=sources[1].name,
                    kind="api",
                    category="cve",
                    base_url="https://fixture.invalid/cna",
                ),
                structured_record_ids=(records[1].id,),
                raw_store=raw,
                store=store,
            )
            assert document.version == 1 and all(record.processed for record in records)
            value = DeliveryJob.model_validate_json(store.read_review(relative, digest))
            assert value.quality_gate is not None and value.document_versions and value.cve_versions
            return relative, digest, value

    def permit(value: DeliveryJob) -> WritePermit:
        return WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(value.batch),
            database_fingerprint=database_fingerprint(target),
            indexer_quiescent=True,
        )

    def snapshot() -> dict[str, list[Any]]:
        with admin.connect() as connection:
            return {
                table: connection.execute(
                    text(f"SELECT row_to_json(t) FROM {table} t ORDER BY {order}")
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

    relative, digest, first = prepare(22)
    result = await deliver_checked_job(
        store, relative=relative, job_sha256=digest, permit=permit(first), attempt="combined-first"
    )
    assert result["counts"]["inserted"] == result["counts"]["cve_inserted"] == 1
    assert result["human_quality"] is None and result["quality_gate"]["policy"] == "a-quality-v1"
    accepted = snapshot()
    with admin.connect() as connection:
        row = connection.execute(
            text(
                "SELECT d.title, c.title, l.relation, l.confidence FROM documents d "
                "JOIN cve_documents l ON l.document_id=d.id JOIN cves c ON c.cve_id=l.cve_id "
                "WHERE c.cve_id='CVE-2026-89322' AND d.source_id='vllm_vendor'"
            )
        ).one()
        assert row[0] != row[1] and row[2] == "mention" and row[3] is None
    replay = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(first),
        attempt="combined-replay",
        recover_uncertain=True,
    )
    assert (
        replay["counts"]["unchanged"] == replay["counts"]["cve_unchanged"] == 1
        and snapshot() == accepted
    )

    blocker = admin.connect()
    transaction = blocker.begin()
    try:
        blocker.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await deliver_checked_job(
                store,
                relative=relative,
                job_sha256=digest,
                permit=permit(first),
                attempt="combined-busy",
                recover_uncertain=True,
            )
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("combined Job bypassed original transaction gate")
        assert snapshot() == accepted
    finally:
        transaction.rollback()
        blocker.close()

    relative, digest, second = prepare(23)
    # Fault only in this generated isolated C database; fail after document work,
    # proving the original single transaction rolls back the entire combination.
    with admin.begin() as connection:
        connection.execute(
            text(
                "ALTER TABLE cves ADD CONSTRAINT synthetic_combined_refusal CHECK (cve_id <> 'CVE-2026-89323')"
            )
        )
    try:
        try:
            await deliver_checked_job(
                store,
                relative=relative,
                job_sha256=digest,
                permit=permit(second),
                attempt="combined-rollback",
            )
        except IntegrityError:
            pass
        else:
            raise AssertionError("combined batch fault did not roll back")
        assert snapshot() == accepted
    finally:
        with admin.begin() as connection:
            connection.execute(text("ALTER TABLE cves DROP CONSTRAINT synthetic_combined_refusal"))
    recovered = await deliver_checked_job(
        store,
        relative=relative,
        job_sha256=digest,
        permit=permit(second),
        attempt="combined-recover",
        recover_uncertain=True,
    )
    assert recovered["counts"]["inserted"] == recovered["counts"]["cve_inserted"] == 1
    accepted = snapshot()

    foreign = DeliveryJob(
        batch=DeliveryBatch(
            source=SourceFact(
                id="synthetic_combined_foreign",
                name="Synthetic forbidden channel",
                kind="api",
                category="cve",
                base_url="https://fixture.invalid/foreign",
            ),
            cves=first.batch.cves,
        ),
        document_versions=(),
        cve_versions=first.cve_versions,
    )
    relative, digest = save_checked_job(store, foreign)
    try:
        await deliver_checked_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=permit(foreign),
            attempt="combined-foreign",
        )
    except ValueError as exc:
        assert "another delivery channel" in str(exc)
    else:
        raise AssertionError("combined claim allowed an implicit channel takeover")
    assert snapshot() == accepted
    print(
        "PASS combined persistent Job: distinct upstream evidence/document/dossier scopes; mention link/replay; "
        "two-PG-transaction busy; whole-four-table rollback/recovery; foreign channel refusal"
    )
    return "combined persistent document+dossier/checked Job/mention/replay/whole transaction rollback/two PG transactions/no takeover"

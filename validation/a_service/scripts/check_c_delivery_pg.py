"""Actual pinned C ORM acceptance on a fresh isolated PG DB; no C indexer.

Only the E2E worker's postgres/e2e/intel_e2e_<UUID> configuration is accepted.
Creates a separate intel_cdelivery_<UUID> database and four-table-only role.
Retains database/role on either outcome; the stack owns their evidence volume.
No schema reset, production credentials, fixture opt-in on a real database,
silent retry or copied C model. SQL identifiers/password are generated hex only.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
import re
import secrets
import subprocess
import sys
import traceback
import uuid
from datetime import UTC, date, datetime
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.contract_verification import EPSS_C_COMMIT as C_COMMIT
from pipeline.contract_verification import verify_shared
from pipeline.contracts import Classification, DocumentFact, Evidence
from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, deliver_job, prepare_documents
from pipeline.enrich.cve import CveFact, CvssFact
from pipeline.enrich.epss import EpssFact
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER, extract_fixed_claims
from pipeline.enrich.increment import CveVersionState
from pipeline.enrich.reparse import state_digest
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.ingest import (
    DeliveryBatch,
    SourceFact,
    WritePermit,
    batch_digest,
    database_fingerprint,
    write_batch,
)
from pipeline.neutral.documents import ParsedDocument
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.documents import upsert_document
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.upsert import upsert_cve
from pipeline.quality import audit_batch
from pipeline.review import Receipt
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore
from scripts.check_approved_adoption_pg import check_approved_adoption
from scripts.check_index_recovery_pg import check_index_recovery
from scripts.check_indexed_adoption_pg import check_indexed_adoption
from scripts.check_kev_check_pg import check_kev_check_delivery
from scripts.check_provenance_correction_pg import check_provenance_correction
from scripts.check_quality_delivery_pg import check_combined_delivery, check_quality_delivery
from tests.fixtures.feed_capture import rss
from tests.fixtures.policy_capture import policy_html


def failure_locations(exc: BaseException) -> list[dict[str, str | int]]:
    """Expose local script/pipeline locations, never exception text or locals."""
    import pipeline.index_recovery as recovery

    root = Path(__file__).resolve().parents[1]
    pipeline_root = Path(recovery.__file__).resolve().parent
    locations: list[dict[str, str | int]] = []
    for frame, line in traceback.walk_tb(exc.__traceback__):
        filename = Path(frame.f_code.co_filename).resolve()
        try:
            relative = filename.relative_to(root)
        except ValueError:
            try:
                relative = Path("pipeline") / filename.relative_to(pipeline_root)
            except ValueError:
                continue
        if relative.parts[0] not in {"scripts", "pipeline"}:
            continue
        locations.append({"file": relative.as_posix(), "line": line})
    return locations[-12:]


def failure_validation_codes(exc: BaseException) -> list[str]:
    """Allowlisted KEV validation reasons, without payloads, context or messages."""
    if not isinstance(exc, ValidationError):
        return []
    reasons = {
        "Value error, future check completion is not evidence": "KEV_FUTURE_COMPLETION",
        "Value error, check completion precedes start or catalog release": "KEV_INVERTED_INTERVAL",
        "Value error, invalid identity or nonboolean check member": "KEV_INVALID_MEMBERS",
        "Value error, one to 500 check identities required": "KEV_INVALID_SCOPE",
    }
    return sorted(
        {
            reasons.get(error["msg"], "OTHER_VALIDATION_ERROR")
            for error in exc.errors(include_url=False, include_context=False, include_input=False)
        }
    )


async def check_delivery(models, database, admin, *, role: str, target: str) -> list[str]:
    results: list[str] = []
    source = SourceFact(
        id="synthetic_c_delivery",
        name="Synthetic isolated C delivery",
        kind="api",
        category="paper",
        base_url="https://fixture.invalid/api",
    )
    evidence = Evidence(
        source_id=source.id,
        raw_sha256=hashlib.sha256(b"synthetic retained test bytes").hexdigest(),
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="synthetic-pg-v1",
        locator="https://fixture.invalid/synthetic",
    )
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    cve_id, other_id = "CVE-2026-12345", "CVE-2026-67890"
    candidate = Classification(
        category="model_data",
        method="model_candidate",
        reason="Synthetic candidate, not human truth",
    )
    doc = DocumentFact(
        external_id="synthetic-document",
        doc_type="paper",
        title="Synthetic '; DROP TABLE documents; --",
        body_text="Synthetic test body v1",
        body_kind="abstract",
        url="https://fixture.invalid/document",
        evidence=evidence,
        modified_at=stamp,
        cve_ids=(cve_id,),
        classification=candidate,
    )

    def dossier(identity=cve_id, modified=stamp, title="Synthetic dossier"):
        fact = CveFact(
            cve_id=identity,
            authority="CNA",
            title=title,
            description="Synthetic structured description",
            modified_at=modified,
        )
        return resolve_cve((FactAssertion(fact=fact, evidence=evidence),))

    initial = DeliveryBatch(source=source, documents=(doc,), cves=(dossier(),))

    async def deliver(batch, *, quiescent=False, approved_digest=None):
        permit = WritePermit(
            approved=True,
            approved_batch_sha256=approved_digest or batch_digest(batch),
            database_fingerprint=database_fingerprint(target),
            indexer_quiescent=quiescent,
        )
        return await asyncio.wait_for(write_batch(batch, permit=permit), timeout=25)

    async def refusal(batch, error, message, **kwargs):
        try:
            await deliver(batch, **kwargs)
        except error as exc:
            assert message in str(exc), "unexpected refusal; inspect isolated evidence"
        else:
            raise AssertionError("unsafe delivery was not refused")

    async def state():
        async with database.session_scope() as session:
            stored = (await session.execute(select(models.Document))).scalars().all()
            sources = (await session.execute(select(models.Source))).scalars().all()
            cves = (await session.execute(select(models.CveRecord))).scalars().all()
            links = (await session.execute(select(models.CveDocument))).scalars().all()
            return {
                "documents": [
                    (row.id, row.body_text, row.revision, row.index_status, row.cve_ids, row.meta)
                    for row in stored
                ],
                "sources": [(row.id, row.cursor, row.doc_count) for row in sources],
                "cves": {
                    row.cve_id: (
                        row.title,
                        row.modified_at,
                        row.doc_count,
                        row.ai_security_category,
                    )
                    for row in cves
                },
                "links": {(row.cve_id, row.document_id) for row in links},
            }

    counts = await deliver(initial)
    assert counts == {
        "inserted": 1,
        "updated": 0,
        "unchanged": 0,
        "stale": 0,
        "cve_inserted": 1,
        "cve_updated": 0,
        "cve_unchanged": 0,
        "cve_stale": 0,
    }
    first = await state()
    doc_id = first["documents"][0][0]
    assert first["documents"][0][2:4] == (1, "pending")
    assert first["documents"][0][-1]["classification_candidate"] == "model_data"
    assert first["cves"][cve_id][2:] == (1, "unknown")
    assert first["links"] == {(cve_id, doc_id)}
    assert first["sources"][0][2] == 1
    replay_counts = await deliver(initial)
    assert replay_counts["unchanged"] == 1 and replay_counts["cve_unchanged"] == 1
    assert await state() == first
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    metric = CvssFact(score=9.8, vector=vector, version="3.1", source="synthetic")
    checked = CveFact(cve_id=cve_id, authority="CNA", metrics=(metric,))
    assert (
        resolve_cve((FactAssertion(fact=checked, evidence=evidence),)).c_projection["cvss_score"]
        == 9.8
    )
    forged = checked.model_copy(update={"metrics": (metric.model_copy(update={"score": 9.7}),)})
    try:
        resolve_cve((FactAssertion(fact=forged, evidence=evidence),))
    except ValueError:
        pass
    else:
        raise AssertionError("inconsistent CVSS3 reached C projection")
    assert await state() == first
    results.append("CVSS3 vector/base score guard including unchecked copies; C rows unchanged")
    metric2 = CvssFact(
        score=10.0,
        vector="AV:N/AC:L/Au:N/C:C/I:C/A:C",
        version="2.0",
        source="synthetic",
    )
    checked2 = checked.model_copy(update={"metrics": (metric2,)})
    assert (
        resolve_cve((FactAssertion(fact=checked2, evidence=evidence),)).c_projection["cvss_score"]
        == 10.0
    )
    for change in ({"score": 9.9}, {"vector": "AV:N"}):
        forged2 = checked2.model_copy(update={"metrics": (metric2.model_copy(update=change),)})
        try:
            resolve_cve((FactAssertion(fact=forged2, evidence=evidence),))
        except ValueError:
            pass
        else:
            raise AssertionError("inconsistent CVSS2 reached C projection")
        assert await state() == first
    results.append("CVSS2 complete vector/base guard including unchecked copies; C rows unchanged")
    metric4 = CvssFact(
        score=5.1,
        vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        version="4.0",
        source="synthetic",
    )
    checked4 = checked.model_copy(update={"metrics": (metric4,)})
    projection4 = resolve_cve((FactAssertion(fact=checked4, evidence=evidence),)).c_projection
    assert projection4["cvss_score"] == 5.1 and projection4["cvss_vector"] == metric4.vector
    cvss_columns = select(
        models.CveRecord.cvss_score,
        models.CveRecord.cvss_vector,
        models.CveRecord.cvss_version,
    ).where(models.CveRecord.cve_id == cve_id)
    async with database.session_scope() as session:
        cvss_before = (await session.execute(cvss_columns)).one()
    for change in ({"score": 6.0}, {"vector": metric4.vector + "/E:Z"}):
        forged4 = checked4.model_copy(update={"metrics": (metric4.model_copy(update=change),)})
        try:
            resolve_cve((FactAssertion(fact=forged4, evidence=evidence),))
        except ValueError:
            pass
        else:
            raise AssertionError("inconsistent CVSS4 reached C projection")
        assert await state() == first
        async with database.session_scope() as session:
            assert (await session.execute(cvss_columns)).one() == cvss_before
    results.append("CVSS4 official Base score/unchecked copy rejection; C rows unchanged")
    epss = EpssFact(
        cve_id=cve_id, score=0, percentile=0.8, score_date=stamp.date(), model_version="synthetic"
    )
    private = resolve_cve(
        (FactAssertion(fact=checked, evidence=evidence),), epss=epss, epss_evidence=evidence
    )
    assert private.epss.score == 0 and private.c_projection["epss_score"] == 0
    try:
        resolve_cve(
            (FactAssertion(fact=checked, evidence=evidence),),
            epss=epss.model_copy(update={"score": True}),
            epss_evidence=evidence,
        )
    except TypeError:
        pass
    else:
        raise AssertionError("unchecked invalid EPSS reached resolution")
    assert await state() == first
    results.append("EPSS zero retained as a real C score; invalid unchecked copy refused")
    declared = {
        "version": "1",
        "status": "affected",
        "versionType": "custom",
        "lessThanOrEqual": "2",
    }
    ranged = checked.model_copy(update={"version_facts": (declared,)})
    assert (
        resolve_cve((FactAssertion(fact=ranged, evidence=evidence),)).selected_cna.version_facts[0]
        == declared
    )
    bad_range = ranged.model_copy(update={"version_facts": ({**declared, "lessThan": "3"},)})
    try:
        resolve_cve((FactAssertion(fact=bad_range, evidence=evidence),))
    except ValueError:
        pass
    else:
        raise AssertionError("contradictory CNA version range reached C projection")
    assert await state() == first
    results.append(
        "CNA version declarations retained; invalid copied ranges refused; C rows unchanged"
    )
    weak = checked.model_copy(update={"cwe_ids": ("CWE-79", "CWE-89")})
    assert resolve_cve((FactAssertion(fact=weak, evidence=evidence),)).c_projection["cwe_ids"] == [
        "CWE-79",
        "CWE-89",
    ]
    bad_weak = weak.model_copy(update={"cwe_ids": ("NVD-CWE-noinfo",)})
    try:
        resolve_cve(
            (FactAssertion(fact=checked, evidence=evidence).model_copy(update={"fact": bad_weak}),)
        )
    except ValueError:
        pass
    else:
        raise AssertionError("nonidentity CWE placeholder reached C projection")
    assert await state() == first
    results.append("CWE multiple identities kept; invalid copied IDs refused; C rows unchanged")
    cpe = checked.model_copy(
        update={"cpe_matches": ("cpe:2.3:a:synthetic:product:*:*:*:*:*:*:*:*",)}
    )
    assert resolve_cve((FactAssertion(fact=cpe, evidence=evidence),)).c_projection[
        "cpe_matches"
    ] == list(cpe.cpe_matches)
    bad_cpe = cpe.model_copy(update={"cpe_matches": ("cpe:2.3:x:bad",)})
    try:
        resolve_cve(
            (FactAssertion(fact=cpe, evidence=evidence).model_copy(update={"fact": bad_cpe}),)
        )
    except ValueError:
        pass
    else:
        raise AssertionError("invalid copied CPE reached C projection")
    assert await state() == first
    results.append("CPE syntax retained; invalid copied IDs refused; C rows unchanged")
    results.append("actual C fresh four-table insert/replay/relations/candidate separation")

    # C-owned index fields survive A updates; no indexer is running in this DB.
    async with database.session_scope() as session:
        current = await session.get(models.Document, doc_id)
        current.index_status, current.chunk_count = "indexed", 5
        current.index_error = "synthetic retained C-owned marker"
    before = await state()
    new_doc = doc.model_copy(
        update={
            "body_text": "Synthetic test body v2",
            "modified_at": datetime(2026, 1, 3, tzinfo=UTC),
            "cve_ids": (other_id,),
            "classification": Classification(
                category="model_data", method="human", reason="Synthetic only", needs_review=False
            ),
        }
    )
    newer = DeliveryBatch(source=source, documents=(new_doc,), cves=(dossier(other_id),))
    await refusal(newer, PermissionError, "quiescence")
    assert await state() == before
    assert (await deliver(newer, quiescent=True))["updated"] == 1
    updated = await state()
    assert updated["documents"][0][0] == doc_id
    assert updated["documents"][0][2:4] == (2, "pending")
    assert updated["links"] == {(other_id, doc_id)}
    assert updated["cves"][cve_id][2] == 0
    assert updated["cves"][other_id][2:] == (1, "model_data")
    async with database.session_scope() as session:
        current = await session.get(models.Document, doc_id)
        assert (
            current.chunk_count == 5 and current.index_error == "synthetic retained C-owned marker"
        )
    assert (await deliver(initial))["stale"] == 1
    assert await state() == updated
    results.append("quiescence refusal/rollback/update/stale links/C-owned fields")

    same_body = DeliveryBatch(
        source=source,
        documents=(new_doc.model_copy(update={"modified_at": datetime(2026, 1, 5, tzinfo=UTC)}),),
    )
    assert (await deliver(same_body))["unchanged"] == 1
    watermarked = await state()
    assert watermarked["documents"] == updated["documents"]
    intermediate = DeliveryBatch(
        source=source,
        documents=(doc.model_copy(update={"modified_at": datetime(2026, 1, 4, tzinfo=UTC)}),),
    )
    assert (await deliver(intermediate))["stale"] == 1
    assert await state() == watermarked
    results.append("same-body no-op/newer watermark prevents intermediate-version overwrite")

    collision_source = source.model_copy(
        update={"id": "synthetic_other", "name": "Synthetic other"}
    )
    collision = DeliveryBatch(
        source=collision_source,
        documents=(
            new_doc.model_copy(
                update={"evidence": evidence.model_copy(update={"source_id": collision_source.id})}
            ),
        ),
    )
    await refusal(collision, ValueError, "content hash conflict")
    assert await state() == watermarked  # newly inserted source also rolled back
    await refusal(initial, PermissionError, "approval does not cover", approved_digest="0" * 64)
    assert await state() == watermarked
    results.append("global hash collision/batch tamper entire-transaction rollback")

    # Real overlapping PG transactions: the first holds the exact production
    # writer gate while the second takes the actual C shared session path.
    with admin.begin() as first_transaction:
        owner_pid = first_transaction.scalar(text("SELECT pg_backend_pid()"))
        first_transaction.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        async with database.session_scope() as second_transaction:
            writer_pid = (
                await second_transaction.execute(text("SELECT pg_backend_pid()"))
            ).scalar_one()
        assert owner_pid != writer_pid
        await refusal(initial, RuntimeError, "busy")
        assert await state() == watermarked
    results.append("two real PG transactions/busy immediate refusal/no cursor or partial writes")

    # Holding an actual source row lock verifies the independent 2s lock timeout
    # rolls back without waiting indefinitely, even if the gate is available.
    with admin.begin() as first_transaction:
        first_transaction.execute(
            text("SELECT id FROM sources WHERE id=:id FOR UPDATE"), {"id": source.id}
        )
        await refusal(initial, DBAPIError, "lock timeout")
    assert await state() == watermarked
    results.append("source-row contention/2s timeout/atomic rollback")

    with admin.begin() as connection:
        connection.execute(text(f'GRANT UPDATE ON chunks TO "{role}"'))
    await refusal(initial, PermissionError, "outside the four-table scope")
    with admin.begin() as connection:
        connection.execute(text(f'REVOKE UPDATE ON chunks FROM "{role}"'))
    assert await state() == watermarked
    results.append("excess C-owned-table privilege refused before mutation")
    with admin.begin() as connection:
        connection.execute(text(f'GRANT UPDATE (text) ON chunks TO "{role}"'))
    await refusal(initial, PermissionError, "outside the four-table scope")
    with admin.begin() as connection:
        connection.execute(text(f'REVOKE UPDATE (text) ON chunks FROM "{role}"'))
    assert await state() == watermarked
    results.append("column-only out-of-scope writes refused too")

    from pipeline.scheduler import CaptureScheduler

    controller = CaptureScheduler(Path.cwd(), (), live=True)
    try:
        controller.start()
    except ValueError as exc:
        assert "no enabled validated source" in str(exc)
    else:
        raise AssertionError("empty capture runtime was started")
    results.append("installed APScheduler3/no enabled source refuses start without networking")

    from pipeline.enrich.batch import EnrichmentPlan, StructuredReference
    from pipeline.storage import EvidenceStore

    store = EvidenceStore(Path.cwd())
    raw = json.dumps(
        {
            "dataVersion": "5.1",
            "cveMetadata": {
                "cveId": cve_id,
                "state": "PUBLISHED",
                "dateUpdated": "2026-01-01T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "title": "Synthetic offline identity",
                    "descriptions": [{"lang": "en", "value": "Synthetic offline description"}],
                }
            },
        }
    ).encode()
    relative, digest = store.put_raw(raw)
    retained_evidence = evidence.model_copy(update={"raw_sha256": digest})
    plan = EnrichmentPlan(
        source=source,
        documents=(doc.model_copy(update={"evidence": retained_evidence}),),
        structured=(
            StructuredReference(raw_relative=relative, evidence=retained_evidence, format="cna"),
        ),
    )
    plan_relative = f"enrichment-tests/{uuid.uuid4().hex}.json"
    path = store.write_json(plan_relative, plan.model_dump(mode="json"))
    plan_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    message = await controller._child(
        [
            "--enrich-plan",
            plan_relative,
            "--enrich-plan-sha256",
            plan_hash,
        ],
        timeout=15,
    )
    result = json.loads(
        store.read_review(
            message["output"],
            hashlib.sha256((store.review_root / message["output"]).read_bytes()).hexdigest(),
        )
    )
    assert result["human_approval"] is None and not result["provenance_verified"]
    assert not result["database_written"] and not result["index_triggered"]
    assert result["c_cves"][0]["title"] == "Synthetic offline identity"
    assert await state() == watermarked
    results.append("Python3.11 installed offline compiler CLI/raw hash/evidence/no DB mutation")

    # Synthetic retained receipts, no feed/policy network or actual source
    # readiness claim. Exercise the installed CLI and existing C enum/fields.
    for source_id in ("hf_community", "hf_blog", "cac_genai_2023", "checkpoint_ai_research"):
        is_policy = source_id == "cac_genai_2023"
        content = policy_html() if is_policy else rss(source_id)
        relative, digest = store.put_raw(content)
        receipt = Receipt(
            source_id=source_id,
            request_url=SOURCES[source_id].endpoint.url,
            started_at=stamp,
            completed_at=stamp,
            received_at=stamp,
            state="CAPTURED_UNAUDITED",
            http_status=200,
            raw_relative=relative,
            raw_sha256=digest,
            size=len(content),
            content_type="text/html" if is_policy else "application/rss+xml",
            charset="utf-8",
        )
        receipt_relative = f"source-tests/{uuid.uuid4().hex}.receipt.json"
        path = store.write_json(receipt_relative, receipt.model_dump(mode="json"))
        before_cli = await state()
        message = await controller._child(
            [
                "--receipt",
                receipt_relative,
                "--receipt-sha256",
                hashlib.sha256(path.read_bytes()).hexdigest(),
            ],
            timeout=15,
        )
        output_path = store.review_root / message["output"]
        result = json.loads(
            store.read_review(
                message["output"], hashlib.sha256(output_path.read_bytes()).hexdigest()
            )
        )
        assert not result["database_written"] and not result["index_triggered"]
        assert result["human_approval"] is None and result["committed_cursor"] is None
        assert result["evidence"]["parser_version"] == (
            "pipeline-cac-html-v1" if is_policy else "pipeline-feed-v3"
        )
        assert await state() == before_cli
        # Offline CLI has not mutated C. An explicit synthetic test permit then
        # proves compatibility with the actual pinned ORM, NOT real approval.
        docs = tuple(DocumentFact.model_validate(row) for row in result["documents"])
        kind = docs[0].doc_type
        feed_batch = DeliveryBatch(
            source=SourceFact(
                id=source_id,
                name="Synthetic isolated source " + source_id,
                kind="html" if is_policy else "rss",
                category=kind,
                base_url=SOURCES[source_id].endpoint.url,
            ),
            documents=docs,
        )
        before_feed = await state()
        assert (await deliver(feed_batch))["inserted"] == 1
        async with database.session_scope() as session:
            row = (
                await session.execute(
                    select(models.Document).where(models.Document.source_id == source_id)
                )
            ).scalar_one()
            assert (row.doc_type, row.index_status, row.ai_security_category) == (
                kind,
                "pending",
                "unknown",
            )
            if is_policy:
                assert row.title == "合成测试政策标题" and row.author is None
                assert row.doc_type == "regulation" and row.lang == "zh"
                assert row.meta["body_kind"] == "full_text" and row.meta["needs_review"]
                assert row.published_at is None and row.meta["source_modified_at"] is None
                assert row.meta["publication_declared"] == "2026年01月01日 15:00"
                assert row.meta["publication_timezone"] is None
                assert row.meta["current_legal_status"] == "not verified"
                assert "synthetic_unsafe" not in row.body_text
                assert "    synthetic_code()" in row.body_text
            else:
                assert row.author == "Synthetic Author" and row.meta["body_kind"] == "excerpt"
                assert row.lang == "und" and row.meta["language_basis"] == "unknown"
            assert row.meta["evidence"]["raw_sha256"] == digest
        retained = await state()
        assert len(retained["documents"]) == len(before_feed["documents"]) + 1
        # Existing CVEs acquire a document relation/doc_count, but no new dossier.
        assert retained["cves"].keys() == before_feed["cves"].keys()
        assert (await deliver(feed_batch))["unchanged"] == 1
        assert await state() == retained
        if is_policy:
            # Without a source-modified version, an edit must not invent one.
            changed = feed_batch.model_copy(
                update={
                    "documents": (
                        docs[0].model_copy(update={"body_text": "Synthetic changed policy body"}),
                    )
                }
            )
            await refusal(changed, ValueError, "missing/conflicting source version", quiescent=True)
            assert await state() == retained
    results.append(
        "registered community/blog synthetic receipts/installed CLI/actual C projection/replay"
    )
    results.append(
        "registered policy synthetic receipt/installed CLI/actual C fields/replay/unversioned edit refusal"
    )
    results.append(await check_document_job(admin, target))
    results.append(await check_structured_job(admin, target))
    results.append(await check_source_increment(models, database, admin, target))
    results.append(await check_channel_protection(models, database, admin, target))
    results.append(await check_fixed_correction(models, admin, target))
    return results


async def check_fixed_correction(models, admin, target: str) -> str:
    """Exact-state reparsing, timestamps, replay, failure and two PG transactions."""
    source = SourceFact(
        id="synthetic_fixed",
        name="Synthetic literal fixed declarations",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/fixed",
    )
    identities = ("CVE-2026-29001", "CVE-2026-29002")
    description = "This issue applies only to the V0 engine and is fixed in 0.8.0."
    originals = []
    for identity in identities:
        fact = CveFact(
            cve_id=identity,
            authority="CNA",
            title="Synthetic stable",
            description=description
            if identity == identities[0]
            else "V0 disabled since 0.8.0; maintainers decided not to fix.",
            products=("synthetic",),
            cwe_ids=("CWE-770",),
            modified_at=datetime(2026, 1, 1, tzinfo=UTC),
        )
        evidence = Evidence(
            source_id="synthetic_cna",
            raw_sha256=hashlib.sha256(identity.encode()).hexdigest(),
            captured_at=datetime(2026, 1, 2, tzinfo=UTC),
            parser_version="cve5-v1",
            locator="https://fixture.invalid/fixed",
        )
        originals.append(FactAssertion(fact=fact, evidence=evidence))
    nvd_assertions = {
        row.fact.cve_id: FactAssertion(
            fact=CveFact(
                cve_id=row.fact.cve_id,
                authority="NVD",
                cwe_ids=("CWE-770",),
                modified_at=datetime(2026, 1, 2, tzinfo=UTC),
            ),
            evidence=row.evidence.model_copy(
                update={"source_id": "synthetic_nvd", "parser_version": "pipeline-nvd-v1"}
            ),
        )
        for row in originals
    }
    initial = DeliveryBatch(
        source=source,
        cves=tuple(resolve_cve((row, nvd_assertions[row.fact.cve_id])) for row in originals),
    )

    async def deliver(batch, states=None):
        return await asyncio.wait_for(
            write_batch(
                batch,
                permit=WritePermit(
                    approved=True,
                    approved_batch_sha256=batch_digest(batch),
                    database_fingerprint=database_fingerprint(target),
                    cve_reparse_states=states or {},
                ),
            ),
            timeout=25,
        )

    def snapshot():
        with admin.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT cve_id,title,description,modified_at,fixed_versions,enrichment_steps,enriched_at FROM cves WHERE cve_id IN (:a,:b) ORDER BY cve_id"
                ),
                {"a": identities[0], "b": identities[1]},
            ).all()
            cursor = connection.execute(
                text("SELECT cursor FROM sources WHERE id=:id"), {"id": source.id}
            ).scalar_one()
            return [tuple(row) for row in rows], cursor

    assert (await deliver(initial))["cve_inserted"] == 2
    first = snapshot()
    assert all(row[-1] is not None for row in first[0])
    assert (await deliver(initial))["cve_unchanged"] == 2
    assert snapshot() == first
    # Synthetic legacy rows only: reproduce the pre-fix NULL timestamp.
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE cves SET enriched_at=NULL WHERE cve_id IN (:a,:b)"),
            {"a": identities[0], "b": identities[1]},
        )
    legacy = snapshot()
    states = {
        identity: state_digest(
            CveVersionState.model_validate(legacy[1]["a_cve_delivery_versions"][identity])
        )
        for identity in identities
    }
    revised = []
    for row in originals:
        claims = extract_fixed_claims(row.fact.description, product="synthetic")
        fact = row.fact.model_copy(
            update={
                "fixed_versions": tuple(f"{claim.product}: {claim.version}" for claim in claims),
                "fixed_version_claims": claims,
            }
        )
        revised.append(
            row.model_copy(
                update={
                    "fact": fact,
                    "evidence": row.evidence.model_copy(
                        update={"parser_version": CNA_PROJECTION_PARSER}
                    ),
                }
            )
        )
    correction = DeliveryBatch(
        source=source,
        cves=tuple(resolve_cve((nvd_assertions[row.fact.cve_id], row)) for row in revised),
    )
    try:
        await deliver(correction)
    except ValueError as exc:
        assert "same source version" in str(exc)
    else:
        raise AssertionError("ordinary same-version rewrite allowed")
    assert snapshot() == legacy
    # A bad second target must roll back first target's fix, timestamp and history.
    wrong = dict(states)
    wrong[identities[1]] = "f" * 64
    try:
        await deliver(correction, wrong)
    except ValueError as exc:
        assert "prior state differs" in str(exc)
    else:
        raise AssertionError("unbound correction allowed")
    assert snapshot() == legacy
    with admin.connect() as holder:
        transaction = holder.begin()
        holder.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await deliver(correction, states)
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("correction bypassed the transaction gate")
        assert snapshot() == legacy
        transaction.rollback()
    started = datetime.now(UTC)
    assert (await deliver(correction, states))["cve_updated"] == 2
    completed = datetime.now(UTC)
    fixed = snapshot()
    for before, after in zip(legacy[0], fixed[0], strict=True):
        assert before[:4] == after[:4]
        assert after[4] == (["synthetic: 0.8.0"] if after[0] == identities[0] else [])
        assert after[5].get("fixed_versions", False) is (after[0] == identities[0])
        assert started <= after[6] <= completed
    for identity in identities:
        history = fixed[1]["a_cve_derivation_corrections"][identity]
        assert len(history) == 1 and history[0]["previous_sha256"] == states[identity]
        assert history[0]["previous"] == legacy[1]["a_cve_delivery_versions"][identity]
    assert (await deliver(correction))["cve_unchanged"] == 2
    assert snapshot() == fixed
    try:
        await deliver(correction, states)
    except ValueError as exc:
        assert "prior state differs" in str(exc)
    else:
        raise AssertionError("consumed old-state authorization reused")
    assert snapshot() == fixed
    # A dossier without any completed enrichment remains undated.
    empty = resolve_cve(
        (
            FactAssertion(
                fact=CveFact(
                    cve_id="CVE-2026-29003",
                    authority="CNA",
                    title="Synthetic identity only",
                    modified_at=datetime(2026, 1, 1, tzinfo=UTC),
                ),
                evidence=originals[0].evidence,
            ),
        )
    )
    await deliver(DeliveryBatch(source=source, cves=(empty,)))
    with admin.connect() as connection:
        assert (
            connection.execute(
                text("SELECT enriched_at FROM cves WHERE cve_id='CVE-2026-29003'")
            ).scalar_one()
            is None
        )
    # C-owned steps do not authorize A to claim a fresh enrichment application.
    c_owned_time = datetime(2025, 1, 1, tzinfo=UTC)
    with admin.begin() as connection:
        connection.execute(
            text(
                "UPDATE cves SET enriched_at=:stamp,enrichment_steps=CAST(:steps AS jsonb) WHERE cve_id='CVE-2026-29003'"
            ),
            {"stamp": c_owned_time, "steps": json.dumps({"c_owned_step": True})},
        )
    identity_update = empty.assertions[0].model_copy(
        update={
            "fact": empty.assertions[0].fact.model_copy(
                update={
                    "title": "New identity only",
                    "modified_at": datetime(2026, 1, 2, tzinfo=UTC),
                }
            ),
            "evidence": empty.assertions[0].evidence.model_copy(update={"raw_sha256": "e" * 64}),
        }
    )
    assert (await deliver(DeliveryBatch(source=source, cves=(resolve_cve((identity_update,)),))))[
        "cve_updated"
    ] == 1
    with admin.connect() as connection:
        row = connection.execute(
            text(
                "SELECT enriched_at,enrichment_steps,title FROM cves WHERE cve_id='CVE-2026-29003'"
            )
        ).one()
        assert row.enriched_at == c_owned_time and row.enrichment_steps == {"c_owned_step": True}
        assert row.title == "New identity only"
    return "literal fixed evidence/exact-state correction/timestamp/no invented fix/C-owned time/replay/second-target rollback/two PG transactions"


async def check_source_increment(models, database, admin, target: str) -> str:
    """Independent NVD versions, rollback and two actual PostgreSQL transactions."""
    source = SourceFact(
        id="synthetic_increment",
        name="Synthetic independent source versions",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/increment",
    )
    identity = "CVE-2026-19999"

    def batch(authority, day, *, cve_identity=identity, **fields):
        fact = CveFact(
            cve_id=cve_identity,
            authority=authority,
            modified_at=datetime(2026, 1, day, tzinfo=UTC),
            **fields,
        )
        evidence = Evidence(
            source_id="synthetic_" + authority.lower(),
            raw_sha256=hashlib.sha256(fact.model_dump_json().encode()).hexdigest(),
            captured_at=datetime(2026, 2, 1, tzinfo=UTC),
            parser_version="synthetic-v1",
            locator="https://fixture.invalid/increment",
        )
        return DeliveryBatch(
            source=source,
            cves=(resolve_cve((FactAssertion(fact=fact, evidence=evidence),)),),
        )

    async def deliver(value):
        return await write_batch(
            value,
            permit=WritePermit(
                approved=True,
                approved_batch_sha256=batch_digest(value),
                database_fingerprint=database_fingerprint(target),
            ),
        )

    def snapshot():
        with admin.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT title,description,modified_at,cwe_ids,cpe_matches,doc_count,ai_security_category FROM cves WHERE cve_id=:id"
                ),
                {"id": identity},
            ).one()
            cursor = connection.execute(
                text("SELECT cursor FROM sources WHERE id=:source"), {"source": source.id}
            ).scalar_one()
            return tuple(row), cursor

    inserted = await deliver(batch("CNA", 1, title="Stable CNA", description="Stable identity"))
    assert inserted["cve_inserted"] == 1 and inserted["inserted"] == 0
    assert (await deliver(batch("NVD", 2, cwe_ids=("CWE-79",))))["cve_updated"] == 1
    nvd3 = batch(
        "NVD",
        3,
        cwe_ids=("CWE-89",),
        cpe_matches=("cpe:2.3:a:synthetic:product:*:*:*:*:*:*:*:*",),
    )
    assert (await deliver(nvd3))["cve_updated"] == 1
    await deliver(batch("CNA", 1, cve_identity="CVE-2026-20000", title="Second stable"))
    latest = snapshot()
    assert latest[0][:3] == ("Stable CNA", "Stable identity", datetime(2026, 1, 1, tzinfo=UTC))
    assert latest[0][3:5] == (["CWE-89"], ["cpe:2.3:a:synthetic:product:*:*:*:*:*:*:*:*"])
    assert latest[0][5:] == (0, "unknown")
    assert (await deliver(nvd3))["cve_unchanged"] == 1
    assert snapshot() == latest
    assert (await deliver(batch("NVD", 2, cwe_ids=("CWE-79",))))["cve_stale"] == 1
    assert snapshot() == latest
    same_projection = batch(
        "NVD",
        4,
        cwe_ids=("CWE-89",),
        cpe_matches=("cpe:2.3:a:synthetic:product:*:*:*:*:*:*:*:*",),
    )
    assert (await deliver(same_projection))["cve_unchanged"] == 1
    assert snapshot()[0] == latest[0] and snapshot()[1] != latest[1]
    latest = snapshot()
    conflict = batch("NVD", 4, cwe_ids=("CWE-20",))
    try:
        await deliver(conflict)
    except ValueError as exc:
        assert "same source version" in str(exc)
    else:
        raise AssertionError("same-version source conflict was accepted")
    assert snapshot() == latest
    # First C row changes, then a second conflicting CVE refuses: whole tx rolls back.
    newer = batch("NVD", 5, cwe_ids=("CWE-22",))
    second_conflict = batch("CNA", 1, cve_identity="CVE-2026-20000", title="Second conflict")
    rollback = DeliveryBatch(source=source, cves=(newer.cves[0], second_conflict.cves[0]))
    try:
        await deliver(rollback)
    except ValueError as exc:
        assert "same source version" in str(exc)
    else:
        raise AssertionError("invalid second CVE was not refused")
    assert snapshot() == latest
    # Independent PG transaction holds the unchanged global write gate.
    with admin.connect() as holder:
        transaction = holder.begin()
        holder.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await asyncio.wait_for(deliver(newer), timeout=5)
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("concurrent increment ignored the delivery gate")
        assert snapshot() == latest
        transaction.rollback()
    await deliver(newer)
    assert snapshot()[0][3] == ["CWE-22"]

    # Explicit KEV catalog release is independent of unchanged CNA identity dates.
    def kev_batch(day, listed, label=None):
        fact = CveFact(
            cve_id=identity,
            authority="KEV",
            kev_listed=listed,
            kev_catalog_version=label or f"synthetic-catalog-{day}",
            kev_released_at=datetime(2026, 1, day, tzinfo=UTC),
        )
        evidence = Evidence(
            source_id="synthetic_kev",
            raw_sha256=hashlib.sha256(fact.model_dump_json().encode()).hexdigest(),
            captured_at=datetime(2026, 2, 1, tzinfo=UTC),
            parser_version="synthetic-catalog-v1",
            locator="https://fixture.invalid/kev",
        )
        return DeliveryBatch(
            source=source, cves=(resolve_cve((FactAssertion(fact=fact, evidence=evidence),)),)
        )

    assert (await deliver(kev_batch(2, True)))["cve_updated"] == 1
    assert (await deliver(kev_batch(3, False)))["cve_updated"] == 1
    kev_state = snapshot()
    assert (await deliver(kev_batch(2, True)))["cve_stale"] == 1
    assert (await deliver(kev_batch(3, False)))["cve_unchanged"] == 1
    assert snapshot() == kev_state
    with admin.connect() as connection:
        row = connection.execute(
            text("SELECT kev_listed,modified_at FROM cves WHERE cve_id=:id"), {"id": identity}
        ).one()
        assert row.kev_listed is False and row.modified_at == datetime(2026, 1, 1, tzinfo=UTC)
    try:
        await deliver(kev_batch(3, True))
    except ValueError as exc:
        assert "same source version" in str(exc)
    else:
        raise AssertionError("conflicting KEV release accepted")
    assert snapshot() == kev_state
    rollback_kev = DeliveryBatch(
        source=source, cves=(kev_batch(4, True).cves[0], second_conflict.cves[0])
    )
    try:
        await deliver(rollback_kev)
    except ValueError as exc:
        assert "same source version" in str(exc)
    else:
        raise AssertionError("KEV update survived a conflicting second target")
    assert snapshot() == kev_state
    with admin.connect() as holder:
        transaction = holder.begin()
        holder.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await asyncio.wait_for(deliver(kev_batch(4, True)), timeout=5)
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("KEV release bypassed delivery gate")
        assert snapshot() == kev_state
        transaction.rollback()
    assert (await deliver(kev_batch(4, True)))["cve_updated"] == 1
    # C-owned classification survives and out-of-band A-field edits are refused.
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE cves SET ai_security_category='model_data' WHERE cve_id=:id"),
            {"id": identity},
        )
    await deliver(newer)
    assert snapshot()[0][-1] == "model_data"
    with admin.begin() as connection:
        connection.execute(
            text("UPDATE cves SET title='External edit' WHERE cve_id=:id"), {"id": identity}
        )
    changed = snapshot()
    try:
        await deliver(newer)
    except ValueError as exc:
        assert "differs from accepted" in str(exc)
    else:
        raise AssertionError("external C facts were overwritten")
    assert snapshot() == changed
    legacy = batch("CNA", 5, cve_identity="CVE-2026-20001", title="Legacy newer")
    async with database.session_scope() as session:
        session.add(models.CveRecord(**legacy.cves[0].c_projection))
    older_legacy = batch("CNA", 4, cve_identity="CVE-2026-20001", title="Legacy older")
    assert (await deliver(older_legacy))["cve_stale"] == 1
    async with database.session_scope() as session:
        retained = await session.get(models.CveRecord, "CVE-2026-20001")
        assert retained.title == "Legacy newer"
    return "independent NVD increments/CNA identity retained/replay/stale/conflict/PG two-transaction gate/external-edit refusal"


async def check_channel_protection(models, database, admin, target: str) -> str:
    """Foreign claims/unknown history refuse; all four tables and PG gate checked."""
    source = SourceFact(
        id="synthetic_channel_owner",
        name="Synthetic stable delivery channel",
        kind="api",
        category="cve",
        base_url="https://fixture.invalid/channel",
    )
    foreign = source.model_copy(
        update={"id": "synthetic_channel_foreign", "name": "Synthetic foreign delivery channel"}
    )
    identity, legacy_id = "CVE-2026-31001", "CVE-2026-31002"

    def assertion(authority, day, *, cve_id=identity, **fields):
        version = (
            {
                "kev_catalog_version": f"synthetic-{day}",
                "kev_released_at": datetime(2026, 1, day, tzinfo=UTC),
            }
            if authority == "KEV"
            else {"modified_at": datetime(2026, 1, day, tzinfo=UTC) if day else None}
        )
        fact = CveFact(cve_id=cve_id, authority=authority, **version, **fields)
        return FactAssertion(
            fact=fact,
            evidence=Evidence(
                source_id="synthetic_origin_" + authority.lower(),
                raw_sha256=hashlib.sha256(fact.model_dump_json().encode()).hexdigest(),
                captured_at=datetime(2026, 2, 1, tzinfo=UTC),
                parser_version="synthetic-channel-v1",
                locator="https://fixture.invalid/channel",
            ),
        )

    def batch(*rows, channel=source):
        return DeliveryBatch(source=channel, cves=(resolve_cve(tuple(rows)),))

    async def deliver(value):
        return await write_batch(
            value,
            permit=WritePermit(
                approved=True,
                approved_batch_sha256=batch_digest(value),
                database_fingerprint=database_fingerprint(target),
            ),
        )

    def snapshot():
        # Fixed table names/order only; captures complete rows, not just action counts.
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

    original = batch(
        assertion("CNA", 1, title="Stable native identity"),
        assertion("NVD", 3, cwe_ids=("CWE-79",)),
        assertion("KEV", 3, kev_listed=True),
    )
    assert (await deliver(original))["cve_inserted"] == 1
    retained = snapshot()
    for incoming in (
        batch(assertion("CNA", 4, title="Foreign newer identity"), channel=foreign),
        batch(assertion("NVD", 2, cwe_ids=("CWE-89",)), channel=foreign),
        batch(assertion("KEV", 4, kev_listed=False), channel=foreign),
        original.model_copy(update={"source": foreign}),
    ):
        try:
            await deliver(incoming)
        except ValueError as exc:
            assert "another delivery channel claim" in str(exc)
        else:
            raise AssertionError("foreign delivery bypassed the accepted source ledger")
        assert snapshot() == retained

    # Even a document bundled with a refused CVE must not leak into any table.
    document = DocumentFact(
        external_id="channel-refused-document",
        doc_type="advisory",
        title="Synthetic refused",
        body_text="Synthetic channel refusal full-table rollback evidence",
        body_kind="full_text",
        url=foreign.base_url,
        evidence=original.cves[0]
        .assertions[0]
        .evidence.model_copy(update={"source_id": foreign.id}),
    )
    mixed = original.model_copy(update={"source": foreign, "documents": (document,)})
    try:
        await deliver(mixed)
    except ValueError as exc:
        assert "another delivery channel claim" in str(exc)
    else:
        raise AssertionError("foreign mixed batch accepted")
    assert snapshot() == retained

    newer = batch(assertion("NVD", 4, cwe_ids=("CWE-89",)))
    # New invocation/session with the same stable identity retains all source heads.
    assert (await deliver(DeliveryBatch.model_validate_json(newer.model_dump_json())))[
        "cve_updated"
    ] == 1
    retained = snapshot()
    assert (await deliver(newer))["cve_unchanged"] == 1
    assert snapshot() == retained
    with admin.connect() as connection:
        row = connection.execute(
            text("SELECT title,kev_listed,cwe_ids FROM cves WHERE cve_id=:id"), {"id": identity}
        ).one()
        assert tuple(row) == ("Stable native identity", True, ["CWE-89"])

    legacy = batch(assertion("CNA", 2, cve_id=legacy_id, title="Untracked native identity"))
    async with database.session_scope() as session:
        session.add(models.CveRecord(**legacy.cves[0].c_projection))
    retained = snapshot()
    for incoming in (
        legacy,
        batch(assertion("CNA", 3, cve_id=legacy_id, title="Untracked newer")),
        batch(assertion("CNA", None, cve_id=legacy_id, title="Untracked unknown version")),
    ):
        try:
            await deliver(incoming)
        except ValueError as exc:
            assert "no accepted source history" in str(exc)
        else:
            raise AssertionError("untracked C row was silently adopted")
        assert snapshot() == retained
    older = batch(assertion("CNA", 1, cve_id=legacy_id, title="Untracked older"))
    assert (await deliver(older))["cve_stale"] == 1
    assert snapshot() == retained
    newer = batch(assertion("NVD", 5, cwe_ids=("CWE-22",)))
    rollback = DeliveryBatch(source=source, cves=(newer.cves[0], legacy.cves[0]))
    try:
        await deliver(rollback)
    except ValueError as exc:
        assert "no accepted source history" in str(exc)
    else:
        raise AssertionError("first CVE update survived second untracked CVE refusal")
    assert snapshot() == retained
    with admin.connect() as holder:
        transaction = holder.begin()
        holder.execute(text("SELECT pg_advisory_xact_lock(1095780695,1)"))
        try:
            await asyncio.wait_for(deliver(newer), timeout=5)
        except RuntimeError as exc:
            assert "busy" in str(exc)
        else:
            raise AssertionError("channel writer bypassed a second PG transaction")
        assert snapshot() == retained
        transaction.rollback()
    assert (await deliver(newer))["cve_updated"] == 1

    # NULL foreign claim is unknown history, not permission to adopt. Also rejects
    # duplicate claims even when the current source already has valid history.
    async with database.session_scope() as session:
        session.add(
            models.Source(
                **foreign.model_dump(),
                enabled=False,
                parser_config={},
                cursor={"a_cve_delivery_versions": {identity: None}},
            )
        )
    retained = snapshot()
    for channel in (source, foreign):
        try:
            await deliver(newer.model_copy(update={"source": channel}))
        except ValueError as exc:
            assert "another delivery channel claim" in str(exc)
        else:
            raise AssertionError("duplicate/unknown channel claim was accepted")
        assert snapshot() == retained

    with admin.begin() as connection:
        connection.execute(text("ALTER TABLE sources ENABLE ROW LEVEL SECURITY"))
    try:
        await deliver(newer)
    except PermissionError as exc:
        assert "sources without row security" in str(exc)
    else:
        raise AssertionError("row security hid prior channel claims")
    assert snapshot() == retained
    with admin.begin() as connection:
        connection.execute(text("ALTER TABLE sources DISABLE ROW LEVEL SECURITY"))
    return "channel claims/refused takeover/untracked history/four-table snapshots/rollback/PG two transactions/RLS refusal"


async def check_structured_job(admin, target: str) -> str:
    """Actual A CNA parsing/upsert, processed evidence, durable job and C replay."""
    store = EvidenceStore(Path.cwd())
    raw = RawEvidenceStore(store.raw_root)
    cve_id = "CVE-2026-" + str(int(uuid.uuid4().hex[:12], 16))
    stamp = datetime(2026, 1, 1, tzinfo=UTC)
    payload = {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "dateUpdated": stamp.isoformat()},
        "containers": {
            "cna": {
                "title": "Synthetic persisted CNA bridge",
                "descriptions": [{"lang": "en", "value": "Synthetic evidence-bearing description"}],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }
                ],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
            }
        },
    }
    with Session(admin) as session:
        source = Source(
            code="synthetic_cna_" + uuid.uuid4().hex,
            name="Synthetic CNA bridge",
            category="vulnerability",
            adapter="cve_git",
            config={"endpoint": "https://fixture.invalid/cna"},
        )
        session.add(source)
        session.flush()
        content = json.dumps(payload).encode()
        ref = raw.put(
            source_code=source.code,
            native_id=cve_id,
            content=content,
            content_type="application/json",
        )
        record = SourceRecord(
            source_id=source.id,
            native_id=cve_id,
            canonical_url="https://fixture.invalid/cna",
            raw_object_uri=ref.uri,
            content_hash=ref.sha256,
            content_type=ref.content_type,
            parser_version="cve5-v1",
            source_modified_at=stamp,
        )
        session.add(record)
        session.flush()
        entity = upsert_cve(session, parse_cve_bytes(content, source_record_id=record.id), record)
        record.processed, record.status = True, "processed"
        session.commit()
        entity_version, raw_sha256 = entity.entity_version, record.content_hash
        relative, digest = prepare_cves(
            session,
            source=SourceFact(
                id=source.code,
                name=source.name,
                kind="api",
                category="cve",
                base_url="https://fixture.invalid/cna",
            ),
            source_record_ids=(record.id,),
            raw_store=raw,
            store=store,
            require_quality=True,
        )
        job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
        assert job.quality_gate is not None
        assert job.cve_versions[0]["processing_parser"] == "cve5-v1"
        assert job.cve_versions[0]["entity_id"] == str(entity.id)
        assert job.cve_versions[0]["raw_sha256"] == raw_sha256
        session.rollback()
        permit = WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(job.batch),
            database_fingerprint=database_fingerprint(target),
        )
        result = await deliver_job(
            store, relative=relative, job_sha256=digest, permit=permit, attempt="structured-first"
        )
        assert result["state"] == "C_TRANSACTION_COMMITTED" and result["human_quality"] is None
        assert result["counts_schema_version"] == 2
        assert result["counts"]["cve_inserted"] == 1 and result["counts"]["inserted"] == 0
        retained_receipt = json.loads(
            (
                store.review_root / f"deliveries/{digest}.structured-first.completed.json"
            ).read_bytes()
        )
        assert retained_receipt == result
        with admin.connect() as connection:
            delivered = connection.execute(
                text(
                    "SELECT title, description, cvss_score, severity, "
                    "cwe_ids, enrichment_steps FROM cves WHERE cve_id=:identity"
                ),
                {"identity": cve_id},
            ).one()
            assert delivered.title == "Synthetic persisted CNA bridge"
            assert delivered.description == "Synthetic evidence-bearing description"
            assert float(delivered.cvss_score) == 9.8 and delivered.severity == "critical"
            assert delivered.cwe_ids == ["CWE-79"]
            assert delivered.enrichment_steps["cvss"] and delivered.enrichment_steps["cwe"]
        replay = await deliver_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=permit,
            attempt="structured-replay",
            recover_uncertain=True,
        )
        assert replay["state"] == "C_TRANSACTION_COMMITTED"
        assert replay["counts"]["cve_unchanged"] == 1
        with admin.connect() as connection:
            assert (
                connection.scalar(
                    text("SELECT count(*) FROM cves WHERE cve_id=:identity"), {"identity": cve_id}
                )
                == 1
            )
        session.expire_all()
        assert entity.entity_version == entity_version and record.content_hash == raw_sha256
        assert record.processed and record.status == "processed"

        # Explicit EPSS: bound into the Job and retained quality report, then
        # projected into the reviewed nullable C fields. Its accepted version
        # state advances in source.cursor; documents/links and replay stay stable.
        from pipeline.persistence.epss import load_current_epss, upsert_epss_snapshot

        epss_source = Source(
            code="synthetic_epss_bridge_" + uuid.uuid4().hex,
            name="Synthetic EPSS bridge",
            category="vulnerability",
            adapter="epss_csv",
            config={"epss_cve_ids": [cve_id]},
        )
        session.add(epss_source)
        session.flush()
        epss_body = (
            "#model_version:synthetic-v1,score_date:2026-01-02\n"
            f"cve,epss,percentile\n{cve_id},0.42,0.97\n"
        ).encode()
        epss_ref = raw.put(
            source_code=epss_source.code,
            native_id="snapshot",
            content=epss_body,
            content_type="text/csv",
        )
        epss_record = SourceRecord(
            source_id=epss_source.id,
            native_id="snapshot",
            canonical_url="https://fixture.invalid/epss",
            raw_object_uri=epss_ref.uri,
            content_hash=epss_ref.sha256,
            content_type=epss_ref.content_type,
            first_seen_at=stamp,
        )
        session.add(epss_record)
        session.flush()
        assert upsert_epss_snapshot(
            session, epss_body, epss_record, include_ids=frozenset({cve_id})
        ) == {"advanced": 1, "unchanged": 0, "stale": 0, "missing": 0}
        epss_record.processed, epss_record.status = True, "processed"
        session.commit()
        epss_path, epss_sha = prepare_cves(
            session,
            source=job.batch.source,
            source_record_ids=(record.id,),
            raw_store=raw,
            store=store,
            require_quality=True,
            epss_source=epss_source.code,
        )
        epss_job = DeliveryJob.model_validate_json(store.read_review(epss_path, epss_sha))
        resolved_epss = epss_job.batch.cves[0]
        retained_epss = load_current_epss(session, cve_id=cve_id, source_code=epss_source.code)
        assert retained_epss is not None
        assert resolved_epss.epss == retained_epss.fact
        assert resolved_epss.epss_evidence == retained_epss.evidence
        assert resolved_epss.epss is not None
        assert resolved_epss.epss.score == 0.42 and resolved_epss.epss.percentile == 0.97
        assert resolved_epss.epss.score_date == date(2026, 1, 2)
        assert resolved_epss.c_projection["epss_score"] == 0.42
        assert resolved_epss.c_projection["epss_percentile"] == 0.97
        assert resolved_epss.c_projection["epss_score_date"] == date(2026, 1, 2).isoformat()
        assert resolved_epss.c_projection["epss_model_version"] == "synthetic-v1"
        checked_at = datetime.fromisoformat(resolved_epss.c_projection["epss_checked_at"])
        assert checked_at == retained_epss.evidence.captured_at
        assert epss_job.cve_versions[-1]["authority"] == "EPSS"
        assert epss_job.cve_versions[-1]["present"] == [cve_id]
        assert epss_job.cve_versions[-1]["absent"] == []
        report = audit_batch(store, epss_job.batch)
        assert report["state"] == "AUTOMATED_READY"
        assert report["epss_binding"]["supported"] == 1
        assert report["epss_binding"]["c_projection_included"] is True
        assert report["objects"][0]["epss"]["state"] == "SUPPORTED"
        assert audit_batch(store, epss_job.batch) == report

        def four_tables():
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

        before_epss = four_tables()
        epss_permit = WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(epss_job.batch),
            database_fingerprint=database_fingerprint(target),
        )
        first_epss = await deliver_job(
            store,
            relative=epss_path,
            job_sha256=epss_sha,
            permit=epss_permit,
            attempt="structured-epss",
        )
        assert first_epss["state"] == "C_TRANSACTION_COMMITTED"
        assert first_epss["counts"]["cve_updated"] == 1
        assert first_epss["counts"]["inserted"] == 0
        after_epss = four_tables()
        before_sources = {row["id"]: row for row in before_epss["sources"]}
        after_sources = {row["id"]: row for row in after_epss["sources"]}
        assert before_sources.keys() == after_sources.keys()
        for source_id, previous_source in before_sources.items():
            if source_id != epss_job.batch.source.id:
                assert after_sources[source_id] == previous_source
                continue
            expected_cursor = json.loads(json.dumps(previous_source["cursor"]))
            expected_version = expected_cursor["a_cve_delivery_versions"][cve_id]
            serialized = resolved_epss.model_dump(mode="json")
            assert expected_version["assertions"] == serialized["assertions"]
            expected_version.update(
                c_projection=serialized["c_projection"],
                epss=serialized["epss"],
                epss_evidence=serialized["epss_evidence"],
            )
            assert after_sources[source_id] == {**previous_source, "cursor": expected_cursor}
        assert after_epss["documents"] == before_epss["documents"]
        assert after_epss["cve_documents"] == before_epss["cve_documents"]
        assert after_epss["cves"] != before_epss["cves"]
        with admin.connect() as connection:
            projected_epss = connection.execute(
                text(
                    "SELECT epss_score, epss_percentile, epss_score_date, "
                    "epss_model_version, epss_checked_at FROM cves WHERE cve_id=:identity"
                ),
                {"identity": cve_id},
            ).one()
            assert float(projected_epss.epss_score) == 0.42
            assert float(projected_epss.epss_percentile) == 0.97
            assert projected_epss.epss_score_date == date(2026, 1, 2)
            assert projected_epss.epss_model_version == "synthetic-v1"
            assert projected_epss.epss_checked_at == retained_epss.evidence.captured_at
        replayed_epss = await deliver_job(
            store,
            relative=epss_path,
            job_sha256=epss_sha,
            permit=epss_permit,
            attempt="structured-epss-replay",
            recover_uncertain=True,
        )
        assert replayed_epss["state"] == "C_TRANSACTION_COMMITTED"
        assert replayed_epss["counts"]["cve_unchanged"] == 1
        assert four_tables() == after_epss
        session.expire_all()
        assert entity.entity_version == entity_version + 1  # EPSS advanced the A source state once
        assert record.content_hash == raw_sha256
        # Actual persisted KEV snapshots must retain release metadata in the Job bridge.
        from pipeline.persistence.kev_parser_adapter import KevSourceParser

        kev_source = Source(
            code="synthetic_kev_bridge_" + uuid.uuid4().hex,
            name="Synthetic KEV bridge",
            category="vulnerability",
            adapter="cisa_kev_json",
            config={"endpoint": "https://fixture.invalid/kev"},
        )
        session.add(kev_source)
        session.commit()
        for day, listed in ((2, True), (3, False)):
            body = json.dumps(
                {
                    "catalogVersion": f"synthetic-release-{day}",
                    "dateReleased": f"2026-01-{day:02d}T12:00:00Z",
                    "count": int(listed),
                    "vulnerabilities": [
                        {
                            "cveID": cve_id,
                            "vendorProject": "synthetic",
                            "product": "synthetic",
                            "vulnerabilityName": "Synthetic",
                            "dateAdded": "2026-01-02",
                            "shortDescription": "Synthetic KEV",
                            "requiredAction": "Synthetic action",
                            "dueDate": "2026-01-03",
                        }
                    ]
                    if listed
                    else [],
                }
            ).encode()
            ref = raw.put(
                source_code=kev_source.code,
                native_id="catalog",
                content=body,
                content_type="application/json",
            )
            kev_record = SourceRecord(
                source_id=kev_source.id,
                native_id="catalog",
                canonical_url="https://fixture.invalid/kev",
                raw_object_uri=ref.uri,
                content_hash=ref.sha256,
                content_type=ref.content_type,
            )
            session.add(kev_record)
            session.flush()
            KevSourceParser().parse_and_upsert(session, body, kev_record)
            kev_record.processed, kev_record.status = True, "processed"
            session.commit()
            a_version = entity.entity_version
            before_unchecked = four_tables()
            try:
                prepare_cves(
                    session,
                    source=job.batch.source,
                    source_record_ids=(record.id,),
                    raw_store=raw,
                    store=store,
                    kev_record_id=kev_record.id,
                )
            except ValueError as exc:
                assert "new KEV field snapshots require checked preparation" in str(exc)
            else:
                raise AssertionError("new KEV snapshot accepted an unchecked export")
            assert four_tables() == before_unchecked
            exported, exported_sha = prepare_cves(
                session,
                source=job.batch.source,
                source_record_ids=(record.id,),
                raw_store=raw,
                store=store,
                kev_record_id=kev_record.id,
                require_quality=True,
            )
            supplement = DeliveryJob.model_validate_json(store.read_review(exported, exported_sha))
            assert supplement.quality_gate is not None
            if listed:
                checked_path, checked_sha = prepare_cves(
                    session,
                    source=job.batch.source,
                    source_record_ids=(record.id,),
                    raw_store=raw,
                    store=store,
                    kev_record_id=kev_record.id,
                    check_kev_at=True,
                    require_quality=True,
                )
                checked_job = DeliveryJob.model_validate_json(
                    store.read_review(checked_path, checked_sha)
                )
                assert checked_job.batch.kev_check is not None
                assert checked_job.batch.kev_check.members[record.native_id] is True
                assert checked_job.batch.kev_check.raw_sha256 == kev_record.content_hash
                assert (
                    checked_job.batch.kev_check.checked_at
                    > checked_job.batch.kev_check.catalog_released_at
                )
            fact = supplement.batch.cves[0].kev
            assert fact.kev_catalog_version == f"synthetic-release-{day}"
            assert fact.kev_released_at == datetime(2026, 1, day, 12, tzinfo=UTC)
            assert fact.modified_at is None and fact.kev_listed is listed
            assert supplement.cve_versions[-1]["projection_parser"] == "pipeline-kev-catalog-v2"
            assert entity.entity_version == a_version and record.content_hash == raw_sha256
            session.rollback()
            permit = WritePermit(
                approved=True,
                approved_batch_sha256=batch_digest(supplement.batch),
                database_fingerprint=database_fingerprint(target),
            )
            delivered = await deliver_job(
                store,
                relative=exported,
                job_sha256=exported_sha,
                permit=permit,
                attempt=f"structured-kev-{day}",
            )
            assert delivered["counts"]["cve_updated"] == 1
            replayed = await deliver_job(
                store,
                relative=exported,
                job_sha256=exported_sha,
                permit=permit,
                attempt=f"structured-kev-replay-{day}",
                recover_uncertain=True,
            )
            assert replayed["counts"]["cve_unchanged"] == 1
            with admin.connect() as connection:
                saved = connection.execute(
                    text("SELECT title,modified_at,kev_listed FROM cves WHERE cve_id=:id"),
                    {"id": cve_id},
                ).one()
                assert (
                    saved.title == "Synthetic persisted CNA bridge" and saved.modified_at == stamp
                )
                assert saved.kev_listed is listed
    return (
        "actual A CNA parse/upsert/processed raw -> durable structured job -> restricted C/replay; "
        "explicit EPSS Job+quality binding, C nullable-field projection, and idempotent replay"
    )


async def check_document_job(admin, target: str) -> str:
    """Synthetic processed A -> saved job -> restricted actual C transaction."""
    store = EvidenceStore(Path.cwd())
    raw = RawEvidenceStore(store.raw_root)
    with Session(admin) as session:
        source = Source(
            code="synthetic_bridge_" + uuid.uuid4().hex,
            name="Synthetic isolated persisted document bridge",
            category="paper",
            adapter="arxiv_atom",
            config={},
        )
        session.add(source)
        session.flush()
        ref = raw.put(
            source_code=source.code,
            native_id="one",
            content=b"Synthetic PG document bridge evidence",
            content_type="text/plain",
        )
        record = SourceRecord(
            source_id=source.id,
            native_id="one",
            raw_object_uri=ref.uri,
            content_hash=ref.sha256,
            content_type=ref.content_type,
            processed=True,
            status="processed",
            parser_version="synthetic-bridge-v1",
        )
        session.add(record)
        session.flush()
        stamp = datetime(2026, 1, 1, tzinfo=UTC)
        abstract = "Synthetic unique persisted A to C bridge abstract " + "x" * 1920
        doc = upsert_document(
            session,
            ParsedDocument(
                native_id="one",
                document_type="paper",
                title="Synthetic isolated bridge",
                summary=abstract,
                body_text=abstract,
                body_kind="abstract",
                canonical_url="https://fixture.invalid/bridge",
                published_at=stamp,
                modified_at=stamp,
            ),
            record,
        )
        session.commit()
        identity, version, fingerprint = doc.id, doc.version, doc.content_hash
        relative, digest = prepare_documents(
            session,
            source=SourceFact(
                id=source.code,
                name=source.name,
                kind="api",
                category="paper",
                base_url="https://fixture.invalid",
            ),
            document_ids=(identity,),
            raw_store=raw,
            store=store,
        )
        job = DeliveryJob.model_validate_json(store.read_review(relative, digest))
        session.rollback()  # No A transaction is held across the C writer.
        permit = WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(job.batch),
            database_fingerprint=database_fingerprint(target),
        )
        result = await deliver_job(
            store, relative=relative, job_sha256=digest, permit=permit, attempt="first"
        )
        assert result["state"] == "C_TRANSACTION_COMMITTED"
        assert result["human_quality"] is None and not result["indexing_verified"]
        with admin.connect() as connection:
            delivered = connection.execute(
                text(
                    "SELECT index_status, meta, summary, body_text FROM documents "
                    "WHERE external_id='one' "
                    "AND source_id=:source"
                ),
                {"source": job.batch.source.id},
            ).one()
            assert delivered.index_status == "pending"
            assert delivered.meta["a_document_id"] == str(identity)
            assert delivered.summary is None and delivered.body_text == abstract
        replay = await deliver_job(
            store,
            relative=relative,
            job_sha256=digest,
            permit=permit,
            attempt="explicit-replay",
            recover_uncertain=True,
        )
        assert replay["counts"]["unchanged"] == 1
        session.expire_all()
        assert doc.content_hash == fingerprint and doc.version == version
        assert doc.summary == abstract and doc.body_text == abstract
        assert record.processed and record.status == "processed"
    return "processed A document/raw fingerprint -> durable job -> actual C restricted role/replay"


def main() -> int:
    original = os.environ.get("DATABASE_URL", "")
    url = make_url(original)
    if (
        os.environ.get("ENVIRONMENT") != "test"
        or url.drivername != "postgresql+psycopg"
        or url.host != "postgres"
        or url.username != "e2e"
        or re.fullmatch(r"intel_e2e_[0-9a-f]{32}", url.database or "") is None
    ):
        raise PermissionError("isolated E2E worker database required before any setup")
    shared_dir = Path("/opt/c-contract/shared")
    verify_shared(shared_dir)
    if any(key == "shared" or key.startswith("shared.") for key in sys.modules):
        raise RuntimeError("C runtime already imported before pinned source validation")
    sys.path.insert(0, str(shared_dir.parent))
    models = importlib.import_module("shared.models")
    database = importlib.import_module("shared.db")
    assert Path(models.__file__).resolve() == shared_dir / "models.py"
    identifier = uuid.uuid4().hex
    name, role, password = (
        "intel_cdelivery_" + identifier,
        "a_delivery_" + identifier,
        secrets.token_hex(24),
    )
    assert re.fullmatch(r"intel_cdelivery_[0-9a-f]{32}", name)
    assert re.fullmatch(r"a_delivery_[0-9a-f]{32}", role)
    assert re.fullmatch(r"[0-9a-f]{48}", password)
    setup = create_engine(url, isolation_level="AUTOCOMMIT", connect_args={"connect_timeout": 5})
    admin = None
    try:
        with setup.connect() as connection:
            connection.execute(text(f'CREATE DATABASE "{name}"'))
            connection.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"))
        admin = create_engine(
            url.set(database=name),
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000"},
        )
        migration_env = os.environ.copy()
        migration_env["DATABASE_URL"] = admin.url.render_as_string(hide_password=False)
        migration = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            env=migration_env,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert migration.returncode == 0, "fresh isolated A migration failed; retain evidence"
        # Actual full metadata, no hand-written schema facsimile/reset_db.
        database.Base.metadata.create_all(admin)
        inspector = inspect(admin)
        assert {"a_sources", "a_documents", "source_records", "outbox_events"} <= set(
            inspector.get_table_names()
        )
        for table in database.Base.metadata.sorted_tables:
            assert {col.name for col in table.columns} == {
                col["name"] for col in inspector.get_columns(table.name)
            }
        with admin.begin() as connection:
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
            connection.execute(text(f'GRANT CONNECT ON DATABASE "{name}" TO "{role}"'))
            connection.execute(text(f'GRANT USAGE ON SCHEMA public TO "{role}"'))
            connection.execute(
                text(
                    f'GRANT SELECT,INSERT,UPDATE,DELETE ON sources,documents,cves,cve_documents TO "{role}"'
                )
            )
        target = url.set(
            drivername="postgresql+asyncpg", database=name, username=role, password=password
        ).render_as_string(hide_password=False)
        os.environ["DATABASE_URL"], os.environ["SQL_ECHO"] = target, "false"

        async def run():
            try:
                checks = await check_delivery(models, database, admin, role=role, target=target)
                checks.append(await check_kev_check_delivery(database, admin, target=target))
                checks.append(await check_approved_adoption(models, database, admin, target=target))
                checks.append(await check_indexed_adoption(models, database, admin, target=target))
                checks.append(await check_quality_delivery(admin, target=target))
                checks.append(await check_combined_delivery(admin, target=target))
                checks.append(await check_provenance_correction(admin, target=target))
                checks.append(await check_index_recovery(admin, target=target))
                return checks
            finally:
                await database.dispose_engine()

        results = asyncio.run(run())
        print(
            json.dumps(
                {"status": "PASS", "C_commit": C_COMMIT, "database": name, "checks": results}
            )
        )
        return 0
    except (
        SQLAlchemyError,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        ImportError,
        TimeoutError,
        AssertionError,
        RuntimeError,
        subprocess.TimeoutExpired,
    ) as exc:
        # Do not leak target/password, driver exception parameters or payloads.
        print(
            json.dumps(
                {
                    "status": "PAUSED",
                    "database": name,
                    "error_type": type(exc).__name__,
                    "locations": failure_locations(exc),
                    "validation_codes": failure_validation_codes(exc),
                }
            )
        )
        return 1
    finally:
        os.environ["DATABASE_URL"] = original
        setup.dispose()
        if admin is not None:
            admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

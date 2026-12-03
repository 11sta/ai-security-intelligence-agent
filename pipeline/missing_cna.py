"""Explicit capture-only repair of hash-bound KEV waiting identities.

Capturing bytes does not mark a source record processed, complete a waiting item,
advance a checkpoint or write C. Existing retained intake owns subsequent writes.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from pipeline.collect import checked_source_fact
from pipeline.cve_delivery import load_kev_evidence
from pipeline.delivery import _build_document_job, _retain_raw, recompute_quality_report
from pipeline.enrich.cve import parse_kev_catalog
from pipeline.ingest import SourceFact
from pipeline.persistence.models import Document, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.retained_intake import RetainedInput
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.http import Capture, Endpoint
from pipeline.sources.legacy.cna_api import CnaApiCollector, checked_identities
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore


async def capture_missing_cna(
    session: Session,
    *,
    manifest_path: str,
    manifest_sha256: str,
    target_sha256: str,
    cve_ids: tuple[str, ...],
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    live: bool = False,
    transport: Callable[[Endpoint], Capture] | None = None,
) -> tuple[str, str]:
    """One request per explicitly selected waiting CVE, maximum ten; no retry."""
    if not live:
        raise PermissionError("explicit capture consent required")
    checked_identities(cve_ids)
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean read-only preparation session required")
    url = session.get_bind().engine.url
    actual = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    manifest = json.loads(store.read_review(manifest_path, manifest_sha256))
    if actual != target_sha256 or manifest.get("target_sha256") != target_sha256:
        raise ValueError("waiting manifest must match the current session target")
    channel = checked_source_fact(session, "cve_project")
    if manifest.get("schema_version") != "a-kev-cycle-delivery-v1" or manifest.get(
        "channel"
    ) != channel.model_dump(mode="json"):
        raise ValueError("registered primary channel differs from waiting manifest")
    kev = load_kev_evidence(session, UUID(manifest["kev_record_id"]), raw_store, require_quality=True)
    if kev.record.content_hash != manifest["kev_raw_sha256"]:
        raise ValueError("waiting catalog raw differs")
    members = parse_kev_catalog(kev.raw).members
    for identity in cve_ids:
        rows = [row for row in manifest["records"] if row["cve_id"] == identity]
        if identity not in members or len(rows) != 1 or rows[0]["state"] != "WAITING_FOR_CNA":
            raise ValueError("explicit identity must be a missing-CNA KEV waiting member")
    primary = session.scalar(select(Source).where(Source.code == channel.id))
    assert primary is not None
    attempt = uuid4().hex
    binding = {
        "schema_version": "a-missing-cna-capture-v1",
        "manifest_path": manifest_path,
        "manifest_sha256": manifest_sha256,
        "target_sha256": target_sha256,
        "cve_ids": list(cve_ids),
        "database_written": False,
        "c_written": False,
        "waiting_completed": False,
    }
    return await _capture_selected(
        session,
        primary=primary,
        channel=channel,
        cve_ids=cve_ids,
        raw_store=raw_store,
        store=store,
        transport=transport,
        attempt=attempt,
        binding=binding,
    )


async def capture_blog_missing_cna(
    session: Session,
    *,
    document_id: UUID,
    source_raw_sha256: str,
    target_sha256: str,
    cve_ids: tuple[str, ...],
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    live: bool = False,
    transport: Callable[[Endpoint], Capture] | None = None,
) -> tuple[str, str]:
    """Capture only CVEs declared by one verified latest registered blog version.

    The missing-dossier quality disposition is an input to repair, not approval
    of the blog or captured CVE. All other quality/integrity issues still refuse.
    No database, processed flag, checkpoint or KEV waiting state is changed.
    """
    if not live:
        raise PermissionError("explicit capture consent required")
    checked_identities(cve_ids)
    if session.new or session.dirty or session.deleted:
        raise ValueError("clean read-only preparation session required")
    url = session.get_bind().engine.url
    actual = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    if actual != target_sha256:
        raise ValueError("blog capture must match the current session target")
    if (
        session.get_bind().dialect.name == "postgresql"
        and session.scalar(text("SHOW transaction_read_only")) != "on"
    ):
        raise ValueError("read-only transaction required for blog capture")
    doc = session.get(Document, document_id)
    source = session.get(Source, doc.source_id) if doc else None
    definition = SOURCES.get(source.code) if source else None
    if (
        doc is None
        or source is None
        or doc.document_type != "blog"
        or source.adapter != "registered_document"
        or not source.enabled
        or definition is None
        or definition.feed_policy is None
        or definition.feed_policy.doc_type != "blog"
        or (source.config or {}).get("endpoint") != definition.endpoint.url
    ):
        raise ValueError("registered enabled blog document required")
    fact = SourceFact(
        id=source.code, name=source.name, kind="html", category="blog", base_url=definition.endpoint.url
    )
    budget: dict[str, bytes] = {}
    job = _build_document_job(
        session,
        source=fact,
        document_ids=(document_id,),
        raw_store=raw_store,
        require_quality=True,
        raw_budget=budget,
    )
    if job.document_versions[0]["raw_sha256"] != source_raw_sha256:
        raise ValueError("blog source raw differs from explicit binding")
    if not set(cve_ids).issubset(job.batch.documents[0].cve_ids):
        raise ValueError("requested CVE is not declared by the blog")
    _retain_raw(store, budget)
    report = recompute_quality_report(store, job)
    issues = report.get("issues", [])
    if any(issue["code"] != "MENTION_DOSSIER_NOT_IN_BATCH_REQUIRES_TARGET_CHECK" for issue in issues):
        raise ValueError("blog has unrelated quality issues; capture refused")
    channel = checked_source_fact(session, "cve_project")
    primary = session.scalar(select(Source).where(Source.code == channel.id))
    assert primary is not None
    binding: dict[str, object] = {
        "schema_version": "a-blog-missing-cna-capture-v1",
        "document_id": str(document_id),
        "document_version": doc.version,
        "document_content_sha256": doc.content_hash,
        "source_record_id": str(doc.source_record_id),
        "source_raw_sha256": source_raw_sha256,
        "target_sha256": target_sha256,
        "cve_ids": list(cve_ids),
        "database_written": False,
        "c_written": False,
        "waiting_completed": False,
        "blog_quality_approved": False,
    }
    return await _capture_selected(
        session,
        primary=primary,
        channel=channel,
        cve_ids=cve_ids,
        raw_store=raw_store,
        store=store,
        transport=transport,
        attempt=uuid4().hex,
        binding=binding,
    )


async def _capture_selected(
    session: Session,
    *,
    primary: Source,
    channel: SourceFact,
    cve_ids: tuple[str, ...],
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    transport: Callable[[Endpoint], Capture] | None,
    attempt: str,
    binding: dict[str, object],
) -> tuple[str, str]:
    store.write_json(f"missing-cna/{attempt}.started.json", binding)
    outcomes: list[dict[str, object]] = []
    try:
        for identity in cve_ids:
            existing = session.scalar(
                select(SourceRecord.id)
                .where(SourceRecord.source_id == primary.id, SourceRecord.native_id == identity)
                .limit(1)
            )
            row: dict[str, object] = {"cve_id": identity}
            if existing is not None:
                row.update(state="SOURCE_RECORD_PRESENT", source_record_id=str(existing))
            else:
                collector = CnaApiCollector((identity,), store=store, transport=transport)
                try:
                    await collector.collect(None)
                    response = collector.responses[identity]
                    ref = raw_store.put(
                        source_code=channel.id,
                        native_id=identity,
                        content=response.content,
                        content_type=response.content_type,
                    )
                    item = RetainedInput(
                        source_code=channel.id, cve_id=identity, raw_uri=ref.uri, raw_sha256=ref.sha256
                    )
                    row.update(
                        state="RAW_CAPTURED_PENDING_INTAKE", retained_input=item.model_dump(mode="json")
                    )
                except TransientCollectorError:
                    row["state"] = "FETCH_UNRESOLVED"
                    if identity in collector.capture_receipts:
                        receipt = json.loads(store.read_review(*collector.capture_receipts[identity]))
                        if receipt["status"] == 404 and receipt["complete"] and receipt["error_type"] is None:
                            row["state"] = "NOT_FOUND_AT_CAPTURE"
                        elif (
                            receipt["status"] == 200 and receipt["complete"] and receipt["error_type"] is None
                        ):
                            row["state"] = "RESPONSE_REQUIRES_REVIEW"
                if identity in collector.capture_receipts:
                    path, sha = collector.capture_receipts[identity]
                    row.update(capture_receipt_path=path, capture_receipt_sha256=sha)
            outcomes.append(row)
            store.write_json(f"missing-cna/{attempt}.{identity}.json", row)
    except Exception as exc:
        store.write_json(
            f"missing-cna/{attempt}.failed.json",
            {**binding, "records": outcomes, "failed_cve_id": identity, "error_type": type(exc).__name__},
        )
        raise
    payload = {**binding, "records": outcomes, "state": "CAPTURE_ACCOUNTED"}
    data = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2).encode()
    sha = hashlib.sha256(data).hexdigest()
    path = f"missing-cna/{sha}.json"
    try:
        store.write_new(path, data)
    except FileExistsError:
        if store.read_review(path, sha) != data:
            raise ValueError("retained capture result differs") from None
    return path, sha

"""Opt-in committed text cycle -> explicit CNA dependency cycle -> checked Job.

Each original runner owns its own A transaction. Failure here cannot roll back
an already committed article cycle, approve C writes or turn unknowns into facts.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.cve_delivery import inspect_epss_selection, load_kev_evidence, validate_epss_source
from pipeline.cycle import (
    _load_cycle_record_map,
    _read_record_references,
    prepare_cycle_delivery,
    read_cycle_delivery_set,
    run_cycle,
)
from pipeline.delivery import _utc
from pipeline.ingest import SourceFact
from pipeline.persistence.models import Document, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.legacy.cna_api import CNA_CODE, CNA_ENDPOINT, MAX_DEPENDENCIES, checked_identities
from pipeline.sources.legacy.factory import SourcePipeline, build_pipeline
from pipeline.sources.registry import CNA_POSTPROCESS_SOURCES, SOURCES
from pipeline.storage import EvidenceStore


async def prepare_cycle_quality(
    session: Session,
    *,
    store: EvidenceStore,
    raw_store: RawEvidenceStore,
    repo_root: str,
    relative: str,
    receipt_sha256: str,
    target_sha256: str,
    request: str,
    cna_source_code: str,
    live: bool = False,
    write_local: bool = False,
    cna_components: SourcePipeline | None = None,
    epss_source_code: str | None = None,
    kev_record_id: UUID | None = None,
    check_kev_at: bool = False,
) -> dict[str, Any]:
    """No retries; explicit new request + original receipt can resume a paused stage.

    The caller validates the exact local database/least-privilege A role first.
    Component injection is for hermetic acceptance, not untrusted input.
    """
    if not live or not write_local or cna_source_code != CNA_CODE:
        raise PermissionError("explicit local CNA postprocessing consent required")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,59}", request) is None:
        raise ValueError("bounded unique postprocessing request required")
    if re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None:
        raise ValueError("exact A target fingerprint required")
    receipt = json.loads(store.read_review(relative, receipt_sha256))
    source_code = receipt.get("source_code")
    if (
        not isinstance(source_code, str)
        or source_code not in CNA_POSTPROCESS_SOURCES
        or receipt.get("target_sha256") != target_sha256
        or receipt.get("outcome") != "A_TRANSACTION_COMMITTED"
        or receipt.get("result", {}).get("status") != "completed"
        or not receipt.get("references_complete")
    ):
        raise ValueError("successful same-target supported publisher cycle required")
    records = _read_record_references(store, receipt)
    if len(records) > 500:
        raise ValueError("cycle exceeds postprocessing record budget; split the scope")
    record_map = _load_cycle_record_map(session, records)
    definition = SOURCES[source_code]
    expected_adapter = (
        "nvidia_md"
        if definition.parser == "nvidia_md"
        else "repository_advisory"
        if definition.parser == "advisory"
        else "registered_document"
    )
    source = session.scalar(select(Source).where(Source.code == source_code))
    if (
        source is None
        or source.adapter != expected_adapter
        or (source.config or {}).get("endpoint") != definition.endpoint.url
    ):
        raise ValueError("exact registered publisher source required")
    if check_kev_at and kev_record_id is None:
        raise ValueError("KEV check requires an explicit processed record")
    kev_selection = None
    if kev_record_id is not None:
        selected_kev = load_kev_evidence(session, kev_record_id, raw_store)
        kev_selection = {
            "record_id": str(kev_record_id),
            "raw_sha256": selected_kev.record.content_hash,
            "processing_parser": selected_kev.record.parser_version,
            "check_kev_at": check_kev_at,
            "evidence": selected_kev.evidence.model_dump(mode="json"),
        }
    epss_source_selection = (
        validate_epss_source(session, epss_source_code) if epss_source_code is not None else None
    )
    epss_selection = None
    prefix = f"postprocess/{request}"
    context: dict[str, Any] = {
        "cycle_receipt": relative,
        "cycle_sha256": receipt_sha256,
        "target_sha256": target_sha256,
        "source_code": source.code,
        "human_quality": None,
        "c_written": False,
    }
    if kev_selection is not None:
        context["kev_selection"] = kev_selection
    if epss_source_selection is not None:
        context["epss_source"] = epss_source_selection
    store.write_json(prefix + ".started.json", context)

    def finish(state: str, **values: Any) -> dict[str, Any]:
        report = {**context, "state": state, **values}
        path = store.write_json(prefix + ".completed.json", report)
        return {
            "state": state,
            "receipt": prefix + ".completed.json",
            "receipt_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }

    try:
        if not records:
            if not receipt["result"].get("successful_noop"):
                raise ValueError("empty cycle without successful no-op")
            return finish("NO_NEW_DATA")
        ids = []
        for row in records:
            record = record_map.get(UUID(row["id"]))
            if (
                record is None
                or record.source_id != source.id
                or record.content_hash != row["sha256"]
                or not record.processed
                or record.status != "processed"
            ):
                raise ValueError("postprocessing requires exact processed article records")
            ids.append(record.id)
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate article cycle records")
        documents = tuple(
            session.scalars(
                select(Document)
                .where(Document.source_id == source.id, Document.source_record_id.in_(ids))
                .limit(201)
            ).all()
        )
        if not documents:
            return finish("NO_NEW_DATA", reason="NO_DOCUMENTS_IN_PROCESSED_WINDOW")
        if len(documents) > 200:
            raise ValueError("bounded processed document scope required")
        mentions = set()
        for document in documents:
            values = (document.document_metadata or {}).get("cve_ids", [])
            if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
                raise ValueError("explicit parsed CVE mentions required")
            mentions.update(values)
        scope = tuple(sorted(mentions))
        structured_ids: tuple[UUID, ...] = ()
        structured_source = None
        dependency = None
        if epss_source_code is not None:
            if not scope:
                return finish("AWAITING_EVIDENCE", reason="EPSS_REQUIRES_STRUCTURED_CVE_SCOPE")
            epss_selection = inspect_epss_selection(
                session, source_code=epss_source_code, identities=scope, raw_store=raw_store
            )
            selection_path = store.write_json(prefix + ".epss-selection.json", epss_selection)
            context["epss_selection"] = {
                "receipt": prefix + ".epss-selection.json",
                "receipt_sha256": hashlib.sha256(selection_path.read_bytes()).hexdigest(),
            }
        if scope:
            # The existing per-request limit stays ten. Complete larger publisher
            # windows are partitioned, never truncated or acknowledged as a subset.
            if len(scope) > 100:
                raise ValueError("publisher CVE dependency budget exceeded")
            scopes = tuple(
                scope[start : start + MAX_DEPENDENCIES] for start in range(0, len(scope), MAX_DEPENDENCIES)
            )
            for chunk in scopes:
                checked_identities(chunk)
            if cna_components is not None and len(scopes) != 1:
                raise ValueError("injected CNA components require one exact dependency scope")
            cna = session.scalar(select(Source).where(Source.code == cna_source_code))
            if (
                cna is None
                or cna.adapter != "cve_api_v5"
                or not cna.enabled
                or (cna.config or {}).get("endpoint") != CNA_ENDPOINT
                or (cna.config or {}).get("implementation_status") != "ready"
                or (cna.config or {}).get("verification_status") != "sample_validated"
            ):
                return finish("AWAITING_EVIDENCE", missing_cves=list(scope), reason="CNA_SOURCE_NOT_ADMITTED")
            dependencies = []
            for index, chunk in enumerate(scopes):
                pipeline = cna_components or build_pipeline(
                    cna, repo_root=repo_root, cve_ids=chunk, evidence_store=store
                )
                outcome, cna_path, cna_sha = await run_cycle(
                    session,
                    source_code=cna.code,
                    batch=request + ("-cna" if len(scopes) == 1 else f"-cna-{index + 1}"),
                    target_sha256=target_sha256,
                    raw_store=raw_store,
                    repo_root=repo_root,
                    store=store,
                    live=True,
                    write_local=True,
                    components=pipeline,
                )
                dependencies.append({"receipt": cna_path, "receipt_sha256": cna_sha})
                dependency = dependencies[0] if len(scopes) == 1 else {"chunks": dependencies}
                if outcome["result"]["status"] != "completed" or not outcome["references_complete"]:
                    return finish(
                        "AWAITING_EVIDENCE",
                        missing_cves=list(scope),
                        dependency=dependency,
                        reason="CNA_CYCLE_NOT_COMPLETED",
                    )
            rows = tuple(
                session.scalars(
                    select(SourceRecord)
                    .where(
                        SourceRecord.source_id == cna.id,
                        SourceRecord.native_id.in_(scope),
                        SourceRecord.processed.is_(True),
                        SourceRecord.status == "processed",
                    )
                    .limit(1001)
                ).all()
            )
            if len(rows) > 1000:
                raise ValueError("CNA version lookup budget exceeded")
            selected = []
            for identity in scope:
                matches = [row for row in rows if row.native_id == identity]
                if not matches:
                    return finish(
                        "AWAITING_EVIDENCE",
                        missing_cves=list(scope),
                        dependency=dependency,
                        reason="CNA_PROCESSED_RECORD_MISSING",
                    )
                # The existing bridge rejects equal-version conflicts/unknown
                # ordering and checks entity linkage before producing a Job.
                selected.append(
                    max(
                        matches,
                        key=lambda row: (
                            _utc(row.source_modified_at)
                            if row.source_modified_at
                            else datetime.min.replace(tzinfo=UTC),
                            row.content_hash,
                        ),
                    ).id
                )
            structured_ids = tuple(selected)
            structured_source = SourceFact(
                id=cna.code, name=cna.name, kind="api", category="cve", base_url=CNA_ENDPOINT
            )
        if kev_selection is not None or epss_selection is not None:
            if session.new or session.dirty or session.deleted:
                raise ValueError("clean committed session required before supplement verification")
            session.expire_all()
        if epss_selection is not None:
            assert epss_source_code is not None
            if (
                inspect_epss_selection(
                    session, source_code=epss_source_code, identities=scope, raw_store=raw_store
                )
                != epss_selection
            ):
                raise PermissionError("selected EPSS evidence changed during postprocessing")
        if kev_selection is not None:
            if not scope:
                return finish("AWAITING_EVIDENCE", reason="KEV_REQUIRES_STRUCTURED_CVE_SCOPE")
            assert kev_record_id is not None
            selected_kev = load_kev_evidence(session, kev_record_id, raw_store)
            if (
                selected_kev.record.content_hash != kev_selection["raw_sha256"]
                or selected_kev.record.parser_version != kev_selection["processing_parser"]
                or selected_kev.evidence.model_dump(mode="json") != kev_selection["evidence"]
            ):
                raise PermissionError("selected KEV evidence changed during postprocessing")
        job_path, job_sha = prepare_cycle_delivery(
            session,
            relative=relative,
            receipt_sha256=receipt_sha256,
            target_sha256=target_sha256,
            source=SourceFact(
                id=source.code,
                name=source.name,
                kind="api" if definition.parser in {"advisory", "nvidia_md"} else "rss",
                category="advisory" if definition.parser in {"advisory", "nvidia_md"} else "blog",
                base_url=SOURCES[source.code].endpoint.url,
            ),
            raw_store=raw_store,
            store=store,
            structured_source=structured_source,
            structured_record_ids=structured_ids,
            epss_source=epss_source_code,
            kev_record_id=kev_record_id,
            check_kev_at=check_kev_at,
        )
        if job_path.startswith("delivery-sets/"):
            set_preview = json.loads(store.read_review(job_path, job_sha))
            if set_preview.get("state") != "READY":
                return finish(
                    "AWAITING_EVIDENCE",
                    delivery_set=job_path,
                    delivery_set_sha256=job_sha,
                    completed_child_jobs=len(set_preview.get("jobs", [])),
                    expected_child_jobs=set_preview.get("cohort_count"),
                    failure=set_preview.get("failure"),
                    reason="DELIVERY_SET_HAS_INCOMPLETE_COHORTS",
                    dependency=dependency,
                )
            delivery_set = read_cycle_delivery_set(store, job_path, job_sha)
            return finish(
                "QUALITY_JOB_READY",
                job_set=job_path,
                job_set_sha256=job_sha,
                jobs=len(delivery_set["jobs"]),
                dependency=dependency,
            )
        return finish("QUALITY_JOB_READY", job=job_path, job_sha256=job_sha, dependency=dependency)
    except BaseException as exc:
        store.write_json(
            prefix + ".paused.json", {**context, "state": "UNCONFIRMED", "error_type": type(exc).__name__}
        )
        raise

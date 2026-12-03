"""Bounded NVD/EPSS collection -> existing A transaction -> checked CNA delivery."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.collect import checked_source_fact
from pipeline.cve_delivery import _epss_snapshot, prepare_cves, validate_epss_source
from pipeline.cycle import _load_cycle_record_map, _read_record_references, run_cycle
from pipeline.delivery import DeliveryJob, QualityReviewRequired, recompute_quality_report
from pipeline.enrich.epss import parse_epss
from pipeline.enrich.selection import EvidenceSelectionError
from pipeline.ingest import SourceFact
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.sources.legacy.cna_api import checked_identities
from pipeline.sources.legacy.factory import SourcePipeline, build_pipeline
from pipeline.sources.legacy.nvd_api import NvdApiFetcher
from pipeline.sources.legacy.nvd_dependency import NvdDependencyCollector
from pipeline.storage import EvidenceStore


def prepare_committed_nvd_supplement(
    session: Session,
    *,
    relative: str,
    receipt_sha256: str,
    cve_ids: tuple[str, ...],
    target_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    kev_record_id: UUID | None = None,
    epss_source: str | None = None,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
) -> dict[str, Any]:
    """Read-only recovery of a complete processed NVD cohort; never recollect."""
    checked_identities(cve_ids)
    url = session.get_bind().engine.url
    actual = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    receipt = json.loads(store.read_review(relative, receipt_sha256))
    if (
        actual != target_sha256
        or receipt.get("target_sha256") != target_sha256
        or receipt.get("source_code") != "nvd"
        or receipt.get("outcome") != "A_TRANSACTION_COMMITTED"
        or receipt.get("result", {}).get("status") != "completed"
        or receipt.get("references_complete") is not True
    ):
        raise ValueError("complete committed same-target NVD receipt required")
    source = session.scalar(select(Source).where(Source.code == "nvd"))
    checked_source_fact(session, "nvd")
    assert source is not None
    refs = _read_record_references(store, receipt)
    records = _load_cycle_record_map(session, refs)
    collector = NvdDependencyCollector(cve_ids, store=store)
    for ref in refs:
        record = records.get(UUID(ref["id"]))
        if (
            record is None
            or record.source_id != source.id
            or record.native_id not in cve_ids
            or record.content_hash != ref["sha256"]
            or not record.processed
            or record.status != "processed"
            or ref["processed"] is not True
            or ref["status"] != "processed"
        ):
            raise ValueError("committed NVD record binding differs")
        path = Path(record.raw_object_uri)
        if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
            raise ValueError("committed NVD raw outside approved root")
        size = path.stat().st_size
        if size > 2_000_000:
            raise ValueError("committed NVD raw exceeds identity budget")
        content = raw_store.get(RawObjectRef(str(path), record.content_hash, size, record.content_type))
        if (
            json.loads(content).get("cve", {}).get("id") != record.native_id
            or record.native_id in collector._bodies
        ):
            raise ValueError("committed NVD identity differs or repeats")
        collector._bodies[record.native_id] = content
        collector.dispositions[record.native_id] = {"state": "CAPTURED"}
    if set(collector._bodies) != set(cve_ids):
        raise ValueError("read-only recovery requires the complete exact processed cohort")
    result = _prepare_supplement(
        session,
        source=source,
        primary=checked_source_fact(session, "cve_project"),
        selected=SourcePipeline(collector, NvdApiFetcher(collector), None),
        receipt=receipt,
        path=relative,
        sha=receipt_sha256,
        cve_ids=cve_ids,
        target_sha256=target_sha256,
        raw_store=raw_store,
        store=store,
        kev_record_id=kev_record_id,
        epss_source=epss_source,
        contextual_cvss=contextual_cvss,
        contextual_cpe=contextual_cpe,
    )
    return {**result, "recovery_from_committed_receipt": True, "database_written": False}


async def run_supplement_cycle(
    session: Session,
    *,
    source_code: str,
    cve_ids: tuple[str, ...],
    batch: str,
    target_sha256: str,
    raw_store: RawEvidenceStore,
    repo_root: str,
    store: EvidenceStore,
    live: bool = False,
    write_local: bool = False,
    kev_record_id: UUID | None = None,
    epss_source: str | None = None,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
    components: SourcePipeline | None = None,
) -> dict[str, Any]:
    """Explicitly admitted scope; never change source config or create C data.

    Existing runner owns commits/locks/recovery. Preparation always reselects
    current evidence, including duplicate cycles, rather than reusing a stale
    previously prepared KEV marker after a new enrichment source arrives.
    """
    checked_identities(cve_ids)
    if not live or not write_local:
        raise PermissionError("explicit scoped collection and local-write consent required")
    url = session.get_bind().engine.url
    actual = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    if actual != target_sha256:
        raise ValueError("supplement session differs from exact target")
    source = session.scalar(select(Source).where(Source.code == source_code))
    if source is None or (source.code, source.adapter) not in {
        ("nvd", "nvd_api_v2"),
        ("first_epss", "epss_csv"),
    }:
        raise ValueError("registered NVD or FIRST EPSS supplement source required")
    primary = checked_source_fact(session, "cve_project")
    if source_code == "nvd":
        checked_source_fact(session, source_code)
    else:
        validate_epss_source(session, source_code)
        if (source.config or {}).get("epss_cve_ids") != list(cve_ids):
            raise ValueError("EPSS supplement must equal the registered immutable processing scope")
    selected = components or build_pipeline(
        source, repo_root=repo_root, cve_ids=cve_ids, evidence_store=store
    )
    if source_code == "nvd" and (
        not isinstance(selected.collector, NvdDependencyCollector) or selected.collector.identities != cve_ids
    ):
        raise ValueError("NVD supplement requires the exact identity collector")
    if epss_source is not None:
        validate_epss_source(session, epss_source)
    receipt, path, sha = await run_cycle(
        session,
        source_code=source_code,
        batch=batch,
        target_sha256=target_sha256,
        raw_store=raw_store,
        repo_root=repo_root,
        store=store,
        live=live,
        write_local=write_local,
        components=selected,
    )
    return _prepare_supplement(
        session,
        source=source,
        primary=primary,
        selected=selected,
        receipt=receipt,
        path=path,
        sha=sha,
        cve_ids=cve_ids,
        target_sha256=target_sha256,
        raw_store=raw_store,
        store=store,
        kev_record_id=kev_record_id,
        epss_source=epss_source,
        contextual_cvss=contextual_cvss,
        contextual_cpe=contextual_cpe,
    )


def _prepare_supplement(
    session: Session,
    *,
    source: Source,
    primary: SourceFact,
    selected: SourcePipeline,
    receipt: dict[str, Any],
    path: str,
    sha: str,
    cve_ids: tuple[str, ...],
    target_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    kev_record_id: UUID | None,
    epss_source: str | None,
    contextual_cvss: bool,
    contextual_cpe: bool = False,
) -> dict[str, Any]:
    source_code = source.code
    origin = {
        "cycle_receipt": path,
        "cycle_receipt_sha256": sha,
        "target_sha256": target_sha256,
        "source_code": source_code,
        "cve_ids": list(cve_ids),
        "c_written": False,
    }
    if receipt["result"]["status"] != "completed" or not receipt["references_complete"]:
        return {**origin, "state": "CYCLE_NOT_READY", "checked_job": None}
    rows: list[dict[str, Any]] = [{"cve_id": identity, "state": "PENDING"} for identity in cve_ids]
    snapshot = None
    present: set[str] = set()
    if source_code == "first_epss":
        cursor = receipt.get("committed_cursor") or ""
        if not cursor.startswith("sha256:"):
            raise ValueError("processed complete EPSS snapshot cursor required")
        snapshot = session.scalar(
            select(SourceRecord).where(
                SourceRecord.source_id == source.id, SourceRecord.content_hash == cursor[7:]
            )
        )
        if snapshot is None:
            raise ValueError("EPSS snapshot record missing")
        present = {
            fact.cve_id
            for fact in parse_epss(_epss_snapshot(snapshot, raw_store), include_ids=frozenset(cve_ids))
        }
    primary_source = session.scalar(select(Source).where(Source.code == primary.id))
    assert primary_source is not None
    attempt = uuid4().hex
    store.write_json(f"supplements/{attempt}.started.json", {**origin, "records": rows})
    try:
        for index, identity in enumerate(cve_ids):
            row = rows[index]
            if source_code == "nvd":
                collector = selected.collector
                assert isinstance(collector, NvdDependencyCollector)
                row.update(collector.dispositions[identity])
                if row["state"] == "NOT_FOUND_AT_CAPTURE":
                    continue
                body = collector._bodies[identity]
                record = session.scalar(
                    select(SourceRecord).where(
                        SourceRecord.source_id == source.id,
                        SourceRecord.native_id == identity,
                        SourceRecord.content_hash == hashlib.sha256(body).hexdigest(),
                    )
                )
                if record is None or not record.processed or record.status != "processed":
                    raise ValueError("captured NVD version was not successfully processed")
                row["source_record_id"] = str(record.id)
            else:
                assert snapshot is not None
                row.update(
                    source_record_id=str(snapshot.id),
                    capture_presence="PRESENT" if identity in present else "NOT_IN_SNAPSHOT",
                )
            seed = session.scalar(
                select(SourceRecord.id)
                .where(SourceRecord.source_id == primary_source.id, SourceRecord.native_id == identity)
                .order_by(SourceRecord.id)
            )
            if seed is None:
                row.update(state="WAITING_FOR_CNA", reason="CNA_IDENTITY_REQUIRED_IN_SAME_A_TARGET")
                continue
            try:
                job_path, job_sha = prepare_cves(
                    session,
                    source=primary,
                    source_record_ids=(seed,),
                    raw_store=raw_store,
                    store=store,
                    require_quality=True,
                    include_related_evidence=True,
                    contextual_cvss=contextual_cvss,
                    contextual_cpe=contextual_cpe,
                    kev_record_id=kev_record_id,
                    epss_source=source_code if source_code == "first_epss" else epss_source,
                )
                job = DeliveryJob.model_validate_json(store.read_review(job_path, job_sha))
                if recompute_quality_report(store, job)["state"] != "AUTOMATED_READY":
                    raise ValueError("supplement Job quality differs on readback")
                row.update(state="CHECKED_JOB_READY", job_path=job_path, job_sha256=job_sha)
            except EvidenceSelectionError as exc:
                row.update(state="REVIEW", selection_report_sha256=exc.report_sha256)
            except QualityReviewRequired as exc:
                row.update(
                    state=exc.state,
                    quality_state=exc.state,
                    quality_report_sha256=exc.report_sha256,
                    quality_report_path=f"quality/{exc.report_sha256[:2]}/{exc.report_sha256}.json",
                )
    except Exception as exc:
        store.write_json(
            f"supplements/{attempt}.failed.json",
            {**origin, "records": rows, "error_type": type(exc).__name__},
        )
        raise
    payload = {
        **origin,
        "schema_version": "a-scoped-supplement-v1",
        "records": rows,
        "counts": dict(Counter(row["state"] for row in rows)),
        "state": "READY" if all(row["state"] == "CHECKED_JOB_READY" for row in rows) else "INCOMPLETE",
    }
    data = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2).encode()
    digest = hashlib.sha256(data).hexdigest()
    relative = f"supplements/{digest}.json"
    try:
        store.write_new(relative, data)
    except FileExistsError:
        if store.read_review(relative, digest) != data:
            raise ValueError("retained supplement manifest differs") from None
    return {
        **origin,
        "state": "CHECKED_DELIVERY_SET_READY"
        if payload["state"] == "READY"
        else "CHECKED_PREPARATION_INCOMPLETE",
        "checked_delivery_set": {"path": relative, "sha256": digest},
        "dispositions": payload["counts"],
    }

"""Wake only changed identities in hash-bound, same-target KEV waiting records."""

from __future__ import annotations

import hashlib
import json
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.cve_delivery import prepare_cves
from pipeline.delivery import DeliveryJob, QualityReviewRequired, recompute_quality_report
from pipeline.enrich.cpe_applicability import POLICY as CPE_POLICY
from pipeline.enrich.selection import EvidenceSelectionError
from pipeline.ingest import SourceFact
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


class KevWakeupError(RuntimeError):
    def __init__(self, path: str, sha256: str, reason: str) -> None:
        self.report = {"path": path, "sha256": sha256}
        self.reason = reason
        super().__init__(f"KEV wakeup failed; evidence {sha256}")


def wake_waiting_kev(
    session: Session,
    *,
    record_ids: tuple[UUID, ...],
    source: SourceFact,
    target_sha256: str,
    cycle_receipt_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
) -> dict[str, object]:
    attempt = uuid4().hex
    binding = {
        "target_sha256": target_sha256,
        "cycle_receipt_sha256": cycle_receipt_sha256,
        "record_ids": [str(v) for v in record_ids],
        "channel_id": source.id,
    }
    store.write_json(f"kev-wakeups/{attempt}.started.json", binding)
    try:
        return _wake_waiting_kev(
            session,
            record_ids=record_ids,
            source=source,
            target_sha256=target_sha256,
            cycle_receipt_sha256=cycle_receipt_sha256,
            raw_store=raw_store,
            store=store,
        )
    except Exception as exc:
        relative = f"kev-wakeups/{attempt}.failed.json"
        path = store.write_json(relative, {**binding, "error_type": type(exc).__name__})
        raise KevWakeupError(
            relative, hashlib.sha256(path.read_bytes()).hexdigest(), type(exc).__name__
        ) from exc


def _wake_waiting_kev(
    session: Session,
    *,
    record_ids: tuple[UUID, ...],
    source: SourceFact,
    target_sha256: str,
    cycle_receipt_sha256: str,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
) -> dict[str, object]:
    identities = set()
    for record_id in record_ids:
        record = session.get(SourceRecord, record_id)
        if record is None or not record.processed or record.status != "processed":
            raise ValueError("KEV wakeup requires processed incoming source records")
        identities.add(record.native_id)
    primary = session.scalar(select(Source).where(Source.code == source.id))
    if primary is None or primary.adapter not in {"cve_git", "cve_api_v5"}:
        raise ValueError("KEV wakeup requires the primary CNA channel")
    outcomes: list[dict[str, object]] = []
    scanned = 0
    for identity in sorted(identities):
        # The controlled record identity must also be a safe evidence component.
        directory = store._path(store.review_root, f"kev-waiting/{identity}")
        for file in sorted(directory.glob("*.json")):
            scanned += 1
            if scanned > 2000:
                raise ValueError("KEV wakeup pointer budget exceeded; no truncation")
            pointer = json.loads(store.read_review(f"kev-waiting/{identity}/{file.name}", file.stem))
            if pointer["target_sha256"] != target_sha256 or pointer["channel_id"] != source.id:
                continue
            if pointer["cve_id"] != identity:
                raise ValueError("waiting pointer identity differs")
            manifest = json.loads(store.read_review(pointer["manifest_path"], pointer["manifest_sha256"]))
            if manifest.get("target_sha256") != target_sha256 or manifest["channel"] != source.model_dump(
                mode="json"
            ):
                raise ValueError("waiting manifest target/channel differs")
            original = [r for r in manifest["records"] if r["cve_id"] == identity]
            if len(original) != 1 or original[0]["state"] not in {"WAITING_FOR_CNA", "REVIEW"}:
                raise ValueError("waiting pointer has no pending manifest member")
            options = manifest["preparation_options"]
            contextual_cpe = options.get("contextual_cpe", False)
            if type(contextual_cpe) is not bool:
                raise ValueError("waiting CPE policy flag must be boolean")
            row: dict[str, object] = {
                "cve_id": identity,
                "waiting_pointer_sha256": file.stem,
                "state": "WAITING_FOR_CNA",
            }
            marker_path = f"kev-prepared/{file.stem}.json"
            marker = store._path(store.review_root, marker_path)
            if marker.exists():
                with marker.open("rb") as handle:
                    data = handle.read(8193)
                if len(data) > 8192:
                    raise ValueError("invalid KEV prepared marker size")
                prepared = json.loads(data)
                if (
                    prepared["waiting_pointer_sha256"] != file.stem
                    or prepared["target_sha256"] != target_sha256
                    or prepared.get("cpe_policy") != (CPE_POLICY if contextual_cpe else None)
                ):
                    raise ValueError("KEV prepared marker binding differs")
                job = DeliveryJob.model_validate_json(
                    store.read_review(prepared["job_path"], prepared["job_sha256"])
                )
                _verify_prepared(
                    job,
                    identity,
                    source.id,
                    manifest["kev_raw_sha256"],
                    store,
                    contextual_cpe=contextual_cpe,
                )
                row.update(
                    state="ALREADY_PREPARED", job_path=prepared["job_path"], job_sha256=prepared["job_sha256"]
                )
            else:
                seed = session.scalar(
                    select(SourceRecord.id)
                    .where(SourceRecord.source_id == primary.id, SourceRecord.native_id == identity)
                    .order_by(SourceRecord.id)
                )
                if seed is not None:
                    try:
                        path, sha = prepare_cves(
                            session,
                            source=source,
                            source_record_ids=(seed,),
                            raw_store=raw_store,
                            store=store,
                            kev_record_id=UUID(manifest["kev_record_id"]),
                            require_quality=True,
                            include_related_evidence=True,
                            contextual_cvss=options["contextual_cvss"],
                            contextual_cpe=contextual_cpe,
                            check_kev_at=options["check_kev_at"],
                            epss_source=options["epss_source"],
                        )
                        job = DeliveryJob.model_validate_json(store.read_review(path, sha))
                        _verify_prepared(
                            job,
                            identity,
                            source.id,
                            manifest["kev_raw_sha256"],
                            store,
                            contextual_cpe=contextual_cpe,
                        )
                        prepared = {
                            "waiting_pointer_sha256": file.stem,
                            "target_sha256": target_sha256,
                            "job_path": path,
                            "job_sha256": sha,
                        }
                        if contextual_cpe:
                            prepared["cpe_policy"] = CPE_POLICY
                        try:
                            store.write_json(marker_path, prepared)
                        except FileExistsError:
                            # Keep the first completion; both independently checked Jobs remain evidence.
                            existing = json.loads(marker.read_bytes())
                            if (
                                existing["waiting_pointer_sha256"] != file.stem
                                or existing["target_sha256"] != target_sha256
                                or existing.get("cpe_policy") != (CPE_POLICY if contextual_cpe else None)
                            ):
                                raise ValueError("concurrent KEV prepared marker differs") from None
                            existing_job = DeliveryJob.model_validate_json(
                                store.read_review(existing["job_path"], existing["job_sha256"])
                            )
                            _verify_prepared(
                                existing_job,
                                identity,
                                source.id,
                                manifest["kev_raw_sha256"],
                                store,
                                contextual_cpe=contextual_cpe,
                            )
                        row.update(state="CHECKED_JOB_READY", job_path=path, job_sha256=sha)
                    except EvidenceSelectionError as exc:
                        row.update(state="REVIEW", selection_report_sha256=exc.report_sha256)
                    except QualityReviewRequired as exc:
                        row.update(
                            state=exc.state,
                            quality_state=exc.state,
                            quality_report_sha256=exc.report_sha256,
                            quality_report_path=f"quality/{exc.report_sha256[:2]}/{exc.report_sha256}.json",
                        )
            outcomes.append(row)
    payload = {
        "schema_version": "a-kev-wakeup-v1",
        "target_sha256": target_sha256,
        "cycle_receipt_sha256": cycle_receipt_sha256,
        "records": outcomes,
        "c_written": False,
    }
    data = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2).encode()
    sha = hashlib.sha256(data).hexdigest()
    relative = f"kev-wakeups/{sha}.json"
    try:
        store.write_new(relative, data)
    except FileExistsError:
        if store.read_review(relative, sha) != data:
            raise ValueError("existing KEV wakeup report differs") from None
    return {"path": relative, "sha256": sha, "records": len(outcomes)}


def _verify_prepared(
    job: DeliveryJob,
    identity: str,
    channel: str,
    kev_sha: str,
    store: EvidenceStore,
    *,
    contextual_cpe: bool = False,
) -> None:
    if job.batch.source.id != channel or len(job.batch.cves) != 1 or job.batch.cves[0].cve_id != identity:
        raise ValueError("KEV prepared Job scope differs")
    if not any(
        a.fact.authority == "KEV" and a.evidence.raw_sha256 == kev_sha for a in job.batch.cves[0].assertions
    ):
        raise ValueError("KEV prepared Job lacks the bound catalog")
    structured = [a for a in job.batch.cves[0].assertions if a.fact.authority in {"CNA", "NVD"}]
    if not structured or any((a.cpe_context is not None) != contextual_cpe for a in structured):
        raise ValueError("KEV prepared Job CPE policy differs from waiting manifest")
    if recompute_quality_report(store, job)["state"] != "AUTOMATED_READY":
        raise ValueError("KEV prepared Job quality differs")

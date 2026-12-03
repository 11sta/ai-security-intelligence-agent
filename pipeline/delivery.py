"""Explicit A document exports and durable C delivery attempts; no scheduler/DDL.

Preparation reads only A. C writes use the existing independently authorized
writer. A filesystem journal cannot be atomic with PostgreSQL: interruption
requires explicit recovery, using the same batch and idempotent C writer.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, SerializerFunctionWrapHandler, model_serializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.contracts import DocumentFact, Evidence, FactModel, arxiv_author
from pipeline.enrich.selection import SelectionBinding, field_dispositions, read_selection
from pipeline.ingest import DeliveryBatch, SourceFact, WritePermit, batch_digest, prepare_delivery
from pipeline.ingest import write_batch as c_write_batch
from pipeline.neutral.documents import ObservedDocument, ParsedDocument
from pipeline.persistence.models import Document, Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.storage import EvidenceStore


class QualityGate(FactModel):
    policy: Literal["a-quality-v1"] = "a-quality-v1"
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class DeliveryJob(FactModel):
    batch: DeliveryBatch
    document_versions: tuple[dict[str, Any], ...]
    human_quality: None = None
    cve_versions: tuple[dict[str, Any], ...] = ()
    quality_gate: QualityGate | None = None
    enrichment_selection: SelectionBinding | None = None
    a_retention_policy: Literal["a-cna-ssvc-retention-v1"] | None = None
    a_field_backfill_policy: Literal["a-legacy-field-reprocessing-plan-v1"] | None = None
    a_retained_intake_policy: Literal["a-retained-intake-v1"] | None = None

    @model_serializer(mode="wrap")
    def legacy_job(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if self.quality_gate is None:
            value.pop("quality_gate", None)
        if self.enrichment_selection is None:
            value.pop("enrichment_selection", None)
        if self.a_retention_policy is None:
            value.pop("a_retention_policy", None)
        if self.a_field_backfill_policy is None:
            value.pop("a_field_backfill_policy", None)
        if self.a_retained_intake_policy is None:
            value.pop("a_retained_intake_policy", None)
        return value


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def prepare_documents(
    session: Session,
    *,
    source: SourceFact,
    document_ids: tuple[UUID, ...],
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    require_quality: bool = False,
) -> tuple[str, str]:
    """Export explicit versions; legacy bytes stay unchanged unless checked."""
    raw_budget: dict[str, bytes] = {}
    job = _build_document_job(
        session,
        source=source,
        document_ids=document_ids,
        raw_store=raw_store,
        require_quality=require_quality,
        raw_budget=raw_budget,
    )
    if require_quality:
        _retain_raw(store, raw_budget)
        return save_checked_job(store, job)
    return save_job(store, job)


def _retain_raw(store: EvidenceStore, raw_budget: dict[str, bytes]) -> None:
    for digest, content in raw_budget.items():
        if store.put_raw(content)[1] != digest:
            raise ValueError("checked raw transfer differs")


def _build_document_job(
    session: Session,
    *,
    source: SourceFact,
    document_ids: tuple[UUID, ...],
    raw_store: RawEvidenceStore,
    require_quality: bool,
    raw_budget: dict[str, bytes],
) -> DeliveryJob:
    """Build from verified A versions; caller retains raw and saves the final Job.

    Does not change original evidence, processing versions or A/C rows. Shared
    raw_budget permits checked composition without saving intermediate Jobs.
    """
    if not 1 <= len(document_ids) <= 200 or len(set(document_ids)) != len(document_ids):
        raise ValueError("one to 200 unique explicit document version IDs required")
    registered = session.scalar(select(Source).where(Source.code == source.id))
    if registered is None:
        raise ValueError("unknown A source")
    if (
        registered.code.startswith("mvp_fixture")
        or registered.category == "test_fixture"
        or (registered.config or {}).get("test_data")
    ):
        raise PermissionError("fixture sources cannot produce real delivery jobs")
    facts: list[DocumentFact] = []
    versions: list[dict[str, Any]] = []
    for identity in sorted(document_ids, key=str):
        doc = session.get(Document, identity)
        if doc is None or doc.source_id != registered.id or doc.logical_id is None:
            raise ValueError("document version missing or belongs to another source")
        latest = session.scalar(
            select(Document.id)
            .where(Document.logical_id == doc.logical_id)
            .order_by(Document.version.desc())
            .limit(1)
        )
        if latest != doc.id or doc.version is None:
            raise ValueError("explicit latest A document version required")
        record = session.get(SourceRecord, doc.source_record_id)
        if (
            record is None
            or record.source_id != registered.id
            or not record.processed
            or record.status != "processed"
            or not record.parser_version
            or doc.raw_object_uri != record.raw_object_uri
        ):
            raise ValueError("document requires its processed source record and raw evidence")
        path = raw_store.root.resolve()
        raw_path = Path(record.raw_object_uri)
        if raw_path.is_symlink() or not raw_path.resolve().is_relative_to(path):
            raise ValueError("raw evidence outside approved root")
        size = raw_path.stat().st_size
        if size > 6_000_000:
            raise ValueError("raw evidence exceeds document export budget")
        content = raw_store.get(
            RawObjectRef(record.raw_object_uri, record.content_hash, size, record.content_type)
        )
        if require_quality:
            raw_budget[record.content_hash] = content
            if sum(map(len, raw_budget.values())) > 16_000_000:
                raise ValueError("checked document total raw budget exceeded")
        metadata = dict(doc.document_metadata or {})
        if metadata.get("synthetic") or metadata.get("test_data"):
            raise PermissionError("synthetic document cannot produce real delivery")
        body_digest = metadata.pop("body_sha256", None)
        metadata.pop("content_hash_kind", None)
        if not doc.body_text or hashlib.sha256(doc.body_text.encode()).hexdigest() != body_digest:
            raise ValueError("stored document body hash differs")
        document_model = (
            ObservedDocument
            if doc.document_type in {"community", "blog", "regulation", "standard"}
            or record.parser_version == "nvidia-markdown-v2"
            else ParsedDocument
        )
        parsed = document_model.model_validate(
            {
                "native_id": doc.native_id,
                "document_type": doc.document_type,
                "title": doc.title,
                "summary": doc.summary,
                "body_text": doc.body_text,
                "body_kind": doc.body_kind,
                "canonical_url": doc.canonical_url,
                "language": doc.language,
                "published_at": _utc(doc.published_at) if doc.published_at else None,
                "modified_at": _utc(doc.updated_at) if doc.updated_at else None,
                "metadata": metadata,
            }
        )
        normalized = json.dumps(
            parsed.model_dump(mode="json"),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        if hashlib.sha256(normalized.encode()).hexdigest() != doc.content_hash:
            raise ValueError("stored immutable document fingerprint differs")
        facts.append(
            DocumentFact.model_validate(
                {
                    "external_id": doc.native_id,
                    "doc_type": doc.document_type,
                    "title": doc.title,
                    # Match the existing C paper parser: the full abstract is
                    # body_text; do not truncate it to fit the optional summary.
                    "summary": None if doc.document_type == "paper" else doc.summary,
                    "body_text": doc.body_text,
                    "body_kind": doc.body_kind,
                    "url": doc.canonical_url,
                    "lang": doc.language,
                    "author": (
                        arxiv_author(metadata)
                        if require_quality and record.parser_version == "arxiv-atom-v1"
                        else metadata.get("source_author")
                    ),
                    "published_at": parsed.published_at,
                    "modified_at": parsed.modified_at,
                    "cve_ids": metadata.get("cve_ids", ()),
                    "metadata": {
                        **metadata,
                        "a_document_id": str(doc.id),
                        "a_document_version": doc.version,
                        "a_source_record_id": str(record.id),
                    },
                    "evidence": Evidence(
                        source_id=source.id,
                        raw_sha256=record.content_hash,
                        captured_at=_utc(record.first_seen_at),
                        parser_version=record.parser_version,
                        locator=record.canonical_url or source.base_url,
                    ),
                }
            )
        )
        versions.append(
            {
                "document_id": str(doc.id),
                "version": doc.version,
                "source_record_id": str(record.id),
                "raw_sha256": record.content_hash,
            }
        )
    batch = DeliveryBatch(source=source, documents=tuple(sorted(facts, key=lambda fact: fact.external_id)))
    prepare_delivery(batch)  # Synthetic/global body collision checks before saving.
    return DeliveryJob(batch=batch, document_versions=tuple(versions))


def _encode_job(job: DeliveryJob) -> bytes:
    encoded = job.model_dump_json(exclude={"cve_versions"} if not job.cve_versions else None).encode()
    if len(encoded) > 2_000_000:
        raise ValueError("prepared job exceeds 2MB; select explicit smaller batches")
    return encoded


def _quality_report(store: EvidenceStore, job: DeliveryJob) -> dict[str, Any]:
    from pipeline.quality import UTILIZATION_POLICY, audit_batch

    assess_utilization = False
    if job.enrichment_selection is not None:
        selection = read_selection(store, job.enrichment_selection)
        if selection.get("utilization_policy") not in {None, UTILIZATION_POLICY}:
            raise PermissionError("unsupported enrichment utilization policy")
        assess_utilization = selection.get("utilization_policy") == UTILIZATION_POLICY
        selected_ids = sorted(
            str(row["source_record_id"]) for row in job.cve_versions if row.get("authority") in {"CNA", "NVD"}
        )
        selected_records = [
            r for r in selection.get("records", []) if r.get("disposition") == "SELECTED_SOURCE_HEAD"
        ]
        report_evidence = sorted((r["cve_id"], r["source_code"], r["raw_sha256"]) for r in selected_records)
        actual_evidence = sorted(
            (a.fact.cve_id, a.evidence.source_id, a.evidence.raw_sha256)
            for row in job.batch.cves
            for a in row.assertions
            if a.fact.authority in {"CNA", "NVD"}
        )
        if (
            selection.get("state") != "READY"
            or selection.get("schema_version") != "a-cve-selection-v1"
            or selection.get("selected_record_ids") != selected_ids
            or selection.get("scope") != sorted(row.cve_id for row in job.batch.cves)
            or selection.get("batch_sha256") != batch_digest(job.batch)
            or selection.get("blockers") != []
            or sorted(r["record_id"] for r in selected_records) != selected_ids
            or report_evidence != actual_evidence
            or selection.get("fields") != field_dispositions(job.batch.cves)
            or any(row.selected_cna is None for row in job.batch.cves)
        ):
            raise PermissionError("selection report differs from checked batch")

    payload = _encode_job(job.model_copy(update={"quality_gate": None}))
    report = audit_batch(
        store,
        job.batch,
        scoped_sources=job.enrichment_selection is not None,
        assess_utilization=assess_utilization,
    )
    from pipeline.ssvc_retention import audit_ssvc_retention

    try:
        retention = audit_ssvc_retention(store, job)
        if retention is not None:
            report["a_ssvc_retention"] = retention
    except (ValueError, TypeError, KeyError, OSError, AttributeError, IndexError):
        report["state"] = "REJECT"
        report["issues"].append({"level": "REJECT", "code": "SSVC_RETENTION_INVALID"})
    from pipeline.field_backfill import audit_field_backfill

    try:
        backfill = audit_field_backfill(store, job)
        if backfill is not None:
            report["a_field_backfill"] = backfill
    except (ValueError, TypeError, KeyError, OSError, AttributeError, IndexError):
        report["state"] = "REJECT"
        report["issues"].append({"level": "REJECT", "code": "FIELD_BACKFILL_INVALID"})
    from pipeline.retained_delivery import audit_retained_intake

    try:
        discovery = audit_retained_intake(store, job)
        if discovery is not None:
            report["a_retained_intake"] = discovery
    except (ValueError, TypeError, KeyError, OSError, AttributeError, IndexError):
        report["state"] = "REJECT"
        report["issues"].append({"level": "REJECT", "code": "RETAINED_INTAKE_INVALID"})
    return {**report, "job_payload_sha256": hashlib.sha256(payload).hexdigest()}


def recompute_quality_report(store: EvidenceStore, job: DeliveryJob) -> dict[str, Any]:
    """Public read-only recompute for audits; never writes, approves or delivers."""
    return _quality_report(store, job)


def _verify_quality(store: EvidenceStore, job: DeliveryJob, *, required: bool = False) -> None:
    gate = job.quality_gate
    if gate is None:
        if required:
            raise PermissionError("quality-bound job required; legacy downgrade refused")
        return
    gate = QualityGate.model_validate(gate.model_dump())
    relative = f"quality/{gate.report_sha256[:2]}/{gate.report_sha256}.json"
    retained = json.loads(store.read_review(relative, gate.report_sha256))
    current = _quality_report(store, job)
    if (
        current["state"] != "AUTOMATED_READY"
        or current["schema_version"] != gate.policy
        or current["job_payload_sha256"] != gate.payload_sha256
        or retained != current
    ):
        raise PermissionError("quality report, job or retained evidence differs; delivery refused")


class QualityReviewRequired(PermissionError):
    """Expected quality disposition, distinct from authorization/integrity failures."""

    def __init__(self, report_sha256: str, state: str) -> None:
        self.report_sha256 = report_sha256
        self.state = state
        super().__init__("quality requires review or rejection; no deliverable job saved")


def save_checked_job(store: EvidenceStore, job: DeliveryJob) -> tuple[str, str]:
    """New checked path: retain diagnostics, but save no deliverable on REVIEW/REJECT."""
    from pipeline.quality import retain_report

    # Check unchecked copies before JSON can coerce e.g. an EPSS bool to a float.
    prepare_delivery(job.batch)
    job = DeliveryJob.model_validate_json(job.model_dump_json())
    if job.quality_gate is not None:
        raise ValueError("new quality preparation requires an unbound job")
    report = _quality_report(store, job)
    _, report_sha = retain_report(store, report)
    if report["state"] != "AUTOMATED_READY":
        raise QualityReviewRequired(report_sha, report["state"])
    checked = job.model_copy(
        update={
            "quality_gate": QualityGate(
                payload_sha256=report["job_payload_sha256"],
                report_sha256=report_sha,
            )
        }
    )
    return save_job(store, checked)


def save_job(store: EvidenceStore, job: DeliveryJob) -> tuple[str, str]:
    """Old unbound bytes stay unchanged; marked jobs cannot bypass their quality check."""
    prepare_delivery(job.batch)
    _verify_quality(store, job)
    encoded = _encode_job(job)
    digest = hashlib.sha256(encoded).hexdigest()
    relative = f"deliveries/{digest}.job.json"
    try:
        store.write_new(relative, encoded)
    except FileExistsError:
        if store.read_review(relative, digest) != encoded:
            raise ValueError("retained job differs") from None
    return relative, digest


async def deliver_job(
    store: EvidenceStore,
    *,
    relative: str,
    job_sha256: str,
    permit: WritePermit,
    attempt: str,
    recover_uncertain: bool = False,
    require_quality: bool = False,
) -> dict[str, Any]:
    """One explicit attempt; no retries, no A cursor/ACK, no human-label mutation.

    A live/stale lease is always refused. A crash lease needs separately verified
    operator cleanup; recover_uncertain does not steal a possibly active lease.
    """
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", attempt):
        raise ValueError("safe unique attempt ID required")
    if relative != f"deliveries/{job_sha256}.job.json":
        raise ValueError("job path and fingerprint differ")
    job = DeliveryJob.model_validate_json(store.read_review(relative, job_sha256))
    if not permit.approved or permit.approved_batch_sha256 != batch_digest(job.batch):
        raise PermissionError("explicit permit does not cover the saved batch")
    if permit.provenance_plan is not None:
        if permit.provenance_plan.job_sha256 != job_sha256:
            raise PermissionError("provenance correction requires the exact checked Job")
        _verify_quality(store, job, required=True)
    _verify_quality(store, job, required=require_quality or bool(permit.cpe_policy_migrations))
    prefix = f"deliveries/{job_sha256}"
    lease = store.write_json(prefix + ".lease.json", {"attempt": attempt})
    try:
        # Every attempted write records target identity, including uncertainty.
        attempts = (store.review_root / "deliveries").glob(job_sha256 + ".*.started.json")
        old = list(attempts)
        for prior in old:
            if prior.is_symlink() or prior.stat().st_size > 8192:
                raise ValueError("invalid retained attempt")
            previous = json.loads(prior.read_bytes())
            if previous.get("database_fingerprint") != permit.database_fingerprint:
                raise PermissionError("recovery target differs from original attempt")
        if old and not recover_uncertain:
            raise PermissionError("prior attempt exists; explicit idempotent recovery required")
        store.write_json(
            prefix + f".{attempt}.started.json",
            {
                "job_sha256": job_sha256,
                "batch_sha256": permit.approved_batch_sha256,
                "database_fingerprint": permit.database_fingerprint,
                "started_at": datetime.now(UTC).isoformat(),
                "state": "ATTEMPTED_OUTCOME_UNCONFIRMED",
            },
        )
        # Permit/target/quiescence checks and the C transaction remain in the writer.
        _verify_quality(store, job, required=require_quality or bool(permit.cpe_policy_migrations))
        result = await c_write_batch(job.batch, permit=permit)
        receipt = {
            "job_sha256": job_sha256,
            "database_fingerprint": permit.database_fingerprint,
            "state": "C_TRANSACTION_COMMITTED",
            "counts": result,
            "counts_schema_version": 2,
            "completed_at": datetime.now(UTC).isoformat(),
            "human_quality": None,
            "indexing_verified": False,
        }
        if job.quality_gate is not None:
            receipt.update(quality_gate=job.quality_gate.model_dump(mode="json"))
        if permit.provenance_plan is not None:
            receipt["provenance_correction"] = {
                "plan_sha256": permit.provenance_sha256,
                "scope": "documents.meta.field_provenance",
            }
        if permit.cpe_policy_migrations:
            receipt["cpe_policy_migrations"] = {
                identity: {
                    "plan_sha256": item.plan_sha256,
                    "previous_state_sha256": item.plan.previous_state_sha256,
                    "migrated_state_sha256": item.plan.proposed_state_sha256,
                }
                for identity, item in sorted(permit.cpe_policy_migrations.items())
            }
        store.write_json(prefix + f".{attempt}.completed.json", receipt)
        return receipt
    finally:
        # Only this call's successfully created lease; interrupted processes leave
        # theirs retained. Missing completed receipt never proves a DB rollback.
        lease.unlink()


async def deliver_checked_job(
    store: EvidenceStore,
    *,
    relative: str,
    job_sha256: str,
    permit: WritePermit,
    attempt: str,
    recover_uncertain: bool = False,
) -> dict[str, Any]:
    """Trusted new-flow entry: a stripped binding is never accepted as a legacy job."""
    return await deliver_job(
        store,
        relative=relative,
        job_sha256=job_sha256,
        permit=permit,
        attempt=attempt,
        recover_uncertain=recover_uncertain,
        require_quality=True,
    )

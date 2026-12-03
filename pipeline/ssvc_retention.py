"""A-only SSVC retention: live DB comparison, then hash-bound offline recheck."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import UTC
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.neutral.intel import Metric
from pipeline.parsers.cve5 import parse_cve_bytes
from pipeline.persistence.models import OutboxEvent, RiskMetric, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore

if TYPE_CHECKING:
    from pipeline.delivery import DeliveryJob

SSVC_RETENTION_POLICY = "a-cna-ssvc-retention-v1"


def _fact(metric: Metric) -> dict[str, Any]:
    when = metric.effective_date
    if when is not None:
        when = when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
    return metric.model_copy(update={"effective_date": when}).model_dump(mode="json")


def _key(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False)


def _expected(raw: bytes, record_id: UUID, identity: str) -> list[dict[str, Any]]:
    parsed = parse_cve_bytes(raw, source_record_id=record_id)
    if not any(i.identifier_type == "CVE" and i.identifier_value == identity for i in parsed.identifiers):
        raise ValueError("SSVC source CVE identity differs")
    return [_fact(m) for m in parsed.metrics if m.metric_type == "SSVC"]


def require_ssvc_metrics(
    session: Session, record: SourceRecord, raw: bytes, *, entity_id: UUID
) -> list[dict[str, Any]]:
    """Read-only exact multiset comparison, including extras and row ownership."""
    if hashlib.sha256(raw).hexdigest() != record.content_hash:
        raise ValueError("SSVC raw hash differs from source record")
    expected = _expected(raw, record.id, record.native_id)
    rows = list(
        session.scalars(
            select(RiskMetric).where(
                RiskMetric.source_record_id == record.id, RiskMetric.metric_type == "SSVC"
            )
        )
    )
    actual: list[dict[str, Any]] = [
        {
            "risk_metric_id": str(row.id),
            "fact": _fact(
                Metric(
                    metric_type="SSVC",
                    metric_version=row.metric_version,
                    score=row.score,
                    percentile=row.percentile,
                    vector=row.vector,
                    effective_date=row.effective_date,
                    source=row.source,
                )
            ),
        }
        for row in rows
    ]
    if any(row.vulnerability_id != entity_id for row in rows) or Counter(
        _key(row["fact"]) for row in actual
    ) != Counter(_key(row) for row in expected):
        raise ValueError("persisted SSVC facts differ from retained raw or entity")
    return sorted(actual, key=_key)


def prepare_ssvc_retention(
    session: Session,
    record: SourceRecord,
    raw: bytes,
    *,
    raw_store: RawEvidenceStore,
    entity_id: UUID,
    source_id: str,
    require_quality: bool,
) -> dict[str, Any] | None:
    """New parser always opts in; legacy is unchanged until explicitly supplemented."""
    reprocessing = None
    if record.parser_version != "cve5-v5":
        if record.parser_version != "cve5-v4":
            return None
        metrics_present = session.scalar(
            select(RiskMetric.id)
            .where(RiskMetric.source_record_id == record.id, RiskMetric.metric_type == "SSVC")
            .limit(1)
        )
        audit_present = any(
            str(record.id) in event.evidence_ids
            for event in session.scalars(
                select(OutboxEvent).where(
                    OutboxEvent.entity_id == entity_id, OutboxEvent.event_type == "cna.ssvc.retained"
                )
            )
        )
        if metrics_present is None and not audit_present:
            return None
        from pipeline.cna_ssvc_reprocessing import verify_cna_ssvc_reprocessing

        reprocessing = verify_cna_ssvc_reprocessing(session, record, raw_store)
    if not require_quality:
        raise PermissionError("SSVC retention requires checked delivery")
    metrics = require_ssvc_metrics(session, record, raw, entity_id=entity_id)
    return {
        "policy": SSVC_RETENTION_POLICY,
        "state": "VERIFIED_AGAINST_RAW" if metrics else "SOURCE_NOT_PROVIDED",
        "source_id": source_id,
        "source_record_id": str(record.id),
        "raw_sha256": record.content_hash,
        "cve_id": record.native_id,
        "metric_count": len(metrics),
        "metrics": metrics,
        "consumer": "A_RISK_METRICS_ONLY",
        "c_projection_included": False,
        **({"reprocessing": reprocessing} if reprocessing is not None else {}),
    }


def audit_ssvc_retention(store: EvidenceStore, job: DeliveryJob) -> dict[str, Any] | None:
    """Reparse raw and the saved DB snapshot, not the live DB or human truth."""
    declared = [row for row in job.cve_versions if "a_ssvc_retention" in row]
    if job.a_retention_policy is None:
        if declared:
            raise ValueError("SSVC retention policy missing")
        return None
    if job.a_retention_policy != SSVC_RETENTION_POLICY or not declared:
        raise ValueError("SSVC retention policy requires bound records")
    expected_versions = [
        row
        for row in job.cve_versions
        if row.get("authority") == "CNA" and row.get("processing_parser") == "cve5-v5"
    ]
    if any("a_ssvc_retention" not in row for row in expected_versions):
        raise ValueError("SSVC retention record missing")
    cache: dict[str, bytes] = {}
    seen_records: set[str] = set()
    seen_metrics: set[str] = set()
    for version in declared:
        retained = version["a_ssvc_retention"]
        record_id = str(UUID(version["source_record_id"]))
        if record_id in seen_records:
            raise ValueError("duplicate SSVC source record")
        seen_records.add(record_id)
        if version.get("authority") != "CNA" or version.get("processing_parser") not in {
            "cve5-v4",
            "cve5-v5",
        }:
            raise ValueError("SSVC processing authority/version differs")
        matches = [
            a
            for row in job.batch.cves
            for a in row.assertions
            if a.fact.authority == "CNA"
            and a.fact.cve_id == version["cve_id"]
            and a.evidence.source_id == retained["source_id"]
            and a.evidence.raw_sha256 == version["raw_sha256"]
        ]
        if len(matches) != 1:
            raise ValueError("SSVC source does not match exactly one CNA assertion")
        digest = version["raw_sha256"]
        if digest not in cache:
            cache[digest] = store.read_raw(f"{digest[:2]}/{digest}.bin", digest)
        if sum(map(len, cache.values())) > 16_000_000:
            raise ValueError("SSVC retained raw budget exceeded")
        expected = _expected(cache[digest], UUID(record_id), version["cve_id"])
        metrics = retained["metrics"]
        if not isinstance(metrics, list) or len(metrics) > 100:
            raise ValueError("bounded SSVC metrics required")
        for row in metrics:
            identity = str(UUID(row["risk_metric_id"]))
            if identity in seen_metrics or set(row) != {"risk_metric_id", "fact"}:
                raise ValueError("duplicate or invalid SSVC metric identity")
            seen_metrics.add(identity)
        if Counter(_key(row["fact"]) for row in metrics) != Counter(_key(row) for row in expected):
            raise ValueError("SSVC retained facts differ from raw")
        wanted: dict[str, Any] = {
            "policy": SSVC_RETENTION_POLICY,
            "state": "VERIFIED_AGAINST_RAW" if expected else "SOURCE_NOT_PROVIDED",
            "source_id": matches[0].evidence.source_id,
            "source_record_id": record_id,
            "raw_sha256": digest,
            "cve_id": version["cve_id"],
            "metric_count": len(expected),
            "metrics": metrics,
            "consumer": "A_RISK_METRICS_ONLY",
            "c_projection_included": False,
        }
        if version["processing_parser"] == "cve5-v4":
            from pipeline.cna_ssvc_reprocessing import digest as supplemental_digest

            receipt = retained["reprocessing"]
            if (
                not expected
                or receipt.get("state") != "VERIFIED"
                or receipt.get("record_id") != record_id
                or receipt.get("raw_sha256") != digest
                or receipt.get("cve_id") != version["cve_id"]
                or receipt.get("source_code") != matches[0].evidence.source_id
                or receipt.get("metric_count") != len(expected)
                or receipt.get("metrics_sha256")
                != supplemental_digest([Metric.model_validate(fact).model_dump() for fact in expected])
            ):
                raise ValueError("SSVC supplemental receipt differs")
            wanted["reprocessing"] = receipt
        if _key(retained) != _key(wanted):
            raise ValueError("SSVC retention metadata differs")
    return {
        "policy": SSVC_RETENTION_POLICY,
        "scope": "RAW_AND_BOUND_A_SNAPSHOT_NOT_LIVE_DB_OR_C_CONSUMPTION",
        "database_validation": "AT_CHECKED_PREPARATION_ONLY",
        "records": declared,
        "metric_count": len(seen_metrics),
    }

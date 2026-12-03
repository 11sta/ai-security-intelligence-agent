"""One explicit A processing cycle and immutable receipts, not a PG transaction log."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from pipeline.cve_delivery import _bind_enrichment_selection, _build_cve_job, prepare_cves
from pipeline.cve_selection import select_related_records
from pipeline.delivery import (
    DeliveryJob,
    _build_document_job,
    _retain_raw,
    _utc,
    _verify_quality,
    prepare_documents,
    save_checked_job,
)
from pipeline.enrich.nvidia_patch import NVIDIA_REPAIR_PARSER, parse_nvidia_repairs
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.enrich.selection import EvidenceSelectionError, retain_selection
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.parsers.nvidia_md import NVIDIA_PARSER
from pipeline.persistence.execution import execute_source
from pipeline.persistence.models import Document, Source, SourceCheckpoint, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.persistence.runner import IngestionRunResult, RawContentFetcher
from pipeline.sources.collection import CollectedItem
from pipeline.sources.errors import TransientCollectorError
from pipeline.sources.legacy.factory import SourcePipeline, build_pipeline
from pipeline.storage import EvidenceStore

# Failure classes that the ingestion runner records but that provably precede
# any business-row commit. They are transient by definition, so the cycle lease
# must not survive them. Anything not listed keeps the conservative
# preserve-lease behaviour: an unexplained interruption may still follow a
# commit we cannot see from here.
_UNCOMMITTED_ERROR_TYPES = frozenset(
    {
        "TransientCollectorError",
        "TimeoutError",
        "ConnectionError",
        "OSError",
        # `runner.run_source` records `type(exc).__name__`, so a resolver failure
        # surfaces as "gaierror" and a TLS failure as "SSLError". Both happen
        # strictly inside the upstream fetch, which runs before the first
        # commit; leaving them out stranded the source for the whole outage.
        "gaierror",
        "herror",
        "SSLError",
    }
)

# Failures whose evidence proves the committed cursor did NOT advance, so the
# next scheduled period replays the same window. ``PartialFailure`` is the
# runner's own name for "batch rows committed, cursor deliberately left put
# because N items failed before raw persistence". Replaying it is safe and is
# the documented recovery path: already-processed records short-circuit as
# duplicates and only the failed items are retried. It is NOT part of the
# in-cycle retry set — re-collecting the whole batch to rescue a few items
# would multiply the cycle cost by the retry budget.
_REPLAYABLE_ERROR_TYPES = _UNCOMMITTED_ERROR_TYPES | {"PartialFailure"}

# Bounded retry for uncommitted transient failures. Collection runs strictly
# before the runner's first commit, so re-running it after such a failure
# cannot duplicate a business row. The budget is deliberately small: a real
# outage must surface as a failed cycle, not as an invisible multi-minute stall.
_RETRY_LIMIT = 3
_RETRY_BASE_SECONDS = 2.0
_RETRY_MAX_SECONDS = 8.0

# Cycle receipts stay small; larger reference sets use hashed shards. Both the
# tracker and the reader have explicit limits so a malformed local receipt
# cannot force unbounded memory or filesystem work.
_INLINE_REFERENCE_LIMIT = 500
_REFERENCE_SHARD_SIZE = 500
_REFERENCE_QUERY_SIZE = 400
_MAX_CYCLE_REFERENCES = 100_000
_DELIVERY_COHORT_SIZE = 200


def _retry_delay_seconds(attempt: int) -> float:
    """Exponential backoff for attempt number ``attempt`` (1 = first retry)."""
    return float(min(_RETRY_BASE_SECONDS * (2 ** (attempt - 1)), _RETRY_MAX_SECONDS))


def _is_uncommitted_failure(error_type: object) -> bool:
    return isinstance(error_type, str) and error_type in _UNCOMMITTED_ERROR_TYPES


def _is_replayable_failure(error_type: object) -> bool:
    """True when the next cycle must be allowed to replay the same window."""
    return isinstance(error_type, str) and error_type in _REPLAYABLE_ERROR_TYPES


async def _collect_with_bounded_retry(
    session: Session,
    *,
    source_code: str,
    selected: SourcePipeline,
    raw_store: RawEvidenceStore,
    repo_root: str,
    include_test_data: bool,
) -> tuple[IngestionRunResult, _TrackedFetcher, list[str]]:
    """Collect once, retrying only failures that provably wrote nothing.

    Each attempt gets a fresh fetcher tracker so the receipt describes the
    attempt that actually produced the result instead of a mixture of both.
    """
    attempts: list[str] = []
    for attempt in range(1, _RETRY_LIMIT + 1):
        tracked = _TrackedFetcher(selected.fetcher)
        result = await execute_source(
            session,
            source_code,
            raw_store=raw_store,
            repo_root=repo_root,
            live=True,
            write_local=True,
            components=SourcePipeline(selected.collector, tracked, selected.parser),
            include_test_data=include_test_data,
        )
        attempts.append(result.status if result.error_type is None else str(result.error_type))
        if not _is_uncommitted_failure(result.error_type) or attempt == _RETRY_LIMIT:
            return result, tracked, attempts
        await asyncio.sleep(_retry_delay_seconds(attempt))
    raise AssertionError("unreachable: bounded retry loop must return")


class _TrackedFetcher:
    def __init__(self, fetcher: RawContentFetcher) -> None:
        self.fetcher = fetcher
        self.references: set[tuple[str, str]] = set()
        self.complete = True
        self.replayable_fetch_failures = 0

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        try:
            content, content_type = await self.fetcher.fetch(item)
        except (OSError, TransientCollectorError):
            # Count only observed, known fetch failures. PartialFailure also
            # includes unknown parser/storage errors and cannot prove safety.
            self.replayable_fetch_failures += 1
            raise
        reference = (item.native_id, hashlib.sha256(content).hexdigest())
        if len(self.references) < _MAX_CYCLE_REFERENCES or reference in self.references:
            self.references.add(reference)
        else:
            self.complete = False
        return content, content_type


def _write_record_references(
    store: EvidenceStore,
    *,
    source_code: str,
    target_sha256: str,
    batch: str,
    references: list[dict[str, Any]],
) -> dict[str, Any]:
    """Keep small legacy receipts inline and shard larger complete mappings."""
    if len(references) <= _INLINE_REFERENCE_LIMIT:
        return {"records": references}
    if len(references) > _MAX_CYCLE_REFERENCES:
        raise ValueError("cycle reference budget exceeded")
    shard_refs = []
    prefix = f"cycles/{batch}.records"
    for index, start in enumerate(range(0, len(references), _REFERENCE_SHARD_SIZE)):
        rows = references[start : start + _REFERENCE_SHARD_SIZE]
        relative = f"{prefix}/part-{index:04d}.json"
        path = store.write_json(relative, {"schema_version": 1, "records": rows})
        shard_refs.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "count": len(rows),
            }
        )
    manifest = {
        "schema_version": 1,
        "source_code": source_code,
        "target_sha256": target_sha256,
        "batch": batch,
        "record_count": len(references),
        "shards": shard_refs,
    }
    relative = f"cycles/{batch}.records.manifest.json"
    path = store.write_json(relative, manifest)
    return {
        "records": [],
        "record_manifest": {
            "schema_version": 1,
            "path": relative,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "record_count": len(references),
        },
    }


def _read_record_references(store: EvidenceStore, receipt: dict[str, Any]) -> list[dict[str, Any]]:
    """Read legacy inline references or integrity-bound sharded references."""
    descriptor = receipt.get("record_manifest")
    if descriptor is None:
        inline_rows = receipt.get("records", [])
        if not isinstance(inline_rows, list) or len(inline_rows) > _INLINE_REFERENCE_LIMIT:
            raise ValueError("bounded cycle record references required")
        return inline_rows
    if not isinstance(descriptor, dict) or set(descriptor) != {
        "schema_version",
        "path",
        "sha256",
        "record_count",
    }:
        raise ValueError("invalid cycle record manifest descriptor")
    count = descriptor["record_count"]
    if (
        descriptor["schema_version"] != 1
        or not isinstance(descriptor.get("path"), str)
        or not isinstance(descriptor.get("sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", descriptor["sha256"]) is None
        or isinstance(count, bool)
        or not isinstance(count, int)
        or not _INLINE_REFERENCE_LIMIT < count <= _MAX_CYCLE_REFERENCES
    ):
        raise ValueError("invalid cycle record manifest bounds")
    if descriptor["path"] != f"cycles/{receipt.get('batch')}.records.manifest.json":
        raise ValueError("cycle record manifest path mismatch")
    manifest = json.loads(store.read_review(descriptor["path"], descriptor["sha256"]))
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != 1
        or manifest.get("source_code") != receipt.get("source_code")
        or manifest.get("target_sha256") != receipt.get("target_sha256")
        or manifest.get("batch") != receipt.get("batch")
        or manifest.get("record_count") != count
        or not isinstance(manifest.get("shards"), list)
    ):
        raise ValueError("cycle record manifest binding mismatch")
    shards = manifest["shards"]
    expected_shards = (count + _REFERENCE_SHARD_SIZE - 1) // _REFERENCE_SHARD_SIZE
    if len(shards) != expected_shards:
        raise ValueError("cycle record manifest shard count mismatch")
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, shard in enumerate(shards):
        if not isinstance(shard, dict) or set(shard) != {"path", "sha256", "count"}:
            raise ValueError("invalid cycle record shard descriptor")
        expected_count = min(_REFERENCE_SHARD_SIZE, count - len(rows))
        if (
            isinstance(shard["count"], bool)
            or not isinstance(shard["count"], int)
            or shard["count"] != expected_count
            or not isinstance(shard.get("path"), str)
            or shard["path"] != f"cycles/{receipt.get('batch')}.records/part-{index:04d}.json"
            or not isinstance(shard.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", shard["sha256"]) is None
        ):
            raise ValueError("cycle record shard size mismatch")
        payload = json.loads(store.read_review(shard["path"], shard["sha256"]))
        if not isinstance(payload, dict) or payload.get("schema_version") != 1:
            raise ValueError("invalid cycle record shard")
        shard_rows = payload.get("records")
        if not isinstance(shard_rows, list) or len(shard_rows) != expected_count:
            raise ValueError("cycle record shard row count mismatch")
        for row in shard_rows:
            if not isinstance(row, dict) or set(row) != {"id", "sha256", "status", "processed"}:
                raise ValueError("invalid cycle record reference")
            if not isinstance(row.get("id"), str) or not isinstance(row.get("sha256"), str):
                raise ValueError("invalid cycle record identity")
            if row["id"] in seen_ids:
                raise ValueError("duplicate cycle record reference")
            seen_ids.add(row["id"])
        rows.extend(shard_rows)
    if len(rows) != count:
        raise ValueError("cycle record manifest total mismatch")
    return rows


def _load_cycle_record_map(session: Session, rows: list[dict[str, Any]]) -> dict[UUID, SourceRecord]:
    """Load referenced records in bounded SQL batches, preserving receipt order separately."""
    if len(rows) > _MAX_CYCLE_REFERENCES:
        raise ValueError("cycle reference budget exceeded")
    ids: list[UUID] = []
    seen: set[UUID] = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise ValueError("invalid cycle record reference")
        try:
            identity = UUID(row["id"])
        except ValueError as exc:
            raise ValueError("invalid cycle record UUID") from exc
        if identity in seen:
            raise ValueError("duplicate cycle record reference")
        seen.add(identity)
        ids.append(identity)
    records: dict[UUID, SourceRecord] = {}
    for start in range(0, len(ids), _REFERENCE_QUERY_SIZE):
        batch = ids[start : start + _REFERENCE_QUERY_SIZE]
        records.update(
            (record.id, record)
            for record in session.scalars(
                select(SourceRecord)
                .where(SourceRecord.id.in_(batch))
                .execution_options(populate_existing=True)
            ).all()
        )
    return records


async def run_cycle(
    session: Session,
    *,
    source_code: str,
    batch: str,
    target_sha256: str,
    raw_store: RawEvidenceStore,
    repo_root: str,
    store: EvidenceStore,
    live: bool = False,
    write_local: bool = False,
    components: SourcePipeline | None = None,
    include_test_data: bool = False,
    nvd_api_key: str | None = None,
) -> tuple[dict[str, Any], str, str]:
    """Caller validates exact target/role first; runner alone owns all A commits.

    Receipt references are bounded observations of this fetcher, including
    duplicates. Missing completion after a crash requires operator inspection.
    No automatic collection retry, lease stealing, C writes or human approval.

    Lease durability is scoped to what actually reached PostgreSQL. Collection
    runs strictly before the first ``session.commit()`` in the runner, and
    per-item writes are atomic inside a savepoint, so a transient upstream
    failure cannot have committed anything and must not strand the source
    behind a lease that forbids every later batch. Unlisted failures keep the
    original conservative behaviour.
    """
    if not live or not write_local:
        raise PermissionError("explicit collection and local-write consent required")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", batch) is None:
        raise ValueError("safe unique cycle batch required")
    if re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None:
        raise ValueError("explicit target fingerprint required")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", source_code) is None:
        raise ValueError("safe source code required")
    source = session.scalar(select(Source).where(Source.code == source_code))
    if source is None:
        raise ValueError("registered source required")
    prefix = f"cycles/{batch}"
    lease_id = hashlib.sha256(f"{target_sha256}:{source_code}".encode()).hexdigest()
    lease = store.write_json(f"leases/{lease_id}.processing.json", {"batch": batch})
    owns_attempt = False
    try:
        store.write_json(
            prefix + ".started.json",
            {
                "source_code": source_code,
                "target_sha256": target_sha256,
                "started_at": datetime.now(UTC).isoformat(),
                "outcome": "UNCONFIRMED",
            },
        )
        selected = components or build_pipeline(
            source, repo_root=repo_root, nvd_api_key=nvd_api_key, evidence_store=store
        )
        # Bounded retry. Only failures that provably precede any business-row
        # commit are retried, so re-collection cannot duplicate data; the lease
        # stays held for the whole sequence because the operator-visible batch is
        # still in flight.
        result, tracked, attempts = await _collect_with_bounded_retry(
            session,
            source_code=source_code,
            selected=selected,
            raw_store=raw_store,
            repo_root=repo_root,
            include_test_data=include_test_data,
        )
        owns_attempt = True
        values = asdict(result)
        values["collection_attempts"] = attempts
        values.pop("error_message")  # Upstream messages may contain secrets or payloads.
        records: list[dict[str, Any]] = []
        references = sorted(tracked.references)
        for start in range(0, len(references), _REFERENCE_QUERY_SIZE):
            reference_batch = references[start : start + _REFERENCE_QUERY_SIZE]
            persisted = session.scalars(
                select(SourceRecord).where(
                    SourceRecord.source_id == source.id,
                    tuple_(SourceRecord.native_id, SourceRecord.content_hash).in_(reference_batch),
                )
            ).all()
            persisted_by_reference = {(record.native_id, record.content_hash): record for record in persisted}
            for native_id, raw_sha256 in reference_batch:
                record = persisted_by_reference.get((native_id, raw_sha256))
                if record is not None:
                    records.append(
                        {
                            "id": str(record.id),
                            "sha256": raw_sha256,
                            "status": record.status,
                            "processed": record.processed,
                        }
                    )
        references_complete = tracked.complete and len(records) == len(tracked.references)
        record_reference_payload = _write_record_references(
            store,
            source_code=source_code,
            target_sha256=target_sha256,
            batch=batch,
            references=records,
        )
        checkpoint = session.scalar(
            select(SourceCheckpoint).where(
                SourceCheckpoint.source_id == source.id,
                SourceCheckpoint.cursor_type == selected.collector.cursor_type,
            )
        )
        receipt = {
            "source_code": source_code,
            "target_sha256": target_sha256,
            "batch": batch,
            "completed_at": datetime.now(UTC).isoformat(),
            "outcome": "A_TRANSACTION_COMMITTED",
            "result": values,
            **record_reference_payload,
            "references_complete": references_complete,
            "observed_cursor": checkpoint.observed_cursor if checkpoint else None,
            "committed_cursor": checkpoint.committed_cursor if checkpoint else None,
            "delivery_state": "NOT_REQUESTED",
            "human_quality": None,
            "indexing_verified": False,
        }
        relative = prefix + ".completed.json"
        path = store.write_json(relative, receipt)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if result.status == "completed":
            lease.unlink()
        elif _is_replayable_failure(result.error_type) and (
            result.error_type != "PartialFailure"
            or 0 < result.records_failed == tracked.replayable_fetch_failures
        ):
            # `run_source` absorbs upstream failures, records them in
            # ingest_runs and returns normally. A failure raised before the
            # per-item savepoint (unreachable host, timeout, rate limit)
            # cannot have written business rows: parse/upsert/outbox are
            # atomic inside that savepoint and the committed cursor stays
            # put. Holding the lease would therefore strand this source
            # permanently over a purely transient condition, so release it
            # and let the next scheduled period retry. The batch receipt and
            # the failed ingest_run remain as evidence.
            #
            # PartialFailure is eligible only if the tracker observed every
            # failed item as a known fetch error, before raw/parser writes.
            # Unknown parse/storage failures still retain the recovery lease.
            lease.unlink()
        return receipt, relative, digest
    except BaseException:
        # A failure after PG commit does not prove rollback. Preserve owned
        # attempt/lease; duplicate batch refusal may release only the new lease.
        if not owns_attempt:
            lease.unlink()
        raise


def prepare_cycle_delivery(
    session: Session,
    *,
    relative: str,
    receipt_sha256: str,
    target_sha256: str,
    source: SourceFact,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    require_quality: bool = True,
    structured_source: SourceFact | None = None,
    structured_record_ids: tuple[UUID, ...] = (),
    kev_record_id: UUID | None = None,
    check_kev_at: bool = False,
    epss_source: str | None = None,
    delivery_source: SourceFact | None = None,
    contextual_cvss: bool = False,
    kev_trigger_cves: tuple[str, ...] | None = None,
    contextual_cpe: bool = False,
) -> tuple[str, str]:
    """Successful receipt -> checked Job, never an automatic C write.

    Only trusted recovery code may explicitly select require_quality=False for
    historical exports. Unknown profiles stay REVIEW; there is no fallback.
    Checked standalone CNA/NVD cycles include source documents (up to 200);
    larger windows require an explicit split, never a truncated success.
    """
    import json

    receipt = json.loads(store.read_review(relative, receipt_sha256))
    if (
        receipt.get("target_sha256") != target_sha256
        or receipt.get("source_code") != source.id
        or receipt.get("outcome") != "A_TRANSACTION_COMMITTED"
        or receipt.get("result", {}).get("status") != "completed"
        or not receipt.get("references_complete")
    ):
        raise ValueError("complete successful same-source/target receipt required")
    registered = session.scalar(select(Source).where(Source.code == source.id))
    if kev_trigger_cves is not None:
        from pipeline.kev_cycle import validate_kev_scope

        validate_kev_scope(kev_trigger_cves)
        if registered is None or registered.adapter != "cisa_kev_json" or delivery_source is None:
            raise ValueError("explicit KEV scope requires a KEV cycle and primary CNA channel")
    if registered is None:
        raise ValueError("registered source required")
    kev_cycle = registered.adapter == "cisa_kev_json" and delivery_source is not None
    if delivery_source is not None and (
        not require_quality
        or registered.adapter not in {"cve_git", "cve_api_v5", "nvd_api_v2", "cisa_kev_json"}
    ):
        raise ValueError("explicit enrichment channel requires a checked structured cycle")
    structured_cycle = registered.adapter in {"cve_git", "cve_api_v5", "nvd_api_v2"}
    explicit_composition = structured_source is not None and bool(structured_record_ids)
    if contextual_cvss and (
        not require_quality or not (structured_cycle or kev_cycle or explicit_composition)
    ):
        raise ValueError("contextual CVSS requires a checked structured cycle")
    if contextual_cpe and (
        not require_quality or not (structured_cycle or kev_cycle or explicit_composition)
    ):
        raise ValueError("contextual CPE requires a checked structured cycle")
    if contextual_cpe and registered.adapter == "nvd_api_v2" and delivery_source is None:
        raise ValueError("contextual NVD CPE requires a primary CNA delivery channel")
    if structured_cycle and (kev_record_id is not None or check_kev_at) and not require_quality:
        raise ValueError("structured KEV supplements require checked preparation")
    # A structured cycle already supplies its CNA/NVD records. Explicit KEV
    # evidence supplements those records; it is not a document-composition job.
    combined = (
        structured_source is not None
        or bool(structured_record_ids)
        or (not structured_cycle and not kev_cycle and (kev_record_id is not None or check_kev_at))
    )
    if combined and (
        not require_quality
        or structured_source is None
        or not structured_record_ids
        or registered.adapter in {"cve_git", "cve_api_v5", "nvd_api_v2", "cisa_kev_json"}
    ):
        raise ValueError("combined cycle requires checked documents and explicit structured source/records")
    ids: list[UUID] = []
    rows = _read_record_references(store, receipt)
    if len(rows) > 500 and not structured_cycle:
        raise ValueError("large document cycles require an explicit bounded document delivery scope")
    record_map = _load_cycle_record_map(session, rows)
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("id"), str)
            or not isinstance(row.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
            or not isinstance(row.get("status"), str)
            or not isinstance(row.get("processed"), bool)
        ):
            raise ValueError("invalid cycle record reference")
        record = record_map.get(UUID(row["id"]))
        if (
            record is None
            or record.source_id != registered.id
            or record.content_hash != row["sha256"]
            or not record.processed
        ):
            raise ValueError("cycle reference differs from persisted A evidence")
        if record.status == "processed":
            ids.append(record.id)
        elif record.status != "quarantined":
            raise ValueError("cycle record has unresolved processing state")
    if not ids:
        raise ValueError("no processed delivery records; empty/quarantined cycle remains traceable")
    if kev_cycle:
        if len(ids) != 1 or structured_source is not None or structured_record_ids:
            raise ValueError("KEV trigger requires one complete processed catalog")
        if kev_record_id is not None and kev_record_id != ids[0]:
            raise ValueError("KEV trigger supplement differs from its cycle catalog")
        from pipeline.kev_cycle import prepare_kev_cycle

        assert delivery_source is not None
        return prepare_kev_cycle(
            session,
            record_id=ids[0],
            source=delivery_source,
            raw_store=raw_store,
            store=store,
            cycle_receipt_sha256=receipt_sha256,
            check_kev_at=check_kev_at,
            contextual_cvss=contextual_cvss,
            contextual_cpe=contextual_cpe,
            epss_source=epss_source,
            target_sha256=target_sha256,
            cve_scope=kev_trigger_cves,
        )
    if registered.adapter in {"cve_git", "cve_api_v5", "nvd_api_v2"}:
        identities = {record_map[identity].native_id for identity in ids}
        if len(rows) > 500 or len(identities) > _DELIVERY_COHORT_SIZE:
            if not require_quality:
                raise ValueError("large structured cycles require checked multi-Job delivery")
            return _prepare_structured_cycle_delivery_set(
                session,
                receipt=receipt,
                receipt_path=relative,
                receipt_sha256=receipt_sha256,
                rows=rows,
                record_map=record_map,
                processed_ids=tuple(ids),
                identities=identities,
                source=delivery_source or source,
                raw_store=raw_store,
                store=store,
                epss_source=epss_source,
                kev_record_id=kev_record_id,
                check_kev_at=check_kev_at,
                contextual_cvss=contextual_cvss,
                contextual_cpe=contextual_cpe,
            )
        return prepare_cves(
            session,
            source=delivery_source or source,
            source_record_ids=tuple(ids),
            raw_store=raw_store,
            store=store,
            require_quality=require_quality,
            epss_source=epss_source,
            kev_record_id=kev_record_id,
            check_kev_at=check_kev_at,
            include_source_documents=require_quality,
            include_related_evidence=require_quality,
            contextual_cvss=contextual_cvss,
            contextual_cpe=contextual_cpe,
        )
    documents = tuple(
        session.scalars(
            select(Document.id)
            .where(Document.source_id == registered.id, Document.source_record_id.in_(ids))
            .limit(201)
        ).all()
    )
    if not documents or len(documents) > 200:
        raise ValueError("explicit document batch required; KEV alone creates no CVE dossier")
    if combined:
        assert structured_source is not None
        return prepare_combined_delivery(
            session,
            source=source,
            document_ids=documents,
            structured_source=structured_source,
            structured_record_ids=structured_record_ids,
            raw_store=raw_store,
            store=store,
            kev_record_id=kev_record_id,
            check_kev_at=check_kev_at,
            epss_source=epss_source,
            contextual_cvss=contextual_cvss,
            contextual_cpe=contextual_cpe,
            include_related_evidence=True,
        )
    if epss_source is not None:
        raise ValueError("EPSS binding requires structured CVE records, not documents alone")
    return prepare_documents(
        session,
        source=source,
        document_ids=documents,
        raw_store=raw_store,
        store=store,
        require_quality=require_quality,
    )


async def run_checked_cycle(
    session: Session,
    *,
    source_code: str,
    batch: str,
    target_sha256: str,
    source: SourceFact,
    raw_store: RawEvidenceStore,
    repo_root: str,
    store: EvidenceStore,
    live: bool = False,
    write_local: bool = False,
    components: SourcePipeline | None = None,
    include_test_data: bool = False,
    nvd_api_key: str | None = None,
    kev_record_id: UUID | None = None,
    check_kev_at: bool = False,
    epss_source: str | None = None,
    delivery_source: SourceFact | None = None,
    contextual_cvss: bool = False,
    wake_waiting_kev: bool = False,
    kev_trigger_cves: tuple[str, ...] | None = None,
    contextual_cpe: bool = False,
) -> dict[str, Any]:
    """Run one source cycle and, only after a complete success, prepare checked output.

    The A transaction and checked artifact are separate steps: if preparation
    fails, the committed source cycle and its immutable receipt remain available
    for diagnosis or an explicit later preparation attempt.
    """
    if source.id != source_code:
        raise ValueError("checked source identity must match the cycle source")
    if kev_trigger_cves is not None:
        from pipeline.kev_cycle import validate_kev_scope

        validate_kev_scope(kev_trigger_cves)
        scoped_source = session.scalar(select(Source).where(Source.code == source_code))
        if scoped_source is None or scoped_source.adapter != "cisa_kev_json" or delivery_source is None:
            raise ValueError("explicit KEV scope requires a KEV cycle and primary CNA channel")
    if delivery_source is not None or contextual_cvss or contextual_cpe or wake_waiting_kev:
        registered = session.scalar(select(Source).where(Source.code == source_code))
        if registered is None or registered.adapter not in {
            "cve_git",
            "cve_api_v5",
            "nvd_api_v2",
            "cisa_kev_json",
        }:
            raise ValueError("enrichment options require a registered structured cycle")
        if registered.adapter == "cisa_kev_json" and delivery_source is None:
            raise ValueError("KEV trigger requires a primary CNA delivery channel")
        if contextual_cpe and registered.adapter == "nvd_api_v2" and delivery_source is None:
            raise ValueError("contextual NVD CPE requires a primary CNA delivery channel")
        if wake_waiting_kev and (
            registered.adapter == "cisa_kev_json"
            or (registered.adapter == "nvd_api_v2" and delivery_source is None)
        ):
            raise ValueError("KEV wakeup requires a CNA/NVD cycle with its primary channel")
        if delivery_source is not None:
            primary = session.scalar(select(Source).where(Source.code == delivery_source.id))
            if primary is None or primary.adapter not in {"cve_git", "cve_api_v5"}:
                raise ValueError("delivery channel requires a registered primary CNA source")
    receipt, receipt_path, receipt_sha256 = await run_cycle(
        session,
        source_code=source_code,
        batch=batch,
        target_sha256=target_sha256,
        raw_store=raw_store,
        repo_root=repo_root,
        store=store,
        live=live,
        write_local=write_local,
        components=components,
        include_test_data=include_test_data,
        nvd_api_key=nvd_api_key,
    )
    result = receipt.get("result")
    if not isinstance(result, dict):
        return {
            "state": "CYCLE_NOT_READY",
            "cycle_receipt": receipt_path,
            "cycle_receipt_sha256": receipt_sha256,
            "checked_job": None,
        }
    if result.get("status") != "completed" or receipt.get("references_complete") is not True:
        return {
            "state": "CYCLE_NOT_READY",
            "cycle_receipt": receipt_path,
            "cycle_receipt_sha256": receipt_sha256,
            "cycle_status": result.get("status"),
            "checked_job": None,
        }
    if result.get("successful_noop") is True and not receipt.get("records"):
        return {
            "state": "NO_NEW_DATA",
            "cycle_receipt": receipt_path,
            "cycle_receipt_sha256": receipt_sha256,
            "cycle_status": "completed",
            "checked_job": None,
        }
    wake_info: dict[str, Any] = {}
    if wake_waiting_kev:
        from pipeline.kev_wakeup import KevWakeupError
        from pipeline.kev_wakeup import wake_waiting_kev as wake_pending

        try:
            references = _read_record_references(store, receipt)
            records = _load_cycle_record_map(session, references)
            cycle_source = session.scalar(select(Source).where(Source.code == source_code))
            for reference in references:
                record = records[UUID(reference["id"])]
                if (
                    cycle_source is None
                    or record.source_id != cycle_source.id
                    or record.content_hash != reference["sha256"]
                    or record.status != reference["status"]
                    or record.processed != reference["processed"]
                ):
                    raise ValueError("KEV wakeup cycle references differ from this A target")
            wake_info["kev_wakeup"] = wake_pending(
                session,
                record_ids=tuple(r.id for r in records.values() if r.processed and r.status == "processed"),
                source=delivery_source or source,
                target_sha256=target_sha256,
                cycle_receipt_sha256=receipt_sha256,
                raw_store=raw_store,
                store=store,
            )
        except Exception as exc:
            return {
                "state": "KEV_WAKEUP_FAILED",
                "cycle_receipt": receipt_path,
                "cycle_receipt_sha256": receipt_sha256,
                "checked_job": None,
                "error_type": type(exc).__name__,
                **({"kev_wakeup_failure": exc.report} if isinstance(exc, KevWakeupError) else {}),
            }
    try:
        job_path, job_sha256 = prepare_cycle_delivery(
            session,
            relative=receipt_path,
            receipt_sha256=receipt_sha256,
            target_sha256=target_sha256,
            source=source,
            raw_store=raw_store,
            store=store,
            require_quality=True,
            epss_source=epss_source,
            kev_record_id=kev_record_id,
            check_kev_at=check_kev_at,
            delivery_source=delivery_source,
            contextual_cvss=contextual_cvss,
            contextual_cpe=contextual_cpe,
            kev_trigger_cves=kev_trigger_cves,
        )
    except Exception as exc:
        failure = {
            **wake_info,
            "state": "CHECKED_PREPARATION_FAILED",
            "cycle_receipt": receipt_path,
            "cycle_receipt_sha256": receipt_sha256,
            "cycle_status": "completed",
            "checked_job": None,
            "error_type": type(exc).__name__,
        }
        from pipeline.enrich.selection import EvidenceSelectionError

        if isinstance(exc, EvidenceSelectionError):
            failure["selection_report_sha256"] = exc.report_sha256
        return failure
    if job_path.startswith("kev-triggers/"):
        manifest = json.loads(store.read_review(job_path, job_sha256))
        return {
            **wake_info,
            "state": (
                "CHECKED_DELIVERY_SET_READY"
                if manifest["state"] == "READY"
                else "CHECKED_PREPARATION_INCOMPLETE"
            ),
            "cycle_receipt": receipt_path,
            "cycle_receipt_sha256": receipt_sha256,
            "cycle_status": "completed",
            "checked_job": None,
            "checked_delivery_set": {"path": job_path, "sha256": job_sha256},
            "dispositions": manifest["counts"],
        }
    return {
        **wake_info,
        "state": "CHECKED_JOB_READY",
        "cycle_receipt": receipt_path,
        "cycle_receipt_sha256": receipt_sha256,
        "cycle_status": "completed",
        "checked_job": {"path": job_path, "sha256": job_sha256},
    }


def _write_cycle_delivery_set_artifact(store: EvidenceStore, payload: dict[str, Any]) -> tuple[str, str]:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False).encode()
    digest = hashlib.sha256(encoded).hexdigest()
    relative = f"delivery-sets/{digest}.json"
    try:
        store.write_new(relative, encoded)
    except FileExistsError:
        if store.read_review(relative, digest) != encoded:
            raise ValueError("existing delivery set differs") from None
    return relative, digest


def _prepare_structured_cycle_delivery_set(
    session: Session,
    *,
    receipt: dict[str, Any],
    receipt_path: str,
    receipt_sha256: str,
    rows: list[dict[str, Any]],
    record_map: dict[UUID, SourceRecord],
    processed_ids: tuple[UUID, ...],
    identities: set[str],
    source: SourceFact,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    epss_source: str | None,
    kev_record_id: UUID | None,
    check_kev_at: bool,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
) -> tuple[str, str]:
    """Prepare bounded checked Jobs by CVE identity and retain one set receipt.

    Every processed input reference is assigned to exactly one cohort. Older
    versions remain represented in the set evidence; the existing selector
    chooses the current source heads within each cohort. A failed cohort leaves
    prior child Jobs intact and makes the complete set REVIEW.
    """
    ordered_identities = sorted(identities)
    identity_cohorts = [
        ordered_identities[start : start + _DELIVERY_COHORT_SIZE]
        for start in range(0, len(ordered_identities), _DELIVERY_COHORT_SIZE)
    ]
    identity_to_cohort = {
        identity: index for index, cohort in enumerate(identity_cohorts) for identity in cohort
    }
    processed_set = set(processed_ids)
    cohort_seed_ids: list[list[UUID]] = [[] for _ in identity_cohorts]
    processed_by_identity: dict[str, list[SourceRecord]] = {}
    for record_id in processed_ids:
        record = record_map[record_id]
        processed_by_identity.setdefault(record.native_id, []).append(record)
    for identity in ordered_identities:
        candidates = processed_by_identity[identity]
        # The selection routine audits every same-target version and rejects an
        # equal-version conflict. This stable seed only identifies the CVE scope.
        seed = max(
            candidates,
            key=lambda record: (
                _utc(record.source_modified_at).isoformat() if record.source_modified_at else "",
                str(record.id),
            ),
        )
        cohort_seed_ids[identity_to_cohort[identity]].append(seed.id)

    retained_references: list[dict[str, Any]] = []
    cohort_record_counts = [0 for _ in identity_cohorts]
    for row in rows:
        record = record_map[UUID(row["id"])]
        cohort_index = identity_to_cohort[record.native_id] if record.id in processed_set else None
        if cohort_index is not None:
            cohort_record_counts[cohort_index] += 1
        retained_references.append(
            {
                "id": row["id"],
                "sha256": row["sha256"],
                "status": row["status"],
                "processed": row["processed"],
                "cve_id": record.native_id,
                "cohort": cohort_index,
            }
        )
    canonical_refs = json.dumps(
        retained_references, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    reference_digest = hashlib.sha256(canonical_refs.encode()).hexdigest()
    reference_shards: list[dict[str, Any]] = []
    for start in range(0, len(retained_references), _REFERENCE_SHARD_SIZE):
        shard_payload = {
            "schema_version": "a-cycle-delivery-set-refs-v1",
            "records": retained_references[start : start + _REFERENCE_SHARD_SIZE],
        }
        encoded = json.dumps(shard_payload, ensure_ascii=False, sort_keys=True, indent=2).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        relative = f"delivery-sets/refs/{digest}.json"
        try:
            store.write_new(relative, encoded)
        except FileExistsError:
            if store.read_review(relative, digest) != encoded:
                raise ValueError("existing delivery set reference shard differs") from None
        reference_shards.append({"path": relative, "sha256": digest, "count": len(shard_payload["records"])})

    jobs: list[dict[str, Any]] = []
    failure: dict[str, Any] | None = None
    for index, (cohort, seed_ids) in enumerate(zip(identity_cohorts, cohort_seed_ids, strict=True)):
        try:
            job_path, job_sha = prepare_cves(
                session,
                source=source,
                source_record_ids=tuple(seed_ids),
                raw_store=raw_store,
                store=store,
                require_quality=True,
                epss_source=epss_source,
                kev_record_id=kev_record_id,
                check_kev_at=check_kev_at,
                include_source_documents=True,
                include_related_evidence=True,
                contextual_cvss=contextual_cvss,
                contextual_cpe=contextual_cpe,
            )
            job = json.loads(store.read_review(job_path, job_sha))
            if job_path != f"deliveries/{job_sha}.job.json" or not isinstance(job.get("quality_gate"), dict):
                raise ValueError("child Job is not a hash-bound checked delivery")
            job_cve_values: list[str] = []
            for row in job.get("batch", {}).get("cves", []):
                if isinstance(row, dict) and isinstance(row.get("cve_id"), str):
                    job_cve_values.append(row["cve_id"])
            job_cves = sorted(set(job_cve_values))
            if job_cves != cohort:
                raise ValueError("child Job CVE scope differs from its delivery cohort")
            jobs.append(
                {
                    "cohort": index,
                    "cve_count": len(cohort),
                    "record_count": cohort_record_counts[index],
                    "scope_sha256": hashlib.sha256(
                        json.dumps(cohort, separators=(",", ":")).encode()
                    ).hexdigest(),
                    "job": job_path,
                    "job_sha256": job_sha,
                }
            )
        except Exception as exc:
            failure = {"cohort": index, "error_type": type(exc).__name__}
            break

    payload: dict[str, Any] = {
        "schema_version": "a-cycle-delivery-set-v1",
        "state": "READY" if failure is None and len(jobs) == len(identity_cohorts) else "REVIEW",
        "origin": {
            "receipt": receipt_path,
            "receipt_sha256": receipt_sha256,
            "source_code": receipt["source_code"],
            "target_sha256": receipt["target_sha256"],
            "batch": receipt["batch"],
        },
        "reference_count": len(retained_references),
        "reference_sha256": reference_digest,
        "reference_shards": reference_shards,
        "cohort_count": len(identity_cohorts),
        "jobs": jobs,
        "excluded_quarantined_count": sum(1 for row in retained_references if row["cohort"] is None),
        "failure": failure,
        "boundary": "Cohorts cover every processed CVE; quarantined references are explicitly excluded. This is A checked output only, not a C write, index or Agent-consumption claim.",
    }
    return _write_cycle_delivery_set_artifact(store, payload)


def read_cycle_delivery_set(store: EvidenceStore, relative: str, digest: str) -> dict[str, Any]:
    """Verify set, origin receipt, every reference shard, and checked child Jobs."""
    import json

    if (
        not re.fullmatch(r"delivery-sets/[0-9a-f]{64}\.json", relative)
        or relative != f"delivery-sets/{digest}.json"
    ):
        raise ValueError("invalid cycle delivery set path")
    payload = json.loads(store.read_review(relative, digest))
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != "a-cycle-delivery-set-v1"
        or payload.get("state") != "READY"
        or not isinstance(payload.get("origin"), dict)
        or not isinstance(payload.get("reference_shards"), list)
        or not isinstance(payload.get("jobs"), list)
        or isinstance(payload.get("reference_count"), bool)
        or not isinstance(payload.get("reference_count"), int)
        or not 1 <= payload["reference_count"] <= _MAX_CYCLE_REFERENCES
    ):
        raise ValueError("delivery set is incomplete or invalid")
    origin = payload["origin"]
    receipt_path = origin.get("receipt")
    if not isinstance(receipt_path, str) or not isinstance(origin.get("receipt_sha256"), str):
        raise ValueError("delivery set origin receipt is missing")
    receipt = json.loads(store.read_review(receipt_path, origin["receipt_sha256"]))
    if not isinstance(receipt, dict):
        raise ValueError("invalid delivery set origin receipt")
    if (
        receipt.get("outcome") != "A_TRANSACTION_COMMITTED"
        or receipt.get("result", {}).get("status") != "completed"
        or not receipt.get("references_complete")
    ):
        raise ValueError("delivery set requires a complete successful source receipt")
    if any(receipt.get(field) != origin.get(field) for field in ("source_code", "target_sha256", "batch")):
        raise ValueError("delivery set origin binding mismatch")
    source_rows = _read_record_references(store, receipt)
    refs: list[dict[str, Any]] = []
    expected_reference_shards = (
        payload["reference_count"] + _REFERENCE_SHARD_SIZE - 1
    ) // _REFERENCE_SHARD_SIZE
    if len(payload["reference_shards"]) != expected_reference_shards:
        raise ValueError("delivery set reference shard count mismatch")
    for shard in payload["reference_shards"]:
        if not isinstance(shard, dict) or set(shard) != {"path", "sha256", "count"}:
            raise ValueError("invalid delivery set reference descriptor")
        expected_count = min(_REFERENCE_SHARD_SIZE, payload["reference_count"] - len(refs))
        if (
            isinstance(shard["count"], bool)
            or not isinstance(shard["count"], int)
            or shard["count"] != expected_count
            or not isinstance(shard.get("sha256"), str)
            or shard["path"] != f"delivery-sets/refs/{shard['sha256']}.json"
        ):
            raise ValueError("delivery set reference shard bounds mismatch")
        part = json.loads(store.read_review(shard["path"], shard["sha256"]))
        records = part.get("records") if isinstance(part, dict) else None
        if (
            not isinstance(part, dict)
            or part.get("schema_version") != "a-cycle-delivery-set-refs-v1"
            or not isinstance(records, list)
            or len(records) != shard["count"]
            or len(records) > _REFERENCE_SHARD_SIZE
        ):
            raise ValueError("invalid delivery set reference shard")
        refs.extend(records)
    if len(refs) != payload["reference_count"] or len(refs) != len(source_rows):
        raise ValueError("delivery set reference count mismatch")
    if any(
        not isinstance(row, dict)
        or set(row) != {"id", "sha256", "status", "processed", "cve_id", "cohort"}
        or not isinstance(row.get("id"), str)
        or re.fullmatch(r"[0-9a-f]{64}", str(row.get("sha256"))) is None
        or not isinstance(row.get("cve_id"), str)
        or re.fullmatch(r"CVE-\d{4}-\d{4,}", row["cve_id"]) is None
        or not isinstance(row.get("processed"), bool)
        or (
            row.get("cohort") is not None
            and (isinstance(row["cohort"], bool) or not isinstance(row["cohort"], int))
        )
        for row in refs
    ):
        raise ValueError("invalid cycle delivery set reference row")
    if len({row["id"] for row in refs}) != len(refs):
        raise ValueError("duplicate delivery set reference")
    normalized = [{key: row[key] for key in ("id", "sha256", "status", "processed")} for row in refs]
    source_normalized = sorted(source_rows, key=lambda row: row["id"])
    if sorted(normalized, key=lambda row: row["id"]) != source_normalized:
        raise ValueError("delivery set references differ from the source receipt")
    canonical_refs = json.dumps(refs, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if hashlib.sha256(canonical_refs.encode()).hexdigest() != payload.get("reference_sha256"):
        raise ValueError("delivery set reference digest mismatch")
    cohort_count = payload.get("cohort_count")
    if (
        isinstance(cohort_count, bool)
        or not isinstance(cohort_count, int)
        or not 1 <= cohort_count <= _MAX_CYCLE_REFERENCES
    ):
        raise ValueError("invalid delivery set cohort count")
    if len(payload["jobs"]) != cohort_count or payload.get("failure") is not None:
        raise ValueError("delivery set has missing child Jobs")
    for row in refs:
        if row["status"] == "processed":
            if (
                not row["processed"]
                or isinstance(row["cohort"], bool)
                or not isinstance(row["cohort"], int)
                or not 0 <= row["cohort"] < cohort_count
            ):
                raise ValueError("processed reference is not assigned to a delivery cohort")
        elif row["status"] == "quarantined":
            # `processed` means the A transaction reached a terminal result;
            # deterministic quarantines are terminal too, but are not deliverable.
            if not row["processed"] or row["cohort"] is not None:
                raise ValueError("quarantined reference must be terminal and explicitly excluded")
        else:
            raise ValueError("cycle reference has unresolved processing state")
    if payload.get("excluded_quarantined_count") != sum(
        1 for row in refs if row["status"] == "quarantined" and row["cohort"] is None
    ):
        raise ValueError("delivery set quarantine exclusion count mismatch")
    for index, child in enumerate(payload["jobs"]):
        if (
            not isinstance(child, dict)
            or isinstance(child.get("cohort"), bool)
            or child.get("cohort") != index
        ):
            raise ValueError("delivery set child ordering mismatch")
        assigned = [row for row in refs if row["cohort"] == index]
        if child.get("record_count") != len(assigned):
            raise ValueError("delivery set cohort record count mismatch")
        job_path, job_sha = child.get("job"), child.get("job_sha256")
        if not isinstance(job_path, str) or not isinstance(job_sha, str):
            raise ValueError("delivery set child Job reference missing")
        job = DeliveryJob.model_validate_json(store.read_review(job_path, job_sha))
        _verify_quality(store, job)
        cve_ids = sorted({row.cve_id for row in job.batch.cves})
        expected_scope = sorted({row["cve_id"] for row in assigned})
        if (
            job_path != f"deliveries/{job_sha}.job.json"
            or job.quality_gate is None
            or cve_ids != expected_scope
            or len(expected_scope) != child.get("cve_count")
            or hashlib.sha256(json.dumps(cve_ids, separators=(",", ":")).encode()).hexdigest()
            != child.get("scope_sha256")
        ):
            raise ValueError("delivery set child Job integrity mismatch")
    return cast(dict[str, Any], payload)


def prepare_combined_delivery(
    session: Session,
    *,
    source: SourceFact,
    document_ids: tuple[UUID, ...],
    structured_source: SourceFact,
    structured_record_ids: tuple[UUID, ...],
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    kev_record_id: UUID | None = None,
    check_kev_at: bool = False,
    epss_source: str | None = None,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
    include_related_evidence: bool = False,
) -> tuple[str, str]:
    """One explicit checked Job, not a new parser, channel handover or C write.

    Documents retain their publisher, assertions their actual upstream identity.
    The batch's channel is the document source; the original writer still refuses
    foreign claims and retired identities. No discovery/approval is inferred.
    Explicit context policies use the same structured builder as prepare_cves;
    omitted policies preserve the historical combined Job representation.
    """
    selection = None
    if include_related_evidence:
        selection = select_related_records(session, structured_record_ids)
        primary_heads = {
            row["cve_id"]
            for row in selection["records"]
            if row["disposition"] == "SELECTED_SOURCE_HEAD"
            and row["source_code"] == structured_source.id
            and row["adapter"] in {"cve_git", "cve_api_v5"}
        }
        if primary_heads != set(selection["scope"]):
            selection["state"] = "REVIEW"
            selection["blockers"].append(
                {"cve_id": "", "reason": "EXPLICIT_PRIMARY_CNA_DELIVERY_CHANNEL_REQUIRED"}
            )
        if selection["state"] != "READY":
            raise EvidenceSelectionError(retain_selection(store, selection))
        structured_record_ids = tuple(UUID(value) for value in selection["selected_record_ids"])
    retained: dict[str, bytes] = {}
    documents = _build_document_job(
        session,
        source=source,
        document_ids=document_ids,
        raw_store=raw_store,
        require_quality=True,
        raw_budget=retained,
    )
    try:
        structured = _build_cve_job(
            session,
            source=structured_source,
            source_record_ids=structured_record_ids,
            raw_store=raw_store,
            require_quality=True,
            retained=retained,
            kev_record_id=kev_record_id,
            check_kev_at=check_kev_at,
            epss_source=epss_source,
            contextual_cvss=contextual_cvss,
            contextual_cpe=contextual_cpe,
            contextual_cwe=include_related_evidence,
        )
    except (ValueError, PermissionError, OSError) as exc:
        if selection is not None:
            selection.update(state="REVIEW", build_error_type=type(exc).__name__)
            raise EvidenceSelectionError(retain_selection(store, selection)) from exc
        raise
    cves = {record.cve_id: record for record in structured.batch.cves}
    for document in documents.batch.documents:
        if document.evidence.parser_version != NVIDIA_PARSER:
            continue
        evidence = document.evidence.model_copy(update={"parser_version": NVIDIA_REPAIR_PARSER})
        for fact in parse_nvidia_repairs(retained[evidence.raw_sha256], evidence=evidence):
            if fact.cve_id not in cves:
                raise ValueError("NVIDIA repair lacks the selected structured CVE dependency")
            prior = cves[fact.cve_id]
            cves[fact.cve_id] = resolve_cve(
                (*prior.assertions, FactAssertion(fact=fact, evidence=evidence)),
                epss=prior.epss,
                epss_evidence=prior.epss_evidence,
            )
    batch = DeliveryBatch(
        source=source,
        documents=documents.batch.documents,
        cves=tuple(cves[identity] for identity in sorted(cves)),
        kev_check=structured.batch.kev_check,
    )
    job = DeliveryJob(
        batch=batch,
        document_versions=documents.document_versions,
        cve_versions=structured.cve_versions,
        a_retention_policy=structured.a_retention_policy,
        a_field_backfill_policy=structured.a_field_backfill_policy,
        a_retained_intake_policy=structured.a_retained_intake_policy,
    )
    if selection is not None:
        job = _bind_enrichment_selection(
            job, selection, store, kev_record_id=kev_record_id, epss_source=epss_source
        )
    _retain_raw(store, retained)
    return save_checked_job(store, job)

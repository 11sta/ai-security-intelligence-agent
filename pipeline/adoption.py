"""Explicit approved offline baseline acceptance, never reconstructed online history.

Only acceptance metadata changes. Caller supplies Session, exact target/approval,
evidence-bearing resolved facts and historical complete-check receipt. No engine,
DDL, commit, source-record/Outbox invention or upstream request.
"""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, SerializerFunctionWrapHandler, model_serializer, model_validator
from sqlalchemy import text

from pipeline.contracts import FactModel
from pipeline.enrich.increment import CveVersionState, advance_cve, state_resolution
from pipeline.enrich.kev_check import KevCheckReceipt
from pipeline.enrich.resolver import ResolvedCve
from pipeline.handover import fingerprint

_QUERIES = {
    "sources": "SELECT to_jsonb(t) FROM public.sources t ORDER BY id LIMIT 101",
    "documents": "SELECT to_jsonb(t) FROM public.documents t ORDER BY id LIMIT 201",
    "cves": "SELECT to_jsonb(t) FROM public.cves t ORDER BY cve_id LIMIT 501",
    "cve_documents": "SELECT to_jsonb(t) FROM public.cve_documents t ORDER BY cve_id,document_id LIMIT 5001",
}
_LIMITS = {"sources": 100, "documents": 200, "cves": 500, "cve_documents": 5000}
_INDEX_FIELDS = frozenset({"index_status", "chunk_count", "indexed_at", "index_error"})
_ACCEPTED_KEYS = (
    "a_delivery_versions",
    "a_cve_delivery_versions",
    "a_kev_check_heads",
    "a_kev_check_receipts",
    "a_approved_dataset_adoptions",
)
_DATES = {
    "last_run_at",
    "created_at",
    "published_at",
    "modified_at",
    "enriched_at",
    "indexed_at",
    "ingested_at",
    "kev_checked_at",
    "epss_checked_at",
}


class AdoptionPlan(FactModel):
    adoption_id: UUID
    prepared_at: AwareDatetime
    database_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    identities: tuple[str, ...] = Field(min_length=1, max_length=500)
    approved_package_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    business_snapshot_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved_facts_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    execution_snapshot_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_serializer(mode="wrap")
    def preserve_legacy(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if self.approved_facts_sha256 is None and self.execution_snapshot_sha256 is None:
            value.pop("approved_facts_sha256", None)
            value.pop("execution_snapshot_sha256", None)
        return value

    @model_validator(mode="after")
    def scope(self) -> AdoptionPlan:
        if (self.approved_facts_sha256 is None) != (self.execution_snapshot_sha256 is None):
            raise ValueError("indexed acceptance requires both fact and execution fingerprints")
        if tuple(sorted(set(self.identities))) != self.identities or any(
            re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identity) is None for identity in self.identities
        ):
            raise ValueError("sorted unique approved dossier scope required")
        return self


def business_fingerprint(rows: dict[str, Any], *, accepted_source: str | None = None) -> str:
    if set(rows) != set(_QUERIES):
        raise ValueError("complete four-table snapshot required")
    normalized: dict[str, Any] = {}
    for table, entries in rows.items():
        if not isinstance(entries, list) or len(entries) > _LIMITS[table]:
            raise ValueError("approved snapshot table budget exceeded")
        cleaned = []
        for entry in entries:
            row = dict(entry)
            for field in _DATES & row.keys():
                if row[field] is not None:
                    stamp = datetime.fromisoformat(row[field]) if isinstance(row[field], str) else row[field]
                    if not isinstance(stamp, datetime) or stamp.tzinfo is None:
                        raise ValueError("snapshot dates require known timezone")
                    row[field] = stamp.astimezone(UTC).isoformat()
            if table == "sources" and row["id"] == accepted_source:
                row["cursor"] = {k: v for k, v in (row["cursor"] or {}).items() if k not in _ACCEPTED_KEYS}
            cleaned.append(row)
        keys = (
            ("cve_id", "document_id")
            if table == "cve_documents"
            else ("cve_id",)
            if table == "cves"
            else ("id",)
        )
        normalized[table] = sorted(cleaned, key=lambda r: tuple(r[k] for k in keys))
    return fingerprint(normalized)


def _approved_facts_fingerprint(rows: dict[str, Any], *, accepted_source: str | None = None) -> str:
    # Full validation is retained, including dates/budgets. Only these four
    # top-level document columns belong to C index execution, never meta/revision.
    business_fingerprint(rows, accepted_source=accepted_source)
    facts = dict(rows)
    documents = []
    for entry in rows["documents"]:
        if not _INDEX_FIELDS <= entry.keys():
            raise ValueError("indexed baseline requires complete C index columns")
        if not isinstance(entry["index_status"], str) or entry["index_status"] not in {
            "pending",
            "indexed",
            "skipped",
            "failed",
        }:
            raise ValueError("invalid C index status")
        count = entry["chunk_count"]
        if type(count) is not int or not 0 <= count <= 2147483647:
            raise ValueError("invalid C chunk count")
        if entry["index_error"] is not None and not isinstance(entry["index_error"], str):
            raise ValueError("invalid C index error")
        documents.append({key: value for key, value in entry.items() if key not in _INDEX_FIELDS})
    facts["documents"] = documents
    return business_fingerprint(facts, accepted_source=accepted_source)


def _verify_execution_snapshot(
    rows: dict[str, Any], *, plan: AdoptionPlan, accepted_source: str | None = None
) -> bool:
    expected = plan.execution_snapshot_sha256 or plan.business_snapshot_sha256
    if business_fingerprint(rows, accepted_source=accepted_source) != expected:
        return False
    return (
        plan.approved_facts_sha256 is None
        or _approved_facts_fingerprint(rows, accepted_source=accepted_source) == plan.approved_facts_sha256
    )


async def _read(session: Any) -> dict[str, Any]:
    restricted = (
        await session.execute(
            text(
                "SELECT bool_or(relrowsecurity) FROM pg_class WHERE oid IN "
                "('public.sources'::regclass,'public.documents'::regclass,'public.cves'::regclass,'public.cve_documents'::regclass)"
            )
        )
    ).scalar_one()
    if restricted:
        raise PermissionError("approved baseline requires complete visible four tables")
    await session.execute(text("SET LOCAL TIME ZONE 'UTC'"))
    rows = {}
    for name, query in _QUERIES.items():
        rows[name] = list((await session.execute(text(query))).scalars().all())
    business_fingerprint(rows)
    return rows


async def prepare_adoption(
    session: Any,
    *,
    database_fingerprint: str,
    source_id: str,
    identities: tuple[str, ...],
    approved_package_sha256: str,
    approved_rows: dict[str, Any],
) -> AdoptionPlan:
    return await _prepare_adoption(
        session,
        database_fingerprint=database_fingerprint,
        source_id=source_id,
        identities=identities,
        approved_package_sha256=approved_package_sha256,
        approved_rows=approved_rows,
        accept_index_state=False,
    )


async def prepare_indexed_adoption(
    session: Any,
    *,
    database_fingerprint: str,
    source_id: str,
    identities: tuple[str, ...],
    approved_package_sha256: str,
    approved_rows: dict[str, Any],
    indexer_quiescent: bool = False,
) -> AdoptionPlan:
    """Explicit maintenance-window preparation; no indexing or write permission.

    The trusted caller must actually stop index writers and keep them stopped.
    A boolean or a matching snapshot is not an online lock/fencing mechanism.
    """
    if indexer_quiescent is not True:
        raise PermissionError("indexed acceptance requires verified indexer quiescence")
    return await _prepare_adoption(
        session,
        database_fingerprint=database_fingerprint,
        source_id=source_id,
        identities=identities,
        approved_package_sha256=approved_package_sha256,
        approved_rows=approved_rows,
        accept_index_state=True,
    )


async def _prepare_adoption(
    session: Any,
    *,
    database_fingerprint: str,
    source_id: str,
    identities: tuple[str, ...],
    approved_package_sha256: str,
    approved_rows: dict[str, Any],
    accept_index_state: bool,
) -> AdoptionPlan:
    # Do not allow a caller's mutable baseline to change during database awaits.
    approved_rows = deepcopy(approved_rows)
    settings = (
        await session.execute(
            text("SELECT current_setting('transaction_read_only'),current_setting('transaction_isolation')")
        )
    ).one()
    if tuple(settings) != ("on", "repeatable read"):
        raise PermissionError("read-only repeatable-read baseline preparation required")
    plan = AdoptionPlan(
        adoption_id=uuid4(),
        prepared_at=datetime.now(UTC),
        database_fingerprint=database_fingerprint,
        source_id=source_id,
        identities=identities,
        approved_package_sha256=approved_package_sha256,
        business_snapshot_sha256=business_fingerprint(approved_rows),
    )
    if set(plan.identities) - {r["cve_id"] for r in approved_rows["cves"]}:
        raise ValueError("approved dossier scope missing from complete baseline")
    actual = await _read(session)
    if accept_index_state:
        facts_sha256 = _approved_facts_fingerprint(approved_rows)
        if _approved_facts_fingerprint(actual) != facts_sha256:
            raise ValueError("actual four-table facts differ from approved baseline")
        return AdoptionPlan.model_validate(
            {
                **plan.model_dump(),
                "approved_facts_sha256": facts_sha256,
                "execution_snapshot_sha256": business_fingerprint(actual),
            }
        )
    if business_fingerprint(actual) != plan.business_snapshot_sha256:
        raise ValueError("actual four-table dataset differs from approved baseline")
    return plan


async def apply_adoption(
    session: Any,
    *,
    plan: AdoptionPlan,
    expected_sha256: str,
    target_fingerprint: str,
    source_id: str,
    records: tuple[ResolvedCve, ...],
    receipt: KevCheckReceipt,
) -> None:
    """Original writer owns gate/permissions/transaction; new acceptance, not past ingestion."""
    plan = AdoptionPlan.model_validate_json(plan.model_dump_json())
    receipt = KevCheckReceipt.model_validate(receipt.model_dump())
    digest = fingerprint(plan.model_dump(mode="json"))
    age = (datetime.now(UTC) - plan.prepared_at).total_seconds()
    if digest != expected_sha256 or not 0 <= age <= 300:
        raise PermissionError("approved baseline plan changed or expired")
    ids = tuple(sorted(r.cve_id for r in records))
    if (
        target_fingerprint != plan.database_fingerprint
        or source_id != plan.source_id
        or ids != plan.identities
        or set(receipt.members) != set(ids)
    ):
        raise PermissionError("approved baseline target/scope differs")
    await session.execute(text("SELECT id FROM public.sources WHERE id=:id FOR UPDATE"), {"id": source_id})
    await session.execute(
        text(
            "SELECT cve_id FROM public.cves WHERE cve_id=ANY(CAST(:ids AS text[])) ORDER BY cve_id FOR UPDATE"
        ),
        {"ids": list(ids)},
    )
    actual = await _read(session)
    sources = {row["id"]: row for row in actual["sources"]}
    if source_id not in sources:
        raise ValueError("explicit existing approved source required")
    cursor = dict(sources[source_id]["cursor"] or {})
    journal = dict(cursor.get("a_approved_dataset_adoptions", {}))
    key = str(plan.adoption_id)
    if key in journal:
        if journal[key]["plan_sha256"] != digest:
            raise ValueError("baseline acceptance ID reused with other content")
        await verify_business_preserved(session, plan=plan)
        return
    if any(k in cursor for k in _ACCEPTED_KEYS):
        raise ValueError("existing online history cannot be overwritten by offline acceptance")
    if not _verify_execution_snapshot(actual, plan=plan):
        raise ValueError("approved dataset changed before acceptance")
    dossiers = {row["cve_id"]: row for row in actual["cves"]}
    states, heads = {}, {}
    for record in sorted(records, key=lambda r: r.cve_id):
        state = advance_cve(None, record)
        row = dossiers[record.cve_id]
        verify_projection(row, state=state)
        kev = [
            a
            for a in record.assertions
            if a.fact.authority == "KEV"
            and a.evidence.raw_sha256 == receipt.raw_sha256
            and a.fact.kev_catalog_version == receipt.catalog_version
            and a.fact.kev_released_at == receipt.catalog_released_at
        ]
        if (
            len(kev) != 1
            or row["kev_listed"] != receipt.members[record.cve_id]
            or datetime.fromisoformat(row["kev_checked_at"]) != receipt.checked_at
        ):
            raise ValueError("approved historical check lacks matching catalog/member/time")
        states[record.cve_id] = state.model_dump(mode="json")
        heads[record.cve_id] = {
            "check_id": str(receipt.check_id),
            "checked_at": receipt.checked_at.isoformat(),
            "raw_sha256": receipt.raw_sha256,
            "catalog_version": receipt.catalog_version,
            "catalog_released_at": receipt.catalog_released_at.isoformat(),
            "member": row["kev_listed"],
        }
    receipt_sha = hashlib.sha256(
        json.dumps(receipt.model_dump(mode="json"), sort_keys=True).encode()
    ).hexdigest()
    journal[key] = {
        "plan_sha256": digest,
        "approved_package_sha256": plan.approved_package_sha256,
        "business_snapshot_sha256": plan.business_snapshot_sha256,
        "accepted_at": datetime.now(UTC).isoformat(),
        "mode": "explicit_approved_offline_baseline",
    }
    if plan.execution_snapshot_sha256 is not None:
        journal[key].update(
            mode="explicit_approved_indexed_baseline",
            approved_facts_sha256=plan.approved_facts_sha256,
            execution_snapshot_sha256=plan.execution_snapshot_sha256,
        )
    cursor.update(
        a_cve_delivery_versions=states,
        a_kev_check_heads=heads,
        a_kev_check_receipts={str(receipt.check_id): receipt_sha},
        a_approved_dataset_adoptions=journal,
    )
    fingerprint(cursor)
    await session.execute(
        text("UPDATE public.sources SET cursor=CAST(:cursor AS jsonb) WHERE id=:id"),
        {"cursor": json.dumps(cursor), "id": source_id},
    )


def verify_projection(row: dict[str, Any], *, state: CveVersionState) -> None:
    # A saved Job's Any projection holds JSON timestamp text. Recompute typed
    # facts exactly as the original writer does, not Z/+00:00 string equality.
    for field, value in state_resolution(state).c_projection.items():
        current = row.get(field)
        if isinstance(value, datetime) and isinstance(current, str):
            current = datetime.fromisoformat(current)
        if current != value:
            raise ValueError("approved business field differs from evidence-bearing projection")


async def verify_business_preserved(session: Any, *, plan: AdoptionPlan) -> None:
    plan = AdoptionPlan.model_validate_json(plan.model_dump_json())
    if not _verify_execution_snapshot(await _read(session), plan=plan, accepted_source=plan.source_id):
        raise ValueError("acceptance altered an approved fact/source/evidence/unknown field")

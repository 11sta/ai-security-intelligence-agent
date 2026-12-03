"""C four-table projection writer, opt-in and not wired to the worker CLI.

This is a downstream delivery transaction, not a replacement of the A evidence,
source-record/outbox state machine. No schema creation, reset, C indexing or Qdrant.
Concurrent writers and permissions MUST be verified on isolated PG before release.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import (
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)
from sqlalchemy import delete, func, select, text
from sqlalchemy.engine import URL, make_url

from pipeline.adoption import AdoptionPlan, apply_adoption, verify_business_preserved
from pipeline.contracts import DocType, DocumentFact, FactModel, document_projection, web_url
from pipeline.enrich.cpe_migration import CpeMigrationApproval, validate_cpe_migration
from pipeline.enrich.cve import source_version_order
from pipeline.enrich.increment import CveVersionState, advance_cve, state_resolution
from pipeline.enrich.kev_check import KevCheckReceipt
from pipeline.enrich.reparse import correct_fixed_derivation, state_digest
from pipeline.enrich.resolver import ResolvedCve, resolve_cve
from pipeline.handover import HandoverPlan, apply_handover
from pipeline.kev_check_delivery import apply_kev_check, require_kev_check_column
from pipeline.provenance_correction import ProvenanceCorrectionPlan, apply_provenance_correction


class SourceFact(FactModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    name: str = Field(min_length=1, max_length=255)
    kind: Literal["rss", "api", "html"]
    category: DocType
    base_url: str = Field(min_length=1, max_length=4096)

    @model_validator(mode="after")
    def reference(self) -> SourceFact:
        web_url(self.base_url)
        if not self.name.strip() or "\x00" in self.name:
            raise ValueError("blank or NUL source name")
        return self


class DeliveryBatch(FactModel):
    source: SourceFact
    documents: tuple[DocumentFact, ...] = Field(default=(), max_length=200)
    cves: tuple[ResolvedCve, ...] = Field(default=(), max_length=500)
    kev_check: KevCheckReceipt | None = None

    @model_serializer(mode="wrap")
    def preserve_legacy(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if self.kev_check is None:
            value.pop("kev_check", None)
        return value

    @model_validator(mode="after")
    def unique_scope(self) -> DeliveryBatch:
        self.validate_scope()
        return self

    def validate_scope(self) -> None:
        """Shared scope checks for construction and copied-batch preflight."""
        if any(doc.evidence.source_id != self.source.id for doc in self.documents):
            raise ValueError("document/source identity mismatch")
        if len({doc.external_id for doc in self.documents}) != len(self.documents):
            raise ValueError("duplicate source-local document identity")
        if len({cve.cve_id for cve in self.cves}) != len(self.cves):
            raise ValueError("duplicate CVE identity")
        if self.kev_check is not None:
            if set(self.kev_check.members) != {c.cve_id for c in self.cves}:
                raise ValueError("KEV receipt scope differs from delivery dossiers")
            for cve in self.cves:
                if not any(
                    a.fact.authority == "KEV"
                    and a.evidence.raw_sha256 == self.kev_check.raw_sha256
                    and a.fact.kev_listed == self.kev_check.members[cve.cve_id]
                    and a.fact.kev_catalog_version == self.kev_check.catalog_version
                    and a.fact.kev_released_at == self.kev_check.catalog_released_at
                    for a in cve.assertions
                ):
                    raise ValueError("KEV receipt differs from source assertions")


class WritePermit(FactModel):
    """Trusted operator configuration, never inferred from upstream data or an LLM.

    Creating a permit is NOT itself human approval. The caller must verify the
    approval and quiescence out of band; there is deliberately no CLI to do this.
    """

    approved: bool = Field(default=False, strict=True)
    approved_batch_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    database_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    indexer_quiescent: bool = False
    cve_reparse_states: dict[str, str] = Field(default_factory=dict)
    cpe_policy_migrations: dict[str, CpeMigrationApproval] = Field(default_factory=dict)
    handover_plan: HandoverPlan | None = None
    handover_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    adoption_plan: AdoptionPlan | None = None
    adoption_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    provenance_plan: ProvenanceCorrectionPlan | None = None
    provenance_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_serializer(mode="wrap")
    def preserve_legacy_permit(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        value: dict[str, Any] = handler(self)
        if not self.cpe_policy_migrations:
            value.pop("cpe_policy_migrations", None)
        if self.handover_plan is None and self.handover_sha256 is None:
            value.pop("handover_plan", None)
            value.pop("handover_sha256", None)
        if self.adoption_plan is None and self.adoption_sha256 is None:
            value.pop("adoption_plan", None)
            value.pop("adoption_sha256", None)
        if self.provenance_plan is None and self.provenance_sha256 is None:
            value.pop("provenance_plan", None)
            value.pop("provenance_sha256", None)
        return value

    @field_validator("cpe_policy_migrations")
    @classmethod
    def cpe_migration_scope(cls, value: dict[str, CpeMigrationApproval]) -> dict[str, CpeMigrationApproval]:
        if len(value) > 500 or any(identity != item.plan.cve_id for identity, item in value.items()):
            raise ValueError("CPE migration identity/scope differs")
        return value

    @field_validator("cve_reparse_states")
    @classmethod
    def correction_scope(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 500 or any(
            re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identity) is None
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            for identity, digest in value.items()
        ):
            raise ValueError("invalid bounded CVE correction state fingerprints")
        return value


def batch_digest(batch: DeliveryBatch) -> str:
    encoded = json.dumps(
        batch.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
    if len(encoded) > 32_000_000:
        raise ValueError("delivery batch exceeds serialized byte budget")
    return hashlib.sha256(encoded).hexdigest()


def database_fingerprint(url: str | URL) -> str:
    parsed = make_url(url)
    if (
        parsed.drivername != "postgresql+asyncpg"
        or not parsed.host
        or not parsed.database
        or not parsed.username
        or not parsed.password
    ):
        raise ValueError("explicit complete C async PostgreSQL configuration required")
    # Identity does not include the secret; neither URL nor credentials are logged.
    identity = [
        parsed.drivername,
        parsed.host,
        parsed.port or 5432,
        parsed.database,
        parsed.username,
    ]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()


def prepare_delivery(batch: DeliveryBatch) -> dict[str, Any]:
    """Pure preflight; C names/types only, no DB and no authority to ingest."""
    # Validate the new receipt without serializing existing facts first: JSON
    # serialization can normalize invalid copied values before their validators
    # see them (for example an EPSS boolean becoming a numeric score).
    if batch.kev_check is not None:
        receipt = KevCheckReceipt.model_validate(batch.kev_check.model_dump())
        batch = batch.model_copy(update={"kev_check": receipt})
    batch.validate_scope()
    documents = [document_projection(doc) for doc in batch.documents]
    if len({doc["content_hash"] for doc in documents}) != len(documents):
        raise ValueError("C global body hash collision; retain evidence, do not salt hashes")
    if any(doc.synthetic for doc in batch.documents):
        raise ValueError("synthetic evidence forbidden in real C delivery")
    cves = []
    for record in batch.cves:
        # Recompute projections, do not trust an editable dict to smuggle fields.
        resolved = resolve_cve(record.assertions, epss=record.epss, epss_evidence=record.epss_evidence)
        # A retained/revalidated batch uses JSON timestamps inside this Any
        # dictionary. Compare canonical JSON forms, then send the recomputed
        # typed datetime values to the actual C ORM.
        if resolved.model_dump(mode="json")["c_projection"] != record.model_dump(mode="json")["c_projection"]:
            raise ValueError("CVE projection differs from retained assertions")
        cves.append(resolved.c_projection)
    return {
        "source": batch.source.model_dump(mode="json"),
        "documents": documents,
        "cves": cves,
        "batch_sha256": batch_digest(batch),
        "database_written": False,
        "limitations": [
            "C KEV default false cannot express unchecked",
            "EPSS fields are nullable; zero is valid and absent facts are not projected",
            "updates need C indexer quiescence",
        ],
    }


async def write_batch(batch: DeliveryBatch, *, permit: WritePermit) -> dict[str, int]:
    """One shared.db transaction. Default permit refuses before C imports/connection.

    Lock order: transaction-wide A-delivery try advisory gate, source, documents
    sorted by external ID, CVEs sorted by ID, links. No network within transaction.
    The gate serializes this writer only, NOT C indexers/other write clients.
    lock_timeout=2s, statement_timeout=15s; busy/any exception rolls back all writes.
    """
    if not permit.approved:
        raise PermissionError("real ingestion disabled; verified manual approval required")
    # Reject unchecked copied facts before the defensive serialization snapshot.
    prepare_delivery(batch)
    # Snapshot nested mutable data before awaiting; callers cannot alter an approved
    # payload during the transaction simply by changing an inner dict/list.
    batch = DeliveryBatch.model_validate_json(batch.model_dump_json())
    permit = WritePermit.model_validate_json(permit.model_dump_json())
    if set(permit.cve_reparse_states) - {c.cve_id for c in batch.cves}:
        raise ValueError("correction scope differs from approved batch")
    if set(permit.cpe_policy_migrations) - {c.cve_id for c in batch.cves}:
        raise ValueError("CPE migration scope differs from approved batch")
    if permit.cpe_policy_migrations and (
        permit.cve_reparse_states
        or permit.provenance_plan is not None
        or permit.handover_plan is not None
        or permit.adoption_plan is not None
    ):
        raise PermissionError("CPE migration cannot combine with other correction modes")
    if (permit.handover_plan is None) != (permit.handover_sha256 is None):
        raise ValueError("handover requires both explicit plan and approval fingerprint")
    if (permit.adoption_plan is None) != (permit.adoption_sha256 is None):
        raise ValueError("offline acceptance requires explicit plan and approval fingerprint")
    if (permit.provenance_plan is None) != (permit.provenance_sha256 is None):
        raise ValueError("provenance correction requires explicit plan and approval fingerprint")
    if permit.provenance_plan is not None and (
        not batch.documents
        or batch.kev_check is not None
        or permit.cve_reparse_states
        or permit.handover_plan is not None
        or permit.adoption_plan is not None
    ):
        raise PermissionError("provenance correction is document-only, without other write modes")
    if permit.adoption_plan is not None and (
        batch.documents
        or batch.kev_check is None
        or permit.handover_plan is not None
        or permit.cve_reparse_states
        or not permit.indexer_quiescent
    ):
        raise PermissionError("offline acceptance is exclusive, CVE-only and check-bound/quiescent")
    if permit.handover_plan is not None and (
        batch.documents or permit.cve_reparse_states or not permit.indexer_quiescent
    ):
        raise PermissionError("handover is CVE-only, quiescent, without derivation corrections")
    plan = prepare_delivery(batch)
    if plan["batch_sha256"] != permit.approved_batch_sha256:
        raise PermissionError("approval does not cover this exact delivery batch")
    url = os.environ.get("DATABASE_URL")
    if not url or database_fingerprint(url) != permit.database_fingerprint:
        raise PermissionError("explicit approved target database required; no sample defaults")
    if os.environ.get("SQL_ECHO", "false").lower() != "false":
        raise PermissionError("SQL echo forbidden for evidence-bearing ingestion")
    # Lazy imports resolve to the actual C checkout, never local copies of models.
    models = importlib.import_module("shared.models")
    database = importlib.import_module("shared.db")
    if database_fingerprint(database.build_database_url()) != permit.database_fingerprint:
        raise PermissionError("C shared session target differs from approved configuration")
    engine = database.get_engine()
    if engine.echo or database_fingerprint(engine.url) != permit.database_fingerprint:
        raise PermissionError("cached C engine differs or exposes SQL parameters")
    counts = {"inserted": 0, "updated": 0, "unchanged": 0, "stale": 0}
    # Existing unprefixed fields retain document-only semantics for old callers.
    counts.update(cve_inserted=0, cve_updated=0, cve_unchanged=0, cve_stale=0)
    async with database.session_scope() as session:
        # Parameterless static SQL; table values below use SQLAlchemy bind parameters.
        await session.execute(text("SET LOCAL lock_timeout = '2s'"))
        await session.execute(text("SET LOCAL statement_timeout = '15s'"))
        await session.execute(text("SET LOCAL search_path = pg_catalog, public, pg_temp"))
        role = (
            await session.execute(
                text(
                    "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles "
                    "WHERE rolname = current_user"
                )
            )
        ).one()
        if any(role):
            raise PermissionError("C delivery role must not have administrative privileges")
        can_create = (
            await session.execute(text("SELECT has_schema_privilege(current_user,'public','CREATE')"))
        ).scalar_one()
        if can_create:
            raise PermissionError("C delivery role must not be able to create shared objects")
        extra_writes = (
            await session.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname NOT IN ('pg_catalog','information_schema') "
                    "AND c.relkind IN ('r','p','v','m','f') AND NOT (n.nspname='public' "
                    "AND c.relname IN ('sources','documents','cves','cve_documents')) "
                    "AND (has_any_column_privilege(current_user,c.oid,'INSERT') "
                    "OR has_any_column_privilege(current_user,c.oid,'UPDATE') "
                    "OR has_table_privilege(current_user,c.oid,'DELETE') "
                    "OR has_table_privilege(current_user,c.oid,'TRUNCATE')))"
                )
            )
        ).scalar_one()
        if extra_writes:
            raise PermissionError("C delivery role has writes outside the four-table scope")
        if batch.kev_check is not None:
            await require_kev_check_column(session)
        gate = (await session.execute(text("SELECT pg_try_advisory_xact_lock(1095780695, 1)"))).scalar_one()
        if not gate:
            raise RuntimeError("C delivery busy; no retry and no cursor advancement")
        if permit.handover_plan is not None:
            await apply_handover(
                session,
                plan=permit.handover_plan,
                expected_sha256=permit.handover_sha256 or "",
                target_fingerprint=permit.database_fingerprint,
                destination_source=batch.source.id,
                identities=tuple(c.cve_id for c in batch.cves),
            )
        if permit.adoption_plan is not None and batch.kev_check is not None:
            await apply_adoption(
                session,
                plan=permit.adoption_plan,
                expected_sha256=permit.adoption_sha256 or "",
                target_fingerprint=permit.database_fingerprint,
                source_id=batch.source.id,
                records=batch.cves,
                receipt=batch.kev_check,
            )
        if permit.provenance_plan is None:
            await _check_cve_channel(
                session, source_id=batch.source.id, identities=tuple(c.cve_id for c in batch.cves)
            )
        source = (
            await session.execute(
                select(models.Source).where(models.Source.id == batch.source.id).with_for_update()
            )
        ).scalar_one_or_none()
        if source is None:
            if permit.provenance_plan is not None:
                raise ValueError("existing correction source required")
            source = models.Source(**plan["source"], enabled=False, cursor={}, parser_config={})
            session.add(source)
            await session.flush()
        elif any(getattr(source, key) != value for key, value in plan["source"].items()):
            raise ValueError("existing C source identity differs; coordination required")
        if permit.provenance_plan is not None:
            counts.update(
                await apply_provenance_correction(
                    session,
                    source=source,
                    plan=permit.provenance_plan,
                    expected_sha256=permit.provenance_sha256 or "",
                    database_fingerprint=permit.database_fingerprint,
                    batch_sha256=plan["batch_sha256"],
                    projections=plan["documents"],
                )
            )
            return counts
        cursor = dict(source.cursor or {})
        watermarks = dict(cursor.get("a_delivery_versions", {}))
        for projection in sorted(plan["documents"], key=lambda value: value["external_id"]):
            key = projection["external_id"]
            watermark = watermarks.get(key)
            if watermark is not None and not isinstance(watermark, dict):
                raise ValueError("invalid C source delivery version state")
            action = await _document(session, models, projection, permit, counts, watermark=watermark)
            new, old = _version(projection), _version({"meta": watermark or {}})
            if action != "stale" and new is not None and (old is None or new > old):
                watermarks[key] = {
                    "source_modified_at": projection["meta"]["source_modified_at"],
                    "content_hash": projection["content_hash"],
                }
        cve_versions = dict(cursor.get("a_cve_delivery_versions", {}))
        correction_history = dict(cursor.get("a_cve_derivation_corrections", {}))
        migration_history = dict(cursor.get("a_cpe_policy_migrations", {}))
        records = {record.cve_id: record for record in batch.cves}
        cve_actions: dict[str, str] = {}
        for projection in sorted(plan["cves"], key=lambda value: value["cve_id"]):
            identity = projection["cve_id"]
            stored_state = cve_versions.get(identity)
            previous = CveVersionState.model_validate(stored_state) if stored_state is not None else None
            correction_hash = permit.cve_reparse_states.get(identity)
            migration = permit.cpe_policy_migrations.get(identity)
            if migration is not None:
                if previous is None:
                    raise ValueError("CPE migration requires existing accepted source state")
                history = migration_history.get(identity, [])
                if not isinstance(history, list) or len(history) > 100:
                    raise ValueError("invalid CPE migration history; retain evidence")
                matching = [h for h in history if h.get("plan_sha256") == migration.plan_sha256]
                if len(matching) > 1:
                    raise ValueError("duplicate CPE migration history")
                if matching:
                    entry = matching[0]
                    baseline = CveVersionState.model_validate(entry["previous"])
                    validate_cpe_migration(baseline, migration)
                    if (
                        entry["batch_sha256"] != plan["batch_sha256"]
                        or entry["previous_sha256"] != migration.plan.previous_state_sha256
                        or entry["migrated_sha256"] != migration.plan.proposed_state_sha256
                    ):
                        raise ValueError("accepted CPE migration history differs from approval")
                    advanced = advance_cve(previous, records[identity])
                else:
                    if len(history) >= 100:
                        raise ValueError("CPE migration history budget exceeded; retain evidence")
                    migrated = validate_cpe_migration(previous, migration)
                    advanced = advance_cve(migrated, records[identity])
                    migration_history[identity] = [
                        *history,
                        {
                            "plan_sha256": migration.plan_sha256,
                            "previous": previous.model_dump(mode="json"),
                            "previous_sha256": migration.plan.previous_state_sha256,
                            "migrated_sha256": migration.plan.proposed_state_sha256,
                            "accepted_sha256": state_digest(advanced),
                            "batch_sha256": plan["batch_sha256"],
                            "applied_at": datetime.now(UTC).isoformat(),
                            "rule": "cpe-applicability-v1",
                        },
                    ]
            elif correction_hash is not None:
                if previous is None:
                    raise ValueError("correction requires existing accepted source state")
                advanced = correct_fixed_derivation(
                    previous, records[identity], expected_sha256=correction_hash
                )
                history = list(correction_history.get(identity, []))
                if len(history) >= 100:
                    raise ValueError("correction history budget exceeded; retain evidence")
                history.append(
                    {
                        "previous": previous.model_dump(mode="json"),
                        "previous_sha256": correction_hash,
                        "new_sha256": state_digest(advanced),
                        "batch_sha256": plan["batch_sha256"],
                        "applied_at": datetime.now(UTC).isoformat(),
                        "rule": "cna-fixed-statement-v1",
                    }
                )
                correction_history[identity] = history
            else:
                advanced = advance_cve(previous, records[identity])
            effective = state_resolution(advanced).c_projection
            action = await _cve(
                session,
                models,
                effective,
                previous=previous,
                refresh_missing_time=correction_hash is not None,
            )
            if action == "unchanged" and previous is not None and advanced == previous:
                heads = {(a.fact.authority, a.evidence.source_id): a for a in previous.assertions}
                if all(
                    (accepted_head := heads.get((a.fact.authority, a.evidence.source_id))) is not None
                    and (accepted_time := source_version_order(accepted_head.fact)) is not None
                    and (incoming_time := source_version_order(a.fact)) is not None
                    and incoming_time < accepted_time
                    for a in records[identity].assertions
                ):
                    action = "stale"
            counts["cve_" + action] += 1
            cve_actions[identity] = action
            if action != "stale":
                cve_versions[identity] = advanced.model_dump(mode="json")
        await session.flush()
        if batch.kev_check is not None:
            refreshed = await apply_kev_check(
                session, receipt=batch.kev_check, cursor=cursor, cve_states=cve_versions
            )
            for identity in refreshed:
                if cve_actions[identity] == "unchanged":
                    counts["cve_unchanged"] -= 1
                    counts["cve_updated"] += 1
        await session.flush()
        for projection in plan["documents"]:
            # Older deliveries skipped above must not attach their old CVE IDs.
            stored = (
                await session.execute(
                    select(models.Document).where(
                        models.Document.source_id == projection["source_id"],
                        models.Document.external_id == projection["external_id"],
                    )
                )
            ).scalar_one()
            old_links = (
                (
                    await session.execute(
                        select(models.CveDocument.cve_id).where(models.CveDocument.document_id == stored.id)
                    )
                )
                .scalars()
                .all()
            )
            removed = sorted(set(old_links) - set(stored.cve_ids))
            if removed:
                await session.execute(
                    delete(models.CveDocument).where(
                        models.CveDocument.document_id == stored.id,
                        models.CveDocument.cve_id.in_(removed),
                    )
                )
                await session.flush()
                for cve_id in removed:
                    await _recount(session, models, cve_id)
            for cve_id in stored.cve_ids:
                await _link(session, models, cve_id, stored.id)
        await session.flush()
        source.doc_count = (
            await session.execute(
                select(func.count())
                .select_from(models.Document)
                .where(models.Document.source_id == source.id)
            )
        ).scalar_one()
        if len(watermarks) > 50000 or len(json.dumps(watermarks).encode()) > 8_000_000:
            raise ValueError("delivery watermark budget exceeded; do not discard old versions")
        cursor["a_delivery_versions"] = watermarks
        cursor["a_cve_delivery_versions"] = cve_versions
        if correction_history:
            cursor["a_cve_derivation_corrections"] = correction_history
        if migration_history:
            cursor["a_cpe_policy_migrations"] = migration_history
        if len(cve_versions) > 50000 or len(json.dumps(cursor).encode()) > 8_000_000:
            raise ValueError("CVE delivery version budget exceeded; retain prior versions")
        source.cursor = cursor
        if permit.adoption_plan is not None:
            await session.flush()
            await verify_business_preserved(session, plan=permit.adoption_plan)
        # This is A-owned downstream delivery state within C's existing JSON
        # cursor. It is not the A observed/committed processing cursor. Keep
        # advance and all four-table writes in the same shared transaction.
    return counts


def _version(projection: dict) -> datetime | None:
    value = projection.get("meta", {}).get("source_modified_at")
    parsed = datetime.fromisoformat(value) if value else None
    if parsed is not None and parsed.tzinfo is None:
        raise ValueError("stored source version lacks timezone")
    return parsed


def _equal(field: str, current: Any, incoming: Any) -> bool:
    numeric = {"cvss_score", "epss_score", "epss_percentile"}
    if field in numeric and current is not None and incoming is not None:
        return Decimal(str(current)) == Decimal(str(incoming))
    if field == "epss_score_date" and current is not None and incoming is not None:
        # incoming is a datetime.date; current may be date or datetime from the column.
        cur = current.date() if isinstance(current, datetime) else current
        inc = incoming.date() if isinstance(incoming, datetime) else incoming
        return cur == inc
    return bool(current == incoming)


async def _document(
    session: Any,
    models: Any,
    projection: dict,
    permit: WritePermit,
    counts: dict[str, int],
    *,
    watermark: dict | None = None,
) -> str:
    current = (
        await session.execute(
            select(models.Document)
            .where(
                models.Document.source_id == projection["source_id"],
                models.Document.external_id == projection["external_id"],
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if current is not None:
        old_versions = [
            stamp
            for stamp in (_version({"meta": current.meta}), _version({"meta": watermark or {}}))
            if stamp is not None
        ]
        old = max(old_versions, default=None)
        new = _version(projection)
        if old is not None and new is not None and new < old:
            counts["stale"] += 1
            return "stale"
        if current.content_hash == projection["content_hash"]:
            counts["unchanged"] += 1  # Document no-op; retain newer delivery watermark separately.
            return "unchanged"
        if old is None or new is None or old == new:
            raise ValueError("changed body has missing/conflicting source version; review required")
    elif watermark is not None:
        raise ValueError("previously delivered C document disappeared; explicit recovery required")
    collision = (
        await session.execute(
            select(models.Document.id).where(models.Document.content_hash == projection["content_hash"])
        )
    ).scalar_one_or_none()
    if collision is not None:
        raise ValueError("global C content hash conflict; retain alternate-source evidence")
    if current is None:
        session.add(models.Document(**projection, revision=1, index_status="pending"))
        counts["inserted"] += 1
        await session.flush()
        return "inserted"
    if not permit.indexer_quiescent:
        raise PermissionError("C indexer revision race: changed body requires verified quiescence")
    for field, value in projection.items():
        if field != "id":
            setattr(current, field, value)
    current.revision += 1
    current.index_status = "pending"
    # chunk_count/index_error/indexed_at/chunks/Qdrant remain C-owned.
    counts["updated"] += 1
    await session.flush()
    return "updated"


async def _check_cve_channel(session: Any, *, source_id: str, identities: tuple[str, ...]) -> None:
    """Refuse foreign claims under the delivery gate, before any writes.

    Return at most one identity, not unbounded source cursors. Existing SELECT
    on sources suffices; RLS must not hide a previously accepted ledger. The
    transaction gate coordinates this writer, not unrelated external clients.
    A claim with a NULL/broken state still forbids automatic takeover.
    """
    if not identities:
        return
    restricted = (
        await session.execute(
            text("SELECT relrowsecurity FROM pg_class WHERE oid='public.sources'::regclass")
        )
    ).scalar_one()
    if restricted:
        raise PermissionError("CVE channel protection requires sources without row security")
    owner = (
        await session.execute(
            text(
                "SELECT id FROM public.sources WHERE id <> :source_id "
                "AND (cursor -> 'a_cve_delivery_versions') ?| CAST(:cve_ids AS text[]) LIMIT 1"
            ),
            {"source_id": source_id, "cve_ids": list(identities)},
        )
    ).scalar_one_or_none()
    if owner is not None:
        raise ValueError("CVE has another delivery channel claim; explicit coordination required")
    retired = (
        await session.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM public.sources WHERE id=:source_id "
                "AND (cursor->'a_cve_retired') ?| CAST(:cve_ids AS text[]))"
            ),
            {"source_id": source_id, "cve_ids": list(identities)},
        )
    ).scalar_one()
    if retired:
        raise ValueError("delivery identity retired for these CVEs; handover cannot be bypassed")


async def _cve(
    session: Any,
    models: Any,
    projection: dict,
    *,
    previous: CveVersionState | None = None,
    refresh_missing_time: bool = False,
) -> Literal["inserted", "updated", "unchanged", "stale"]:
    current = (
        await session.execute(
            select(models.CveRecord).where(models.CveRecord.cve_id == projection["cve_id"]).with_for_update()
        )
    ).scalar_one_or_none()
    if current is None:
        if previous is not None:
            raise ValueError("previously delivered C CVE disappeared; explicit recovery required")
        session.add(
            models.CveRecord(
                **projection,
                enriched_at=datetime.now(UTC) if projection["enrichment_steps"] else None,
            )
        )
        await session.flush()
        await _recount(session, models, projection["cve_id"])
        return "inserted"
    if previous is not None:
        expected = state_resolution(previous).c_projection
        if any(
            not _equal(field, getattr(current, field), value)
            for field, value in expected.items()
            if field not in {"cve_id", "enrichment_steps"}
        ):
            raise ValueError("C dossier differs from accepted source version state")
    changes = {
        field: value
        for field, value in projection.items()
        if field not in {"cve_id", "enrichment_steps"} and not _equal(field, getattr(current, field), value)
    }
    if previous is None:
        new, old = projection.get("modified_at"), current.modified_at
        if changes and old is not None and new is not None and new < old:
            return "stale"
        raise ValueError("existing C CVE has no accepted source history; explicit review required")
    for field, value in changes.items():
        setattr(current, field, value)
    steps = {**current.enrichment_steps, **projection["enrichment_steps"]}
    changed = bool(changes) or steps != current.enrichment_steps
    if projection["enrichment_steps"] and (changed or refresh_missing_time and current.enriched_at is None):
        current.enriched_at = datetime.now(UTC)
        changed = True
    current.enrichment_steps = steps
    await _recount(session, models, projection["cve_id"])
    return "updated" if changed else "unchanged"


async def _link(session: Any, models: Any, cve_id: str, document_id: str) -> None:
    # A syntactic mention is not a verified CVE dossier. C's relation table has
    # no CVE FK; retain the mention, never invent a cves row. A later structured
    # record recounts these existing links.
    link = await session.get(models.CveDocument, (cve_id, document_id))
    if link is None:
        session.add(
            models.CveDocument(cve_id=cve_id, document_id=document_id, relation="mention", confidence=None)
        )
        await session.flush()
    await _recount(session, models, cve_id)


async def _recount(session: Any, models: Any, cve_id: str) -> None:
    cve = (
        await session.execute(
            select(models.CveRecord).where(models.CveRecord.cve_id == cve_id).with_for_update()
        )
    ).scalar_one_or_none()
    if cve is None:
        return
    cve.doc_count = (
        await session.execute(
            select(func.count()).select_from(models.CveDocument).where(models.CveDocument.cve_id == cve_id)
        )
    ).scalar_one()
    categories = (
        await session.execute(
            select(models.Document.ai_security_category, models.Document.meta)
            .join(models.CveDocument, models.CveDocument.document_id == models.Document.id)
            .where(models.CveDocument.cve_id == cve_id)
        )
    ).all()
    known = {
        category
        for category, metadata in categories
        if category not in {"unknown", "none"}
        and isinstance(metadata, dict)
        and metadata.get("needs_review") is False
    }
    # Preserve an established dossier classification; only fill an unknown
    # field when the associated documents provide one unambiguous category.
    if cve.ai_security_category == "unknown" and len(known) == 1:
        cve.ai_security_category = known.pop()

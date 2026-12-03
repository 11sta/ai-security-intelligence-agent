"""Read-only persisted structured evidence bridge; no source activation or A writes."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.contracts import DocumentFact, Evidence
from pipeline.cve_selection import select_related_records
from pipeline.delivery import DeliveryJob, _retain_raw, _utc, save_checked_job, save_job
from pipeline.enrich.cpe import CNA_CPE_PROJECTION_PARSER, CNA_CPE_URI_PROJECTION_PARSER
from pipeline.enrich.cve import CveFact, parse_cna, parse_kev_catalog, parse_nvd
from pipeline.enrich.epss import MAX_EPSS_BYTES, parse_epss
from pipeline.enrich.epss import PARSER_VERSION as EPSS_PARSER_VERSION
from pipeline.enrich.fixes import CNA_PROJECTION_PARSER
from pipeline.enrich.kev_check import KevCheckReceipt, check_retained_catalog
from pipeline.enrich.resolver import EpssAssertion, FactAssertion, resolve_cve
from pipeline.enrich.selection import EvidenceSelectionError, field_dispositions, retain_selection
from pipeline.enrich.source_document import SOURCE_DOCUMENT_PARSER, source_document
from pipeline.ingest import DeliveryBatch, SourceFact
from pipeline.persistence.epss import load_current_epss_record
from pipeline.persistence.field_review import CNA_REVIEW_PARSER, NVD_REVIEW_PARSER, require_review_receipt
from pipeline.persistence.kev_fields import KEV_FIELDS_PARSER, require_kev_fields
from pipeline.persistence.models import (
    FieldAssertion,
    Identifier,
    RiskMetric,
    Source,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.raw_store import RawEvidenceStore, RawObjectRef
from pipeline.ssvc_retention import SSVC_RETENTION_POLICY, prepare_ssvc_retention
from pipeline.storage import EvidenceStore


def _record(
    session: Session, identity: UUID, raw_store: RawEvidenceStore
) -> tuple[SourceRecord, Source, bytes, Evidence]:
    record = session.get(SourceRecord, identity)
    if record is None or not record.processed or record.status != "processed":
        raise ValueError("processed source record required")
    source = session.get(Source, record.source_id)
    if source is None:
        raise ValueError("registered source required")
    if (
        source.code.startswith("mvp_fixture")
        or source.category == "test_fixture"
        or (source.config or {}).get("test_data")
    ):
        raise PermissionError("fixture source cannot produce real structured delivery")
    path = Path(record.raw_object_uri)
    if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
        raise ValueError("raw outside approved root")
    size = path.stat().st_size
    if size > 6_000_000:
        raise ValueError("structured raw budget exceeded")
    raw = raw_store.get(RawObjectRef(record.raw_object_uri, record.content_hash, size, record.content_type))
    evidence = Evidence(
        source_id=source.code,
        raw_sha256=record.content_hash,
        captured_at=_utc(record.first_seen_at),
        parser_version=record.parser_version or "missing",
        locator=record.canonical_url or (source.config or {}).get("endpoint", ""),
    )
    return record, source, raw, evidence


def _entity(session: Session, identity: str, record: SourceRecord) -> Vulnerability:
    entity = session.scalar(select(Vulnerability).where(Vulnerability.canonical_cve == identity))
    if entity is None or entity.status != "active":
        raise ValueError("active processed A CVE entity required")
    linked = any(
        session.scalar(
            select(model.id)
            .where(model.vulnerability_id == entity.id, model.source_record_id == record.id)
            .limit(1)
        )
        is not None
        for model in (Identifier, FieldAssertion, RiskMetric)
    )
    if not linked:
        raise ValueError("raw record has no persisted A fact association")
    return entity


def _epss_registered(session: Session, source_code: str) -> Source:
    """Explicit registered EPSS source; fixture/test data can never enter a Job."""
    source = session.scalar(select(Source).where(Source.code == source_code))
    if source is None or source.adapter != "epss_csv":
        raise ValueError("registered EPSS source required")
    if (
        source.code.startswith("mvp_fixture")
        or source.category == "test_fixture"
        or (source.config or {}).get("test_data")
    ):
        raise PermissionError("fixture EPSS source cannot produce a delivery Job")
    return source


def _epss_snapshot(record: SourceRecord, raw_store: RawEvidenceStore) -> bytes:
    """Read the retained EPSS snapshot under its own parser budget.

    The structured 6 MB per-record cap does not apply: a full FIRST CSV is
    larger, so a distinct bounded read keeps the two evidence budgets separate.
    """
    if not record.processed or record.status != "processed":
        raise ValueError("processed EPSS source record required")
    path = Path(record.raw_object_uri)
    if path.is_symlink() or not path.resolve().is_relative_to(raw_store.root.resolve()):
        raise ValueError("EPSS raw outside approved root")
    size = path.stat().st_size
    if size > MAX_EPSS_BYTES:
        raise ValueError("EPSS raw budget exceeded")
    return raw_store.get(RawObjectRef(record.raw_object_uri, record.content_hash, size, record.content_type))


def validate_epss_source(session: Session, source_code: str) -> dict[str, str]:
    """Read-only explicit source admission, before any dependent collection."""
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", source_code) is None:
        raise ValueError("bounded explicit EPSS source code required")
    source = _epss_registered(session, source_code)
    return {"source_id": source.code, "a_source_id": str(source.id), "adapter": source.adapter}


def inspect_epss_selection(
    session: Session, *, source_code: str, identities: tuple[str, ...], raw_store: RawEvidenceStore
) -> dict[str, Any]:
    """Bind current A facts to retained CSV bytes; missing stays unknown, not zero."""
    source = validate_epss_source(session, source_code)
    if (
        not 1 <= len(identities) <= 100
        or identities != tuple(sorted(set(identities)))
        or any(re.fullmatch(r"CVE-\d{4}-\d{4,}", value) is None for value in identities)
    ):
        raise ValueError("one to 100 explicit sorted unique EPSS identities required")
    existing = set(
        session.scalars(
            select(Vulnerability.canonical_cve).where(Vulnerability.canonical_cve.in_(identities))
        )
    )
    snapshots: dict[str, dict[str, Any]] = {}
    total = 0
    checked_records: set[UUID] = set()
    rows: list[dict[str, Any]] = []
    for identity in identities:
        loaded = (
            load_current_epss_record(session, cve_id=identity, source_code=source_code)
            if identity in existing
            else None
        )
        if loaded is None:
            rows.append({"cve_id": identity, "state": "NO_CURRENT_A_FACT"})
            continue
        assertion, record = loaded
        if record.id not in checked_records:
            content = _epss_snapshot(record, raw_store)
            total += len(content)
            if total > MAX_EPSS_BYTES:
                raise ValueError("EPSS preflight raw budget exceeded")
            checked_records.add(record.id)
            if record.content_hash not in snapshots:
                snapshots[record.content_hash] = {
                    fact.cve_id: fact for fact in parse_epss(content, include_ids=frozenset(identities))
                }
        if snapshots[record.content_hash].get(identity) != assertion.fact:
            raise PermissionError("persisted EPSS fact differs from retained raw")
        rows.append(
            {
                "cve_id": identity,
                "state": "SUPPORTED",
                "record_id": str(record.id),
                "assertion": assertion.model_dump(mode="json"),
            }
        )
    return {
        "schema_version": "a-epss-selection-v1",
        "source": source,
        "scope": list(identities),
        "records": rows,
        "human_quality": None,
    }


@dataclass(frozen=True)
class KevEvidence:
    record: SourceRecord
    raw: bytes
    evidence: Evidence
    retained_fields: bool
    reprocessing_receipt: dict[str, Any] | None


def load_kev_evidence(
    session: Session, identity: UUID, raw_store: RawEvidenceStore, *, require_quality: bool = True
) -> KevEvidence:
    """One shared read-only preflight for postprocessing and checked handoff."""
    record, registered, raw, evidence = _record(session, identity, raw_store)
    if registered.adapter != "cisa_kev_json" or record.parser_version not in {
        "kev-v1",
        KEV_FIELDS_PARSER,
    }:
        raise ValueError("verified KEV adapter/parser pair required")
    # Legacy history remains kev-v1 after explicit supplemental processing.
    # Claims without a complete audit must not downgrade to the old export.
    from pipeline.kev_reprocessing import has_kev_reprocessing, verify_kev_reprocessing

    reprocessed = record.parser_version == "kev-v1" and has_kev_reprocessing(session, record.id)
    reprocessing_receipt = verify_kev_reprocessing(session, record, raw) if reprocessed else None
    retained_fields = record.parser_version == KEV_FIELDS_PARSER or reprocessed
    if retained_fields:
        if not require_quality:
            raise ValueError("new KEV field snapshots require checked preparation")
        require_kev_fields(session, record, raw)
    parse_kev_catalog(raw)  # Legacy snapshots also fail before any downstream collection.
    return KevEvidence(record, raw, evidence, retained_fields, reprocessing_receipt)


def prepare_cves(
    session: Session,
    *,
    source: SourceFact,
    source_record_ids: tuple[UUID, ...],
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    kev_record_id: UUID | None = None,
    check_kev_at: bool = False,
    require_quality: bool = False,
    epss_source: str | None = None,
    include_source_documents: bool = False,
    include_related_evidence: bool = False,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
) -> tuple[str, str]:
    """Export explicit processed evidence; preserve legacy byte/hash semantics.

    ``epss_source`` is an explicit registered source code. Omitting it keeps the
    historical Job bytes: no EPSS fact, no absence claimed as zero.
    ``include_source_documents`` requires quality checking and adds primary-channel
    source JSON documents within C's 200-document budget. False preserves the
    low-level historical export. The default checked cycle opts in explicitly.
    """
    if contextual_cvss and not require_quality:
        raise ValueError("contextual CVSS requires checked preparation")
    if contextual_cpe and not require_quality:
        raise ValueError("applicability policy requires checked preparation")
    selection = None
    if include_related_evidence:
        if not require_quality:
            raise ValueError("related evidence requires checked preparation")
        include_source_documents = True
        selection = select_related_records(session, source_record_ids)
        # A supplements-only update must not silently create a new C channel.
        primary_heads = [
            r
            for r in selection["records"]
            if r["disposition"] == "SELECTED_SOURCE_HEAD"
            and r["source_code"] == source.id
            and r["adapter"] in {"cve_git", "cve_api_v5"}
        ]
        if {r["cve_id"] for r in primary_heads} != set(selection["scope"]):
            selection["state"] = "REVIEW"
            selection["blockers"].append(
                {"cve_id": "", "reason": "EXPLICIT_PRIMARY_CNA_DELIVERY_CHANNEL_REQUIRED"}
            )
        if selection["state"] != "READY":
            raise EvidenceSelectionError(retain_selection(store, selection))
        source_record_ids = tuple(UUID(value) for value in selection["selected_record_ids"])
    retained: dict[str, bytes] = {}
    try:
        job = _build_cve_job(
            session,
            source=source,
            source_record_ids=source_record_ids,
            raw_store=raw_store,
            kev_record_id=kev_record_id,
            check_kev_at=check_kev_at,
            require_quality=require_quality,
            retained=retained,
            epss_source=epss_source,
            include_source_documents=include_source_documents,
            contextual_cvss=contextual_cvss,
            contextual_cpe=contextual_cpe,
            contextual_cwe=include_related_evidence,
        )
    except (ValueError, PermissionError, OSError) as exc:
        if selection is not None:
            selection.update(state="REVIEW", build_error_type=type(exc).__name__)
            raise EvidenceSelectionError(retain_selection(store, selection)) from exc
        raise
    if selection is not None:
        job = _bind_enrichment_selection(
            job, selection, store, kev_record_id=kev_record_id, epss_source=epss_source
        )
    if require_quality:
        _retain_raw(store, retained)
        return save_checked_job(store, job)
    return save_job(store, job)


def _bind_enrichment_selection(
    job: DeliveryJob,
    selection: dict[str, Any],
    store: EvidenceStore,
    *,
    kev_record_id: UUID | None,
    epss_source: str | None,
) -> DeliveryJob:
    """Bind verified selection to the final batch, including combined documents."""
    from pipeline.ingest import batch_digest

    fields = field_dispositions(job.batch.cves)
    retained_facts: list[dict[str, Any]] = [
        {
            "cve_id": record.cve_id,
            "source_id": assertion.evidence.source_id,
            "raw_sha256": assertion.evidence.raw_sha256,
            "fact_fields_retained_in_assertion": sorted(assertion.fact.model_dump().keys()),
            "raw_only_boundary": "ADP CWE declarations are retained in cwe_context; other unparsed upstream sections remain raw/source document"
            if assertion.cwe_context is not None
            else "ADP and unparsed upstream sections remain raw/source document; not claimed as mapped facts",
        }
        for record in job.batch.cves
        for assertion in record.assertions
    ]
    if job.a_retention_policy is not None:
        for row in retained_facts:
            matches = [
                v["a_ssvc_retention"]
                for v in job.cve_versions
                if "a_ssvc_retention" in v
                and v.get("cve_id") == row["cve_id"]
                and v.get("raw_sha256") == row["raw_sha256"]
                and v["a_ssvc_retention"]["source_id"] == row["source_id"]
            ]
            if matches:
                row["a_retained_ssvc"] = matches[0]
                row["raw_only_boundary"] = (
                    "CISA ADP SSVC is verified in A RiskMetric; other unparsed upstream sections remain raw/source document; no C SSVC projection"
                )
    selection.update(
        utilization_policy="parsed-field-utilization-v1",
        batch_sha256=batch_digest(job.batch),
        fields=fields,
        retained_facts=retained_facts,
        supplements={
            "kev": "EXPLICIT_INPUT" if kev_record_id else "NOT_REQUESTED",
            "epss": "EXPLICIT_INPUT" if epss_source else "NOT_REQUESTED",
        },
    )
    return job.model_copy(update={"enrichment_selection": retain_selection(store, selection)})


def _build_cve_job(
    session: Session,
    *,
    source: SourceFact,
    source_record_ids: tuple[UUID, ...],
    raw_store: RawEvidenceStore,
    kev_record_id: UUID | None,
    check_kev_at: bool,
    require_quality: bool,
    retained: dict[str, bytes],
    epss_source: str | None = None,
    include_source_documents: bool = False,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
    contextual_cwe: bool = False,
) -> DeliveryJob:
    """Explicit latest processed CNA/NVD versions; optional explicit KEV snapshot.

    This does not assert all sources were enumerated, authenticate upstream claims,
    calculate CVSS vectors, commit A state, or approve human data quality.
    """
    if include_source_documents and not require_quality:
        raise ValueError("source documents require checked delivery")
    if not 1 <= len(source_record_ids) <= 500 or len(set(source_record_ids)) != len(source_record_ids):
        raise ValueError("one to 500 unique structured record IDs required")
    groups: dict[str, list[FactAssertion]] = {}
    versions: list[dict[str, Any]] = []
    anchored = False
    budget = 0
    documents: list[DocumentFact] = []
    document_versions: list[dict[str, Any]] = []
    for identity in sorted(source_record_ids, key=str):
        record, registered, raw, evidence = _record(session, identity, raw_store)
        from pipeline.field_backfill import has_field_backfill, verify_field_backfill

        backfill = None
        from pipeline.retained_intake import retained_discovery_for_delivery

        discovery = retained_discovery_for_delivery(session, record, raw_store)
        if discovery is not None and not require_quality:
            raise PermissionError("retained discovery requires checked delivery")
        if has_field_backfill(session, record.id):
            if not require_quality:
                raise PermissionError("field backfill requires checked delivery")
            backfill = verify_field_backfill(session, record_id=record.id, raw_store=raw_store)
        budget += len(raw)
        if budget > 16_000_000:
            raise ValueError("structured total raw budget exceeded")
        if registered.adapter in {"cve_git", "cve_api_v5"} and record.parser_version in {
            "cve5-v1",
            "cve5-v2",
            "cve5-v3",
            "cve5-v4",
            CNA_REVIEW_PARSER,
        }:
            if record.parser_version == CNA_REVIEW_PARSER:
                if not require_quality:
                    raise ValueError("review-aware processing requires checked delivery")
                require_review_receipt(session, record, raw, format="cna", require_ready=not contextual_cvss)
            fact = parse_cna(
                raw, include_cpe_evidence=require_quality, include_cpe_uri_evidence=require_quality
            )
            evidence = evidence.model_copy(
                update={
                    "parser_version": CNA_CPE_URI_PROJECTION_PARSER
                    if fact.cna_cpe_uri_declarations
                    else CNA_CPE_PROJECTION_PARSER
                    if require_quality and fact.cpe_matches
                    else CNA_PROJECTION_PARSER
                }
            )
        elif registered.adapter == "nvd_api_v2" and record.parser_version in {"nvd-v1", NVD_REVIEW_PARSER}:
            if record.parser_version == NVD_REVIEW_PARSER:
                if not require_quality:
                    raise ValueError("review-aware processing requires checked delivery")
                require_review_receipt(session, record, raw, format="nvd", require_ready=not contextual_cvss)
            fact = parse_nvd(raw)
            if require_quality:
                evidence = evidence.model_copy(update={"parser_version": "pipeline-nvd-v1"})
        else:
            raise ValueError("verified CNA/NVD adapter/parser pair required; KEV alone is insufficient")
        if fact.cve_id != record.native_id:
            raise ValueError("CVE differs from persisted source record identity")
        if fact.modified_at != (_utc(record.source_modified_at) if record.source_modified_at else None):
            raise ValueError("raw source version differs from processed version")
        peers = session.scalars(
            select(SourceRecord)
            .where(
                SourceRecord.source_id == record.source_id,
                SourceRecord.native_id == record.native_id,
                SourceRecord.processed.is_(True),
            )
            .limit(101)
        ).all()
        if len(peers) > 100:
            raise ValueError("source version audit budget exceeded")
        for peer in peers:
            if peer.content_hash == record.content_hash:
                continue
            if peer.source_modified_at is None or fact.modified_at is None:
                raise ValueError("multiple source contents lack comparable versions")
            if _utc(peer.source_modified_at) >= fact.modified_at:
                raise ValueError("older or conflicting source record cannot be exported")
        entity = _entity(session, fact.cve_id, record)
        ssvc_retention = (
            prepare_ssvc_retention(
                session,
                record,
                raw,
                raw_store=raw_store,
                entity_id=entity.id,
                source_id=registered.code,
                require_quality=require_quality,
            )
            if fact.authority == "CNA"
            else None
        )
        if require_quality:
            retained[record.content_hash] = raw
            if sum(map(len, retained.values())) > 16_000_000:
                raise ValueError("combined total raw budget exceeded")
        anchored |= registered.code == source.id
        from pipeline.enrich.cpe_applicability import context_from_raw as cpe_context_from_raw
        from pipeline.enrich.cvss_selection import context_from_raw

        context = (
            context_from_raw(raw, format="cna" if fact.authority == "CNA" else "nvd", evidence=evidence)
            if contextual_cvss
            else None
        )
        from pipeline.enrich.cwe_evidence import context_from_raw as cwe_context_from_raw

        groups.setdefault(fact.cve_id, []).append(
            FactAssertion(
                fact=fact,
                evidence=evidence,
                cvss_context=context,
                cwe_context=cwe_context_from_raw(
                    raw, format="cna" if fact.authority == "CNA" else "nvd", evidence=evidence
                )
                if contextual_cwe
                else None,
                cpe_context=cpe_context_from_raw(
                    raw, format="cna" if fact.authority == "CNA" else "nvd", evidence=evidence
                )
                if contextual_cpe
                else None,
            )
        )
        if include_source_documents and registered.code == source.id:
            document = source_document(
                raw, evidence=evidence.model_copy(update={"parser_version": SOURCE_DOCUMENT_PARSER})
            )
            if discovery is not None:
                from pipeline.retained_delivery import public_provenance

                document = document.model_copy(
                    update={
                        "metadata": {**document.metadata, "a_retained_intake": public_provenance(discovery)}
                    }
                )
            if any(prior.external_id == document.external_id for prior in documents):
                raise ValueError("one selected source version per document required")
            documents.append(document)
            if len(documents) > 200 or sum(len(doc.body_text.encode()) for doc in documents) > 8_000_000:
                raise ValueError("source document batch budget exceeded; split explicit scope")
            document_versions.append(
                {
                    "external_id": document.external_id,
                    "source_record_id": str(record.id),
                    "raw_sha256": record.content_hash,
                    "processing_parser": record.parser_version,
                    "projection_parser": SOURCE_DOCUMENT_PARSER,
                    "representation": "derived-source-document-not-A-document-row",
                }
            )
        versions.append(
            {
                "cve_id": fact.cve_id,
                "entity_id": str(entity.id),
                "entity_version": entity.entity_version,
                "source_record_id": str(record.id),
                "raw_sha256": record.content_hash,
                "authority": fact.authority,
                "source_modified_at": fact.modified_at.isoformat() if fact.modified_at else None,
                "projection_parser": evidence.parser_version
                if fact.authority == "CNA"
                else "pipeline-nvd-v1",
                **({"processing_parser": record.parser_version} if require_quality else {}),
                **({"a_ssvc_retention": ssvc_retention} if ssvc_retention is not None else {}),
                **({"a_field_backfill": backfill} if backfill is not None else {}),
                **({"a_retained_intake": discovery} if discovery is not None else {}),
            }
        )
    if not anchored:
        raise ValueError("delivery source must belong to selected processed evidence")
    check: KevCheckReceipt | None = None
    if check_kev_at and kev_record_id is None:
        raise ValueError("timestamped KEV checks require an explicit processed raw record")
    if kev_record_id is not None:
        selection = load_kev_evidence(session, kev_record_id, raw_store, require_quality=require_quality)
        record, raw, evidence = selection.record, selection.raw, selection.evidence
        retained_fields, reprocessing_receipt = selection.retained_fields, selection.reprocessing_receipt
        if budget + len(raw) > 16_000_000:
            raise ValueError("structured and KEV total raw budget exceeded")
        catalog = parse_kev_catalog(raw)
        if require_quality:
            retained[record.content_hash] = raw
            if sum(map(len, retained.values())) > 16_000_000:
                raise ValueError("combined total raw budget exceeded")
        if check_kev_at:
            check = check_retained_catalog(
                raw, expected_sha256=record.content_hash, identities=tuple(sorted(groups))
            )
        members = set(catalog.members)
        for cve_identity, assertions in groups.items():
            assertions.append(
                FactAssertion(
                    fact=CveFact(
                        cve_id=cve_identity,
                        authority="KEV",
                        kev_listed=cve_identity in members,
                        kev_catalog_version=catalog.version if catalog.released_at else None,
                        kev_released_at=catalog.released_at,
                    ),
                    evidence=evidence.model_copy(update={"parser_version": "pipeline-kev-catalog-v2"})
                    if catalog.released_at
                    else evidence,
                )
            )
        versions.append(
            {
                "source_record_id": str(record.id),
                "raw_sha256": record.content_hash,
                "authority": "KEV",
                "catalog_version": catalog.version,
                **({"processing_parser": record.parser_version} if require_quality else {}),
                **(
                    {
                        "a_field_retention": {
                            "state": "VERIFIED_AGAINST_RAW",
                            "entry_field": "kev_entry",
                            "entry_count": len(catalog.members),
                            "c_projection_scope": "membership_only; other KEV claims retained in A",
                            **(
                                {"reprocessing": reprocessing_receipt}
                                if reprocessing_receipt is not None
                                else {}
                            ),
                        }
                    }
                    if retained_fields
                    else {}
                ),
                **(
                    {
                        "catalog_released_at": catalog.released_at.isoformat(),
                        "projection_parser": "pipeline-kev-catalog-v2",
                    }
                    if catalog.released_at
                    else {}
                ),
            }
        )
    epss_assertions: dict[str, EpssAssertion] = {}
    epss_records: dict[str, SourceRecord] = {}
    if epss_source is not None:
        registered_epss = _epss_registered(session, epss_source)
        for cve_identity in sorted(groups):
            loaded = load_current_epss_record(session, cve_id=cve_identity, source_code=registered_epss.code)
            if loaded is None:
                # Absent from A's current facts is not a zero score and is not invented.
                continue
            epss_assertions[cve_identity], epss_records[cve_identity] = loaded
        snapshots: dict[str, SourceRecord] = {}
        for record in epss_records.values():
            snapshots.setdefault(record.content_hash, record)
        epss_budget = 0
        for digest, record in sorted(snapshots.items()):
            content = _epss_snapshot(record, raw_store)
            if hashlib.sha256(content).hexdigest() != digest:
                raise ValueError("EPSS raw differs from its processed content hash")
            epss_budget += len(content)
            if epss_budget > MAX_EPSS_BYTES:
                raise ValueError("EPSS retained total raw budget exceeded")
            if require_quality:
                retained[digest] = content
        by_snapshot: dict[str, list[str]] = {}
        for cve_identity, record in epss_records.items():
            by_snapshot.setdefault(record.content_hash, []).append(cve_identity)
        for digest, identities in sorted(by_snapshot.items()):
            record = snapshots[digest]
            facts = [epss_assertions[identity].fact for identity in identities]
            dates = {fact.score_date for fact in facts}
            models = {fact.model_version for fact in facts}
            if len(dates) != 1 or len(models) != 1:
                raise ValueError("EPSS facts from one snapshot disagree on date/model")
            versions.append(
                {
                    "source_record_id": str(record.id),
                    "raw_sha256": digest,
                    "authority": "EPSS",
                    "score_date": dates.pop().isoformat(),
                    "model_version": models.pop(),
                    "projection_parser": EPSS_PARSER_VERSION,
                    "batch_scope": sorted(groups),
                    "present": sorted(identities),
                    "absent": sorted(set(groups) - set(identities)),
                    **({"processing_parser": record.parser_version} if require_quality else {}),
                }
            )
    cves = []
    for cve_identity, assertions in sorted(groups.items()):
        epss = epss_assertions.get(cve_identity)
        cves.append(
            resolve_cve(
                tuple(assertions),
                epss=epss.fact if epss is not None else None,
                epss_evidence=epss.evidence if epss is not None else None,
            )
        )
    batch = DeliveryBatch(source=source, documents=tuple(documents), cves=tuple(cves), kev_check=check)
    return DeliveryJob(
        batch=batch,
        document_versions=tuple(document_versions),
        cve_versions=tuple(versions),
        a_retention_policy=SSVC_RETENTION_POLICY if any("a_ssvc_retention" in v for v in versions) else None,
        a_field_backfill_policy="a-legacy-field-reprocessing-plan-v1"
        if any("a_field_backfill" in v for v in versions)
        else None,
        a_retained_intake_policy="a-retained-intake-v1"
        if any("a_retained_intake" in v for v in versions)
        else None,
    )

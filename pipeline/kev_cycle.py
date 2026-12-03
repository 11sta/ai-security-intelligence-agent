"""KEV arrival drives bounded, accountable same-target CNA delivery preparation."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.cve_delivery import load_kev_evidence, prepare_cves
from pipeline.delivery import DeliveryJob, QualityReviewRequired, recompute_quality_report
from pipeline.enrich.cve import parse_kev_catalog
from pipeline.enrich.selection import EvidenceSelectionError
from pipeline.ingest import SourceFact
from pipeline.persistence.models import Source, SourceRecord
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


def prepare_kev_cycle(
    session: Session,
    *,
    record_id: UUID,
    source: SourceFact,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    cycle_receipt_sha256: str,
    check_kev_at: bool = False,
    contextual_cvss: bool = False,
    contextual_cpe: bool = False,
    epss_source: str | None = None,
    target_sha256: str | None = None,
    cve_scope: tuple[str, ...] | None = None,
    retained_receipt_path: str | None = None,
) -> tuple[str, str]:
    """Every catalog member gets a Job, a missing-source status or a review reason.

    This does not infer negative exploitation facts for identities outside the
    catalog, fetch missing CNA or write C. A later CNA cycle can bind this same
    retained KEV record through its existing explicit supplement option.
    """
    if target_sha256 is not None and re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None:
        raise ValueError("exact KEV waiting target fingerprint required")
    primary = session.scalar(select(Source).where(Source.code == source.id))
    if primary is None or primary.adapter not in {"cve_git", "cve_api_v5"}:
        raise ValueError("KEV trigger requires an existing primary CNA channel")
    kev = load_kev_evidence(session, record_id, raw_store, require_quality=True)
    origin = None
    if retained_receipt_path is not None:
        if cve_scope is None or target_sha256 is None:
            raise ValueError("retained KEV preparation requires explicit scope and current target")
        from pipeline.cycle import _read_record_references

        historical = json.loads(store.read_review(retained_receipt_path, cycle_receipt_sha256))
        registered_kev = session.get(Source, kev.record.source_id)
        if (
            registered_kev is None
            or registered_kev.adapter != "cisa_kev_json"
            or historical.get("source_code") != registered_kev.code
            or historical.get("outcome") != "A_TRANSACTION_COMMITTED"
            or historical.get("result", {}).get("status") != "completed"
            or historical.get("references_complete") is not True
            or re.fullmatch(r"[0-9a-f]{64}", historical.get("target_sha256", "")) is None
        ):
            raise ValueError("retained KEV requires an intact successful historical source receipt")
        references = _read_record_references(store, historical)
        if len(references) != 1 or references[0] != {
            "id": str(record_id),
            "sha256": kev.record.content_hash,
            "status": "processed",
            "processed": True,
        }:
            raise ValueError("historical KEV record and current checked snapshot differ")
        url = session.get_bind().engine.url
        actual_target = hashlib.sha256(
            json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
        ).hexdigest()
        if actual_target != target_sha256:
            raise ValueError("retained KEV current session target differs")
        origin = {
            "kind": "RETAINED_SNAPSHOT_REVALIDATED",
            "historical_receipt_path": retained_receipt_path,
            "historical_receipt_sha256": cycle_receipt_sha256,
            "historical_target_sha256": historical["target_sha256"],
            "current_target_sha256": target_sha256,
            "new_collection_performed": False,
        }
    identities = sorted(parse_kev_catalog(kev.raw).members)
    if not 1 <= len(identities) <= 100_000:
        raise ValueError("KEV trigger catalog exceeds existing receipt budget")
    catalog_count = len(identities)
    if cve_scope is not None:
        validate_kev_scope(cve_scope)
        if not set(cve_scope).issubset(identities):
            raise ValueError("explicit KEV scope contains a nonmember")
        identities = sorted(cve_scope)
    seeds: dict[str, UUID] = {}
    for start in range(0, len(identities), 400):
        records = session.scalars(
            select(SourceRecord)
            .where(
                SourceRecord.source_id == primary.id,
                SourceRecord.native_id.in_(identities[start : start + 400]),
            )
            .order_by(SourceRecord.id)
            .limit(100_001)
        ).all()
        if len(records) > 100_000:
            raise ValueError("KEV trigger related source budget exceeded; no truncation")
        for record in records:
            seeds.setdefault(record.native_id, record.id)
    rows = [
        {"cve_id": identity, "state": "PENDING", "kev_record_id": str(record_id)} for identity in identities
    ]
    attempt = uuid4().hex
    store.write_json(
        f"kev-triggers/{attempt}.started.json",
        {"cycle_receipt_sha256": cycle_receipt_sha256, "records": rows},
    )
    for index, identity in enumerate(identities):
        row = rows[index]
        if identity not in seeds:
            row.update(state="WAITING_FOR_CNA", reason="CNA_IDENTITY_REQUIRED_IN_SAME_A_TARGET")
        else:
            try:
                path, sha = prepare_cves(
                    session,
                    source=source,
                    source_record_ids=(seeds[identity],),
                    raw_store=raw_store,
                    store=store,
                    kev_record_id=record_id,
                    check_kev_at=check_kev_at,
                    require_quality=True,
                    include_related_evidence=True,
                    contextual_cvss=contextual_cvss,
                    contextual_cpe=contextual_cpe,
                    epss_source=epss_source,
                )
                job = DeliveryJob.model_validate_json(store.read_review(path, sha))
                if recompute_quality_report(store, job)["state"] != "AUTOMATED_READY":
                    raise ValueError("KEV trigger child quality differs on readback")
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
            except Exception as exc:
                store.write_json(
                    f"kev-triggers/{attempt}.failed.json",
                    {
                        "cycle_receipt_sha256": cycle_receipt_sha256,
                        "records": rows,
                        "failed_cve_id": identity,
                        "error_type": type(exc).__name__,
                    },
                )
                raise
        store.write_json(f"kev-triggers/{attempt}.{index}.json", row)
    payload: dict[str, Any] = {
        "schema_version": "a-kev-cycle-delivery-v1",
        "state": "READY" if all(r["state"] == "CHECKED_JOB_READY" for r in rows) else "INCOMPLETE",
        "cycle_receipt_sha256": cycle_receipt_sha256,
        "kev_record_id": str(record_id),
        "kev_raw_sha256": kev.record.content_hash,
        "channel": source.model_dump(mode="json"),
        "records": rows,
        "counts": dict(Counter(r["state"] for r in rows)),
        "c_written": False,
    }
    if target_sha256 is not None:
        if len(target_sha256) != 64 or any(c not in "0123456789abcdef" for c in target_sha256):
            raise ValueError("exact KEV waiting target fingerprint required")
        payload["target_sha256"] = target_sha256
        payload["preparation_options"] = {
            "contextual_cvss": contextual_cvss,
            "check_kev_at": check_kev_at,
            "epss_source": epss_source,
        }
        if contextual_cpe:
            payload["preparation_options"]["contextual_cpe"] = True
    if cve_scope is not None:
        payload["scope"] = {
            "kind": "EXPLICIT_CVE_SUBSET",
            "cve_ids": identities,
            "catalog_count": catalog_count,
            "outside_scope_count": catalog_count - len(identities),
            "whole_catalog_processed": len(identities) == catalog_count,
        }
    if origin is not None:
        payload["origin"] = origin
    content = json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2).encode()
    sha = hashlib.sha256(content).hexdigest()
    path = f"kev-triggers/{sha}.json"
    try:
        store.write_new(path, content)
    except FileExistsError:
        if store.read_review(path, sha) != content:
            raise ValueError("retained KEV trigger differs") from None
    if target_sha256 is not None:
        for row in rows:
            if row["state"] not in {"WAITING_FOR_CNA", "REVIEW"}:
                continue
            pointer = {
                "manifest_path": path,
                "manifest_sha256": sha,
                "cve_id": row["cve_id"],
                "target_sha256": target_sha256,
                "channel_id": source.id,
            }
            data = json.dumps(pointer, sort_keys=True, separators=(",", ":")).encode()
            pointer_sha = hashlib.sha256(data).hexdigest()
            relative = f"kev-waiting/{row['cve_id']}/{pointer_sha}.json"
            try:
                store.write_new(relative, data)
            except FileExistsError:
                if store.read_review(relative, pointer_sha) != data:
                    raise ValueError("existing KEV waiting pointer differs") from None
    return path, sha


def validate_kev_scope(scope: tuple[str, ...]) -> None:
    """Reject malformed or oversized explicit scopes before collection or output."""
    if (
        not 1 <= len(scope) <= 200
        or len(set(scope)) != len(scope)
        or any(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identity) is None for identity in scope)
    ):
        raise ValueError("KEV scope requires 1 to 200 unique canonical CVE identities")

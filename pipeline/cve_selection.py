"""Same-A-target CNA/NVD head discovery, without ingestion, C or network work."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from pipeline.delivery import _utc
from pipeline.persistence.models import Source, SourceRecord

STRUCTURED_ADAPTERS = frozenset({"cve_git", "cve_api_v5", "nvd_api_v2"})


def select_related_records(session: Session, seed_ids: tuple[UUID, ...]) -> dict[str, Any]:
    """Account for every matching record in a bounded cohort; never truncate.

    Selection orders persisted source versions only. The existing builder must
    subsequently reparse selected raw and verify entity/source associations.
    """
    if not 1 <= len(seed_ids) <= 500 or len(set(seed_ids)) != len(seed_ids):
        raise ValueError("one to 500 unique seed records required")
    seeds = [session.get(SourceRecord, identity) for identity in seed_ids]
    if any(row is None for row in seeds):
        raise ValueError("seed record missing from this A target")
    scope = sorted({row.native_id for row in seeds if row is not None})
    if any(re.fullmatch(r"CVE-\d{4}-\d{4,}", identity) is None for identity in scope):
        raise ValueError("explicit CVE identities required")
    matches = session.execute(
        select(SourceRecord, Source)
        .join(Source, Source.id == SourceRecord.source_id)
        .where(SourceRecord.native_id.in_(scope))
        .order_by(SourceRecord.native_id, Source.code, SourceRecord.id)
        .limit(2001)
    ).all()
    if len(matches) > 2000:
        raise ValueError("related evidence budget exceeded; split explicit cohort")
    entries: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], list[tuple[SourceRecord, dict[str, Any]]]] = defaultdict(list)
    blockers: list[dict[str, str]] = []
    for record, source in matches:
        entry = {
            "cve_id": record.native_id,
            "record_id": str(record.id),
            "source_code": source.code,
            "adapter": source.adapter,
            "parser_version": record.parser_version,
            "raw_sha256": record.content_hash,
            "source_modified_at": _utc(record.source_modified_at).isoformat()
            if record.source_modified_at
            else None,
            "status": record.status,
            "processed": record.processed,
            "disposition": "CANDIDATE",
        }
        entries.append(entry)
        if (
            source.code.startswith("mvp_fixture")
            or source.category == "test_fixture"
            or (source.config or {}).get("test_data")
        ):
            entry["disposition"] = "EXCLUDED_TEST_SOURCE"
        elif source.adapter not in STRUCTURED_ADAPTERS:
            entry["disposition"] = "OUTSIDE_CNA_NVD_POLICY"
        elif not record.processed or record.status != "processed":
            entry["disposition"] = "AWAITING_PROCESSING_OR_QUARANTINE_REVIEW"
            blockers.append({"cve_id": record.native_id, "reason": "RELATED_RECORD_NOT_PROCESSED"})
        else:
            groups[(record.native_id, source.code)].append((record, entry))
    selected = []
    for (identity, _), rows in sorted(groups.items()):
        if len(rows) > 100:
            raise ValueError("per-source version audit budget exceeded")
        if len(rows) > 1 and any(r.source_modified_at is None for r, _ in rows):
            for _, entry in rows:
                entry["disposition"] = "UNORDERABLE_SOURCE_VERSION"
            blockers.append({"cve_id": identity, "reason": "MISSING_SOURCE_VERSION"})
            continue
        latest = max((_utc(r.source_modified_at) for r, _ in rows if r.source_modified_at), default=None)
        heads = [
            (r, e)
            for r, e in rows
            if (_utc(r.source_modified_at) if r.source_modified_at else None) == latest
        ]
        if len(heads) != 1:
            for _, entry in rows:
                entry["disposition"] = (
                    "SAME_VERSION_CONFLICT" if entry in [e for _, e in heads] else "OLDER_SOURCE_VERSION"
                )
            blockers.append({"cve_id": identity, "reason": "SAME_VERSION_CONFLICT"})
            continue
        head = heads[0][0]
        for record, entry in rows:
            entry["disposition"] = "SELECTED_SOURCE_HEAD" if record.id == head.id else "OLDER_SOURCE_VERSION"
        selected.append(str(head.id))
    seed_records = {str(identity) for identity in seed_ids}
    if any(
        e["record_id"] in seed_records
        and e["disposition"] not in {"SELECTED_SOURCE_HEAD", "OLDER_SOURCE_VERSION"}
        for e in entries
    ):
        blockers.append({"cve_id": "", "reason": "SEED_NOT_ADMISSIBLE"})
    for identity in scope:
        if not any(
            e["cve_id"] == identity
            and e["disposition"] == "SELECTED_SOURCE_HEAD"
            and e["adapter"] in {"cve_git", "cve_api_v5"}
            for e in entries
        ):
            blockers.append({"cve_id": identity, "reason": "CNA_IDENTITY_REQUIRED_IN_SAME_A_TARGET"})
    if len(selected) > 500:
        raise ValueError("selected evidence exceeds existing builder budget")
    return {
        "schema_version": "a-cve-selection-v1",
        "state": "REVIEW" if blockers else "READY",
        "policy": "same-A-target-CNA-NVD-heads",
        "scope": scope,
        "seed_record_ids": sorted(seed_records),
        "selected_record_ids": sorted(selected),
        "records": entries,
        "blockers": blockers,
        "boundary": "Source metadata selection; selected raw/entity association must be revalidated; other-source adapters are explicitly outside this policy.",
    }

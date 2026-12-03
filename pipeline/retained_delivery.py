"""Offline checks for locally discovered raw provenance in an A checked Job.

This rechecks artifact binding and raw bytes. Database readback occurred before
export; an offline artifact is not a database signature or upstream attestation.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from pipeline.kev_reprocessing import digest
from pipeline.retained_intake import POLICY, RetainedInput, RetainedPermit

if TYPE_CHECKING:
    from pipeline.delivery import DeliveryJob
    from pipeline.storage import EvidenceStore


def public_provenance(value: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value[key]
        for key in (
            "acquisition_provenance",
            "historical_capture_time",
            "discovered_at",
            "timestamp_semantics",
            "upstream_authenticity_verified",
        )
    }


def audit_retained_intake(store: EvidenceStore, job: DeliveryJob) -> dict[str, Any] | None:
    versions = [v for v in job.cve_versions if "a_retained_intake" in v]
    local_assertions = [
        a for c in job.batch.cves for a in c.assertions if a.evidence.locator.startswith("file:")
    ]
    if job.a_retained_intake_policy is None:
        if versions or local_assertions:
            raise ValueError("retained intake policy missing")
        return None
    if job.a_retained_intake_policy != POLICY or not versions:
        raise ValueError("retained intake policy requires bound discovery evidence")
    seen: set[str] = set()
    supported: set[tuple[str, str, str]] = set()
    for version in versions:
        value = version["a_retained_intake"]
        plan = value["plan"]
        permit = RetainedPermit.model_validate(value["permit"])
        item = RetainedInput.model_validate(plan["input"])
        record_id = str(UUID(version["source_record_id"]))
        UUID(value["audit_id"])
        discovered = datetime.fromisoformat(value["discovered_at"].replace("Z", "+00:00"))
        if (
            record_id in seen
            or value["record_id"] != record_id
            or value["policy"] != POLICY
            or plan["policy"] != POLICY
            or plan["state"] != "READY_FOR_LOCAL_DISCOVERY"
            or digest(plan) != permit.plan_sha256
            or value["plan_sha256"] != permit.plan_sha256
            or plan["target_sha256"] != permit.target_sha256
            or not permit.approved
            or not permit.maintenance_confirmed
            or not 0 < (permit.expires_at - permit.issued_at).total_seconds() <= 300
            or not permit.issued_at <= discovered < permit.expires_at
            or version["cve_id"] != item.cve_id
            or version["raw_sha256"] != item.raw_sha256
            or value["raw_sha256"] != item.raw_sha256
            or value["state"] != "VERIFIED"
            or value["historical_capture_time"] is not None
            or plan["historical_capture_time"] is not None
            or value["acquisition_provenance"] != "UNVERIFIED_RETAINED_RAW"
            or plan["acquisition_provenance"] != "UNVERIFIED_RETAINED_RAW"
            or value["timestamp_semantics"] != "LOCAL_DISCOVERY_NOT_ORIGINAL_CAPTURE"
            or value["upstream_authenticity_verified"] is not False
            or value["checked_delivery_authorized"] is not False
            or re.fullmatch(r"[0-9a-f]{64}", value["result_sha256"]) is None
        ):
            raise ValueError("retained discovery binding or unknown provenance differs")
        store.read_raw(f"{item.raw_sha256[:2]}/{item.raw_sha256}.bin", item.raw_sha256)
        matches = [
            a
            for c in job.batch.cves
            for a in c.assertions
            if a.fact.cve_id == item.cve_id
            and a.evidence.source_id == item.source_code
            and a.evidence.raw_sha256 == item.raw_sha256
        ]
        if (
            len(matches) != 1
            or matches[0].evidence.captured_at != discovered
            or not matches[0].evidence.locator.startswith("file:")
        ):
            raise ValueError("local discovery evidence timestamp or locator differs")
        supported.add((item.cve_id, item.source_code, item.raw_sha256))
        for document_version in job.document_versions:
            if document_version.get("source_record_id") == record_id:
                docs = [d for d in job.batch.documents if d.external_id == document_version["external_id"]]
                if len(docs) != 1 or docs[0].metadata.get("a_retained_intake") != public_provenance(value):
                    raise ValueError("source document lost local discovery provenance")
        seen.add(record_id)
    if {(a.fact.cve_id, a.evidence.source_id, a.evidence.raw_sha256) for a in local_assertions} != supported:
        raise ValueError("local evidence missing its retained provenance")
    return {
        "policy": POLICY,
        "records": len(seen),
        "state": "ARTIFACT_AND_RAW_BOUND",
        "historical_capture_time": None,
        "upstream_authenticity_verified": False,
        "scope": "LOCAL_DISCOVERY_NOT_ORIGINAL_CAPTURE_OR_DATABASE_ATTESTATION",
    }

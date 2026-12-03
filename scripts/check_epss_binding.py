"""Read-only audit: every bound quality gate must recompute byte-identically.

Run after any change to ``pipeline.quality``. Includes EPSS and document gates; this script
never writes a database, a report, a permit or a delivery.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.storage import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]
DELIVERIES = ROOT / "data/pipeline-review/deliveries"


def _digest(report: dict[str, Any]) -> str:
    encoded = json.dumps(report, ensure_ascii=False, allow_nan=False, sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def check(*, job: str | None = None) -> dict[str, Any]:
    if job is not None and re.fullmatch(r"[0-9a-f]{64}\.job\.json", job) is None:
        raise ValueError("explicit content-addressed job filename required")
    store = EvidenceStore(ROOT)
    paths = [DELIVERIES / job] if job else sorted(DELIVERIES.glob("*.job.json"))
    if not paths:
        raise ValueError("no delivery jobs found; nothing is proven by an empty audit")
    rows: list[dict[str, Any]] = []
    for path in paths:
        if not path.is_file():
            raise ValueError(f"job not found: {path.name}")
        if re.fullmatch(r"[0-9a-f]{64}\.job\.json", path.name) is None:
            raise ValueError("invalid content-addressed job filename")
        fingerprint = path.name.removesuffix(".job.json")
        value = DeliveryJob.model_validate_json(store.read_review("deliveries/" + path.name, fingerprint))
        gate = value.quality_gate
        if gate is None:
            rows.append({"job": path.name, "bound": False, "assessment": "UNBOUND_LEGACY_NOT_CHECKED"})
            continue
        retained = json.loads(
            store.read_review(
                f"quality/{gate.report_sha256[:2]}/{gate.report_sha256}.json", gate.report_sha256
            )
        )
        report = recompute_quality_report(store, value)
        digest = _digest(report)
        binding = report.get("epss_binding")
        payload_match = report["job_payload_sha256"] == gate.payload_sha256
        assessment = (
            "JOB_PAYLOAD_DIFFERS_FROM_BOUND_REPORT"
            if not payload_match
            else "CURRENT_REPORT_MATCH"
            if digest == gate.report_sha256
            else "CURRENT_RECHECK_REJECTS"
            if report["state"] == "REJECT"
            else "CURRENT_RECHECK_REQUIRES_REVIEW"
            if report["state"] == "REVIEW"
            else "REPORT_CHANGED_REPREPARE_REQUIRED"
        )
        rows.append(
            {
                "job": path.name,
                "bound": True,
                "state": report["state"],
                "assessment": assessment,
                "job_hash_verified": True,
                "retained_report_hash_verified": True,
                "retained_state": retained["state"],
                "payload_binding_match": payload_match,
                "issue_counts": dict(Counter(issue["code"] for issue in report["issues"])),
                "recomputed": digest,
                "retained": gate.report_sha256,
                "match": digest == gate.report_sha256,
                "epss_checked": binding["checked"] if binding else 0,
                "epss_c_projection_included": (binding["c_projection_included"] if binding else None),
            }
        )
    return {
        "schema_version": "a-epss-binding-check-v1",
        "scope": "read_only_recompute_of_retained_quality_gates",
        "database_written": False,
        "all_match": all(row.get("match", True) for row in rows),
        "jobs": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", help="relative name inside data/pipeline-review/deliveries")
    args = parser.parse_args()
    result = check(job=args.job)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["all_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

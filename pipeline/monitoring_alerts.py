"""Bounded source diagnostic candidates; never notification or recovery actions."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from pipeline.monitoring import source_snapshot

RULE_VERSION = "a-source-alert-rules/1"


def source_alert_preview(
    session: Session,
    *,
    source_code: str,
    include_test_data: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Derive candidates from one consistent read; same permission/fixture policy.

    Stable keys identify source+rule+condition, not a sent/acknowledged incident.
    There is no durable deduplication, notification, retry or recovery here.
    Zero new records is deliberately NOT a source-down condition. Existing
    monitor staleness uses twice the configured interval, not a new SLA.
    """
    snapshot = source_snapshot(session, source_code=source_code, include_test_data=include_test_data, now=now)
    # These shapes come only from source_snapshot, never from an external JSON file.
    records = snapshot["records"]
    cursors = snapshot["cursors"]
    latest = snapshot["latest_run"]
    findings = snapshot["findings"]
    if not isinstance(records, dict) or not isinstance(cursors, list) or not isinstance(findings, list):
        raise TypeError("source monitor shape differs")
    candidates: list[dict[str, str]] = []

    def add(code: str, severity: str) -> None:
        key = hashlib.sha256(
            json.dumps([RULE_VERSION, source_code, code], separators=(",", ":")).encode()
        ).hexdigest()
        candidates.append({"code": code, "severity": severity, "condition_key": key})

    if snapshot["health"] == "disabled":
        add("source_disabled", "info")
    elif snapshot["health"] == "not_ready":
        add("source_not_admitted", "info")
    else:
        if isinstance(latest, dict) and latest["status"] in {"failed", "busy"}:
            add("latest_task_" + str(latest["status"]), "warning")
        if any(row["consecutive_failures"] > 0 for row in cursors):
            add("consecutive_check_failures", "warning")
        if snapshot["health"] == "never_checked":
            add("check_not_observed", "review")
        elif snapshot["health"] == "stale":
            add("recent_success_not_observed", "warning")
        if records["unprocessed"] > 0:
            add("stored_records_pending", "review")
        if any(row["pending"] for row in cursors):
            add("observed_cursor_not_committed", "review")
        if records["quarantined"] > 0:
            add("quarantine_requires_review", "review")
    if findings:
        add("diagnostic_uncertainty", "review")
    return {
        "schema_version": "a-source-alert-preview/1",
        "rule_version": RULE_VERSION,
        "snapshot": snapshot,
        "candidates": candidates,
        "notifications_sent": False,
        "persistent_deduplication": False,
        "recovery_requested": False,
        "database_written": False,
        "source_down_verified": False,
        "unsupported_metrics": [
            "consumer_backlog",
            "parse_failure_rate",
            "schema_failure_rate",
            "process_liveness",
        ],
    }

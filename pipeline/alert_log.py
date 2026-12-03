"""Queryable local diagnostic logs; no notifications or database writes."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import AwareDatetime, Field
from sqlalchemy.orm import Session

from pipeline.contracts import FactModel
from pipeline.monitoring_alerts import RULE_VERSION, source_alert_preview
from pipeline.storage import EvidenceStore

Severity = Literal["info", "review", "warning"]
MESSAGES = {
    "source_disabled": "来源已停用",
    "source_not_admitted": "来源尚未满足采集准入条件",
    "latest_task_failed": "最近一次采集任务失败",
    "latest_task_busy": "最近一次采集因争用未执行",
    "consecutive_check_failures": "来源检查存在连续失败",
    "check_not_observed": "尚无来源检查记录",
    "recent_success_not_observed": "未观察到近期成功检查",
    "stored_records_pending": "已有原文记录等待处理",
    "observed_cursor_not_committed": "观察游标与已提交游标不一致",
    "quarantine_requires_review": "存在需要复核的隔离记录",
    "diagnostic_uncertainty": "诊断依据存在缺失或不确定性",
}


class AlertCondition(FactModel):
    code: str = Field(pattern=r"^[a-z_]{1,80}$")
    severity: Severity
    condition_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    message: str = Field(max_length=100)


class AlertLogRecord(FactModel):
    schema_version: Literal["a-source-alert-log/1"] = "a-source-alert-log/1"
    request: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")
    source_code: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    target_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    checked_at: AwareDatetime
    rule_version: Literal["a-source-alert-rules/1"]
    snapshot_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    health: Literal[
        "disabled",
        "not_ready",
        "degraded",
        "unknown",
        "never_checked",
        "stale",
        "pending_processing",
        "recent_success",
    ]
    test_data: bool = Field(strict=True)
    conditions: list[AlertCondition] = Field(max_length=8)
    records_total: int = Field(ge=0, strict=True)
    records_pending: int = Field(ge=0, strict=True)
    records_quarantined: int = Field(ge=0, strict=True)
    database_written: Literal[False] = False
    notifications_sent: Literal[False] = False


class LogEnvelope(FactModel):
    record: AlertLogRecord
    record_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def _digest(record: AlertLogRecord) -> str:
    return hashlib.sha256(record.model_dump_json().encode()).hexdigest()


def record_source_alerts(
    session: Session,
    *,
    store: EvidenceStore,
    request: str,
    source_code: str,
    target_sha256: str,
    record_local: bool = False,
    include_test_data: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Caller owns a consistent READ ONLY transaction and exact target checks.

    One exclusive UTF-8 JSON .log file per request, including zero candidates.
    Partial writes remain unconfirmed and are never overwritten on retry.
    Stored logs are observations, not an active incident or acknowledgement.
    """
    if not record_local:
        raise PermissionError("explicit local logging required")
    preview = source_alert_preview(
        session, source_code=source_code, include_test_data=include_test_data, now=now
    )
    snapshot = preview["snapshot"]
    record = AlertLogRecord(
        request=request,
        source_code=snapshot["source_code"],
        target_sha256=target_sha256,
        checked_at=snapshot["checked_at"],
        rule_version=RULE_VERSION,
        snapshot_sha256=hashlib.sha256(
            json.dumps(snapshot, sort_keys=True, allow_nan=False).encode()
        ).hexdigest(),
        health=snapshot["health"],
        test_data=snapshot["test_data"],
        records_total=snapshot["records"]["total"],
        records_pending=snapshot["records"]["unprocessed"],
        records_quarantined=snapshot["records"]["quarantined"],
        conditions=[AlertCondition(**row, message=MESSAGES[row["code"]]) for row in preview["candidates"]],
    )
    digest = _digest(record)
    relative = f"alerts/{'test' if record.test_data else 'live'}/{record.request}.log"
    path = store.write_json(
        relative, LogEnvelope(record=record, record_sha256=digest).model_dump(mode="json")
    )
    return {
        "record": record.model_dump(mode="json"),
        "record_sha256": digest,
        "log": relative,
        "log_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "database_written": False,
        "notifications_sent": False,
    }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate log field")
        value[key] = item
    return value


def query_alert_logs(
    store: EvidenceStore,
    *,
    source_code: str | None = None,
    severity: Severity | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    target_sha256: str | None = None,
    limit: int = 50,
    include_test_data: bool = False,
) -> dict[str, Any]:
    """Read-only bounded scan, newest first. Reject corrupt/partial logs.

    Max 1000 files, 256KB each, 4MB total. No hidden truncation of the scan;
    has_more refers only to the requested result limit. File hashes detect
    corruption, not forgery by the trusted filesystem owner.
    """
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("log limit must be 1..200")
    if severity is not None and severity not in {"info", "review", "warning"}:
        raise ValueError("unknown severity")
    if source_code is not None and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", source_code) is None:
        raise ValueError("invalid source filter")
    if target_sha256 is not None and re.fullmatch(r"[0-9a-f]{64}", target_sha256) is None:
        raise ValueError("invalid target filter")
    if any(moment is not None and moment.utcoffset() is None for moment in (since, until)):
        raise ValueError("timezone-aware log range required")
    if since is not None and until is not None and since > until:
        raise ValueError("inverted log range")
    rows: list[dict[str, Any]] = []
    files = total = 0
    for partition in ("live", "test") if include_test_data else ("live",):
        directory = store._path(store.review_root, "alerts/" + partition)
        if not directory.exists():
            continue
        for entry in directory.iterdir():
            if entry.suffix != ".log":
                continue
            files += 1
            if files > 1000:
                raise ValueError("log scan budget exceeded")
            path = store._path(store.review_root, f"alerts/{partition}/{entry.name}")
            if not path.is_file():
                raise ValueError("non-file log entry")
            with path.open("rb") as stream:
                content = stream.read(256_001)
            total += len(content)
            if len(content) > 256_000 or total > 4_000_000:
                raise ValueError("log byte budget exceeded")
            envelope = LogEnvelope.model_validate(json.loads(content, object_pairs_hook=_unique_object))
            record = envelope.record
            if (
                record.test_data != (partition == "test")
                or path.stem != record.request
                or _digest(record) != envelope.record_sha256
                or any(MESSAGES.get(condition.code) != condition.message for condition in record.conditions)
            ):
                raise ValueError("log identity/content mismatch; retained")
            if (
                (source_code is not None and record.source_code != source_code)
                or (target_sha256 is not None and record.target_sha256 != target_sha256)
                or (since is not None and record.checked_at < since)
                or (until is not None and record.checked_at > until)
                or (severity is not None and not any(row.severity == severity for row in record.conditions))
            ):
                continue
            rows.append(envelope.model_dump(mode="json"))
    rows.sort(
        key=lambda row: (
            datetime.fromisoformat(row["record"]["checked_at"]).astimezone(UTC),
            row["record"]["request"],
        ),
        reverse=True,
    )
    return {
        "items": rows[:limit],
        "has_more": len(rows) > limit,
        "scan_complete": True,
        "files_checked": files,
        "database_written": False,
        "notifications_sent": False,
    }


def render_alert_logs(result: dict[str, Any]) -> str:
    lines = []
    for item in result["items"]:
        record = AlertLogRecord.model_validate(item["record"])
        lines.append(
            f"{record.checked_at.isoformat()} 来源={record.source_code} 状态={record.health} 请求={record.request} 测试={record.test_data}"
        )
        lines.append(f"目标指纹={record.target_sha256} 记录指纹={item['record_sha256']}")
        lines.append(
            f"记录总数={record.records_total} 待处理={record.records_pending} 隔离={record.records_quarantined}"
        )
        lines.extend(f"  [{row.severity}] {row.message} ({row.code})" for row in record.conditions)
        if not record.conditions:
            lines.append("  本次检查无告警候选")
    if not lines:
        lines.append("没有匹配的日志记录")
    if result["has_more"]:
        lines.append("仍有更多匹配记录，请缩小时间范围或增加limit")
    return "\n".join(lines)

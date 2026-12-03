"""Database integrity audit — the Gate B data-consistency check.

Every ingestion path is supposed to maintain a small set of cross-table invariants
(one identifier per CVE, every assertion pointing at a real vulnerability and a real
source record, a checkpoint that only advances after a success, ...). This script
asserts them directly against the database so a silent corruption is caught before it
reaches downstream consumers.

Design:

* Each check is independent and returns ``(severity, count, sample)``.
* ``CRITICAL`` findings mean the store is inconsistent — the process exits non-zero.
* ``WARN`` findings are informational (e.g. an outbox event not yet published).
* The raw-file check verifies that every ``raw_object_uri`` still resolves on disk;
  it is skipped when the raw root does not exist locally (e.g. auditing a remote DB).

Usage::

    python scripts/audit_database.py                      # uses settings.database_url
    python scripts/audit_database.py --database-url sqlite:///./data/audit.db
    python scripts/audit_database.py --json out.json
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine, and_, create_engine, func, or_, select
from sqlalchemy.engine import make_url

# Allow running as a plain script (`python scripts/audit_database.py`).
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.models import (
    AffectedProduct,
    Document,
    FieldAssertion,
    Identifier,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)

CRITICAL = "CRITICAL"
WARN = "WARN"


@dataclass
class CheckResult:
    name: str
    severity: str
    description: str
    count: int
    sample: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return self.severity == CRITICAL and self.count > 0


def _sample(rows, render) -> list[str]:
    return [render(row) for row in rows]


def check_duplicate_identifiers(engine: Engine) -> CheckResult:
    stmt = (
        select(
            Identifier.identifier_type,
            Identifier.identifier_value,
            func.count().label("n"),
        )
        .group_by(Identifier.identifier_type, Identifier.identifier_value)
        .having(func.count() > 1)
    )
    with engine.connect() as conn:
        rows = conn.execute(stmt).all()
    return CheckResult(
        name="duplicate_identifiers",
        severity=CRITICAL,
        description="identifier_type+identifier_value must be globally unique",
        count=len(rows),
        sample=_sample(rows, lambda r: f"{r[0]}:{r[1]} x{r[2]}"),
    )


def _orphans(engine: Engine, left_model, right_model, fk_column) -> int:
    """Count rows in ``left_model`` whose ``fk_column`` matches no ``right_model`` row."""
    fk = getattr(left_model, fk_column)
    stmt = (
        select(func.count())
        .select_from(left_model)
        .outerjoin(right_model, fk == right_model.id)
        .where(right_model.id.is_(None))
    )
    with engine.connect() as conn:
        return int(conn.scalar(stmt) or 0)


def check_orphan_rows(engine: Engine) -> list[CheckResult]:
    specs = [
        (
            "orphan_source_records",
            SourceRecord,
            Source,
            "source_id",
            "every source_record belongs to a source",
        ),
        (
            "orphan_documents",
            Document,
            Source,
            "source_id",
            "every document belongs to a source",
        ),
        (
            "orphan_identifiers",
            Identifier,
            Vulnerability,
            "vulnerability_id",
            "every identifier points at a vulnerability",
        ),
        (
            "orphan_field_assertions",
            FieldAssertion,
            Vulnerability,
            "vulnerability_id",
            "every assertion points at a vulnerability",
        ),
        (
            "orphan_affected_products",
            AffectedProduct,
            Vulnerability,
            "vulnerability_id",
            "every affected product points at a vulnerability",
        ),
        (
            "orphan_risk_metrics",
            RiskMetric,
            Vulnerability,
            "vulnerability_id",
            "every risk metric points at a vulnerability",
        ),
    ]
    results = []
    for name, left, right, fk, description in specs:
        results.append(
            CheckResult(
                name=name,
                severity=CRITICAL,
                description=description,
                count=_orphans(engine, left, right, fk),
            )
        )
    # Assertions / products / metrics must also cite a real source record.
    for name, model in (
        ("unbacked_field_assertions", FieldAssertion),
        ("unbacked_affected_products", AffectedProduct),
        ("unbacked_risk_metrics", RiskMetric),
    ):
        results.append(
            CheckResult(
                name=name,
                severity=CRITICAL,
                description="every enriched fact must cite a persisted source record",
                count=_orphans(engine, model, SourceRecord, "source_record_id"),
            )
        )
    return results


def check_vulnerabilities_without_identifier(engine: Engine) -> CheckResult:
    stmt = (
        select(func.count())
        .select_from(Vulnerability)
        .outerjoin(Identifier, Identifier.vulnerability_id == Vulnerability.id)
        .where(Identifier.id.is_(None))
    )
    with engine.connect() as conn:
        count = int(conn.scalar(stmt) or 0)
    return CheckResult(
        name="vulnerabilities_without_identifier",
        severity=CRITICAL,
        description="every vulnerability must carry at least one identifier",
        count=count,
    )


def check_missing_content_hash(engine: Engine) -> CheckResult:
    stmt = (
        select(func.count())
        .select_from(SourceRecord)
        .where((SourceRecord.content_hash.is_(None)) | (SourceRecord.content_hash == ""))
    )
    with engine.connect() as conn:
        count = int(conn.scalar(stmt) or 0)
    return CheckResult(
        name="missing_content_hash",
        severity=CRITICAL,
        description="every source_record must be content-addressed",
        count=count,
    )


def check_document_evidence(engine: Engine) -> CheckResult:
    # Nullable legacy metadata-only rows are not falsely labelled newly processed.
    stmt = (
        select(func.count())
        .select_from(Document)
        .outerjoin(SourceRecord, Document.source_record_id == SourceRecord.id)
        .where(
            or_(Document.logical_id.is_not(None), Document.version.is_not(None)),
            or_(
                Document.logical_id.is_(None),
                Document.version.is_(None),
                Document.version < 1,
                Document.body_text.is_(None),
                Document.body_text == "",
                Document.body_kind.is_(None),
                Document.body_kind.not_in(["abstract", "excerpt", "full_text"]),
                and_(
                    Document.body_kind == "excerpt",
                    Document.document_type.not_in(["community", "blog", "regulation"]),
                ),
                SourceRecord.id.is_(None),
                SourceRecord.processed.is_(False),
                Document.source_id != SourceRecord.source_id,
                Document.raw_object_uri != SourceRecord.raw_object_uri,
            ),
        )
    )
    with engine.connect() as conn:
        count = int(conn.scalar(stmt) or 0)
    return CheckResult(
        "unbacked_document_content",
        CRITICAL,
        "versioned documents require processed same-source raw evidence and explicit body kind",
        count,
    )


def check_invalid_checkpoints(engine: Engine) -> list[CheckResult]:
    orphaned = _orphans(engine, SourceCheckpoint, Source, "source_id")
    with engine.connect() as conn:
        committed_without_success = int(
            conn.scalar(
                select(func.count())
                .select_from(SourceCheckpoint)
                .where(
                    SourceCheckpoint.committed_cursor.is_not(None),
                    SourceCheckpoint.last_success_at.is_(None),
                )
            )
            or 0
        )
        negative_failures = int(
            conn.scalar(
                select(func.count())
                .select_from(SourceCheckpoint)
                .where(SourceCheckpoint.consecutive_failures < 0)
            )
            or 0
        )
        invalid_version = int(
            conn.scalar(
                select(func.count())
                .select_from(SourceCheckpoint)
                .where(SourceCheckpoint.version < 1)
            )
            or 0
        )
    return [
        CheckResult(
            "orphan_checkpoints",
            CRITICAL,
            "every checkpoint belongs to a source",
            orphaned,
        ),
        CheckResult(
            "cursor_advanced_without_success",
            CRITICAL,
            "a committed cursor implies a recorded success",
            committed_without_success,
        ),
        CheckResult(
            "negative_consecutive_failures",
            CRITICAL,
            "consecutive_failures must never be negative",
            negative_failures,
        ),
        CheckResult(
            "invalid_checkpoint_version",
            CRITICAL,
            "checkpoint version must be >= 1",
            invalid_version,
        ),
    ]


def check_outbox(engine: Engine, *, stale_after_minutes: int) -> CheckResult:
    cutoff = datetime.now(UTC) - timedelta(minutes=stale_after_minutes)
    stmt = (
        select(func.count())
        .select_from(OutboxEvent)
        .where(OutboxEvent.published_at.is_(None), OutboxEvent.created_at < cutoff)
    )
    with engine.connect() as conn:
        count = int(conn.scalar(stmt) or 0)
    return CheckResult(
        name="unpublished_outbox_events",
        severity=WARN,
        description=f"outbox events older than {stale_after_minutes}m still unpublished",
        count=count,
    )


def check_raw_objects(engine: Engine, *, raw_root: str) -> CheckResult:
    root = pathlib.Path(raw_root)
    if not root.exists():
        return CheckResult(
            name="broken_raw_object_uri",
            severity=WARN,
            description=f"raw root {raw_root!r} not present; raw-file check skipped",
            count=0,
            sample=["(skipped)"],
        )
    with engine.connect() as conn:
        uris = [row[0] for row in conn.execute(select(SourceRecord.raw_object_uri)).all()]
    missing = []
    for uri in uris:
        if not uri:
            missing.append("<empty uri>")
            continue
        # URIs are stored relative to the working directory.
        candidate = pathlib.Path(uri)
        if not candidate.is_absolute():
            candidate = pathlib.Path(os.getcwd()) / candidate
        if not candidate.exists():
            missing.append(str(uri))
    return CheckResult(
        name="broken_raw_object_uri",
        severity=CRITICAL,
        description="every raw_object_uri must resolve to a file on disk",
        count=len(missing),
        sample=missing[:20],
    )


def run_audit(
    engine: Engine,
    *,
    raw_root: str = "data/raw",
    stale_outbox_minutes: int = 60,
) -> list[CheckResult]:
    results = [
        check_duplicate_identifiers(engine),
        check_vulnerabilities_without_identifier(engine),
        check_missing_content_hash(engine),
        check_document_evidence(engine),
        check_raw_objects(engine, raw_root=raw_root),
        check_outbox(engine, stale_after_minutes=stale_outbox_minutes),
    ]
    results.extend(check_orphan_rows(engine))
    results.extend(check_invalid_checkpoints(engine))
    return results


def _default_database_url() -> str:
    from app.config import get_settings

    return get_settings().database_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Database integrity audit.")
    parser.add_argument("--database-url", default=None, help="SQLAlchemy URL (default: settings)")
    parser.add_argument("--raw-root", default="data/raw", help="root of the raw evidence store")
    parser.add_argument(
        "--stale-outbox-minutes",
        type=int,
        default=60,
        help="age after which an unpublished outbox event is reported",
    )
    parser.add_argument("--json", default=None, help="also write the full report as JSON")
    args = parser.parse_args(argv)

    url = args.database_url or _default_database_url()
    engine = create_engine(url, future=True)

    results = run_audit(
        engine,
        raw_root=args.raw_root,
        stale_outbox_minutes=args.stale_outbox_minutes,
    )

    critical = [r for r in results if r.failed]
    warnings = [r for r in results if r.severity == WARN and r.count > 0]

    print(f"database: {make_url(url).render_as_string(hide_password=True)}")
    for result in results:
        marker = "FAIL" if result.failed else ("WARN" if result.count else "ok  ")
        print(f"  [{marker}] {result.name:<34} count={result.count}")
        for line in result.sample:
            print(f"           - {line}")
    print()
    print(f"critical inconsistencies: {len(critical)}")
    print(f"warnings: {len(warnings)}")

    if args.json:
        pathlib.Path(args.json).write_text(
            json.dumps(
                {
                    "database_url": make_url(url).render_as_string(hide_password=True),
                    "generated_at": datetime.now(UTC).isoformat(),
                    "critical": len(critical),
                    "warnings": len(warnings),
                    "results": [asdict(r) for r in results],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"report written to {args.json}")

    return 1 if critical else 0


if __name__ == "__main__":
    raise SystemExit(main())

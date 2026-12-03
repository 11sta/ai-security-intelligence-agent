"""Explicit local read-only source diagnostics; no collection or recovery actions."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.alert_log import record_source_alerts
from pipeline.collect import validate_session, validate_target
from pipeline.monitoring import source_snapshot
from pipeline.monitoring_alerts import source_alert_preview
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--inspect-local", action="store_true")
    parser.add_argument("--include-test-data", action="store_true")
    parser.add_argument("--alerts-preview", action="store_true")
    parser.add_argument("--record-alerts", action="store_true")
    parser.add_argument("--request")
    for key in ("source", "database", "role"):
        parser.add_argument("--" + key)
    args = parser.parse_args(argv)
    if args.check and not any(
        (
            args.inspect_local,
            args.include_test_data,
            args.alerts_preview,
            args.record_alerts,
            args.request,
            args.source,
            args.database,
            args.role,
        )
    ):
        print(json.dumps({"mode": "read-only-source-monitor", "database_written": False}))
        return 0
    if args.check or not all((args.inspect_local, args.source, args.database, args.role)):
        parser.error("explicit --inspect-local and source/database/role required")
    if bool(args.request) != args.record_alerts or (
        args.request is not None and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}", args.request) is None
    ):
        parser.error("record-alerts requires a safe unique request (1..40 characters)")
    engine = None
    try:
        url = os.environ.get("A_PIPELINE_DATABASE_URL", "")
        validate_target(url, args.database, args.role)
        engine = create_engine(
            url,
            echo=False,
            isolation_level="REPEATABLE READ",
            connect_args={
                "connect_timeout": 5,
                "options": "-c statement_timeout=30000 -c lock_timeout=5000 -c search_path=pg_catalog,public",
            },
        )
        with Session(engine) as session:
            session.execute(text("SET TRANSACTION READ ONLY"))
            validate_session(session, database=args.database, role=args.role)
            if args.record_alerts:
                parsed = make_url(url)
                target = hashlib.sha256(
                    json.dumps(
                        [
                            parsed.drivername,
                            parsed.host,
                            parsed.port,
                            parsed.database,
                            parsed.username,
                        ]
                    ).encode()
                ).hexdigest()
                snapshot = record_source_alerts(
                    session,
                    store=EvidenceStore(Path.cwd()),
                    request=args.request,
                    source_code=args.source,
                    target_sha256=target,
                    record_local=True,
                    include_test_data=args.include_test_data,
                )
            else:
                inspect = source_alert_preview if args.alerts_preview else source_snapshot
                snapshot = inspect(session, source_code=args.source, include_test_data=args.include_test_data)
        if args.alerts_preview or args.record_alerts:
            print(json.dumps(snapshot))
        else:
            print(json.dumps({"database_written": False, "snapshot": snapshot}))
        return 0  # Snapshot generated, not a healthy/process/quality verdict.
    except (OSError, ValueError, TypeError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

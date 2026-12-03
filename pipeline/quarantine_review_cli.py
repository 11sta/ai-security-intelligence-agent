"""Explicit local quarantine review; no replay, source activation or SQL writes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.collect import local_directory, validate_session, validate_target
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.quarantine_review import inspect_quarantine, prepare_quarantine_plan
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--inspect-local", action="store_true")
    parser.add_argument("--include-test-data", action="store_true")
    parser.add_argument("--record-id", type=UUID)
    parser.add_argument("--raw-root", type=Path)
    for key in ("source", "database", "role", "request"):
        parser.add_argument("--" + key)
    args = parser.parse_args(argv)
    if args.check and not any(
        (
            args.inspect_local,
            args.include_test_data,
            args.record_id,
            args.raw_root,
            args.source,
            args.database,
            args.role,
            args.request,
        )
    ):
        print(json.dumps({"mode": "read-only-quarantine-review", "database_written": False}))
        return 0
    if args.check or not all(
        (
            args.inspect_local,
            args.record_id,
            args.raw_root,
            args.source,
            args.database,
            args.role,
            args.request,
        )
    ):
        parser.error("explicit inspect-local/source/record-id/target/raw-root/request required")
    engine = None
    try:
        workspace = Path.cwd()
        raw = local_directory(args.raw_root, workspace=workspace)
        url = os.environ.get("A_PIPELINE_DATABASE_URL", "")
        validate_target(url, args.database, args.role)
        parsed = make_url(url)
        target = hashlib.sha256(
            json.dumps(
                [parsed.drivername, parsed.host, parsed.port, parsed.database, parsed.username]
            ).encode()
        ).hexdigest()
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
            snapshot = inspect_quarantine(
                session,
                source_code=args.source,
                record_id=args.record_id,
                target_sha256=target,
                raw_store=RawEvidenceStore(raw),
                include_test_data=args.include_test_data,
            )
        paths = prepare_quarantine_plan(snapshot, request=args.request, store=EvidenceStore(workspace))
        print(
            json.dumps(
                {
                    "state": snapshot["state"],
                    **paths,
                    "database_written": False,
                    "replay_authorized": False,
                }
            )
        )
        return 0  # Inspection complete, not permission or successful replay.
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

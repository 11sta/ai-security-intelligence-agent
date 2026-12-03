"""Explicit local A cycle inspection; no lease cleanup, replay or database writes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.collect import local_directory, validate_session, validate_target
from pipeline.cycle_review import inspect_cycle, prepare_recovery_plan
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--inspect-local", action="store_true")
    for key in ("source", "batch", "database", "role", "request"):
        parser.add_argument("--" + key)
    parser.add_argument("--raw-root", type=Path)
    args = parser.parse_args(argv)
    if args.check and not any(
        (
            args.inspect_local,
            args.source,
            args.batch,
            args.database,
            args.role,
            args.request,
            args.raw_root,
        )
    ):
        print(json.dumps({"mode": "read-only-cycle-review", "database_written": False}))
        return 0
    if args.check or not all(
        (
            args.inspect_local,
            args.source,
            args.batch,
            args.database,
            args.role,
            args.request,
            args.raw_root,
        )
    ):
        parser.error("explicit --inspect-local and source/batch/target/raw-root/request required")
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
            snapshot = inspect_cycle(
                session,
                source_code=args.source,
                batch=args.batch,
                target_sha256=target,
                raw_store=RawEvidenceStore(raw),
                store=EvidenceStore(workspace),
            )
        paths = prepare_recovery_plan(snapshot, request=args.request, store=EvidenceStore(workspace))
        print(
            json.dumps(
                {
                    "state": snapshot["state"],
                    **paths,
                    "lease_released": False,
                    "database_written": False,
                }
            )
        )
        return 0  # Successful inspection, NOT approval or processing success.
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

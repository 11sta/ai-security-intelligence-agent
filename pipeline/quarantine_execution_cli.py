"""Explicit one-time local replay; permits are operator input, never generated."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from uuid import UUID

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.collect import local_directory, validate_session, validate_target
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.quarantine_execution import load_replay_permit, replay_quarantine
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-local", action="store_true")
    parser.add_argument("--include-test-data", action="store_true")
    parser.add_argument("--record-id", type=UUID)
    parser.add_argument("--raw-root", type=Path)
    for key in ("source", "database", "role", "permit", "permit-sha256"):
        parser.add_argument("--" + key)
    args = parser.parse_args(argv)
    inputs = (
        args.write_local,
        args.include_test_data,
        args.record_id,
        args.raw_root,
        args.source,
        args.database,
        args.role,
        args.permit,
        args.permit_sha256,
    )
    if args.check and not any(inputs):
        print(json.dumps({"mode": "controlled-quarantine-replay", "database_written": False}))
        return 0
    if args.check or not all(
        (
            args.write_local,
            args.record_id,
            args.raw_root,
            args.source,
            args.database,
            args.role,
            args.permit,
            args.permit_sha256,
        )
    ):
        parser.error("explicit write-local/source/record/target/raw-root/operator permit required")
    engine = None
    try:
        workspace = Path.cwd()
        raw = local_directory(args.raw_root, workspace=workspace)
        store = EvidenceStore(workspace)
        permit = load_replay_permit(store, args.permit, args.permit_sha256)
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
            isolation_level="READ COMMITTED",
            connect_args={
                "connect_timeout": 5,
                "options": "-c statement_timeout=30000 -c lock_timeout=5000 -c search_path=pg_catalog,public",
            },
        )
        with Session(engine) as session:
            validate_session(session, database=args.database, role=args.role)
            result = replay_quarantine(
                session,
                permit=permit,
                source_code=args.source,
                record_id=args.record_id,
                target_sha256=target,
                raw_store=RawEvidenceStore(raw),
                store=store,
                write_local=True,
                include_test_data=args.include_test_data,
            )
            session.commit()  # Sole outer commit, including terminal attempt audit.
        result["state"] = "COMMITTED"
        result["database_written"] = True
        store.write_json(f"quarantine-replay/{permit.request}.completed.json", result)
        print(json.dumps(result))
        return 0 if result["outcome"] == "succeeded" else 1
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

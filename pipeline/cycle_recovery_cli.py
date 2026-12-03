"""Explicit operator maintenance-window recovery; default performs no action."""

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
from pipeline.cycle_recovery import load_permit, release_cycle_lease
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--release-local", action="store_true")
    for key in ("source", "batch", "database", "role", "permit", "permit-sha256"):
        parser.add_argument("--" + key)
    parser.add_argument("--raw-root", type=Path)
    args = parser.parse_args(argv)
    other = [value for key, value in vars(args).items() if key != "check"]
    if args.check and not any(other):
        print(json.dumps({"mode": "maintenance-recovery", "lease_released": False}))
        return 0
    if args.check or not all(other):
        parser.error("explicit release-local/source/batch/target/raw-root/permit/hash required")
    engine = None
    try:
        workspace = Path.cwd()
        raw = local_directory(args.raw_root, workspace=workspace)
        store = EvidenceStore(workspace)
        permit = load_permit(store, args.permit, args.permit_sha256)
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
            result = release_cycle_lease(
                session,
                permit=permit,
                source_code=args.source,
                batch=args.batch,
                target_sha256=target,
                raw_store=RawEvidenceStore(raw),
                store=store,
                release_local=True,
            )
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "unconfirmed", "error_type": type(exc).__name__}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

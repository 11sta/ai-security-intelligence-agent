"""Capture explicit waiting CNA dependencies; never write business tables."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from pipeline.collect import local_directory, validate_session, validate_target
from pipeline.missing_cna import capture_missing_cna
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.legacy.cna_api import checked_identities
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--cve", action="append", required=True)
    parser.add_argument("--raw-root", type=Path, required=True)
    parser.add_argument("--live", action="store_true", required=True)
    args = parser.parse_args(argv)
    scope = checked_identities(tuple(sorted(args.cve)))
    url = make_url(os.environ["A_PIPELINE_DATABASE_URL"])
    validate_target(url.render_as_string(hide_password=False), args.database, args.role)
    workspace = Path.cwd()
    raw_root = local_directory(args.raw_root, workspace=workspace)
    target = hashlib.sha256(
        json.dumps([url.drivername, url.host, url.port, url.database, url.username]).encode()
    ).hexdigest()
    engine = create_engine(
        url,
        isolation_level="REPEATABLE READ",
        hide_parameters=True,
        connect_args={
            "connect_timeout": 5,
            "options": "-c default_transaction_read_only=on -c statement_timeout=30000 -c lock_timeout=1000",
        },
    )
    try:
        with Session(engine) as session:
            session.execute(text("SET TRANSACTION READ ONLY"))
            validate_session(session, database=args.database, role=args.role)
            path, sha = asyncio.run(
                capture_missing_cna(
                    session,
                    manifest_path=args.manifest,
                    manifest_sha256=args.manifest_sha256,
                    target_sha256=target,
                    cve_ids=scope,
                    raw_store=RawEvidenceStore(raw_root),
                    store=EvidenceStore(workspace),
                    live=args.live,
                )
            )
            print(
                json.dumps(
                    {
                        "capture_report": path,
                        "capture_report_sha256": sha,
                        "database_written": False,
                        "waiting_completed": False,
                    }
                )
            )
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

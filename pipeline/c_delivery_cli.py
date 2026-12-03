"""Explicit, default-deny A -> C four-table delivery operator entry.

This is a thin composition layer over the existing A->C chain; it copies no
database write logic:

  * ``pipeline.cycle.prepare_cycle_delivery`` builds ``deliveries/<sha>.job.json``
    from a completed A cycle (unchanged; the sanctioned job producer).
  * ``pipeline.ingest.prepare_delivery`` validates a batch offline.
  * ``pipeline.delivery.deliver_checked_job`` verifies quality and calls the writer.
  * ``pipeline.ingest.write_batch`` performs the single C four-table transaction.

There is no scheduler, no DDL, no C indexer, no cursor/ACK and no human approval
here. ``--execute`` is refused unless the target is an auto-created, auto-cleaned,
one-shot isolated C PostgreSQL: the database and role names must match the
generated isolated pattern, an explicit isolated-test opt-in (flag plus environment
marker) is required, and the connection identity is re-verified inside the writer.
This CLI never writes a shared business database and never accepts an operator
WritePermit file, so ``approved=True``/SHA-256/fingerprint match is never treated
as C-side authorization.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.delivery import DeliveryJob, _verify_quality, deliver_checked_job, deliver_job
from pipeline.ingest import (
    WritePermit,
    batch_digest,
    database_fingerprint,
    prepare_delivery,
)
from pipeline.storage import EvidenceStore

_ISOLATED_DATABASE = re.compile(r"intel_cdelivery_[0-9a-f]{32}\Z")
_ISOLATED_ROLE = re.compile(r"a_delivery_[0-9a-f]{32}\Z")
_JOB_RELATIVE = re.compile(r"deliveries/([0-9a-f]{64})\.job\.json\Z")
_ATTEMPT = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_ACTOR = re.compile(r"[A-Za-z0-9_.:@-]{1,64}\Z")

_EXIT_OK = 0
_EXIT_REFUSED = 1


def _isolated_target(url: str) -> URL:
    """Return the parsed URL only if it is provably a generated one-shot isolated DB."""
    parsed = make_url(url)
    expected_host = os.environ.get("A_C_DELIVERY_EXPECTED_HOST", "postgres")
    if (
        parsed.drivername != "postgresql+asyncpg"
        or parsed.host != expected_host
        or _ISOLATED_DATABASE.fullmatch(parsed.database or "") is None
        or _ISOLATED_ROLE.fullmatch(parsed.username or "") is None
        or not parsed.password
        or parsed.query
    ):
        raise PermissionError(
            "execute/preflight requires an auto-created one-shot isolated C PostgreSQL; "
            "generated database and role names and the E2E host are mandatory"
        )
    return parsed


def _load_job(store: EvidenceStore, relative: str, job_sha256: str) -> DeliveryJob:
    match = _JOB_RELATIVE.fullmatch(relative)
    if match is None or match.group(1) != job_sha256:
        raise ValueError("job path must equal deliveries/<sha256>.job.json")
    return DeliveryJob.model_validate_json(store.read_review(relative, job_sha256))


def _dry_run(job: DeliveryJob) -> dict[str, Any]:
    """Offline preflight: no database is contacted and none is implied."""
    plan = prepare_delivery(job.batch)
    return {
        "mode": "dry-run",
        "database_written": False,
        "database_contacted": False,
        "source": plan["source"]["id"],
        "category": plan["source"]["category"],
        "batch_sha256": plan["batch_sha256"],
        "documents": len(plan["documents"]),
        "cves": len(plan["cves"]),
        "external_ids": [item["external_id"] for item in plan["documents"]],
        "limitations": [*plan["limitations"], "offline preflight does not read target state"],
    }


def _readonly_session(target: URL) -> tuple[Engine, Session]:
    engine = create_engine(
        target.set(drivername="postgresql+psycopg").render_as_string(hide_password=False),
        echo=False,
        connect_args={
            "connect_timeout": 5,
            "options": "-c statement_timeout=10000 -c default_transaction_read_only=on",
        },
    )
    return engine, Session(engine)


def _preflight(job: DeliveryJob) -> dict[str, Any]:
    """Read-only database snapshot; never writes and never advances any state."""
    target = _isolated_target(os.environ.get("DATABASE_URL", ""))
    plan = prepare_delivery(job.batch)
    engine, session = _readonly_session(target)
    try:
        session.execute(text("SET TRANSACTION READ ONLY"))
        connected = session.execute(text("SELECT current_database(), current_user")).one()
        source_id = plan["source"]["id"]
        source = session.execute(
            text("SELECT id, enabled, category, doc_count FROM sources WHERE id = :id"),
            {"id": source_id},
        ).one_or_none()
        existing: list[dict[str, Any]] = []
        collisions: list[dict[str, str]] = []
        for item in plan["documents"]:
            row = session.execute(
                text(
                    "SELECT revision, index_status, content_hash FROM documents "
                    "WHERE source_id = :source AND external_id = :external"
                ),
                {"source": source_id, "external": item["external_id"]},
            ).one_or_none()
            if row is not None:
                existing.append(
                    {
                        "external_id": item["external_id"],
                        "revision": row[0],
                        "index_status": row[1],
                    }
                )
            clash = session.execute(
                text(
                    "SELECT source_id, external_id FROM documents "
                    "WHERE content_hash = :hash "
                    "AND NOT (source_id = :source AND external_id = :external)"
                ),
                {
                    "hash": item["content_hash"],
                    "source": source_id,
                    "external": item["external_id"],
                },
            ).one_or_none()
            if clash is not None:
                collisions.append({"external_id": item["external_id"], "other_source": clash[0]})
        return {
            "mode": "preflight",
            "database_written": False,
            "snapshot_only": True,
            "connected_database": connected[0],
            "connected_role": connected[1],
            "target_fingerprint": database_fingerprint(os.environ.get("DATABASE_URL", "")),
            "source_present": source is not None,
            "source_enabled": bool(source[1]) if source is not None else None,
            "source_doc_count": int(source[3]) if source is not None else None,
            "existing_documents": existing,
            "global_hash_collisions": collisions,
            "note": "point-in-time read-only snapshot; execute re-validates under the writer",
        }
    finally:
        session.close()
        engine.dispose()


async def _deliver(
    job: DeliveryJob,
    *,
    store: EvidenceStore,
    relative: str,
    job_sha256: str,
    permit: WritePermit,
    attempt: str,
    recover_uncertain: bool,
    database: Any,
    legacy_job: bool = False,
) -> dict[str, Any]:
    try:
        deliver = deliver_job if legacy_job else deliver_checked_job
        return await deliver(
            store,
            relative=relative,
            job_sha256=job_sha256,
            permit=permit,
            attempt=attempt,
            recover_uncertain=recover_uncertain,
        )
    finally:
        await database.dispose_engine()


def _acceptance(target: URL, source_id: str) -> dict[str, Any]:
    """Read-only verification of the four-table outcome, separate from the writer."""
    engine, session = _readonly_session(target)
    try:
        connected = session.execute(text("SELECT current_database(), current_user")).one()
        source = session.execute(
            text("SELECT enabled, category, doc_count FROM sources WHERE id = :id"),
            {"id": source_id},
        ).one_or_none()
        rows = session.execute(
            text(
                "SELECT external_id, revision, index_status, doc_type, ai_security_category, "
                "content_hash FROM documents WHERE source_id = :id ORDER BY external_id"
            ),
            {"id": source_id},
        ).all()
        links: int = session.execute(
            text(
                "SELECT count(*) FROM cve_documents d JOIN documents o ON o.id = d.document_id "
                "WHERE o.source_id = :id"
            ),
            {"id": source_id},
        ).scalar_one()
        return {
            "connected_database": connected[0],
            "source_present": source is not None,
            "source_enabled": bool(source[0]) if source is not None else None,
            "source_category": source[1] if source is not None else None,
            "source_doc_count": int(source[2]) if source is not None else None,
            "documents": [
                {
                    "external_id": row[0],
                    "revision": row[1],
                    "index_status": row[2],
                    "doc_type": row[3],
                    "ai_security_category": row[4],
                }
                for row in rows
            ],
            "cve_document_links": int(links),
        }
    finally:
        session.close()
        engine.dispose()


def _pinned_shared_parent() -> Path:
    """Verify the pinned C contract and make it importable; test-only verifier."""
    shared_dir = Path(os.environ.get("A_C_DELIVERY_C_SHARED", "/opt/c-contract/shared"))
    try:
        from pipeline.contract_verification import verify_shared
    except ImportError as exc:  # pragma: no cover - installed package without tests
        raise PermissionError("pinned C contract verifier unavailable") from exc
    verify_shared(shared_dir)
    parent = shared_dir.parent
    if str(parent) not in sys.path:
        sys.path.insert(0, str(parent))
    return shared_dir


def _execute(
    job: DeliveryJob,
    *,
    store: EvidenceStore,
    relative: str,
    job_sha256: str,
    attempt: str,
    actor: str,
    recover_uncertain: bool,
    legacy_job: bool = False,
) -> dict[str, Any]:
    if os.environ.get("A_C_DELIVERY_ISOLATED_TEST") != "1":
        raise PermissionError("isolated-test environment marker required for --execute")
    if os.environ.get("ENVIRONMENT") != "test":
        raise PermissionError("execute is restricted to the isolated test environment")
    if os.environ.get("SQL_ECHO", "false").lower() != "false":
        raise PermissionError("SQL echo forbidden for evidence-bearing ingestion")
    target = _isolated_target(os.environ.get("DATABASE_URL", ""))
    # Refuse legacy-by-default before loading C or making any connection. Even
    # explicit legacy mode cannot bypass a binding already present on the Job.
    _verify_quality(store, job, required=not legacy_job)
    shared_dir = _pinned_shared_parent()
    models = importlib.import_module("shared.models")
    database = importlib.import_module("shared.db")
    model_file = getattr(models, "__file__", None)
    if model_file is None or Path(model_file).resolve() != shared_dir / "models.py":
        raise PermissionError("C ORM resolved to an unpinned module")
    target_url = target.render_as_string(hide_password=False)
    if database_fingerprint(database.build_database_url()) != database_fingerprint(target_url):
        raise PermissionError("C shared session target differs from the isolated target")
    permit = WritePermit(
        approved=True,
        approved_batch_sha256=batch_digest(job.batch),
        database_fingerprint=database_fingerprint(target_url),
        indexer_quiescent=False,  # No flag can enable it: body updates stay refused.
    )
    started = datetime.now(UTC)
    receipt = asyncio.run(
        _deliver(
            job,
            store=store,
            relative=relative,
            job_sha256=job_sha256,
            permit=permit,
            attempt=attempt,
            recover_uncertain=recover_uncertain,
            database=database,
            legacy_job=legacy_job,
        )
    )
    acceptance = _acceptance(target, job.batch.source.id)
    audit = {
        "mode": "execute",
        "actor": actor,
        "attempt": attempt,
        "job_sha256": job_sha256,
        "batch_sha256": permit.approved_batch_sha256,
        "target_fingerprint": permit.database_fingerprint,
        "connected_database": acceptance["connected_database"],
        "state": receipt["state"],
        "counts": receipt["counts"],
        "counts_schema_version": receipt["counts_schema_version"],
        "started_at": started.isoformat(),
        "finished_at": datetime.now(UTC).isoformat(),
        "recover_uncertain": recover_uncertain,
        "legacy_job": legacy_job,
        "indexer_verified": False,
        "human_approval": None,
        "acceptance": acceptance,
    }
    store.write_json(f"deliveries/{job_sha256}.{attempt}.cli-audit.json", audit)
    return {**audit, "database_written": True, "indexing_verified": False}


def _refuse(reason: str) -> int:
    print(json.dumps({"status": "refused", "reason": reason, "database_written": False}))
    return _EXIT_REFUSED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--isolated-test", action="store_true", dest="isolated_test")
    parser.add_argument("--recover-uncertain", action="store_true", dest="recover_uncertain")
    parser.add_argument(
        "--legacy-job", action="store_true", help="explicit historical Job compatibility only"
    )
    parser.add_argument("--job")
    parser.add_argument("--job-sha256")
    parser.add_argument("--attempt")
    parser.add_argument("--actor")
    args = parser.parse_args(argv)

    if args.check:
        if any((args.dry_run, args.preflight, args.execute, args.job, args.job_sha256, args.legacy_job)):
            parser.error("--check cannot carry a job or another mode")
        print(
            json.dumps(
                {
                    "mode": "explicit-a-to-c-four-table-delivery",
                    "database_written": False,
                    "reused": [
                        "pipeline.cycle.prepare_cycle_delivery",
                        "pipeline.ingest.prepare_delivery",
                        "pipeline.delivery.deliver_checked_job",
                        "pipeline.ingest.write_batch",
                    ],
                    "execute_scope": "auto-created one-shot isolated C PostgreSQL only",
                    "production_write_path": False,
                    "human_approval": None,
                    "quality_required_by_default": True,
                }
            )
        )
        return _EXIT_OK

    modes = [
        name
        for name, enabled in (
            ("dry-run", args.dry_run),
            ("preflight", args.preflight),
            ("execute", args.execute),
        )
        if enabled
    ]
    if len(modes) != 1:
        return _refuse("exactly one explicit mode is required; nothing is done by default")
    mode = modes[0]
    if args.legacy_job and mode != "execute":
        return _refuse("--legacy-job is an explicit execute compatibility choice only")
    if mode == "execute" and not args.isolated_test:
        return _refuse("--execute requires explicit --isolated-test opt-in")
    if not args.job or not args.job_sha256:
        return _refuse("--job and --job-sha256 are required")
    attempt = args.attempt
    actor = args.actor
    if mode == "execute":
        if attempt is None or _ATTEMPT.fullmatch(attempt) is None:
            return _refuse("a safe unique --attempt ID is required for --execute")
        if actor is None or _ACTOR.fullmatch(actor) is None:
            return _refuse("a bounded --actor identity is required for --execute")

    try:
        store = EvidenceStore(Path.cwd())
        job = _load_job(store, args.job, args.job_sha256)
        if mode == "dry-run":
            print(json.dumps(_dry_run(job)))
        elif mode == "preflight":
            print(json.dumps(_preflight(job)))
        else:
            assert attempt is not None and actor is not None
            print(
                json.dumps(
                    _execute(
                        job,
                        store=store,
                        relative=args.job,
                        job_sha256=args.job_sha256,
                        attempt=attempt,
                        actor=actor,
                        recover_uncertain=args.recover_uncertain,
                        legacy_job=args.legacy_job,
                    )
                )
            )
        return _EXIT_OK
    except PermissionError as exc:
        print(json.dumps({"status": "refused", "error_type": type(exc).__name__}))
        return _EXIT_REFUSED
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, SQLAlchemyError) as exc:
        # Never echo upstream payloads, connection URLs or credentials.
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return _EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())

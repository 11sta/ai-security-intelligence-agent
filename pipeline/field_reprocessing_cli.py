"""Prepare a legacy A field backfill plan, using only retained raw and read-only SQL."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.collect import local_directory, validate_target
from pipeline.field_backfill import FieldBackfillPermit, apply_field_backfill, verify_field_backfill
from pipeline.field_reprocessing import canonical, plan_digest, prepare_field_reprocessing
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", action="store_true")
    modes.add_argument("--write-local", action="store_true")
    modes.add_argument("--verify", action="store_true")
    parser.add_argument("--record-id", type=UUID, required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--raw-root", type=Path, required=True)
    parser.add_argument("--include-test-data", action="store_true")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--permit")
    parser.add_argument("--permit-sha256")
    parser.add_argument("--recover-uncertain", action="store_true")
    args = parser.parse_args(argv)
    if args.write_local != all((args.plan_sha256, args.permit, args.permit_sha256)) or (
        not args.write_local
        and any((args.plan_sha256, args.permit, args.permit_sha256, args.recover_uncertain))
    ):
        parser.error("write-local requires exact plan and permit hashes; other modes accept neither")
    engine = None
    commit_attempted = False
    try:
        workspace = Path.cwd()
        raw = RawEvidenceStore(local_directory(args.raw_root, workspace=workspace))
        store = EvidenceStore(workspace)
        url = os.environ.get("A_PIPELINE_DATABASE_URL", "")
        validate_target(url, args.database, args.role)
        engine = create_engine(
            url,
            isolation_level="READ COMMITTED" if args.write_local else "REPEATABLE READ",
            echo=False,
            connect_args={
                "connect_timeout": 5,
                "options": "-c statement_timeout=30000 -c lock_timeout=1000 -c search_path=pg_catalog,public",
            },
        )
        if args.verify:
            with Session(engine) as session:
                session.execute(text("SET TRANSACTION READ ONLY"))
                receipt = verify_field_backfill(
                    session,
                    record_id=args.record_id,
                    raw_store=raw,
                    include_test_data=args.include_test_data,
                    require_ready=False,
                )
            print(json.dumps({"state": "VERIFIED", "receipt": receipt, "database_written": False}))
            return 0
        if args.write_local:
            plan = json.loads(
                store.read_review(f"field-reprocessing/{args.plan_sha256}.plan.json", args.plan_sha256)
            )
            permit = FieldBackfillPermit.model_validate_json(
                store.read_review(args.permit, args.permit_sha256)
            )
            if permit.record_id != args.record_id or permit.plan_sha256 != args.plan_sha256:
                raise PermissionError("selected plan/record differs from permit")
            claim = {
                "request": permit.request,
                "record_id": str(args.record_id),
                "plan_sha256": args.plan_sha256,
                "permit_sha256": args.permit_sha256,
            }
            claim_path = f"field-reprocessing/{permit.request}.attempt.json"
            if args.recover_uncertain:
                existing = store.read_review(claim_path, plan_digest(claim))
                if existing != canonical(claim).encode():
                    raise PermissionError("retained attempt differs")
                # Recovery only reads the committed state. An absent receipt is
                # unresolved, never authorization to rerun a previous write.
            else:
                store.write_new(claim_path, canonical(claim).encode())
                with Session(engine) as session:
                    result = apply_field_backfill(
                        session,
                        plan=plan,
                        permit=permit,
                        raw_store=raw,
                        write_local=True,
                        include_test_data=args.include_test_data,
                    )
                    if result["state"] != "PENDING_COMMIT":
                        raise PermissionError("inspect existing backfill instead of writing again")
                    commit_attempted = True
                    session.commit()
            with Session(engine) as session:
                session.execute(text("SET TRANSACTION READ ONLY"))
                receipt = verify_field_backfill(
                    session,
                    record_id=args.record_id,
                    raw_store=raw,
                    include_test_data=args.include_test_data,
                    require_ready=False,
                )
            if (receipt["request"], receipt["plan_sha256"], receipt["permit_sha256"]) != (
                permit.request,
                permit.plan_sha256,
                args.permit_sha256,
            ):
                raise PermissionError("committed receipt belongs to another request")
            completion = {
                **claim,
                "state": "VERIFIED" if args.recover_uncertain else "COMMITTED",
                "receipt": receipt,
            }
            completion_path = f"field-reprocessing/{permit.request}.completion.json"
            content = canonical(completion).encode()
            try:
                store.write_new(completion_path, content)
            except FileExistsError:
                saved = store._path(store.review_root, completion_path).read_bytes()
                # Recovery state differs from the original terminal label only.
                if json.loads(saved).get("receipt") != receipt:
                    raise PermissionError("retained completion differs from database") from None
            print(json.dumps({**completion, "database_written": False if args.recover_uncertain else True}))
            return 0
        with Session(engine) as session:
            session.execute(text("SET TRANSACTION READ ONLY"))
            plan = prepare_field_reprocessing(
                session,
                record_id=args.record_id,
                raw_store=raw,
                include_test_data=args.include_test_data,
            )
        sha = plan_digest(plan)
        relative = f"field-reprocessing/{sha}.plan.json"
        content = canonical(plan).encode()
        try:
            store.write_new(relative, content)
        except FileExistsError:
            if store.read_review(relative, sha) != content:
                raise ValueError("retained field reprocessing plan differs") from None
        print(
            json.dumps(
                {
                    "state": plan["state"],
                    "plan": relative,
                    "plan_sha256": sha,
                    "record_id": plan["record_id"],
                    "cve_id": plan["cve_id"],
                    "database_written": False,
                    "checked_delivery_authorized": False,
                }
            )
        )
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, PermissionError, SQLAlchemyError) as exc:
        # Driver exception messages may contain credentials or host configuration.
        print(
            json.dumps(
                {
                    "state": "UNKNOWN_COMMIT_OR_RECEIPT" if commit_attempted else "PAUSED",
                    "error_type": type(exc).__name__,
                    "database_written": None if commit_attempted else False,
                }
            )
        )
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

"""Read-only legacy KEV plan or one operator-permitted supplemental transaction."""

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
from pipeline.kev_reprocessing import (
    KevReprocessingPermit,
    _json,
    apply_kev_reprocessing,
    digest,
    has_kev_reprocessing,
    prepare_kev_reprocessing,
)
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--write-local", action="store_true")
    parser.add_argument("--recover-uncertain", action="store_true")
    parser.add_argument("--include-test-data", action="store_true")
    parser.add_argument("--record-id", type=UUID)
    parser.add_argument("--raw-root", type=Path)
    for key in ("database", "role", "plan-sha256", "permit", "permit-sha256"):
        parser.add_argument("--" + key)
    args = parser.parse_args(argv)
    if args.check and not any(v for k, v in vars(args).items() if k != "check"):
        print(json.dumps({"mode": "legacy-kev-supplemental-retention", "database_written": False}))
        return 0
    if (
        args.check
        or args.prepare == args.write_local
        or not all((args.database, args.role, args.record_id, args.raw_root))
        or (args.write_local and not all((args.plan_sha256, args.permit, args.permit_sha256)))
        or (args.prepare and any((args.plan_sha256, args.permit, args.permit_sha256, args.recover_uncertain)))
    ):
        parser.error("select prepare or write-local with exact target, record, raw root and operator permit")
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
            isolation_level="READ COMMITTED",
            echo=False,
            connect_args={
                "connect_timeout": 5,
                "options": "-c statement_timeout=30000 -c lock_timeout=5000 -c search_path=pg_catalog,public",
            },
        )
        with Session(engine) as session:
            if args.prepare:
                session.execute(text("SET TRANSACTION READ ONLY"))
                plan = prepare_kev_reprocessing(
                    session, record_id=args.record_id, raw_store=raw, include_test_data=args.include_test_data
                )
                sha = digest(plan)
                relative = f"kev-reprocessing/{sha}.plan.json"
                content = _json(plan).encode()
                try:
                    store.write_new(relative, content)
                except FileExistsError:
                    if store.read_review(relative, sha) != content:
                        raise ValueError("retained reprocessing plan differs") from None
                print(
                    json.dumps(
                        {
                            "state": "ALREADY_REPROCESSED"
                            if has_kev_reprocessing(session, args.record_id)
                            else "READ_ONLY_PLAN",
                            "plan": relative,
                            "plan_sha256": sha,
                            "entry_count": plan["entry_count"],
                            "claim_count": plan["claim_count"],
                            "database_written": False,
                            "human_quality": None,
                        }
                    )
                )
                return 0
            plan = json.loads(
                store.read_review(f"kev-reprocessing/{args.plan_sha256}.plan.json", args.plan_sha256)
            )
            permit = KevReprocessingPermit.model_validate_json(
                store.read_review(args.permit, args.permit_sha256)
            )
            if permit.record_id != args.record_id:
                raise PermissionError("selected record differs from permit")
            prefix = f"kev-reprocessing/{permit.request}"
            start = {
                "request": permit.request,
                "target_sha256": permit.target_sha256,
                "plan_sha256": args.plan_sha256,
                "permit_sha256": args.permit_sha256,
            }
            try:
                store.write_json(prefix + ".started.json", start)
            except FileExistsError:
                path = store._path(store.review_root, prefix + ".started.json")
                with path.open("rb") as stream:
                    content = stream.read(8193)
                if len(content) > 8192:
                    raise ValueError("oversized attempt journal") from None
                previous = json.loads(content)
                if not args.recover_uncertain or previous != start:
                    raise PermissionError(
                        "prior attempt retained; explicit matching recovery required"
                    ) from None
            result = apply_kev_reprocessing(
                session,
                plan=plan,
                permit=permit,
                raw_store=raw,
                write_local=True,
                include_test_data=args.include_test_data,
            )
            if result["state"] == "PENDING_COMMIT":
                commit_attempted = True
                session.commit()
                result.update(state="COMMITTED", database_written=True)
        # The immutable database audit is authoritative; an absent filesystem
        # receipt after a commit requires inspection, never a blind retry.
        final_path = store._path(store.review_root, prefix + ".completed.json")
        if not final_path.exists():
            store.write_json(prefix + ".completed.json", result)
        else:
            with final_path.open("rb") as stream:
                content = stream.read(2_000_001)
            if len(content) > 2_000_000:
                raise ValueError("oversized completion receipt")
            previous = json.loads(content)
            if any(
                previous.get(key) != result.get(key)
                for key in ("audit_set_sha256", "request", "plan_sha256", "permit_sha256", "audit_count")
            ):
                raise ValueError("retained completion differs from database audit")
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, SQLAlchemyError) as exc:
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

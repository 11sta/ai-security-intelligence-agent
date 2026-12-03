"""Read-only plan or one explicitly permitted local CNA SSVC supplement."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.cna_ssvc_reprocessing import (
    CnaSsvcReprocessingPermit,
    _json,
    apply_cna_ssvc_reprocessing,
    digest,
    prepare_cna_ssvc_reprocessing,
    verify_cna_ssvc_reprocessing,
)
from pipeline.collect import local_directory, validate_target
from pipeline.persistence.models import SourceRecord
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
    if args.check and not any(value for key, value in vars(args).items() if key != "check"):
        print(json.dumps({"mode": "cna-ssvc-retention-reprocess", "database_written": False}))
        return 0
    if (
        args.check
        or args.prepare == args.write_local
        or not all((args.database, args.role, args.record_id, args.raw_root))
        or (args.write_local and not all((args.plan_sha256, args.permit, args.permit_sha256)))
        or (args.prepare and any((args.plan_sha256, args.permit, args.permit_sha256, args.recover_uncertain)))
    ):
        parser.error("select prepare or write-local with exact target, record, raw root and permit")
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
        if args.prepare:
            with Session(engine) as session:
                session.execute(text("SET TRANSACTION READ ONLY"))
                plan = prepare_cna_ssvc_reprocessing(
                    session,
                    record_id=args.record_id,
                    raw_store=raw,
                    include_test_data=args.include_test_data,
                )
            if plan.get("state") == "ALREADY_REPROCESSED":
                print(json.dumps({**plan, "plan": None}))
                return 0
            plan_sha = digest(plan)
            relative = f"cna-ssvc-reprocessing/{plan_sha}.plan.json"
            content = _json(plan).encode()
            try:
                store.write_new(relative, content)
            except FileExistsError:
                if store.read_review(relative, plan_sha) != content:
                    raise ValueError("retained CNA SSVC plan differs") from None
            print(
                json.dumps(
                    {
                        "state": "READ_ONLY_PLAN",
                        "plan": relative,
                        "plan_sha256": plan_sha,
                        "source_code": plan["source_code"],
                        "cve_id": plan["cve_id"],
                        "metrics_count": plan["metrics_count"],
                        "database_written": False,
                        "human_quality": None,
                    }
                )
            )
            return 0

        plan_path = f"cna-ssvc-reprocessing/{args.plan_sha256}.plan.json"
        plan = json.loads(store.read_review(plan_path, args.plan_sha256))
        permit = CnaSsvcReprocessingPermit.model_validate_json(
            store.read_review(args.permit, args.permit_sha256)
        )
        if permit.record_id != args.record_id:
            raise PermissionError("selected source record differs from permit")
        prefix = f"cna-ssvc-reprocessing/{permit.request}"
        attempt = {
            "request": permit.request,
            "target_sha256": permit.target_sha256,
            "plan_sha256": args.plan_sha256,
            "permit_sha256": args.permit_sha256,
        }
        try:
            store.write_json(prefix + ".started.json", attempt)
        except FileExistsError:
            path = store._path(store.review_root, prefix + ".started.json")
            with path.open("rb") as stream:
                prior_raw = stream.read(8193)
            if len(prior_raw) > 8192:
                raise ValueError("oversized CNA SSVC attempt journal") from None
            prior = json.loads(prior_raw)
            if not args.recover_uncertain or prior != attempt:
                raise PermissionError("prior attempt retained; explicit matching recovery required") from None

        with Session(engine) as session:
            result = apply_cna_ssvc_reprocessing(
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

        # A fresh READ ONLY transaction confirms database state after commit.
        with Session(engine) as verify_session:
            verify_session.execute(text("SET TRANSACTION READ ONLY"))
            record = verify_session.get(SourceRecord, permit.record_id)
            if record is None:
                raise ValueError("source record missing after CNA SSVC supplement")
            receipt = verify_cna_ssvc_reprocessing(verify_session, record, raw)
            if (receipt["request"], receipt["plan_sha256"], receipt["permit_sha256"]) != (
                permit.request,
                args.plan_sha256,
                digest(permit.model_dump(mode="json")),
            ):
                raise PermissionError("post-commit CNA SSVC receipt differs")
            verify_session.rollback()
        result["readback"] = receipt
        result["database_written"] = result.get("database_written", False)
        completion = {**result, "state": "COMMITTED", "database_written": result["database_written"]}
        final_path = store._path(store.review_root, prefix + ".completed.json")
        if not final_path.exists():
            store.write_json(prefix + ".completed.json", completion)
        else:
            with final_path.open("rb") as stream:
                saved_raw = stream.read(2_000_001)
            if len(saved_raw) > 2_000_000:
                raise ValueError("oversized CNA SSVC completion receipt")
            saved = json.loads(saved_raw)
            if any(
                saved.get(key) != completion.get(key)
                for key in ("request", "plan_sha256", "permit_sha256", "readback")
            ):
                raise ValueError("retained CNA SSVC completion differs from database audit")
        print(json.dumps(completion, ensure_ascii=False, default=str))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, PermissionError, SQLAlchemyError) as exc:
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

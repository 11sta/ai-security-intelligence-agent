"""Controlled retained-CVE discovery; no network, schema creation or C writes."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.collect import local_directory, validate_target
from pipeline.kev_reprocessing import _json, digest
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.retained_intake import (
    RetainedInput,
    RetainedPermit,
    apply_retained_intake,
    prepare_retained_intake,
    verify_retained_intake,
)
from pipeline.storage import EvidenceStore
from pipeline.version_review_recovery import (
    VersionReviewPermit,
    apply_version_review_recovery,
    prepare_version_review_recovery,
    verify_version_review_recovery,
)


def _save(store: EvidenceStore, path: str, value: dict[str, Any]) -> None:
    content = _json(value).encode()
    try:
        store.write_new(path, content)
    except FileExistsError:
        if store.read_review(path, digest(value)) != content:
            raise PermissionError("retained output differs") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", action="store_true")
    modes.add_argument("--write-local", action="store_true")
    modes.add_argument("--verify", action="store_true")
    modes.add_argument("--recover-uncertain", action="store_true")
    parser.add_argument("--database", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--raw-root", type=Path, required=True)
    parser.add_argument("--source-code")
    parser.add_argument("--cve-id")
    parser.add_argument("--raw-file")
    parser.add_argument("--raw-sha256")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--permit")
    parser.add_argument("--permit-sha256")
    parser.add_argument("--include-test-data", action="store_true")
    parser.add_argument("--review-version-fields", action="store_true")
    args = parser.parse_args(argv)
    namespace = "version-review-recovery" if args.review_version_fields else "retained-intake"
    inputs = (args.source_code, args.cve_id, args.raw_file, args.raw_sha256)
    authorization = (args.plan_sha256, args.permit, args.permit_sha256)
    if (args.prepare and (not all(inputs) or any(authorization))) or (
        not args.prepare and (any(inputs) or not all(authorization))
    ):
        parser.error("prepare requires exact input; other modes require exact plan and permit hashes")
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
        if args.prepare:
            item = RetainedInput(
                source_code=args.source_code,
                cve_id=args.cve_id,
                raw_uri=str(Path(args.raw_file).resolve()),
                raw_sha256=args.raw_sha256,
            )
            with Session(engine) as session:
                session.execute(text("SET TRANSACTION READ ONLY"))
                prepare = (
                    prepare_version_review_recovery if args.review_version_fields else prepare_retained_intake
                )
                plan = prepare(session, item=item, raw_store=raw, include_test_data=args.include_test_data)
            sha = digest(plan)
            relative = f"{namespace}/{sha}.plan.json"
            _save(store, relative, plan)
            print(
                json.dumps(
                    {
                        "state": plan["state"],
                        "plan": relative,
                        "plan_sha256": sha,
                        "database_written": False,
                        "checked_delivery_authorized": False,
                    }
                )
            )
            return 0
        plan = json.loads(store.read_review(f"{namespace}/{args.plan_sha256}.plan.json", args.plan_sha256))
        permit_content = store.read_review(args.permit, args.permit_sha256)
        permit = (
            VersionReviewPermit.model_validate_json(permit_content)
            if args.review_version_fields
            else RetainedPermit.model_validate_json(permit_content)
        )
        if permit.plan_sha256 != args.plan_sha256:
            raise PermissionError("selected plan differs from permit")
        claim = {
            "request": permit.request,
            "plan_sha256": args.plan_sha256,
            "permit_sha256": args.permit_sha256,
            "target_sha256": permit.target_sha256,
        }
        prefix = f"{namespace}/{permit.request}"
        if args.write_local:
            # Never overwrite an earlier attempt, even if the caller thinks it failed.
            store.write_new(prefix + ".attempt.json", _json(claim).encode())
            with Session(engine) as session:
                if isinstance(permit, VersionReviewPermit):
                    result = apply_version_review_recovery(
                        session,
                        plan=plan,
                        permit=permit,
                        raw_store=raw,
                        write_local=True,
                        include_test_data=args.include_test_data,
                    )
                else:
                    result = apply_retained_intake(
                        session,
                        plan=plan,
                        permit=permit,
                        raw_store=raw,
                        write_local=True,
                        include_test_data=args.include_test_data,
                    )
                if result["state"] != "PENDING_COMMIT":
                    raise PermissionError("existing discovery must be verified instead of rewritten")
                commit_attempted = True
                session.commit()
        elif args.recover_uncertain:
            store.read_review(prefix + ".attempt.json", digest(claim))
        with Session(engine) as session:
            session.execute(text("SET TRANSACTION READ ONLY"))
            if isinstance(permit, VersionReviewPermit):
                receipt = verify_version_review_recovery(
                    session, plan=plan, permit=permit, raw_store=raw, include_test_data=args.include_test_data
                )
            else:
                receipt = verify_retained_intake(
                    session, plan=plan, permit=permit, raw_store=raw, include_test_data=args.include_test_data
                )
        completion = {**claim, "receipt": receipt}
        if args.write_local or args.recover_uncertain:
            _save(store, prefix + ".completion.json", completion)
        print(
            json.dumps(
                {
                    "state": "COMMITTED" if args.write_local else "VERIFIED",
                    "receipt": receipt,
                    "database_written": bool(args.write_local),
                }
            )
        )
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

"""Explicit offline quality check for a retained Job; no ingestion authority."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from pipeline.quality import audit_saved_job
from pipeline.storage import EvidenceStore


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--job")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.check:
        if args.job or args.sha256:
            parser.error("check mode cannot read job inputs")
        print(json.dumps({"state": "AVAILABLE", "database_written": False, "human_quality": None}))
        return 0
    if not args.job or not args.sha256:
        parser.error("explicit job path and SHA256 required; no automatic work")
    try:
        result = audit_saved_job(EvidenceStore(Path.cwd()), relative=args.job, job_sha256=args.sha256)
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print(json.dumps({"state": "REJECT", "error_type": type(exc).__name__, "database_written": False}))
        return 1
    print(json.dumps(result))
    return 0 if result["state"] == "AUTOMATED_READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())

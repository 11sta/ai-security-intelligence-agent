"""Read local diagnostic history as JSON or human-readable text; no DB connection."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from pipeline.alert_log import query_alert_logs, render_alert_logs
from pipeline.storage import EvidenceStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--query", action="store_true")
    parser.add_argument("--source")
    parser.add_argument("--target-sha256")
    parser.add_argument("--severity", choices=("info", "review", "warning"))
    parser.add_argument("--since", type=datetime.fromisoformat)
    parser.add_argument("--until", type=datetime.fromisoformat)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--format", choices=("json", "text"))
    parser.add_argument("--include-test-data", action="store_true")
    args = parser.parse_args(argv)
    if args.check and not any(
        (
            args.query,
            args.source,
            args.target_sha256,
            args.severity,
            args.since,
            args.until,
            args.limit is not None,
            args.format,
            args.include_test_data,
        )
    ):
        print(json.dumps({"mode": "local-alert-history", "database_written": False}))
        return 0
    if args.check or not args.query:
        parser.error("explicit query required")
    try:
        result = query_alert_logs(
            EvidenceStore(Path.cwd()),
            source_code=args.source,
            target_sha256=args.target_sha256,
            severity=args.severity,
            since=args.since,
            until=args.until,
            limit=args.limit if args.limit is not None else 50,
            include_test_data=args.include_test_data,
        )
        if args.format == "text":
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            print(render_alert_logs(result))
        else:
            print(json.dumps(result))
        return 0
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

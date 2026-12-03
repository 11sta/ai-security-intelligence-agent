"""Safe pipeline entry; explicit capture or offline processing, never SQL writes.

Retained evidence produces reviewable C-shaped files. Live scheduling and the C
writer remain separate stages; this CLI cannot approve or ingest real data.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
from csv import Error as CsvError
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pipeline.enrich.batch import process_enrichment_plan
from pipeline.enrich.cve import cve_projection, parse_cna, parse_nvd
from pipeline.enrich.epss import parse_epss
from pipeline.processing import html_body
from pipeline.review import capture_source, process_receipt
from pipeline.runtime import load_plan, run_service
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore


def process_file(
    path: Path, *, expected_hash: str, format_name: str, epss_ids: frozenset[str] | None = None
) -> dict:
    resolved = path.resolve()
    if not resolved.is_relative_to(Path("data/raw").resolve()):
        raise ValueError("input must be retained evidence inside data/raw")
    if re.fullmatch(r"[0-9a-f]{64}", expected_hash) is None:
        raise ValueError("expected raw SHA256 required")
    with resolved.open("rb") as stream:
        content = stream.read(64_000_001)
    if len(content) > 64_000_000 or hashlib.sha256(content).hexdigest() != expected_hash:
        raise ValueError("raw hash mismatch or oversized input")
    values: dict[str, Any]
    if format_name in {"cna", "nvd"}:
        fact_cve = parse_cna(content) if format_name == "cna" else parse_nvd(content)
        values = {
            "c_projection": cve_projection(fact_cve),
            "a_facts": fact_cve.model_dump(mode="json"),
        }
    elif format_name == "epss":
        if epss_ids is None:
            raise ValueError("EPSS requires explicit local CVE IDs, not unrestricted bulk output")
        values = {
            "a_facts": [fact.model_dump(mode="json") for fact in parse_epss(content, include_ids=epss_ids)],
            "c_projection": None,
            "limitation": "C EPSS field extension not approved",
        }
    elif format_name == "html":
        values = {"body_text": html_body(content), "classification": "unknown"}
    else:
        raise ValueError("unsupported processing format")
    return {
        "raw_sha256": expected_hash,
        "parser_version": "pipeline-offline-v1",
        "format": format_name,
        "result": values,
        "database_written": False,
        "index_triggered": False,
        "human_approval": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--format", choices=["cna", "nvd", "epss", "html"])
    parser.add_argument("--capture-source", choices=sorted(SOURCES))
    parser.add_argument("--batch")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--receipt")
    parser.add_argument("--receipt-sha256")
    parser.add_argument("--cve-id", action="append")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--schedule-file", type=Path)
    parser.add_argument("--duration-seconds", type=int)
    parser.add_argument("--enrich-plan")
    parser.add_argument("--enrich-plan-sha256")
    args = parser.parse_args(argv)
    if args.check:
        if any(
            (
                args.input,
                args.sha256,
                args.format,
                args.capture_source,
                args.batch,
                args.live,
                args.receipt,
                args.receipt_sha256,
                args.cve_id,
                args.serve,
                args.schedule_file,
                args.duration_seconds,
                args.enrich_plan,
                args.enrich_plan_sha256,
            )
        ):
            parser.error("--check cannot process input")
        print(
            json.dumps(
                {
                    "mode": "explicit-capture-or-offline-review",
                    "database_written": False,
                    "live_scheduler": False,
                    "c_writer": False,
                }
            )
        )
        return 0
    if (not args.input or not args.sha256 or not args.format) and (
        not args.capture_source and not args.receipt and not args.serve and not args.enrich_plan
    ):
        parser.error("explicit capture or retained input required; automatic work disabled")
    try:
        if args.enrich_plan:
            if not args.enrich_plan_sha256 or any(
                (
                    args.input,
                    args.sha256,
                    args.format,
                    args.capture_source,
                    args.batch,
                    args.live,
                    args.receipt,
                    args.receipt_sha256,
                    args.cve_id,
                    args.serve,
                    args.schedule_file,
                    args.duration_seconds,
                )
            ):
                parser.error("enrichment requires plan SHA256; no mixed/network modes")
            result, relative = process_enrichment_plan(
                EvidenceStore(Path.cwd()),
                relative=args.enrich_plan,
                plan_sha256=args.enrich_plan_sha256,
            )
            print(json.dumps({"status": result["status"], "output": relative, "database_written": False}))
            return 0
        if args.enrich_plan_sha256:
            parser.error("enrichment SHA256 requires --enrich-plan")
        if args.serve:
            if (
                not args.live
                or not args.schedule_file
                or not args.duration_seconds
                or any(
                    (
                        args.input,
                        args.sha256,
                        args.format,
                        args.capture_source,
                        args.batch,
                        args.receipt,
                        args.receipt_sha256,
                        args.cve_id,
                    )
                )
            ):
                parser.error("serve requires --live --schedule-file --duration-seconds; no mixed modes")
            plan = load_plan(args.schedule_file, workspace=Path.cwd())
            return asyncio.run(
                run_service(plan, workspace=Path.cwd(), live=True, duration_seconds=args.duration_seconds)
            )
        if args.schedule_file or args.duration_seconds:
            parser.error("schedule options require --serve")
        epss_ids = frozenset(args.cve_id) if args.cve_id is not None else None
        if epss_ids is not None and any(re.fullmatch(r"CVE-\d{4}-\d{4,}", item) is None for item in epss_ids):
            parser.error("invalid EPSS CVE scope")
        store = EvidenceStore(Path.cwd())
        if args.capture_source:
            if (
                not args.batch
                or not args.live
                or any((args.input, args.sha256, args.format, args.receipt, args.receipt_sha256))
            ):
                parser.error("capture requires --batch --live; cannot mix offline arguments")
            if epss_ids is not None:
                parser.error("CVE scope belongs to offline processing, not capture")
            receipt, relative, digest = capture_source(
                store,
                batch=args.batch,
                source_id=args.capture_source,
                live=True,
            )
            print(
                json.dumps(
                    {
                        "status": receipt.state,
                        "receipt": relative,
                        "receipt_sha256": digest,
                        "database_written": False,
                    }
                )
            )
            return 0 if receipt.state == "CAPTURED_UNAUDITED" else 1
        if args.receipt:
            if not args.receipt_sha256 or any((args.input, args.sha256, args.format, args.batch, args.live)):
                parser.error("receipt requires its SHA256; cannot mix capture/raw arguments")
            result, relative = process_receipt(
                store,
                relative=args.receipt,
                receipt_sha256=args.receipt_sha256,
                epss_ids=epss_ids,
            )
            print(json.dumps({"status": result["status"], "output": relative, "database_written": False}))
            return 1 if result["status"] == "PAUSED_REVIEW" else 0
        if args.batch or args.live or args.receipt_sha256:
            parser.error("unexpected capture/receipt option for raw processing")
        if epss_ids is not None and args.format != "epss":
            parser.error("CVE scope applies only to EPSS processing")
        result = process_file(
            args.input, expected_hash=args.sha256, format_name=args.format, epss_ids=epss_ids
        )
        # All output is local reviewed file data. Do not log untrusted payloads.
        digest = hashlib.sha256(json.dumps(result, sort_keys=True, default=str).encode()).hexdigest()
        destination = store.write_json(f"{digest}.json", result)
        print(json.dumps({"output": str(destination), "database_written": False}))
        return 0
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        EOFError,
        CsvError,
        ValidationError,
        PermissionError,
        RuntimeError,
        ModuleNotFoundError,
    ) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

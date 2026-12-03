"""Replay retained CNA/NVD/KEV evidence through the installed A pipeline on isolated PostgreSQL."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session

from pipeline.cycle import run_checked_cycle, run_cycle
from pipeline.delivery import DeliveryJob, recompute_quality_report
from pipeline.enrich.selection import read_selection
from pipeline.ingest import SourceFact
from pipeline.persistence.base import Base
from pipeline.persistence.cve5_parser_adapter import CVE5SourceParser
from pipeline.persistence.kev_parser_adapter import KevSourceParser
from pipeline.persistence.models import (
    FieldAssertion,
    IngestRun,
    OutboxEvent,
    Source,
    SourceCheckpoint,
    SourceRecord,
    Vulnerability,
)
from pipeline.persistence.nvd_parser_adapter import NvdSourceParser
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.relevance.registry import load_product_registry
from pipeline.relevance.service import RelevanceService
from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.legacy.factory import SourcePipeline
from pipeline.ssvc_retention import (
    SSVC_RETENTION_POLICY,
    audit_ssvc_retention,
    require_ssvc_metrics,
)
from pipeline.storage import EvidenceStore

EXPECTED_CVES = {"CVE-2025-29770", "CVE-2025-30165"}
PROCESS_ROLE = "a_proc"
OWNER_ROLE = "a_owner"
MAX_EVIDENCE_BYTES = 64_000_000


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _read_json(path: Path) -> tuple[bytes, dict[str, Any]]:
    payload = path.read_bytes()
    if len(payload) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"retained evidence exceeds byte budget: {path.name}")
    value = json.loads(payload)
    if not isinstance(value, dict):
        raise TypeError(f"expected JSON object: {path.name}")
    return payload, value


def _bundle_path(root: Path, relative: str) -> Path:
    candidate = Path(relative)
    resolved_root = root.resolve()
    if (
        candidate.is_absolute()
        or "\\" in relative
        or any(
            part in {"", ".", ".."} or re.fullmatch(r"[A-Za-z0-9_.-]+", part) is None
            for part in candidate.parts
        )
    ):
        raise ValueError("retained input path escapes its read-only evidence mount")
    current = resolved_root
    for part in candidate.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("retained input path contains a symbolic link")
    resolved = current.resolve()
    if not resolved.is_relative_to(resolved_root):
        raise ValueError("retained input path escapes its read-only evidence mount")
    return resolved


def _load_bundle(root: Path) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    expected_manifest_hash = os.environ.get("A_RETAINED_BUNDLE_SHA256", "")
    if re.fullmatch(r"[0-9a-f]{64}", expected_manifest_hash) is None:
        raise ValueError("A_RETAINED_BUNDLE_SHA256 must bind the retained input manifest")
    manifest_bytes, manifest = _read_json(_bundle_path(root, "bundle-manifest.json"))
    if _sha256(manifest_bytes) != expected_manifest_hash:
        raise ValueError("retained input manifest hash does not match the host supplied digest")
    if manifest.get("schema_version") != "a-retained-replay-input-v1" or manifest.get("synthetic"):
        raise ValueError("unsupported or synthetic retained input bundle")

    retained: dict[str, list[dict[str, Any]]] = {}
    for kind in ("cna", "nvd"):
        spec = manifest["selections"][kind]
        receipt_bytes, receipt = _read_json(_bundle_path(root, spec["receipt_file"]))
        if _sha256(receipt_bytes) != spec["receipt_sha256"]:
            raise ValueError(f"{kind} selection receipt hash mismatch")
        accepted = receipt.get("accepted")
        entries = spec.get("entries")
        if not isinstance(accepted, list) or not isinstance(entries, list):
            raise TypeError(f"{kind} selection is malformed")
        rows_by_id = {row["id"]: row for row in accepted}
        entries_by_id = {entry["id"]: entry for entry in entries}
        if set(rows_by_id) != EXPECTED_CVES or set(entries_by_id) != EXPECTED_CVES:
            raise ValueError(f"{kind} input does not contain exactly the retained CVE pair")
        selected: list[dict[str, Any]] = []
        for cve_id in sorted(EXPECTED_CVES):
            row = rows_by_id[cve_id]
            entry = entries_by_id[cve_id]
            if row["sha256"] != entry["sha256"] or row["locator"] != entry["locator"]:
                raise ValueError(f"{kind} manifest differs from its original selection receipt")
            raw = _bundle_path(root, entry["raw_file"]).read_bytes()
            if len(raw) > MAX_EVIDENCE_BYTES or _sha256(raw) != row["sha256"]:
                raise ValueError(f"{kind} raw hash mismatch for {cve_id}")
            document = json.loads(raw)
            raw_id = (
                document.get("cveMetadata", {}).get("cveId")
                if kind == "cna"
                else document.get("cve", {}).get("id")
            )
            if raw_id != cve_id:
                raise ValueError(f"{kind} raw identity mismatch for {cve_id}")
            if kind == "nvd":
                response = _bundle_path(root, entry["response_file"]).read_bytes()
                if _sha256(response) != entry["response_sha256"]:
                    raise ValueError(f"NVD response wrapper hash mismatch for {cve_id}")
                if json.loads(response).get("vulnerabilities") != [document]:
                    raise ValueError(f"NVD response wrapper does not bind exactly {cve_id}")
            selected.append({**row, **entry, "raw": raw})
        retained[kind] = selected

    kev = manifest["kev"]
    receipt_bytes, receipt = _read_json(_bundle_path(root, kev["receipt_file"]))
    if _sha256(receipt_bytes) != kev["receipt_sha256"]:
        raise ValueError("KEV source record readback hash mismatch")
    matching = [
        row
        for source in receipt["sources"]
        if source["code"] == "cisa_kev"
        for row in source["records"]
        if row["id"] == kev["record_id"]
    ]
    if len(matching) != 1 or matching[0]["sha256"] != kev["sha256"]:
        raise ValueError("KEV input is not bound to exactly one retained source record")
    kev_raw = _bundle_path(root, kev["raw_file"]).read_bytes()
    if len(kev_raw) > MAX_EVIDENCE_BYTES or _sha256(kev_raw) != kev["sha256"]:
        raise ValueError("KEV catalog hash mismatch")
    retained["kev"] = [
        {
            "id": kev["native_id"],
            "sha256": kev["sha256"],
            "locator": kev["locator"],
            "captured_at": kev["captured_at"],
            "raw": kev_raw,
        }
    ]
    return manifest, retained


class RetainedCollector(BaseCollector):
    cursor_type = "explicit_review_snapshot"

    def __init__(self, source_code: str, rows: list[dict[str, Any]]) -> None:
        self.source_code = source_code
        self.rows = rows
        identity = [(row["id"], row["sha256"]) for row in rows]
        self.cursor = "sha256:" + _sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
        )

    async def collect(
        self, committed_cursor: str | None, *, etag: str | None = None
    ) -> CollectionBatch:
        if committed_cursor not in (None, self.cursor) or etag is not None:
            raise ValueError("unexpected cursor state for bounded retained snapshot")
        items = []
        for row in self.rows:
            published_at = row.get("fact", {}).get("published_at")
            modified_at = row.get("fact", {}).get("modified_at")
            items.append(
                CollectedItem(
                    source_code=self.source_code,
                    native_id=row["id"],
                    operation="snapshot",
                    source_locator=row["locator"],
                    published_at=datetime.fromisoformat(published_at) if published_at else None,
                    modified_at=datetime.fromisoformat(modified_at) if modified_at else None,
                    metadata={
                        "retained_capture_sha256": row["sha256"],
                        "original_captured_at": row["captured_at"],
                        "network_collection": False,
                    },
                )
            )
        return CollectionBatch(
            items=tuple(items),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type,
                value=self.cursor,
                changed=committed_cursor != self.cursor,
            ),
        )


class RetainedFetcher:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = {row["id"]: row for row in rows}

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        row = self.rows[item.native_id]
        if item.source_locator != row["locator"]:
            raise ValueError("collector locator does not match retained receipt")
        raw = row["raw"]
        if _sha256(raw) != row["sha256"]:
            raise ValueError("retained raw changed after admission")
        return raw, "application/json"


def _database_engines() -> tuple[Any, Any, str]:
    owner_value = os.environ.get("A_OWNER_DATABASE_URL", "")
    process_value = os.environ.get("DATABASE_URL", "")
    expected_database = os.environ.get("A_EXPECTED_DATABASE", "")
    if re.fullmatch(r"aonly_[a-f0-9]{8}", expected_database) is None:
        raise ValueError("A_EXPECTED_DATABASE must be a fresh aonly_<8 hex> database")
    owner_url = make_url(owner_value)
    process_url = make_url(process_value)
    if (
        owner_url.drivername != "postgresql+psycopg"
        or process_url.drivername != owner_url.drivername
        or owner_url.database != expected_database
        or process_url.database != expected_database
        or owner_url.username != OWNER_ROLE
        or process_url.username != PROCESS_ROLE
        or owner_url.host != "postgres"
        or process_url.host != "postgres"
        or owner_url.port != 5432
        or process_url.port != 5432
    ):
        raise ValueError("A-only smoke accepts only the named private PostgreSQL test target")
    options = "-c statement_timeout=60000 -c lock_timeout=2000"
    owner_engine = create_engine(
        URL.create(**owner_url._asdict()),
        connect_args={"connect_timeout": 5, "options": options},
    )
    process_engine = create_engine(
        URL.create(**process_url._asdict()),
        connect_args={"connect_timeout": 5, "options": options},
    )
    return owner_engine, process_engine, expected_database


def _prepare_schema(owner_engine: Any, process_engine: Any) -> None:
    with owner_engine.begin() as connection:
        if connection.scalar(text("SELECT current_user")) != OWNER_ROLE:
            raise ValueError("schema owner connection identity mismatch")
        if connection.scalar(
            text("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
        ):
            raise ValueError("A-only database is not empty; refusing to reuse it")
        existing_role = connection.scalar(
            text("SELECT 1 FROM pg_roles WHERE rolname=:role"), {"role": PROCESS_ROLE}
        )
        if existing_role is not None:
            raise ValueError("A-only database cluster already contains the process role")
        connection.execute(
            text("CREATE ROLE a_proc LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION")
        )
    Base.metadata.create_all(owner_engine)
    with owner_engine.begin() as connection:
        connection.execute(
            text(
                "DO $$ BEGIN "
                "EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database()); "
                "EXECUTE format('GRANT CONNECT ON DATABASE %I TO a_proc', current_database()); "
                "END $$"
            )
        )
        connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
        connection.execute(text("GRANT USAGE ON SCHEMA public TO a_proc"))
        connection.execute(
            text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO a_proc")
        )
        connection.execute(text("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO a_proc"))
    with process_engine.connect() as connection:
        if connection.scalar(text("SELECT current_user")) != PROCESS_ROLE:
            raise ValueError("A-only processing connection identity mismatch")
        if connection.scalar(text("SELECT current_setting('transaction_read_only')")) != "off":
            raise ValueError("A-only processing connection unexpectedly defaults to read only")


def _source_spec(code: str, adapter: str, rows: list[dict[str, Any]], category: str) -> Source:
    endpoint = {
        "cve_git": "https://github.com/CVEProject/cvelistV5.git",
        "nvd_api_v2": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    }.get(adapter, rows[0]["locator"])
    return Source(
        code=code,
        name=f"Retained acceptance {code}",
        category=category,
        adapter=adapter,
        enabled=True,
        config={
            "endpoint": endpoint,
            "implementation_status": "ready",
            "verification_status": "sample_validated",
            "scheduler_enabled": False,
            "replay_only": True,
        },
    )


def _ingest_source(
    engine: Any,
    *,
    code: str,
    batch: str,
    target_sha256: str,
    adapter: str,
    category: str,
    rows: list[dict[str, Any]],
    parser: Any,
    raw_store: RawEvidenceStore,
    store: EvidenceStore,
    repo_root: Path,
) -> dict[str, Any]:
    with Session(engine) as session:
        if session.scalar(select(Source).where(Source.code == code)) is not None:
            raise ValueError(f"fresh A-only test database unexpectedly contains {code}")
        session.add(_source_spec(code, adapter, rows, category))
        session.commit()
    collector = RetainedCollector(code, rows)
    started = time.monotonic()
    with Session(engine) as session:
        receipt, relative, digest = asyncio.run(
            run_cycle(
                session,
                source_code=code,
                batch=batch,
                target_sha256=target_sha256,
                raw_store=raw_store,
                repo_root=str(repo_root),
                store=store,
                live=True,
                write_local=True,
                components=SourcePipeline(collector, RetainedFetcher(rows), parser),
            )
        )
    elapsed = round(time.monotonic() - started, 3)
    result = receipt.get("result")
    if (
        not isinstance(result, dict)
        or result.get("status") != "completed"
        or result.get("records_new") != len(rows)
        or result.get("records_failed")
        or result.get("records_quarantined")
        or result.get("committed_cursor") != collector.cursor
        or receipt.get("outcome") != "A_TRANSACTION_COMMITTED"
        or receipt.get("batch") != batch
        or receipt.get("source_code") != code
        or receipt.get("target_sha256") != target_sha256
        or receipt.get("references_complete") is not True
        or len(receipt.get("records", [])) != len(rows)
        or any(
            row.get("status") != "processed" or row.get("processed") is not True
            for row in receipt.get("records", [])
        )
        or hashlib.sha256(store.read_review(relative, digest)).hexdigest() != digest
    ):
        raise AssertionError(
            f"{code} retained cycle did not complete with bound processed references"
        )
    return {
        **result,
        "batch": batch,
        "cycle_receipt": relative,
        "cycle_receipt_sha256": digest,
        "references_complete": receipt["references_complete"],
        "seconds": elapsed,
        "network_collection": False,
    }


def run() -> dict[str, Any]:
    bundle_root = Path(os.environ["A_RETAINED_BUNDLE"]).resolve()
    output_root = Path(os.environ["A_EVIDENCE_OUTPUT"]).resolve()
    if output_root.exists() and any(output_root.iterdir()):
        raise FileExistsError("A-only evidence output must be a new empty directory")
    output_root.mkdir(parents=True, exist_ok=True)
    manifest, retained = _load_bundle(bundle_root)
    owner_engine, process_engine, database = _database_engines()
    started = time.monotonic()
    store = EvidenceStore(output_root / "workspace")
    raw_store = RawEvidenceStore(output_root / "raw")
    repo_root = output_root / "repos"
    repo_root.mkdir(exist_ok=True)
    target_sha256 = _sha256(
        json.dumps(["postgresql+psycopg", "postgres", 5432, database, PROCESS_ROLE]).encode()
    )
    source_runs: list[dict[str, Any]] = []
    try:
        _prepare_schema(owner_engine, process_engine)
        relevance = RelevanceService(load_product_registry("configs/ai_products.yaml"))
        specs = (
            (
                "nvd_project_review",
                "nvd_api_v2",
                "vulnerability",
                retained["nvd"],
                NvdSourceParser(relevance),
            ),
            ("cisa_kev", "cisa_kev_json", "vulnerability", retained["kev"], KevSourceParser()),
        )
        for code, adapter, category, rows, source_parser in specs:
            source_runs.append(
                _ingest_source(
                    process_engine,
                    code=code,
                    batch=f"retained-{code.replace('_', '-')}",
                    target_sha256=target_sha256,
                    adapter=adapter,
                    category=category,
                    rows=rows,
                    parser=source_parser,
                    raw_store=raw_store,
                    store=store,
                    repo_root=repo_root,
                )
            )

        with Session(process_engine) as session:
            cna_source = session.scalar(select(Source).where(Source.code == "cve_project"))
            kev_source = session.scalar(select(Source).where(Source.code == "cisa_kev"))
            if kev_source is None or cna_source is not None:
                raise AssertionError("CNA or KEV source record missing after runner completion")
            kev_record = session.scalar(
                select(SourceRecord).where(SourceRecord.source_id == kev_source.id)
            )
            if kev_record is None:
                raise AssertionError("processed source records do not match the retained sample")
            cna_rows = retained["cna"]
            cna_source = _source_spec("cve_project", "cve_git", cna_rows, "vulnerability")
            session.add(cna_source)
            session.commit()
            cna_collector = RetainedCollector("cve_project", cna_rows)
            cna_started = time.monotonic()
            checked = asyncio.run(
                run_checked_cycle(
                    session,
                    source_code="cve_project",
                    batch="retained-cve-project",
                    target_sha256=target_sha256,
                    source=SourceFact(
                        id="cve_project",
                        name=cna_source.name,
                        kind="api",
                        category="cve",
                        base_url="https://github.com/CVEProject/cvelistV5.git",
                    ),
                    raw_store=raw_store,
                    repo_root=str(repo_root),
                    store=store,
                    live=True,
                    write_local=True,
                    components=SourcePipeline(
                        cna_collector,
                        RetainedFetcher(cna_rows),
                        CVE5SourceParser(relevance),
                    ),
                    kev_record_id=kev_record.id,
                    check_kev_at=True,
                )
            )
            if checked.get("state") != "CHECKED_JOB_READY":
                raise AssertionError(f"checked cycle did not prepare a Job: {checked['state']}")
            cna_cycle = {
                "source_code": "cve_project",
                "cycle_receipt": checked["cycle_receipt"],
                "cycle_receipt_sha256": checked["cycle_receipt_sha256"],
                "seconds": round(time.monotonic() - cna_started, 3),
                "state": checked["state"],
            }
            source_runs.append(cna_cycle)
            job_path = checked["checked_job"]["path"]
            job_sha = checked["checked_job"]["sha256"]
            job_bytes = store.read_review(job_path, job_sha)
            job = DeliveryJob.model_validate_json(job_bytes)
            quality = recompute_quality_report(store, job)
            if quality.get("state") != "AUTOMATED_READY" or quality.get("issues"):
                raise AssertionError("machine quality gate did not approve the retained sample")
            if {row.cve_id for row in job.batch.cves} != EXPECTED_CVES:
                raise AssertionError("checked Job CVE identities differ from retained sources")
            for cve in job.batch.cves:
                authorities = {assertion.fact.authority for assertion in cve.assertions}
                if authorities != {"CNA", "NVD", "KEV"}:
                    raise AssertionError(f"{cve.cve_id} lacks a retained source authority")
                if cve.epss is not None:
                    raise AssertionError("EPSS must remain unknown without a verified snapshot")
            checkpoint_rows = list(session.scalars(select(SourceCheckpoint)))
            if len(checkpoint_rows) != 3 or any(
                not row.committed_cursor or row.observed_cursor != row.committed_cursor
                for row in checkpoint_rows
            ):
                raise AssertionError("not all three source cursors reached the committed state")
            source_records = list(session.scalars(select(SourceRecord)))
            if len(source_records) != 5 or any(
                not row.processed or row.status != "processed" for row in source_records
            ):
                raise AssertionError("stored raw records are not all processed")
            ssvc_by_cve: dict[str, list[dict[str, Any]]] = {}
            for retained_cna in retained["cna"]:
                record = next(
                    row
                    for row in source_records
                    if row.source_id == cna_source.id and row.native_id == retained_cna["id"]
                )
                entity = session.scalar(
                    select(Vulnerability).where(Vulnerability.canonical_cve == retained_cna["id"])
                )
                if entity is None or record.parser_version != "cve5-v5":
                    raise AssertionError("current CNA parser or linked vulnerability missing")
                metrics = require_ssvc_metrics(
                    session, record, retained_cna["raw"], entity_id=entity.id
                )
                if len(metrics) != 1:
                    raise AssertionError("retained CNA sample must preserve its one SSVC metric")
                ssvc_by_cve[retained_cna["id"]] = metrics
            if (
                job.a_retention_policy != SSVC_RETENTION_POLICY
                or audit_ssvc_retention(store, job) is None
            ):
                raise AssertionError("checked Job lacks verifiable SSVC retention binding")
            events = list(session.scalars(select(OutboxEvent)))
            assertions = list(session.scalars(select(FieldAssertion)))
            if not events or not assertions:
                raise AssertionError("structured facts or outbox evidence are missing")
            kev_catalog = json.loads(retained["kev"][0]["raw"])
            kev_entries = kev_catalog.get("vulnerabilities")
            if not isinstance(kev_entries, list):
                raise TypeError("retained KEV catalog has no vulnerability entry list")
            kev_ids: set[str] = set()
            for entry in kev_entries:
                if not isinstance(entry, dict) or not isinstance(entry.get("cveID"), str):
                    raise TypeError("retained KEV entry has no string CVE identity")
                kev_ids.add(entry["cveID"])
            if len(kev_ids) != len(kev_entries):
                raise ValueError("retained KEV entries contain duplicate CVE identities")
            expected_vulnerability_ids = EXPECTED_CVES | kev_ids
            persisted_values = list(
                session.scalars(
                    select(Vulnerability.canonical_cve).where(
                        Vulnerability.canonical_cve.is_not(None)
                    )
                )
            )
            persisted_vulnerability_ids = {
                value for value in persisted_values if isinstance(value, str)
            }
            if len(persisted_vulnerability_ids) != len(persisted_values):
                raise TypeError("persisted A vulnerability identities are not all strings")
            if persisted_vulnerability_ids != expected_vulnerability_ids:
                missing = sorted(expected_vulnerability_ids - persisted_vulnerability_ids)
                extra = sorted(persisted_vulnerability_ids - expected_vulnerability_ids)
                raise AssertionError(
                    "A vulnerability identities differ from CNA/NVD plus the full retained KEV "
                    f"snapshot: expected={len(expected_vulnerability_ids)}, "
                    f"actual={len(persisted_vulnerability_ids)}, missing={missing[:5]}, "
                    f"extra={extra[:5]}"
                )
            run_rows = list(session.scalars(select(IngestRun)))
            if len(run_rows) != 3 or any(row.status != "completed" for row in run_rows):
                raise AssertionError("ingestion run records do not show three completed sources")
            quality_readback = recompute_quality_report(store, job)
            if quality_readback != quality:
                raise AssertionError("quality report changed when recomputed from the checked Job")
            if job.enrichment_selection is None:
                raise AssertionError("checked Job has no enrichment selection binding")
            selection = read_selection(store, job.enrichment_selection)
            result = {
                "state": "A_ONLY_RETAINED_CNA_NVD_KEV_TO_CHECKED_JOB_PASS",
                "database": database,
                "processing_role": PROCESS_ROLE,
                "schema": "current A ORM create_all; migration acceptance is separate",
                "source_runs": source_runs,
                "source_record_count": len(source_records),
                "processed_source_records": len(source_records),
                "committed_source_cursors": len(checkpoint_rows),
                "structured_assertions": len(assertions),
                "ssvc_metrics_by_cve": ssvc_by_cve,
                "ssvc_metric_count": sum(len(rows) for rows in ssvc_by_cve.values()),
                "outbox_events": len(events),
                "checked_job_cve_count": len(EXPECTED_CVES),
                "kev_entry_count": len(kev_entries),
                "expected_vulnerability_count": len(expected_vulnerability_ids),
                "persisted_vulnerability_count": len(persisted_vulnerability_ids),
                "persisted_vulnerability_ids_sha256": _sha256(
                    json.dumps(sorted(persisted_vulnerability_ids), separators=(",", ":")).encode()
                ),
                "checked_job": {"path": job_path, "sha256": job_sha},
                "checked_job_source_cycle_receipt": cna_cycle["cycle_receipt"],
                "checked_job_source_cycle_receipt_sha256": cna_cycle["cycle_receipt_sha256"],
                "quality": quality,
                "enrichment_selection": selection,
                "cve_authorities": {
                    row.cve_id: sorted({a.fact.authority for a in row.assertions})
                    for row in job.batch.cves
                },
                "epss": "unknown_no_verified_retained_snapshot",
                "human_quality": None,
                "c_written": False,
                "network_collection": False,
                "input_bundle_manifest_sha256": os.environ["A_RETAINED_BUNDLE_SHA256"],
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "candidates": manifest["selections"]["cna"]["entries"],
            }
            session.rollback()
        summary = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        with (output_root / "summary.json").open("xb") as stream:
            stream.write(summary)
        print(
            json.dumps(
                {
                    "state": result["state"],
                    "database": database,
                    "source_records": len(source_records),
                    "cves": len(EXPECTED_CVES),
                    "quality": quality["state"],
                    "elapsed_seconds": result["elapsed_seconds"],
                    "c_written": False,
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return result
    except Exception as exc:
        failure = {
            "state": "PAUSED",
            "error_type": type(exc).__name__,
            "message": str(exc)[:1200],
            "database": database,
            "source_runs_completed": len(source_runs),
        }
        with (output_root / "failure.json").open("xb") as stream:
            stream.write(json.dumps(failure, ensure_ascii=False, indent=2).encode("utf-8"))
        raise
    finally:
        owner_engine.dispose()
        process_engine.dispose()


if __name__ == "__main__":
    run()

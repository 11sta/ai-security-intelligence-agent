"""Read-only A snapshot and historical processing ledger; never business truth.

The snapshot is current at one PostgreSQL transaction, not a reconstruction of
the freeze date. Source hash, entity, and source record identities stay separate.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import create_engine, or_, select, text
from sqlalchemy.engine import make_url

from pipeline.evaluation.evidence_pack import EvidencePackManifest
from pipeline.evaluation.schema import FreezeManifest, canonical_digest, canonical_json
from pipeline.persistence.models import (
    AffectedProduct,
    Document,
    FieldAssertion,
    Identifier,
    OutboxEvent,
    RiskMetric,
    Source,
    SourceRecord,
    Vulnerability,
)


def _json_value(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(v) for v in value]
    return value


def _packed_path(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("path escapes evidence pack")
    return path


def load_inputs(pack: Path, freeze: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate immutable inputs without rebuilding old predictions."""
    manifest = EvidencePackManifest.model_validate_json((pack / "evidence_manifest.json").read_bytes())
    frozen = FreezeManifest.model_validate_json((freeze / "manifest.json").read_bytes())
    if manifest.source_run_id != frozen.run_id:
        raise ValueError("freeze and evidence pack run differ")
    if manifest.missing or manifest.pack_sha256 is None:
        raise ValueError("complete hash-bound evidence pack required")
    for file in manifest.files:
        content = _packed_path(pack, file.relative_path).read_bytes()
        if len(content) != file.size_bytes or hashlib.sha256(content).hexdigest() != file.sha256:
            raise ValueError("packed original hash mismatch")
    raw = (freeze / "predictions.jsonl").read_bytes()
    if hashlib.sha256(raw).hexdigest() != frozen.artifact_digests["predictions.jsonl"]:
        raise ValueError("prediction artifact hash mismatch")
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    return manifest.model_dump(mode="json"), rows


def capture_snapshot(url: str, manifest: dict[str, Any]) -> dict[str, Any]:
    """One repeatable-read, read-only transaction; no row locks or business writes.

    Fixed local target, connection/statement/lock/idle timeouts, deterministic
    ordering. PostgreSQL owns the MVCC snapshot for the entire bounded read.
    """
    target = make_url(url)
    if not (
        target.drivername == "postgresql+psycopg"
        and target.host in {"127.0.0.1", "localhost"}
        and target.port == 25432
        and target.database == "cp_monitor_20261018"
        and target.username == "a_retained_writer_20261023_01"
    ):
        raise ValueError("only the confirmed local A target and role are allowed")
    cves = sorted({s["cve_id"] for s in manifest["samples"] if s.get("cve_id")})
    docs = sorted({s["doc_external_id"] for s in manifest["samples"] if s.get("doc_external_id")})
    hashes = sorted({f["sha256"] for f in manifest["files"]})
    engine = create_engine(target, isolation_level="REPEATABLE READ", connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as conn, conn.begin():
            conn.execute(text("SET TRANSACTION READ ONLY"))
            conn.execute(text("SET LOCAL statement_timeout = '15000ms'"))
            conn.execute(text("SET LOCAL lock_timeout = '2000ms'"))
            conn.execute(text("SET LOCAL idle_in_transaction_session_timeout = '30000ms'"))
            identity = dict(
                conn.execute(
                    text(
                        "SELECT current_database() AS database, current_user AS role, "
                        "transaction_timestamp() AS snapshot_at, "
                        "pg_current_snapshot()::text AS snapshot, "
                        "current_setting('transaction_read_only') AS read_only, "
                        "current_setting('transaction_isolation') AS isolation"
                    )
                )
                .mappings()
                .one()
            )
            if identity["database"] != target.database or identity["role"] != target.username:
                raise ValueError("connected database identity mismatch")

            def fetch(statement: Any) -> list[dict[str, Any]]:
                return [_json_value(dict(row)) for row in conn.execute(statement).mappings()]

            tables: dict[str, list[dict[str, Any]]] = {}
            tables["vulnerabilities"] = fetch(
                select(Vulnerability.__table__)
                .where(Vulnerability.canonical_cve.in_(cves))
                .order_by(Vulnerability.id)
            )
            ids = [UUID(row["id"]) for row in tables["vulnerabilities"]]
            for model in (FieldAssertion, RiskMetric, AffectedProduct, Identifier):
                tables[model.__tablename__] = fetch(
                    select(model.__table__).where(model.vulnerability_id.in_(ids)).order_by(model.id)
                )
            tables["a_documents"] = fetch(
                select(Document.__table__).where(Document.native_id.in_(docs)).order_by(Document.id)
            )
            record_ids = {
                UUID(row["source_record_id"])
                for name, rows in tables.items()
                if name != "vulnerabilities"
                for row in rows
                if row.get("source_record_id")
            }
            tables["source_records"] = fetch(
                select(SourceRecord.__table__)
                .where(
                    or_(
                        SourceRecord.id.in_(record_ids),
                        SourceRecord.content_hash.in_(hashes),
                        SourceRecord.native_id.in_(cves),
                    )
                )
                .order_by(SourceRecord.id)
            )
            tables["outbox_events"] = fetch(
                select(OutboxEvent.__table__)
                .where(
                    OutboxEvent.entity_id.in_(
                        [*ids, *(UUID(d["logical_id"]) for d in tables["a_documents"] if d["logical_id"])]
                    )
                )
                .order_by(OutboxEvent.id)
            )
            tables["a_sources"] = fetch(
                select(Source.__table__)
                .where(Source.id.in_({UUID(r["source_id"]) for r in tables["source_records"]}))
                .order_by(Source.id)
            )
            return {
                "kind": "a-eval-persistence-snapshot-v1",
                "target": "127.0.0.1:25432/cp_monitor_20261018",
                "identity": _json_value(identity),
                "pack_sha256": manifest["pack_sha256"],
                "temporal_scope": "CURRENT_SNAPSHOT_NOT_HISTORICAL_FREEZE",
                "tables": tables,
            }
    finally:
        engine.dispose()


def build_ledger(
    manifest: dict[str, Any],
    predictions: list[dict[str, Any]],
    snapshot: dict[str, Any],
    jobs: dict[str, dict[str, Any]],
    reports: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Read saved decisions; ADOPTED_OR_EQUAL and batch PASS are not fact admission."""
    if snapshot["pack_sha256"] != manifest["pack_sha256"]:
        raise ValueError("snapshot evidence pack mismatch")
    samples = {s["sample_id"]: s for s in manifest["samples"]}
    tables = snapshot["tables"]
    entities = {r["canonical_cve"]: r for r in tables["vulnerabilities"]}
    records = {r["id"]: r for r in tables["source_records"]}
    source_codes = {r["id"]: r["code"] for r in tables.get("a_sources", [])}
    result = []
    for prediction in predictions:
        sample = samples[prediction["sample_id"]]
        entity = entities.get(sample.get("cve_id"))
        job = jobs[sample["job_relative_path"]]
        report_hash = (job.get("enrichment_selection") or {}).get("report_sha256")
        report = reports.get(report_hash, {}) if report_hash else {}
        field = prediction["field"]
        dispositions = [
            r
            for r in report.get("fields", [])
            if r.get("cve_id") == sample.get("cve_id") and r.get("field") == field
        ]
        hashes = set(prediction.get("raw_sha256_hint") or ())
        if prediction.get("raw_sha256"):
            hashes.add(prediction["raw_sha256"])
        document_fact = next(
            (
                d
                for d in job.get("batch", {}).get("documents", [])
                if d["external_id"] == sample.get("doc_external_id")
            ),
            None,
        )
        expected_source = document_fact["evidence"]["source_id"] if document_fact else None
        exact_records = [
            r
            for r in records.values()
            if r["content_hash"] in hashes
            and (expected_source is None or source_codes.get(r["source_id"]) == expected_source)
        ]
        exact_ids = {r["id"] for r in exact_records}
        # Document.content_hash hashes the normalized document, not raw bytes.
        # Bind raw via source_record_id, and retain other snapshots separately.
        identity_documents = [
            d
            for d in tables.get("a_documents", [])
            if d["native_id"] == sample.get("doc_external_id")
            and expected_source is not None
            and source_codes.get(d["source_id"]) == expected_source
            and records.get(d["source_record_id"], {}).get("source_id") == d["source_id"]
        ]
        persisted_documents = [r for r in identity_documents if r["source_record_id"] in exact_ids]
        alternate_documents = [r for r in identity_documents if r["source_record_id"] not in exact_ids]
        assertions = [
            r
            for r in tables["field_assertions"]
            if entity
            and r["vulnerability_id"] == entity["id"]
            and r["source_record_id"] in exact_ids
            and r["field_name"]
            in {
                field,
                "structured_field_review",
                {
                    "cwe_ids": "cwe",
                    "affected_versions": "cna_affected_versions",
                    "kev_listed": "kev_entry",
                    "epss_score": "epss",
                    "epss_percentile": "epss",
                }.get(field, field),
            }
        ]
        metric_rows = [
            r
            for r in tables["risk_metrics"]
            if entity
            and r["vulnerability_id"] == entity["id"]
            and r["source_record_id"] in exact_ids
            and (
                (field.startswith("cvss") and r["metric_type"] == "CVSS")
                or (field.startswith("epss") and r["metric_type"] == "EPSS")
            )
        ]
        declaration_checks: list[dict[str, Any]] = []
        for assertion in assertions:
            review = (
                assertion["value_json"].get("review")
                if assertion["field_name"] == "structured_field_review"
                else None
            )
            if review and field.startswith("cvss"):
                declaration_checks.extend(
                    {
                        "assertion_id": assertion["id"],
                        "source_record_id": assertion["source_record_id"],
                        "parser_version": review["parser_version"],
                        "metric_check": check,
                        "scope": "MACHINE_DECLARATION_CHECK_NOT_DELIVERY_ADMISSION",
                    }
                    for check in review["metrics"]
                )
        result.append(
            {
                "claim": prediction,
                "sample_id": sample["sample_id"],
                "cve_id": sample.get("cve_id"),
                "source_record_ids": sorted(exact_ids),
                "source_record_states": [
                    {
                        k: r[k]
                        for k in ("id", "content_hash", "native_id", "parser_version", "status", "processed")
                    }
                    for r in exact_records
                ],
                "entity_id": entity["id"] if entity else None,
                "entity_version_at_snapshot": entity["entity_version"] if entity else None,
                "selection_report_sha256": report_hash,
                "saved_field_dispositions": dispositions,
                "job_quality_gate": job.get("quality_gate"),
                "persisted_assertions": assertions,
                "persisted_metrics": metric_rows,
                "saved_declaration_checks": declaration_checks,
                "persisted_documents": persisted_documents,
                "alternate_source_documents": alternate_documents,
                "document_binding": (
                    "EXACT_SOURCE_VERSION_FOUND"
                    if persisted_documents
                    else "OTHER_SOURCE_SNAPSHOT_REQUIRES_REPARSE"
                    if alternate_documents
                    else "DOCUMENT_NOT_MATCHED"
                )
                if sample.get("doc_external_id")
                else None,
                "source_binding": "HASH_BOUND" if hashes else "UNKNOWN_NO_SOURCE_HASH",
                "persistence_state": "EXACT_SOURCE_VERSION_FOUND"
                if exact_records
                else "SOURCE_VERSION_NOT_FOUND",
                "admitted": None,
                "fact_gate_state": "UNKNOWN_NO_ATOMIC_ADMISSION_RECEIPT",
                "boundary": "Saved source review and projection decisions; no independent support verdict. Current persistence is not freeze-time persistence.",
            }
        )
    return result


def write_bundle(
    output: Path, snapshot: dict[str, Any], ledger: list[dict[str, Any]], inputs: dict[str, Any]
) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=False)
    payloads = {
        "snapshot.json": canonical_json(snapshot) + "\n",
        "processing_ledger.jsonl": "".join(canonical_json(row) + "\n" for row in ledger),
    }
    for name, content in payloads.items():
        with (output / name).open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    receipt = {
        "kind": "a-eval-processing-bundle-v1",
        "inputs": inputs,
        "artifacts": {
            name: hashlib.sha256(content.encode()).hexdigest() for name, content in payloads.items()
        },
        "rows": len(ledger),
        "business_metrics": None,
        "fact_admission": "UNKNOWN",
        "database_write": False,
    }
    receipt["receipt_sha256"] = canonical_digest(receipt)
    with (output / "receipt.json").open("x", encoding="utf-8") as handle:
        handle.write(canonical_json(receipt) + "\n")
    return receipt


def run(
    *, pack: Path, freeze: Path, repo: Path, output: Path, url: str, saved_snapshot: Path | None = None
) -> dict[str, Any]:
    """Validate files before connecting; preserve every previous/partial output."""
    if output.exists():
        raise FileExistsError("processing output already exists")
    manifest, predictions = load_inputs(pack, freeze)
    jobs: dict[str, dict[str, Any]] = {}
    reports: dict[str, dict[str, Any]] = {}
    quality_reports: dict[str, dict[str, Any]] = {}
    for sample in manifest["samples"]:
        relative = sample["job_relative_path"]
        content = _packed_path(pack, relative).read_bytes()
        if hashlib.sha256(content).hexdigest() != Path(relative).name.split(".")[0]:
            raise ValueError("packed Job hash mismatch")
        job = json.loads(content)
        jobs[relative] = job
        gate = job.get("quality_gate")
        if gate:
            quality_hash = gate["report_sha256"]
            if len(quality_hash) != 64 or any(c not in "0123456789abcdef" for c in quality_hash):
                raise ValueError("invalid quality report hash")
            quality_bytes = (
                repo / "data/pipeline-review/quality" / quality_hash[:2] / f"{quality_hash}.json"
            ).read_bytes()
            if hashlib.sha256(quality_bytes).hexdigest() != quality_hash:
                raise ValueError("quality report hash mismatch")
            quality = json.loads(quality_bytes)
            if quality["job_payload_sha256"] != gate["payload_sha256"]:
                raise ValueError("quality report payload binding mismatch")
            quality_reports[quality_hash] = quality
        ref = (job.get("enrichment_selection") or {}).get("report_sha256")
        if ref:
            if len(ref) != 64 or any(c not in "0123456789abcdef" for c in ref):
                raise ValueError("invalid report hash")
            report_bytes = (repo / "data/pipeline-review/enrichment-selection" / f"{ref}.json").read_bytes()
            if hashlib.sha256(report_bytes).hexdigest() != ref:
                raise ValueError("selection report hash mismatch")
            report = json.loads(report_bytes)
            if report.get("batch_sha256") != canonical_digest(job["batch"]):
                raise ValueError("selection report batch mismatch")
            reports[ref] = report
        if not sample.get("cve_id"):
            doc = next(d for d in job["batch"]["documents"] if d["external_id"] == sample["doc_external_id"])
            for field in ("title", "body_text", "author", "published_at", "modified_at", "doc_type"):
                predictions.append(
                    {
                        "claim_id": f"{sample['sample_id']}:DELIVERY:{field}",
                        "sample_id": sample["sample_id"],
                        "checkpoint": "DELIVERY",
                        "field": field,
                        "predicted_value": doc.get(field),
                        "raw_sha256_hint": sample["evidence_sha256"],
                        "origin": "PACKED_JOB_DOCUMENT_METADATA",
                    }
                )
    if saved_snapshot:
        saved_bytes = saved_snapshot.read_bytes()
        saved_receipt = json.loads((saved_snapshot.parent / "receipt.json").read_bytes())
        if hashlib.sha256(saved_bytes).hexdigest() != saved_receipt["artifacts"]["snapshot.json"]:
            raise ValueError("saved snapshot digest mismatch")
        snapshot = json.loads(saved_bytes)
    else:
        snapshot = capture_snapshot(url, manifest)
    snapshot["selection_reports"] = reports
    snapshot["historical_quality_reports"] = quality_reports
    ledger = build_ledger(manifest, predictions, snapshot, jobs, reports)
    receipt = write_bundle(
        output,
        snapshot,
        ledger,
        {
            "pack_sha256": manifest["pack_sha256"],
            "freeze_manifest_file_sha256": hashlib.sha256(
                (freeze / "manifest.json").read_bytes()
            ).hexdigest(),
            "source_module_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "saved_snapshot_file_sha256": hashlib.sha256(saved_snapshot.read_bytes()).hexdigest()
            if saved_snapshot
            else None,
        },
    )
    return receipt


def main() -> None:
    import argparse
    import os

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("pack", "freeze", "repo", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--saved-snapshot", type=Path)
    args = parser.parse_args()
    receipt = run(
        pack=args.pack,
        freeze=args.freeze,
        repo=args.repo,
        output=args.output,
        url=os.environ.get("A_PIPELINE_DATABASE_URL", ""),
        saved_snapshot=args.saved_snapshot,
    )
    print(canonical_json(receipt))


if __name__ == "__main__":
    main()

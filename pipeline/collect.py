"""Explicit one-shot local A processing; no automatic service, schema or C indexing.

Credentials are supplied only through A_PIPELINE_DATABASE_URL. Both collection
and local writes require opt-in. This is distinct from capture-only worker modes.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path
from uuid import UUID

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from pipeline.cycle import run_checked_cycle, run_cycle
from pipeline.ingest import SourceFact
from pipeline.persistence.base import Base
from pipeline.persistence.execution import execute_source
from pipeline.persistence.raw_store import RawEvidenceStore
from pipeline.sources.legacy.cna_api import CNA_ENDPOINT
from pipeline.sources.registry import CNA_POSTPROCESS_SOURCES
from pipeline.storage import EvidenceStore

_CHECKED_SOURCE_PROFILES = {
    "cve_git": ("cve_project", "https://github.com/CVEProject/cvelistV5.git"),
    "cve_api_v5": ("cve_project", CNA_ENDPOINT),
    "nvd_api_v2": ("nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
    "cisa_kev_json": (
        "cisa_kev",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ),
}


def checked_source_fact(session: Session, source_code: str) -> SourceFact:
    """Build checked-job provenance for registered CNA, NVD and KEV adapters."""
    from pipeline.persistence.models import Source

    registered = session.scalar(select(Source).where(Source.code == source_code))
    if registered is None:
        raise ValueError("registered structured CVE source required")
    profile = _CHECKED_SOURCE_PROFILES.get(registered.adapter)
    if profile is None or profile[0] != registered.code:
        raise ValueError("checked preparation supports registered CNA/NVD/KEV sources only")
    configured_endpoint = (registered.config or {}).get("endpoint")
    if configured_endpoint != profile[1]:
        raise ValueError("registered source endpoint differs from checked profile")
    return SourceFact(
        id=registered.code,
        name=registered.name,
        kind="api",
        category="cve",
        base_url=profile[1],
    )


def validate_target(url: str, database: str, role: str) -> None:
    """Reject non-local, ambiguous or wrong configured targets before connecting."""
    parsed = make_url(url)
    if (
        parsed.drivername != "postgresql+psycopg"
        or parsed.host not in {"127.0.0.1", "localhost", "::1"}
        or parsed.port is None
        or not database
        or parsed.database != database
        or not role
        or parsed.username != role
        or parsed.query
    ):
        raise ValueError("explicit local PostgreSQL database, role and port required")


def validate_session(session: Session, *, database: str, role: str) -> None:
    identity = session.execute(text("SELECT current_database(), current_user")).one()
    if tuple(identity) != (database, role):
        raise PermissionError("connected database/role differs from the selected target")
    attributes = session.execute(
        text(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        )
    ).one()
    if any(attributes):
        raise PermissionError("administrative database roles are prohibited")
    for table in Base.metadata.sorted_tables:
        relation = session.scalar(text("SELECT to_regclass(:name)"), {"name": table.name})
        if relation is None:
            raise ValueError("A schema must be prepared separately; automatic DDL prohibited")
        allowed = session.scalar(
            text("SELECT has_table_privilege(current_user, :name, 'SELECT')"),
            {"name": table.name},
        )
        if not allowed:
            raise PermissionError("A role requires access to the internal schema")
    for c_table in ("sources", "documents", "cves", "cve_documents"):
        exists = session.scalar(text("SELECT to_regclass(:name)"), {"name": c_table})
        if exists is not None:
            for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                if session.scalar(
                    text("SELECT has_table_privilege(current_user, :name, :privilege)"),
                    {"name": c_table, "privilege": privilege},
                ):
                    raise PermissionError("A internal processing role must not write C tables")
                if privilege in {"INSERT", "UPDATE"} and session.scalar(
                    text("SELECT has_any_column_privilege(current_user, :name, :privilege)"),
                    {"name": c_table, "privilege": privilege},
                ):
                    raise PermissionError("A processing role must not write C columns")


def local_directory(value: Path, *, workspace: Path) -> Path:
    resolved = value.resolve()
    if value.is_symlink() or not resolved.is_relative_to(workspace.resolve() / "data"):
        raise ValueError("raw/repository directory must stay inside local workspace data")
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--source")
    parser.add_argument("--database")
    parser.add_argument("--role")
    parser.add_argument("--raw-root", type=Path)
    parser.add_argument("--repo-root", type=Path)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--write-local", action="store_true")
    parser.add_argument("--batch")
    parser.add_argument(
        "--prepare-checked",
        action="store_true",
        help="after a completed structured CVE cycle, prepare a checked A-side Job",
    )
    parser.add_argument("--quality-cna-source", choices=["cve_project"])
    parser.add_argument("--quality-kev-record-id", type=UUID)
    parser.add_argument("--quality-kev-check-at", action="store_true")
    parser.add_argument("--quality-epss-source")
    parser.add_argument("--delivery-cna-source", choices=["cve_project"])
    parser.add_argument("--contextual-cvss", action="store_true")
    parser.add_argument("--wake-waiting-kev", action="store_true")
    parser.add_argument("--kev-trigger-cve", action="append")
    parser.add_argument("--supplement-cve", action="append")
    parser.add_argument("--cpe-applicability", action="store_true")
    args = parser.parse_args(argv)
    if args.cpe_applicability and not args.supplement_cve:
        if not args.prepare_checked or args.source not in {"cve_project", "nvd", "cisa_kev"}:
            parser.error("--cpe-applicability requires a checked CNA/NVD/KEV cycle or supplement scope")
        if args.source in {"nvd", "cisa_kev"} and not args.delivery_cna_source:
            parser.error("--cpe-applicability requires the primary CNA delivery channel")
    if args.supplement_cve:
        from pipeline.sources.errors import ConfigCollectorError
        from pipeline.sources.legacy.cna_api import checked_identities

        try:
            checked_identities(tuple(sorted(args.supplement_cve)))
        except ConfigCollectorError as exc:
            parser.error(str(exc))
        if (
            not args.live
            or not args.write_local
            or args.source not in {"nvd", "first_epss"}
            or not args.prepare_checked
            or args.delivery_cna_source != "cve_project"
            or args.wake_waiting_kev
            or args.kev_trigger_cve
        ):
            parser.error(
                "supplement requires explicit --live --write-local and checked NVD/EPSS with primary CNA channel"
            )
    if args.kev_trigger_cve:
        from pipeline.kev_cycle import validate_kev_scope

        try:
            validate_kev_scope(tuple(args.kev_trigger_cve))
        except ValueError as exc:
            parser.error(str(exc))
        if args.source != "cisa_kev" or not args.prepare_checked or not args.delivery_cna_source:
            parser.error("--kev-trigger-cve requires checked cisa_kev and a primary CNA channel")
    if args.check and not any(
        (
            args.source,
            args.database,
            args.role,
            args.raw_root,
            args.repo_root,
            args.live,
            args.write_local,
            args.batch,
            args.prepare_checked,
            args.quality_cna_source,
            args.quality_kev_record_id,
            args.quality_kev_check_at,
            args.quality_epss_source,
            args.delivery_cna_source,
            args.contextual_cvss,
            args.wake_waiting_kev,
            args.kev_trigger_cve,
            args.supplement_cve,
            args.cpe_applicability,
        )
    ):
        print(json.dumps({"mode": "one-shot-a-processing", "database_written": False}))
        return 0
    if args.check or not all(
        (
            args.source,
            args.database,
            args.role,
            args.raw_root,
            args.repo_root,
            args.live,
            args.write_local,
        )
    ):
        parser.error("explicit source/target/roots and --live --write-local required")
    if args.prepare_checked and args.quality_cna_source:
        parser.error("checked cycle preparation and document quality postprocessing are exclusive")
    if (
        args.delivery_cna_source or args.contextual_cvss or args.wake_waiting_kev or args.kev_trigger_cve
    ) and not args.prepare_checked:
        parser.error("delivery channel and contextual CVSS require --prepare-checked")
    if (args.quality_kev_record_id or args.quality_kev_check_at) and not (
        args.quality_cna_source or args.prepare_checked
    ):
        parser.error("KEV selection requires checked or explicit quality preparation")
    if args.quality_epss_source and not (args.quality_cna_source or args.prepare_checked):
        parser.error("EPSS selection requires checked or explicit quality preparation")
    if (
        args.quality_kev_check_at
        and args.quality_kev_record_id is None
        and not (args.prepare_checked and args.source == "cisa_kev" and args.delivery_cna_source)
    ):
        parser.error("KEV check requires an explicit record")
    engine = None
    if args.quality_cna_source and (not args.batch or args.source not in CNA_POSTPROCESS_SOURCES):
        parser.error("quality postprocessing requires a supported publisher cycle batch")
    if args.prepare_checked and (not args.batch or not args.source):
        parser.error("checked preparation requires an explicit structured CVE source batch")
    try:
        raw_root = local_directory(args.raw_root, workspace=Path.cwd())
        repo_root = local_directory(args.repo_root, workspace=Path.cwd())
        url = os.environ.get("A_PIPELINE_DATABASE_URL", "")
        validate_target(url, args.database, args.role)
        engine = create_engine(
            url,
            echo=False,
            connect_args={
                "connect_timeout": 5,
                "options": "-c statement_timeout=30000 -c lock_timeout=5000 -c search_path=pg_catalog,public",
            },
        )
        with Session(engine) as session:
            validate_session(session, database=args.database, role=args.role)
            if args.quality_epss_source is not None:
                from pipeline.cve_delivery import validate_epss_source

                validate_epss_source(session, args.quality_epss_source)
            if args.quality_kev_record_id is not None:
                from pipeline.cve_delivery import load_kev_evidence

                load_kev_evidence(session, args.quality_kev_record_id, RawEvidenceStore(raw_root))
            if args.batch:
                parsed_url = make_url(url)
                target_hash = hashlib.sha256(
                    json.dumps(
                        [
                            parsed_url.drivername,
                            parsed_url.host,
                            parsed_url.port,
                            parsed_url.database,
                            parsed_url.username,
                        ]
                    ).encode()
                ).hexdigest()
                evidence_store = EvidenceStore(Path.cwd())
                raw_store = RawEvidenceStore(raw_root)
                if args.prepare_checked:
                    if args.supplement_cve:
                        from pipeline.supplement import run_supplement_cycle

                        checked = asyncio.run(
                            run_supplement_cycle(
                                session,
                                source_code=args.source,
                                cve_ids=tuple(sorted(args.supplement_cve)),
                                batch=args.batch,
                                target_sha256=target_hash,
                                raw_store=raw_store,
                                repo_root=str(repo_root),
                                store=evidence_store,
                                live=args.live,
                                write_local=args.write_local,
                                kev_record_id=args.quality_kev_record_id,
                                epss_source=args.quality_epss_source,
                                contextual_cvss=args.contextual_cvss,
                                contextual_cpe=args.cpe_applicability,
                            )
                        )
                        print(json.dumps(checked))
                        return 0 if checked["state"] == "CHECKED_DELIVERY_SET_READY" else 1
                    source_fact = checked_source_fact(session, args.source)
                    delivery_source = (
                        checked_source_fact(session, args.delivery_cna_source)
                        if args.delivery_cna_source
                        else None
                    )
                    checked = asyncio.run(
                        run_checked_cycle(
                            session,
                            source_code=args.source,
                            batch=args.batch,
                            target_sha256=target_hash,
                            source=source_fact,
                            raw_store=raw_store,
                            repo_root=str(repo_root),
                            store=evidence_store,
                            live=args.live,
                            write_local=args.write_local,
                            nvd_api_key=os.environ.get("NVD_API_KEY"),
                            kev_record_id=args.quality_kev_record_id,
                            check_kev_at=args.quality_kev_check_at,
                            epss_source=args.quality_epss_source,
                            delivery_source=delivery_source,
                            contextual_cvss=args.contextual_cvss,
                            contextual_cpe=args.cpe_applicability,
                            wake_waiting_kev=args.wake_waiting_kev,
                            kev_trigger_cves=tuple(args.kev_trigger_cve) if args.kev_trigger_cve else None,
                        )
                    )
                    print(json.dumps({"target_sha256": target_hash, **checked}))
                    return (
                        0
                        if checked["state"]
                        in {"CHECKED_JOB_READY", "CHECKED_DELIVERY_SET_READY", "NO_NEW_DATA"}
                        else 1
                    )
                receipt, relative, digest = asyncio.run(
                    run_cycle(
                        session,
                        source_code=args.source,
                        batch=args.batch,
                        target_sha256=target_hash,
                        raw_store=raw_store,
                        repo_root=str(repo_root),
                        store=evidence_store,
                        live=True,
                        write_local=True,
                        nvd_api_key=os.environ.get("NVD_API_KEY"),
                    )
                )
                quality = None
                if args.quality_cna_source and receipt["result"]["status"] == "completed":
                    from pipeline.postprocess import prepare_cycle_quality

                    quality = asyncio.run(
                        prepare_cycle_quality(
                            session,
                            store=EvidenceStore(Path.cwd()),
                            raw_store=RawEvidenceStore(raw_root),
                            repo_root=str(repo_root),
                            relative=relative,
                            receipt_sha256=digest,
                            target_sha256=target_hash,
                            request=args.batch,
                            cna_source_code=args.quality_cna_source,
                            epss_source_code=args.quality_epss_source,
                            kev_record_id=args.quality_kev_record_id,
                            check_kev_at=args.quality_kev_check_at,
                            live=True,
                            write_local=True,
                        )
                    )
                quality_ready = quality is None or quality["state"] in {"QUALITY_JOB_READY", "NO_NEW_DATA"}
                print(
                    json.dumps(
                        {
                            "status": receipt["result"]["status"] if quality_ready else "paused",
                            "run_id": receipt["result"]["run_id"],
                            "receipt": relative,
                            "receipt_sha256": digest,
                            "target_sha256": target_hash,
                            **({"quality": quality} if quality is not None else {}),
                        }
                    )
                )
                return 0 if receipt["result"]["status"] == "completed" and quality_ready else 1
            result = asyncio.run(
                execute_source(
                    session,
                    args.source,
                    raw_store=RawEvidenceStore(raw_root),
                    repo_root=str(repo_root),
                    live=True,
                    write_local=True,
                    nvd_api_key=os.environ.get("NVD_API_KEY"),
                )
            )
        # Never print upstream error messages, connection URLs or credentials.
        response = asdict(result)
        response.pop("error_message")
        response.update(index_triggered=False, human_approval=None)
        print(json.dumps(response))
        return 0 if result.status == "completed" else 1
    except (OSError, ValueError, RuntimeError, SQLAlchemyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

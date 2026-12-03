"""Opt-in real captured policy acceptance, restricted to a new isolated C database.

Default --check opens no file or database. The operator supplies immutable input
hashes and an isolated PostgreSQL/working volume; no business target is accepted.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import urllib.request
from datetime import datetime
from pathlib import Path

from psycopg import sql
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import URL, make_url

from pipeline.contracts import DocumentFact, document_projection
from pipeline.delivery import DeliveryJob, deliver_checked_job, save_checked_job
from pipeline.ingest import DeliveryBatch, SourceFact, WritePermit, batch_digest, database_fingerprint
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore


def validate_target(value: str, *, isolated: bool) -> URL:
    parsed = make_url(value)
    if (
        not isolated
        or parsed.drivername != "postgresql+psycopg"
        or parsed.host != "postgres"
        or parsed.port != 5432
        or parsed.username != "ac_admin"
        or re.fullmatch(r"ac_real_[0-9a-f]{12}", parsed.database or "") is None
        or re.fullmatch(r"[0-9a-f]{48}", parsed.password or "") is None
        or parsed.query
    ):
        raise PermissionError("new isolated real-sample target required")
    return parsed


def read_sample(processed: Path, digest: str, raw: Path) -> tuple[DocumentFact, bytes]:
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("exact processed fingerprint required")
    for path, maximum in ((processed, 2_000_000), (raw, 3_000_000)):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
            raise ValueError("bounded regular real-sample inputs required")
    encoded = processed.read_bytes()
    if len(encoded) > 2_000_000 or hashlib.sha256(encoded).hexdigest() != digest:
        raise ValueError("processed input changed")
    payload = json.loads(encoded)
    if payload.get("source_id") != "cac_genai_2023" or len(payload.get("documents", [])) != 1:
        raise ValueError("one explicitly captured registered policy required")
    document = DocumentFact.model_validate(payload["documents"][0])
    content = raw.read_bytes()
    if (
        document.synthetic
        or document.doc_type != "regulation"
        or document.evidence.source_id != "cac_genai_2023"
        or document.evidence.parser_version != "pipeline-cac-html-v1"
        or document.evidence.locator != SOURCES["cac_genai_2023"].endpoint.url
        or len(content) > 3_000_000
        or hashlib.sha256(content).hexdigest() != document.evidence.raw_sha256
    ):
        raise ValueError("real source, parser and raw evidence must match")
    return document, content


def build_job(store: EvidenceStore, document: DocumentFact, content: bytes) -> tuple[DeliveryBatch, str, str]:
    _, digest = store.put_raw(content)
    if digest != document.evidence.raw_sha256:
        raise ValueError("retained real evidence differs")
    source = SourceFact(
        id="cac_genai_2023",
        name="国家互联网信息办公室 / 生成式人工智能服务管理暂行办法",
        kind="html",
        category="regulation",
        base_url=SOURCES["cac_genai_2023"].endpoint.url,
    )
    batch = DeliveryBatch(source=source, documents=(document,))
    relative, job_sha = save_checked_job(store, DeliveryJob(batch=batch, document_versions=()))
    return batch, relative, job_sha


async def execute(document: DocumentFact, content: bytes, parsed: URL, workspace: Path) -> dict:
    parsed = validate_target(
        parsed.render_as_string(hide_password=False),
        isolated=os.environ.get("AC_REAL_SAMPLE_TEST_ONLY") == "1",
    )
    from shared import models

    store = EvidenceStore(workspace)
    batch, relative, job_sha = build_job(store, document, content)
    role = "a_delivery_" + str(parsed.database).removeprefix("ac_real_")
    admin = create_engine(parsed, connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000"})

    def snapshot() -> dict:
        with admin.connect() as connection:
            connection.execute(text("SET TRANSACTION READ ONLY"))
            result = {}
            for model in (models.Source, models.Document, models.CveRecord, models.CveDocument):
                table = model.__table__
                result[table.name] = list(
                    connection.scalars(
                        select(func.to_jsonb(table.table_valued())).order_by(*table.primary_key.columns)
                    )
                )
            return result

    try:
        before = snapshot()
        if any(before.values()):
            raise PermissionError("real-sample acceptance requires four empty C tables")
        with admin.begin() as connection:
            identity = tuple(connection.execute(text("SELECT current_database(),current_user")).one())
            if identity != (parsed.database, "ac_admin"):
                raise PermissionError("connected isolated target differs")
            # Psycopg quotes identifiers/literals, in the same caller-owned setup transaction.
            with connection.connection.driver_connection.cursor() as cursor:
                cursor.execute(
                    sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        sql.Identifier(role), sql.Literal(parsed.password)
                    )
                )
                cursor.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
                cursor.execute(
                    sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                        sql.Identifier(parsed.database), sql.Identifier(role)
                    )
                )
                cursor.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
                cursor.execute(
                    sql.SQL(
                        "GRANT SELECT,INSERT,UPDATE,DELETE ON sources,documents,cves,cve_documents TO {}"
                    ).format(sql.Identifier(role))
                )
        target = parsed.set(drivername="postgresql+asyncpg", username=role).render_as_string(
            hide_password=False
        )
        os.environ["DATABASE_URL"] = target
        permit = WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(batch),
            database_fingerprint=database_fingerprint(target),
        )
        first = await deliver_checked_job(
            store, relative=relative, job_sha256=job_sha, permit=permit, attempt="first"
        )
        after_first = snapshot()
        replay = await deliver_checked_job(
            store,
            relative=relative,
            job_sha256=job_sha,
            permit=permit,
            attempt="replay",
            recover_uncertain=True,
        )
        after_replay = snapshot()
        if (
            first["counts"]["inserted"] != 1
            or replay["counts"]["unchanged"] != 1
            or after_first != after_replay
        ):
            raise AssertionError("real delivery replay changed C facts")
        projection = document_projection(document)
        stored = after_replay["documents"][0]
        expected = json.loads(
            json.dumps(
                projection, default=lambda value: value.isoformat() if isinstance(value, datetime) else value
            )
        )
        if any(stored[name] != value for name, value in expected.items()):
            raise AssertionError("C projection differs from source-backed document")
        if stored["index_status"] != "pending" or stored["revision"] != 1:
            raise AssertionError("new real document not pending at revision one")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        def request(path: str, payload: dict | None = None, *, post: bool = False) -> dict:
            data = json.dumps(payload).encode() if payload is not None else (b"" if post else None)
            message = urllib.request.Request(
                "http://api:8000" + path, data=data, headers={"Content-Type": "application/json"}
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            with opener.open(message, timeout=30) as response:
                encoded = response.read(8_000_001)
            if len(encoded) > 8_000_000:
                raise ValueError("internal response exceeds budget")
            return json.loads(encoded)

        indexed = request("/api/admin/index?limit=1", post=True)
        if indexed.get("indexed") != 1 or indexed.get("failed") != 0:
            raise AssertionError("real C indexer did not index the delivered policy")
        retrieved = request("/api/documents/" + projection["id"])
        if (
            hashlib.sha256((retrieved.get("body_text") or "").encode()).hexdigest()
            != projection["content_hash"]
        ):
            raise AssertionError("C API document body differs from delivered source")
        search = request(
            "/api/search", {"query": document.title, "top_k": 5, "rerank": False, "doc_types": ["regulation"]}
        )
        hits = search.get("results") or []
        if not hits or any(
            h.get("document_id") != projection["id"] or h.get("url") != document.url for h in hits
        ):
            raise AssertionError("real C retrieval did not return source-backed policy chunks")
        stats = search.get("stats") or {}
        if stats.get("mode") != "sparse" or stats.get("degraded_reason") != "embedding_disabled":
            raise AssertionError("configured real-sample sparse retrieval contract differs")
        status = request("/api/index/status")
        if (
            status.get("indexed") != 1
            or status.get("chunks", 0) <= 0
            or status.get("qdrant_points") != status.get("chunks")
        ):
            raise AssertionError("real C PostgreSQL and Qdrant counts differ")
        after_index = snapshot()
        current = after_index["documents"][0]
        if current["index_status"] != "indexed" or current["revision"] != 1:
            raise AssertionError("C final indexing state differs")
        for field in ("index_status", "chunk_count", "index_error", "indexed_at"):
            current[field] = after_replay["documents"][0][field]
        if after_index != after_replay:
            raise AssertionError("indexing changed delivered A facts or evidence")
        result = {
            "state": "REAL_A_TO_C_DELIVERY_REPLAY_AND_RETRIEVAL_VERIFIED",
            "job_sha256": job_sha,
            "raw_sha256": document.evidence.raw_sha256,
            "document_id": projection["id"],
            "content_hash": projection["content_hash"],
            "source_url": document.url,
            "source_id": document.evidence.source_id,
            "projection_fields_verified": len(expected),
            "four_tables_replay_unchanged": True,
            "first": first["counts"],
            "replay": replay["counts"],
            "human_quality": None,
            "indexing_verified": True,
            "chunks": status["chunks"],
            "retrieved_chunks": len(hits),
            "retrieved_chunk_ids": [h["chunk_id"] for h in hits],
            "real_model_qa_verified": False,
        }
        store.write_json("real-chain/delivery-proof.json", result)
        return result
    finally:
        from shared.db import dispose_engine

        await dispose_engine()
        admin.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--processed", type=Path)
    parser.add_argument("--processed-sha256")
    parser.add_argument("--raw", type=Path)
    args = parser.parse_args(argv)
    if not args.run:
        print(json.dumps({"state": "CHECK_ONLY", "database_written": False}))
        return 0
    try:
        target = validate_target(
            os.environ.get("REAL_SAMPLE_BOOTSTRAP_URL", ""),
            isolated=os.environ.get("AC_REAL_SAMPLE_TEST_ONLY") == "1",
        )
        if not args.processed or not args.raw or not args.processed_sha256:
            raise ValueError("exact real inputs required")
        document, content = read_sample(args.processed, args.processed_sha256, args.raw)
        result = asyncio.run(execute(document, content, target, Path("/evidence")))
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except Exception as exc:  # SQL/validation details can contain credentials or raw input.
        print(json.dumps({"state": "REFUSED_OR_FAILED_RETAINED", "error_type": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

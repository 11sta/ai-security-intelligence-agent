"""Synthetic stages, only inside the dedicated internal-network acceptance stack."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import urllib.error
import urllib.request
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from pipeline.contracts import Evidence
from pipeline.delivery import DeliveryJob, deliver_checked_job, save_checked_job
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.increment import CveVersionState
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.index_recovery import IndexRecoveryPermit, apply_index_recovery, prepare_index_recovery
from pipeline.ingest import DeliveryBatch, SourceFact, WritePermit, batch_digest, database_fingerprint
from pipeline.sources.advisory import parse_advisories
from pipeline.sources.registry import SOURCES
from pipeline.storage import EvidenceStore

OLD = "obsoletecobalt"
NEW = "currentviolet"
SOURCE = "ollama_vendor"
EXTERNAL = "GHSA-2222-6666-2222"
ROOT = Path("/evidence")


def configure(mode: str) -> None:
    token = os.environ.get("AC_MAINT_TOKEN", "")
    url = make_url(os.environ.get("DATABASE_URL", ""))
    if (
        os.environ.get("AC_MAINT_TEST_ONLY") != "1"
        or re.fullmatch(r"[0-9a-f]{12}", token) is None
        or url.drivername != "postgresql+asyncpg"
        or url.host != "postgres"
        or url.port != 5432
        or url.database != "ac_maintenance_" + token
        or url.username != "ac_writer"
        or re.fullmatch(r"[0-9a-f]{48}", url.password or "") is None
        or os.environ.get("QDRANT_URL") != "http://qdrant:6333"
        or os.environ.get("QDRANT_COLLECTION") != "ac_maintenance_" + token
    ):
        raise PermissionError("generated internal isolated test target required")
    if mode in {"index", "index-fault"}:
        os.environ["DATABASE_URL"] = url.set(username="ac_indexer").render_as_string(hide_password=False)
    if mode == "index-fault":
        os.environ["QDRANT_URL"] = "http://qdrant:1"


def artifact(name: str, value: dict | None = None) -> dict:
    path = ROOT / (name + ".json")
    if value is None:
        return json.loads(path.read_bytes())
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True)
    return value


def request(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    call = urllib.request.Request(
        "http://api:8000" + path, data=data, headers={"Content-Type": "application/json"}
    )

    # Fixed internal hostname, no redirects, proxies or external requests.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            raise PermissionError("acceptance redirects forbidden")

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(call, timeout=5) as response:  # noqa: S310
        return json.load(response)


async def snapshot() -> dict:
    from shared.db import session_scope

    async with session_scope() as session:
        return {
            table: (await session.execute(text(f"SELECT to_jsonb(t) FROM public.{table} t ORDER BY {order}")))
            .scalars()
            .all()
            for table, order in (
                ("sources", "id"),
                ("documents", "id"),
                ("cves", "cve_id"),
                ("cve_documents", "cve_id,document_id"),
                ("chunks", "id"),
            )
        }


async def quiet() -> None:
    from shared.db import session_scope

    try:
        request("/healthz")
    except urllib.error.HTTPError:
        raise AssertionError("query/manual-index API is still responding") from None
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        pass
    else:
        raise AssertionError("query/manual-index API must remain stopped")
    async with session_scope() as session:
        active = (
            await session.execute(text("SELECT count(*) FROM pg_stat_activity WHERE usename='ac_indexer'"))
        ).scalar_one()
        assert active == 0, "indexing role still has database connections"


def job(day: int) -> DeliveryJob:
    store = EvidenceStore(ROOT)
    stamp = datetime(2026, 1, day, tzinfo=UTC)
    marker = OLD if day == 1 else NEW
    body = (f"Synthetic {marker} evidence paragraph. " * 30 + "\n\n") * (5 if day == 1 else 1)
    native = [
        {
            "ghsa_id": EXTERNAL,
            "state": "published",
            "html_url": f"https://github.com/ollama/ollama/security/advisories/{EXTERNAL}",
            "summary": "Synthetic maintenance announcement",
            "description": body,
            "published_at": "2026-01-01T00:00:00+00:00",
            "updated_at": stamp.isoformat(),
        }
    ]
    raw = json.dumps(native).encode()
    _, digest = store.put_raw(raw)
    evidence = Evidence(
        source_id=SOURCE,
        raw_sha256=digest,
        captured_at=stamp,
        parser_version="pipeline-review-v1",
        locator=SOURCES[SOURCE].endpoint.url,
    )
    documents = parse_advisories(raw, repository="ollama/ollama", evidence=evidence)
    return DeliveryJob(
        batch=DeliveryBatch(
            source=SourceFact(
                id=SOURCE,
                name="Synthetic maintenance source",
                kind="api",
                category="advisory",
                base_url=evidence.locator,
            ),
            documents=documents,
        ),
        document_versions=(),
    )


async def deliver(value: DeliveryJob, *, attempt: str, quiescent: bool, recover: bool = False) -> dict:
    relative, digest = save_checked_job(EvidenceStore(ROOT), value)
    return await deliver_checked_job(
        EvidenceStore(ROOT),
        relative=relative,
        job_sha256=digest,
        permit=WritePermit(
            approved=True,
            approved_batch_sha256=batch_digest(value.batch),
            database_fingerprint=database_fingerprint(os.environ["DATABASE_URL"]),
            indexer_quiescent=quiescent,
        ),
        attempt=attempt,
        recover_uncertain=recover,
    )


async def points() -> list[dict]:
    from app.rag.qdrant_store import get_store

    store = get_store()
    rows, next_page = await store.client.scroll(
        collection_name=store.collection, limit=200, with_payload=True, with_vectors=False
    )
    assert next_page is None, "unexpected point budget overflow"
    return sorted([{"id": str(row.id), "payload": row.payload} for row in rows], key=lambda row: row["id"])


async def setup() -> None:
    from shared import models  # noqa: F401
    from shared.db import Base

    url = make_url(os.environ["DATABASE_URL"])
    admin = create_async_engine(url.set(username="ac_admin"), echo=False)
    try:
        async with admin.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
            for role in ("ac_writer", "ac_indexer"):
                # Both role and hex-only password are validated synthetic constants.
                await connection.execute(
                    text(
                        f"CREATE ROLE {role} LOGIN PASSWORD '{url.password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                    )
                )
                await connection.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
            await connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
            await connection.execute(
                text("GRANT SELECT,INSERT,UPDATE,DELETE ON sources,documents,cves,cve_documents TO ac_writer")
            )
            await connection.execute(text("GRANT SELECT ON chunks TO ac_writer"))
            await connection.execute(
                text("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO ac_indexer")
            )
            # Synthetic source state and inventory exercise the actual new GET
            # path on PostgreSQL, without inserting confirmed impact relations.
            raw = json.dumps(
                {
                    "dataVersion": "5.1",
                    "cveMetadata": {"cveId": "CVE-2026-12345", "state": "PUBLISHED"},
                    "containers": {
                        "cna": {
                            "affected": [
                                {
                                    "vendor": "synthetic",
                                    "product": "asset-test",
                                    "defaultStatus": "unaffected",
                                    "versions": [
                                        {
                                            "version": "0",
                                            "lessThan": "1.3.0",
                                            "versionType": "semver",
                                            "status": "affected",
                                        }
                                    ],
                                }
                            ]
                        }
                    },
                }
            ).encode()
            import hashlib

            assertion = FactAssertion(
                fact=parse_cna(raw),
                evidence=Evidence(
                    source_id="synthetic_asset_source",
                    raw_sha256=hashlib.sha256(raw).hexdigest(),
                    captured_at=datetime(2026, 1, 1, tzinfo=UTC),
                    parser_version="synthetic-asset-v1",
                    locator="https://fixture.invalid/asset-cna",
                ),
            )
            resolved = resolve_cve((assertion,))
            version_state = CveVersionState(
                cve_id=resolved.cve_id, assertions=(assertion,), c_projection=resolved.c_projection
            )
            await connection.execute(
                models.Source.__table__.insert().values(
                    id="synthetic_asset_source",
                    name="Synthetic asset assessment",
                    kind="api",
                    category="cve",
                    base_url=assertion.evidence.locator,
                    enabled=False,
                    cursor={
                        "a_cve_delivery_versions": {resolved.cve_id: version_state.model_dump(mode="json")}
                    },
                )
            )
            await connection.execute(
                models.CveRecord.__table__.insert().values(
                    cve_id=resolved.cve_id,
                    title="Synthetic asset test",
                    vendors=list(assertion.fact.vendors),
                    products=list(assertion.fact.products),
                    affected_versions=list(assertion.fact.affected_versions),
                )
            )
            for name, version in (("affected", "1.2.0"), ("fixed", "1.3.0"), ("unknown", "latest")):
                await connection.execute(
                    models.Asset.__table__.insert().values(
                        id="synthetic-" + name,
                        name="synthetic-" + name,
                        vendor="synthetic",
                        product="asset-test",
                        version=version,
                        tags=["synthetic", "acceptance-only"],
                    )
                )
    finally:
        await admin.dispose()
    result = await deliver(job(1), attempt="initial", quiescent=False)
    assert result["counts"]["inserted"] == 1
    artifact("seed", {"document_id": (await snapshot())["documents"][0]["id"]})


async def initial() -> None:
    result = request("/api/admin/index?limit=1", {})
    assert result["indexed"] == 1 and result["failed"] == 0
    state, vectors = await snapshot(), await points()
    assert state["documents"][0]["revision"] == 1 and state["documents"][0]["index_status"] == "indexed"
    assert len(vectors) == len(state["chunks"]) > 2
    assert any(OLD in row["payload"]["text"] for row in vectors)
    artifact("initial", {"database": state, "points": vectors})
    for asset, expected in (
        ("affected", "affected_candidate"),
        ("fixed", "not_affected"),
        ("unknown", "unknown"),
    ):
        assessment = request(f"/api/cves/CVE-2026-12345/assets/synthetic-{asset}/assessment")
        assert assessment["status"] == expected
        assert assessment["evidence"][0]["source_id"] == "synthetic_asset_source"
        assert assessment["declarations"][0]["lessThan"] == "1.3.0"
    assert await snapshot() == state
    artifact(
        "asset-assessments",
        {"cases": 3, "actual_current_image_api": True, "writes": False, "synthetic": True},
    )


async def update_body() -> None:
    await quiet()
    before = await snapshot()
    try:
        await deliver(job(2), attempt="no-quiescence", quiescent=False)
    except PermissionError:
        pass
    else:
        raise AssertionError("body update accepted without quiescence permit")
    assert await snapshot() == before
    result = await deliver(job(2), attempt="updated", quiescent=True, recover=True)
    assert result["counts"]["updated"] == 1
    state = await snapshot()
    assert state["documents"][0]["revision"] == 2 and state["documents"][0]["index_status"] == "pending"
    assert NEW in state["documents"][0]["body_text"] and OLD not in state["documents"][0]["body_text"]
    assert state["chunks"] == before["chunks"] and await points() == artifact("initial")["points"]
    artifact("updated", {"database": state})
    await quiet()


async def index(fault: bool) -> None:
    from app.rag.indexer import get_indexer

    result = await get_indexer().index_pending(limit=1)
    assert result["scanned"] == 1
    assert result["failed"] == int(fault) and result["indexed"] == int(not fault)
    artifact("index-fault" if fault else "index-success", {"counts": result})


async def recover() -> None:
    from shared.db import session_scope

    await quiet()
    before = await snapshot()
    assert before["documents"][0]["index_status"] == "failed"
    assert before["documents"][0]["index_error"]
    async with session_scope() as session:
        plan, _, digest = await prepare_index_recovery(
            session,
            store=EvidenceStore(ROOT),
            source_id=SOURCE,
            external_ids=(EXTERNAL,),
            database_fingerprint=database_fingerprint(os.environ["DATABASE_URL"]),
        )
    permit = IndexRecoveryPermit(
        approved=True,
        plan_sha256=digest,
        database_fingerprint=plan.database_fingerprint,
        checked_at=datetime.now(UTC),
        operator="Synthetic isolated maintenance",
        all_indexers_stopped=True,
        indexing_entrypoints_blocked=True,
        all_writers_stopped=True,
    )
    async with session_scope() as session:
        result = await apply_index_recovery(session, plan=plan, permit=permit)
    assert result["requeued"] == 1
    after = await snapshot()
    assert after["documents"] == [{**before["documents"][0], "index_status": "pending"}]
    assert (
        after["chunks"] == before["chunks"]
        and after["cves"] == before["cves"]
        and after["cve_documents"] == before["cve_documents"]
    )
    assert await points() == artifact("initial")["points"]
    artifact("recovered", {"database": after, "plan_sha256": digest})


async def verify() -> None:
    from app.rag.chunking import chunk_document
    from app.rag.indexer import get_indexer
    from app.rag.qdrant_store import point_id

    await quiet()
    state, vectors = await snapshot(), await points()
    row = state["documents"][0]
    assert row["index_status"] == "indexed" and row["revision"] == 2 and row["index_error"] is None
    expected = chunk_document(
        title=row["title"],
        body_text=row["body_text"],
        doc_type=row["doc_type"],
        summary=row["summary"],
        metadata={
            "source_name": "Synthetic maintenance source",
            "published_at": row["published_at"],
            "cve_ids": row["cve_ids"],
            "vendors": row["vendors"],
            "products": row["products"],
            "tags": row["tags"],
            "severity": row["severity"],
            "ai_security_category": row["ai_security_category"],
        },
    )
    by_point = {value["id"]: value["payload"] for value in vectors}
    by_chunk = {value["id"]: value for value in state["chunks"]}
    ids = {point_id(row["id"], value.chunk_index) for value in expected}
    assert ids == set(by_point) == set(by_chunk)
    assert len(ids) == row["chunk_count"] < len(artifact("initial")["points"])
    for value in expected:
        identity = point_id(row["id"], value.chunk_index)
        assert by_point[identity]["text"] == by_chunk[identity]["text"] == value.text
        assert by_point[identity]["document_id"] == by_chunk[identity]["document_id"] == row["id"]
        assert by_point[identity]["title"] == row["title"]
    assert any(NEW in value["text"] for value in by_point.values())
    assert not any(OLD in value["text"] for value in by_point.values())
    recovered = artifact("recovered")["database"]
    restored = deepcopy(state)
    for key in ("chunk_count", "index_status", "index_error", "indexed_at"):
        restored["documents"][0][key] = recovered["documents"][0][key]
    restored["chunks"] = recovered["chunks"]
    assert restored == recovered
    # A second real scan is empty and does not change indexed_at/chunks/points.
    assert (await get_indexer().index_pending(limit=1))["scanned"] == 0
    assert await snapshot() == state and await points() == vectors
    artifact("verified", {"database": state, "points": vectors, "query_may_resume": True})


async def opened() -> None:
    assert artifact("verified")["query_may_resume"] is True
    identity = artifact("seed")["document_id"]
    row = request("/api/documents/" + identity)
    assert row["index_status"] == "indexed" and NEW in row["body_text"] and OLD not in row["body_text"]
    found = request("/api/search", {"query": NEW, "rerank": False, "top_k": 10})
    # This fixture explicitly disables embedding. The production retriever reports
    # that choice, even when Qdrant sparse search is healthy. Require precisely
    # that configured mode; do not accept PG fallback or another degradation.
    assert found["stats"]["mode"] == "sparse"
    assert found["stats"]["degraded_reason"] == "embedding_disabled"
    assert found["stats"]["candidates"] > 0
    assert found["stats"]["returned"] == len(found["results"]) > 0
    assert found["stats"]["rerank_enabled"] is False
    assert all(
        value["mode"] == "sparse" and value["matched_fields"] == ["sparse"] for value in found["results"]
    )
    assert any(value["document_id"] == identity and NEW in value["text"] for value in found["results"])
    assert not any(OLD in value["text"] for value in found["results"])
    artifact("completed", {"query_verified": True, "llm_verified": False, "synthetic": True})


async def execute(mode: str) -> None:
    try:
        if mode == "setup":
            await setup()
        elif mode == "initial":
            await initial()
        elif mode == "update":
            await update_body()
        elif mode == "index-fault":
            await index(True)
        elif mode == "recover":
            await recover()
        elif mode == "index":
            await index(False)
        elif mode == "verify":
            await verify()
        elif mode == "opened":
            await opened()
        else:
            raise ValueError("unknown acceptance stage")
    finally:
        from app.rag.embedding import close_embedder
        from app.rag.qdrant_store import close_store
        from shared.db import dispose_engine

        await close_embedder()
        await close_store()
        await dispose_engine()


if __name__ == "__main__":
    try:
        configure(sys.argv[1])
        asyncio.run(execute(sys.argv[1]))
    except Exception as exc:
        print(json.dumps({"status": "FAILED", "error_type": type(exc).__name__}))
        raise SystemExit(1) from None
    print(json.dumps({"status": "PASS", "stage": sys.argv[1]}))

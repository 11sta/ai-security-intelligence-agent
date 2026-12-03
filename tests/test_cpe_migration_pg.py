"""Explicit opt-in fresh PG: atomic CPE migration, source CAS and replay."""

import json
import os
import re

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import pipeline.ingest as writer
from pipeline.enrich.cpe_migration import CpeMigrationApproval, migration_digest
from pipeline.enrich.increment import advance_cve
from pipeline.enrich.reparse import state_digest
from pipeline.enrich.resolver import resolve_cve
from shared import db, models
from shared.db import Base
from tests.unit.test_cpe_applicability import ID, SOURCE, assertion, bind, cna
from tests.unit.test_cpe_migration import pair

pytestmark = pytest.mark.skipif(
    not os.environ.get("CPE_MIGRATION_PG_URL"), reason="explicit fresh CPE migration PostgreSQL required"
)


@pytest.mark.asyncio
async def test_cpe_migration_real_writer_atomic_and_replay(monkeypatch):
    url = make_url(os.environ["CPE_MIGRATION_PG_URL"])
    owner = make_url(os.environ["CPE_MIGRATION_PG_OWNER_URL"])
    assert url.drivername == owner.drivername == "postgresql+asyncpg"
    assert url.host == owner.host and url.host in {"127.0.0.1", "postgres"}
    assert url.port == owner.port and url.database == owner.database
    assert re.fullmatch(r"aonly_cpem_[a-f0-9]{8}", url.database or "")
    assert url.username == "c_proc" and owner.username == "a_owner"
    assert not url.query and not owner.query
    admin = create_async_engine(owner)
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    tables = [models.Source, models.Document, models.CveRecord, models.CveDocument]
    try:
        async with admin.begin() as connection:
            assert await connection.scalar(text("SELECT to_regclass('sources')")) is None
            await connection.run_sync(
                lambda c: Base.metadata.create_all(c, tables=[m.__table__ for m in tables])
            )
            await connection.execute(text("CREATE ROLE c_proc LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE"))
            await connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
            await connection.execute(text("GRANT USAGE ON SCHEMA public TO c_proc"))
            await connection.execute(
                text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO c_proc")
            )
        monkeypatch.setattr(db, "build_database_url", lambda: url)
        monkeypatch.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
        monkeypatch.setattr(db, "get_engine", lambda: engine)
        monkeypatch.setattr(db, "get_sessionmaker", lambda: factory)
        state, current, approval = pair()
        first = writer.DeliveryBatch(source=SOURCE, cves=(resolve_cve(state.assertions),))
        incoming = writer.DeliveryBatch(source=SOURCE, cves=(resolve_cve((current,)),))

        async def deliver(batch, migration=None):
            permit = writer.WritePermit(
                approved=True,
                approved_batch_sha256=writer.batch_digest(batch),
                database_fingerprint=writer.database_fingerprint(url),
                cpe_policy_migrations={ID: migration} if migration else {},
            )
            return await writer.write_batch(batch, permit=permit)

        async def snapshot():
            async with factory() as s:
                values = {}
                for table, order in (
                    ("sources", "id"),
                    ("documents", "id"),
                    ("cves", "cve_id"),
                    ("cve_documents", "cve_id,document_id"),
                ):
                    values[table] = (
                        await s.scalars(text(f"SELECT to_jsonb(t) FROM public.{table} t ORDER BY {order}"))
                    ).all()
                return json.dumps(values, sort_keys=True, default=str)

        assert (await deliver(first))["cve_inserted"] == 1
        before = await snapshot()
        with pytest.raises(ValueError, match="explicit CPE policy migration"):
            await deliver(incoming)
        assert await snapshot() == before
        # Two genuinely live transactions, unchanged shared delivery-gate order.
        async with factory() as blocker:
            assert await blocker.scalar(text("SELECT pg_try_advisory_xact_lock(1095780695,1)"))
            with pytest.raises(RuntimeError, match="delivery busy"):
                await deliver(incoming, approval)
            assert await snapshot() == before
            await blocker.rollback()
        bad = approval.model_copy(update={"plan_sha256": "0" * 64})
        with pytest.raises(ValueError, match="fingerprint"):
            await deliver(incoming, bad)
        assert await snapshot() == before
        wrong_plan = approval.plan.model_copy(update={"previous_state_sha256": "0" * 64})
        wrong = CpeMigrationApproval(plan=wrong_plan, plan_sha256=migration_digest(wrong_plan))
        with pytest.raises(ValueError, match="prior state"):
            await deliver(incoming, wrong)
        assert await snapshot() == before
        original = writer._cve

        async def fail_after_flush(*args, **kwargs):
            await original(*args, **kwargs)
            await args[0].flush()
            raise RuntimeError("synthetic CPE post-flush failure")

        monkeypatch.setattr(writer, "_cve", fail_after_flush)
        with pytest.raises(RuntimeError, match="post-flush"):
            await deliver(incoming, approval)
        assert await snapshot() == before
        monkeypatch.setattr(writer, "_cve", original)
        assert (await deliver(incoming, approval))["cve_updated"] == 1
        after = await snapshot()
        assert (await deliver(incoming, approval))["cve_unchanged"] == 1
        assert await snapshot() == after
        with pytest.raises(ValueError, match="change accepted CPE"):
            await deliver(first)
        assert await snapshot() == after
        async with factory() as s:
            source = await s.get(models.Source, SOURCE.id)
            cve = await s.get(models.CveRecord, ID)
            entries = source.cursor["a_cpe_policy_migrations"][ID]
            assert len(entries) == 1 and entries[0]["previous"] == state.model_dump(mode="json")
            assert entries[0]["accepted_sha256"] == state_digest(advance_cve(None, incoming.cves[0]))
            assert cve.cpe_matches == [] and cve.enrichment_steps["cpe"] is False
        newer = cna()
        newer["cveMetadata"]["dateUpdated"] = "2026-01-02T00:00:00Z"
        newer["containers"]["cna"]["title"] = "Newer synthetic title"
        late = writer.DeliveryBatch(source=SOURCE, cves=(resolve_cve((assertion(bind(newer)),)),))
        assert (await deliver(late))["cve_updated"] == 1
        newer_snapshot = await snapshot()
        await deliver(incoming, approval)
        assert await snapshot() == newer_snapshot  # Approved old migration never rolls facts back.
        async with factory() as s:
            source = await s.get(models.Source, SOURCE.id)
            assert len(source.cursor["a_cpe_policy_migrations"][ID]) == 1
    finally:
        await engine.dispose()
        await admin.dispose()

"""Fresh four-table PostgreSQL: actual writer SET/CLEAR, rollback and stale replay."""

import os
import re

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import pipeline.ingest as writer
from shared import db, models
from shared.db import Base
from tests.unit.test_cvss_selection import assertion, batch, single

pytestmark = pytest.mark.skipif(
    not os.environ.get("CVSS_SELECTION_PG_URL"), reason="explicit fresh CVSS PostgreSQL opt-in required"
)


@pytest.mark.asyncio
async def test_cvss_real_writer_atomic_clear_and_late_replay(monkeypatch):
    url = make_url(os.environ["CVSS_SELECTION_PG_URL"])
    owner = make_url(os.environ["CVSS_SELECTION_PG_OWNER_URL"])
    assert url.drivername == owner.drivername == "postgresql+asyncpg"
    assert url.host == owner.host == "127.0.0.1" and url.port == owner.port
    assert url.database == owner.database and re.fullmatch(r"aonly_cvss_[a-f0-9]{8}", url.database or "")
    assert url.username == "c_proc" and owner.username == "a_owner" and not url.query and not owner.query
    admin = create_async_engine(owner)
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    try:
        async with admin.begin() as connection:
            assert await connection.scalar(text("SELECT to_regclass('cves')")) is None
            await connection.run_sync(
                lambda c: Base.metadata.create_all(
                    c,
                    tables=[
                        models.Source.__table__,
                        models.Document.__table__,
                        models.CveRecord.__table__,
                        models.CveDocument.__table__,
                    ],
                )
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
        first = batch(assertion(single()))
        late = batch(assertion(day=1))

        async def deliver(value):
            permit = writer.WritePermit(
                approved=True,
                approved_batch_sha256=writer.batch_digest(value),
                database_fingerprint=writer.database_fingerprint(url),
                indexer_quiescent=True,
            )
            return await writer.write_batch(value, permit=permit)

        async def snapshot():
            async with factory() as observer:
                cve = await observer.get(models.CveRecord, first.cves[0].cve_id)
                source = await observer.get(models.Source, first.source.id)
                return (
                    float(cve.cvss_score) if cve.cvss_score is not None else None,
                    cve.cvss_vector,
                    cve.cvss_version,
                    cve.severity,
                    dict(cve.enrichment_steps),
                    dict(source.cursor),
                )

        assert (await deliver(first))["cve_inserted"] == 1
        before = await snapshot()
        assert before[0] == 9.8
        # Two simultaneously live transactions; the existing writer gate refuses
        # the competitor before it can partially replace a CVSS group.
        async with factory() as blocker:
            assert await blocker.scalar(text("SELECT pg_try_advisory_xact_lock(1095780695,1)"))
            with pytest.raises(RuntimeError, match="delivery busy"):
                await deliver(late)
            assert await snapshot() == before
            await blocker.rollback()
        original = writer._cve

        async def fail_after_flush(*args, **kwargs):
            await original(*args, **kwargs)
            await args[0].flush()
            raise RuntimeError("synthetic failure after CVSS flush")

        monkeypatch.setattr(writer, "_cve", fail_after_flush)
        with pytest.raises(RuntimeError, match="after CVSS flush"):
            await deliver(late)
        assert await snapshot() == before
        monkeypatch.setattr(writer, "_cve", original)
        assert (await deliver(late))["cve_updated"] == 1
        after = await snapshot()
        assert after[:4] == (None, None, None, "unknown") and after[4]["cvss"] is False
        assert (await deliver(late))["cve_unchanged"] == 1
        assert await snapshot() == after
        assert (await deliver(first))["cve_stale"] == 1
        assert await snapshot() == after
        async with factory() as observer:
            sources = (await observer.scalars(select(models.Source))).all()
            assert len(sources) == 1
    finally:
        await engine.dispose()
        await admin.dispose()

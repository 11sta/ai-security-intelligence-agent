"""Opt-in, fresh isolated PostgreSQL proof for CNA SSVC supplement transactions."""

import json
import os
import re
import time

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

import pipeline.cna_ssvc_reprocessing as supplemental
from pipeline.persistence.base import Base
from pipeline.persistence.models import OutboxEvent, RiskMetric, SourceRecord, Vulnerability
from pipeline.persistence.write_gate import IngestionBusyError
from tests.unit.test_cna_ssvc_reprocessing import apply, count, legacy

pytestmark = pytest.mark.skipif(
    not os.environ.get("SSVC_PG_DATABASE_URL"), reason="explicit isolated SSVC PostgreSQL opt-in required"
)


@pytest.fixture
def isolated_engine():
    url = make_url(os.environ["SSVC_PG_DATABASE_URL"])
    owner = make_url(os.environ["SSVC_PG_OWNER_URL"])
    assert url.drivername == owner.drivername == "postgresql+psycopg"
    assert url.host == owner.host == "127.0.0.1" and url.port == owner.port
    assert url.username == "a_proc" and owner.username == "a_owner"
    assert url.database == owner.database and re.fullmatch(r"aonly_ssvc_[a-f0-9]{8}", url.database or "")
    assert not url.query and not owner.query
    admin = create_engine(owner, connect_args={"connect_timeout": 5})
    engine = create_engine(
        url,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000 -c lock_timeout=1000"},
    )
    try:
        with admin.begin() as connection:
            assert connection.scalar(text("SELECT to_regclass('source_records')")) is None
            connection.execute(text("CREATE ROLE a_proc LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE"))
            Base.metadata.create_all(connection)
            connection.execute(text("GRANT USAGE ON SCHEMA public TO a_proc"))
            connection.execute(
                text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO a_proc")
            )
        yield engine
    finally:
        engine.dispose()
        admin.dispose()


def test_ssvc_real_pg_competition_rollback_and_committed_replay(isolated_engine, tmp_path, monkeypatch):
    """Concurrent transactions are live connections, not SQLite or mocked locks."""
    engine = isolated_engine
    checks = []
    with Session(engine) as seed:
        case = legacy(seed, tmp_path, reviewed=True)
    record_id, _, raw, plan, _ = case

    def unchanged():
        with Session(engine) as observer:
            assert count(observer, RiskMetric) == count(observer, OutboxEvent) == 1
            assert (
                supplemental.prepare_cna_ssvc_reprocessing(
                    observer, record_id=record_id, raw_store=raw, include_test_data=True
                )
                == plan
            )

    with Session(engine) as readonly:
        readonly.execute(text("SET TRANSACTION READ ONLY"))
        assert (
            supplemental.prepare_cna_ssvc_reprocessing(
                readonly, record_id=record_id, raw_store=raw, include_test_data=True
            )
            == plan
        )
    checks.append("read_only_plan")

    with Session(engine) as writer, Session(engine) as competitor:
        assert apply(writer, case)["state"] == "PENDING_COMMIT"
        assert writer.scalar(text("SELECT pg_backend_pid()")) != competitor.scalar(
            text("SELECT pg_backend_pid()")
        )
        started = time.monotonic()
        with pytest.raises(IngestionBusyError, match="busy"):
            apply(competitor, case)
        assert time.monotonic() - started < 2
        competitor.rollback()
        # Another transaction cannot see the uncommitted metric/audit.
        unchanged()
        writer.rollback()
    unchanged()
    checks.extend(["two_transaction_gate_busy", "uncommitted_invisible", "outer_rollback"])

    original_verify = supplemental.verify_cna_ssvc_reprocessing

    def fail_after_flush(*args, **kwargs):
        original_verify(*args, **kwargs)
        raise RuntimeError("synthetic failure after SSVC and audit flush")

    with monkeypatch.context() as patcher:
        patcher.setattr(supplemental, "verify_cna_ssvc_reprocessing", fail_after_flush)
        with Session(engine) as writer:
            with pytest.raises(RuntimeError, match="after SSVC and audit flush"):
                apply(writer, case)
            assert count(writer, RiskMetric) == count(writer, OutboxEvent) == 1
            writer.rollback()
    unchanged()
    checks.append("post_flush_savepoint_rollback")

    for model in (SourceRecord, Vulnerability):
        with Session(engine) as blocker, Session(engine) as writer:
            blocker.scalar(select(model).with_for_update())
            started = time.monotonic()
            with pytest.raises(OperationalError) as caught:
                apply(writer, case)
            assert getattr(caught.value.orig, "sqlstate", None) == "55P03"
            assert time.monotonic() - started < 2
            writer.rollback()
            blocker.rollback()
        unchanged()
        checks.append(model.__tablename__ + "_nowait_release")

    with Session(engine) as writer:
        assert apply(writer, case)["state"] == "PENDING_COMMIT"
        writer.commit()
    with Session(engine) as fresh:
        receipt = supplemental.verify_cna_ssvc_reprocessing(fresh, fresh.get(SourceRecord, record_id), raw)
        assert receipt["state"] == "VERIFIED" and receipt["metric_count"] == 1
        assert apply(fresh, case)["state"] == "ALREADY_COMMITTED"
        assert count(fresh, RiskMetric) == count(fresh, OutboxEvent) == 2
        assert fresh.get(SourceRecord, record_id).parser_version == "cve5-v4"
        fresh.commit()
    checks.extend(
        ["commit_fresh_session_verified", "same_permit_replay_no_duplicates", "legacy_baseline_preserved"]
    )
    (tmp_path / "checks.json").write_text(json.dumps(checks, indent=2), encoding="utf-8")

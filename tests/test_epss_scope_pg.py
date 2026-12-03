"""Explicit fresh-only PG scope replay, rollback and two-transaction gate proof."""

import os

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from pipeline.persistence.models import FieldAssertion, OutboxEvent
from pipeline.persistence.write_gate import IngestionBusyError
from tests.test_cna_ssvc_pg import isolated_engine as isolated_engine
from tests.unit.test_epss_reprocessing import apply, counts, plan_for, seed

pytestmark = pytest.mark.skipif(
    not os.environ.get("SSVC_PG_DATABASE_URL"), reason="explicit fresh A-only PG scope test required"
)


def test_epss_scope_two_transactions_rollback_and_repeat(isolated_engine, tmp_path, monkeypatch):
    with Session(isolated_engine) as db:
        sample = seed(db, tmp_path)
        plan = plan_for(db, sample)
    with Session(isolated_engine) as first, Session(isolated_engine) as second:
        assert first.scalar(text("SELECT pg_backend_pid()")) != second.scalar(text("SELECT pg_backend_pid()"))
        assert apply(first, sample, plan)["advanced"] == 1
        with pytest.raises(IngestionBusyError):
            apply(second, sample, plan)
        second.rollback()
        assert counts(second) == (0, 0)
        first.rollback()
        assert counts(second) == (0, 0)
    with Session(isolated_engine) as db:
        original = db.flush

        def fail_audit(*args, **kwargs):
            if any(isinstance(v, OutboxEvent) and v.event_type == "source_record.epss_scope" for v in db.new):
                raise RuntimeError("synthetic post-fact failure")
            return original(*args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(db, "flush", fail_audit)
            with pytest.raises(RuntimeError, match="post-fact"):
                apply(db, sample, plan)
        assert counts(db) == (0, 0)
        db.rollback()
        assert apply(db, sample, plan)["advanced"] == 1
        db.commit()
    with Session(isolated_engine) as db:
        assert apply(db, sample, plan)["unchanged"] == 1
        db.commit()
        assert db.scalar(select(func.count()).select_from(FieldAssertion)) == 1
        assert db.scalar(select(func.count()).select_from(OutboxEvent)) == 2

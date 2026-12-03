"""Fresh + every revision on disposable real PG; retain failure state, no retry.

Run only inside the isolated E2E worker. No business schema/data is touched.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import uuid

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, text

from app.config import get_settings, require_isolated_test_database
from app.db import Base
from app.models import Document  # registers metadata


def main() -> int:
    require_isolated_test_database()
    admin = create_engine(get_settings().database_url, isolation_level="AUTOCOMMIT")
    scripts = ScriptDirectory.from_config(Config("alembic.ini"))
    head = scripts.get_current_head()  # fails on multiple heads
    assert head == "20261011_0011"
    revisions = list(reversed(list(scripts.walk_revisions())))
    created: list[str] = []
    succeeded = False

    def upgrade(engine, target: str, *, direction="upgrade", expected_error=None) -> None:
        env = os.environ.copy()
        env["DATABASE_URL"] = engine.url.render_as_string(hide_password=False)
        proc = subprocess.run(
            [sys.executable, "-m", "alembic", direction, target],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        # Do not print environment URLs or upstream exception dumps with credentials.
        if expected_error is not None:
            assert proc.returncode != 0 and expected_error in proc.stderr, (
                f"expected refusal {expected_error}: exit={proc.returncode}"
            )
            print(f"EXPECTED REFUSAL exit={proc.returncode}: {expected_error}")
            return
        assert proc.returncode == 0, (
            f"migration {target}: exit={proc.returncode} (inspect retained DB)"
        )
        with engine.connect() as conn:
            current = conn.scalars(text("SELECT version_num FROM alembic_version")).all()
            assert current == [head if target == "head" else target], current
        print(f"migration {direction} {target}: exit={proc.returncode}")

    def verify_head(engine) -> None:
        inspector = inspect(engine)
        assert set(Base.metadata.tables) <= set(inspector.get_table_names())
        for table in Base.metadata.sorted_tables:
            assert {c.name for c in table.columns} <= {
                c["name"] for c in inspector.get_columns(table.name)
            }, table.name
        assert "uq_document_logical_version" in {
            c["name"] for c in inspector.get_unique_constraints(Document.__tablename__)
        }
        assert "ck_document_positive_version" in {
            c["name"] for c in inspector.get_check_constraints(Document.__tablename__)
        }
        assert any(
            c["constrained_columns"] == ["source_record_id"]
            and c["referred_table"] == "source_records"
            and c["options"].get("ondelete") == "RESTRICT"
            for c in inspector.get_foreign_keys(Document.__tablename__)
        )
        assert {"sources", "documents", "cves", "cve_documents"}.isdisjoint(Base.metadata.tables)
        assert "ck_replay_outcome" in {
            c["name"] for c in inspector.get_check_constraints("a_quarantine_replay_attempts")
        }
        with engine.connect() as conn:
            assert (
                conn.scalar(
                    text(
                        "SELECT count(*) FROM pg_trigger WHERE tgname='a_replay_audit_immutable' AND NOT tgisinternal"
                    )
                )
                == 1
            )
        for table in ("source_checkpoints", "ingest_runs", "source_records", "a_documents"):
            assert any(
                c["constrained_columns"] == ["source_id"] and c["referred_table"] == "a_sources"
                for c in inspector.get_foreign_keys(table)
            )
        assert {index.name for index in Document.__table__.indexes} <= {
            index["name"] for index in inspector.get_indexes("a_documents")
        }

    def verify_names_with_c_sentinels(engine) -> None:
        # Minimal naming/type/index sentinels only, NOT a copy or acceptance of
        # the complete C contract/application. Never run against C/business DB.
        with engine.begin() as conn:
            for ddl in (
                "CREATE TABLE sources (id varchar(64) PRIMARY KEY, name varchar(255) UNIQUE, kind varchar(32))",
                "CREATE TABLE documents (id varchar(64) PRIMARY KEY, source_id varchar(64), body_text text)",
                "CREATE INDEX ix_documents_source_id ON documents (source_id)",
                "CREATE TABLE cves (cve_id varchar(32) PRIMARY KEY)",
                "CREATE TABLE cve_documents (cve_id varchar(32), document_id varchar(64), PRIMARY KEY(cve_id,document_id))",
            ):
                conn.execute(text(ddl))
            conn.execute(
                text("INSERT INTO sources VALUES ('synthetic-c-source','Sentinel fixture','api')")
            )
            conn.execute(
                text(
                    "INSERT INTO documents VALUES ('synthetic-c-document','synthetic-c-source','sentinel unchanged')"
                )
            )
        upgrade(
            engine,
            "20261009_0009",
            direction="downgrade",
            expected_error="0010 table-name conflict/missing A table",
        )
        with engine.connect() as conn:
            assert (
                conn.scalar(text("SELECT body_text FROM documents WHERE id='synthetic-c-document'"))
                == "sentinel unchanged"
            )
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == head
        verify_head(engine)
        print(
            "PASS A/C naming sentinels coexist; occupied C names refuse downgrade without changes"
        )

    try:
        for scenario in ("fresh", "step"):
            database = "intel_docmig_" + scenario + "_" + uuid.uuid4().hex
            assert re.fullmatch(r"intel_docmig_(fresh|step)_[0-9a-f]{32}", database)
            with admin.connect() as conn:
                conn.execute(text(f'CREATE DATABASE "{database}"'))
            created.append(database)
            engine = create_engine(
                admin.url.set(database=database),
                connect_args={"connect_timeout": 5, "options": "-c statement_timeout=5000"},
            )
            legacy_id, source_id, record_id, logical_id = (uuid.uuid4() for _ in range(4))
            checkpoint_id, run_id, version_id, event_id = (uuid.uuid4() for _ in range(4))

            def verify_retained(
                table: str,
                *,
                retained_engine=engine,
                retained_ids=(
                    legacy_id,
                    source_id,
                    record_id,
                    logical_id,
                    checkpoint_id,
                    run_id,
                    version_id,
                    event_id,
                ),
            ) -> None:
                # Bind this scenario explicitly; no callback depends on a later
                # loop iteration's engine or generated identifiers.
                (
                    legacy_id,
                    source_id,
                    record_id,
                    logical_id,
                    checkpoint_id,
                    run_id,
                    version_id,
                    event_id,
                ) = retained_ids
                assert table in {"documents", "a_documents"}
                source_table = "sources" if table == "documents" else "a_sources"
                with retained_engine.connect() as conn:
                    legacy = (
                        conn.execute(text(f"SELECT * FROM {table} WHERE id=:id"), {"id": legacy_id})
                        .mappings()
                        .one()
                    )
                    assert (
                        legacy["raw_object_uri"] == "retained"
                        and legacy["content_hash"] == "b" * 64
                    )
                    assert legacy["source_id"] == source_id
                    assert all(
                        legacy[name] is None
                        for name in (
                            "logical_id",
                            "version",
                            "source_record_id",
                            "body_text",
                            "summary",
                            "body_kind",
                            "document_metadata",
                        )
                    )
                    current = (
                        conn.execute(
                            text(f"SELECT * FROM {table} WHERE id=:id"), {"id": version_id}
                        )
                        .mappings()
                        .one()
                    )
                    assert current["logical_id"] == logical_id and current["version"] == 1
                    assert (
                        current["body_text"] == "retained abstract"
                        and current["source_record_id"] == record_id
                    )
                    assert (
                        conn.scalar(
                            text(f"SELECT code FROM {source_table} WHERE id=:id"), {"id": source_id}
                        )
                        == "mvp_fixture_legacy"
                    )
                    record = (
                        conn.execute(
                            text("SELECT * FROM source_records WHERE id=:id"), {"id": record_id}
                        )
                        .mappings()
                        .one()
                    )
                    assert record["source_id"] == source_id and record["processed"] is True
                    assert (
                        record["content_hash"] == "a" * 64
                        and record["raw_object_uri"] == "retained"
                    )
                    checkpoint = (
                        conn.execute(
                            text("SELECT * FROM source_checkpoints WHERE id=:id"),
                            {"id": checkpoint_id},
                        )
                        .mappings()
                        .one()
                    )
                    assert (
                        checkpoint["observed_cursor"]
                        == checkpoint["committed_cursor"]
                        == "retained-cursor"
                    )
                    assert checkpoint["source_id"] == source_id
                    assert (
                        conn.scalar(
                            text("SELECT source_id FROM ingest_runs WHERE id=:id"), {"id": run_id}
                        )
                        == source_id
                    )
                    event = (
                        conn.execute(
                            text("SELECT * FROM outbox_events WHERE id=:id"), {"id": event_id}
                        )
                        .mappings()
                        .one()
                    )
                    assert event["entity_id"] == logical_id and event["evidence_ids"] == [
                        str(record_id)
                    ]

            try:
                if scenario == "fresh":
                    upgrade(engine, "head")
                else:
                    for revision in revisions:
                        upgrade(engine, revision.revision)
                        if revision.revision == "20261008_0008":
                            with engine.begin() as conn:
                                conn.execute(
                                    text(
                                        "INSERT INTO sources (id,code,name,category,adapter,enabled) "
                                        "VALUES (:id,'mvp_fixture_legacy','Legacy fixture','test_fixture','fixture',false)"
                                    ),
                                    {"id": source_id},
                                )
                                conn.execute(
                                    text(
                                        "INSERT INTO documents (id,source_id,native_id,document_type,"
                                        "raw_object_uri,content_hash) VALUES (:id,:source,'legacy','paper','retained',:hash)"
                                    ),
                                    {"id": legacy_id, "source": source_id, "hash": "b" * 64},
                                )
                        if revision.revision == "20261009_0009":
                            with engine.begin() as conn:
                                conn.execute(
                                    text(
                                        "INSERT INTO source_records (id,source_id,native_id,content_hash,raw_object_uri,content_type,processed,status) "
                                        "VALUES (:id,:source,'snapshot',:hash,'retained','application/atom+xml',true,'processed')"
                                    ),
                                    {"id": record_id, "source": source_id, "hash": "a" * 64},
                                )
                                conn.execute(
                                    text(
                                        "INSERT INTO documents (id,source_id,native_id,document_type,raw_object_uri,content_hash,logical_id,version,source_record_id,body_text,body_kind) "
                                        "VALUES (:id,:source,'versioned','paper','retained',:hash,:logical,1,:record,'retained abstract','abstract')"
                                    ),
                                    {
                                        "id": version_id,
                                        "source": source_id,
                                        "hash": "c" * 64,
                                        "logical": logical_id,
                                        "record": record_id,
                                    },
                                )
                                conn.execute(
                                    text(
                                        "INSERT INTO source_checkpoints (id,source_id,cursor_type,observed_cursor,committed_cursor) "
                                        "VALUES (:id,:source,'fixture','retained-cursor','retained-cursor')"
                                    ),
                                    {"id": checkpoint_id, "source": source_id},
                                )
                                conn.execute(
                                    text(
                                        "INSERT INTO ingest_runs (id,source_id,status) VALUES (:id,:source,'queued')"
                                    ),
                                    {"id": run_id, "source": source_id},
                                )
                                conn.execute(
                                    text(
                                        "INSERT INTO outbox_events (id,event_type,entity_type,entity_id,entity_version,evidence_ids) "
                                        "VALUES (:id,'document.created','document',:entity,1,CAST(:evidence AS jsonb))"
                                    ),
                                    {
                                        "id": event_id,
                                        "entity": logical_id,
                                        "evidence": json.dumps([str(record_id)]),
                                    },
                                )
                            # Two simultaneous real PG transactions: migration must
                            # fail busy before DDL while ingestion owns the gate.
                            with engine.begin() as first:
                                first.execute(text("SELECT pg_advisory_xact_lock(1095322708, 1)"))
                                upgrade(engine, "head", expected_error="0010 ingestion writer busy")
                                verify_retained("documents")
                                assert set(inspect(engine).get_table_names()).isdisjoint(
                                    {"a_sources", "a_documents"}
                                )
                        if revision.revision == "20261009_0010":
                            with engine.begin() as first:
                                first.execute(text("SELECT pg_advisory_xact_lock(1095322708, 1)"))
                                upgrade(engine, "head", expected_error="0011 ingestion writer busy")
                    verify_retained("a_documents")
                    # Deliberate compatibility scenario, not retry after a failed test.
                    upgrade(engine, "20261009_0009", direction="downgrade")
                    verify_retained("documents")
                    upgrade(engine, "head")
                    verify_retained("a_documents")
                verify_head(engine)
                verify_names_with_c_sentinels(engine)
                if scenario == "step":
                    verify_retained("a_documents")
                    with engine.begin() as conn:
                        conn.execute(
                            text("""INSERT INTO a_quarantine_replay_attempts
                            (request,source_id,source_record_id,target_sha256,permit_sha256,plan_sha256,raw_sha256,parser_sha256,parser_version,operator,old_snapshot,outcome,finished_at)
                            VALUES ('migration-audit',:source,:record,:hash,:hash,:hash,:hash,:hash,'synthetic','synthetic','{}'::jsonb,'succeeded',now())"""),
                            {"source": source_id, "record": record_id, "hash": "a" * 64},
                        )
                    upgrade(
                        engine,
                        "20261009_0010",
                        direction="downgrade",
                        expected_error="0011 refuses to remove retained replay audit",
                    )
                    verify_head(engine)
                print(
                    f"PASS migration {scenario}: {head}, metadata tables/columns, constraints; {database}"
                )
            finally:
                engine.dispose()
        succeeded = True
        return 0
    finally:
        if succeeded:
            for database in created:
                assert re.fullmatch(r"intel_docmig_(fresh|step)_[0-9a-f]{32}", database)
                with admin.connect() as conn:
                    conn.execute(text(f'DROP DATABASE "{database}" WITH (FORCE)'))
            print(
                "Removed only the two disposable migration databases; legacy fixture check passed."
            )
        else:
            print(f"PAUSED: disposable migration databases retained for diagnosis: {created}")
        admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())

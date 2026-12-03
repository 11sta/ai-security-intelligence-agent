from app.db import Base
from app.models import Document, IngestRun, Source, SourceCheckpoint, SourceRecord


def test_a_does_not_claim_c_delivery_table_names():
    assert Source.__tablename__ == "a_sources"
    assert Document.__tablename__ == "a_documents"
    assert {"sources", "documents", "cves", "cve_documents"}.isdisjoint(Base.metadata.tables)
    for model in (IngestRun, SourceCheckpoint, SourceRecord, Document):
        targets = {fk.target_fullname for fk in model.__table__.c.source_id.foreign_keys}
        assert targets == {"a_sources.id"}
    assert {i.name for i in Document.__table__.indexes} == {
        "ix_a_documents_source_id",
        "ix_a_documents_logical_id",
        "ix_a_documents_source_record_id",
    }

"""Synthetic EPSS snapshot components; never make upstream requests."""

import hashlib

from pipeline.persistence.epss import EpssSourceParser
from pipeline.persistence.models import Identifier, Vulnerability
from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.legacy.factory import SourcePipeline

IDS = frozenset({"CVE-2099-10001", "CVE-2099-10002"})


def seed_known_cves(session, *, title="Synthetic CNA identity", summary=None):
    for identity in sorted(IDS):
        entity = Vulnerability(
            canonical_cve=identity, title=title, summary=summary, status="active"
        )
        session.add(entity)
        session.flush()
        session.add(
            Identifier(
                vulnerability_id=entity.id,
                identifier_type="CVE",
                identifier_value=identity,
                relation_type="primary",
            )
        )
    session.flush()


def csv(day=2, score="0", *, second=None, model="synthetic"):
    rows = f"CVE-2099-10001,{score},0.5\n"
    if second is not None:
        rows += f"CVE-2099-10002,{second},0.8\n"
    return (
        f"#model_version:{model},score_date:2026-01-{day:02d}\ncve,epss,percentile\n{rows}".encode()
    )


def components(source_code, content):
    class Snapshot(BaseCollector):
        cursor_type = "snapshot_hash"

        async def collect(self, committed_cursor, *, etag=None):
            digest = hashlib.sha256(content).hexdigest()
            return CollectionBatch(
                items=()
                if committed_cursor == digest
                else (
                    CollectedItem(
                        source_code=source_code,
                        native_id="snapshot",
                        operation="snapshot",
                        source_locator="https://fixture.invalid/epss",
                    ),
                ),
                candidate_checkpoint=CollectorCheckpoint(
                    cursor_type=self.cursor_type, value=digest
                ),
                successful_noop=committed_cursor == digest,
            )

    class Fetcher:
        async def fetch(self, item):
            return content, "text/csv"

    collector = Snapshot()
    collector.source_code = source_code
    return SourcePipeline(collector, Fetcher(), EpssSourceParser(IDS))

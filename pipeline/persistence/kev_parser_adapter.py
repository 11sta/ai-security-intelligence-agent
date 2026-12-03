"""Wire the KEV catalog parser into the runner's ``SourceParser`` protocol.

The pure parser (``app.parsers.kev``) turns the whole catalog into a
:class:`KevCatalog`; this thin adapter is the only piece that talks to a ``Session``.
For each entry it calls :func:`app.ingestion.kev_upsert.upsert_kev_entry`.

One ``SourceRecord`` (the whole catalog snapshot) backs many entries; the runner has
already persisted it before this runs.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from pipeline.parsers.kev import KevParseError
from pipeline.persistence.kev_fields import KEV_FIELDS_PARSER, persist_entry_claims, verified_catalog
from pipeline.persistence.kev_upsert import upsert_kev_entry
from pipeline.persistence.models import SourceRecord
from pipeline.sources.errors import DataCollectorError


class KevSourceParser:
    """Adapts the pure KEV parser to the runner's SourceParser protocol."""

    def parse_and_upsert(
        self,
        session: Session,
        content: bytes,
        source_record: SourceRecord,
    ) -> None:
        try:
            catalog = verified_catalog(content)
        except KevParseError as exc:
            raise DataCollectorError(str(exc)) from exc
        source_record.parser_version = KEV_FIELDS_PARSER
        for index, entry in enumerate(catalog.entries):
            entity = upsert_kev_entry(
                session,
                cve_id=entry.cve_id,
                vendor=entry.vendor_project,
                product=entry.product,
                date_added=entry.date_added,
                due_date=entry.due_date,
                known_ransomware=entry.known_ransomware,
                required_action=entry.required_action,
                source_record=source_record,
            )
            persist_entry_claims(session, source_record, entity, catalog, entry, index)


__all__ = ["KevSourceParser"]

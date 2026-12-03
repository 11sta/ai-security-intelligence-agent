"""Parser adapters classify deterministic payload errors for quarantine."""

import uuid

import pytest

from app.collectors.errors import DataCollectorError
from app.ingestion.cve5_parser_adapter import CVE5SourceParser
from app.ingestion.kev_parser_adapter import KevSourceParser


class _Record:
    id = uuid.uuid4()


@pytest.mark.parametrize("parser", [CVE5SourceParser(), KevSourceParser()])
def test_malformed_payload_is_a_data_error(parser) -> None:
    with pytest.raises(DataCollectorError):
        parser.parse_and_upsert(None, b"not-json", _Record())

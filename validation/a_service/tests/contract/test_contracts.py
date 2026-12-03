"""Contract-layer tests: the shapes shared across modules must stay self-consistent.

A is data infrastructure, so the contracts between collectors, parsers, the runner and
the outbox matter more than average. These tests pin:

* validation rules on the neutral contract (``RawIntelItem`` / ``ParsedIntelItem``),
* the frozen version tag every contract carries,
* that the outbox event names actually emitted by the ingestion layer are all declared
  by the ``EventType`` contract consumed downstream (B/C).
"""

from __future__ import annotations

import pathlib
import re
from datetime import UTC, datetime
from typing import get_args
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.contracts.events import EventType, OutboxEventPayload
from app.contracts.intel import (
    CONTRACT_VERSION,
    AffectedProduct,
    IdentifierInput,
    ParsedIntelItem,
    RawIntelItem,
    Reference,
)
from validation_paths import pipeline_root

SOURCE_ROOTS = [pathlib.Path(__file__).resolve().parents[2] / "app", pipeline_root()]
_EVENT_NAME = re.compile(r'"([a-z]+\.[a-z]+)"')


def _emitted_event_types() -> set[str]:
    """Every ``event_type = "x.y"`` string literal in the ingestion layer.

    This scans the source rather than importing emitters, so a new event emitted from a
    branch that no test happens to execute is still caught.
    """
    found: set[str] = set()
    for path in (path for root in SOURCE_ROOTS for path in root.rglob("*.py")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "event_type" not in line:
                continue
            for name in _EVENT_NAME.findall(line):
                found.add(name)
    return found


# -- neutral contract --------------------------------------------------------


def test_contract_version_is_pinned_on_both_contracts() -> None:
    assert CONTRACT_VERSION == "1.0"
    raw = RawIntelItem(
        source="nvd",
        native_id="CVE-2026-0001",
        fetched_at=datetime.now(UTC),
        content_type="application/json",
        payload=b"{}",
    )
    parsed = ParsedIntelItem(
        identifiers=(IdentifierInput(identifier_type="CVE", identifier_value="CVE-2026-0001"),),
        source_record_id=uuid4(),
    )
    assert raw.contract_version == "1.0"
    assert parsed.contract_version == "1.0"


def test_raw_intel_item_requires_nonempty_payload() -> None:
    with pytest.raises(ValidationError):
        RawIntelItem(
            source="nvd",
            native_id="CVE-2026-0001",
            fetched_at=datetime.now(UTC),
            content_type="application/json",
            payload=b"",
        )


def test_parsed_item_requires_at_least_one_identifier() -> None:
    with pytest.raises(ValidationError):
        ParsedIntelItem(identifiers=(), source_record_id=uuid4())


def test_parsed_item_rejects_unknown_operation_type() -> None:
    with pytest.raises(ValidationError):
        IdentifierInput(identifier_type="NOT_A_TYPE", identifier_value="x")


def test_affected_product_rejects_non_purl_package_identifier() -> None:
    with pytest.raises(ValidationError, match="purl must start"):
        AffectedProduct(purl="pypi/vllm")


def test_reference_rejects_non_http_scheme() -> None:
    with pytest.raises(ValidationError):
        Reference(url="ftp://example.com/x")


@pytest.mark.parametrize("url", ["https://example.com/a", "http://example.com/a"])
def test_reference_accepts_http_and_https(url: str) -> None:
    assert str(Reference(url=url).url).startswith("http")


# -- outbox contract ---------------------------------------------------------


def test_outbox_event_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        OutboxEventPayload(
            event_id=uuid4(),
            event_type="vulnerability.created",
            entity_type="vulnerability",
            entity_id=uuid4(),
            entity_version=1,
            created_at=datetime.now(UTC),
            untrusted_field=True,
        )


def test_outbox_event_rejects_undeclared_event_type() -> None:
    with pytest.raises(ValidationError):
        OutboxEventPayload(
            event_id=uuid4(),
            event_type="vulnerability.exploded",
            entity_type="vulnerability",
            entity_id=uuid4(),
            entity_version=1,
            created_at=datetime.now(UTC),
        )


def test_every_emitted_event_type_is_declared_by_the_contract() -> None:
    emitted = _emitted_event_types()
    # Guard against the scan silently finding nothing (e.g. after a rename).
    assert {"vulnerability.created", "kev.added", "nvd.added"} <= emitted

    declared = set(get_args(EventType))
    undeclared = emitted - declared
    assert not undeclared, (
        f"ingestion emits event types absent from EventType: {sorted(undeclared)}"
    )


@pytest.mark.parametrize("event_type", sorted(get_args(EventType)))
def test_declared_event_types_are_constructible(event_type: str) -> None:
    payload = OutboxEventPayload(
        event_id=uuid4(),
        event_type=event_type,
        entity_type="vulnerability",
        entity_id=uuid4(),
        entity_version=1,
        created_at=datetime.now(UTC),
    )
    assert payload.event_type == event_type

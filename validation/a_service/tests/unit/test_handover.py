"""Pure online-state handover constraints, never fake offline history."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from pipeline.contracts import Evidence
from pipeline.enrich.cve import CveFact
from pipeline.enrich.increment import advance_cve
from pipeline.enrich.resolver import FactAssertion, resolve_cve
from pipeline.handover import HandoverPlan, _verify, apply_handover, fingerprint, prepare_handover


def plan(**updates):
    values = {
        "handover_id": uuid4(),
        "prepared_at": datetime.now(UTC),
        "database_fingerprint": "a" * 64,
        "previous_source": "old",
        "destination_source": "new",
        "identities": ("CVE-2026-12345",),
        "snapshot_sha256": "b" * 64,
    }
    return HandoverPlan(**(values | updates))


@pytest.mark.parametrize(
    "update",
    [
        {"destination_source": "old"},
        {"identities": ()},
        {"identities": ("CVE-2026-12345", "CVE-2026-12345")},
        {"identities": ("bad",)},
        {"previous_source": "old';DROP"},
    ],
)
def test_plan_scope_refuses_invalid(update):
    with pytest.raises(ValueError):
        plan(**update)


@pytest.mark.asyncio
async def test_preparation_requires_read_only_repeatable_read():
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(one=lambda: ("off", "read committed")))
    )
    with pytest.raises(PermissionError):
        await prepare_handover(
            session,
            database_fingerprint="a" * 64,
            previous_source="old",
            destination_source="new",
            identities=("CVE-2026-12345",),
        )
    assert session.execute.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["expired", "future", "scope", "database", "digest"])
async def test_bad_permit_refused_before_queries(change):
    p = plan()
    if change in {"expired", "future"}:
        p = p.model_copy(
            update={
                "prepared_at": datetime.now(UTC)
                + timedelta(seconds=1 if change == "future" else -301)
            }
        )
    session = SimpleNamespace(execute=AsyncMock())
    with pytest.raises(PermissionError):
        await apply_handover(
            session,
            plan=p,
            expected_sha256="0" * 64
            if change == "digest"
            else fingerprint(p.model_dump(mode="json")),
            target_fingerprint="0" * 64 if change == "database" else "a" * 64,
            destination_source="new",
            identities=() if change == "scope" else p.identities,
        )
    session.execute.assert_not_awaited()


def snapshot():
    evidence = Evidence(
        source_id="upstream",
        raw_sha256="c" * 64,
        captured_at=datetime(2026, 1, 1, tzinfo=UTC),
        parser_version="fixture",
        locator="https://fixture.invalid/cna",
    )
    record = resolve_cve(
        (
            FactAssertion(
                fact=CveFact(
                    cve_id="CVE-2026-12345",
                    authority="CNA",
                    title="Title",
                    description="Description",
                    modified_at=evidence.captured_at,
                ),
                evidence=evidence,
            ),
        )
    )
    state = advance_cve(None, record)
    return {
        "sources": [
            {
                "id": "old",
                "cursor": {
                    "a_cve_delivery_versions": {state.cve_id: state.model_dump(mode="json")}
                },
            },
            {"id": "new", "cursor": {}},
        ],
        "cves": [record.c_projection | {"kev_checked_at": None}],
    }


@pytest.mark.parametrize(
    "change", ["none", "offline", "projection", "destination", "check", "missing"]
)
def test_verification_preserves_actual_projection_and_refuses_unknown_history(change):
    data = snapshot()
    if change == "offline":
        data["sources"][0]["cursor"] = {"offline_dataset": {}}
    elif change == "projection":
        data["cves"][0]["title"] = "different"
    elif change == "destination":
        data["sources"][1]["cursor"] = {"a_cve_retired": {"CVE-2026-12345": {}}}
    elif change == "check":
        data["cves"][0]["kev_checked_at"] = "2026-01-01T00:00:00Z"
    elif change == "missing":
        data["cves"] = []
    if change == "none":
        _verify(data, old="old", new="new", ids=("CVE-2026-12345",))
    else:
        with pytest.raises(ValueError):
            _verify(data, old="old", new="new", ids=("CVE-2026-12345",))

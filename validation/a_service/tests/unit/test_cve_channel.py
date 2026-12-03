"""Bounded channel guard queries; database behavior is verified on real PG."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from pipeline.ingest import _check_cve_channel


@pytest.mark.asyncio
async def test_document_only_delivery_never_queries_cve_claims():
    session = SimpleNamespace(execute=AsyncMock())
    await _check_cve_channel(session, source_id="channel", identities=())
    session.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_row_security_cannot_hide_foreign_source_claims():
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: True))
    )
    with pytest.raises(PermissionError, match="sources without row security"):
        await _check_cve_channel(session, source_id="channel", identities=("CVE-2026-12345",))
    assert session.execute.await_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("owner", [None, "foreign", "channel_with_broken_state"])
async def test_channel_guard_binds_scope_and_refuses_any_foreign_claim(owner):
    session = SimpleNamespace(
        execute=AsyncMock(
            side_effect=[
                SimpleNamespace(scalar_one=lambda: False),
                SimpleNamespace(scalar_one_or_none=lambda: owner),
                SimpleNamespace(scalar_one=lambda: False),
            ]
        )
    )
    identities = ("CVE-2026-12345", "CVE-2026-54321")
    if owner is None:
        await _check_cve_channel(session, source_id="channel", identities=identities)
    else:
        with pytest.raises(ValueError, match="another delivery channel claim"):
            await _check_cve_channel(session, source_id="channel", identities=identities)
    assert session.execute.await_count == (3 if owner is None else 2)
    statement, parameters = session.execute.await_args_list[1].args
    assert parameters == {"source_id": "channel", "cve_ids": list(identities)}
    sql = str(statement)
    assert "id <> :source_id" in sql and "LIMIT 1" in sql
    assert "CAST(:cve_ids AS text[])" in sql and "cursor -> 'a_cve_delivery_versions'" in sql
    assert all(identity not in sql for identity in identities)


@pytest.mark.asyncio
async def test_retired_identity_cannot_restart_even_if_foreign_claim_disappears():
    session = SimpleNamespace(
        execute=AsyncMock(
            side_effect=[
                SimpleNamespace(scalar_one=lambda: False),
                SimpleNamespace(scalar_one_or_none=lambda: None),
                SimpleNamespace(scalar_one=lambda: True),
            ]
        )
    )
    with pytest.raises(ValueError, match="retired"):
        await _check_cve_channel(session, source_id="old", identities=("CVE-2026-12345",))
    assert "a_cve_retired" in str(session.execute.await_args.args[0])

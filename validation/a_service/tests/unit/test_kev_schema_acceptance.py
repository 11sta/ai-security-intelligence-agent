"""Keep schema fault injection isolated and the production column gate strict."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy.engine import make_url

from pipeline.kev_check_delivery import require_kev_check_column
from scripts.check_kev_check_pg import require_isolated_schema_fixture

DATABASE = "intel_cdelivery_" + "a" * 32
TARGET = f"postgresql+asyncpg://a_delivery_{'b' * 32}:synthetic@postgres/{DATABASE}"


def test_schema_fixture_accepts_only_matching_isolated_admin(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    owner = make_url(f"postgresql+psycopg://e2e:synthetic@postgres/{DATABASE}")
    require_isolated_schema_fixture(SimpleNamespace(url=owner), TARGET)


@pytest.mark.parametrize(
    ("environment", "owner", "target"),
    [
        ("production", f"postgresql://e2e@postgres/{DATABASE}", TARGET),
        ("test", f"postgresql://e2e@postgres/{DATABASE}", TARGET.replace(DATABASE, "business")),
        (
            "test",
            f"postgresql://e2e@postgres/{DATABASE}",
            TARGET.replace("@postgres", "@localhost"),
        ),
        ("test", f"postgresql://root@postgres/{DATABASE}", TARGET),
        ("test", "postgresql://e2e@postgres/intel_cdelivery_" + "c" * 32, TARGET),
        (
            "test",
            f"postgresql://e2e@postgres/{DATABASE}",
            TARGET.replace("a_delivery_", "business_"),
        ),
    ],
)
def test_schema_fixture_refuses_wrong_context_before_sql(monkeypatch, environment, owner, target):
    monkeypatch.setenv("ENVIRONMENT", environment)
    # No connection/begin methods: any SQL attempt would fail this regression.
    admin = SimpleNamespace(url=make_url(owner))
    with pytest.raises(PermissionError, match="isolated acceptance database"):
        require_isolated_schema_fixture(admin, target)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "column",
    [
        None,
        ("text", "YES", None),
        ("timestamp with time zone", "NO", None),
        ("timestamp with time zone", "YES", "now()"),
    ],
)
async def test_missing_or_unapproved_kev_column_is_rejected(column):
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(one_or_none=lambda: column))
    )
    with pytest.raises(ValueError, match="kev_checked_at column"):
        await require_kev_check_column(session)


@pytest.mark.asyncio
async def test_nullable_kev_column_without_default_is_accepted():
    row = ("timestamp with time zone", "YES", None)
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(one_or_none=lambda: row))
    )
    await require_kev_check_column(session)

"""Shared pytest fixtures and the test-layer contract.

Tests are organised into five layers, each in its own directory:

    tests/unit/         pure logic — no database, no network
    tests/contract/     cross-module contract shapes and validation rules
    tests/integration/  database + ingestion runner + collectors driven by fakes
    tests/regression/   state-machine invariants that must never regress
    tests/e2e/          container-level end-to-end (opt-in, see below)

The layer marker is applied automatically from the test's directory (see
:func:`pytest_collection_modifyitems`), so a test can be selected with
``pytest -m regression`` without per-test boilerplate.

``tests/e2e`` is skipped unless ``RUN_CONTAINER_E2E=1`` is set, because it needs a
running ``docker compose`` stack; keeping it in the tree documents the layer while
leaving the default suite hermetic.
"""

from __future__ import annotations

import pathlib
import sys

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

SERVICE_ROOT = pathlib.Path(__file__).resolve().parents[1]
PROJECT_ROOT = SERVICE_ROOT.parents[1]
sys.path.insert(0, str(SERVICE_ROOT))
sys.path.insert(1, str(PROJECT_ROOT))

from app.db import Base

LAYER_DIRECTORIES = ("unit", "contract", "integration", "e2e", "regression")


@pytest.fixture()
def session() -> Session:
    """An isolated in-memory SQLite session with the full schema created."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    with factory() as session:
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()


def _layer_of(item: pytest.Item) -> str | None:
    parts = pathlib.PurePath(str(item.fspath)).parts
    if "tests" not in parts:
        return None
    index = parts.index("tests")
    if index + 1 < len(parts) and parts[index + 1] in LAYER_DIRECTORIES:
        return parts[index + 1]
    return None


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Stamp each collected test with the marker of its layer directory."""
    for item in items:
        layer = _layer_of(item)
        if layer is not None:
            item.add_marker(getattr(pytest.mark, layer))

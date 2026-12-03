"""Acceptance guard tests without importing or copying C runtime models."""

from pathlib import Path

import pytest

from scripts.check_c_delivery_pg import failure_locations, failure_validation_codes, main
from tests.fixtures.c_contract import C_SHARED_HASHES, verify_shared


def test_failure_locations_exclude_payloads_and_external_frames():
    secret = "synthetic-secret-that-must-not-be-logged"
    try:
        raise AssertionError(secret)
    except AssertionError as exc:
        assert failure_locations(exc) == []
    assert failure_locations(ValueError(secret)) == []


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("future check completion is not evidence", "KEV_FUTURE_COMPLETION"),
        ("check completion precedes start or catalog release", "KEV_INVERTED_INTERVAL"),
        ("synthetic-secret-that-must-not-be-logged", "OTHER_VALIDATION_ERROR"),
    ],
)
def test_validation_diagnostics_use_only_allowlisted_codes(message, expected):
    import json

    from pydantic import ValidationError

    exc = ValidationError.from_exception_data(
        "synthetic-secret-title",
        [
            {
                "type": "value_error",
                "loc": ("synthetic-secret-field",),
                "input": "synthetic-secret-value",
                "ctx": {"error": ValueError(message)},
            }
        ],
    )
    codes = failure_validation_codes(exc)
    assert codes == [expected]
    assert "synthetic-secret" not in json.dumps(codes)
    assert failure_validation_codes(ValueError(message)) == []


def test_failure_locations_include_only_local_script_file_and_line(monkeypatch):
    import json
    from types import SimpleNamespace

    import scripts.check_c_delivery_pg as checker

    secret = "synthetic-secret-that-must-not-be-logged"
    frame = SimpleNamespace(f_code=checker.failure_locations.__code__)
    monkeypatch.setattr(checker.traceback, "walk_tb", lambda tb: iter([(frame, 1)]))
    locations = failure_locations(AssertionError(secret))
    assert locations == [{"file": "scripts/check_c_delivery_pg.py", "line": 1}]
    assert secret not in json.dumps(locations)


def test_failure_locations_include_pipeline_but_not_dependency_frames(monkeypatch):
    from types import SimpleNamespace

    import pipeline.index_recovery as recovery
    import scripts.check_c_delivery_pg as checker

    frames = [
        (SimpleNamespace(f_code=recovery.apply_index_recovery.__code__), 173),
        (SimpleNamespace(f_code=pytest.raises.__code__), 1),
    ]
    monkeypatch.setattr(checker.traceback, "walk_tb", lambda tb: iter(frames))
    assert failure_locations(ValueError("never expose this")) == [
        {"file": "pipeline/index_recovery.py", "line": 173}
    ]


def test_pg_acceptance_refuses_business_or_default_configuration(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:placeholder@postgres/business")
    with pytest.raises(PermissionError, match="isolated E2E worker"):
        main()


def test_changed_contract_fails_before_any_shared_import(tmp_path):
    for filename in C_SHARED_HASHES:
        (tmp_path / filename).write_bytes(b"synthetic wrong contract, never executed")
    with pytest.raises(ValueError, match="reviewed commit"):
        verify_shared(tmp_path)


def test_e2e_stack_subnet_is_pinned_instead_of_host_pool_allocated():
    import ipaddress

    from tests.e2e.test_container_e2e import stack_subnet

    subnet = stack_subnet("a-e2e-" + "0102" + "0" * 28)
    assert subnet == "10.213.1.0/24"
    network = ipaddress.ip_network(subnet, strict=True)
    assert network.prefixlen == 24 and network.num_addresses == 256
    with pytest.raises(AssertionError):
        stack_subnet("a-e2e-short")


def test_e2e_c_snapshot_mount_is_readonly_and_required():
    compose = Path("docker-compose.e2e.yml").read_text(encoding="utf-8")
    assert (
        "${A_E2E_C_SHARED:?verified C shared directory required}:/opt/c-contract/shared:ro"
        in compose
    )
    assert "/opt/c-contract/app" not in compose

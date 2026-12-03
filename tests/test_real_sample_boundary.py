"""The real-sample acceptance can never provision an existing business target."""

import json

import pytest

from validation.check_real_sample import main, validate_target

URL = "postgresql+psycopg://ac_admin:" + "a" * 48 + "@postgres:5432/ac_real_" + "b" * 12


@pytest.mark.parametrize("arguments", [[], ["--check"]])
def test_default_real_acceptance_opens_no_files_or_database(capsys, monkeypatch, arguments):
    monkeypatch.setenv("REAL_SAMPLE_BOOTSTRAP_URL", "do-not-connect")
    assert main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["database_written"] is False


@pytest.mark.parametrize(
    "value,consent",
    [
        (URL, False),
        (URL.replace("ac_real_", "aisi_"), True),
        (URL.replace("@postgres:", "@remote.example:"), True),
        (URL.replace("ac_admin:", "aisi:"), True),
        (URL + "?options=unsafe", True),
        (URL.replace("5432", "5433"), True),
    ],
)
def test_unknown_targets_refuse_before_sql(value, consent):
    with pytest.raises(PermissionError):
        validate_target(value, isolated=consent)


def test_exact_new_target_can_be_selected_without_connecting():
    assert validate_target(URL, isolated=True).database == "ac_real_" + "b" * 12

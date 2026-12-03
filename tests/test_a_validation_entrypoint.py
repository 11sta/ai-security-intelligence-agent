"""The receiver's default suite must retain the complete original A regression."""

from scripts.check_a_validation import run_validation


def test_complete_original_a_suite_in_an_isolated_process():
    report = run_validation()
    assert report["exit_code"] == 0

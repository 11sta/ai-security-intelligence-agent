"""Explicit current-C-image maintenance lifecycle, never default network work."""

import os

import pytest

from scripts.check_index_window import run_acceptance

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_CONTAINER_E2E") != "1",
    reason="set RUN_CONTAINER_E2E=1 and C_MAINT_IMAGE/C_MAINT_EXPECTED_IMAGE_ID for isolated C window",
)


def test_current_c_indexer_update_failure_recovery_and_query_resume():
    report = run_acceptance(
        image=os.environ.get("C_MAINT_IMAGE", ""),
        expected_image_id=os.environ.get("C_MAINT_EXPECTED_IMAGE_ID", ""),
    )
    assert report["state"] == "PASSED_VOLUMES_RETAINED"
    assert all(value["exit"] == 0 for value in report["commands"])

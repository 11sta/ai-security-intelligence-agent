"""Noneditable installation is exercised by the default full suite."""

from pathlib import Path
from uuid import uuid4

import pytest

from scripts.build_pipeline_release import ROOT, build_release
from scripts.check_pipeline_release import check_release
from validation_paths import PROJECT_ROOT


def test_installed_release_is_isolated_and_preserves_fixed_c_files():
    report = check_release(PROJECT_ROOT / "data/test-tmp" / f"mi-{uuid4().hex[:12]}")
    assert report["passed"]
    assert len(report["probes"]) == 5
    assert all(command["exit_code"] == 0 for command in report["commands"])


@pytest.mark.parametrize("kind", ["unknown", "pipeline"])
def test_release_rejects_unknown_kind_or_outside_workspace(kind):
    with pytest.raises(ValueError):
        build_release(Path(ROOT.parent) / "not-an-authorized-release", kind=kind)

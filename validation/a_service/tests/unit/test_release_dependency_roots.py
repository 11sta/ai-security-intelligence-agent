"""Isolated probes receive installed dependencies, never editable source roots."""

import pytest

from scripts import check_pipeline_release as release


def test_dependency_roots_preserve_order_and_reject_source_paths(tmp_path, monkeypatch):
    own = tmp_path / "own/site-packages"
    borrowed = tmp_path / "borrowed/site-packages"
    source = tmp_path / "source"
    for path in (own, borrowed, source):
        path.mkdir(parents=True)
    monkeypatch.setattr(release.sysconfig, "get_path", lambda name: str(own))
    monkeypatch.setattr(release.sys, "path", [str(source), str(borrowed), str(own), ""])
    assert release.dependency_roots() == [str(own.resolve()), str(borrowed.resolve())]


def test_dependency_roots_fail_closed_without_installed_locations(tmp_path, monkeypatch):
    monkeypatch.setattr(release.sysconfig, "get_path", lambda name: str(tmp_path))
    monkeypatch.setattr(release.sys, "path", [str(tmp_path)])
    with pytest.raises(RuntimeError, match="dependency directory"):
        release.dependency_roots()


def test_dependency_roots_exclude_installed_project_code(tmp_path, monkeypatch):
    mixed = tmp_path / "mixed/site-packages"
    clean = tmp_path / "clean/site-packages"
    (mixed / "pipeline").mkdir(parents=True)
    clean.mkdir(parents=True)
    monkeypatch.setattr(release.sysconfig, "get_path", lambda name: str(mixed))
    monkeypatch.setattr(release.sys, "path", [str(mixed), str(clean)])
    assert release.dependency_roots() == [str(clean.resolve())]

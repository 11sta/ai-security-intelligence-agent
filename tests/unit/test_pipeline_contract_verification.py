"""Receiver verifier packaging must not weaken the fixed-contract gate."""

import sys
from pathlib import Path

import pytest

from pipeline.c_delivery_cli import _pinned_shared_parent
from pipeline.contract_verification import (
    C_COMMIT,
    C_SHARED_HASHES,
    CURRENT_C_COMMIT,
    CURRENT_C_SHARED_HASHES,
    EPSS_C_SHARED_HASHES,
    EPSS_DOC_C_COMMIT,
    EPSS_DOC_C_SHARED_HASHES,
    verify_shared,
)


def test_verifier_preserves_original_reviewed_commit():
    assert C_COMMIT == "d4a6d1313534b1ac32e1a6e5340d5e9c0a0b0ed1"
    assert len(C_SHARED_HASHES) == 4
    assert C_SHARED_HASHES["models.py"] == (
        "48a8799a49075bf4f553d71f70b78b1303974b305bc208df29b4bdf2723719c1"
    )


def test_changed_contract_is_rejected(tmp_path):
    for filename in C_SHARED_HASHES:
        (tmp_path / filename).write_bytes(b"synthetic wrong contract, never executed")
    with pytest.raises(ValueError, match="reviewed commit"):
        verify_shared(tmp_path)


def test_cli_verifier_does_not_require_old_test_package(monkeypatch, tmp_path):
    for filename in C_SHARED_HASHES:
        (tmp_path / filename).write_bytes(b"synthetic wrong contract, never executed")
    monkeypatch.setenv("A_C_DELIVERY_C_SHARED", str(tmp_path))
    monkeypatch.setitem(sys.modules, "tests.fixtures.c_contract", None)
    with pytest.raises(ValueError, match="reviewed commit"):
        _pinned_shared_parent()


def _copy_current_contract(target):
    source = Path(__file__).resolve().parents[2] / "shared"
    for filename in C_SHARED_HASHES:
        (target / filename).write_bytes((source / filename).read_bytes())


def test_current_reviewed_receiver_is_accepted(tmp_path):
    assert CURRENT_C_COMMIT == "d09f9cb4dbe1bc7840a5934c49a43ed1912f8a82"
    assert CURRENT_C_SHARED_HASHES["models.py"] == (
        "42f9c018f378ca7b3b3b660e805b5dc7b13169388882124e465c76c3575e7440"
    )
    _copy_current_contract(tmp_path)
    _restore_old_docstring(tmp_path / "models.py")
    # The current working tree already carries EPSS columns; reconstruct the
    # kev_checked_at-only delta by stripping the EPSS block for this test.
    _strip_epss_block(tmp_path / "models.py")
    verify_shared(tmp_path)


def test_epss_receiver_is_accepted(tmp_path):
    assert EPSS_C_SHARED_HASHES["models.py"] == (
        "d14018b71a0bf96e0b7ea78361aeb55feb35245742ced7fbfdef587f9fbffa57"
    )
    _copy_current_contract(tmp_path)
    verify_shared(tmp_path)


def test_historical_receiver_remains_accepted(tmp_path):
    _copy_current_contract(tmp_path)
    models = tmp_path / "models.py"
    _restore_old_docstring(models)
    # Reconstruct the historical bytes by reversing the reviewed deltas.
    # The original hard-coded hash still decides whether this is the old source.
    content = models.read_bytes().splitlines(keepends=True)
    epss_comment = "# EPSS 利用概率富化".encode()
    kept: list[bytes] = []
    skip_blank = False
    for line in content:
        if b"epss_score" in line or b"epss_percentile" in line or b"epss_model_version" in line:
            skip_blank = True  # drop the blank line that followed the EPSS field block
            continue
        if skip_blank and line.strip() == b"":
            skip_blank = False
            continue
        if (
            b"kev_checked_at:" in line
            or "# 三态语义：".encode() in line
            or b"epss_checked_at" in line
            or epss_comment in line
            or b"    Date,\n" in line
        ):
            continue
        kept.append(line)
    models.write_bytes(b"".join(kept))
    verify_shared(tmp_path)


def _restore_old_docstring(models: Path) -> None:
    content = models.read_bytes()
    models.write_bytes(content.replace("14 张表".encode(), "13 张表".encode(), 1))


def test_reviewed_doc_only_snapshot_preserves_original_contract_bytes(tmp_path):
    import hashlib

    assert EPSS_DOC_C_COMMIT == "4329aa2843198d74a2ba4c234799d446a13b0dc1"
    _copy_current_contract(tmp_path)
    content = (tmp_path / "models.py").read_bytes()
    assert hashlib.sha256(content).hexdigest() == EPSS_DOC_C_SHARED_HASHES["models.py"]
    verify_shared(tmp_path)
    _restore_old_docstring(tmp_path / "models.py")
    assert (
        hashlib.sha256((tmp_path / "models.py").read_bytes()).hexdigest() == EPSS_C_SHARED_HASHES["models.py"]
    )
    verify_shared(tmp_path)


def _strip_epss_block(models: Path) -> None:
    content = models.read_bytes().splitlines(keepends=True)
    epss_comment = "# EPSS 利用概率富化".encode()
    kept: list[bytes] = []
    skip_blank = False
    for line in content:
        if b"epss_score" in line or b"epss_percentile" in line or b"epss_model_version" in line:
            skip_blank = True
            continue
        if skip_blank and line.strip() == b"":
            skip_blank = False
            continue
        if b"epss_checked_at" in line or epss_comment in line or b"    Date,\n" in line:
            continue
        kept.append(line)
    models.write_bytes(b"".join(kept))


@pytest.mark.parametrize("filename", tuple(C_SHARED_HASHES))
def test_any_unreviewed_file_change_is_rejected(tmp_path, filename):
    _copy_current_contract(tmp_path)
    file = tmp_path / filename
    file.write_bytes(file.read_bytes() + b"\n# unreviewed change\n")
    with pytest.raises(ValueError, match="reviewed commit"):
        verify_shared(tmp_path)


def test_oversized_contract_is_rejected(tmp_path):
    _copy_current_contract(tmp_path)
    (tmp_path / "models.py").write_bytes(b"x" * 65537)
    with pytest.raises(ValueError, match="reviewed commit"):
        verify_shared(tmp_path)


def test_symlink_is_rejected_without_opening_source(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "is_symlink", lambda self: True)
    with pytest.raises(ValueError, match="symlink"):
        verify_shared(tmp_path)


def test_cli_accepts_reviewed_current_source_without_tests_runtime(monkeypatch, tmp_path):
    _copy_current_contract(tmp_path)
    monkeypatch.setenv("A_C_DELIVERY_C_SHARED", str(tmp_path))
    monkeypatch.setitem(sys.modules, "tests.fixtures.c_contract", None)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    assert _pinned_shared_parent() == tmp_path

"""The annotation draft is a candidate dataset, never AI-generated ground truth."""

import csv
import os
from pathlib import Path

import pytest


def _assert_annotation_schema(path: Path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        assert "human_label" in reader.fieldnames
        assert "ai_suggested_label" in reader.fieldnames
        assert "human_lable" not in reader.fieldnames
        assert "human_label（AI）" not in reader.fieldnames
        rows = list(reader)
    assert rows and all(row["cve_id"].startswith("CVE-") for row in rows)
    assert len({row["cve_id"] for row in rows}) == len(rows)

    return rows


def test_annotation_columns_and_samples_are_unambiguous():
    fixture = Path(__file__).resolve().parents[1] / "fixtures/annotation_schema.csv"
    rows = _assert_annotation_schema(fixture)
    assert all(row["human_label"] == row["ai_suggested_label"] == "" for row in rows)
    assert all(row["note"] == "SYNTHETIC_SCHEMA_ONLY" for row in rows)


def test_real_annotation_schema_requires_explicit_local_input():
    path = os.environ.get("A_ANNOTATION_DRAFT_PATH")
    if path is None:
        pytest.skip("explicit local annotation schema check; not human accuracy acceptance")
    _assert_annotation_schema(Path(path))


@pytest.mark.parametrize("invalid", ["missing_human", "legacy_typo", "invalid_id", "duplicate_id"])
def test_annotation_schema_rejects_invalid_columns_or_sample_ids(tmp_path, invalid):
    header = ["cve_id", "human_label", "ai_suggested_label"]
    rows = [["CVE-2099-00001", "", ""], ["CVE-2099-00002", "", ""]]
    if invalid == "missing_human":
        header[1] = "other"
    elif invalid == "legacy_typo":
        header[1] = "human_lable"
    elif invalid == "invalid_id":
        rows[0][0] = "NOT_A_CVE"
    else:
        rows[1][0] = rows[0][0]
    path = tmp_path / "invalid.csv"
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)
    with pytest.raises(AssertionError):
        _assert_annotation_schema(path)

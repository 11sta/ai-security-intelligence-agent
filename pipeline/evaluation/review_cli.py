"""Import returned JSONL reviews into a new, manifest-bound diagnostic run.

Usage: python -m pipeline.evaluation.review_cli --help
No database, workbook formulas, network or scoring is invoked.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any, Literal, cast

from pipeline.evaluation.reviews import import_review_rows
from pipeline.evaluation.schema import FreezeManifest, ReviewerKind


def _rows(content: bytes) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for line in content.decode("utf-8-sig").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("JSONL rows must be objects")
        result.append(row)
    return result


def import_file(
    *,
    freeze: Path,
    returned: Path,
    output: Path,
    kind: Literal["truth", "support"],
    reviewer_kind: ReviewerKind,
    reviewer: str,
    allow_partial: bool = False,
    legacy_excel_lists: bool = False,
) -> dict[str, Any]:
    """Bind exact input bytes and preserve previous runs (including partials)."""
    manifest_bytes = (freeze / "manifest.json").read_bytes()
    manifest = FreezeManifest.model_validate_json(manifest_bytes)
    expected_names = {"predictions.jsonl", "truth_template.jsonl", "support_review_template.jsonl"}
    if set(manifest.artifact_digests) != expected_names:
        raise ValueError("freeze must bind exactly the three evaluation artifacts")
    artifacts: dict[str, bytes] = {}
    for name in sorted(expected_names):
        artifacts[name] = (freeze / name).read_bytes()
        if hashlib.sha256(artifacts[name]).hexdigest() != manifest.artifact_digests[name]:
            raise ValueError("frozen artifact digest mismatch")
    template_name = "truth_template.jsonl" if kind == "truth" else "support_review_template.jsonl"
    returned_bytes = returned.read_bytes()
    result = import_review_rows(
        _rows(artifacts[template_name]),
        _rows(returned_bytes),
        kind=kind,
        reviewer_kind=reviewer_kind,
        reviewer=reviewer,
        allow_partial=allow_partial,
        legacy_excel_lists=legacy_excel_lists,
    )
    serialized = "".join(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n" for row in result.rows)
    rows_bytes = serialized.encode("utf-8")
    receipt = {
        "state": "IMPORTED_NOT_ADJUDICATED",
        "kind": kind,
        "manifest_file_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "manifest_sha256": manifest.manifest_sha256,
        "template_sha256": manifest.artifact_digests[template_name],
        "returned_sha256": hashlib.sha256(returned_bytes).hexdigest(),
        "rows_sha256": hashlib.sha256(rows_bytes).hexdigest(),
        "reviewer_kind": reviewer_kind,
        "reviewer": reviewer,
        "missing_ids": result.missing_ids,
        "row_count": len(result.rows),
        "business_truth_approved": False,
        "business_metrics": None,
        "legacy_excel_lists": legacy_excel_lists,
    }
    output.mkdir(parents=True, exist_ok=False)
    with (output / "rows.jsonl").open("xb") as stream:
        stream.write(rows_bytes)
    with (output / "receipt.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, ensure_ascii=False, indent=2, allow_nan=False)
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("freeze", "returned", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--kind", choices=("truth", "support"), required=True)
    parser.add_argument("--reviewer-kind", choices=("HUMAN", "AI_CANDIDATE"), required=True)
    parser.add_argument("--reviewer", required=True)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--legacy-excel-lists", action="store_true")
    args = parser.parse_args()
    receipt = import_file(
        freeze=args.freeze,
        returned=args.returned,
        output=args.output,
        kind=cast(Literal["truth", "support"], args.kind),
        reviewer_kind=cast(ReviewerKind, args.reviewer_kind),
        reviewer=args.reviewer,
        allow_partial=args.allow_partial,
        legacy_excel_lists=args.legacy_excel_lists,
    )
    print(json.dumps(receipt, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

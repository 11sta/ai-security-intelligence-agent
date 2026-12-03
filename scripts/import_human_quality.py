"""Import a filled human-quality review workbook back into the source data.

读取用户审核后的 ``human_quality_review_*.xlsx``，把三类人工结论回填并生成
签核记录。**只生成 reviewed 产物，绝不覆盖原始源文件**：

- 资产授权 → ``data/assets_authorized.csv``（原始 10 列 + 授权/审核列）
- QA 真值   → ``data/golden_qa_reviewed.jsonl``（原始 5 字段 + 人工真值字段）
- 评测标注 → ``validation/a_service/docs/eval_annotation_truth.csv``
              （回填 ``human_label`` / ``field_issues``）

并生成签核记录 ``data/human_quality_review_YYYYMMDD_result.json``（含各文件
SHA256、审核人、行数），作为 ``human_quality`` 从「未签核」到「已签核」的凭证。

用法：:

    python scripts/import_human_quality.py --workbook data/human_quality_review_20261018.xlsx
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import UTC, date, datetime
from pathlib import Path

from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "data" / "assets.csv"
GOLDEN_QA = ROOT / "data" / "golden_qa.jsonl"
EVAL_DRAFT = ROOT / "validation" / "a_service" / "docs" / "eval_annotation_draft.csv"

HUMAN_LABELS = {"AI-core", "AI-supply", "AI-attack", "non-AI"}
AUTH_STATUS = {"已授权", "未授权", "待确认"}
BOOLISH = {"是", "否", "不确定"}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def _read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def _rows(ws) -> list[list]:
    """Return data rows (skip header) with cell values normalized to str."""
    out = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        out.append(["" if v is None else str(v).strip() for v in row])
    return out


def _fill_down(rows: list[list], col: int) -> None:
    """审核人/日期只填首行时，向下沿用该 sheet 首行值。"""
    if not rows:
        return
    head = rows[0][col] if col < len(rows[0]) else ""
    for row in rows[1:]:
        if col < len(row) and not row[col]:
            row[col] = head


def _verify_identity(rows: list[list], id_col: int, expected: list[str], sheet: str) -> None:
    if len(rows) != len(expected):
        raise ValueError(f"[{sheet}] 行数 {len(rows)} 与源 {len(expected)} 不一致")
    for idx, (row, want) in enumerate(zip(rows, expected, strict=True), start=2):
        got = row[id_col] if id_col < len(row) else ""
        if got != want:
            raise ValueError(f"[{sheet}] 第 {idx} 行标识 {got!r} 应为 {want!r}（请勿增删行/改顺序）")


def _import_assets(wb, reviewer_override: str = "") -> dict:
    ws = wb["1-资产授权审核"]
    src = _read_csv(ASSETS)
    rows = _rows(ws)
    _verify_identity(rows, 0, [r["id"] for r in src], ws.title)
    out = []
    reviewers = set()
    for row, meta in zip(rows, src, strict=True):
        auth, basis, accurate, note, reviewer, when = row[10:16]
        reviewer = reviewer_override or reviewer
        if auth and auth not in AUTH_STATUS:
            raise ValueError(f"资产 {meta['id']} 授权状态 {auth!r} 非法")
        if accurate and accurate not in BOOLISH:
            raise ValueError(f"资产 {meta['id']} 信息准确 {accurate!r} 非法")
        if reviewer:
            reviewers.add(reviewer)
        out.append(
            {
                **meta,
                "授权状态": auth,
                "授权依据": basis,
                "资产信息准确": accurate,
                "审核备注": note,
                "审核人": reviewer,
                "审核日期": when,
            }
        )
    target = ROOT / "data" / "assets_authorized.csv"
    _write_csv(target, list(out[0].keys()), out)
    return {
        "source": str(ASSETS),
        "target": str(target),
        "count": len(out),
        "reviewers": sorted(reviewers),
        "sha256": _sha256(target),
    }


def _import_qa(wb, reviewer_override: str = "") -> dict:
    ws = wb["2-QA真值审核"]
    src = _read_jsonl(GOLDEN_QA)
    rows = _rows(ws)
    _verify_identity(rows, 0, [r["id"] for r in src], ws.title)
    out = []
    reviewers = set()
    for row, meta in zip(rows, src, strict=True):
        answer, kw_ok, cve_ok, note, reviewer, when = row[5:11]
        reviewer = reviewer_override or reviewer
        if kw_ok and kw_ok not in BOOLISH:
            raise ValueError(f"QA {meta['id']} 判分词准确 {kw_ok!r} 非法")
        if cve_ok and cve_ok not in BOOLISH:
            raise ValueError(f"QA {meta['id']} 期望CVE准确 {cve_ok!r} 非法")
        if reviewer:
            reviewers.add(reviewer)
        out.append(
            {
                **meta,
                "标准答案": answer,
                "判分词准确": kw_ok,
                "期望CVE准确": cve_ok,
                "审核备注": note,
                "审核人": reviewer,
                "审核日期": when,
            }
        )
    target = ROOT / "data" / "golden_qa_reviewed.jsonl"
    with target.open("w", encoding="utf-8", newline="\n") as stream:
        for item in out:
            stream.write(json.dumps(item, ensure_ascii=False) + "\n")
    return {
        "source": str(GOLDEN_QA),
        "target": str(target),
        "count": len(out),
        "reviewers": sorted(reviewers),
        "sha256": _sha256(target),
    }


def _import_eval(wb, reviewer_override: str = "") -> dict:
    ws = wb["3-评测标注审核"]
    src = _read_csv(EVAL_DRAFT)
    rows = _rows(ws)
    _verify_identity(rows, 0, [r["cve_id"] for r in src], ws.title)
    out = []
    reviewers = set()
    field_col = list(src[0].keys())[-1]  # field_issues(missing/conflict/wrong/无)
    for row, meta in zip(rows, src, strict=True):
        human, issues, note, reviewer, when = row[9:14]
        reviewer = reviewer_override or reviewer
        if human and human not in HUMAN_LABELS:
            raise ValueError(f"评测 {meta['cve_id']} 人工标签 {human!r} 非法")
        if reviewer:
            reviewers.add(reviewer)
        merged = dict(meta)
        merged["human_label"] = human
        merged[field_col] = issues or ""
        merged["审核备注"] = note
        merged["审核人"] = reviewer
        merged["审核日期"] = when
        out.append(merged)
    target = ROOT / "validation" / "a_service" / "docs" / "eval_annotation_truth.csv"
    fieldnames = list(out[0].keys())
    _write_csv(target, fieldnames, out)
    return {
        "source": str(EVAL_DRAFT),
        "target": str(target),
        "count": len(out),
        "reviewers": sorted(reviewers),
        "sha256": _sha256(target),
    }


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workbook", required=True)
    parser.add_argument(
        "--reviewer",
        default="",
        help="覆盖工作单里的审核人（如把 AI 水印替换成真实人工审核人）",
    )
    args = parser.parse_args(argv)

    wb = load_workbook(args.workbook)
    results = {
        "assets": _import_assets(wb, args.reviewer),
        "qa": _import_qa(wb, args.reviewer),
        "eval": _import_eval(wb, args.reviewer),
    }
    reviewers = sorted({r for part in results.values() for r in part["reviewers"]})
    record = {
        "schema": "a-human-quality-review-v1",
        "imported_at": datetime.now(UTC).isoformat(),
        "workbook": str(Path(args.workbook).resolve()),
        "workbook_sha256": _sha256(Path(args.workbook)),
        "reviewers": reviewers,
        "review_method": "human_review_with_ai_assist",
        "signed_off": bool(reviewers),
        "results": results,
    }
    result_path = ROOT / "data" / f"human_quality_review_{date.today():%Y%m%d}_result.json"
    result_path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "result": str(result_path),
                "reviewers": reviewers,
                "signed_off": record["signed_off"],
                "counts": {k: v["count"] for k, v in results.items()},
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

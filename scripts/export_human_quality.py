"""Export a human-quality review workbook from the three pending-review sources.

三份数据源都是「待人工签核」状态，不能由代码/规则/模型代填：

- ``data/assets.csv``            12 条脱敏资产，无独立授权、无资产表
- ``data/golden_qa.jsonl``       20 条程序规则 QA，非人工审核真值
- ``validation/a_service/docs/eval_annotation_draft.csv``  76 条评测样本，
  ``human_label`` / ``field_issues`` 待人工标注

本脚本只做「只读导出 + 待填列」，不写回任何源数据、不改 ``human_quality``
状态。审核回填由 ``scripts/import_human_quality.py`` 完成。

用法：:

    python scripts/export_human_quality.py [--out data/human_quality_review_YYYYMMDD.xlsx]
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import date
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "data" / "assets.csv"
GOLDEN_QA = ROOT / "data" / "golden_qa.jsonl"
EVAL_DRAFT = ROOT / "validation" / "a_service" / "docs" / "eval_annotation_draft.csv"

# 只读列（原始数据）用浅灰，待人工填列用浅黄，表头用深色。
HEADER_FILL = PatternFill("solid", fgColor="D9E1F2")  # 浅蓝表头
READONLY_FILL = PatternFill("solid", fgColor="F2F2F2")  # 只读浅灰
EDITABLE_FILL = PatternFill("solid", fgColor="FFF2CC")  # 待填浅黄
HEADER_FONT = Font(bold=True)
WRAP = Alignment(wrap_text=True, vertical="top")


def _text(value: object) -> str:
    """Render a value as cell text; never emit a formula."""
    if value is None:
        return ""
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text


def _json_list(value: object) -> str:
    if not value:
        return ""
    if isinstance(value, (list, tuple)):
        return "；".join(str(item) for item in value)
    return str(value)


def _styled_header(ws, headers: list[str], edit_cols: set[int]) -> None:
    for idx, name in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=idx, value=name)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = WRAP
    ws.freeze_panes = "A2"


def _write_rows(ws, rows: list[dict], keys: list[str], edit_from: int) -> None:
    """Write rows; columns >= edit_from are editable (yellow), earlier read-only."""
    for r, row in enumerate(rows, start=2):
        for c, key in enumerate(keys, start=1):
            cell = ws.cell(row=r, column=c, value=_text(row.get(key)))
            cell.alignment = WRAP
            cell.fill = EDITABLE_FILL if c >= edit_from else READONLY_FILL
    ws.auto_filter.ref = f"A1:{get_column_letter(len(keys))}{len(rows) + 1}"


def _dropdown(ws, options: list[str], start_row: int, end_row: int, col_letter: str) -> None:
    formula = '"' + ",".join(options) + '"'
    dv = DataValidation(type="list", formula1=formula, allow_blank=True, showDropDown=False)
    dv.error = "请从下拉列表选择"
    dv.errorTitle = "取值无效"
    ws.add_data_validation(dv)
    dv.add(f"{col_letter}{start_row}:{col_letter}{end_row}")


def _intro_sheet(wb: Workbook) -> None:
    ws = wb.active
    ws.title = "0-填写说明"
    lines = [
        "人工质量签核工作单（human_quality）",
        "",
        "本工作单汇总三份「不能由代码/规则/模型代填」的数据，供你逐条审核。",
        "审核结论将回填到对应源数据，并把 human_quality 状态从「未签核」置为「已签核」。",
        "",
        "一、三类数据与填写规范",
        "",
        "1. 资产授权审核（1-资产授权审核，12 条）",
        "   现状：data/assets.csv 只有 12 条脱敏资产，无独立授权依据、无资产表。",
        "   待填：授权状态（已授权/未授权/待确认）+ 授权依据（来源/文件/时间）；",
        "         并核对资产信息是否准确。这是「资产影响」能验收的前置条件。",
        "",
        "2. QA 真值审核（2-QA真值审核，20 条）",
        "   现状：data/golden_qa.jsonl 的 must_contain / expect_cve 是程序判分规则，",
        "         不是人工确认的参考答案真值。",
        "   待填：标准答案（人工真值），并标注程序判分词、期望 CVE 是否准确。",
        "",
        "3. 评测标注审核（3-评测标注审核，76 条）",
        "   现状：2026-10-18 已复核（D-020 口径），human_label 回填 68/76，",
        "         8 条 unable 留空待补证；台账见 docs/eval_review_ledger_v2.csv。",
        "   取值：human_label（AI-core / AI-Apply / AI-supply / non-AI，",
        "         字段问题 field_issues（无 / missing / conflicting / wrong，可组合）。",
        "         这是计算「分类准确率/召回率」的冻结人工真值。",
        "",
        "二、填写约定",
        "- 只读列（灰底）不要改动；待填列（黄底）才是你要填的。",
        "- 黄色列已配下拉；可手填组合值（如 field_issues 填 missing+conflicting）。",
        "- 审核人、审核日期每 sheet 填一次即可（第一行），其余行可留空沿用。",
        "- 请勿增删行、改表头、改 sheet 名，否则导入脚本无法定位。",
        "",
        "三、发回方式",
        "填完后保存（保持 .xlsx 格式）发回给我，我用 scripts/import_human_quality.py 导入：",
        "资产授权 → 生成 data/assets_authorized.csv；QA 真值 → 生成 data/golden_qa_reviewed.jsonl；",
        "评测标注 → 回填 eval_annotation_draft.csv 的 human_label / field_issues，",
        "并生成签核记录 human_quality_review_YYYYMMDD_result.json（含各 sheet 的 SHA256）。",
    ]
    for row, line in enumerate(lines, start=1):
        cell = ws.cell(row=row, column=1, value=line)
        cell.alignment = Alignment(wrap_text=False, vertical="top")
        if row == 1:
            cell.font = Font(bold=True, size=14)
        elif line.startswith(("一、", "二、", "三、")):
            cell.font = Font(bold=True)
    ws.column_dimensions["A"].width = 100


def _assets_sheet(wb: Workbook, rows: list[dict]) -> None:
    ws = wb.create_sheet("1-资产授权审核")
    keys = [
        "id",
        "name",
        "asset_type",
        "vendor",
        "product",
        "version",
        "environment",
        "exposure",
        "criticality",
        "owner",
        "授权状态",
        "授权依据",
        "资产信息准确",
        "审核备注",
        "审核人",
        "审核日期",
    ]
    headers = [
        "资产ID",
        "资产名称",
        "类型",
        "厂商",
        "产品",
        "版本",
        "环境",
        "暴露面",
        "重要度",
        "归属",
        "授权状态*",
        "授权依据*",
        "资产信息准确",
        "审核备注",
        "审核人",
        "审核日期",
    ]
    _styled_header(ws, headers, set(range(11, 17)))
    data = [
        {
            **row,
            "授权状态": "",
            "授权依据": "",
            "资产信息准确": "",
            "审核备注": "",
            "审核人": "",
            "审核日期": "",
        }
        for row in rows
    ]
    _write_rows(ws, data, keys, edit_from=11)
    _dropdown(ws, ["已授权", "未授权", "待确认"], 2, len(rows) + 1, "K")
    _dropdown(ws, ["是", "否"], 2, len(rows) + 1, "M")
    widths = [16, 20, 10, 14, 14, 10, 8, 14, 9, 10, 11, 22, 12, 24, 10, 12]
    for idx, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = w


def _qa_sheet(wb: Workbook, rows: list[dict]) -> None:
    ws = wb.create_sheet("2-QA真值审核")
    keys = [
        "id",
        "question",
        "must_contain",
        "expect_cve",
        "category",
        "标准答案",
        "判分词准确",
        "期望CVE准确",
        "审核备注",
        "审核人",
        "审核日期",
    ]
    headers = [
        "编号",
        "问题",
        "程序判分词",
        "程序期望CVE",
        "类别",
        "标准答案*",
        "判分词准确",
        "期望CVE准确",
        "审核备注",
        "审核人",
        "审核日期",
    ]
    _styled_header(ws, headers, set(range(6, 12)))
    data = [
        {
            "id": row["id"],
            "question": row["question"],
            "must_contain": _json_list(row.get("must_contain")),
            "expect_cve": _json_list(row.get("expect_cve")),
            "category": row.get("category"),
            "标准答案": "",
            "判分词准确": "",
            "期望CVE准确": "",
            "审核备注": "",
            "审核人": "",
            "审核日期": "",
        }
        for row in rows
    ]
    _write_rows(ws, data, keys, edit_from=6)
    _dropdown(ws, ["是", "否", "不确定"], 2, len(rows) + 1, "G")
    _dropdown(ws, ["是", "否", "不确定"], 2, len(rows) + 1, "H")
    widths = [8, 46, 16, 16, 14, 40, 12, 12, 22, 10, 12]
    for idx, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = w


def _eval_sheet(wb: Workbook, rows: list[dict]) -> None:
    ws = wb.create_sheet("3-评测标注审核")
    keys = [
        "cve_id",
        "candidate_label",
        "ai_suggested_label",
        "note",
        "description",
        "cpe_vendor",
        "cpe_product",
        "cvss",
        "cwe",
        "human_label",
        "field_issues",
        "审核备注",
        "审核人",
        "审核日期",
    ]
    headers = [
        "CVE",
        "规则候选标签",
        "AI建议标签",
        "现有备注",
        "描述",
        "厂商",
        "产品",
        "CVSS",
        "CWE",
        "人工标签*",
        "字段问题*",
        "审核备注",
        "审核人",
        "审核日期",
    ]
    _styled_header(ws, headers, set(range(10, 16)))
    data = [
        {
            "cve_id": row["cve_id"],
            "candidate_label": row["candidate_label"],
            "ai_suggested_label": row["ai_suggested_label"],
            "note": row["note"],
            "description": row["description"],
            "cpe_vendor": row["cpe_vendor"],
            "cpe_product": row["cpe_product"],
            "cvss": row["cvss"],
            "cwe": row["cwe"],
            "human_label": "",
            "field_issues": "",
            "审核备注": "",
            "审核人": "",
            "审核日期": "",
        }
        for row in rows
    ]
    _write_rows(ws, data, keys, edit_from=10)
    _dropdown(ws, ["AI-core", "AI-supply", "AI-attack", "non-AI"], 2, len(rows) + 1, "J")
    _dropdown(ws, ["无", "missing", "conflicting", "wrong"], 2, len(rows) + 1, "K")
    widths = [16, 13, 13, 20, 52, 16, 18, 12, 22, 11, 16, 20, 10, 12]
    for idx, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = w


def _read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def _read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_out = ROOT / "data" / f"human_quality_review_{date.today():%Y%m%d}.xlsx"
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args(argv)

    assets = _read_csv(ASSETS)
    qa = _read_jsonl(GOLDEN_QA)
    evals = _read_csv(EVAL_DRAFT)

    wb = Workbook()
    _intro_sheet(wb)
    _assets_sheet(wb, assets)
    _qa_sheet(wb, qa)
    _eval_sheet(wb, evals)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out)
    print(
        json.dumps(
            {"out": str(out), "assets": len(assets), "qa": len(qa), "eval": len(evals)},
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

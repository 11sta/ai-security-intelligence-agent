"""问答效果评估：跑黄金问答集，输出可用于技术报告的指标。

指标：
  引用可溯源率   —— [n] 是否都能在 citations 中找到（目标 100%）
  关键词命中率   —— 回答/证据是否覆盖期望关键词
  CVE 命中率     —— 期望 CVE 是否出现在回答或引用中
  平均耗时 / 降级率

用法：
    python -m scripts.eval_qa                       # 走 HTTP（需先启动 API）
    python -m scripts.eval_qa --report evals/report.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
from datetime import datetime
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402

GOLDEN = ROOT / "data" / "golden_qa.jsonl"


def load_golden() -> list[dict]:
    if not GOLDEN.exists():
        raise SystemExit(f"黄金集不存在：{GOLDEN}")
    cases = []
    for line in GOLDEN.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            cases.append(json.loads(line))
    return cases


async def run_case(client: httpx.AsyncClient, case: dict) -> dict:
    started = datetime.now()
    try:
        resp = await client.post(
            "/api/qa",
            json={"question": case["question"], "top_k": 8},
            timeout=180.0,
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        return {"id": case["id"], "ok": False, "error": str(exc), "latency_ms": 0}

    answer = (data.get("answer") or "").lower()
    citations = data.get("citations") or []
    evidence_text = " ".join((c.get("quote") or "") for c in citations).lower()
    haystack = f"{answer} {evidence_text}"

    # 引用编号与 citations 是否严格对应
    import re

    indices = [int(m) for m in re.findall(r"\[(\d+)\]", data.get("answer") or "")]
    valid = {c.get("index") for c in citations}
    traceable = all(i in valid for i in indices) if indices else False

    must = [k.lower() for k in case.get("must_contain") or []]
    hit = sum(1 for k in must if k in haystack) / len(must) if must else 1.0

    expect_cves = [c.upper() for c in case.get("expect_cve") or []]
    upper_haystack = haystack.upper()
    cve_hit = sum(1 for c in expect_cves if c in upper_haystack) / len(expect_cves) if expect_cves else None

    return {
        "id": case["id"],
        "question": case["question"],
        "ok": True,
        "status": data.get("status"),
        "has_citation": bool(indices),
        "traceable": traceable,
        "keyword_hit": round(hit, 3),
        "cve_hit": round(cve_hit, 3) if cve_hit is not None else None,
        "confidence": data.get("confidence"),
        "degraded": data.get("degraded"),
        "latency_ms": int((datetime.now() - started).total_seconds() * 1000),
        "answer_preview": (data.get("answer") or "")[:120],
    }


def build_report(results: list[dict]) -> tuple[str, dict]:
    ok = [r for r in results if r.get("ok")]
    n = len(ok) or 1

    traceable_rate = sum(1 for r in ok if r["traceable"]) / n
    cited_rate = sum(1 for r in ok if r["has_citation"]) / n
    keyword_rate = statistics.mean([r["keyword_hit"] for r in ok]) if ok else 0.0
    cve_cases = [r for r in ok if r.get("cve_hit") is not None]
    cve_rate = statistics.mean([r["cve_hit"] for r in cve_cases]) if cve_cases else 0.0
    latencies = [r["latency_ms"] for r in ok] or [0]

    metrics = {
        "总用例": len(results),
        "成功": len(ok),
        "引用可溯源率": round(traceable_rate, 4),
        "有引用率": round(cited_rate, 4),
        "关键词命中率": round(keyword_rate, 4),
        "CVE 命中率": round(cve_rate, 4),
        "平均耗时ms": int(statistics.mean(latencies)),
        "P95耗时ms": int(sorted(latencies)[int(len(latencies) * 0.95) - 1]) if latencies else 0,
        "降级率": round(sum(1 for r in ok if r.get("degraded")) / n, 4),
        "平均置信度": round(statistics.mean([float(r.get("confidence") or 0) for r in ok]) if ok else 0.0, 4),
    }

    lines = [
        "# 问答效果评估报告",
        f"\n生成时间：{datetime.now().isoformat(timespec='seconds')}",
        "",
        "## 汇总指标",
        "",
        "| 指标 | 数值 |",
        "|---|---|",
    ]
    for key, value in metrics.items():
        lines.append(f"| {key} | {value} |")

    lines += [
        "",
        "## 逐条结果",
        "",
        "| ID | 问题 | 状态 | 可溯源 | 关键词 | CVE | 置信度 | 耗时(ms) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        if not r.get("ok"):
            lines.append(
                f"| {r['id']} | {r.get('question', '')} | ❌ {r.get('error', '')[:40]} | - | - | - | - | - |"
            )
            continue
        cve_cell = "—" if r["cve_hit"] is None else f"{r['cve_hit']:.0%}"
        traceable_cell = "✅" if r["traceable"] else "❌"
        confidence = float(r.get("confidence") or 0)
        lines.append(
            f"| {r['id']} | {r['question'][:30]} | {r['status']} | "
            f"{traceable_cell} | {r['keyword_hit']:.0%} | {cve_cell} | "
            f"{confidence:.0%} | {r['latency_ms']} |"
        )
    return "\n".join(lines), metrics


async def main() -> None:
    parser = argparse.ArgumentParser(description="问答效果评估")
    parser.add_argument("--report", default="evals/report.md", help="报告输出路径")
    parser.add_argument("--limit", type=int, default=0, help="只跑前 N 条（调试用）")
    args = parser.parse_args()

    cases = load_golden()
    if args.limit:
        cases = cases[: args.limit]

    base = settings.api_base_url.rstrip("/")
    print(f"目标 API：{base}，用例数：{len(cases)}")

    results: list[dict] = []
    async with httpx.AsyncClient(base_url=base) as client:
        for i, case in enumerate(cases, 1):
            result = await run_case(client, case)
            results.append(result)
            flag = "✅" if result.get("ok") and result.get("traceable") else "⚠️"
            print(f"[{i}/{len(cases)}] {flag} {case['id']} {case['question'][:36]}")

    report, metrics = build_report(results)
    out = ROOT / args.report
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")

    print("\n===== 汇总 =====")
    for key, value in metrics.items():
        print(f"{key}: {value}")
    print(f"\n报告已写入 {out}")


if __name__ == "__main__":
    asyncio.run(main())

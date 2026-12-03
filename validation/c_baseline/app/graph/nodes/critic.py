"""CriticAgent 节点：引用真实性 + 论断支撑 + 覆盖度 + 过度断言。

混合策略：
  - 确定性检查（引用编号越界、完全没有引用）→ 拦截得住、可单测
  - LLM 检查（覆盖度、论断支撑、过度断言）→ 覆盖语义层面
两者合并出最终 verdict，避免纯 LLM 判定的不确定性。
"""

from __future__ import annotations

import re
import time

from app.config import settings
from app.graph.nodes._base import record_step, render_evidence
from app.graph.prompts import CRITIC_SYSTEM
from app.llm import LLMError, get_llm
from app.logging import logger

VALID_CODES = {
    "unsupported_citation",
    "missing_citation",
    "insufficient_coverage",
    "overclaim",
}
VALID_SEVERITIES = {"blocker", "major", "minor"}
_CITATION_RE = re.compile(r"\[(\d+)\]")


def _normalize_issues(raw: object) -> list[dict]:
    issues: list[dict] = []
    if not isinstance(raw, list):
        return issues
    for item in raw[:10]:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "").strip()
        severity = str(item.get("severity") or "minor").strip()
        if code not in VALID_CODES:
            code = "missing_citation"
        if severity not in VALID_SEVERITIES:
            severity = "minor"
        issues.append(
            {
                "code": code,
                "severity": severity,
                "message": str(item.get("message") or "")[:300],
                "citation_index": item.get("citation_index"),
            }
        )
    return issues


async def _llm_review(
    state: dict, draft: str, evidence: list[dict]
) -> tuple[list[dict], float, float, str, str | None]:
    question = state.get("question") or ""
    user = (
        f"用户问题：{question}\n\n"
        f"证据列表：\n{render_evidence(evidence, limit=10)}\n\n"
        f"待审查草稿：\n{draft}"
    )
    try:
        data, _ = await get_llm().chat_json(
            [
                {"role": "system", "content": CRITIC_SYSTEM},
                {"role": "user", "content": user},
            ],
            role="critic",
            fallback={},
        )
    except LLMError as exc:
        logger.warning(f"Critic LLM 审查失败，仅使用确定性检查: {exc}")
        return [], 0.0, 0.0, "revise", f"审查模型不可用：{exc}"

    if not data:
        return [], 0.0, 0.0, "revise", "审查输出解析失败"

    verdict = str(data.get("verdict") or "approve").strip().lower()
    if verdict not in ("approve", "revise", "reject"):
        verdict = "revise"

    def _score(value: object) -> float:
        try:
            f = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 0.0
        return max(0.0, min(1.0, f))

    return (
        _normalize_issues(data.get("issues")),
        _score(data.get("coverage_score")),
        _score(data.get("faithfulness_score")),
        verdict,
        str(data.get("rationale") or "")[:300] or None,
    )


async def critic_agent(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()
    draft = state.get("draft_answer") or ""
    evidence = list(state.get("evidence") or [])
    round_ = int(state.get("revision_round") or 0) + 1

    if not draft:
        verdict = {
            "verdict": "reject",
            "issues": [
                {
                    "code": "missing_citation",
                    "severity": "blocker",
                    "message": "没有生成任何回答内容",
                    "citation_index": None,
                }
            ],
            "coverage_score": 0.0,
            "faithfulness_score": 0.0,
            "citation_precision": 0.0,
            "round": round_,
            "rationale": "草稿为空",
        }
        return {
            "critic_verdict": verdict,
            "review_history": [verdict],
            "revision_round": round_,
            "steps": [record_step(state, "critic_agent", "草稿为空，判定 reject", started, degraded=True)],
        }

    # ── 确定性检查 ──
    indices = [int(m) for m in _CITATION_RE.findall(draft)]
    issues: list[dict] = []

    for bad in sorted({i for i in indices if i < 1 or i > len(evidence)}):
        issues.append(
            {
                "code": "unsupported_citation",
                "severity": "blocker",
                "message": f"引用 [{bad}] 在证据列表中不存在（证据共 {len(evidence)} 条）",
                "citation_index": bad,
            }
        )

    if not indices and evidence:
        issues.append(
            {
                "code": "missing_citation",
                "severity": "major",
                "message": "回答中没有任何引用标记，无法溯源",
                "citation_index": None,
            }
        )

    precision = 1.0
    if indices:
        precision = sum(1 for i in indices if 1 <= i <= len(evidence)) / len(indices)

    # ── LLM 检查 ──
    llm_issues, coverage, faithfulness, llm_verdict, rationale = await _llm_review(
        state, draft, evidence
    )
    issues.extend(llm_issues)

    has_blocker = any(i["severity"] == "blocker" for i in issues)
    has_major = any(i["severity"] == "major" for i in issues)

    if has_blocker or llm_verdict == "reject":
        final_verdict = "reject"
    elif has_major or llm_verdict == "revise":
        final_verdict = "revise"
    else:
        final_verdict = "approve"

    verdict = {
        "verdict": final_verdict,
        "issues": issues,
        "coverage_score": round(coverage, 3),
        "faithfulness_score": round(faithfulness, 3),
        "citation_precision": round(precision, 3),
        "round": round_,
        "rationale": rationale,
    }

    summary = (
        f"评审第 {round_} 轮 → {final_verdict}"
        f"（引用精度 {precision:.0%}，问题 {len(issues)} 项）"
    )
    return {
        "critic_verdict": verdict,
        "review_history": [verdict],
        "revision_round": round_,
        "steps": [record_step(state, "critic_agent", summary, started)],
    }

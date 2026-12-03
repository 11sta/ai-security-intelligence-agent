"""CriticAgent 节点：引用真实性 + 论断支撑 + 覆盖度 + 过度断言。

混合策略：
  - 确定性检查（引用编号越界、完全没有引用）→ 拦截得住、可单测
  - LLM 检查（覆盖度、论断支撑、过度断言）→ 覆盖语义层面
两者合并出最终 verdict，避免纯 LLM 判定的不确定性。
"""

from __future__ import annotations

import math
import re
import time

from app.config import settings
from app.graph.evidence_view import QA_EVIDENCE_LIMIT, evidence_indices, evidence_question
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
_MAX_ISSUES = 10
_MAX_REVIEW_TEXT = 300


def _valid_issue(item: object) -> bool:
    if not isinstance(item, dict):
        return False
    code, severity = item.get("code"), item.get("severity")
    message, index = item.get("message"), item.get("citation_index")
    return (
        isinstance(code, str)
        and code.strip() in VALID_CODES
        and isinstance(severity, str)
        and severity.strip() in VALID_SEVERITIES
        and isinstance(message, str)
        and len(message) <= _MAX_REVIEW_TEXT
        and (index is None or (isinstance(index, int) and not isinstance(index, bool)))
    )


def _review_score(value: object) -> float | None:
    # bool is an int in Python; neither it nor numeric strings are JSON scores.
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    if not 0 <= value <= 1:
        return None
    score = float(value)
    return score if math.isfinite(score) else None


def _normalize_issues(raw: object) -> list[dict]:
    issues: list[dict] = []
    if not isinstance(raw, list):
        return issues
    for item in raw[:_MAX_ISSUES]:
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
                "message": (
                    item["message"][:_MAX_REVIEW_TEXT]
                    if isinstance(item.get("message"), str)
                    else "审查问题字段无效，需重新核验"
                ),
                "citation_index": (
                    item.get("citation_index")
                    if isinstance(item.get("citation_index"), int)
                    and not isinstance(item.get("citation_index"), bool)
                    else None
                ),
            }
        )
    return issues


def _parse_review(data: object) -> tuple[list[dict], float, float, str, str | None]:
    """Validate model output separately from the backwards-compatible public DTO.

    Malformed reviews cannot approve. Preserve vetoes already recognized by the
    old bounded issue normalization, even if another field is malformed.
    """
    if not isinstance(data, dict) or not data:
        return [], 0.0, 0.0, "revise", "审查输出解析失败，无法验证"
    raw_verdict = data.get("verdict")
    verdict = raw_verdict.strip().lower() if isinstance(raw_verdict, str) else ""
    raw_issues = data.get("issues")
    issues = _normalize_issues(raw_issues)
    coverage = _review_score(data.get("coverage_score"))
    faithfulness = _review_score(data.get("faithfulness_score"))
    rationale = data.get("rationale")
    valid = (
        verdict in ("approve", "revise", "reject")
        and isinstance(raw_issues, list)
        and len(raw_issues) <= _MAX_ISSUES
        and all(_valid_issue(item) for item in raw_issues)
        and coverage is not None
        and faithfulness is not None
        and (rationale is None or isinstance(rationale, str))
    )
    if not valid or coverage is None or faithfulness is None:
        return issues, 0.0, 0.0, "reject" if verdict == "reject" else "revise", "审查响应无效，无法验证"
    return issues, coverage, faithfulness, verdict, (rationale or "")[:_MAX_REVIEW_TEXT] or None


async def _llm_review(
    state: dict, draft: str, evidence: list[dict]
) -> tuple[list[dict], float, float, str, str | None]:
    question = state.get("question") or ""
    standalone = state.get("standalone_question") or question
    question_context = f"用户原问题：{question}"
    if standalone != question:
        question_context += f"\n对话补全后的独立问题：{standalone}"
    user = (
        f"{question_context}\n请检查回答是否满足原问题；独立问题仅用于解析省略指代。"
        f"\n\n证据列表：\n{render_evidence(evidence, limit=QA_EVIDENCE_LIMIT, question=evidence_question(state))}"
        f"\n\n待审查草稿：\n{draft}"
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
    except LLMError:
        logger.warning("Critic LLM 审查不可用，保留确定性检查并请求修订")
        return [], 0.0, 0.0, "revise", "审查模型不可用，无法验证"

    return _parse_review(data)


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
            "degradation_reasons": ["empty_draft"],
            "critic_verdict": verdict,
            "review_history": [verdict],
            "revision_round": round_,
            "steps": [record_step(state, "critic_agent", "草稿为空，判定 reject", started, degraded=True)],
        }

    # ── 确定性检查 ──
    indices = [int(m) for m in _CITATION_RE.findall(draft)]
    issues: list[dict] = []

    visible_ids = set(evidence_indices(evidence, evidence_question(state), QA_EVIDENCE_LIMIT))
    visible_count = len(visible_ids)
    for bad in sorted({i for i in indices if i not in visible_ids}):
        issues.append(
            {
                "code": "unsupported_citation",
                "severity": "blocker",
                "message": f"引用 [{bad}] 不在已展示证据范围（展示 {visible_count} / 共 {len(evidence)} 条）",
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
        precision = sum(1 for i in indices if i in visible_ids) / len(indices)

    # ── LLM 检查 ──
    llm_issues, coverage, faithfulness, llm_verdict, rationale = await _llm_review(state, draft, evidence)
    issues.extend(llm_issues)

    has_blocker = any(i["severity"] == "blocker" for i in issues)
    has_major = any(i["severity"] == "major" for i in issues)
    has_substantive_citation_issue = any(
        i["code"] in {"unsupported_citation", "missing_citation", "overclaim"} for i in issues
    )

    if has_blocker or llm_verdict == "reject":
        final_verdict = "reject"
    elif has_major or has_substantive_citation_issue or llm_verdict == "revise":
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

    summary = f"评审第 {round_} 轮 → {final_verdict}（引用精度 {precision:.0%}，问题 {len(issues)} 项）"
    updates: dict = {
        "critic_verdict": verdict,
        "review_history": [verdict],
        "revision_round": round_,
        "steps": [record_step(state, "critic_agent", summary, started)],
    }
    # 路由在 blocker / 修订轮次用尽时直接进 fallback，此处必须留下真实原因，
    # 否则 fallback 只能回落到默认的 "no_evidence"，把"评审否决"说成"没检索到"。
    if has_blocker or llm_verdict == "reject":
        updates["degradation_reasons"] = ["critic_blocker"]
    elif final_verdict == "revise":
        reason = "revision_exhausted" if round_ > settings.agent_max_revise else "critic_revise"
        updates["degradation_reasons"] = [reason]
    return updates

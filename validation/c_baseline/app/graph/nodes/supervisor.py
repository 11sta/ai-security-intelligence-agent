"""Supervisor 节点：意图分类 + 计划生成 + 步进。"""

from __future__ import annotations

import time

from langchain_core.messages import HumanMessage

from app.config import settings
from app.graph.nodes._base import error_record, record_step
from app.graph.prompts import SUPERVISOR_SYSTEM
from app.llm import LLMError, get_llm
from app.logging import logger

VALID_AGENTS = ("monitor_agent", "enrichment_agent", "qa_agent")
MAX_PLAN_STEPS = 3

_DEFAULT_BY_INTENT: dict[str, list[dict]] = {
    "qa": [{"agent": "qa_agent", "objective": "检索知识库并回答用户问题"}],
    "enrich": [
        {"agent": "enrichment_agent", "objective": "分析该漏洞的影响、POC 与攻击链"},
        {"agent": "qa_agent", "objective": "结合富化结果回答用户问题"},
    ],
    "monitor": [
        {"agent": "monitor_agent", "objective": "汇总采集源状态与最新情报"},
        {"agent": "qa_agent", "objective": "回答用户关于采集情况的问题"},
    ],
    "mixed": [
        {"agent": "enrichment_agent", "objective": "先完成漏洞富化"},
        {"agent": "qa_agent", "objective": "再综合回答用户问题"},
    ],
    "unknown": [{"agent": "qa_agent", "objective": "尽力检索并回答用户问题"}],
}


def _recent_context(state: dict, limit: int = 4) -> str:
    messages = state.get("messages") or []
    lines = []
    for msg in messages[-limit:]:
        role = "用户" if msg.__class__.__name__ == "HumanMessage" else "助手"
        content = str(getattr(msg, "content", "") or "")[:300]
        if content:
            lines.append(f"{role}: {content}")
    return "\n".join(lines)


def _normalize_plan(raw: object, intent: str) -> list[dict]:
    steps: list[dict] = []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            agent = str(item.get("agent") or "").strip()
            if agent not in VALID_AGENTS:
                continue
            steps.append(
                {
                    "step_id": f"s{len(steps) + 1}",
                    "agent": agent,
                    "objective": str(item.get("objective") or "完成该步骤")[:200],
                    "status": "pending",
                }
            )
            if len(steps) >= MAX_PLAN_STEPS:
                break

    if not steps:
        steps = [
            {**s, "step_id": f"s{i + 1}", "status": "pending"}
            for i, s in enumerate(_DEFAULT_BY_INTENT.get(intent, _DEFAULT_BY_INTENT["unknown"]))
        ]
    return steps


async def _classify_and_plan(state: dict) -> tuple[str, list[dict]]:
    question = state.get("question") or ""
    user_content = f"用户问题：{question}"
    context = _recent_context(state)
    if context:
        user_content += f"\n\n最近对话：\n{context}"

    data: dict = {}
    try:
        data, _ = await get_llm().chat_json(
            [
                {"role": "system", "content": SUPERVISOR_SYSTEM},
                {"role": "user", "content": user_content},
            ],
            fallback={},
        )
    except LLMError as exc:
        logger.warning(f"Supervisor 意图分类失败，降级为 qa: {exc}")

    intent = str(data.get("intent") or "qa").strip().lower()
    if intent not in ("monitor", "enrich", "qa", "mixed", "unknown"):
        intent = "qa"
    return intent, _normalize_plan(data.get("plan"), intent)


async def supervisor(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()
    updates: dict = {}

    # 全局熔断
    if len(state.get("steps") or []) >= settings.agent_max_iterations:
        updates["next_agent"] = "fallback"
        updates["degradation_reasons"] = ["iteration_cap"]
        updates["steps"] = [
            record_step(state, "supervisor", "达到迭代上限，强制降级收口", started, degraded=True)
        ]
        return updates

    plan = list(state.get("plan") or [])

    if not plan:
        try:
            intent, plan = await _classify_and_plan(state)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Supervisor 规划异常")
            intent, plan = "qa", _normalize_plan(None, "qa")
            updates["errors"] = [error_record("supervisor", exc)]
            updates["degradation_reasons"] = ["supervisor_plan_failed"]

        updates["intent"] = intent
        updates["plan"] = plan
        updates["step_index"] = 0
        updates["messages"] = [HumanMessage(content=state.get("question") or "")]
        summary = (
            f"意图={intent}，计划 {len(plan)} 步：" + " → ".join(s["agent"] for s in plan)
        )
    else:
        idx = int(state.get("step_index") or 0)
        if idx < len(plan):
            plan[idx]["status"] = "running"
            updates["plan"] = plan
            summary = f"推进第 {idx + 1}/{len(plan)} 步 → {plan[idx]['agent']}（{plan[idx]['objective']}）"
        else:
            summary = "计划已执行完毕，进入收口"

    updates["steps"] = [record_step(state, "supervisor", summary, started)]
    return updates

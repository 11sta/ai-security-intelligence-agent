"""EnrichmentAgent：对问题中出现的 CVE 做在线富化（影响评估 + 攻击链）。

与队友分界：
  队友 = 离线批量富化（CVSS 解析、POC 搜集、论文关联、资产匹配）→ 写库
  本节点 = 在线推理富化（LLM 影响评估、攻击链构建）→ 有"智能关联推理"加分
"""

from __future__ import annotations

import re
import time

from app.graph.nodes._base import record_step

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
MAX_CVES = 2
MAX_CALLS = 5


def extract_cve_ids(text: str) -> list[str]:
    seen: list[str] = []
    for m in _CVE_RE.findall(text or ""):
        cve = m.upper()
        if cve not in seen:
            seen.append(cve)
    return seen


async def enrichment_agent(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()

    if state.get("pending_tool_calls"):
        return {}

    markers = dict(state.get("markers") or {})
    idx = int(state.get("step_index") or 0)

    # 工具结果已回灌 → 本步完成
    if markers.get("enrichment_agent"):
        chains = len(state.get("attack_chains") or [])
        return {
            "step_index": idx + 1,
            "markers": {"enrichment_agent_done": True},
            "steps": [
                record_step(
                    state,
                    "enrichment_agent",
                    f"富化完成（生成 {chains} 条攻击链）",
                    started,
                )
            ],
        }

    question = state.get("standalone_question") or state.get("question") or ""
    cve_ids = extract_cve_ids(question)[:MAX_CVES]

    if not cve_ids:
        # 没有具体 CVE → 无法做定向富化，直接放行让 QAAgent 兜底
        return {
            "step_index": idx + 1,
            "degradation_reasons": ["no_cve_in_question"],
            "steps": [
                record_step(
                    state,
                    "enrichment_agent",
                    "问题中未识别到 CVE 编号，跳过定向富化",
                    started,
                    degraded=True,
                )
            ],
        }

    calls: list[dict] = []
    for cve in cve_ids:
        calls.append({"name": "cve_lookup", "arguments": {"cve_id": cve}})
        calls.append({"name": "assess_impact", "arguments": {"cve_id": cve}})
        calls.append({"name": "build_attack_chain", "arguments": {"cve_id": cve}})

    calls = calls[:MAX_CALLS]
    return {
        "pending_tool_calls": calls,
        "last_agent": "enrichment_agent",
        "markers": {"enrichment_agent": True},
        "steps": [
            record_step(
                state,
                "enrichment_agent",
                f"对 {', '.join(cve_ids)} 规划 {len(calls)} 个富化调用"
                f"（档案 + 影响评估 + 攻击链）",
                started,
            )
        ],
    }

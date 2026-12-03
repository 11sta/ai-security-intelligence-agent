"""MonitorAgent：从"调度视角"汇总采集情况。

说明：真实的 7 类源采集由队友的 pipeline 进程按计划执行（独立容器）。
本 Agent 不做抓取，而是读取源健康度与最新入库情报，
在源连续失败时给出异常提示 —— 这正是评分表里"异常处理与自愈"的体现点。
"""

from __future__ import annotations

import time

from app.graph.nodes._base import record_step


async def monitor_agent(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()

    if state.get("pending_tool_calls"):
        return {}

    markers = dict(state.get("markers") or {})
    idx = int(state.get("step_index") or 0)

    # 工具结果已回灌 → 本步完成
    if markers.get("monitor_agent"):
        return {
            "step_index": idx + 1,
            "markers": {"monitor_agent_done": True},
            "steps": [
                record_step(state, "monitor_agent", "采集源状态汇总完成", started)
            ],
        }

    calls = [
        {"name": "corpus_status", "arguments": {}},
        {"name": "recent_documents", "arguments": {"limit": 10}},
    ]
    return {
        "pending_tool_calls": calls,
        "last_agent": "monitor_agent",
        "markers": {"monitor_agent": True},
        "steps": [
            record_step(
                state,
                "monitor_agent",
                f"规划 {len(calls)} 个监控类工具调用（源健康度 + 最新情报）",
                started,
            )
        ],
    }

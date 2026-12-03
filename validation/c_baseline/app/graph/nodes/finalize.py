"""Finalize 节点：落库运行轨迹 + 计算端到端耗时 + 收口状态。"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from app.graph.nodes._base import record_step
from app.logging import logger
from shared.db import session_scope
from shared.models import AgentRun


def _jsonable(obj: Any) -> Any:
    """把 datetime 等类型安全转成 JSON 可存的形式。"""
    try:
        return json.loads(json.dumps(obj, default=str, ensure_ascii=False))
    except (TypeError, ValueError):
        return str(obj)


async def finalize(state: dict, config: dict | None = None) -> dict:
    started = time.perf_counter()
    latency = int((time.time() - float(state.get("started_ts") or time.time())) * 1000)

    answer = (state.get("final_answer") or "").strip()
    degraded = bool(state.get("degraded"))
    if not answer:
        status = "failed"
    elif degraded:
        status = "degraded"
    else:
        status = "succeeded"

    steps = list(state.get("steps") or [])
    record = {
        "id": state.get("run_id"),
        "thread_id": state.get("thread_id"),
        "question": state.get("question") or "",
        "standalone_question": state.get("standalone_question"),
        "intent": state.get("intent"),
        "status": status,
        "plan": _jsonable(state.get("plan") or []),
        "steps": _jsonable(steps),
        "tool_calls": _jsonable(state.get("tool_calls") or []),
        "citations": _jsonable(state.get("citations") or []),
        "answer": answer,
        "evidence_count": len(state.get("evidence") or []),
        "critic_verdict": _jsonable(state.get("critic_verdict") or {}),
        "confidence": float(state.get("confidence") or 0.0),
        "degraded": degraded,
        "degradation_reasons": [str(r) for r in (state.get("degradation_reasons") or [])],
        "tokens": sum(int(s.get("tokens") or 0) for s in steps),
        "latency_ms": latency,
        "model_used": None,
        "error": "; ".join(
            str(e.get("message")) for e in (state.get("errors") or [])[:3]
        ) or None,
        "finished_at": datetime.now(timezone.utc),
    }

    try:
        async with session_scope() as session:
            await session.merge(AgentRun(**record))
    except Exception as exc:  # noqa: BLE001
        logger.error(f"运行轨迹落库失败 run_id={record['id']}: {exc}")

    return {
        "status": status,
        "latency_ms": latency,
        "steps": [
            record_step(
                state,
                "finalize",
                f"运行结束 status={status} 耗时 {latency}ms",
                started,
                degraded=degraded,
            )
        ],
    }

"""节点级公共工具：统一记录步骤轨迹与耗时。"""

from __future__ import annotations

import time

from app.logging import logger


def record_step(
    state: dict,
    node: str,
    summary: str,
    started: float,
    *,
    degraded: bool = False,
    tokens: int = 0,
) -> dict:
    latency = int((time.perf_counter() - started) * 1000)
    logger.info(f"[{node}] {summary} ({latency}ms)")
    return {
        "step_index": len(state.get("steps") or []),
        "agent": node,
        "summary": summary[:500],
        "latency_ms": latency,
        "degraded": degraded,
        "tokens": tokens,
    }


def error_record(node: str, exc: Exception) -> dict:
    return {
        "node": node,
        "type": type(exc).__name__,
        "message": str(exc)[:500],
    }


def render_evidence(evidence: list[dict], limit: int = 8, chars: int = 700) -> str:
    """把证据列表渲染成带编号的提示词片段。"""
    if not evidence:
        return "(无检索结果)"
    lines = []
    for i, item in enumerate(evidence[:limit], start=1):
        published = item.get("published_at") or "未知时间"
        lines.append(
            f"[{i}] 标题：{item.get('title')}\n"
            f"    来源：{item.get('source_name')} | 类型：{item.get('doc_type')} | 时间：{published}\n"
            f"    URL：{item.get('url')}\n"
            f"    内容：{(item.get('text') or '')[:chars]}"
        )
    return "\n".join(lines)


def dedup_calls(calls: list[dict]) -> list[dict]:
    """去掉完全重复的工具调用。"""
    seen: set[tuple] = set()
    out: list[dict] = []
    for call in calls:
        key = (call.get("name"), str(sorted((call.get("arguments") or {}).items())))
        if key in seen:
            continue
        seen.add(key)
        out.append(call)
    return out

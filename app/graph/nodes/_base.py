"""节点级公共工具：统一记录步骤轨迹与耗时。"""

from __future__ import annotations

import time

from app.graph.evidence_view import evidence_indices, structured_cve_view, structured_field_locations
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


def render_evidence(evidence: list[dict], limit: int = 8, chars: int = 700, *, question: str = "") -> str:
    """把证据列表渲染成带编号的提示词片段。"""
    if not evidence:
        return "(无检索结果)"
    lines = []
    for i in evidence_indices(evidence, question, limit):
        item = evidence[i - 1]
        if item.get("evidence_type") == "structured_cve":
            _, omitted, field_text = structured_cve_view(item, question)
            locations = structured_field_locations(item, question)
            sources = item.get("source_documents") or []
            source_lines = [
                f"关联来源：{source.get('source_name') or '未知来源'} | "
                f"{source.get('title') or '未命名文档'} | {source.get('url') or ''}"
                for source in sources
                if isinstance(source, dict)
            ]
            lines.append(
                f"[{i}] 类型：CVE 结构化记录\n"
                f"    记录标识：{item.get('record_id')}\n"
                f"    记录字段（有界视图，列表可能仅含定位条目）：{field_text}\n"
                f"    结构化记录定位（非原文字段证明）：{locations}\n"
                f"    因预算未展示字段（含部分未展示）：{', '.join(omitted) or '无'}；不得据此推断字段不存在。\n"
                "    列表定位最多检查前2000项；未展示条目未作核验，不得外推整个字段。\n"
                "    归属说明：字段取自 C 端结构化记录；下列文档仅为关联来源，未提供逐字段来源映射。\n"
                f"    {'; '.join(source_lines)}"
            )
            continue
        if item.get("evidence_type") == "structured_record":
            record_type = item.get("record_type")
            boundary = (
                "POC 元数据不代表代码安全、可运行或有效。"
                if record_type == "poc"
                else "论文关联记录不代表已独立验证语义相关性。"
            )
            lines.append(
                f"[{i}] 类型：C 端关联 {record_type} 记录\n"
                f"    记录标识：{item.get('record_id')}\n"
                f"    记录字段：{(item.get('text') or '')[:chars]}\n"
                f"    来源 URL：{item.get('url')}\n"
                f"    归属说明：{boundary}"
            )
            continue
        published = item.get("published_at") or "未知时间"
        lines.append(
            f"[{i}] 标题：{item.get('title')}\n"
            f"    来源：{item.get('source_name')} | 类型：{item.get('doc_type')} | 时间：{published}\n"
            f"    URL：{item.get('url')}\n"
            f"    内容：{(item.get('text') or '')[:chars]}"
        )
    if len(evidence) > limit:
        lines.append(f"另有 {len(evidence) - limit} 条证据未展示；不得引用未展示编号或声称已审阅全部结果。")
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

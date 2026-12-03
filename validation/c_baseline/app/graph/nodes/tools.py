"""tool_executor —— 全图唯一的工具执行点。

集中在这里做四件事（也是"异常重试与降级"能被演示出来的前提）：
  1. 审计：每次调用都记录名称、参数、耗时、尝试次数
  2. 重试：单工具内指数退避重试 2 次
  3. 降级：失败的按 ToolSpec.fallbacks 链依次尝试替代工具
  4. 归一：把不同工具的产物拆成 evidence / attack_chains / enrichment 写回 State
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.config import settings
from app.graph.nodes._base import record_step
from app.logging import logger
from app.tools import ToolSpec, get_tool

MAX_ATTEMPTS = 2


async def _invoke(spec: ToolSpec, args: dict[str, Any]) -> tuple[dict | None, str | None, int, int]:
    """返回 (结果, 错误, 尝试次数, 耗时ms)。"""
    filtered = {k: v for k, v in args.items() if k in spec.args}
    last_err: str | None = None
    attempts = 0
    started = time.perf_counter()

    if spec.handler is None:
        return None, f"工具 {spec.name} 未绑定实现", 0, 0

    for attempt in range(1, MAX_ATTEMPTS + 1):
        attempts = attempt
        try:
            result = await asyncio.wait_for(spec.handler(**filtered), timeout=spec.timeout)
            return result, None, attempts, int((time.perf_counter() - started) * 1000)
        except asyncio.TimeoutError:
            last_err = f"超时（>{spec.timeout}s）"
        except TypeError as exc:
            last_err = f"参数错误: {exc}"
            break  # 参数问题重试无意义
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"
        if attempt < MAX_ATTEMPTS:
            await asyncio.sleep(0.4 * attempt)

    return None, last_err, attempts, int((time.perf_counter() - started) * 1000)


async def _run_with_fallback(
    name: str, args: dict[str, Any]
) -> tuple[dict | None, str | None, int, str | None, int]:
    """按 fallbacks 链依次尝试。返回 (结果, 错误, 总尝试次数, 实际使用的工具名, 耗时ms)。"""
    spec = get_tool(name)
    if spec is None:
        return None, f"未注册的工具: {name}", 0, None, 0

    chain: list[ToolSpec] = [spec]
    for fb in spec.fallbacks:
        fb_spec = get_tool(fb)
        if fb_spec:
            chain.append(fb_spec)

    total_attempts = 0
    total_ms = 0
    last_err: str | None = None

    for idx, candidate in enumerate(chain):
        result, err, attempts, ms = await _invoke(candidate, args)
        total_attempts += attempts
        total_ms += ms
        if result is not None:
            used = candidate.name if idx > 0 else None
            return result, None, total_attempts, used, total_ms
        last_err = err
        logger.warning(f"工具 {candidate.name} 执行失败: {err}")
        if idx < len(chain) - 1:
            logger.info(f"工具 {candidate.name} 降级到 {chain[idx + 1].name}")

    return None, last_err, total_attempts, None, total_ms


def _extract_evidence(result: dict) -> list[dict]:
    items = result.get("results")
    if not isinstance(items, list):
        return []
    out = []
    for item in items:
        if not isinstance(item, dict) or not item.get("chunk_id"):
            continue
        out.append(item)
    return out


async def tool_executor(state: dict, config: dict | None = None) -> dict:
    pending = list(state.get("pending_tool_calls") or [])
    if not pending:
        return {}

    started = time.perf_counter()
    evidence: list[dict] = []
    attack_chains: list[dict] = []
    records: list[dict] = []
    errors: list[dict] = []
    degradation: list[str] = []
    retry_counts: dict[str, int] = {}
    retrieval_stats: dict | None = None
    enrichment: dict | None = None

    for call in pending:
        name = str(call.get("name") or "")
        args = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}

        result, err, attempts, fallback_used, latency = await _run_with_fallback(name, args)

        records.append(
            {
                "tool_name": name,
                "arguments": {k: v for k, v in args.items() if k != "api_key"},
                "status": "ok" if result is not None else "error",
                "attempts": attempts,
                "latency_ms": latency,
                "error": err,
                "fallback_used": fallback_used,
            }
        )

        if result is None:
            errors.append({"node": "tool_executor", "tool": name, "message": err or "未知错误"})
            degradation.append(f"tool_failed:{name}")
            retry_counts[name] = attempts
            continue

        if attempts > 1:
            retry_counts[name] = attempts

        evidence.extend(_extract_evidence(result))

        chain = result.get("chain")
        if isinstance(chain, dict) and chain.get("id"):
            attack_chains.append(chain)
        if name == "assess_impact" and result.get("assessment"):
            enrichment = {"type": "impact", "cve_id": result.get("cve_id"), "data": result["assessment"]}
        if name == "compare_cves" and result.get("comparison"):
            enrichment = {"type": "comparison", "data": result["comparison"]}
        if isinstance(result.get("stats"), dict):
            retrieval_stats = result["stats"]

    summary = (
        f"执行 {len(pending)} 个工具调用，成功 "
        f"{sum(1 for r in records if r['status'] == 'ok')} 个"
        f"{'，覆盖 ' + str(len(evidence)) + ' 条证据' if evidence else ''}"
    )

    updates: dict = {
        "pending_tool_calls": [],
        "tool_calls": records,
        "steps": [record_step(state, "tool_executor", summary, started, degraded=bool(degradation))],
    }
    if evidence:
        updates["evidence"] = evidence
    if attack_chains:
        updates["attack_chains"] = attack_chains
    if errors:
        updates["errors"] = errors
    if degradation:
        updates["degradation_reasons"] = degradation
        updates["degraded"] = True
    if retry_counts:
        updates["retry_counts"] = retry_counts
    if retrieval_stats:
        updates["retrieval_stats"] = retrieval_stats
    if enrichment:
        updates["enrichment"] = enrichment

    logger.info(
        f"tool_executor: {summary} "
        f"(max_steps={settings.agent_max_iterations})"
    )
    return updates

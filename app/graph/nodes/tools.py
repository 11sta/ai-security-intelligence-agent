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
from urllib.parse import urlsplit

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
        except TimeoutError:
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
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict) or not item.get("chunk_id"):
            continue
        chunk_id = str(item["chunk_id"])
        if chunk_id in seen:
            continue
        seen.add(chunk_id)
        out.append(item)
    return out


def _structured_cve_evidence(result: dict) -> dict | None:
    """Build citeable structured evidence only when related source documents exist."""
    if result.get("found") is not True:
        return None
    cve = result.get("cve")
    source_documents = result.get("source_documents")
    if not isinstance(cve, dict) or not isinstance(source_documents, list):
        return None

    cve_id = str(cve.get("cve_id") or "").strip().upper()
    sources = [
        source
        for source in source_documents
        if isinstance(source, dict)
        and source.get("document_id")
        and _public_record_url(source.get("url")) is not None
    ]
    if not cve_id or not sources:
        return None

    # These are structured C-record values. The linked documents are related
    # sources, not field-level provenance; the prompt and UI state that boundary.
    fields = {
        key: cve.get(key)
        for key in (
            "cvss_score",
            "cvss_version",
            "cvss_vector",
            "cwe_ids",
            "affected_versions",
            "fixed_versions",
            "severity",
            "vendors",
            "products",
            "description",
            "cpe_matches",
            "patch_available",
        )
        if cve.get(key) not in (None, "", [])
    }
    if cve.get("kev_checked_at") is not None and isinstance(cve.get("kev_listed"), bool):
        fields.update(kev_listed=cve["kev_listed"], kev_checked_at=cve["kev_checked_at"])
    epss_keys = ("epss_score", "epss_percentile", "epss_score_date", "epss_model_version", "epss_checked_at")
    if all(cve.get(key) is not None for key in epss_keys):
        fields.update({key: cve[key] for key in epss_keys})
    if not fields:
        return None

    rendered = [f"结构化 CVE 记录 {cve_id}"]
    labels = {
        "cvss_score": "CVSS 分数",
        "cvss_version": "CVSS 版本",
        "cvss_vector": "CVSS 向量",
        "cwe_ids": "CWE",
        "affected_versions": "受影响版本",
        "fixed_versions": "修复版本",
        "severity": "严重度",
    }
    rendered.extend(f"{labels.get(key, key)}：{value}" for key, value in fields.items())
    rendered.append("关联来源仅证明记录关联，不代表逐字段来源归属。")
    return {
        "evidence_id": f"cve-record:{cve_id}",
        "evidence_type": "structured_cve",
        "record_type": "cve",
        "record_id": cve_id,
        "title": str(cve.get("title") or cve_id),
        "source_name": "C 端结构化 CVE 记录",
        "doc_type": "cve",
        "url": "",
        "text": "\n".join(rendered),
        "structured_fields": fields,
        "source_documents": sources,
        "score": 0.0,
    }


def _public_record_url(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 2048 or any(ord(char) < 32 for char in value):
        return None
    candidate = value.strip()
    try:
        parsed = urlsplit(candidate)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        _ = parsed.port
    except ValueError:
        return None
    return candidate


def _structured_related_evidence(result: dict) -> list[dict]:
    """Expose linked public POC/paper records only with their own HTTPS URL."""
    out: list[dict] = []
    for record_type, key, limit in (("poc", "pocs", 6), ("paper", "papers", 4)):
        records = result.get(key)
        if not isinstance(records, list):
            continue
        for record in records[:limit]:
            if not isinstance(record, dict):
                continue
            record_id = str(record.get("id") or "").strip()
            url = _public_record_url(record.get("url") if record_type == "poc" else record.get("pdf_url"))
            if not record_id or not url:
                continue
            field_names = (
                ("title", "repo_full_name", "language", "stars", "description")
                if record_type == "poc"
                else ("title", "arxiv_id", "authors", "categories", "published_at", "abstract")
            )
            fields = {
                name: record.get(name) for name in field_names if record.get(name) not in (None, "", [])
            }
            if not fields:
                continue
            rendered = [f"C 端关联 {record_type.upper()} 记录 {record_id}"]
            rendered.extend(f"{name}: {value}" for name, value in fields.items())
            if record_type == "poc":
                rendered.append("这是关联元数据记录；代码是否安全、可运行或有效未独立验证。")
            else:
                rendered.append("这是 C 端关联记录；未独立验证其与该 CVE 的语义相关性。")
            out.append(
                {
                    "evidence_id": f"{record_type}-record:{record_id}",
                    "evidence_type": "structured_record",
                    "record_type": record_type,
                    "record_id": record_id,
                    "title": str(record.get("title") or record.get("repo_full_name") or record_id),
                    "source_name": f"C 端关联 {record_type.upper()} 记录",
                    "doc_type": record_type,
                    "url": url,
                    "text": "\n".join(rendered),
                    "structured_fields": fields,
                    "score": 0.0,
                }
            )
    return out


async def tool_executor(state: dict, config: dict | None = None) -> dict:
    pending = list(state.get("pending_tool_calls") or [])
    if not pending:
        return {}

    started = time.perf_counter()
    evidence: list[dict] = []
    seen_evidence: set[str] = set()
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

        # Deterministic evidence refusal is not a successful enrichment. Do not
        # retry model calls or let a neutral error dictionary disappear as "ok".
        if (
            name in {"assess_impact", "build_attack_chain", "compare_cves"}
            and result is not None
            and result.get("status") in {"insufficient_evidence", "invalid_evidence"}
        ):
            result, err = None, "富化证据不足或引用无效；未生成已验证结论"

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

        # 多个查询会命中同一 chunk；重复条目会挤占 render_evidence 的条数与
        # 提示词预算，同一证据只保留首次出现。
        for item in _extract_evidence(result):
            key = str(item.get("evidence_id") or item.get("chunk_id") or "")
            if key and key in seen_evidence:
                continue
            seen_evidence.add(key)
            evidence.append(item)

        if name == "cve_lookup":
            structured_records = [
                item
                for item in [_structured_cve_evidence(result), *_structured_related_evidence(result)]
                if item is not None
            ]
            for item in structured_records:
                key = str(item.get("evidence_id") or "")
                if key and key not in seen_evidence:
                    seen_evidence.add(key)
                    evidence.append(item)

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

    logger.info(f"tool_executor: {summary} (max_steps={settings.agent_max_iterations})")
    return updates

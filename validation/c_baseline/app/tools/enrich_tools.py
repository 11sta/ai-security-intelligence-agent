"""富化类工具 —— 【你】负责的在线推理部分（评分表里的"智能关联推理"）。

与队友的分工：
  队友：离线批量把 CVSS / POC / 论文 / 资产匹配结果写进库（数据处理）
  你  ：Agent 在会话中实时调用 LLM 做影响评估、攻击链构建、多漏洞对比（推理）
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete

from app.llm import LLMError, get_llm
from app.logging import logger
from app.rag.retriever import get_retriever
from app.repo.cves import get_cve_detail
from app.tools.registry import ToolSpec, register
from shared.db import session_scope
from shared.models import AttackChain
from shared.enums import Severity

_IMPACT_SYSTEM = """你是安全情报分析师。基于给定的漏洞档案与受影响资产情况，输出业务影响评估。
必须严格输出 JSON，字段：
{
  "business_impact": "critical|high|medium|low",
  "priority": "P0|P1|P2|P3",
  "exploitability": "none|theoretical|poc|functional|weaponized|unknown",
  "rationale": "2-4 句中文理由，必须引用给定事实，不得编造",
  "recommended_actions": ["...", "..."],
  "confidence": 0.0-1.0
}"""

_CHAIN_SYSTEM = """你是攻击链建模专家。基于给定的漏洞档案、公开 POC 与检索到的资料，
构建一条 3-5 步的可行攻击链。每一步必须标注 MITRE ATT&CK 技术编号。
必须严格输出 JSON：
{
  "title": "攻击链名称（中文，不超过 30 字）",
  "summary": "一句话概述",
  "severity": "critical|high|medium|low",
  "confidence": 0.0-1.0,
  "steps": [
    {
      "order": 1,
      "title": "步骤名",
      "description": "具体做法，2-3 句",
      "technique_id": "T1190",
      "tactic": "initial-access",
      "evidence_ids": ["引用的文档或 POC id，至少一个"]
    }
  ]
}
只允许使用给定材料中出现的事实，不得编造 CVE 编号、产品名或 POC 链接。"""

_COMPARE_SYSTEM = """你是安全情报分析师。对比给定的多个漏洞，输出结构化对比。
必须严格输出 JSON：
{
  "summary": "3-5 句中文总结",
  "dimensions": [
    {"name": "严重程度", "values": {"CVE-xxxx-xxxx": "..."}},
    {"name": "利用难度", "values": {}},
    {"name": "影响范围", "values": {}},
    {"name": "修复紧迫性", "values": {}}
  ],
  "recommendation": "处置建议"
}"""


def _strip_description(text: str | None, limit: int = 1200) -> str:
    return " ".join((text or "").split())[:limit]


async def _gather_context(cve_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """收集 CVE 档案 + 相关检索片段，作为 LLM 的事实依据。"""
    detail = await get_cve_detail(cve_id)
    evidence: list[dict[str, Any]] = []

    query = f"{cve_id} 漏洞影响 利用条件 修复"
    try:
        result = await get_retriever().retrieve(query, top_k=6, use_rerank=False)
        for c in result.chunks:
            evidence.append(
                {
                    "id": c.chunk_id,
                    "document_id": c.document_id,
                    "title": c.title,
                    "url": c.url,
                    "doc_type": c.doc_type,
                    "text": c.text[:500],
                }
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"富化上下文检索失败 {cve_id}: {exc}")

    return detail or {}, evidence


def _render_context(detail: dict[str, Any], evidence: list[dict[str, Any]]) -> str:
    cve = detail.get("cve") or {}
    lines = [
        f"CVE: {cve.get('cve_id')}",
        f"标题: {cve.get('title')}",
        f"CVSS: {cve.get('cvss_score')} ({cve.get('severity')}) 向量: {cve.get('cvss_vector')}",
        f"利用成熟度: {cve.get('exploit_maturity')}  KEV: {cve.get('kev_listed')}",
        f"厂商/产品: {', '.join(cve.get('vendors') or [])} / {', '.join(cve.get('products') or [])}",
        f"受影响版本: {', '.join(cve.get('affected_versions') or []) or '未知'}",
        f"修复版本: {', '.join(cve.get('fixed_versions') or []) or '未知'}",
        f"描述: {_strip_description(cve.get('description'))}",
    ]
    assets = detail.get("assets") or []
    if assets:
        lines.append("受影响资产:")
        for a in assets[:10]:
            lines.append(
                f"  - {a.get('name')} (产品={a.get('product')} 版本={a.get('version')} "
                f"暴露面={a.get('exposure')} 重要度={a.get('criticality')})"
            )
    else:
        lines.append("受影响资产: 无匹配记录")

    pocs = detail.get("pocs") or []
    if pocs:
        lines.append("已知 POC:")
        for p in pocs[:6]:
            lines.append(
                f"  - id={p.get('id')} {p.get('title') or p.get('repo_full_name')} "
                f"({p.get('language')}, {p.get('stars')} stars) {p.get('url')}"
            )
    else:
        lines.append("已知 POC: 无")

    papers = detail.get("papers") or []
    if papers:
        lines.append("相关论文:")
        for p in papers[:4]:
            lines.append(f"  - id={p.get('id')} {p.get('title')}")

    if evidence:
        lines.append("\n检索到的资料片段:")
        for e in evidence:
            lines.append(f"  [id={e['id']}] ({e['doc_type']}) {e['title']}: {e['text'][:300]}")
    return "\n".join(lines)


# ---------------------------------------------------------------- 影响评估

async def assess_impact(cve_id: str) -> dict[str, Any]:
    """基于漏洞档案 + 资产匹配结果，由 LLM 输出业务影响与处置优先级。"""
    cve_id = cve_id.upper()
    detail, evidence = await _gather_context(cve_id)
    if not detail:
        return {"tool": "assess_impact", "found": False, "cve_id": cve_id}

    context = _render_context(detail, evidence)
    try:
        data, res = await get_llm().chat_json(
            [
                {"role": "system", "content": _IMPACT_SYSTEM},
                {"role": "user", "content": f"漏洞档案：\n{context}"},
            ],
            fallback={},
        )
    except LLMError as exc:
        return {"tool": "assess_impact", "found": True, "error": str(exc), "cve_id": cve_id}

    if not data:
        return {"tool": "assess_impact", "found": True, "error": "LLM 输出解析失败", "cve_id": cve_id}

    return {
        "tool": "assess_impact",
        "found": True,
        "cve_id": cve_id,
        "assessment": data,
        "evidence_ids": [e["id"] for e in evidence],
        "model": res.model if res else None,
    }


# ---------------------------------------------------------------- 攻击链

async def build_attack_chain(cve_id: str, persist: bool = True) -> dict[str, Any]:
    """构建攻击链并落库（每步强制带证据 id）。"""
    cve_id = cve_id.upper()
    detail, evidence = await _gather_context(cve_id)
    if not detail:
        return {"tool": "build_attack_chain", "found": False, "cve_id": cve_id}

    context = _render_context(detail, evidence)
    valid_ids = {e["id"] for e in evidence}
    for p in detail.get("pocs") or []:
        valid_ids.add(str(p.get("id")))
    for p in detail.get("papers") or []:
        valid_ids.add(str(p.get("id")))
    for a in detail.get("assets") or []:
        valid_ids.add(str(a.get("asset_id")))
    valid_ids.add(cve_id)

    try:
        data, res = await get_llm().chat_json(
            [
                {"role": "system", "content": _CHAIN_SYSTEM},
                {"role": "user", "content": f"漏洞档案：\n{context}"},
            ],
            fallback={},
        )
    except LLMError as exc:
        return {"tool": "build_attack_chain", "found": True, "error": str(exc), "cve_id": cve_id}

    steps = data.get("steps") if isinstance(data, dict) else None
    if not isinstance(steps, list) or not steps:
        return {
            "tool": "build_attack_chain",
            "found": True,
            "error": "LLM 未产出有效步骤",
            "cve_id": cve_id,
        }

    # 清洗：编号递增、剔除不存在的证据 id（防幻觉引用）
    cleaned: list[dict[str, Any]] = []
    for i, step in enumerate(steps[:6], start=1):
        if not isinstance(step, dict):
            continue
        ev = [str(x) for x in (step.get("evidence_ids") or []) if str(x) in valid_ids]
        cleaned.append(
            {
                "order": i,
                "title": str(step.get("title") or f"步骤 {i}"),
                "description": str(step.get("description") or ""),
                "technique_id": step.get("technique_id"),
                "tactic": step.get("tactic"),
                "evidence_ids": ev or [cve_id],
            }
        )
    if not cleaned:
        return {"tool": "build_attack_chain", "found": True, "error": "清洗后无有效步骤", "cve_id": cve_id}

    chain_id = str(uuid.uuid4())
    severity = str(data.get("severity") or detail.get("cve", {}).get("severity") or Severity.UNKNOWN)
    payload = {
        "id": chain_id,
        "cve_id": cve_id,
        "title": str(data.get("title") or f"{cve_id} 攻击链"),
        "summary": data.get("summary"),
        "chain_type": "cve_exploit",
        "severity": severity,
        "confidence": float(data.get("confidence") or 0.6),
        "steps": cleaned,
        "evidence_ids": sorted({e for s in cleaned for e in s["evidence_ids"]}),
        "generated_at": datetime.now(timezone.utc),
        "model_used": res.model if res else None,
    }

    if persist:
        try:
            async with session_scope() as session:
                await session.execute(delete(AttackChain).where(AttackChain.cve_id == cve_id))
                session.add(AttackChain(**payload))
        except Exception as exc:  # noqa: BLE001
            logger.error(f"攻击链落库失败 {cve_id}: {exc}")
            payload["persist_error"] = str(exc)

    return {"tool": "build_attack_chain", "found": True, "cve_id": cve_id, "chain": payload}


# ---------------------------------------------------------------- 多漏洞对比

async def compare_cves(cve_ids: list[str]) -> dict[str, Any]:
    """多个 CVE 横向对比（评分表里"深度分析"的抓手）。"""
    ids = [str(c).upper() for c in (cve_ids or [])][:5]
    if len(ids) < 2:
        return {"tool": "compare_cves", "error": "至少需要 2 个 CVE"}

    blocks, evidence_ids = [], []
    for cve_id in ids:
        detail, evidence = await _gather_context(cve_id)
        if not detail:
            continue
        blocks.append(_render_context(detail, evidence[:3]))
        evidence_ids.extend(e["id"] for e in evidence[:3])

    if len(blocks) < 2:
        return {"tool": "compare_cves", "error": "有效 CVE 少于 2 个", "requested": ids}

    try:
        data, res = await get_llm().chat_json(
            [
                {"role": "system", "content": _COMPARE_SYSTEM},
                {"role": "user", "content": "\n\n---\n\n".join(blocks)},
            ],
            fallback={},
        )
    except LLMError as exc:
        return {"tool": "compare_cves", "error": str(exc), "cve_ids": ids}

    return {
        "tool": "compare_cves",
        "cve_ids": ids,
        "comparison": data,
        "evidence_ids": evidence_ids,
        "model": res.model if res else None,
    }


def register_enrich_tools() -> None:
    register(
        ToolSpec(
            name="assess_impact",
            description="对指定 CVE 做业务影响评估与处置优先级判定（结合受影响资产）",
            args={"cve_id": "形如 CVE-2021-44228"},
            handler=assess_impact,
            timeout=90.0,
            cost_tier="llm",
        )
    )
    register(
        ToolSpec(
            name="build_attack_chain",
            description="构建带 MITRE ATT&CK 标注的攻击链，每一步都附带证据 id",
            args={"cve_id": "形如 CVE-2021-44228"},
            handler=build_attack_chain,
            timeout=120.0,
            cost_tier="llm",
        )
    )
    register(
        ToolSpec(
            name="compare_cves",
            description="对 2-5 个 CVE 做多维度横向对比分析",
            args={"cve_ids": "CVE 编号数组，2-5 个"},
            handler=compare_cves,
            timeout=120.0,
            cost_tier="llm",
        )
    )
    logger.debug("富化类工具已注册")

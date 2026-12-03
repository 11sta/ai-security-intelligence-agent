"""Chainlit 问答前端（演示主界面）。

运行：chainlit run web/chainlit_app.py --port 8502
依赖后端：uvicorn app.main:app  (http://localhost:8000)
看板类页面（情报概览/漏洞库/运行轨迹）仍由 web/streamlit_app.py 提供。
"""

from __future__ import annotations

import json
import os
import uuid
from typing import Any

import chainlit as cl
import httpx
from chainlit.input_widget import Slider, Switch

API = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
TIMEOUT = httpx.Timeout(180.0, connect=10.0)

AGENT_LABELS = {
    "supervisor": "🎯 Supervisor 调度",
    "monitor_agent": "📡 MonitorAgent 监测",
    "enrichment_agent": "🔬 EnrichmentAgent 富化",
    "qa_agent": "🔍 QAAgent 检索",
    "critic_agent": "⚖️ CriticAgent 核查",
    "tool_executor": "🛠️ 工具执行",
    "synthesizer": "📝 定稿",
    "fallback": "🛟 降级收口",
    "finalize": "💾 落库",
}

DEMO_QUESTIONS = [
    "最近有哪些 AI 框架的高危漏洞？",
    "CVE-2021-44228 的利用条件是什么？有哪些 POC？",
    "帮我分析 CVE-2021-44228 的攻击链",
    "我们有哪些资产受这些漏洞影响？",
    "提示词注入类漏洞有哪些防护建议？",
    "系统里目前采集了多少情报？",
]


# ================================================================ SSE 客户端


async def stream_qa(question: str, thread_id: str, top_k: int, ai_security_only: bool):
    """消费后端 SSE 事件流：run_start → plan → step* → tool* → review* → final。"""
    payload = {
        "question": question,
        "thread_id": thread_id,
        "top_k": top_k,
        "ai_security_only": ai_security_only,
    }
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        async with client.stream("POST", f"{API}/api/qa/stream", json=payload) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if not line or not line.startswith("data: "):
                    continue
                try:
                    yield json.loads(line[6:])
                except json.JSONDecodeError:
                    continue


# ================================================================ 会话生命周期


@cl.set_starters
async def set_starters() -> list[cl.Starter]:
    return [cl.Starter(label=q, message=q) for q in DEMO_QUESTIONS]


@cl.on_chat_start
async def on_chat_start() -> None:
    cl.user_session.set("thread_id", f"chat-{uuid.uuid4().hex[:12]}")
    cl.user_session.set("top_k", 8)
    cl.user_session.set("ai_only", False)
    await cl.ChatSettings(
        [
            Slider(id="top_k", label="召回条数 top_k", initial=8, min=3, max=15, step=1),
            Switch(id="ai_only", label="仅 AI 安全领域", initial=False),
        ]
    ).send()


@cl.on_settings_update
async def on_settings_update(settings: dict[str, Any]) -> None:
    cl.user_session.set("top_k", int(settings.get("top_k", 8)))
    cl.user_session.set("ai_only", bool(settings.get("ai_only", False)))


@cl.action_callback("followup")
async def on_followup(action: cl.Action) -> None:
    await cl.Message(content=action.value, type="user_message", author="User").send()
    await answer_question(str(action.value))


@cl.on_message
async def on_message(message: cl.Message) -> None:
    await answer_question(message.content)


# ================================================================ 问答主流程


async def answer_question(question: str) -> None:
    thread_id = cl.user_session.get("thread_id")
    top_k = int(cl.user_session.get("top_k") or 8)
    ai_only = bool(cl.user_session.get("ai_only"))

    result: dict | None = None
    degraded_reasons: list[str] = []

    try:
        async for event in stream_qa(question, thread_id, top_k, ai_only):
            etype = event.get("type")
            if etype == "plan":
                await _push_step("🎯 Supervisor 调度", _format_plan(event.get("plan")))
            elif etype == "step":
                step = event.get("step") or {}
                label = AGENT_LABELS.get(step.get("agent", ""), step.get("agent", "?"))
                flag = " ⚠️ 已降级" if step.get("degraded") else ""
                await _push_step(
                    label,
                    f"{step.get('summary', '')}\n\n`{step.get('latency_ms', 0)} ms`{flag}",
                )
            elif etype == "tool":
                await _push_step("🛠️ 工具执行", _format_tool(event.get("tool")), kind="tool")
            elif etype == "review":
                review = event.get("review") or {}
                await _push_step(
                    "⚖️ CriticAgent 核查",
                    f"结论：**{review.get('verdict', '?')}**"
                    + (f"\n\n{review.get('comment')}" if review.get("comment") else ""),
                )
            elif etype == "degraded":
                degraded_reasons.extend(str(r) for r in event.get("reasons") or [])
            elif etype == "final":
                result = event.get("result")
            elif etype == "error":
                await cl.ErrorMessage(content=str(event.get("message", "未知错误"))).send()
    except Exception as exc:  # noqa: BLE001
        await cl.ErrorMessage(
            content=f"无法连接后端或流式请求失败：{exc}\n\n请确认后端已启动：`uvicorn app.main:app --port 8000`"
        ).send()
        return

    if result is None:
        result = await _sync_fallback(question, thread_id, top_k, ai_only)
    if result:
        await _send_result(result, degraded_reasons)


async def _sync_fallback(question: str, thread_id: str, top_k: int, ai_only: bool) -> dict | None:
    """SSE 未产出 final 时回退同步接口。"""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            resp = await client.post(
                f"{API}/api/qa",
                json={
                    "question": question,
                    "thread_id": thread_id,
                    "top_k": top_k,
                    "ai_security_only": ai_only,
                },
            )
            resp.raise_for_status()
            return resp.json()
    except Exception:  # noqa: BLE001
        return None


# ================================================================ 渲染


async def _push_step(name: str, output: str, kind: str = "run") -> None:
    step = cl.Step(name=name, type=kind)
    step.output = output
    await step.send()


def _format_plan(plan: list | None) -> str:
    if not plan:
        return "已制定执行计划"
    lines = []
    for i, p in enumerate(plan, 1):
        if isinstance(p, dict):
            agent = AGENT_LABELS.get(p.get("agent", ""), p.get("agent", ""))
            lines.append(f"{i}. {agent} — {p.get('task', '')}")
    return "**执行计划**\n\n" + "\n".join(lines) if lines else "已制定执行计划"


def _format_tool(call: dict | None) -> str:
    if not call:
        return "工具调用"
    parts = [f"**{call.get('tool_name', '?')}** → {call.get('status', '?')}"]
    if call.get("attempts") and call["attempts"] > 1:
        parts.append(f"重试 {call['attempts']} 次")
    if call.get("fallback_used"):
        parts.append(f"降级到 `{call['fallback_used']}`")
    if call.get("latency_ms"):
        parts.append(f"{call['latency_ms']} ms")
    if call.get("error"):
        parts.append(f"错误：{str(call['error'])[:120]}")
    return " · ".join(parts)


async def _send_result(result: dict, degraded_reasons: list[str]) -> None:
    degraded = result.get("degraded")
    badge = "🟡 降级" if degraded else "🟢 正常"
    meta = (
        f"{badge} · 意图 `{result.get('intent', 'unknown')}` · "
        f"置信度 {float(result.get('confidence') or 0):.0%} · "
        f"{result.get('latency_ms', 0)} ms · 证据 {len(result.get('evidence') or [])} 条"
    )

    reasons = degraded_reasons + [str(r) for r in result.get("degradation_reasons") or []]
    warning = f"\n\n> ⚠️ 降级原因：{'、'.join(dict.fromkeys(reasons))}" if reasons else ""

    answer = result.get("answer") or "（无回答）"
    content = f"{meta}{warning}\n\n---\n\n{answer}"

    elements = []
    for c in result.get("citations") or []:
        published = (c.get("published_at") or "")[:10]
        header = (
            f"{c.get('source_name', '')} · {c.get('doc_type', '')} · {published}"
            f" · 相关度 {float(c.get('score') or 0):.3f}"
        )
        body = f"{header}\n\n{c.get('quote', '')}\n\n[打开原文]({c.get('url', '')})"
        elements.append(
            cl.Text(name=f"[{c.get('index')}] {c.get('title', '引用')}", content=body, display="side")
        )

    actions = [
        cl.Action(name="followup", value=q, label=q, payload={})
        for q in (result.get("suggested_followups") or [])[:3]
    ]

    await cl.Message(content=content, elements=elements, actions=actions).send()

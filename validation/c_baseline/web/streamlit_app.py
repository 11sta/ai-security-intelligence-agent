"""Streamlit 演示前端。

运行：streamlit run web/streamlit_app.py
依赖后端：uvicorn app.main:app  (http://localhost:8000)
"""

from __future__ import annotations

import json
import os
from datetime import datetime

import httpx
import pandas as pd
import streamlit as st

API = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
TIMEOUT = httpx.Timeout(180.0, connect=10.0)

st.set_page_config(
    page_title="AI 安全知识情报系统",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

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


# ================================================================ API 客户端

def api_get(path: str, **params):
    try:
        resp = httpx.get(f"{API}{path}", params=params or None, timeout=TIMEOUT)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        st.error(f"请求 {path} 失败：{exc}")
        return None


def api_post(path: str, payload: dict | None = None, **params):
    try:
        resp = httpx.post(f"{API}{path}", json=payload, params=params or None, timeout=TIMEOUT)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        st.error(f"请求 {path} 失败：{exc}")
        return None


def stream_qa(question: str, thread_id: str, top_k: int, ai_security_only: bool):
    """消费后端 SSE 事件流。"""
    payload = {
        "question": question,
        "thread_id": thread_id,
        "top_k": top_k,
        "ai_security_only": ai_security_only,
    }
    with httpx.stream("POST", f"{API}/api/qa/stream", json=payload, timeout=TIMEOUT) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():
            if not line or not line.startswith("data: "):
                continue
            try:
                yield json.loads(line[6:])
            except json.JSONDecodeError:
                continue


# ================================================================ 页面：问答

def page_qa() -> None:
    st.header("💬 情报问答")
    st.caption("多智能体协作：Supervisor 调度 → 检索/富化 → Critic 核查 → 带引用定稿")

    col1, col2, col3 = st.columns([3, 1, 1])
    with col2:
        top_k = st.slider("召回条数", 3, 15, 8)
    with col3:
        ai_only = st.checkbox("仅 AI 安全领域", value=False)

    if "thread_id" not in st.session_state:
        st.session_state.thread_id = f"demo-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    if "history" not in st.session_state:
        st.session_state.history = []

    with st.expander("📋 演示剧本（点击复制到输入框）", expanded=not st.session_state.history):
        scripts = [
            "最近有哪些 AI 框架的高危漏洞？",
            "CVE-2021-44228 的利用条件是什么？有哪些 POC？",
            "帮我分析 CVE-2021-44228 的攻击链",
            "我们有哪些资产受这些漏洞影响？",
            "提示词注入类漏洞有哪些防护建议？",
            "系统里目前采集了多少情报？",
        ]
        st.markdown("\n".join(f"- {s}" for s in scripts))

    for turn in st.session_state.history:
        with st.chat_message("user"):
            st.markdown(turn["question"])
        with st.chat_message("assistant"):
            _render_result(turn["result"])

    question = st.chat_input("输入你的安全情报问题…")
    if not question:
        return

    with st.chat_message("user"):
        st.markdown(question)

    with st.chat_message("assistant"):
        timeline = st.container()
        result: dict | None = None
        events: list[dict] = []

        with st.spinner("多智能体协作中…"):
            try:
                for event in stream_qa(question, st.session_state.thread_id, top_k, ai_only):
                    events.append(event)
                    if event.get("type") == "step":
                        step = event.get("step") or {}
                        label = AGENT_LABELS.get(step.get("agent", ""), step.get("agent", "?"))
                        timeline.markdown(
                            "\n".join(
                                f"{AGENT_LABELS.get(e.get('step', {}).get('agent', ''), '•')} "
                                f"{e.get('step', {}).get('summary', '')}"
                                for e in events
                                if e.get("type") == "step"
                            )
                        )
                    elif event.get("type") == "final":
                        result = event.get("result")
                    elif event.get("type") == "error":
                        st.error(event.get("message"))
            except Exception as exc:  # noqa: BLE001
                st.error(f"流式请求失败：{exc}\n\n请确认后端已启动：`uvicorn app.main:app`")

        if result is None:
            fallback = api_post("/api/qa", {"question": question, "thread_id": st.session_state.thread_id})
            result = fallback

        if result:
            _render_result(result)
            st.session_state.history.append({"question": question, "result": result})


def _render_result(result: dict) -> None:
    degraded = result.get("degraded")
    status = result.get("status")

    badge = "🟢 正常" if not degraded else "🟡 降级"
    meta = (
        f"{badge} · 意图 `{result.get('intent')}` · 置信度 "
        f"{float(result.get('confidence') or 0):.0%} · "
        f"{result.get('latency_ms', 0)} ms · "
        f"证据 {len(result.get('evidence') or [])} 条"
    )
    st.markdown(meta)

    if degraded and result.get("degradation_reasons"):
        st.warning("降级原因：" + "、".join(result["degradation_reasons"]))

    answer = result.get("answer") or "（无回答）"
    st.markdown(answer)

    # ── 引用溯源 ──
    citations = result.get("citations") or []
    if citations:
        with st.expander(f"📚 引用溯源（{len(citations)} 条，可点开核对原文）", expanded=False):
            for c in citations:
                published = (c.get("published_at") or "")[:10]
                st.markdown(
                    f"**[{c.get('index')}] {c.get('title')}**  \n"
                    f"<small>{c.get('source_name')} · {c.get('doc_type')} · {published} · "
                    f"相关度 {float(c.get('score') or 0):.3f}</small>  \n"
                    f"<small>{c.get('quote', '')[:260]}…</small>  \n"
                    f"[打开原文]({c.get('url')})",
                    unsafe_allow_html=True,
                )
                st.divider()

    # ── Agent 执行时间线 ──
    steps = result.get("steps") or []
    if steps:
        with st.expander(f"🧠 Agent 执行时间线（{len(steps)} 步）", expanded=False):
            for s in steps:
                label = AGENT_LABELS.get(s.get("agent", ""), s.get("agent"))
                flag = " ⚠️" if s.get("degraded") else ""
                st.markdown(f"`{s.get('latency_ms', 0):>5} ms` {label}{flag} — {s.get('summary', '')}")

    # ── 工具调用 ──
    tools = result.get("tool_calls") or []
    if tools:
        with st.expander(f"🛠️ 工具调用（{len(tools)} 次）", expanded=False):
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "工具": t.get("tool_name"),
                            "状态": t.get("status"),
                            "尝试": t.get("attempts"),
                            "耗时(ms)": t.get("latency_ms"),
                            "降级到": t.get("fallback_used") or "-",
                            "错误": (t.get("error") or "")[:60],
                        }
                        for t in tools
                    ]
                ),
                use_container_width=True,
                hide_index=True,
            )

    # ── Critic 评审 ──
    verdict = result.get("critic_verdict")
    if verdict:
        with st.expander(
            f"⚖️ Critic 核查结论：{verdict.get('verdict')}"
            f"（引用精度 {float(verdict.get('citation_precision') or 0):.0%}）",
            expanded=False,
        ):
            c1, c2, c3 = st.columns(3)
            c1.metric("忠实度", f"{float(verdict.get('faithfulness_score') or 0):.0%}")
            c2.metric("覆盖度", f"{float(verdict.get('coverage_score') or 0):.0%}")
            c3.metric("引用精度", f"{float(verdict.get('citation_precision') or 0):.0%}")
            if verdict.get("rationale"):
                st.caption(verdict["rationale"])
            for issue in verdict.get("issues") or []:
                st.markdown(
                    f"- `{issue.get('severity')}` **{issue.get('code')}** — {issue.get('message')}"
                )

    # ── 攻击链 ──
    chains = result.get("attack_chains") or []
    for chain in chains:
        with st.expander(f"⛓️ 攻击链：{chain.get('title')}", expanded=True):
            if chain.get("summary"):
                st.caption(chain["summary"])
            for step in chain.get("steps") or []:
                tech = f" `{step.get('technique_id')}`" if step.get("technique_id") else ""
                tactic = f" · {step.get('tactic')}" if step.get("tactic") else ""
                st.markdown(
                    f"**{step.get('order')}. {step.get('title')}**{tech}{tactic}  \n"
                    f"{step.get('description')}  \n"
                    f"<small>证据：{', '.join(step.get('evidence_ids') or [])[:160] or '无'}</small>",
                    unsafe_allow_html=True,
                )

    followups = result.get("suggested_followups") or []
    if followups:
        st.caption("💡 继续追问：" + " ｜ ".join(followups))


# ================================================================ 页面：数据概览

def page_overview() -> None:
    st.header("📊 情报概览")
    stats = api_get("/api/stats")
    if not stats:
        return

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("情报文档", stats.get("documents", 0))
    c2.metric("已建索引", stats.get("documents_indexed", 0))
    c3.metric("待索引", stats.get("documents_pending", 0))
    c4.metric("CVE", stats.get("cves", 0))
    c5.metric("攻击链", stats.get("attack_chains", 0))

    c6, c7, c8, c9 = st.columns(4)
    c6.metric("知识块", stats.get("chunks", 0))
    c7.metric("POC", stats.get("pocs", 0))
    c8.metric("论文", stats.get("papers", 0))
    c9.metric("资产", stats.get("assets", 0))

    st.divider()
    left, right = st.columns(2)

    with left:
        st.subheader("AI 安全风险分类分布")
        data = stats.get("by_ai_category") or {}
        if data:
            labels = {
                "infra": "①基础设施/推理框架",
                "model_data": "②模型与数据层",
                "app_agent": "③应用与智能体",
                "supply_chain": "④供应链",
                "none": "非 AI 安全",
                "unknown": "未分类",
            }
            df = pd.DataFrame(
                {"分类": [labels.get(k, k) for k in data], "数量": list(data.values())}
            ).set_index("分类")
            st.bar_chart(df)
        else:
            st.info("暂无数据")

        st.subheader("严重度分布")
        sev = stats.get("by_severity") or {}
        if sev:
            st.bar_chart(pd.DataFrame({"严重度": list(sev), "数量": list(sev.values())}).set_index("严重度"))

    with right:
        st.subheader("数据源分布")
        src = stats.get("by_source") or {}
        if src:
            st.bar_chart(pd.DataFrame({"来源": list(src), "数量": list(src.values())}).set_index("来源"))

        st.subheader("文档类型分布")
        dt = stats.get("by_doc_type") or {}
        if dt:
            st.bar_chart(pd.DataFrame({"类型": list(dt), "数量": list(dt.values())}).set_index("类型"))

    st.divider()
    st.subheader("采集源健康度")
    sources = api_get("/api/sources") or []
    if sources:
        st.dataframe(
            pd.DataFrame(sources)[["name", "category", "enabled", "last_status", "consecutive_failures", "doc_count"]],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("尚未配置情报源（由采集流水线写入 sources 表）")

    with st.expander("🔧 运维操作"):
        c1, c2 = st.columns(2)
        if c1.button("立即索引待处理文档"):
            st.json(api_post("/api/admin/index", limit=100))
        if c2.button("检查 Qdrant 集合"):
            st.json(api_post("/api/admin/init-infra"))


# ================================================================ 页面：漏洞库

def page_cves() -> None:
    st.header("🐞 漏洞库")
    c1, c2, c3 = st.columns([1, 1, 2])
    with c1:
        severity = st.selectbox("严重度", ["全部", "critical", "high", "medium", "low"])
    with c2:
        ai_only = st.checkbox("仅 AI 安全领域", value=True)
    with c3:
        keyword = st.text_input("关键词（CVE 编号或描述）", "")

    data = api_get(
        "/api/cves",
        page=1,
        page_size=50,
        severity=None if severity == "全部" else severity,
        ai_security_only=ai_only,
        q=keyword or None,
    )
    if not data:
        return
    items = data.get("items") or []
    st.caption(f"共 {data.get('meta', {}).get('total', 0)} 条")

    if items:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "CVE": i["cve_id"],
                        "CVSS": i.get("cvss_score"),
                        "严重度": i.get("severity"),
                        "AI 分类": i.get("ai_security_category"),
                        "产品": ", ".join((i.get("products") or [])[:3]),
                        "POC": i.get("poc_count"),
                        "论文": i.get("paper_count"),
                    }
                    for i in items
                ]
            ),
            use_container_width=True,
            hide_index=True,
        )

    cve_id = st.text_input("查看某个 CVE 的完整档案（含 POC / 论文 / 资产 / 攻击链）", "")
    if cve_id:
        detail = api_get(f"/api/cves/{cve_id.strip().upper()}/detail")
        if detail:
            st.subheader(detail["cve"]["cve_id"])
            st.markdown(detail["cve"].get("description") or "")
            for section, key in (
                ("POC 验证代码", "pocs"),
                ("相关论文", "papers"),
                ("受影响资产", "assets"),
                ("攻击链", "attack_chains"),
            ):
                rows = detail.get(key) or []
                st.markdown(f"**{section}**（{len(rows)}）")
                if rows:
                    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
                else:
                    st.caption("无")


# ================================================================ 页面：运行轨迹

def page_runs() -> None:
    st.header("🧭 Agent 运行轨迹")
    data = api_get("/api/runs", page=1, page_size=50)
    if not data:
        return
    items = data.get("items") or []
    if not items:
        st.info("还没有问答记录")
        return

    st.dataframe(
        pd.DataFrame(
            [
                {
                    "时间": (i.get("created_at") or "")[:19],
                    "问题": (i.get("question") or "")[:60],
                    "意图": i.get("intent"),
                    "状态": i.get("status"),
                    "置信度": i.get("confidence"),
                    "耗时(ms)": i.get("latency_ms"),
                    "会话": (i.get("thread_id") or "")[:12],
                }
                for i in items
            ]
        ),
        use_container_width=True,
        hide_index=True,
    )

    run_id = st.text_input("查看某次运行的完整轨迹（run_id）", "")
    if run_id:
        detail = api_get(f"/api/runs/{run_id.strip()}")
        if detail:
            st.markdown(f"**问题**：{detail.get('question')}")
            st.markdown(f"**计划**：{json.dumps(detail.get('plan'), ensure_ascii=False)}")
            st.markdown("**步骤**")
            for s in detail.get("steps") or []:
                st.markdown(
                    f"`{s.get('latency_ms', 0):>5} ms` **{s.get('agent')}** — {s.get('summary')}"
                )
            with st.expander("原始 JSON"):
                st.json(detail)


# ================================================================ 侧边栏

def sidebar() -> str:
    st.sidebar.title("🛡️ AI 安全情报")
    st.sidebar.caption("多智能体知识情报系统 · 比赛版")
    page = st.sidebar.radio(
        "导航",
        ["💬 情报问答", "📊 情报概览", "🐞 漏洞库", "🧭 运行轨迹"],
        label_visibility="collapsed",
    )

    st.sidebar.divider()
    ready = api_get("/readyz")
    if ready:
        status = ready.get("status", "?")
        icon = "🟢" if status == "ok" else "🟡"
        st.sidebar.markdown(f"{icon} 后端状态：`{status}`")
        with st.sidebar.expander("依赖检查"):
            st.json(ready.get("checks", {}))
    else:
        st.sidebar.error("后端未连接")

    st.sidebar.divider()
    st.sidebar.caption(f"API: {API}")
    if st.sidebar.button("重置会话"):
        st.session_state.pop("thread_id", None)
        st.session_state.pop("history", None)
        st.rerun()
    return page


def main() -> None:
    page = sidebar()
    if page == "💬 情报问答":
        page_qa()
    elif page == "📊 情报概览":
        page_overview()
    elif page == "🐞 漏洞库":
        page_cves()
    else:
        page_runs()


main()

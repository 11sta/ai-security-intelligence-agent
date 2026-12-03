"""Streamlit 演示前端。

运行：streamlit run web/streamlit_app.py
依赖后端：uvicorn app.main:app  (http://localhost:8000)
"""

from __future__ import annotations

import json
import os
import uuid

import altair as alt
import httpx
import pandas as pd
import streamlit as st

API = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
TIMEOUT = httpx.Timeout(180.0, connect=10.0)

_ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
_LOGO = os.path.join(_ASSETS, "logo.svg")
_LOGO_TEXT = os.path.join(_ASSETS, "logo_text.svg")

st.set_page_config(
    page_title="AI 安全知识情报系统",
    page_icon=_LOGO if os.path.exists(_LOGO) else None,
    layout="wide",
    initial_sidebar_state="expanded",
)

AGENT_LABELS = {
    "supervisor": "Supervisor · 调度",
    "monitor_agent": "MonitorAgent · 监测",
    "enrichment_agent": "EnrichmentAgent · 富化",
    "qa_agent": "QAAgent · 检索",
    "critic_agent": "CriticAgent · 核查",
    "tool_executor": "工具执行",
    "synthesizer": "定稿",
    "fallback": "降级收口",
    "finalize": "落库",
}

AGENT_COLORS = {
    "supervisor": "#7C3AED",
    "monitor_agent": "#0EA5E9",
    "enrichment_agent": "#F59E0B",
    "qa_agent": "#E5484D",
    "critic_agent": "#10B981",
    "tool_executor": "#6366F1",
    "synthesizer": "#64748B",
    "fallback": "#F76B15",
    "finalize": "#8B8D91",
}


# ================================================================ 视觉层

_SEV_COLORS = {
    "critical": "#1D4ED8",
    "high": "#3B82F6",
    "medium": "#60A5FA",
    "low": "#93C5FD",
    "unknown": "#94A3B8",
}
_STATUS_COLORS = {"succeeded": "#46A758", "degraded": "#F76B15", "failed": "#E5484D"}
_CHART_COLOR = "#3B82F6"

_CSS = """
<style>
.block-container { padding-top: 2rem; }
[data-testid="stMetric"] {
    background: #FFFFFF; border: 1px solid #E8E9EB; border-radius: 10px;
    padding: 14px 16px; box-shadow: 0 1px 2px rgba(0,0,0,.04);
}
[data-testid="stMetricLabel"] { font-size: 0.8rem; color: #6B7075; }
[data-testid="stMetricValue"] { font-size: 1.6rem; font-weight: 650; }
.badge {
    display: inline-block; padding: 1px 10px; border-radius: 999px;
    font-size: 0.78rem; font-weight: 600; color: #fff;
}
.section-gap { margin-top: 1.2rem; }
.page-header {
    display: flex; align-items: center; gap: 14px;
    padding-bottom: 12px; margin-bottom: 18px;
    border-bottom: 1px solid #E8E9EB;
}
.ph-icon {
    display: inline-flex; align-items: center; justify-content: center;
    width: 40px; height: 40px; border-radius: 10px;
    background: #FDECEB; color: #E5484D; flex: none;
}
.ph-title { font-size: 1.45rem; font-weight: 700; color: #1A1D21; line-height: 1.2; }
.ph-sub { font-size: 0.85rem; color: #6B7075; margin-top: 2px; }
.agent-dot {
    display: inline-block; width: 9px; height: 9px; border-radius: 50%;
    margin-right: 8px; vertical-align: 1px;
}
.topbar-status { text-align: right; font-size: 0.85rem; color: #6B7075; padding-top: 6px; }
.status-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 7px; }
.topbar-rule { border-bottom: 1px solid #E8E9EB; margin: 2px 0 16px; }

/* 采集源健康度卡片 */
.src-card {
    background: #FFFFFF; border: 1px solid #E8E9EB; border-radius: 10px;
    padding: 12px 14px; margin-bottom: 12px; min-height: 112px;
    display: flex; flex-direction: column;
}
.src-name { font-weight: 600; font-size: 0.9rem; color: #1A1D21; line-height: 1.35; }
.src-cat { font-size: 0.76rem; color: #8B8D91; margin: 3px 0 0; }
.src-foot {
    display: flex; align-items: center; justify-content: space-between;
    gap: 8px; margin-top: auto; padding-top: 10px;
}
.src-meta { font-size: 0.75rem; color: #8B8D91; white-space: nowrap; }

/* ── 深色侧边栏（管理后台风格） ── */
section[data-testid="stSidebar"] > div:first-child { background: #1E2746; }
section[data-testid="stSidebar"] p, section[data-testid="stSidebar"] span { color: #C7CDDE; }
section[data-testid="stSidebar"] hr { border-color: rgba(255,255,255,.12); }
[data-testid="stSidebarNavSectionHeader"] span {
    color: #7E86A8 !important; font-size: 0.72rem; letter-spacing: 0.1em;
}
[data-testid="stSidebarNav"] a { border-radius: 8px; margin: 1px 6px; }
[data-testid="stSidebarNav"] a:hover { background: rgba(255,255,255,.07); }
[data-testid="stSidebarNav"] a[aria-current="page"] {
    background: rgba(97,117,255,.30); box-shadow: inset 3px 0 0 #6175FF;
}
[data-testid="stSidebarNav"] a[aria-current="page"] span { color: #FFFFFF; }

/* 侧边栏收起后，把顶栏的展开按钮(>>)移到 Logo 左侧（最左端） */
[data-testid="stHeader"] div:has(> [data-testid="stExpandSidebarButton"]) {
    order: -1;
    margin-left: 0 !important;
    margin-right: 0.4rem;
}
/* 收起态顶栏不再重复显示 Logo（展开时侧边栏内 Logo 不受影响） */
[data-testid="stHeaderLogo"] { display: none !important; }
</style>
"""

_ICONS = {
    "chat": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "chart": '<line x1="4" y1="20" x2="20" y2="20"/><line x1="7" y1="20" x2="7" y2="13"/><line x1="12" y1="20" x2="12" y2="6"/><line x1="17" y1="20" x2="17" y2="10"/>',
    "bug": '<rect x="8" y="8" width="8" height="9" rx="4"/><path d="M12 3v5M4 12h4M16 12h4M6 19l2.6-2.6M18 19l-2.6-2.6M6 6l2.6 2.6M18 6l-2.6 2.6"/>',
    "route": '<circle cx="6" cy="5" r="2.4"/><circle cx="6" cy="19" r="2.4"/><circle cx="18" cy="9" r="2.4"/><path d="M6 7.4v9.2M6 15.5c5.5 0 8.4-1.8 9.6-4.2"/>',
    "wrench": '<path d="M14.5 6.5a4.2 4.2 0 0 0-5.8 5.3L4 16.5 7.5 20l4.7-4.7a4.2 4.2 0 0 0 5.3-5.8l-2.7 2.7-2.2-.6-.6-2.2 2.5-2.9z"/>',
    "bulb": '<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4.2 10.3c.8.7 1.2 1.6 1.2 2.7h6c0-1.1.4-2 1.2-2.7A6 6 0 0 0 12 3z"/>',
    "shield": '<path d="M12 2.5 19.5 6v5.6c0 4.6-3.2 8-7.5 9.4-4.3-1.4-7.5-4.8-7.5-9.4V6L12 2.5z"/>',
    "open_new": '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
    "activity": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "sliders": '<line x1="21" y1="4" x2="14" y2="4"/><line x1="10" y1="4" x2="3" y2="4"/><line x1="21" y1="12" x2="12" y2="12"/><line x1="8" y1="12" x2="3" y2="12"/><line x1="21" y1="20" x2="16" y2="20"/><line x1="12" y1="20" x2="3" y2="20"/><line x1="14" y1="2" x2="14" y2="6"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="16" y1="18" x2="16" y2="22"/>',
}


def inject_css() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)


def icon(name: str, size: int = 20) -> str:
    path = _ICONS.get(name, "")
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" '
        f'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round">{path}</svg>'
    )


def page_header(icon_name: str, title: str, subtitle: str = "") -> None:
    sub = f'<div class="ph-sub">{subtitle}</div>' if subtitle else ""
    st.markdown(
        f'<div class="page-header"><span class="ph-icon">{icon(icon_name, 22)}</span>'
        f'<div><div class="ph-title">{title}</div>{sub}</div></div>',
        unsafe_allow_html=True,
    )


def agent_dot(agent: str) -> str:
    color = AGENT_COLORS.get(agent, "#8B8D91")
    return f'<span class="agent-dot" style="background:{color}"></span>'


def badge(text: str, color: str) -> str:
    return f'<span class="badge" style="background:{color}">{text}</span>'


def sev_badge(severity: str | None) -> str:
    sev = (severity or "unknown").lower()
    return badge(sev, _SEV_COLORS.get(sev, _SEV_COLORS["unknown"]))


def status_badge(status: str | None) -> str:
    s = (status or "?").lower()
    return badge(s, _STATUS_COLORS.get(s, "#8B8D91"))


def _wrap_label(text: str, width: int = 18) -> str:
    """轴标签折行：斜杠处断开（换行替代斜杠），超宽段落按宽度硬切。"""
    lines = []
    for seg in str(text).replace("/", "\n").split("\n"):
        seg = seg.strip()
        while len(seg) > width:
            lines.append(seg[:width])
            seg = seg[width:]
        if seg:
            lines.append(seg)
    return "\n".join(lines)


def bar(df: pd.DataFrame, x: str, y: str, color_map: dict[str, str] | None = None) -> None:
    """语义配色柱状图（altair 随 streamlit 内置，零新依赖）。"""
    if color_map:
        scale = alt.Scale(domain=list(color_map), range=list(color_map.values()))
        color = alt.Color(x, scale=scale, legend=None)
    else:
        color = alt.value(_CHART_COLOR)
    df = df.copy()
    df[x] = df[x].astype(str).apply(_wrap_label)
    base = alt.Chart(df).encode(
        x=alt.X(x, sort="-y", title=None, axis=alt.Axis(labelAngle=0)),
        y=alt.Y(y, title=None),
        color=color,
    )
    bars = base.mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
    labels = base.mark_text(dy=-8, fontSize=12, fontWeight=600).encode(
        text=alt.Text(y, format=".0f")
    )
    chart = (bars + labels).properties(height=270)
    st.altair_chart(chart, use_container_width=True)


# ================================================================ API 客户端

@st.cache_data(ttl=20, show_spinner=False)
def _cached_get(path: str, params_key: tuple | None):
    resp = httpx.get(
        f"{API}{path}", params=dict(params_key) if params_key else None, timeout=TIMEOUT
    )
    resp.raise_for_status()
    return resp.json()


def _invalidate_api_cache() -> None:
    """写操作（提问/删除会话等）后调用，避免列表页读到过期缓存。"""
    _cached_get.clear()


def api_get(path: str, **params):
    params_key = tuple(sorted((k, str(v)) for k, v in params.items() if v is not None)) or None
    try:
        return _cached_get(path, params_key)
    except Exception as exc:  # noqa: BLE001
        st.error(f"请求 {path} 失败：{exc}")
        return None


def api_post(path: str, payload: dict | None = None, **params):
    try:
        resp = httpx.post(f"{API}{path}", json=payload, params=params or None, timeout=TIMEOUT)
        resp.raise_for_status()
        _invalidate_api_cache()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        st.error(f"请求 {path} 失败：{exc}")
        return None


def api_delete(path: str):
    try:
        resp = httpx.delete(f"{API}{path}", timeout=TIMEOUT)
        resp.raise_for_status()
        _invalidate_api_cache()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        st.error(f"请求 {path} 失败：{exc}")
        return None


# ================================================================ 顶部 Header 栏

@st.cache_data(ttl=20, show_spinner=False)
def _fetch_ready() -> dict | None:
    try:
        resp = httpx.get(f"{API}/readyz", timeout=5.0)
        return resp.json()
    except Exception:  # noqa: BLE001
        return None


def _reset_state() -> None:
    st.session_state.clear()
    st.cache_data.clear()


def render_top_bar() -> None:
    """主内容区顶部栏：后端状态圆点 + 重置按钮。"""
    _, status_col, btn_col = st.columns([6, 1.5, 2.5], vertical_alignment="center")
    ready = _fetch_ready()
    if ready is None:
        color, text = "#E5484D", "后端未连接"
    elif ready.get("status") == "ok":
        color, text = "#46A758", "后端正常"
    else:
        color, text = "#F76B15", "后端降级"
    status_col.markdown(
        f'<div class="topbar-status"><span class="status-dot" style="background:{color}"></span>{text}</div>',
        unsafe_allow_html=True,
    )
    btn_col.button(
        "清除页面缓存",
        icon=":material/refresh:",
        help="清空本地缓存与界面状态",
        on_click=_reset_state,
        use_container_width=True,
    )
    st.markdown('<div class="topbar-rule"></div>', unsafe_allow_html=True)


def _with_top_bar(fn):
    def _wrapped() -> None:
        render_top_bar()
        fn()

    return _wrapped


# ================================================================ 页面：首页

def page_home() -> None:
    page_header("shield", "AI 安全知识情报系统", "情报监测 · 情报富化 · 情报问答 —— 多智能体知识情报平台")

    stats = api_get("/api/stats") or {}
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("情报文档", stats.get("documents", 0))
    c2.metric("CVE 档案", stats.get("cves", 0))
    c3.metric("已建索引", stats.get("documents_indexed", 0))
    c4.metric("知识块", stats.get("chunks", 0))

    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
    st.subheader("功能入口")
    e1, e2, e3 = st.columns(3)
    with e1, st.container(border=True):
        st.markdown("**情报概览**")
        st.caption("知识库规模、分布与采集源健康度")
        st.page_link(PAGE_OVERVIEW, label="进入概览", icon=":material/dashboard:")
    with e2, st.container(border=True):
        st.markdown("**漏洞库**")
        st.caption("CVE 档案：CVSS、POC、论文、受影响资产与攻击链")
        st.page_link(PAGE_CVES, label="进入漏洞库", icon=":material/bug_report:")
    with e3, st.container(border=True):
        st.markdown("**情报问答**")
        st.caption("多智能体协作问答（内置实时问答页）")
        st.page_link(PAGE_QA, label="打开问答页面", icon=":material/chat:")


# ================================================================ 页面：情报问答

def _stream_qa_events(question: str, thread_id: str):
    """消费 /api/qa/stream，逐条产出 SSE 事件。"""
    url = f"{API}/api/qa/stream"
    payload = {
        "question": question,
        "thread_id": thread_id,
        "top_k": 8,
        "ai_security_only": False,
    }
    with httpx.stream("POST", url, json=payload, timeout=TIMEOUT) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():
            if not line or not line.startswith("data:"):
                continue
            try:
                yield json.loads(line[len("data:"):].strip())
            except Exception:  # noqa: BLE001
                continue


def _render_qa_live(events: list) -> str:
    """把已收到的事件渲染成实时步骤时间线。"""
    lines = []
    for e in events:
        t = e.get("type")
        if t == "plan":
            for p in e.get("plan", []):
                agent = AGENT_LABELS.get(p.get("agent"), p.get("agent", "?"))
                lines.append(f"- 📋 **{agent}**：{p.get('objective', '')}")
        elif t == "step":
            s = e.get("step", {})
            agent = AGENT_LABELS.get(s.get("agent"), s.get("agent", "?"))
            deg = " ⚠️降级" if s.get("degraded") else ""
            lines.append(f"- 🧠 **{agent}**：{s.get('summary', '')}{deg}")
        elif t == "tool":
            tool = e.get("tool", {})
            ok = "✅" if tool.get("status") == "ok" else "❌"
            lines.append(f"- {ok} 工具 `{tool.get('tool_name', '')}`")
        elif t == "review":
            v = e.get("review", {})
            lines.append(f"- 🔍 **Critic**：{v.get('verdict', '')}")
        elif t == "degraded":
            lines.append("- ⚠️ 降级：" + "、".join(e.get("reasons", [])))
    return "\n".join(lines)


def page_qa() -> None:
    page_header("chat", "情报问答", "多智能体协作问答（实时步骤时间线 / 引用溯源 / 追问建议）")

    if "qa_messages" not in st.session_state:
        st.session_state.qa_messages = []
    if "qa_thread_id" not in st.session_state:
        st.session_state.qa_thread_id = f"chat-{uuid.uuid4().hex[:12]}"

    if st.button("清空会话", icon=":material/refresh:", key="qa_clear"):
        st.session_state.qa_messages = []
        st.session_state.qa_thread_id = f"chat-{uuid.uuid4().hex[:12]}"
        st.rerun()

    for m in st.session_state.qa_messages:
        with st.chat_message(m["role"]):
            st.markdown(m["content"])

    question = st.chat_input("输入你的安全问题，例如：最近有哪些 AI 框架的高危漏洞？")
    if not question:
        return

    st.session_state.qa_messages.append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.markdown(question)

    answer_text = "（无回答）"
    with st.chat_message("assistant"):
        status_ph = st.empty()
        events: list[dict] = []
        final = None
        try:
            for event in _stream_qa_events(question, st.session_state.qa_thread_id):
                events.append(event)
                if event.get("type") == "final":
                    final = event.get("result", {})
                status_ph.markdown(_render_qa_live(events) or "_执行中…_")
        except Exception as exc:  # noqa: BLE001
            status_ph.error(f"问答请求失败：{exc}")
        _invalidate_api_cache()  # 本次问答已写入 agent_runs，清掉列表页缓存

        if final:
            status_ph.empty()
            answer_text = final.get("answer") or "（无回答）"
            st.markdown(answer_text)
            st.caption(
                f"状态 {final.get('status')} · 置信度 {(final.get('confidence') or 0):.0%}"
                f" · 耗时 {final.get('latency_ms', 0)}ms"
            )
            citations = final.get("citations") or []
            if citations:
                with st.expander(f"引用溯源（{len(citations)} 条）", expanded=False):
                    for c in citations:
                        st.markdown(f"**[{c.get('index')}] {c.get('title', '')}**")
                        st.caption(f"{c.get('source_name', '')} · {c.get('url', '')}")
                        if c.get("quote"):
                            st.markdown(f"> {c.get('quote', '')[:300]}")
            followups = final.get("suggested_followups") or []
            if followups:
                st.caption("追问建议：" + " ｜ ".join(followups))
            with st.expander("查看执行过程", expanded=False):
                st.markdown(_render_qa_live(events) or "_无_")

    st.session_state.qa_messages.append({"role": "assistant", "content": answer_text})


# ================================================================ 页面：数据概览

def page_overview() -> None:
    page_header("chart", "情报概览", "知识库规模、分布与采集源健康度")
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

    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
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
            )
            bar(df, "分类", "数量")
        else:
            st.info("暂无数据")

        st.subheader("严重度分布")
        sev = stats.get("by_severity") or {}
        if sev:
            df = pd.DataFrame({"严重度": list(sev), "数量": list(sev.values())})
            bar(df, "严重度", "数量", color_map=_SEV_COLORS)

    with right:
        st.subheader("数据源分布")
        src = stats.get("by_source") or {}
        if src:
            bar(pd.DataFrame({"来源": list(src), "数量": list(src.values())}), "来源", "数量")

        st.subheader("文档类型分布")
        dt = stats.get("by_doc_type") or {}
        if dt:
            bar(pd.DataFrame({"类型": list(dt), "数量": list(dt.values())}), "类型", "数量")

    st.divider()
    st.subheader("采集源健康度")
    sources = api_get("/api/sources") or []
    if sources:
        ok = sum(1 for s in sources if (s.get("last_status") or "").lower() in ("ok", "success"))
        failed = sum(1 for s in sources if (s.get("last_status") or "").lower() == "failed")
        st.caption(f"共 {len(sources)} 个采集源 · 正常 {ok} · 失败 {failed} · 未运行 {len(sources) - ok - failed}")

        cols = st.columns(3)
        for i, s in enumerate(sources):
            status = (s.get("last_status") or "").lower()
            if status in ("ok", "success"):
                color, label = "#46A758", "正常"
            elif status == "failed":
                color, label = "#E5484D", "失败"
            else:
                color, label = "#8B8D91", "未运行"
            if not s.get("enabled", True):
                color, label = "#B47818", "已停用"
            with cols[i % 3]:
                st.markdown(
                    f'<div class="src-card">'
                    f'<div class="src-name">{s.get("name") or "?"}</div>'
                    f'<div class="src-cat">{s.get("category") or "未分类"}</div>'
                    f'<div class="src-foot">{badge(label, color)}'
                    f'<span class="src-meta">文档 {s.get("doc_count", 0)} · 连续失败 {s.get("consecutive_failures", 0)}</span>'
                    f"</div></div>",
                    unsafe_allow_html=True,
                )
    else:
        st.info("尚未配置情报源（由采集流水线写入 sources 表）")


# ================================================================ 页面：漏洞库

def page_cves() -> None:
    page_header("bug", "漏洞库", "CVE 档案：CVSS 评分、POC、论文、受影响资产与攻击链")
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
                        "EPSS": i.get("epss_score"),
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
            column_config={
                "CVSS": st.column_config.ProgressColumn(
                    "CVSS", min_value=0, max_value=10, format="%.1f"
                ),
                "EPSS": st.column_config.NumberColumn("EPSS", format="%.5f"),
                "POC": st.column_config.NumberColumn("POC", format="%d"),
                "论文": st.column_config.NumberColumn("论文", format="%d"),
            },
        )

    cve_id = st.text_input("查看某个 CVE 的完整档案（含 POC / 论文 / 资产 / 攻击链）", "")
    if cve_id:
        detail = api_get(f"/api/cves/{cve_id.strip().upper()}/detail")
        if detail:
            cve = detail["cve"]
            st.markdown(
                f"### {cve['cve_id']} {sev_badge(cve.get('severity'))}",
                unsafe_allow_html=True,
            )
            if cve.get("cvss_score") is not None:
                st.markdown(f"**CVSS {cve['cvss_score']}** · {cve.get('cvss_vector') or ''}")
            if cve.get("epss_score") is not None:
                st.markdown(
                    f"**EPSS {cve['epss_score']}**"
                    f"（模型 {cve.get('epss_model_version') or '未知'} 快照日 {cve.get('epss_score_date')}）"
                    f"{' 百分位 ' + str(cve['epss_percentile']) if cve.get('epss_percentile') is not None else ''}"
                )
            elif cve.get("epss_checked_at") is not None:
                st.markdown(f"**EPSS** 已查验但快照无此 CVE 分数")
            st.markdown(cve.get("description") or "")

            sections = [
                ("POC 验证代码", "pocs"),
                ("相关论文", "papers"),
                ("受影响资产", "assets"),
                ("攻击链", "attack_chains"),
            ]
            tabs = st.tabs([f"{name}（{len(detail.get(key) or [])}）" for name, key in sections])
            for tab, (name, key) in zip(tabs, sections):
                with tab:
                    rows = detail.get(key) or []
                    if rows:
                        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
                    else:
                        st.caption("暂无数据")


# ================================================================ 页面：运行轨迹

def page_runs() -> None:
    page_header("route", "Agent 运行轨迹", "每次问答的完整执行记录：计划、步骤、工具调用与评审")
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
                    "运行ID": (i.get("run_id") or "")[:18],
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
        column_config={
            "置信度": st.column_config.ProgressColumn("置信度", min_value=0, max_value=1, format="%.0%%"),
            "耗时(ms)": st.column_config.NumberColumn("耗时(ms)", format="%d"),
        },
    )

    st.caption("状态图例：" + " ".join(
        status_badge(s) for s in ("succeeded", "degraded", "failed")
    ), unsafe_allow_html=True)

    # 用下拉选择代替手输 run_id：避免把「会话」列的 thread_id（chat-xxx）误当成 run_id
    run_options = {
        f"{i.get('run_id')} · {(i.get('question') or '')[:40]}": i.get("run_id") or ""
        for i in items
    }
    selected = st.selectbox("选择一次运行查看完整轨迹", list(run_options))
    if selected:
        detail = api_get(f"/api/runs/{run_options[selected]}")
        if detail:
            st.markdown(
                f"**问题**：{detail.get('question')} ｜ 状态：{status_badge(detail.get('status'))}",
                unsafe_allow_html=True,
            )
            with st.expander("计划", expanded=False):
                st.json(detail.get("plan") or [])
            st.markdown("**步骤时间线**")
            for s in detail.get("steps") or []:
                label = AGENT_LABELS.get(s.get("agent", ""), s.get("agent", "?"))
                flag = ' <span class="badge" style="background:#F76B15">已降级</span>' if s.get("degraded") else ""
                st.markdown(
                    f"`{s.get('latency_ms', 0):>6} ms`  {agent_dot(s.get('agent', ''))}{label}{flag} — {s.get('summary')}",
                    unsafe_allow_html=True,
                )
            with st.expander("原始 JSON"):
                st.json(detail)


# ================================================================ 页面：会话管理

def _pagination_bar(key: str, total: int, page_size: int, unit: str = "条") -> None:
    """一行分页控件：上一页 / 下一页 / 页码显示 / 跳转页码（数字框）。"""
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = int(st.session_state.get(key, 1))
    page = max(1, min(page, total_pages))
    st.session_state[key] = page
    jump_key = f"{key}__jump"

    p1, p2, p3, p4 = st.columns([0.7, 0.7, 1.7, 1.1], vertical_alignment="center")
    if p1.button("上一页", key=f"{key}__prev", disabled=page <= 1, use_container_width=True):
        st.session_state[key] = page - 1
        st.session_state[jump_key] = page - 1
        st.rerun()
    if p2.button("下一页", key=f"{key}__next", disabled=page >= total_pages, use_container_width=True):
        st.session_state[key] = page + 1
        st.session_state[jump_key] = page + 1
        st.rerun()
    p3.markdown(f"第 {page}/{total_pages} 页 · 共 {total} {unit}")
    with p4:
        j1, j2 = st.columns([0.9, 1.1], vertical_alignment="center")
        j1.markdown("跳转页码")
        jump = j2.number_input(
            "", key=jump_key, min_value=1, max_value=total_pages, value=page, step=1,
            label_visibility="collapsed",
        )
    if jump != page:
        st.session_state[key] = jump
        st.rerun()


@st.dialog("确认删除会话")
def _delete_session_dialog(tid: str, title: str) -> None:
    st.warning(f"将删除会话「{(title or '(无标题)')[:40]}」的全部轮次，不可恢复。")
    c1, c2 = st.columns(2)
    if c1.button("确认删除", type="primary", use_container_width=True):
        resp = api_delete(f"/api/sessions/{tid}")
        if resp is not None:
            st.session_state["_sessions_flash"] = f"已删除会话（{resp.get('deleted', 0)} 条轮次）"
            st.rerun(scope="app")
    if c2.button("取消", use_container_width=True):
        st.rerun(scope="app")


def page_sessions() -> None:
    page_header("chat", "会话管理", "按会话分组浏览历史问答，可继续追问（沿用上下文记忆）")

    if msg := st.session_state.pop("_sessions_flash", None):
        st.success(msg)

    if "sessions_page" not in st.session_state:
        st.session_state.sessions_page = 1

    page = int(st.session_state.sessions_page)
    data = api_get("/api/sessions", page=page, page_size=5)
    if not data:
        return
    sessions = data.get("items") or []
    total = (data.get("meta") or {}).get("total", 0)
    total_pages = max(1, (total + 4) // 5)

    if not sessions and total > 0:
        st.session_state.sessions_page = total_pages
        st.rerun()

    if not sessions:
        st.info("暂无会话记录。进行问答后会自动按 thread_id 生成会话。")
        return

    cols = [4.5, 0.8, 1.3, 1.8, 0.9]
    head = st.columns(cols, vertical_alignment="center")
    head[0].markdown("**首问**")
    head[1].markdown("**轮次**")
    head[2].markdown("**最近状态**")
    head[3].markdown("**最近活跃**")
    head[4].markdown("**操作**")
    st.markdown('<hr style="margin:0.2rem 0 0.5rem">', unsafe_allow_html=True)

    for s in sessions:
        tid = s["thread_id"]
        row = st.columns(cols, vertical_alignment="center")
        row[0].markdown((s.get("title") or "")[:40] or "(无标题)")
        row[1].markdown(str(s.get("run_count", 0)))
        row[2].markdown(str(s.get("last_status") or ""))
        row[3].markdown((s.get("last_at") or "")[:19])
        if row[4].button("删除", key=f"del_row_{tid}", help="删除该会话的全部轮次"):
            _delete_session_dialog(tid, s.get("title") or "")

    _pagination_bar("sessions_page", total, 5)

    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)
    keyword = st.text_input("首问关键词查询", "")

    kw = keyword.strip()
    if not kw:
        st.caption("输入首问关键词，查询某条会话的详情")
        return

    matched_data = api_get("/api/sessions", page=1, page_size=200, q=kw)
    matched = (matched_data or {}).get("items") or []
    if not matched:
        st.info("无匹配的会话")
        return

    # 每条详情都是一次 HTTP 请求，最多自动展开前 5 条，避免 N+1 拖慢页面
    if len(matched) > 5:
        st.caption(f"匹配到 {len(matched)} 条会话，仅显示前 5 条；请用更精确的关键词缩小范围")
        matched = matched[:5]

    for s in matched:
        tid = s["thread_id"]
        with st.container(border=True):
            st.markdown(f"**{s.get('title')}**　·　轮次 {s.get('run_count', 0)}")
            detail = api_get(f"/api/sessions/{tid}")
            runs = (detail or {}).get("items") or []
            if not runs:
                st.caption("（无轮次）")
                continue

            run_page = int(st.session_state.get(f"run_{tid}", 1))
            run_total_pages = max(1, (len(runs) + 1) // 2)
            run_page = max(1, min(run_page, run_total_pages))
            st.session_state[f"run_{tid}"] = run_page
            page_runs = runs[(run_page - 1) * 2 : run_page * 2]

            for r in page_runs:
                st.markdown(f"**问**：{r['question']}")
                with st.expander("查看回答", expanded=False):
                    st.markdown(r.get("answer") or "（无回答）")
                st.caption(f"{(r.get('created_at') or '')[:19]} · {r.get('status')} · {r.get('latency_ms')} ms")

            _pagination_bar(f"run_{tid}", len(runs), 2, unit="轮")

            followup = st.text_input("继续追问（沿用该会话上下文）", key=f"followup_{tid}")
            if st.button("发送追问", key=f"send_{tid}"):
                q = followup.strip()
                if q:
                    resp = api_post("/api/qa", {"question": q, "thread_id": tid})
                    if resp:
                        st.markdown("**回答**")
                        st.markdown(resp.get("answer") or "（无回答）")
                        st.caption(f"run_id: {resp.get('run_id')} · status: {resp.get('status')}")

            if st.session_state.get(f"del_armed_{tid}"):
                st.warning("将删除该会话的全部轮次，不可恢复。确认删除？")
                d1, d2 = st.columns(2)
                if d1.button("确认删除", key=f"del_yes_{tid}", type="primary", use_container_width=True):
                    st.session_state[f"del_armed_{tid}"] = False
                    resp = api_delete(f"/api/sessions/{tid}")
                    if resp is not None:
                        st.success(f"已删除会话（{resp.get('deleted', 0)} 条轮次）")
                        st.rerun()
                if d2.button("取消", key=f"del_no_{tid}", use_container_width=True):
                    st.session_state[f"del_armed_{tid}"] = False
                    st.rerun()
            elif st.button("删除该会话", key=f"del_{tid}", icon=":material/delete:"):
                st.session_state[f"del_armed_{tid}"] = True
                st.rerun()


# ================================================================ 页面：数据管理

_BROWSER_TABLES = {
    "情报文档": "/api/documents",
    "漏洞库 (CVE)": "/api/cves",
    "情报源": "/api/sources",
    "知识块": "/api/chunks",
    "POC": "/api/pocs",
    "论文": "/api/papers",
    "资产": "/api/assets",
    "受影响资产": "/api/affected-assets",
    "攻击链": "/api/attack-chains",
    "问答记录": "/api/runs",
    "反馈": "/api/feedback",
}


def _truncate(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, default=str)
    if isinstance(value, str) and len(value) > 200:
        value = value[:200] + "…"
    return value


def _visible_columns(item):
    """只展示到 lang 字段（含）为止的列；无 lang 字段的表保持原样。"""
    if "lang" in item:
        keys = list(item)
        return {k: item[k] for k in keys[: keys.index("lang") + 1]}
    return item


def page_browser() -> None:
    page_header("sliders", "数据管理", "只读浏览知识库各张表（数据由采集/富化链路写入）")
    c1, c2 = st.columns([1, 1])
    label = c1.selectbox("数据表", list(_BROWSER_TABLES))
    keyword = c2.text_input("关键词搜索", "")
    path = _BROWSER_TABLES[label]

    # 换表或换关键词时回到第 1 页
    key = (label, keyword)
    if st.session_state.get("browser_key") != key:
        st.session_state.browser_key = key
        st.session_state.browser_page = 1
    page = int(st.session_state.get("browser_page", 1))

    data = api_get(path, page=page, page_size=20, q=keyword or None)
    if data is None:
        return
    if isinstance(data, list):
        items = data
        total = len(data)
        paged = False
    else:
        items = data.get("items") or []
        total = (data.get("meta") or {}).get("total", len(items))
        paged = True

    st.caption(f"{label}：共 {total} 条（每页 20 条）")
    if not items:
        st.info("该表暂无数据（或关键词无匹配）")
        return

    rows = [{k: _truncate(v) for k, v in _visible_columns(it).items()} for it in items]
    st.dataframe(
        pd.DataFrame(rows),
        use_container_width=True,
        hide_index=True,
        height=(len(rows) + 1) * 35 + 3,
    )

    if paged and total > 20:
        total_pages = max(1, (total + 19) // 20)
        b1, b2, b3 = st.columns([1, 2, 1])
        if b1.button("← 上一页", disabled=(page <= 1), use_container_width=True):
            st.session_state.browser_page = max(1, page - 1)
            st.rerun()
        b2.markdown(
            f"<div style='text-align:center;padding-top:6px'>第 {page} / {total_pages} 页</div>",
            unsafe_allow_html=True,
        )
        if b3.button("下一页 →", disabled=(page >= total_pages), use_container_width=True):
            st.session_state.browser_page = min(total_pages, page + 1)
            st.rerun()


# ================================================================ 页面：依赖检查 / 系统设置

def page_deps() -> None:
    page_header("activity", "依赖检查", "后端就绪探针 /readyz 的实时结果")
    try:
        resp = httpx.get(f"{API}/readyz", timeout=10.0)
        ready = resp.json()
    except Exception as exc:  # noqa: BLE001
        st.error(f"无法连接后端（{API}）：{exc}")
        return

    status = ready.get("status", "?")
    color = "#46A758" if status == "ok" else "#F76B15"
    st.markdown(f"整体状态：{badge(status, color)} · 版本 `{ready.get('version', '?')}`", unsafe_allow_html=True)
    st.markdown('<div class="section-gap"></div>', unsafe_allow_html=True)

    for name, value in (ready.get("checks") or {}).items():
        v = str(value)
        if v.startswith("ok"):
            b = badge(v, "#46A758")
        elif v.startswith("error"):
            b = badge(v, "#E5484D")
        else:
            b = badge(v, "#6366F1")
        st.markdown(f"**{name}**　{b}", unsafe_allow_html=True)


def page_settings() -> None:
    page_header("sliders", "系统设置", "当前运行配置（只读；修改请编辑 .env 后重启服务）")
    checks = (_fetch_ready() or {}).get("checks") or {}
    rows = pd.DataFrame(
        [
            ("API 地址", API),
            ("LLM providers", str(checks.get("llm", "未知")).removeprefix("ok: ")),
            ("Embedding 后端", str(checks.get("embedding", "未知"))),
            ("Rerank 后端", str(checks.get("rerank", "未知"))),
        ],
        columns=["配置项", "当前值"],
    )
    st.dataframe(rows, use_container_width=True, hide_index=True)


# ================================================================ 导航与入口

PAGE_HOME = st.Page(
    _with_top_bar(page_home), title="首页", icon=":material/home:", url_path="home", default=True
)
PAGE_QA = st.Page(
    _with_top_bar(page_qa), title="情报问答", icon=":material/chat:", url_path="qa"
)
PAGE_OVERVIEW = st.Page(
    _with_top_bar(page_overview), title="情报概览", icon=":material/dashboard:", url_path="overview"
)
PAGE_CVES = st.Page(
    _with_top_bar(page_cves), title="漏洞库", icon=":material/bug_report:", url_path="cves"
)
PAGE_RUNS = st.Page(
    _with_top_bar(page_runs), title="运行轨迹", icon=":material/route:", url_path="runs"
)
PAGE_SESSIONS = st.Page(
    _with_top_bar(page_sessions), title="会话管理", icon=":material/history:", url_path="sessions"
)
PAGE_BROWSER = st.Page(
    _with_top_bar(page_browser), title="数据管理", icon=":material/storage:", url_path="browser"
)
PAGE_DEPS = st.Page(
    _with_top_bar(page_deps), title="依赖检查", icon=":material/health_and_safety:", url_path="deps"
)
PAGE_SETTINGS = st.Page(
    _with_top_bar(page_settings), title="系统设置", icon=":material/settings:", url_path="settings"
)

_NAV = {
    "": [PAGE_HOME],
    "情报中心": [PAGE_QA, PAGE_OVERVIEW, PAGE_CVES],
    "运行分析": [PAGE_RUNS, PAGE_SESSIONS],
    "系统管理": [PAGE_BROWSER, PAGE_DEPS, PAGE_SETTINGS],
}


def main() -> None:
    inject_css()
    st.logo(_LOGO_TEXT if os.path.exists(_LOGO_TEXT) else _LOGO, size="large")
    st.navigation(_NAV, position="sidebar", expanded=False).run()


main()

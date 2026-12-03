"""Agent 运行时：编译图 + 同步问答 + SSE 事件流。

SSE 事件设计：
    run_start → plan → step* → tool* → evidence* → review* → final
前端据此前置渲染"Agent 执行时间线"，等 final 到达时再展示完整回答。
（逐 token 流式需要把 LLM 换成 LangChain ChatModel，属 P1 优化项）
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import aclosing
from typing import Any

from sqlalchemy import select

from app.config import settings
from app.graph import build_graph, initial_state
from app.graph.state import IntelState
from app.logging import logger
from app.schemas import (
    AttackChainOut,
    Citation,
    CriticVerdict,
    PlanStep,
    QAResponse,
    RetrievalStats,
    RetrievedChunk,
    StepRecord,
    ToolCallRecord,
)
from shared.db import session_scope
from shared.models import AgentRun

HISTORY_TURNS = int(os.getenv("HISTORY_TURNS", "3"))


class AgentRuntime:
    def __init__(self) -> None:
        self.graph = build_graph()
        self._qa_cache: dict[str, tuple[float, dict]] = {}

    @property
    def _cache(self) -> dict[str, tuple[float, dict]]:
        # 测试会绕过 __init__ 构造 runtime，这里做惰性初始化
        return self.__dict__.setdefault("_qa_cache", {})

    # ------------------------------------------------------------ 答案缓存

    @staticmethod
    def _cache_key(question: str, top_k: int, doc_types: list[str] | None, ai_security_only: bool) -> str:
        normalized = " ".join((question or "").split()).lower()
        return f"{normalized}|k={top_k}|ai={ai_security_only}|types={','.join(sorted(doc_types or []))}"

    def _cache_lookup(self, key: str) -> dict[str, Any] | None:
        ttl = settings.qa_cache_ttl_seconds
        if ttl <= 0:
            return None
        hit = self._cache.get(key)
        if not hit:
            return None
        ts, payload = hit
        if time.monotonic() - ts > ttl:
            self._cache.pop(key, None)
            return None
        return dict(payload)

    def _cache_store(self, key: str, result: dict[str, Any]) -> None:
        if settings.qa_cache_ttl_seconds <= 0:
            return
        if result.get("status") != "succeeded" or result.get("degraded"):
            return
        self._cache[key] = (time.monotonic(), dict(result))

    # ------------------------------------------------------------ 历史上下文

    async def _history_messages(self, thread_id: str) -> list[Any]:
        """从 agent_runs 取该会话最近几轮，作为多轮对话上下文。"""
        from langchain_core.messages import AIMessage, HumanMessage

        try:
            async with session_scope() as session:
                rows = (
                    (
                        await session.execute(
                            select(AgentRun)
                            .where(AgentRun.thread_id == thread_id)
                            .order_by(AgentRun.created_at.desc())
                            .limit(HISTORY_TURNS)
                        )
                    )
                    .scalars()
                    .all()
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"加载会话历史失败: {exc}")
            return []

        messages: list[Any] = []
        for row in reversed(rows):
            if row.question:
                messages.append(HumanMessage(content=row.question))
            if row.answer:
                messages.append(AIMessage(content=row.answer[:1500]))
        return messages

    # ------------------------------------------------------------ 状态构造

    async def _prepare(
        self,
        question: str,
        *,
        thread_id: str | None,
        top_k: int,
        doc_types: list[str] | None,
        ai_security_only: bool,
    ) -> tuple[IntelState, dict, str, str]:
        session_id = thread_id or str(uuid.uuid4())
        run_id = str(uuid.uuid4())

        state = initial_state(
            run_id=run_id,
            thread_id=session_id,
            question=question,
            top_k=top_k,
            doc_types=doc_types,
            ai_security_only=ai_security_only,
        )
        history = await self._history_messages(session_id)
        if history:
            state["messages"] = history

        # 图线程用 run_id：每次运行状态隔离，避免 reducer 累积上一轮证据
        config = {"configurable": {"thread_id": run_id}, "recursion_limit": 60}
        return state, config, run_id, session_id

    # ------------------------------------------------------------ 同步问答

    async def ask(
        self,
        question: str,
        *,
        thread_id: str | None = None,
        top_k: int = 8,
        doc_types: list[str] | None = None,
        ai_security_only: bool = False,
    ) -> QAResponse:
        state, config, run_id, session_id = await self._prepare(
            question,
            thread_id=thread_id,
            top_k=top_k,
            doc_types=doc_types,
            ai_security_only=ai_security_only,
        )
        first_turn = not state.get("messages")
        cache_key = self._cache_key(question, top_k, doc_types, ai_security_only)
        if first_turn:
            cached = self._cache_lookup(cache_key)
            if cached:
                cached.update(run_id=run_id, thread_id=session_id, latency_ms=0)
                logger.info(f"问答缓存命中 run_id={run_id}")
                return QAResponse(**cached)
        try:
            async with asyncio.timeout(settings.agent_timeout_seconds):
                final = await self.graph.ainvoke(state, config=config)
        except Exception as exc:  # noqa: BLE001
            logger.exception(f"图执行失败 run_id={run_id}: {exc}")
            return self._error_response(run_id, session_id, question, exc)
        response = self._to_response(final or {})
        if first_turn:
            self._cache_store(cache_key, response.model_dump(mode="json"))
        return response

    # ------------------------------------------------------------ 流式问答

    async def astream(
        self,
        question: str,
        *,
        thread_id: str | None = None,
        top_k: int = 8,
        doc_types: list[str] | None = None,
        ai_security_only: bool = False,
    ) -> AsyncIterator[dict[str, Any]]:
        state, config, run_id, session_id = await self._prepare(
            question,
            thread_id=thread_id,
            top_k=top_k,
            doc_types=doc_types,
            ai_security_only=ai_security_only,
        )
        seq = 0

        def event(kind: str, **payload: Any) -> dict[str, Any]:
            nonlocal seq
            seq += 1
            return {"type": kind, "seq": seq, "run_id": run_id, "thread_id": session_id, **payload}

        first_turn = not state.get("messages")
        cache_key = self._cache_key(question, top_k, doc_types, ai_security_only)
        if first_turn:
            cached = self._cache_lookup(cache_key)
            if cached:
                cached.update(run_id=run_id, thread_id=session_id, latency_ms=0)
                logger.info(f"问答缓存命中 run_id={run_id}")
                yield event("run_start", question=question)
                # 回放缓存中的过程事件，保持前端时间线的完整性
                if cached.get("plan"):
                    yield event("plan", plan=cached["plan"])
                for step in cached.get("steps") or []:
                    yield event("step", step=step, node=step.get("agent"))
                for call in cached.get("tool_calls") or []:
                    yield event("tool", tool=call)
                if cached.get("critic_verdict"):
                    yield event("review", review=cached["critic_verdict"])
                yield event("final", result=cached)
                return

        yield event("run_start", question=question)

        try:
            deadline = asyncio.get_running_loop().time() + settings.agent_timeout_seconds
            async with aclosing(self._stream_updates(state, config, deadline)) as updates:
                async for chunk in updates:
                    for node, update in chunk.items():
                        if node == "__interrupt__" or not isinstance(update, dict):
                            continue
                        if update.get("plan"):
                            yield event("plan", plan=update["plan"])
                        for step in update.get("steps") or []:
                            yield event("step", step=step, node=node)
                        for call in update.get("tool_calls") or []:
                            yield event("tool", tool=call)
                        if update.get("evidence"):
                            yield event("evidence", count=len(update["evidence"]))
                        if update.get("critic_verdict"):
                            yield event("review", review=update["critic_verdict"])
                        if update.get("degradation_reasons"):
                            yield event("degraded", reasons=update["degradation_reasons"])
            async with asyncio.timeout_at(deadline):
                snapshot = await self.graph.aget_state(config)
            final_state = dict(snapshot.values or {})
            result_payload = self._to_response(final_state).model_dump(mode="json")
            if first_turn:
                self._cache_store(cache_key, result_payload)
            yield event("final", result=result_payload)
        except Exception as exc:  # noqa: BLE001
            logger.exception(f"流式执行失败 run_id={run_id}: {exc}")
            yield event("error", message=str(exc)[:500])
            yield event(
                "final",
                result=self._error_response(run_id, session_id, question, exc).model_dump(mode="json"),
            )

    async def _stream_updates(
        self, state: IntelState, config: dict, deadline: float
    ) -> AsyncGenerator[dict, None]:
        # Do not hold a timeout context across yield: it would cancel the SSE
        # consumer while it is sending an event. Keep one deadline for all reads.
        async with aclosing(self.graph.astream(state, config=config, stream_mode="updates")) as stream:
            while True:
                try:
                    async with asyncio.timeout_at(deadline):
                        chunk = await anext(stream)
                except StopAsyncIteration:
                    return
                yield chunk

    # ------------------------------------------------------------ 结果转换

    def _to_response(self, state: dict) -> QAResponse:
        evidence = [
            self._chunk(e)
            for e in (state.get("evidence") or [])
            if isinstance(e, dict) and e.get("evidence_type") not in {"structured_cve", "structured_record"}
        ]

        citations: list[Citation] = []
        for raw in state.get("citations") or []:
            try:
                citations.append(Citation(**raw))
            except Exception:  # noqa: BLE001
                continue

        plan = [PlanStep(**p) for p in (state.get("plan") or []) if isinstance(p, dict)]
        steps: list[StepRecord] = []
        for s in state.get("steps") or []:
            if not isinstance(s, dict):
                continue
            steps.append(
                StepRecord(
                    step_index=int(s.get("step_index") or len(steps)),
                    agent=str(s.get("agent") or "?"),
                    summary=str(s.get("summary") or ""),
                    latency_ms=int(s.get("latency_ms") or 0),
                    degraded=bool(s.get("degraded")),
                )
            )
        tool_calls = [ToolCallRecord(**t) for t in (state.get("tool_calls") or []) if isinstance(t, dict)]

        verdict = None
        if state.get("critic_verdict"):
            try:
                verdict = CriticVerdict(**state["critic_verdict"])
            except Exception:  # noqa: BLE001
                verdict = None

        chains = []
        for c in state.get("attack_chains") or []:
            try:
                chains.append(AttackChainOut(**c))
            except Exception:  # noqa: BLE001
                continue

        stats = None
        if state.get("retrieval_stats"):
            try:
                stats = RetrievalStats(**state["retrieval_stats"])
            except Exception:  # noqa: BLE001
                stats = None

        return QAResponse(
            run_id=str(state.get("run_id") or ""),
            thread_id=str(state.get("thread_id") or ""),
            status=str(state.get("status") or ("degraded" if state.get("degraded") else "succeeded")),
            intent=str(state.get("intent") or "unknown"),
            answer=str(state.get("final_answer") or ""),
            citations=citations,
            evidence=evidence,
            plan=plan,
            steps=steps,
            tool_calls=tool_calls,
            critic_verdict=verdict,
            attack_chains=chains,
            confidence=float(state.get("confidence") or 0.0),
            degraded=bool(state.get("degraded")),
            degradation_reasons=[str(r) for r in (state.get("degradation_reasons") or [])],
            retrieval_stats=stats,
            tokens=sum(int(s.get("tokens") or 0) for s in (state.get("steps") or []) if isinstance(s, dict)),
            latency_ms=int(state.get("latency_ms") or 0),
            suggested_followups=[str(q) for q in (state.get("suggested_followups") or [])],
        )

    @staticmethod
    def _chunk(raw: dict) -> RetrievedChunk:
        try:
            return RetrievedChunk(**raw)
        except Exception:  # noqa: BLE001
            return RetrievedChunk(
                chunk_id=str(raw.get("chunk_id") or ""),
                document_id=str(raw.get("document_id") or ""),
                text=str(raw.get("text") or ""),
                title=str(raw.get("title") or ""),
                url=str(raw.get("url") or ""),
            )

    @staticmethod
    def _error_response(run_id: str, thread_id: str, question: str, exc: Exception) -> QAResponse:
        timed_out = isinstance(exc, TimeoutError)
        return QAResponse(
            run_id=run_id,
            thread_id=thread_id,
            status="failed",
            intent="unknown",
            answer=(
                "问答执行超时，已停止等待本次回答。"
                if timed_out
                else f"系统执行异常：{type(exc).__name__}。请检查 LLM 配置与数据库连接。"
            ),
            degraded=True,
            degradation_reasons=["agent_timeout" if timed_out else f"runtime_error:{type(exc).__name__}"],
        )


_runtime: AgentRuntime | None = None


def get_runtime() -> AgentRuntime:
    global _runtime
    if _runtime is None:
        _runtime = AgentRuntime()
    return _runtime


async def shutdown_runtime() -> None:
    global _runtime
    _runtime = None

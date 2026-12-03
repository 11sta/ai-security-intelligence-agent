"""Synthetic lifecycle regression; no models, database or network."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.config import settings
from app.graph.nodes.critic import critic_agent
from app.graph.nodes.fallback import fallback
from app.graph.routing import route_after_critic
from app.runtime import AgentRuntime


async def test_sse_close_after_event_closes_underlying_stream(monkeypatch):
    monkeypatch.setattr(settings, "qa_cache_ttl_seconds", 0)
    closed = asyncio.Event()

    class Graph:
        async def astream(self, state, config, stream_mode):
            try:
                yield {"qa_agent": {"steps": [{"agent": "qa_agent"}]}}
                await asyncio.Event().wait()
            finally:
                closed.set()

    runtime = AgentRuntime.__new__(AgentRuntime)
    runtime.graph = Graph()
    runtime._prepare = AsyncMock(return_value=({}, {}, "synthetic-run", "synthetic-thread"))
    stream = runtime.astream("synthetic")
    assert (await anext(stream))["type"] == "run_start"
    assert (await anext(stream))["type"] == "step"
    await stream.aclose()
    assert closed.is_set()


async def test_empty_draft_preserves_evidence_and_reason():
    seed = {"evidence": [{"text": "synthetic evidence"}]}
    rejected = await critic_agent(seed)
    assert rejected["degradation_reasons"] == ["empty_draft"]
    assert route_after_critic(rejected) == "fallback"
    for state in (seed, {**seed, **rejected}):
        result = await fallback(state)
        assert "没有检索到" not in result["final_answer"]
        assert "模型未能生成有效回答" in result["final_answer"]
        assert result["citations"][0]["quote"] == "synthetic evidence"
    assert "没有检索到" in (await fallback({}))["final_answer"]


@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("outcome", ["success", "timeout", "cancel", "error"])
async def test_runtime_lifecycle(monkeypatch, streaming, outcome):
    monkeypatch.setattr(settings, "agent_timeout_seconds", 1)
    monkeypatch.setattr(settings, "qa_cache_ttl_seconds", 60)
    stopped = asyncio.Event()
    entered = asyncio.Event()
    seed = {"run_id": "synthetic-run", "thread_id": "synthetic-thread", "messages": []}

    class Graph:
        async def ainvoke(self, state, config):
            entered.set()
            try:
                if outcome in {"timeout", "cancel"}:
                    await asyncio.Event().wait()
                if outcome == "error":
                    raise ValueError("synthetic")
                return {**seed, "status": "succeeded", "final_answer": "synthetic answer"}
            finally:
                stopped.set()

        async def astream(self, state, config, stream_mode):
            self.final = await self.ainvoke(state, config)
            yield {"synthesizer": {"steps": []}}

        async def aget_state(self, config):
            return SimpleNamespace(values=self.final)

    runtime = AgentRuntime.__new__(AgentRuntime)
    runtime.graph = Graph()
    runtime._prepare = AsyncMock(return_value=(seed, {}, seed["run_id"], seed["thread_id"]))

    async def invoke():
        if streaming:
            events = [event async for event in runtime.astream("synthetic")]
            assert events[0]["type"] == "run_start"
            assert sum(event["type"] == "final" for event in events) == 1
            assert [event["seq"] for event in events] == list(range(1, len(events) + 1))
            return events[-1]["result"]
        return (await runtime.ask("synthetic")).model_dump()

    task = asyncio.create_task(invoke())
    if outcome == "cancel":
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stopped.is_set()
        assert not runtime._cache
        return
    result = await asyncio.wait_for(task, 3)
    assert stopped.is_set()
    if outcome == "success":
        assert result["status"] == "succeeded"
        assert runtime._cache
    else:
        assert result["status"] == "failed"
        assert result["degradation_reasons"] == [
            "agent_timeout" if outcome == "timeout" else "runtime_error:ValueError"
        ]
        assert not runtime._cache

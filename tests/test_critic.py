"""D1: invalid model reviews never approve; real routing/DTOs remain compatible.

All evidence is synthetic. Models, graph dependencies and persistence are replaced
at their I/O boundaries, not the Critic function or routing under test.
"""

from __future__ import annotations

import asyncio
import copy
import importlib
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.config import settings
from app.graph.nodes.critic import _parse_review, critic_agent
from app.graph.routing import route_after_critic, route_after_qa
from app.llm import ChatResult, LLMClient, LLMError
from app.schemas import CriticVerdict, QARequest, QAResponse

critic_module = importlib.import_module("app.graph.nodes.critic")
qa_module = importlib.import_module("app.graph.nodes.qa")
finalize_module = importlib.import_module("app.graph.nodes.finalize")
synth_module = importlib.import_module("app.graph.nodes.synthesizer")
api_module = importlib.import_module("app.api.qa")


def review(**changes):
    return {"verdict": "approve", "issues": [], "coverage_score": 0.8, "faithfulness_score": 0.9, **changes}


def issue(**changes):
    return {"code": "overclaim", "severity": "minor", "message": "措辞需核验", **changes}


def state(**changes):
    return {
        "run_id": "synthetic-d1-run",
        "thread_id": "synthetic-d1-thread",
        "question": "合成漏洞的来源声明是什么？",
        "draft_answer": "来源声明 [1]",
        "evidence": [{"chunk_id": "synthetic-chunk", "document_id": "synthetic-doc", "text": "来源声明"}],
        **changes,
    }


def install_model(monkeypatch, payload):
    model = SimpleNamespace(chat_json=AsyncMock(return_value=(payload, None)))
    monkeypatch.setattr(critic_module, "get_llm", lambda: model)
    return model


@pytest.mark.parametrize("verdict", ["approve", "revise", "reject", " APPROVE "])
@pytest.mark.parametrize("score", [0, 0.4, 1])
async def test_valid_reviews_keep_public_shape_and_original_routes(monkeypatch, verdict, score):
    payload = review(verdict=verdict, coverage_score=score, faithfulness_score=score, ignored_metadata="ok")
    install_model(monkeypatch, payload)
    before = copy.deepcopy(payload)
    result = await critic_agent(state())
    actual = result["critic_verdict"]
    assert actual["verdict"] == verdict.strip().lower()
    assert actual["coverage_score"] == actual["faithfulness_score"] == score
    assert CriticVerdict(**actual).model_dump() == actual
    expected_route = {"approve": "synthesizer", "revise": "qa_agent", "reject": "fallback"}
    assert route_after_critic(result) == expected_route[actual["verdict"]]
    assert payload == before


@pytest.mark.parametrize("field", ["verdict", "issues", "coverage_score", "faithfulness_score"])
async def test_every_missing_required_field_fails_closed(monkeypatch, field):
    payload = review()
    del payload[field]
    install_model(monkeypatch, payload)
    result = await critic_agent(state())
    assert result["critic_verdict"]["verdict"] == "revise"
    assert result["critic_verdict"]["coverage_score"] == 0
    assert result["critic_verdict"]["faithfulness_score"] == 0
    assert "无法验证" in result["critic_verdict"]["rationale"]
    assert route_after_critic(result) == "qa_agent"


@pytest.mark.parametrize("verdict", [None, "", " ", False, True, 0, 1, [], {}, "accept"])
def test_invalid_verdict_never_defaults_to_approve(verdict):
    assert _parse_review(review(verdict=verdict))[3] == "revise"


@pytest.mark.parametrize("field", ["coverage_score", "faithfulness_score"])
@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        "0.8",
        "bad",
        [],
        {},
        -0.01,
        1.01,
        float("nan"),
        float("inf"),
        -float("inf"),
        10**400,
    ],
)
def test_scores_are_finite_json_numbers_without_coercion(field, value):
    parsed = _parse_review(review(**{field: value}))
    assert parsed[1:4] == (0, 0, "revise")


@pytest.mark.parametrize("issues", [None, "bad", {}, [None], [1], ["bad"], [issue()] * 11])
def test_issue_shape_and_budget_fail_closed(issues):
    assert _parse_review(review(issues=issues))[3] == "revise"


@pytest.mark.parametrize("field", ["code", "severity", "message"])
def test_each_required_issue_field_is_checked(field):
    raw = issue()
    del raw[field]
    assert _parse_review(review(issues=[raw]))[3] == "revise"


@pytest.mark.parametrize(
    "changes",
    [
        {"code": "unknown"},
        {"code": []},
        {"severity": "unknown"},
        {"severity": 0},
        {"message": None},
        {"message": {}},
        {"message": "x" * 301},
        {"citation_index": True},
        {"citation_index": "1"},
        {"citation_index": 1.0},
    ],
)
def test_malformed_issue_cannot_be_silently_downgraded_to_minor(changes):
    assert _parse_review(review(issues=[issue(**changes)]))[3] == "revise"


@pytest.mark.parametrize(
    "severity,expected,route",
    [("minor", "revise", "qa_agent"), ("major", "revise", "qa_agent"), ("blocker", "reject", "fallback")],
)
async def test_valid_issue_severity_keeps_existing_veto(monkeypatch, severity, expected, route):
    install_model(
        monkeypatch, review(issues=[issue(severity=severity, citation_index=1, message="x" * 300)] * 10)
    )
    result = await critic_agent(state())
    assert result["critic_verdict"]["verdict"] == expected
    assert route_after_critic(result) == route


@pytest.mark.parametrize("severity,expected", [("blocker", "reject"), ("major", "revise")])
async def test_invalid_other_fields_do_not_erase_recognized_veto(monkeypatch, severity, expected):
    install_model(
        monkeypatch,
        review(
            verdict=None, issues=[issue(code="unknown", severity=severity, message=None)], coverage_score=None
        ),
    )
    result = await critic_agent(state())
    assert result["critic_verdict"]["verdict"] == expected
    assert result["critic_verdict"]["issues"][0]["severity"] == severity
    assert CriticVerdict(**result["critic_verdict"])


async def test_explicit_reject_with_malformed_scores_is_not_relaxed(monkeypatch):
    install_model(monkeypatch, review(verdict="reject", issues=None, faithfulness_score=None))
    result = await critic_agent(state())
    assert result["critic_verdict"]["verdict"] == "reject"
    assert route_after_critic(result) == "fallback"  # explicit reject remains a veto


@pytest.mark.parametrize(
    "draft,expected,precision",
    [
        ("", "reject", 0),
        ("no citation", "revise", 1),
        ("bad [0]", "reject", 0),
        ("bad [2]", "reject", 0),
        ("mixed [1][2]", "reject", 0.5),
        ("valid [1][1]", "approve", 1),
    ],
)
async def test_deterministic_citation_checks_cannot_be_overridden(monkeypatch, draft, expected, precision):
    model = install_model(monkeypatch, review())
    result = await critic_agent(state(draft_answer=draft))
    assert result["critic_verdict"]["verdict"] == expected
    assert result["critic_verdict"]["citation_precision"] == precision
    assert model.chat_json.await_count == (1 if draft else 0)


@pytest.mark.parametrize("round_", [0, 1, 2, 100])
async def test_invalid_review_respects_existing_revision_cap(monkeypatch, round_):
    monkeypatch.setattr(settings, "agent_max_revise", 1)
    model = install_model(monkeypatch, {"coverage_score": 0.9})
    result = await critic_agent(state(revision_round=round_))
    assert result["revision_round"] == round_ + 1
    assert route_after_critic(result) == ("qa_agent" if round_ == 0 else "fallback")
    assert model.chat_json.await_count == 1


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("", "revise"),
        ("broken-json", "revise"),
        ("[]", "revise"),
        ("false", "revise"),
        ('{"issues": []}', "revise"),
        (json.dumps(review()), "approve"),
        ("```json\n" + json.dumps(review()) + "\n```", "approve"),
    ],
)
async def test_actual_json_parser_to_critic_without_network(monkeypatch, raw, expected):
    model = LLMClient()
    model.chat = AsyncMock(return_value=ChatResult(text=raw, provider="synthetic", model="synthetic"))
    monkeypatch.setattr(critic_module, "get_llm", lambda: model)
    result = await critic_agent(state())
    assert result["critic_verdict"]["verdict"] == expected
    model.chat.assert_awaited_once()


@pytest.mark.parametrize("data", [None, [], True, 1, "bad", {}])
def test_private_parser_is_defensive_for_non_object_inputs(data):
    assert _parse_review(data)[1:4] == (0, 0, "revise")


@pytest.mark.parametrize(
    "error",
    [
        LLMError("synthetic-secret-must-not-leak"),
        RuntimeError("synthetic-runtime-error"),
        asyncio.CancelledError(),
    ],
)
async def test_error_and_cancellation_are_not_approved_or_swallowed(monkeypatch, error):
    model = install_model(monkeypatch, review())
    model.chat_json.side_effect = error
    log = SimpleNamespace(warning=lambda message: messages.append(message))
    messages = []
    monkeypatch.setattr(critic_module, "logger", log)
    if isinstance(error, LLMError):
        result = await critic_agent(state())
        assert result["critic_verdict"]["verdict"] == "revise"
        assert "synthetic-secret" not in json.dumps(result) + str(messages)
    else:
        with pytest.raises(type(error)):
            await critic_agent(state())


@pytest.mark.parametrize("rationale", [None, "", "x" * 301])
def test_optional_rationale_is_bounded(rationale):
    parsed = _parse_review(review(rationale=rationale))
    assert parsed[3] == "approve"
    assert len(parsed[4] or "") <= 300


def test_wrong_rationale_type_is_not_stringified():
    assert _parse_review(review(rationale={"secret": "not-a-reason"}))[3:] == (
        "revise",
        "审查响应无效，无法验证",
    )


async def test_concurrent_reviews_do_not_share_or_mutate_state(monkeypatch):
    async def fake_json(messages, **kwargs):
        await asyncio.sleep(0)
        return (review() if "good-question" in messages[1]["content"] else {"issues": []}), None

    monkeypatch.setattr(critic_module, "get_llm", lambda: SimpleNamespace(chat_json=fake_json))
    inputs = [state(question="good-question"), state(question="bad-question")]
    before = copy.deepcopy(inputs)
    outputs = await asyncio.gather(*(critic_agent(s) for s in inputs))
    assert [o["critic_verdict"]["verdict"] for o in outputs] == ["approve", "revise"]
    assert inputs == before
    assert outputs[0]["review_history"] is not outputs[1]["review_history"]


async def test_qa_draft_generation_clears_old_review(monkeypatch):
    monkeypatch.setattr(qa_module, "_draft", AsyncMock(return_value="new [1]"))
    result = await qa_module.qa_agent(state(critic_verdict={"verdict": "approve"}))
    assert result["critic_verdict"] is None
    assert route_after_qa(result) == "critic_agent"


@pytest.mark.parametrize("payload,expected", [(review(), "approve"), ({"issues": []}, "revise")])
async def test_sync_and_sse_api_preserve_real_critic_output(monkeypatch, payload, expected):
    from app.runtime import AgentRuntime

    install_model(monkeypatch, payload)
    seed = state()

    class Graph:
        async def ainvoke(self, initial, config):
            return {**initial, **await critic_agent(initial)}

        async def astream(self, initial, config, stream_mode):
            self.final = await self.ainvoke(initial, config)
            yield {"critic_agent": self.final}

        async def aget_state(self, config):
            return SimpleNamespace(values=self.final)

    runtime = AgentRuntime.__new__(AgentRuntime)
    runtime.graph = Graph()
    runtime._prepare = AsyncMock(return_value=(seed, {}, seed["run_id"], seed["thread_id"]))
    monkeypatch.setattr(api_module, "get_runtime", lambda: runtime)
    sync = await api_module.ask(QARequest(question="synthetic"))
    assert sync.critic_verdict.verdict == expected
    response = await api_module.stream(QARequest(question="synthetic"))
    events = [part async for part in response.body_iterator]
    decoded = [json.loads(part.split("data: ", 1)[1]) for part in events]
    assert next(e for e in decoded if e["type"] == "review")["review"]["verdict"] == expected
    final = QAResponse(**decoded[-1]["result"])
    assert final.critic_verdict == sync.critic_verdict
    assert [e["seq"] for e in decoded] == list(range(1, len(decoded) + 1))
    # Old stored DTOs remain readable; only live model acceptance was tightened.
    assert runtime._to_response(state(critic_verdict={"issues": []})).critic_verdict.verdict == "approve"


async def test_synthesis_confidence_and_persisted_review_stay_compatible(monkeypatch):
    install_model(monkeypatch, review())
    seed = state()
    reviewed = {**seed, **await critic_agent(seed)}
    final = {**reviewed, **await synth_module.synthesizer(reviewed)}
    assert final["confidence"] == 0.825
    assert final["citations"][0]["chunk_id"] == "synthetic-chunk"
    assert final["suggested_followups"] == [
        "目前是否有已验证的 POC？",
        "应如何核查受影响版本？",
        "是否存在已确认的攻击链？",
    ]
    session = SimpleNamespace(merge=AsyncMock())

    @asynccontextmanager
    async def memory_session():
        yield session

    monkeypatch.setattr(finalize_module, "session_scope", memory_session)
    result = await finalize_module.finalize(final)
    assert result["status"] == "succeeded"
    saved = session.merge.await_args.args[0]
    assert saved.critic_verdict == final["critic_verdict"]
    assert saved.confidence == final["confidence"]

"""工具注册表 —— Agent 可调用工具的唯一登记处。

设计取舍：
  不用 LLM 原生 function calling，而是让模型输出结构化工具调用计划（JSON），
  再由 tool_executor 统一执行。原因：
    1. provider 无关（DeepSeek / Qwen / GLM / Ollama 小模型都稳定）
    2. 重试、降级、审计集中在一处，便于在报告里讲"工具调用与异常处理"
    3. 便于演示：每一步工具调用都能在时间线里看见
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

ToolHandler = Callable[..., Awaitable[dict[str, Any]]]


@dataclass
class ToolSpec:
    name: str
    description: str
    args: dict[str, str] = field(default_factory=dict)   # 参数名 -> 说明
    handler: ToolHandler | None = None
    fallbacks: list[str] = field(default_factory=list)   # 失败时依次降级的工具名
    timeout: float = 30.0
    cost_tier: str = "cheap"                             # cheap | llm

    def signature(self) -> str:
        args = ", ".join(f"{k}: {v}" for k, v in self.args.items()) or "无参数"
        return f"- {self.name}({args})：{self.description}"


_REGISTRY: dict[str, ToolSpec] = {}


def register(spec: ToolSpec) -> ToolSpec:
    _REGISTRY[spec.name] = spec
    return spec


def get_tool(name: str) -> ToolSpec | None:
    return _REGISTRY.get(name)


def all_tools() -> list[ToolSpec]:
    return list(_REGISTRY.values())


def tool_catalog(names: list[str] | None = None) -> str:
    specs = [_REGISTRY[n] for n in names if n in _REGISTRY] if names else all_tools()
    return "\n".join(s.signature() for s in specs)


def tool_metadata() -> list[dict[str, Any]]:
    return [
        {
            "name": s.name,
            "description": s.description,
            "args": s.args,
            "fallbacks": s.fallbacks,
            "timeout": s.timeout,
            "cost_tier": s.cost_tier,
        }
        for s in all_tools()
    ]

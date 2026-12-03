"""LLM 客户端：OpenAI 兼容接口 + 多 provider 自动降级。

设计要点：
- 所有 provider 走同一套 /chat/completions 协议（DeepSeek / 百炼 / 智谱 / OpenAI / Ollama 均兼容）
- 单 provider 内做指数退避重试，失败后切下一个 provider（降级链）
- 记录 token 与降级来源，供 /api/stats 与报告里的"性能测试"章节使用
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.config import Settings, settings as default_settings
from app.logging import logger


class LLMError(RuntimeError):
    pass


@dataclass
class ChatResult:
    text: str
    provider: str
    model: str
    tokens: int = 0
    latency_ms: int = 0
    attempts: int = 1
    fallback_from: str | None = None


@dataclass
class LLMStats:
    calls: int = 0
    failures: int = 0
    tokens: int = 0
    fallbacks: int = 0
    by_model: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "failures": self.failures,
            "tokens": self.tokens,
            "fallbacks": self.fallbacks,
            "by_model": self.by_model,
        }


class LLMClient:
    def __init__(self, cfg: Settings | None = None) -> None:
        self.cfg = cfg or default_settings
        self._client: httpx.AsyncClient | None = None
        self.stats = LLMStats()

    # ------------------------------------------------------------ 基础设施

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.cfg.llm_timeout_seconds, connect=15.0),
                limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
            )
        return self._client

    async def aclose(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    def _candidates(self, provider: str | None) -> list[dict]:
        if provider:
            cfg = self.cfg.provider_config(provider)
            if not cfg:
                raise LLMError(f"provider 未配置或缺少密钥: {provider}")
            return [cfg]
        cands = self.cfg.available_providers
        if not cands:
            raise LLMError(
                "没有任何可用的 LLM provider。请在 .env 配置 DEEPSEEK_API_KEY 或启动本地 Ollama。"
            )
        return cands

    def _critic_override(self) -> tuple[str | None, str | None]:
        p = self.cfg.llm_critic_provider or None
        m = self.cfg.llm_critic_model or None
        return p, m

    # ------------------------------------------------------------ 核心调用

    async def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        provider: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        json_mode: bool = False,
        role: str = "chat",
    ) -> ChatResult:
        if role == "critic":
            cp, cm = self._critic_override()
            provider = provider or cp
            model = model or cm

        candidates = self._candidates(provider)
        last_error: Exception | None = None
        first_name: str | None = None

        for idx, cfg in enumerate(candidates):
            if first_name is None:
                first_name = cfg["name"]
            use_model = model or cfg["model"]
            for attempt in range(1, self.cfg.llm_max_retries + 2):
                started = time.perf_counter()
                try:
                    text, tokens = await self._post_once(
                        cfg, use_model, messages, temperature, max_tokens, json_mode
                    )
                    latency = int((time.perf_counter() - started) * 1000)
                    self.stats.calls += 1
                    self.stats.tokens += tokens
                    self.stats.by_model[use_model] = self.stats.by_model.get(use_model, 0) + 1
                    if idx > 0:
                        self.stats.fallbacks += 1
                    return ChatResult(
                        text=text,
                        provider=cfg["name"],
                        model=use_model,
                        tokens=tokens,
                        latency_ms=latency,
                        attempts=attempt,
                        fallback_from=first_name if idx > 0 else None,
                    )
                except Exception as exc:  # noqa: BLE001
                    last_error = exc
                    logger.warning(
                        f"LLM 调用失败 provider={cfg['name']} model={use_model} "
                        f"attempt={attempt} err={type(exc).__name__}: {exc}"
                    )
                    if attempt <= self.cfg.llm_max_retries:
                        await asyncio.sleep(min(2 ** (attempt - 1), 4))
            # 该 provider 彻底失败 → 下一个
            logger.warning(f"provider {cfg['name']} 全部重试失败，降级到下一个 provider")

        self.stats.failures += 1
        raise LLMError(f"所有 provider 均失败，最后错误: {last_error}")

    async def _post_once(
        self,
        cfg: dict,
        model: str,
        messages: list[dict[str, str]],
        temperature: float | None,
        max_tokens: int | None,
        json_mode: bool,
    ) -> tuple[str, int]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": self.cfg.llm_temperature if temperature is None else temperature,
            "stream": False,
        }
        if max_tokens:
            payload["max_tokens"] = max_tokens
        if json_mode:
            # 兼容性最好的做法：靠提示词约束 + 宽松解析，不强依赖 response_format
            payload["response_format"] = {"type": "json_object"}

        client = await self._http()
        resp = await client.post(
            f"{cfg['base_url']}/chat/completions",
            headers={
                "Authorization": f"Bearer {cfg['api_key']}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        if resp.status_code >= 400:
            # 某些 provider 不支持 response_format，去掉重试一次
            if json_mode and resp.status_code in (400, 422):
                payload.pop("response_format", None)
                resp = await client.post(
                    f"{cfg['base_url']}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {cfg['api_key']}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
            if resp.status_code >= 400:
                raise LLMError(f"HTTP {resp.status_code}: {resp.text[:300]}")

        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise LLMError(f"响应中没有 choices: {str(data)[:300]}")
        message = choices[0].get("message") or {}
        text = message.get("content") or ""
        if not text and message.get("reasoning_content"):
            text = message["reasoning_content"]
        tokens = int((data.get("usage") or {}).get("total_tokens") or 0)
        return text, tokens

    # ------------------------------------------------------------ JSON 便捷方法

    async def chat_json(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        provider: str | None = None,
        role: str = "chat",
        fallback: dict | None = None,
    ) -> tuple[dict, ChatResult | None]:
        """返回 (解析后的 dict, ChatResult)。解析失败且有 fallback 时返回 (fallback, None)。"""
        try:
            result = await self.chat(
                messages, model=model, provider=provider, json_mode=True, role=role
            )
        except LLMError as exc:
            logger.error(f"chat_json 调用失败: {exc}")
            return (fallback or {}), None

        parsed = extract_json(result.text)
        if parsed is None:
            logger.warning(f"LLM 输出无法解析为 JSON，原文前 200 字: {result.text[:200]}")
            return (fallback or {}), result
        return parsed, result


# ---------------------------------------------------------------- JSON 抽取

_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def extract_json(text: str) -> dict | None:
    """从 LLM 输出中稳健地抽出第一个 JSON 对象。"""
    if not text:
        return None
    text = text.strip()

    fenced = _FENCE_RE.search(text)
    if fenced:
        text = fenced.group(1).strip()

    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass

    # 括号配平扫描，跳过字符串内的括号
    start = text.find("{")
    while start != -1:
        depth, in_str, escape = 0, False, False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start : i + 1])
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    return None


# ---------------------------------------------------------------- 单例

_llm: LLMClient | None = None


def get_llm() -> LLMClient:
    global _llm
    if _llm is None:
        _llm = LLMClient()
    return _llm


async def close_llm() -> None:
    global _llm
    if _llm is not None:
        await _llm.aclose()
        _llm = None

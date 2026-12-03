"""Embedding 客户端：bge-m3，支持 api / ollama / local 三种后端。

后端为 none 时返回空结果，调用方自动降级为稀疏（关键词）检索 ——
这是"演示现场没有 embedding 服务"时的保底路径。
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from importlib import import_module
from typing import Protocol, runtime_checkable

import httpx

from app.config import settings
from app.logging import logger


class EmbeddingError(RuntimeError):
    pass


class _EmbeddingVector(Protocol):
    def tolist(self) -> list[float]: ...


@runtime_checkable
class _LocalEncoder(Protocol):
    def encode(
        self, texts: list[str], *, normalize_embeddings: bool, batch_size: int
    ) -> Iterable[_EmbeddingVector]: ...


class EmbeddingClient:
    def __init__(self) -> None:
        self.cfg = settings
        self.backend = (settings.embedding_backend or "none").lower()
        self._client: httpx.AsyncClient | None = None
        self._local_model: _LocalEncoder | None = None
        self._dim: int | None = None

    # ------------------------------------------------------------ 可用性

    @property
    def enabled(self) -> bool:
        return self.backend not in ("", "none", "off")

    # ------------------------------------------------------------ HTTP 池

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0))
        return self._client

    async def aclose(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    # ------------------------------------------------------------ 对外接口

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """批量向量化。未启用或失败时抛 EmbeddingError（由调用方降级）。"""
        if not self.enabled:
            raise EmbeddingError("embedding backend 未启用（EMBEDDING_BACKEND=none）")
        if not texts:
            return []

        out: list[list[float]] = []
        batch = max(1, self.cfg.embedding_batch_size)
        for i in range(0, len(texts), batch):
            part = texts[i : i + batch]
            if self.backend == "api":
                vecs = await self._embed_api(part)
            elif self.backend == "ollama":
                vecs = await self._embed_ollama(part)
            elif self.backend == "local":
                vecs = await self._embed_local(part)
            else:
                raise EmbeddingError(f"未知的 EMBEDDING_BACKEND: {self.backend}")
            out.extend(vecs)

        if out:
            self._dim = len(out[0])
            if self._dim != self.cfg.embedding_dim:
                logger.warning(
                    f"embedding 维度 {self._dim} 与配置 EMBEDDING_DIM={self.cfg.embedding_dim} 不一致，"
                    f"请确认 Qdrant 集合是按 {self._dim} 维创建的"
                )
        return out

    async def embed_one(self, text: str) -> list[float] | None:
        try:
            vecs = await self.embed([text])
            return vecs[0] if vecs else None
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"embed_one 失败，将降级为关键词检索: {exc}")
            return None

    # ------------------------------------------------------------ 各后端实现

    async def _embed_api(self, texts: list[str]) -> list[list[float]]:
        if not self.cfg.embedding_base_url:
            raise EmbeddingError("EMBEDDING_BASE_URL 未配置")
        client = await self._http()
        resp = await client.post(
            f"{self.cfg.embedding_base_url.rstrip('/')}/embeddings",
            headers={
                "Authorization": f"Bearer {self.cfg.embedding_api_key}",
                "Content-Type": "application/json",
            },
            json={"model": self.cfg.embedding_model, "input": texts, "encoding_format": "float"},
        )
        if resp.status_code >= 400:
            raise EmbeddingError(f"embedding API HTTP {resp.status_code}: {resp.text[:200]}")
        data = resp.json().get("data") or []
        # 按 index 保序
        data = sorted(data, key=lambda d: d.get("index", 0))
        return [d["embedding"] for d in data]

    async def _embed_ollama(self, texts: list[str]) -> list[list[float]]:
        base = (self.cfg.embedding_ollama_url or "").rstrip("/")
        if not base:
            raise EmbeddingError("EMBEDDING_OLLAMA_URL 未配置")
        client = await self._http()
        resp = await client.post(
            f"{base}/api/embed",
            json={"model": self.cfg.embedding_model, "input": texts},
        )
        if resp.status_code >= 400:
            raise EmbeddingError(f"ollama embed HTTP {resp.status_code}: {resp.text[:200]}")
        return resp.json().get("embeddings") or []

    async def _embed_local(self, texts: list[str]) -> list[list[float]]:
        def _run() -> list[list[float]]:
            model = self._local_model
            if model is None:
                try:
                    module = import_module("sentence_transformers")
                except ImportError as exc:
                    raise EmbeddingError(
                        '未安装 sentence-transformers，请执行 pip install -e ".[local-embed]"'
                    ) from exc
                candidate = module.SentenceTransformer(self.cfg.embedding_local_path, trust_remote_code=True)
                if not isinstance(candidate, _LocalEncoder):
                    raise EmbeddingError("Local embedding model does not implement encode")
                model = self._local_model = candidate
            vecs = model.encode(texts, normalize_embeddings=True, batch_size=len(texts))
            return [v.tolist() for v in vecs]

        return await asyncio.to_thread(_run)


_embedder: EmbeddingClient | None = None


def get_embedder() -> EmbeddingClient:
    global _embedder
    if _embedder is None:
        _embedder = EmbeddingClient()
    return _embedder


async def close_embedder() -> None:
    global _embedder
    if _embedder is not None:
        await _embedder.aclose()
        _embedder = None

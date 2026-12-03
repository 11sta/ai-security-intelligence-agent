"""全局配置（pydantic-settings，读取 .env）。"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    # ── 基础 ──
    env: str = "local"
    log_level: str = "INFO"
    log_format: str = "console"  # console | json
    tz: str = "Asia/Shanghai"

    # ── PostgreSQL ──
    database_url: str = ""
    postgres_user: str = "aisi"
    postgres_password: str = "aisi"
    postgres_db: str = "aisi"
    postgres_host: str = "localhost"
    postgres_port: int = 5432

    # ── Qdrant ──
    qdrant_url: str = "http://localhost:6333"
    qdrant_api_key: str = ""
    qdrant_collection: str = "intel_knowledge"

    # ── LLM ──
    llm_providers: str = "deepseek,ollama"
    llm_temperature: float = 0.2
    llm_timeout_seconds: int = 120
    llm_max_retries: int = 2
    llm_critic_provider: str = ""
    llm_critic_model: str = ""

    deepseek_base_url: str = "https://api.deepseek.com/v1"
    deepseek_api_key: str = ""
    deepseek_model: str = "deepseek-chat"

    dashscope_base_url: str = "https://dashscope.aliyuncs.com/compatible-mode/v1"
    dashscope_api_key: str = ""
    dashscope_model: str = "qwen-plus"

    zhipu_base_url: str = "https://open.bigmodel.cn/api/paas/v4"
    zhipu_api_key: str = ""
    zhipu_model: str = "glm-4-plus"

    ollama_base_url: str = "http://localhost:11434/v1"
    ollama_api_key: str = "ollama"
    ollama_model: str = "qwen2.5:7b-instruct"

    openai_base_url: str = "https://api.openai.com/v1"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"

    # ── Embedding ──
    embedding_backend: str = "none"  # none | api | ollama | local
    embedding_model: str = "bge-m3"
    embedding_dim: int = 1024
    embedding_base_url: str = ""
    embedding_api_key: str = ""
    embedding_ollama_url: str = "http://localhost:11434"
    embedding_local_path: str = "BAAI/bge-m3"
    embedding_batch_size: int = 16

    # ── Rerank ──
    rerank_backend: str = "llm"  # llm | api | none
    rerank_base_url: str = ""
    rerank_api_key: str = ""
    rerank_model: str = "BAAI/bge-reranker-v2-m3"
    rerank_timeout_seconds: int = 8

    # ── 检索 ──
    retrieval_top_k: int = 8
    retrieval_prefetch: int = 30
    rrf_k: int = 60
    # 元数据块只有标题/来源/摘要，专有名词查询会被它占满 top_k 而正文块被挤出。
    # 默认正文优先：正文候选够 top_k 时不再返回 meta 块，不够才补位。
    retrieval_prefer_body: bool = True
    chunk_size: int = 900
    chunk_overlap: int = 150

    # ── Agent ──
    agent_max_iterations: int = 30
    agent_max_revise: int = 1
    agent_fast_path: bool = False
    agent_critic_skip_when_cited: bool = False
    qa_cache_ttl_seconds: float = 0.0
    agent_timeout_seconds: int = 120
    agent_debug: bool = False
    indexer_interval_seconds: int = 60
    indexer_batch_size: int = 20
    # Operator-only identity mapping; never accepted from model/tool arguments.
    asset_identity_mappings_json: str = Field(default="[]", max_length=16_000)

    # ── 前端 ──
    api_base_url: str = "http://localhost:8000"

    # ─────────────────────────── 派生属性 ───────────────────────────

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return (
            f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def provider_names(self) -> list[str]:
        return [p.strip().lower() for p in self.llm_providers.split(",") if p.strip()]

    def provider_config(self, name: str) -> dict | None:
        """返回 {base_url, api_key, model}，未配置密钥的返回 None（跳过）。"""
        table = {
            "deepseek": (self.deepseek_base_url, self.deepseek_api_key, self.deepseek_model),
            "dashscope": (self.dashscope_base_url, self.dashscope_api_key, self.dashscope_model),
            "qwen": (self.dashscope_base_url, self.dashscope_api_key, self.dashscope_model),
            "zhipu": (self.zhipu_base_url, self.zhipu_api_key, self.zhipu_model),
            "glm": (self.zhipu_base_url, self.zhipu_api_key, self.zhipu_model),
            "openai": (self.openai_base_url, self.openai_api_key, self.openai_model),
            # ollama 不需要真实密钥，始终视为可用（本地兜底）
            "ollama": (self.ollama_base_url, self.ollama_api_key or "ollama", self.ollama_model),
        }
        cfg = table.get(name)
        if not cfg:
            return None
        base_url, api_key, model = cfg
        if not base_url or not model:
            return None
        if name != "ollama" and not api_key:
            return None
        return {"name": name, "base_url": base_url.rstrip("/"), "api_key": api_key, "model": model}

    @property
    def available_providers(self) -> list[dict]:
        out = []
        for name in self.provider_names:
            cfg = self.provider_config(name)
            if cfg:
                out.append(cfg)
        return out

    @property
    def dense_enabled(self) -> bool:
        return self.embedding_backend.lower() not in ("", "none", "off")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

import re
from functools import lru_cache
from typing import Literal

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    database_url: str
    redis_url: str
    log_level: str = "INFO"
    source_registry_path: str = "configs/sources.yaml"
    ai_product_registry_path: str = "configs/ai_products.yaml"
    raw_store_root: str = "data/raw"
    # Root under which per-source Git working directories are cloned. Kept out of
    # the image so a container restart does not re-clone the CVE repository.
    repo_root: str = "data/repos"
    # How often the beat schedule looks for enabled sources that are due again.
    dispatch_interval_seconds: int = 300
    # Optional NVD API key. Without it NVD allows 5 requests/30s; with it 50/30s.
    # Read from the environment only — never commit a real key.
    nvd_api_key: str | None = None
    service_api_key: SecretStr | None = None
    environment: Literal["development", "test", "production"] = "development"
    allow_anonymous_api: bool = False
    event_consumers: tuple[str, ...] = ("b", "c")

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    @model_validator(mode="after")
    def validate_auth_policy(self) -> "Settings":
        if self.service_api_key is not None and not self.service_api_key.get_secret_value().strip():
            raise ValueError("SERVICE_API_KEY must not be blank")
        if self.environment == "production":
            if self.allow_anonymous_api:
                raise ValueError("anonymous API access is prohibited in production")
            if self.service_api_key is None:
                raise ValueError("production requires SERVICE_API_KEY from the environment")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


def require_isolated_test_database() -> None:
    """Refuse synthetic writers on business storage, including legacy scripts."""
    settings = get_settings()
    url = make_url(settings.database_url)
    if (
        settings.environment != "test"
        or url.get_backend_name() != "postgresql"
        or re.fullmatch(r"intel_e2e_[0-9a-f]{32}", url.database or "") is None
    ):
        raise RuntimeError("synthetic writes require ENVIRONMENT=test and intel_e2e_<UUID> PG DB")

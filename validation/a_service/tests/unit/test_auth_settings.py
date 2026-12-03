import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app import config
from app.api import dependencies
from app.config import Settings


def _settings(**kwargs):
    return Settings(_env_file=None, database_url="sqlite://", redis_url="redis://", **kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"environment": "production"},
        {"environment": "production", "allow_anonymous_api": True, "service_api_key": "test"},
        {"service_api_key": ""},
        {"service_api_key": "   "},
    ],
)
def test_invalid_auth_configuration_is_rejected(kwargs):
    with pytest.raises(ValidationError):
        _settings(**kwargs)


def test_production_key_is_secret_and_wrong_unicode_header_is_unauthorized(monkeypatch):
    settings = _settings(environment="production", service_api_key="test-only-key")
    assert "test-only-key" not in repr(settings)
    monkeypatch.setattr(dependencies, "get_settings", lambda: settings)
    dependencies.require_service_key("test-only-key")
    with pytest.raises(HTTPException) as exc:
        dependencies.require_service_key("错误密钥")
    assert exc.value.status_code == 401


def test_development_anonymous_access_requires_explicit_opt_in(monkeypatch):
    settings = _settings()
    monkeypatch.setattr(dependencies, "get_settings", lambda: settings)
    with pytest.raises(HTTPException) as exc:
        dependencies.require_service_key(None)
    assert exc.value.status_code == 503
    settings.allow_anonymous_api = True
    dependencies.require_service_key(None)


@pytest.mark.parametrize(
    "environment,database,backend",
    [
        ("development", "intel_e2e_" + "a" * 32, "postgresql"),
        ("test", "intelligence", "postgresql"),
        ("test", "intel_e2e_" + "z" * 32, "postgresql"),
        ("test", "intel_e2e_" + "a" * 32, "sqlite"),
        ("test", "intel_e2e_" + "a" * 32, "postgresql"),
    ],
)
def test_synthetic_writer_database_boundary(monkeypatch, environment, database, backend):
    url = f"{backend}:///{database}" if backend == "sqlite" else f"{backend}://test@db/{database}"
    settings = Settings(
        _env_file=None, database_url=url, redis_url="redis://", environment=environment
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    if environment == "test" and backend == "postgresql" and database == "intel_e2e_" + "a" * 32:
        config.require_isolated_test_database()
    else:
        with pytest.raises(RuntimeError, match="synthetic writes require"):
            config.require_isolated_test_database()


def test_auth_config_errors_do_not_expose_input_credentials():
    with pytest.raises(ValidationError) as exc:
        Settings(
            _env_file=None,
            environment="production",
            allow_anonymous_api=True,
            database_url="postgresql://user:must-not-leak@db/intelligence",
            redis_url="redis://",
            service_api_key="also-must-not-leak",
        )
    assert "must-not-leak" not in str(exc.value)

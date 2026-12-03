"""Shared database and service-auth dependencies for the A delivery surface."""

import secrets
from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, HTTPException, Security
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import SessionLocal

key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_service_key(key: Annotated[str | None, Security(key_header)]) -> None:
    settings = get_settings()
    expected = settings.service_api_key
    if expected is None:
        if settings.environment != "production" and settings.allow_anonymous_api:
            return
        raise HTTPException(status_code=503, detail="service authentication is not configured")
    # Compare UTF-8 bytes: compare_digest(str, str) rejects non-ASCII input and
    # would turn an attacker-controlled header into a 500 instead of a 401.
    if (
        not expected.get_secret_value().strip()
        or key is None
        or not secrets.compare_digest(
            key.encode("utf-8"), expected.get_secret_value().encode("utf-8")
        )
    ):
        raise HTTPException(status_code=401, detail="invalid service API key")


def get_session() -> Iterator[Session]:
    with SessionLocal() as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]

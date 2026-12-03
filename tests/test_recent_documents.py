"""Repository delegation regression; synthetic data and no database connection."""

from unittest.mock import AsyncMock, Mock

import pytest

from app.tools import search_tools


@pytest.mark.asyncio
async def test_recent_documents_uses_existing_repository(monkeypatch):
    document = Mock()
    document.model_dump.return_value = {"id": "synthetic-doc", "title": "Synthetic"}
    repository = AsyncMock(return_value=([document], Mock()))
    monkeypatch.setattr(search_tools, "list_documents", repository)

    result = await search_tools.recent_documents(limit=3)

    repository.assert_awaited_once_with(page=1, page_size=3)
    document.model_dump.assert_called_once_with(mode="json")
    assert result == {
        "tool": "recent_documents",
        "items": [{"id": "synthetic-doc", "title": "Synthetic"}],
    }

"""检索接口。"""

from __future__ import annotations

from fastapi import APIRouter

from app.rag.retriever import get_retriever
from app.schemas import SearchRequest, SearchResponse

router = APIRouter(prefix="/api", tags=["search"])


@router.post("/search", response_model=SearchResponse, summary="混合检索")
async def search(req: SearchRequest) -> SearchResponse:
    result = await get_retriever().retrieve(
        req.query,
        top_k=req.top_k,
        doc_types=req.doc_types,
        ai_security_only=req.ai_security_only,
        use_rerank=req.rerank,
    )
    return SearchResponse(query=req.query, results=result.chunks, stats=result.stats)

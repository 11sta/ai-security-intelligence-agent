"""问答接口：同步 + SSE 流式。"""

from __future__ import annotations

import json

from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from app.logging import logger
from app.runtime import get_runtime
from app.schemas import QARequest, QAResponse

router = APIRouter(prefix="/api/qa", tags=["qa"])

_SSE_HEADERS = {
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


@router.post("", response_model=QAResponse, summary="同步问答")
async def ask(req: QARequest) -> QAResponse:
    logger.info(f"QA 请求: {req.question[:80]}")
    return await get_runtime().ask(
        req.question,
        thread_id=req.thread_id,
        top_k=req.top_k,
        doc_types=req.doc_types,
        ai_security_only=req.ai_security_only,
    )


@router.post("/stream", summary="流式问答（SSE）")
async def stream(req: QARequest) -> StreamingResponse:
    runtime = get_runtime()

    async def event_generator():
        async for event in runtime.astream(
            req.question,
            thread_id=req.thread_id,
            top_k=req.top_k,
            doc_types=req.doc_types,
            ai_security_only=req.ai_security_only,
        ):
            payload = json.dumps(event, ensure_ascii=False, default=str)
            yield f"event: {event.get('type', 'message')}\ndata: {payload}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )

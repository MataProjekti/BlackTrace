from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.context import get_request_id

logger = logging.getLogger("blacktrace.errors")


def _error_payload(detail: Any, *, errors: Any | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "detail": detail,
        "request_id": get_request_id(),
    }
    if errors is not None:
        payload["errors"] = errors
    return payload


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=_error_payload("Validation error", errors=exc.errors()),
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        content = _error_payload(exc.detail)
        # Preserve machine-readable retry metadata when present.
        headers = dict(getattr(exc, "headers", None) or {})
        retry_after = headers.get("Retry-After")
        if retry_after is not None and "retry_after" not in content:
            try:
                content["retry_after"] = int(retry_after)
            except ValueError:
                content["retry_after"] = retry_after
        return JSONResponse(status_code=exc.status_code, content=content, headers=headers or None)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_exception", extra={"error_type": type(exc).__name__})
        return JSONResponse(
            status_code=500,
            content=_error_payload("Internal server error"),
        )

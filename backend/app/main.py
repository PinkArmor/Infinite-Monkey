import logging
import os

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.analyze import ErrorDetail, ErrorResponse, router
from app.domain.interfaces.analyzer import Analyzer
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.services.analysis_service import AnalysisError, AnalysisService

logger = logging.getLogger("uvicorn.error")


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    payload = ErrorResponse(error=ErrorDetail(code=code, message=message))
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def create_app(analyzer: Analyzer | None = None) -> FastAPI:
    """Composition root: swap the analyzer here without changing the router."""
    application = FastAPI(title="Infinite Monkey Backend", version="0.0")
    if analyzer is None:
        mode = os.getenv("ANALYZER_MODE", "rule")
        if mode not in {"rule", "mock"}:
            raise ValueError("ANALYZER_MODE must be rule or mock")
        analyzer = RuleAnalyzer() if mode == "rule" else MockAnalyzer()
    application.state.analysis_service = AnalysisService(analyzer)
    application.include_router(router)

    @application.exception_handler(RequestValidationError)
    async def invalid_request(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Do not echo rejected input: it can contain credentials or raw traffic.
        return error_response(
            422, "INVALID_HTTP_TRANSACTION", "Invalid HTTP transaction or JSON body."
        )

    @application.exception_handler(AnalysisError)
    async def analysis_failed(request: Request, exc: AnalysisError) -> JSONResponse:
        logger.error("analysis_failed error_type=%s", type(exc).__name__)
        return error_response(500, "ANALYSIS_FAILED", "Analysis could not complete.")

    @application.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("internal_error error_type=%s", type(exc).__name__)
        return error_response(500, "INTERNAL_ERROR", "Unexpected backend error.")

    return application


app = create_app()

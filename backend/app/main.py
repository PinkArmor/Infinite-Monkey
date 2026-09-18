import logging
import os
import time
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.analyze import ErrorDetail, ErrorResponse, router
from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.infrastructure.analyzers.llm_analyzer import (
    LLMAnalysisLimitError,
    LLMAnalyzer,
)
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig
from app.parsers.xss_structured_output_parser import (
    XssOutputError,
    XssStructuredOutputParser,
)
from app.prompts.xss_prompt_builder import XssPromptBuilder
from app.services.analysis_service import AnalysisError, AnalysisService
from app.services.analysis_trace import job_id_context, stage_event
from app.services.error_codes import error_code
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder
from app.services.xss_finding_mapper import XssFindingMapper

logger = logging.getLogger("uvicorn.error")


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    payload = ErrorResponse(error=ErrorDetail(code=code, message=message))
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def build_analyzer(mode: str | None = None) -> Analyzer:
    """Assemble one runtime strategy without performing model or network calls."""
    selected_mode = mode if mode is not None else os.getenv("ANALYZER_MODE", "rule")
    if selected_mode == "rule":
        return RuleAnalyzer()
    if selected_mode == "mock":
        return MockAnalyzer()
    if selected_mode == "llm":
        return LLMAnalyzer(
            OllamaClient(
                OllamaConfig.from_env(),
                response_schema=XssAnalysisResult.model_json_schema(),
            ),
            normalizer=HttpNormalizer(),
            feature_extractor=InjectionFeatureExtractor(),
            input_builder=XssAnalysisInputBuilder(),
            prompt_builder=XssPromptBuilder(),
            output_parser=XssStructuredOutputParser(),
            finding_mapper=XssFindingMapper(),
        )
    raise ValueError("ANALYZER_MODE must be rule, mock or llm")


def create_app(analyzer: Analyzer | None = None) -> FastAPI:
    """Composition root: swap the analyzer here without changing the router."""
    application = FastAPI(title="Infinite Monkey Backend", version="0.0")
    if analyzer is None:
        analyzer = build_analyzer()
    application.state.analysis_service = AnalysisService(analyzer)
    application.include_router(router)

    @application.middleware("http")
    async def analysis_trace(request: Request, call_next):
        if request.url.path != "/api/v1/analyze":
            return await call_next(request)
        candidate = request.headers.get("X-Infinite-Monkey-Job-Id")
        try:
            job_id = str(UUID(candidate)) if candidate else str(uuid4())
        except (ValueError, AttributeError):
            job_id = str(uuid4())
        token = job_id_context.set(job_id)
        request.state.analysis_started = time.perf_counter()
        stage_event("request_received", "success", request.state.analysis_started)
        try:
            return await call_next(request)
        finally:
            job_id_context.reset(token)

    @application.exception_handler(RequestValidationError)
    async def invalid_request(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Do not echo rejected input: it can contain credentials or raw traffic.
        stage_event("analysis_complete", "failed", request.state.analysis_started,
                    error_code="INVALID_HTTP_TRANSACTION")
        return error_response(
            422, "INVALID_HTTP_TRANSACTION", "Invalid HTTP transaction or JSON body."
        )

    @application.exception_handler(AnalysisError)
    async def analysis_failed(request: Request, exc: AnalysisError) -> JSONResponse:
        logger.error("analysis_failed error_type=%s", type(exc).__name__)
        stage_event("analysis_complete", "failed", request.state.analysis_started,
                    error_code="ANALYSIS_FAILED")
        return error_response(500, "ANALYSIS_FAILED", "Analysis could not complete.")

    @application.exception_handler(LLMClientError)
    @application.exception_handler(XssOutputError)
    @application.exception_handler(LLMAnalysisLimitError)
    async def expected_ai_failure(request: Request, exc: Exception) -> JSONResponse:
        logger.error("analysis_failed error_type=%s", type(exc).__name__)
        code = error_code(exc)
        stage_event("analysis_complete", "failed", request.state.analysis_started,
                    error_code=code)
        return error_response(500, code, "Analysis could not complete.")

    @application.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("internal_error error_type=%s", type(exc).__name__)
        stage_event("analysis_complete", "failed", request.state.analysis_started,
                    error_code="INTERNAL_ERROR")
        return error_response(500, "INTERNAL_ERROR", "Unexpected backend error.")

    return application


app = create_app()

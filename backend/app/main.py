import logging
import os
import time
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.analyze import ErrorDetail, ErrorResponse, router
from app.api.authentication import router as authentication_router
from app.api.authentication_active import router as authentication_active_router
from app.api.authorization import router as authorization_router
from app.api.authorization_active import router as authorization_active_router
from app.api.command_injection_active import router as command_injection_active_router
from app.api.context_access import router as context_access_router
from app.api.family import router as family_router
from app.api.jwt_oauth import router as jwt_oauth_router
from app.api.preliminary import router as preliminary_router
from app.api.sequence import router as sequence_router
from app.api.ssti_active import router as ssti_active_router
from app.api.triage import router as triage_router
from app.api.xss_active import router as xss_active_router
from app.api.xss_bypass import router as xss_bypass_router
from app.api.xxe_active import router as xxe_active_router
from app.domain.errors import AnalysisError
from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.infrastructure.analyzers.composite_analyzer import CompositeAnalyzer
from app.infrastructure.analyzers.llm_analyzer import (
    LLMAnalysisLimitError,
    LLMAnalyzer,
)
from app.infrastructure.analyzers.llm_context_analyzer import (
    LLMContextAnalyzer,
    max_calls_from_env,
)
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.infrastructure.analyzers.registry import (
    build_family_analyzers,
    build_family_suite,
)
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.infrastructure.llm.family_review import family_review
from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig
from app.parsers.xss_structured_output_parser import (
    XssOutputError,
    XssStructuredOutputParser,
)
from app.prompts.xss_prompt_builder import XssPromptBuilder
from app.rag.auth_analysis_service import AuthenticationAnalysisService
from app.rag.auth_retrieval import AuthenticationRetrievalService
from app.rag.authorization_analysis_service import AuthorizationAnalysisService
from app.rag.authorization_retrieval import AuthorizationRetrievalService
from app.rag.context_access_analysis_service import ContextAccessAnalysisService
from app.rag.context_access_retrieval import ContextAccessRetrievalService
from app.rag.jwt_oauth_analysis_service import JwtOauthAnalysisService
from app.rag.jwt_oauth_retrieval import JwtOauthRetrievalService
from app.rag.lookup import KnowledgeLookup
from app.services.analysis_service import AnalysisService
from app.services.analysis_trace import job_id_context, stage_event
from app.services.authentication_active_service import (
    AuthenticationActiveError,
    AuthenticationActiveService,
)
from app.services.authorization_active_service import AuthorizationActiveService
from app.services.bug_boundary_service import BugBoundaryService
from app.services.command_injection_active_service import (
    CommandInjectionActiveError,
    CommandInjectionActiveService,
)
from app.services.context_access_active_service import ContextAccessActiveService
from app.services.error_codes import error_code
from app.services.family_probe_service import FamilyProbeError, FamilyProbeService
from app.services.http_normalizer import HttpNormalizer
from app.services.jwt_oauth_active_service import JwtOauthActiveService
from app.services.preliminary_test_service import (
    PreliminaryError,
    PreliminaryTestService,
)
from app.services.sequence_analysis_service import SequenceAnalysisService
from app.services.ssti_active_service import SstiActiveError, SstiActiveService
from app.services.xss_active_service import XssActiveError, XssActiveService
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder
from app.services.xss_browser_verification_service import (
    XssBrowserVerificationError,
    XssBrowserVerificationService,
)
from app.services.xss_bypass_service import XssBypassError, XssBypassService
from app.services.xss_finding_mapper import XssFindingMapper
from app.services.xxe_active_service import XxeActiveError, XxeActiveService

logger = logging.getLogger("uvicorn.error")


def completion_stage(request: Request) -> str:
    if request.url.path == "/api/v1/triage":
        return "triage_complete"
    if request.url.path.startswith("/api/v1/xss/active"):
        return "xss_active_complete"
    if request.url.path.startswith("/api/v1/xss/browser-verifications"):
        return "xss_browser_verification_complete"
    if request.url.path.startswith("/api/v1/xss/bypass-runs"):
        return "xss_bypass_complete"
    if request.url.path.startswith("/api/v1/ssti/active"):
        return "ssti_active_complete"
    if request.url.path.startswith("/api/v1/command-injection/active"):
        return "command_injection_active_complete"
    if request.url.path.startswith("/api/v1/xxe/active"):
        return "xxe_active_complete"
    if request.url.path.startswith("/api/v1/authentication/active"):
        return "authentication_active_complete"
    if request.url.path.startswith("/api/v1/authentication/"):
        return "authentication_retrieve_complete"
    if request.url.path.startswith("/api/v1/family/"):
        return "family_analysis_complete"
    if request.url.path.startswith("/api/v1/preliminary/"):
        return "preliminary_test_complete"
    if request.url.path == "/api/v1/sequence/analyze":
        return "sequence_analysis_complete"
    if request.url.path.startswith("/api/v1/jwt-oauth/active"):
        return "jwt_oauth_active_complete"
    if request.url.path.startswith("/api/v1/jwt-oauth/"):
        return "jwt_oauth_retrieve_complete"
    if request.url.path.startswith("/api/v1/context-access/active"):
        return "context_access_active_complete"
    if request.url.path.startswith("/api/v1/context-access/"):
        return "context_access_retrieve_complete"
    return "analysis_complete"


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
    if selected_mode == "llm_context":
        return LLMContextAnalyzer(
            OllamaClient(OllamaConfig.from_env()),
            max_calls=max_calls_from_env(),
        )
    if selected_mode == "family":
        # Baseline rules plus the vulnerability-family analyzers;
        # ANALYZER_FAMILIES (comma-separated registry keys) narrows the set and
        # FAMILY_REVIEW=llm|rag adds the Ollama review (rag: + knowledge base).
        selected = os.getenv("ANALYZER_FAMILIES", "").strip()
        families = [f.strip() for f in selected.split(",")] if selected else None
        llm_client, retriever = family_review()
        suite = build_family_suite(families, llm_client, retriever)
        return CompositeAnalyzer([RuleAnalyzer(), suite])
    raise ValueError("ANALYZER_MODE must be rule, mock, llm, llm_context or family")


def create_app(
    analyzer: Analyzer | None = None,
    xss_active_service: XssActiveService | None = None,
    xss_browser_verification_service: XssBrowserVerificationService | None = None,
    xss_bypass_service: XssBypassService | None = None,
    ssti_active_service: SstiActiveService | None = None,
    auth_retrieval_service: AuthenticationRetrievalService | None = None,
    auth_analysis_service: AuthenticationAnalysisService | None = None,
    authentication_active_service: AuthenticationActiveService | None = None,
    authorization_retrieval_service: AuthorizationRetrievalService | None = None,
    authorization_analysis_service: AuthorizationAnalysisService | None = None,
    authorization_active_service: AuthorizationActiveService | None = None,
    jwt_oauth_retrieval_service: JwtOauthRetrievalService | None = None,
    jwt_oauth_analysis_service: JwtOauthAnalysisService | None = None,
    jwt_oauth_active_service: JwtOauthActiveService | None = None,
    context_access_retrieval_service: ContextAccessRetrievalService | None = None,
    context_access_analysis_service: ContextAccessAnalysisService | None = None,
    context_access_active_service: ContextAccessActiveService | None = None,
) -> FastAPI:
    """Composition root: swap the analyzer here without changing the router."""
    application = FastAPI(title="Infinite Monkey Backend", version="0.0")
    if analyzer is None:
        analyzer = build_analyzer()
        configured_mode = os.getenv("ANALYZER_MODE", "rule")
    else:
        configured_mode = "unknown"
    application.state.analysis_service = AnalysisService(analyzer)
    family_llm, family_retriever = (
        family_review() if configured_mode == "family" else (None, None)
    )
    application.state.family_analysis_services = {
        name: AnalysisService(family_analyzer)
        for name, family_analyzer in build_family_analyzers(
            llm_client=family_llm,
            retriever=family_retriever,
        ).items()
    }
    application.state.triage_service = BugBoundaryService()
    application.state.sequence_analysis_service = SequenceAnalysisService()
    # Rule-only analyzers build the query; the index is loaded on first use.
    application.state.knowledge_lookup = KnowledgeLookup(build_family_analyzers())

    def llm_factory():
        return OllamaClient(OllamaConfig.from_env(), response_schema=None)

    application.state.xss_active_service = xss_active_service or XssActiveService(
        None,
        llm_client_factory=llm_factory,
    )
    application.state.xss_browser_verification_service = (
        xss_browser_verification_service
        or XssBrowserVerificationService(
            application.state.xss_active_service,
            llm_client_factory=llm_factory,
        )
    )
    application.state.xss_bypass_service = xss_bypass_service or XssBypassService(
        application.state.xss_active_service,
        llm_client_factory=llm_factory,
    )
    application.state.xss_browser_verification_service.bypass_service = (
        application.state.xss_bypass_service
    )
    application.state.llm_client_factory = llm_factory
    command_planner = os.getenv("COMMAND_INJECTION_PLANNER", "qwen").strip().lower()
    if command_planner not in {"qwen", "rule"}:
        raise ValueError("COMMAND_INJECTION_PLANNER must be qwen or rule")
    application.state.command_injection_active_service = CommandInjectionActiveService(
        llm_client_factory=llm_factory if command_planner == "qwen" else None,
    )
    application.state.xxe_active_service = XxeActiveService(
        llm_client_factory=llm_factory if command_planner == "qwen" else None,
    )
    application.state.ssti_active_service = ssti_active_service or SstiActiveService(
        llm_client_factory=llm_factory,
    )
    application.state.auth_retrieval = (
        auth_retrieval_service or AuthenticationRetrievalService()
    )
    application.state.auth_analysis = auth_analysis_service or (
        AuthenticationAnalysisService(application.state.auth_retrieval)
    )
    application.state.authentication_active_service = (
        authentication_active_service
        or AuthenticationActiveService(
            retrieval=application.state.auth_retrieval,
            llm_client_factory=llm_factory,
        )
    )
    application.state.analyzer_mode = configured_mode
    application.include_router(router)
    application.include_router(family_router)
    application.include_router(sequence_router)
    application.include_router(triage_router)
    application.include_router(xss_active_router)
    application.include_router(xss_bypass_router)
    application.include_router(ssti_active_router)
    application.include_router(command_injection_active_router)
    application.include_router(xxe_active_router)
    application.state.authorization_retrieval = (
        authorization_retrieval_service or AuthorizationRetrievalService()
    )
    application.state.authorization_analysis = (
        authorization_analysis_service
        or AuthorizationAnalysisService(application.state.authorization_retrieval)
    )
    application.state.authorization_active_service = (
        authorization_active_service
        or AuthorizationActiveService(
            retrieval=application.state.authorization_retrieval,
            llm_client_factory=llm_factory,
        )
    )
    application.include_router(authentication_router)
    application.include_router(authentication_active_router)
    application.include_router(authorization_router)
    application.include_router(authorization_active_router)
    application.state.jwt_oauth_retrieval = (
        jwt_oauth_retrieval_service or JwtOauthRetrievalService()
    )
    application.state.jwt_oauth_analysis = (
        jwt_oauth_analysis_service
        or JwtOauthAnalysisService(application.state.jwt_oauth_retrieval)
    )
    application.state.jwt_oauth_active_service = (
        jwt_oauth_active_service
        or JwtOauthActiveService(
            retrieval=application.state.jwt_oauth_retrieval,
            llm_client_factory=llm_factory,
        )
    )
    application.include_router(jwt_oauth_router)
    application.state.context_access_retrieval = (
        context_access_retrieval_service or ContextAccessRetrievalService()
    )
    application.state.context_access_analysis = (
        context_access_analysis_service
        or ContextAccessAnalysisService(application.state.context_access_retrieval)
    )
    application.state.context_access_active_service = (
        context_access_active_service
        or ContextAccessActiveService(
            retrieval=application.state.context_access_retrieval,
            llm_client_factory=llm_factory,
        )
    )
    application.include_router(context_access_router)
    # Behaviour-driven workflow: input surface, preliminary test, SQLi/NoSQLi probes.
    application.state.preliminary_test_service = PreliminaryTestService(
        application.state.triage_service, configured_mode
    )
    application.state.family_probe_service = FamilyProbeService()
    application.include_router(preliminary_router)

    @application.middleware("http")
    async def analysis_trace(request: Request, call_next):
        if request.url.path.startswith("/api/v1/xxe/active/callback/"):
            return await call_next(request)
        if (
            request.url.path not in {"/api/v1/analyze", "/api/v1/triage"}
            and not request.url.path.startswith("/api/v1/family/")
            and request.url.path != "/api/v1/sequence/analyze"
            and not request.url.path.startswith("/api/v1/xss/active")
            and not request.url.path.startswith("/api/v1/xss/browser-verifications")
            and not request.url.path.startswith("/api/v1/xss/bypass-runs")
            and not request.url.path.startswith("/api/v1/ssti/")
            and not request.url.path.startswith("/api/v1/command-injection/")
            and not request.url.path.startswith("/api/v1/xxe/active/")
            and not request.url.path.startswith("/api/v1/authentication/")
            and not request.url.path.startswith("/api/v1/authorization/")
            and not request.url.path.startswith("/api/v1/jwt-oauth/")
            and not request.url.path.startswith("/api/v1/context-access/")
            and not request.url.path.startswith("/api/v1/preliminary/")
        ):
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
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code="INVALID_HTTP_TRANSACTION",
        )
        return error_response(
            422, "INVALID_HTTP_TRANSACTION", "Invalid HTTP transaction or JSON body."
        )

    @application.exception_handler(AnalysisError)
    async def analysis_failed(request: Request, exc: AnalysisError) -> JSONResponse:
        logger.error("analysis_failed error_type=%s", type(exc).__name__)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code="ANALYSIS_FAILED",
        )
        return error_response(500, "ANALYSIS_FAILED", "Analysis could not complete.")

    @application.exception_handler(LLMClientError)
    @application.exception_handler(XssOutputError)
    @application.exception_handler(LLMAnalysisLimitError)
    async def expected_ai_failure(request: Request, exc: Exception) -> JSONResponse:
        logger.error("analysis_failed error_type=%s", type(exc).__name__)
        code = error_code(exc)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=code,
        )
        return error_response(500, code, "Analysis could not complete.")

    @application.exception_handler(SstiActiveError)
    async def ssti_active_failed(
        request: Request, exc: SstiActiveError
    ) -> JSONResponse:
        logger.error("ssti_active_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(CommandInjectionActiveError)
    async def command_injection_active_failed(
        request: Request, exc: CommandInjectionActiveError
    ) -> JSONResponse:
        logger.error("command_injection_active_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=422,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(PreliminaryError)
    @application.exception_handler(FamilyProbeError)
    async def behavior_workflow_failed(
        request: Request, exc: PreliminaryError | FamilyProbeError
    ) -> JSONResponse:
        logger.error("behavior_workflow_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(XxeActiveError)
    async def xxe_active_failed(request: Request, exc: XxeActiveError) -> JSONResponse:
        logger.error("xxe_active_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=422,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(AuthenticationActiveError)
    async def authentication_active_failed(
        request: Request, exc: AuthenticationActiveError
    ) -> JSONResponse:
        logger.error("authentication_active_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=422,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(XssActiveError)
    async def xss_active_failed(request: Request, exc: XssActiveError) -> JSONResponse:
        logger.error("xss_active_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(XssBrowserVerificationError)
    async def xss_browser_verification_failed(
        request: Request, exc: XssBrowserVerificationError
    ) -> JSONResponse:
        logger.error("xss_browser_verification_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(XssBypassError)
    async def xss_bypass_failed(request: Request, exc: XssBypassError) -> JSONResponse:
        logger.error("xss_bypass_failed error_code=%s", exc.code)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code=exc.code,
        )
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    @application.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("internal_error error_type=%s", type(exc).__name__)
        stage_event(
            completion_stage(request),
            "failed",
            request.state.analysis_started,
            error_code="INTERNAL_ERROR",
        )
        return error_response(500, "INTERNAL_ERROR", "Unexpected backend error.")

    return application


app = create_app()

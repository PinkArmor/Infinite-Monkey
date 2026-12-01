"""FastAPI router for JWT and OAuth RAG retrieval, analysis, active testing, and replay."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.jwt_oauth_active import (
    JwtOauthActiveConfirmResponse,
    JwtOauthActivePlanRequest,
    JwtOauthActivePlanResponse,
    JwtOauthActiveRunResponse,
    JwtOauthActiveRunStartRequest,
)
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.rag.jwt_oauth_analysis_service import (
    JwtOauthAnalysisService,
    JwtOauthOutputError,
)
from app.rag.jwt_oauth_retrieval import JwtOauthRetrievalService
from app.rag.logic_notes import LogicIndexError
from app.services.error_codes import error_code
from app.services.jwt_oauth_active_service import (
    JwtOauthActiveError,
    JwtOauthActiveService,
)

router = APIRouter()


class JwtOauthRetrievedNote(BaseModel):
    logic_id: str
    category: str
    content: str
    source_url: str
    score: float


class JwtOauthRetrievalResponse(BaseModel):
    category: Literal["jwt_oauth"] = "jwt_oauth"
    retrieved_notes: list[JwtOauthRetrievedNote]


class JwtOauthSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float


class JwtOauthHypothesisModel(BaseModel):
    type: str
    reason: str
    evidence: list[str]
    missing_information: list[str]
    recommended_checks: list[str]


class JwtOauthAnalysisResponse(BaseModel):
    category: Literal["jwt_oauth"] = "jwt_oauth"
    observed: str
    endpoint_function: str
    hypotheses: list[JwtOauthHypothesisModel]
    retrieved_sources: list[JwtOauthSource]
    needs_verification: Literal[True] = True


def get_retrieval_service(request: Request) -> JwtOauthRetrievalService:
    return request.app.state.jwt_oauth_retrieval


def get_analysis_service(request: Request) -> JwtOauthAnalysisService:
    return request.app.state.jwt_oauth_analysis


def get_active_service(request: Request) -> JwtOauthActiveService:
    return request.app.state.jwt_oauth_active_service


_OUTPUT_MESSAGES = {
    "OUTPUT_JSON_INVALID": "Model output was not valid JSON.",
    "OUTPUT_SCHEMA_INVALID": "Model output did not match the JWT/OAuth schema.",
    "OUTPUT_GROUNDING_FAILED": "Model evidence was not present in the observation.",
    "MODEL_OUTPUT_LIMIT": "Model output reached its token limit.",
}


@router.post(
    "/api/v1/jwt-oauth/retrieve",
    response_model=JwtOauthRetrievalResponse,
)
def retrieve_jwt_oauth(
    transaction: HttpTransaction,
    service: Annotated[JwtOauthRetrievalService, Depends(get_retrieval_service)],
) -> JwtOauthRetrievalResponse | JSONResponse:
    try:
        hits = service.retrieve(transaction)
    except LogicIndexError as exc:
        return _error(503, "JWT_OAUTH_INDEX_NOT_READY", str(exc))
    return JwtOauthRetrievalResponse(
        retrieved_notes=[
            JwtOauthRetrievedNote(
                logic_id=hit.logic_id,
                category=hit.category,
                content=hit.text,
                source_url=hit.source_url,
                score=hit.score,
            )
            for hit in hits
        ]
    )


@router.post(
    "/api/v1/jwt-oauth/analyze",
    response_model=JwtOauthAnalysisResponse,
)
def analyze_jwt_oauth(
    transaction: HttpTransaction,
    service: Annotated[JwtOauthAnalysisService, Depends(get_analysis_service)],
) -> JwtOauthAnalysisResponse | JSONResponse:
    try:
        body = service.analyze(transaction)
    except LogicIndexError as exc:
        return _error(503, "JWT_OAUTH_INDEX_NOT_READY", str(exc))
    except JwtOauthOutputError as exc:
        return _error(500, exc.code, _OUTPUT_MESSAGES[exc.code])
    except OllamaOutputLimitError:
        return _error(500, "MODEL_OUTPUT_LIMIT", _OUTPUT_MESSAGES["MODEL_OUTPUT_LIMIT"])
    except LLMClientError as exc:
        return _error(500, error_code(exc), "JWT/OAuth analysis could not complete.")
    return JwtOauthAnalysisResponse.model_validate(body)


@router.post(
    "/api/v1/jwt-oauth/active/plan",
    response_model=JwtOauthActivePlanResponse,
)
def create_jwt_oauth_active_plan(
    request_body: JwtOauthActivePlanRequest,
    service: Annotated[JwtOauthActiveService, Depends(get_active_service)],
) -> JwtOauthActivePlanResponse | JSONResponse:
    try:
        return service.create_plan(
            request_body.transaction, request_body.hypothesis_types
        )
    except JwtOauthActiveError as exc:
        return _active_error(exc)


@router.post(
    "/api/v1/jwt-oauth/active/runs",
    response_model=JwtOauthActiveRunResponse,
)
def start_jwt_oauth_active_run(
    request_body: JwtOauthActiveRunStartRequest,
    service: Annotated[JwtOauthActiveService, Depends(get_active_service)],
) -> JwtOauthActiveRunResponse | JSONResponse:
    try:
        return service.start_run(
            request_body.plan_id,
            request_body.candidate_id,
            request_body.user_confirmed,
        )
    except JwtOauthActiveError as exc:
        return _active_error(exc)


@router.get(
    "/api/v1/jwt-oauth/active/runs/{run_id}",
    response_model=JwtOauthActiveRunResponse,
)
def get_jwt_oauth_active_run(
    run_id: str,
    service: Annotated[JwtOauthActiveService, Depends(get_active_service)],
) -> JwtOauthActiveRunResponse | JSONResponse:
    try:
        return service.get_run(run_id)
    except JwtOauthActiveError as exc:
        return _active_error(exc)


@router.post(
    "/api/v1/jwt-oauth/active/runs/{run_id}/confirm",
    response_model=JwtOauthActiveConfirmResponse,
)
def confirm_jwt_oauth_active_run(
    run_id: str,
    service: Annotated[JwtOauthActiveService, Depends(get_active_service)],
) -> JwtOauthActiveConfirmResponse | JSONResponse:
    try:
        return service.confirm(run_id)
    except JwtOauthActiveError as exc:
        return _active_error(exc)


def _error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"status": "error", "error": {"code": code, "message": message}},
    )


def _active_error(exc: JwtOauthActiveError) -> JSONResponse:
    status = (
        503
        if exc.code == "JWT_OAUTH_INDEX_NOT_READY"
        else 404
        if exc.code.endswith(
            ("PLAN_NOT_FOUND", "PLAN_EXPIRED", "CANDIDATE_NOT_FOUND", "RUN_NOT_FOUND")
        )
        else 422
    )
    return _error(status, exc.code, str(exc))

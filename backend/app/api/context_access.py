"""FastAPI router for Context-Dependent Access Control RAG retrieval, analysis, active testing, and replay."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.context_access_active import (
    ContextAccessActiveConfirmResponse,
    ContextAccessActivePlanRequest,
    ContextAccessActivePlanResponse,
    ContextAccessActiveRunResponse,
    ContextAccessActiveRunStartRequest,
)
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.rag.context_access_analysis_service import (
    ContextAccessAnalysisService,
    ContextAccessOutputError,
)
from app.rag.context_access_retrieval import ContextAccessRetrievalService
from app.rag.logic_notes import LogicIndexError
from app.services.context_access_active_service import (
    ContextAccessActiveError,
    ContextAccessActiveService,
)
from app.services.error_codes import error_code

router = APIRouter()


class ContextAccessRetrievedNote(BaseModel):
    logic_id: str
    category: str
    content: str
    source_url: str
    score: float


class ContextAccessRetrievalResponse(BaseModel):
    category: Literal["context_access_control"] = "context_access_control"
    retrieved_notes: list[ContextAccessRetrievedNote]


class ContextAccessSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float


class ContextAccessHypothesisModel(BaseModel):
    type: str
    reason: str
    evidence: list[str]
    missing_information: list[str]
    recommended_checks: list[str]


class ContextAccessAnalysisResponse(BaseModel):
    category: Literal["context_access_control"] = "context_access_control"
    observed: str
    endpoint_function: str
    hypotheses: list[ContextAccessHypothesisModel]
    retrieved_sources: list[ContextAccessSource]
    needs_verification: Literal[True] = True


def get_retrieval_service(request: Request) -> ContextAccessRetrievalService:
    return request.app.state.context_access_retrieval


def get_analysis_service(request: Request) -> ContextAccessAnalysisService:
    return request.app.state.context_access_analysis


def get_active_service(request: Request) -> ContextAccessActiveService:
    return request.app.state.context_access_active_service


@router.post(
    "/api/v1/context-access/retrieve",
    response_model=ContextAccessRetrievalResponse,
)
def retrieve_context_access_notes(
    transaction: HttpTransaction,
    service: Annotated[ContextAccessRetrievalService, Depends(get_retrieval_service)],
):
    try:
        hits = service.retrieve(transaction)
    except LogicIndexError as exc:
        return _error(503, "CONTEXT_ACCESS_INDEX_NOT_READY", str(exc))
    return ContextAccessRetrievalResponse(
        retrieved_notes=[
            ContextAccessRetrievedNote(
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
    "/api/v1/context-access/analyze",
    response_model=ContextAccessAnalysisResponse,
)
def analyze_context_access(
    transaction: HttpTransaction,
    service: Annotated[ContextAccessAnalysisService, Depends(get_analysis_service)],
):
    try:
        body = service.analyze(transaction)
    except LogicIndexError as exc:
        return _error(503, "CONTEXT_ACCESS_INDEX_NOT_READY", str(exc))
    except ContextAccessOutputError as exc:
        return _error(500, exc.code, exc.code)
    except OllamaOutputLimitError:
        return _error(
            500, "MODEL_OUTPUT_LIMIT", "Model output reached its token limit."
        )
    except LLMClientError as exc:
        return _error(
            500,
            error_code(exc),
            "Context-Dependent Access Control analysis could not complete.",
        )
    return ContextAccessAnalysisResponse.model_validate(body)


@router.post(
    "/api/v1/context-access/active/plan",
    response_model=ContextAccessActivePlanResponse,
)
def create_context_access_active_plan(
    body: ContextAccessActivePlanRequest,
    service: Annotated[ContextAccessActiveService, Depends(get_active_service)],
):
    try:
        return service.create_plan(body.transaction, body.hypothesis_types)
    except ContextAccessActiveError as exc:
        return _active_error(exc)


@router.post(
    "/api/v1/context-access/active/runs",
    response_model=ContextAccessActiveRunResponse,
)
def start_context_access_active_run(
    body: ContextAccessActiveRunStartRequest,
    service: Annotated[ContextAccessActiveService, Depends(get_active_service)],
):
    try:
        return service.start_run(body.plan_id, body.candidate_id, body.user_confirmed)
    except ContextAccessActiveError as exc:
        return _active_error(exc)


@router.get(
    "/api/v1/context-access/active/runs/{run_id}",
    response_model=ContextAccessActiveRunResponse,
)
def get_context_access_active_run(
    run_id: str,
    service: Annotated[ContextAccessActiveService, Depends(get_active_service)],
):
    try:
        return service.get_run(run_id)
    except ContextAccessActiveError as exc:
        return _active_error(exc)


@router.post(
    "/api/v1/context-access/active/runs/{run_id}/confirm",
    response_model=ContextAccessActiveConfirmResponse,
)
def confirm_context_access_active_run(
    run_id: str,
    service: Annotated[ContextAccessActiveService, Depends(get_active_service)],
):
    try:
        return service.confirm(run_id)
    except ContextAccessActiveError as exc:
        return _active_error(exc)


def _error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"status": "error", "error": {"code": code, "message": message}},
    )


def _active_error(exc: ContextAccessActiveError) -> JSONResponse:
    status = 403
    if exc.code.endswith("NOT_FOUND") or exc.code.endswith("EXPIRED"):
        status = 404
    elif exc.code.endswith("NO_CANDIDATE") or exc.code.endswith("MODEL_OUTPUT"):
        status = 422
    elif exc.code.endswith("MODEL_OUTPUT_LIMIT"):
        status = 500
    elif exc.code.endswith("NOT_READY") or exc.code.endswith("UNAVAILABLE"):
        status = 503
    return _error(status, exc.code, str(exc))

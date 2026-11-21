from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.rag.authorization_analysis_service import AuthorizationAnalysisService
from app.rag.authorization_output import AuthorizationOutputError
from app.rag.authorization_retrieval import AuthorizationRetrievalService
from app.rag.logic_notes import LogicIndexError
from app.services.error_codes import error_code

router = APIRouter()


class AuthorizationHypothesisModel(BaseModel):
    type: str
    reason: str
    evidence: list[str]
    missing_information: list[str]
    recommended_checks: list[str]


class AuthorizationSourceModel(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float


class AuthorizationAnalysisResponse(BaseModel):
    category: Literal["authorization"] = "authorization"
    observed: str
    endpoint_function: str
    hypotheses: list[AuthorizationHypothesisModel]
    retrieved_sources: list[AuthorizationSourceModel]
    needs_verification: Literal[True] = True


def get_retrieval(request: Request) -> AuthorizationRetrievalService:
    return request.app.state.authorization_retrieval


def get_analysis(request: Request) -> AuthorizationAnalysisService:
    return request.app.state.authorization_analysis


@router.post("/api/v1/authorization/retrieve")
def retrieve_authorization(
    transaction: HttpTransaction,
    service: Annotated[AuthorizationRetrievalService, Depends(get_retrieval)],
):
    try:
        hits = service.retrieve(transaction)
    except LogicIndexError as exc:
        return _error(503, "AUTHORIZATION_INDEX_NOT_READY", str(exc))
    return {
        "category": "authorization",
        "retrieved_notes": [
            {
                "logic_id": hit.logic_id,
                "category": hit.category,
                "content": hit.text,
                "source_url": hit.source_url,
                "score": hit.score,
            }
            for hit in hits
        ],
    }


@router.post(
    "/api/v1/authorization/analyze",
    response_model=AuthorizationAnalysisResponse,
)
def analyze_authorization(
    transaction: HttpTransaction,
    service: Annotated[AuthorizationAnalysisService, Depends(get_analysis)],
):
    try:
        body = service.analyze(transaction)
    except LogicIndexError as exc:
        return _error(503, "AUTHORIZATION_INDEX_NOT_READY", str(exc))
    except AuthorizationOutputError as exc:
        return _error(500, exc.code, exc.code)
    except OllamaOutputLimitError:
        return _error(
            500, "MODEL_OUTPUT_LIMIT", "Model output reached its token limit."
        )
    except LLMClientError as exc:
        return _error(
            500, error_code(exc), "Authorization analysis could not complete."
        )
    return AuthorizationAnalysisResponse.model_validate(body)


def _error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"status": "error", "error": {"code": code, "message": message}},
    )

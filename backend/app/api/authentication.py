from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.domain.interfaces.llm_client import LLMClientError
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.llm.ollama_client import OllamaOutputLimitError
from app.rag.auth_analysis_service import AuthenticationAnalysisService
from app.rag.auth_output import AuthOutputError
from app.rag.auth_retrieval import AuthenticationRetrievalService
from app.rag.logic_notes import AuthenticationIndexError
from app.services.error_codes import error_code

router = APIRouter()


class RetrievedNote(BaseModel):
    logic_id: str
    category: str
    content: str
    source_url: str
    score: float


class AuthenticationRetrievalResponse(BaseModel):
    category: Literal["authentication"] = "authentication"
    retrieved_notes: list[RetrievedNote]


def get_retrieval_service(request: Request) -> AuthenticationRetrievalService:
    return request.app.state.auth_retrieval


def get_analysis_service(request: Request) -> AuthenticationAnalysisService:
    return request.app.state.auth_analysis


_OUTPUT_MESSAGES = {
    "OUTPUT_JSON_INVALID": "Model output was not valid JSON.",
    "OUTPUT_SCHEMA_INVALID": "Model output did not match the authentication schema.",
    "OUTPUT_GROUNDING_FAILED": "Model evidence was not present in the observation.",
    "MODEL_OUTPUT_LIMIT": "Model output reached its token limit.",
}


@router.post(
    "/api/v1/authentication/retrieve",
    response_model=AuthenticationRetrievalResponse,
)
def retrieve_authentication(
    transaction: HttpTransaction,
    service: Annotated[AuthenticationRetrievalService, Depends(get_retrieval_service)],
) -> AuthenticationRetrievalResponse | JSONResponse:
    try:
        hits = service.retrieve(transaction)
    except AuthenticationIndexError as exc:
        return JSONResponse(
            status_code=503,
            content={
                "status": "error",
                "error": {"code": "AUTH_INDEX_NOT_READY", "message": str(exc)},
            },
        )
    return AuthenticationRetrievalResponse(
        retrieved_notes=[
            RetrievedNote(
                logic_id=hit.logic_id,
                category=hit.category,
                content=hit.text,
                source_url=hit.source_url,
                score=hit.score,
            )
            for hit in hits
        ]
    )


class AuthSource(BaseModel):
    logic_id: str
    category: str
    source_url: str
    score: float


class AuthHypothesisModel(BaseModel):
    type: str
    reason: str
    evidence: list[str]
    missing_information: list[str]
    recommended_checks: list[str]


class AuthenticationAnalysisResponse(BaseModel):
    category: Literal["authentication"] = "authentication"
    observed: str
    endpoint_function: str
    hypotheses: list[AuthHypothesisModel]
    retrieved_sources: list[AuthSource]
    needs_verification: Literal[True] = True


@router.post(
    "/api/v1/authentication/analyze",
    response_model=AuthenticationAnalysisResponse,
)
def analyze_authentication(
    transaction: HttpTransaction,
    service: Annotated[AuthenticationAnalysisService, Depends(get_analysis_service)],
) -> AuthenticationAnalysisResponse | JSONResponse:
    try:
        body = service.analyze(transaction)
    except AuthenticationIndexError as exc:
        return _error(503, "AUTH_INDEX_NOT_READY", str(exc))
    except AuthOutputError as exc:
        return _error(500, exc.code, _OUTPUT_MESSAGES[exc.code])
    except OllamaOutputLimitError:
        return _error(500, "MODEL_OUTPUT_LIMIT", _OUTPUT_MESSAGES["MODEL_OUTPUT_LIMIT"])
    except LLMClientError as exc:
        return _error(
            500, error_code(exc), "Authentication analysis could not complete."
        )
    return AuthenticationAnalysisResponse.model_validate(body)


def _error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"status": "error", "error": {"code": code, "message": message}},
    )

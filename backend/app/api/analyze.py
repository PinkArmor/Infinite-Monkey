from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, model_serializer

from app.domain.models.analysis_outcome import AnalysisScope
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.technology_hint import TechnologyHint
from app.services.analysis_service import AnalysisService
from app.services.analysis_trace import stage_event

router = APIRouter()


class AnalyzeResponse(BaseModel):
    status: Literal["success"] = "success"
    findings: list[Finding]
    analysis_scope: AnalysisScope | None = None
    technologies: tuple[TechnologyHint, ...] | None = None

    @model_serializer(mode="wrap")
    def serialize(self, handler):
        payload = handler(self)
        if self.analysis_scope is None:
            payload.pop("analysis_scope", None)
        if not self.technologies:
            payload.pop("technologies", None)
        return payload


class ErrorDetail(BaseModel):
    code: Literal[
        "INVALID_HTTP_TRANSACTION",
        "ANALYSIS_FAILED",
        "INTERNAL_ERROR",
        "MODEL_UNAVAILABLE",
        "MODEL_TIMEOUT",
        "MODEL_TRANSPORT_ERROR",
        "MODEL_HTTP_ERROR",
        "MODEL_OUTPUT_LIMIT",
        "MODEL_RESPONSE_INVALID",
        "OUTPUT_JSON_INVALID",
        "OUTPUT_SIZE_LIMIT",
        "OUTPUT_SCHEMA_INVALID",
        "OUTPUT_GROUNDING_FAILED",
        "ANALYSIS_LIMIT_EXCEEDED",
    ]
    message: str


class ErrorResponse(BaseModel):
    status: Literal["error"] = "error"
    error: ErrorDetail


def get_analysis_service(request: Request) -> AnalysisService:
    return request.app.state.analysis_service


@router.post(
    "/api/v1/analyze",
    response_model=AnalyzeResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def analyze(
    transaction: HttpTransaction,
    service: Annotated[AnalysisService, Depends(get_analysis_service)],
    request: Request,
) -> AnalyzeResponse:
    outcome = service.analyze_with_scope(transaction)
    stage_event(
        "analysis_complete",
        "success",
        request.state.analysis_started,
        finding_count=len(outcome.findings),
    )
    return AnalyzeResponse(
        findings=outcome.findings,
        analysis_scope=outcome.analysis_scope,
        technologies=outcome.technologies,
    )

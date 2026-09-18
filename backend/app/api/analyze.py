from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.services.analysis_service import AnalysisService
from app.services.analysis_trace import stage_event

router = APIRouter()


class AnalyzeResponse(BaseModel):
    status: Literal["success"] = "success"
    findings: list[Finding]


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
    findings = service.analyze(transaction)
    stage_event("analysis_complete", "success", request.state.analysis_started,
                finding_count=len(findings))
    return AnalyzeResponse(findings=findings)

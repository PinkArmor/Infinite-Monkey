from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.services.analysis_service import AnalysisService

router = APIRouter()


class AnalyzeResponse(BaseModel):
    status: Literal["success"] = "success"
    findings: list[Finding]


class ErrorDetail(BaseModel):
    code: str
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
) -> AnalyzeResponse:
    return AnalyzeResponse(findings=service.analyze(transaction))

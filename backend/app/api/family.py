"""Run exactly one implemented vulnerability-family analyzer."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request

from app.api.analyze import AnalyzeResponse, ErrorResponse
from app.domain.models.http_transaction import HttpTransaction
from app.services.analysis_service import AnalysisService
from app.services.analysis_trace import stage_event

router = APIRouter()

FamilyName = Literal[
    "sql_injection",
    "nosql_injection",
    "mfa",
    "password_reset",
    "vertical_access_control",
]


def get_family_service(family: FamilyName, request: Request) -> AnalysisService:
    return request.app.state.family_analysis_services[family]


@router.post(
    "/api/v1/family/{family}/analyze",
    response_model=AnalyzeResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def analyze_family(
    family: FamilyName,
    transaction: HttpTransaction,
    service: Annotated[AnalysisService, Depends(get_family_service)],
    request: Request,
) -> AnalyzeResponse:
    outcome = service.analyze_with_scope(transaction)
    stage_event(
        "family_analysis_complete",
        "success",
        request.state.analysis_started,
        finding_count=len(outcome.findings),
    )
    return AnalyzeResponse(
        findings=outcome.findings,
        analysis_scope=outcome.analysis_scope,
        technologies=outcome.technologies,
    )

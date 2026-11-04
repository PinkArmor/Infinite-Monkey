from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import AnalyzeResponse, ErrorResponse
from app.domain.models.sequence_analysis import SequenceAnalysisRequest
from app.services.analysis_trace import stage_event
from app.services.sequence_analysis_service import SequenceAnalysisService

router = APIRouter()


def get_sequence_service(request: Request) -> SequenceAnalysisService:
    return request.app.state.sequence_analysis_service


@router.post(
    "/api/v1/sequence/analyze",
    response_model=AnalyzeResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def analyze_sequence(
    payload: SequenceAnalysisRequest,
    service: Annotated[SequenceAnalysisService, Depends(get_sequence_service)],
    request: Request,
) -> AnalyzeResponse:
    findings = service.analyze(payload)
    stage_event(
        "sequence_analysis_complete",
        "success",
        request.state.analysis_started,
        finding_count=len(findings),
    )
    return AnalyzeResponse(findings=findings)

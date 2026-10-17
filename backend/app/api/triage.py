from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse
from app.domain.models.bug_boundary import BugTriageRequest, TriageResponse
from app.services.analysis_trace import stage_event
from app.services.bug_boundary_service import BugBoundaryService

router = APIRouter()


def get_triage_service(request: Request) -> BugBoundaryService:
    return request.app.state.triage_service


@router.post(
    "/api/v1/triage",
    response_model=TriageResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def triage(
    transaction: BugTriageRequest,
    service: Annotated[BugBoundaryService, Depends(get_triage_service)],
    request: Request,
) -> TriageResponse:
    result = service.triage(transaction, request.app.state.analyzer_mode)
    stage_event(
        "triage_complete",
        "success",
        request.state.analysis_started,
        candidate_total=len(result.bug_boundary.review_hints),
    )
    return result

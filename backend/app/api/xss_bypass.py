from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse
from app.domain.models.xss_active import (
    XssBypassRunResponse,
    XssBypassRunStartRequest,
)
from app.services.xss_bypass_service import XssBypassService

router = APIRouter()


def get_xss_bypass_service(request: Request) -> XssBypassService:
    return request.app.state.xss_bypass_service


@router.post(
    "/api/v1/xss/bypass-runs",
    response_model=XssBypassRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def start_xss_bypass_run(
    request_body: XssBypassRunStartRequest,
    service: Annotated[XssBypassService, Depends(get_xss_bypass_service)],
) -> XssBypassRunResponse:
    return service.start(request_body)


@router.get(
    "/api/v1/xss/bypass-runs/{bypass_run_id}",
    response_model=XssBypassRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def get_xss_bypass_run(
    bypass_run_id: str,
    service: Annotated[XssBypassService, Depends(get_xss_bypass_service)],
) -> XssBypassRunResponse:
    return service.get(bypass_run_id)

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import AnalyzeResponse, ErrorResponse
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.ssti_active import (
    SstiActiveCancelResponse,
    SstiActivePlanRequest,
    SstiActivePlanResponse,
    SstiActiveRunResponse,
    SstiActiveRunStartRequest,
)
from app.domain.models.xss_active import BrowserVerificationResponse
from app.services.ssti_active_service import SstiActiveService
from app.services.ssti_analysis import build_ssti_analysis

router = APIRouter()


@router.post(
    "/api/v1/ssti/analyze",
    response_model=AnalyzeResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def analyze_ssti(transaction: HttpTransaction) -> AnalyzeResponse:
    return build_ssti_analysis(transaction)


def get_ssti_active_service(request: Request) -> SstiActiveService:
    return request.app.state.ssti_active_service


@router.post(
    "/api/v1/ssti/active/plan",
    response_model=SstiActivePlanResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def create_ssti_active_plan(
    request_body: SstiActivePlanRequest,
    service: Annotated[SstiActiveService, Depends(get_ssti_active_service)],
) -> SstiActivePlanResponse:
    return service.create_plan(request_body.transaction)


@router.post(
    "/api/v1/ssti/active/runs",
    response_model=SstiActiveRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def start_ssti_active_run(
    request_body: SstiActiveRunStartRequest,
    service: Annotated[SstiActiveService, Depends(get_ssti_active_service)],
) -> SstiActiveRunResponse:
    return service.start_run(
        request_body.plan_id,
        request_body.candidate_id,
        request_body.user_confirmed,
    )


@router.get(
    "/api/v1/ssti/active/runs/{run_id}",
    response_model=SstiActiveRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def get_ssti_active_run(
    run_id: str,
    service: Annotated[SstiActiveService, Depends(get_ssti_active_service)],
) -> SstiActiveRunResponse:
    return service.get_run(run_id)


@router.post(
    "/api/v1/ssti/active/runs/{run_id}/bypass",
    response_model=SstiActiveRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def start_ssti_bypass(
    run_id: str,
    service: Annotated[SstiActiveService, Depends(get_ssti_active_service)],
) -> SstiActiveRunResponse:
    return service.start_bypass(run_id)


@router.post(
    "/api/v1/ssti/active/runs/{run_id}/confirm",
    response_model=BrowserVerificationResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def confirm_ssti_active_run(
    run_id: str,
    service: Annotated[SstiActiveService, Depends(get_ssti_active_service)],
) -> BrowserVerificationResponse:
    return service.confirm(run_id)


@router.post(
    "/api/v1/ssti/active/runs/{run_id}/cancel",
    response_model=SstiActiveCancelResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def cancel_ssti_active_run(
    run_id: str,
    service: Annotated[SstiActiveService, Depends(get_ssti_active_service)],
) -> SstiActiveCancelResponse:
    return service.cancel(run_id)

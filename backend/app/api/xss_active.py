from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse
from app.domain.models.xss_active import (
    BrowserVerificationResponse,
    BrowserVerificationStartRequest,
    XssActiveCancelResponse,
    XssActivePlanRequest,
    XssActivePlanResponse,
    XssActiveRunResponse,
    XssActiveRunStartRequest,
)
from app.services.xss_active_service import XssActiveService
from app.services.xss_browser_verification_service import (
    XssBrowserVerificationService,
)
from app.services.xss_bypass_service import XssBypassService

router = APIRouter()


def get_xss_active_service(request: Request) -> XssActiveService:
    return request.app.state.xss_active_service


def get_xss_browser_verification_service(
    request: Request,
) -> XssBrowserVerificationService:
    return request.app.state.xss_browser_verification_service


def get_xss_bypass_service(request: Request) -> XssBypassService:
    return request.app.state.xss_bypass_service


@router.post(
    "/api/v1/xss/active/plan",
    response_model=XssActivePlanResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def create_xss_active_plan(
    request_body: XssActivePlanRequest,
    service: Annotated[XssActiveService, Depends(get_xss_active_service)],
) -> XssActivePlanResponse:
    return service.create_plan(request_body.transaction)


@router.post(
    "/api/v1/xss/active/runs",
    response_model=XssActiveRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def start_xss_active_run(
    request_body: XssActiveRunStartRequest,
    service: Annotated[XssActiveService, Depends(get_xss_active_service)],
) -> XssActiveRunResponse:
    return service.start_run(
        request_body.plan_id,
        request_body.candidate_id,
        request_body.user_confirmed,
    )


@router.get(
    "/api/v1/xss/active/runs/{run_id}",
    response_model=XssActiveRunResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def get_xss_active_run(
    run_id: str,
    service: Annotated[XssActiveService, Depends(get_xss_active_service)],
) -> XssActiveRunResponse:
    return service.get_run(run_id)


@router.post(
    "/api/v1/xss/active/runs/{run_id}/cancel",
    response_model=XssActiveCancelResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def cancel_xss_active_run(
    run_id: str,
    service: Annotated[XssActiveService, Depends(get_xss_active_service)],
) -> XssActiveCancelResponse:
    return service.cancel(run_id)


@router.post(
    "/api/v1/xss/browser-verifications",
    response_model=BrowserVerificationResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def start_xss_browser_verification(
    request_body: BrowserVerificationStartRequest,
    service: Annotated[
        XssBrowserVerificationService,
        Depends(get_xss_browser_verification_service),
    ],
    bypass_service: Annotated[XssBypassService, Depends(get_xss_bypass_service)],
) -> BrowserVerificationResponse:
    payload = None
    if request_body.bypass_run_id:
        payload = bypass_service.confirm_payload(
            request_body.bypass_run_id, request_body.source_active_run_id
        )
    return service.start(request_body, confirm_payload=payload)


@router.get(
    "/api/v1/xss/browser-verifications/{verification_id}",
    response_model=BrowserVerificationResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def get_xss_browser_verification(
    verification_id: str,
    service: Annotated[
        XssBrowserVerificationService,
        Depends(get_xss_browser_verification_service),
    ],
) -> BrowserVerificationResponse:
    return service.get(verification_id)

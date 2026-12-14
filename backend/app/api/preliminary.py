"""Behaviour-driven workflow routes: input surface, preliminary test, family probe.

Contract: docs/workflow-redesign.md, section 6. Only the run and probe routes send
requests to the target, and only with ``user_confirmed`` set.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse
from app.api.family import get_knowledge_lookup
from app.domain.models.preliminary import (
    FamilyProbeRequest,
    FamilyProbeResponse,
    InputSurfaceRequest,
    InputSurfaceResponse,
    PreliminaryCancelResponse,
    PreliminaryRun,
    PreliminaryRunStartRequest,
)
from app.rag.lookup import KnowledgeLookup
from app.services.family_probe_service import FamilyProbeService
from app.services.preliminary_test_service import PreliminaryTestService

router = APIRouter()

ProbeFamilyName = Literal["sql_injection", "nosql_injection"]
ERRORS = {422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}}


def get_preliminary_service(request: Request) -> PreliminaryTestService:
    return request.app.state.preliminary_test_service


def get_family_probe_service(request: Request) -> FamilyProbeService:
    return request.app.state.family_probe_service


@router.post(
    "/api/v1/preliminary/inputs",
    response_model=InputSurfaceResponse,
    responses=ERRORS,
)
def map_input_surface(
    request_body: InputSurfaceRequest,
    service: Annotated[PreliminaryTestService, Depends(get_preliminary_service)],
) -> InputSurfaceResponse:
    return service.map_inputs(request_body.transaction)


@router.post(
    "/api/v1/preliminary/runs",
    response_model=PreliminaryRun,
    responses=ERRORS,
)
def start_preliminary_run(
    request_body: PreliminaryRunStartRequest,
    service: Annotated[PreliminaryTestService, Depends(get_preliminary_service)],
) -> PreliminaryRun:
    return service.start(request_body)


@router.get(
    "/api/v1/preliminary/runs/{run_id}",
    response_model=PreliminaryRun,
    responses={404: {"model": ErrorResponse}, **ERRORS},
)
def get_preliminary_run(
    run_id: str,
    service: Annotated[PreliminaryTestService, Depends(get_preliminary_service)],
) -> PreliminaryRun:
    return service.get(run_id)


@router.post(
    "/api/v1/preliminary/runs/{run_id}/cancel",
    response_model=PreliminaryCancelResponse,
    responses={404: {"model": ErrorResponse}, **ERRORS},
)
def cancel_preliminary_run(
    run_id: str,
    service: Annotated[PreliminaryTestService, Depends(get_preliminary_service)],
) -> PreliminaryCancelResponse:
    return service.cancel(run_id)


@router.post(
    "/api/v1/family/{family}/probe",
    response_model=FamilyProbeResponse,
    responses=ERRORS,
)
def probe_family(
    family: ProbeFamilyName,
    request_body: FamilyProbeRequest,
    service: Annotated[FamilyProbeService, Depends(get_family_probe_service)],
    lookup: Annotated[KnowledgeLookup, Depends(get_knowledge_lookup)],
) -> FamilyProbeResponse:
    response = service.run(family, request_body)
    response.knowledge = lookup.for_findings(family, response.findings)
    if response.knowledge:
        response.knowledge_retriever = lookup.retriever
    return response

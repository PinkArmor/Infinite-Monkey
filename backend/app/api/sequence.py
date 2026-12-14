from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.api.analyze import ErrorResponse, FamilyAnalyzeResponse
from app.api.family import get_knowledge_lookup
from app.domain.models.sequence_analysis import SequenceAnalysisRequest
from app.rag.lookup import KnowledgeLookup
from app.services.analysis_trace import stage_event
from app.services.sequence_analysis_service import SequenceAnalysisService

router = APIRouter()


def get_sequence_service(request: Request) -> SequenceAnalysisService:
    return request.app.state.sequence_analysis_service


@router.post(
    "/api/v1/sequence/analyze",
    response_model=FamilyAnalyzeResponse,
    responses={422: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
def analyze_sequence(
    payload: SequenceAnalysisRequest,
    service: Annotated[SequenceAnalysisService, Depends(get_sequence_service)],
    lookup: Annotated[KnowledgeLookup, Depends(get_knowledge_lookup)],
    request: Request,
) -> FamilyAnalyzeResponse:
    findings = service.analyze(payload)
    knowledge = lookup.for_findings(payload.family, findings)
    stage_event(
        "sequence_analysis_complete",
        "success",
        request.state.analysis_started,
        finding_count=len(findings),
    )
    return FamilyAnalyzeResponse(
        findings=findings,
        knowledge=knowledge,
        knowledge_retriever=lookup.retriever if knowledge else None,
    )

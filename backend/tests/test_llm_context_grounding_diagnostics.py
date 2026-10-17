"""A context-model rejection keeps its exact safe policy reason in telemetry."""

import json

import pytest
from fastapi.testclient import TestClient

from app.classification.input_semantics import InputSemanticClassifier
from app.classification.vulnerability_candidates import VulnerabilityCandidateEngine
from app.correlation.reflection import InputResponseCorrelator
from app.domain.interfaces.llm_client import LLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_context_analyzer import LLMContextAnalyzer
from app.main import create_app
from app.observation.builder import TargetObservationBuilder
from app.parsers.xss_context_output_parser import XssContextOutputParser
from app.parsers.xss_structured_output_parser import XssOutputGroundingError
from app.services.xss_context_input_builder import XssContextInputBuilder


def _packet(url="http://lab.local/?q=monkey", body="<p>monkey</p>"):
    transaction = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": url},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": body,
            },
        }
    )
    observation = TargetObservationBuilder().build(transaction)
    semantics = InputSemanticClassifier().classify(observation)
    correlations = InputResponseCorrelator().correlate(observation)
    candidates = VulnerabilityCandidateEngine().generate(
        observation, semantics, correlations
    )
    candidate = next(
        item for item in candidates.candidates if item.vulnerability == "XSS"
    )
    semantic = next(
        item for item in semantics.semantics if item.input == candidate.input
    )
    correlation = next(
        item for item in correlations.correlations if item.input == candidate.input
    )
    return XssContextInputBuilder().build(observation, semantic, candidate, correlation)


@pytest.mark.parametrize(
    ("changes", "url", "body", "reason"),
    [
        (
            {"reasoning_summary": "This endpoint is properly sanitized."},
            "http://lab.local/?q=monkey",
            "<p>monkey</p>",
            "UNSUPPORTED_CERTAINTY",
        ),
        (
            {"evidence_ids": ["r99"]},
            "http://lab.local/?q=monkey",
            "<p>monkey</p>",
            "INVALID_EVIDENCE_ID",
        ),
        (
            {"evidence_ids": []},
            "http://lab.local/?q=monkey",
            "<p>monkey</p>",
            "ASSESSMENT_EVIDENCE_REQUIRED",
        ),
        (
            {},
            "http://lab.local/?q=monkey&search=monkey",
            "<p>monkey</p>",
            "FORCED_INSUFFICIENT_POLICY",
        ),
        (
            {"assessment": "harmless_reflection"},
            "http://lab.local/?q=monkey",
            "<p>monkey</p>",
            "HARMLESS_NOT_ELIGIBLE",
        ),
        (
            {
                "assessment": "insufficient_evidence",
                "limitations": ["PARTIAL_BODY_SCAN"],
            },
            "http://lab.local/?q=monkey",
            "<p>monkey</p>",
            "LIMITATION_INVALID",
        ),
        (
            {},
            "http://lab.local/?q=monkey",
            "<p>monkey</p>" + "x" * 400_000,
            "LIMITATION_MISSING",
        ),
    ],
    ids=[
        "unsupported-certainty",
        "invalid-evidence-id",
        "evidence-required",
        "forced-insufficient",
        "harmless-not-eligible",
        "invalid-limitation",
        "missing-limitation",
    ],
)
def test_each_context_grounding_gate_has_safe_reason(changes, url, body, reason):
    packet = _packet(url, body)
    payload = {
        "assessment": "reflected_xss_candidate",
        "evidence_ids": ["r1"],
        "reasoning_summary": "The marker appears in the response.",
        "next_test_hypothesis": "Test whether contextual escaping prevents execution.",
        "limitations": [],
    }
    with pytest.raises(XssOutputGroundingError) as caught:
        XssContextOutputParser().parse(json.dumps(payload | changes), packet)
    assert caught.value.reason_code.value == reason


def test_context_grounding_failure_logs_reason_without_private_data(caplog):
    class FakeModel(LLMClient):
        def generate(self, prompt):
            return json.dumps(
                {
                    "assessment": "reflected_xss_candidate",
                    "evidence_ids": ["r1"],
                    "reasoning_summary": "This endpoint is properly sanitized.",
                    "next_test_hypothesis": "Test whether the marker is escaped.",
                    "limitations": [],
                }
            )

    caplog.set_level("INFO", logger="uvicorn.error")
    transaction = {
        "request": {
            "method": "GET",
            "url": "http://lab.local/?q=PRIVATE_MARKER",
            "headers": {"Cookie": "session=PRIVATE_COOKIE"},
        },
        "response": {
            "status_code": 200,
            "headers": {
                "Content-Type": "text/html",
                "Server": "nginx/1.24.0",
            },
            "body": "<p>PRIVATE_MARKER</p>",
        },
    }
    with TestClient(create_app(LLMContextAnalyzer(FakeModel()))) as client:
        response = client.post(
            "/api/v1/analyze",
            json=transaction,
            headers={
                "X-Infinite-Monkey-Job-Id": "4fc83d64-857a-496e-9dd6-a784735d24b3"
            },
        )

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "OUTPUT_GROUNDING_FAILED"
    grounding_events = [
        record.message
        for record in caplog.records
        if "stage=grounding" in record.message
    ]
    assert len(grounding_events) == 1
    assert "reason_code=UNSUPPORTED_CERTAINTY" in grounding_events[0]
    assert "PRIVATE_" not in caplog.text + response.text
    assert "reason_code" not in response.text

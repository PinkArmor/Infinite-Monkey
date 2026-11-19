import json
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from fastapi.testclient import TestClient

from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.infrastructure.analyzers.llm_analyzer import LLMAnalysisLimitError, LLMAnalyzer
from app.infrastructure.llm.ollama_client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaOutputLimitError,
    OllamaResponseError,
    OllamaTimeoutError,
    OllamaTransportError,
)
from app.infrastructure.llm.ollama_config import OllamaConfig
from app.main import create_app
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssOutputJsonError,
    XssOutputSchemaError,
    XssOutputSizeError,
)

PAYLOAD = json.loads(
    (Path(__file__).parent / "fixtures" / "transaction.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        (OllamaConnectionError("secret"), "MODEL_UNAVAILABLE"),
        (OllamaTimeoutError("secret"), "MODEL_TIMEOUT"),
        (OllamaTransportError("secret"), "MODEL_TRANSPORT_ERROR"),
        (OllamaHTTPError(500), "MODEL_HTTP_ERROR"),
        (OllamaOutputLimitError("secret"), "MODEL_OUTPUT_LIMIT"),
        (OllamaResponseError("secret"), "MODEL_RESPONSE_INVALID"),
        (XssOutputJsonError("secret"), "OUTPUT_JSON_INVALID"),
        (XssOutputSizeError("secret"), "OUTPUT_SIZE_LIMIT"),
        (XssOutputSchemaError("secret"), "OUTPUT_SCHEMA_INVALID"),
        (XssOutputGroundingError("secret"), "OUTPUT_GROUNDING_FAILED"),
        (LLMAnalysisLimitError("secret"), "ANALYSIS_LIMIT_EXCEEDED"),
    ],
)
def test_typed_failures_have_safe_specific_codes(failure, code):
    class FailingAnalyzer(Analyzer):
        def analyze(self, transaction: HttpTransaction):
            raise failure

    with TestClient(
        create_app(FailingAnalyzer()), raise_server_exceptions=False
    ) as client:
        response = client.post("/api/v1/analyze", json=PAYLOAD)
    assert response.status_code == 500
    assert response.json()["error"]["code"] == code
    assert "secret" not in response.text


def test_supplied_uuid_correlates_safe_stage_logs(caplog):
    class EmptyAnalyzer(Analyzer):
        def analyze(self, transaction: HttpTransaction):
            return []

    job_id = "4fc83d64-857a-496e-9dd6-a784735d24b3"
    caplog.set_level("INFO", logger="uvicorn.error")
    with TestClient(create_app(EmptyAnalyzer())) as client:
        response = client.post(
            "/api/v1/analyze",
            json=PAYLOAD,
            headers={"X-Infinite-Monkey-Job-Id": job_id},
        )
    assert response.status_code == 200
    events = [r.message for r in caplog.records if "analysis_stage" in r.message]
    assert any(f"job_id={job_id} stage=request_received" in e for e in events)
    assert any(
        f"job_id={job_id} stage=analysis_complete" in e and "finding_count=0" in e
        for e in events
    )
    assert all("duration_ms=" in e for e in events)


def test_invalid_job_header_gets_generated_id_without_failing(caplog):
    class EmptyAnalyzer(Analyzer):
        def analyze(self, transaction: HttpTransaction):
            return []

    caplog.set_level("INFO", logger="uvicorn.error")
    with TestClient(create_app(EmptyAnalyzer())) as client:
        response = client.post(
            "/api/v1/analyze",
            json=PAYLOAD,
            headers={"X-Infinite-Monkey-Job-Id": "private-invalid-id"},
        )
    assert response.status_code == 200
    events = [r.message for r in caplog.records if "analysis_stage" in r.message]
    assert events
    generated = events[0].split("job_id=", 1)[1].split()[0]
    UUID(generated)
    assert "private-invalid-id" not in " ".join(events)


def test_full_fake_pipeline_emits_correlated_success_boundaries(caplog):
    class FakeModel(LLMClient):
        def generate(self, prompt: str) -> str:
            return json.dumps(
                {
                    "classification": "insufficient_evidence",
                    "xss_type": "reflected",
                    "parameter": "q",
                    "context": "HTML_ATTRIBUTE",
                    "confidence": 0.4,
                    "evidence": ['<input value="monkey">'],
                    "explanation": "test",
                    "recommendation": "test",
                }
            )

    payload = {
        "request": {"method": "GET", "url": "http://lab.local/search?q=monkey"},
        "response": {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": '<input value="monkey">',
        },
    }
    job_id = "4fc83d64-857a-496e-9dd6-a784735d24b3"
    caplog.set_level("INFO", logger="uvicorn.error")
    with TestClient(create_app(LLMAnalyzer(FakeModel()))) as client:
        response = client.post(
            "/api/v1/analyze",
            json=payload,
            headers={"X-Infinite-Monkey-Job-Id": job_id},
        )
    assert response.status_code == 200
    events = [r.message for r in caplog.records if "analysis_stage" in r.message]
    assert [e.split("stage=", 1)[1].split()[0] for e in events] == [
        "request_received",
        "candidate_selection",
        "evidence_selection",
        "llm_call",
        "output_parse",
        "grounding",
        "analysis_complete",
    ]
    assert all(f"job_id={job_id}" in e and "status=success" in e for e in events)
    assert "finding_count=1" in events[-1]


def test_candidate_selection_logs_safe_counts_when_every_input_is_skipped(caplog):
    class NoCallModel(LLMClient):
        def generate(self, prompt: str) -> str:
            raise AssertionError("No eligible candidate should call the model")

    payload = {
        "request": {
            "method": "GET",
            "url": "http://lab.local/",
            "headers": {"Sec-Fetch-Site": "none"},
        },
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": "<p>none</p>",
        },
    }
    caplog.set_level("INFO", logger="uvicorn.error")
    with TestClient(create_app(LLMAnalyzer(NoCallModel()))) as client:
        response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "success"
    assert body["findings"] == []
    assert set(body) <= {"status", "findings", "analysis_scope", "technologies"}
    events = [
        r.message for r in caplog.records if "stage=candidate_selection" in r.message
    ]
    assert len(events) == 1
    assert "candidate_total=1" in events[0]
    assert "candidate_kept=0" in events[0]
    assert "candidate_skipped=1" in events[0]
    assert "candidate_limit=20" in events[0]
    assert "Sec-Fetch-Site" not in events[0]
    assert "none" not in events[0]


def test_evidence_selection_logs_only_safe_aggregate_counts(caplog):
    class FakeModel(LLMClient):
        def generate(self, prompt: str) -> str:
            return json.dumps(
                {
                    "classification": "insufficient_evidence",
                    "xss_type": None,
                    "parameter": None,
                    "context": None,
                    "confidence": 0.0,
                    "evidence": [],
                    "explanation": "inconclusive",
                    "recommendation": "review",
                }
            )

    payload = {
        "request": {"method": "GET", "url": "http://lab.local/?search=a"},
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": "<h1>search results for 'a'</h1>" + "<p>a</p>" * 12,
        },
    }
    caplog.set_level("INFO", logger="uvicorn.error")
    with TestClient(create_app(LLMAnalyzer(FakeModel()))) as client:
        response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 200
    events = [
        record.message
        for record in caplog.records
        if "stage=evidence_selection" in record.message
    ]
    assert len(events) == 1
    assert "total_occurrences=14" in events[0]
    assert "selected_occurrences=5" in events[0]
    assert "contexts_observed=HTML_TEXT" in events[0]
    assert "contexts_selected=HTML_TEXT" in events[0]
    assert "search" not in events[0]
    assert "<h1>" not in events[0]


def test_truncated_reflection_uses_provider_constraint_before_grounding():
    payload = {
        "request": {"method": "GET", "url": "http://lab.local/?search=a"},
        "response": {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": "<p>" + ("a" * 25) + "</p>",
        },
    }
    received = []

    def respond(request: httpx.Request) -> httpx.Response:
        outbound = json.loads(request.content)
        received.append(outbound)
        properties = outbound["format"]["properties"]
        constrained = (
            properties["classification"].get("const") == "insufficient_evidence"
            and properties["evidence"].get("maxItems") == 0
        )
        model_result = {
            "classification": "insufficient_evidence",
            "xss_type": None,
            "parameter": None,
            "context": None,
            "confidence": 0.0,
            "evidence": [] if constrained else ["invented evidence"],
            "explanation": "Incomplete reflection coverage.",
            "recommendation": "Review the complete response.",
        }
        return httpx.Response(
            200, json={"done": True, "response": json.dumps(model_result)}
        )

    provider = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(respond),
        response_schema=XssAnalysisResult.model_json_schema(),
    )
    with TestClient(
        create_app(LLMAnalyzer(provider)), raise_server_exceptions=False
    ) as client:
        response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    assert len(response.json()["findings"]) == 1
    assert len(received) == 1


def test_sampled_reflection_constrains_provider_against_harmless_verdict():
    payload = {
        "request": {"method": "GET", "url": "http://lab.local/?q=monkey"},
        "response": {
            "status_code": 200,
            "headers": {"content-type": "text/html"},
            "body": "".join(f"<p>item-{index} monkey</p>" for index in range(6)),
        },
    }
    received = []

    def respond(request: httpx.Request) -> httpx.Response:
        outbound = json.loads(request.content)
        received.append(outbound)
        model_result = {
            "classification": "insufficient_evidence",
            "xss_type": None,
            "parameter": None,
            "context": None,
            "confidence": 0.0,
            "evidence": [],
            "explanation": "Selected evidence remains uncertain.",
            "recommendation": "Review the response.",
        }
        return httpx.Response(
            200, json={"done": True, "response": json.dumps(model_result)}
        )

    provider = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(respond),
        response_schema=XssAnalysisResult.model_json_schema(),
    )
    with TestClient(create_app(LLMAnalyzer(provider))) as client:
        response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 200
    assert len(received) == 1
    classification = received[0]["format"]["properties"]["classification"]
    assert set(classification["enum"]) == {
        "reflected_xss_candidate",
        "insufficient_evidence",
    }

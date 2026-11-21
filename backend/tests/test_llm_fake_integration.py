import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.domain.interfaces.llm_client import LLMClient, LLMClientError
from app.domain.models.finding import Finding
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.main import create_app

FIXTURE = Path(__file__).parent / "fixtures" / "injection_transaction.json"


class FakeLLMClient(LLMClient):
    """Deterministic in-memory provider for the AI-08 integration boundary."""

    def __init__(
        self, responses: list[str] | None = None, error: Exception | None = None
    ):
        self.responses = list(responses or [])
        self.error = error
        self.prompts: list[str] = []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if self.error is not None:
            raise self.error
        if not self.responses:
            raise AssertionError("Unexpected FakeLLMClient call")
        return self.responses.pop(0)


def result_json(classification: str, confidence: float) -> str:
    return json.dumps(
        {
            "classification": classification,
            "xss_type": "reflected",
            "parameter": "q",
            "context": "HTML_ATTRIBUTE",
            "confidence": confidence,
            "evidence": ['<input value="monkey">'],
            "explanation": "fixture model narrative",
            "recommendation": "fixture model narrative",
        }
    )


def post_with(analyzer: LLMAnalyzer, payload: dict, **client_options):
    with TestClient(create_app(analyzer), **client_options) as client:
        return client.post("/api/v1/analyze", json=payload)


def test_http_transaction_runs_through_fake_llm_to_public_findings():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    fake = FakeLLMClient(
        [
            result_json("reflected_xss_candidate", 0.91),
            result_json("harmless_reflection", 0.62),
            result_json("insufficient_evidence", 0.44),
        ]
    )

    response = post_with(LLMAnalyzer(fake), payload)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "success"
    assert [item["weakness"] for item in body["findings"]] == [
        "Potential Reflected XSS",
        "Reflected Input Assessed as Harmless (Unverified)",
        "Reflected XSS Analysis Inconclusive",
    ]
    assert [item["confidence"] for item in body["findings"]] == [0.91, 0.62, 0.44]
    assert len(fake.prompts) == 3
    for item in body["findings"]:
        assert set(item) == set(Finding.model_fields)
        Finding.model_validate(item)
        assert "fixture model narrative" not in json.dumps(item)


def test_no_reflection_returns_successful_empty_findings_without_model_call():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    payload["response"]["body"] = "<p>no selected input is reflected</p>"
    fake = FakeLLMClient()

    response = post_with(LLMAnalyzer(fake), payload)

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "success"
    assert body["findings"] == []
    assert set(body) <= {"status", "findings", "analysis_scope", "technologies"}
    assert fake.prompts == []


@pytest.mark.parametrize(
    "raw",
    [
        "not-json-private-marker",
        "```json\n{}\n```",
        '{"classification":"invented"}',
    ],
)
def test_invalid_fake_output_returns_safe_api_error(raw):
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    fake = FakeLLMClient([raw])

    response = post_with(LLMAnalyzer(fake), payload, raise_server_exceptions=False)

    assert response.status_code == 500
    assert response.json() == {
        "status": "error",
        "error": {
            "code": (
                "OUTPUT_SCHEMA_INVALID"
                if raw.startswith('{"classification"')
                else "OUTPUT_JSON_INVALID"
            ),
            "message": "Analysis could not complete.",
        },
    }
    assert "private-marker" not in response.text
    assert len(fake.prompts) == 1


def test_fake_provider_failure_returns_safe_api_error_without_partial_response():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    fake = FakeLLMClient(error=LLMClientError("private-provider-detail"))

    response = post_with(LLMAnalyzer(fake), payload, raise_server_exceptions=False)

    assert response.status_code == 500
    assert response.json()["error"] == {
        "code": "ANALYSIS_FAILED",
        "message": "Analysis could not complete.",
    }
    assert "private-provider-detail" not in response.text
    assert len(fake.prompts) == 1

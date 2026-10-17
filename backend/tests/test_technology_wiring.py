"""Technology hints cross the Qwen and Burp seams without raw HTTP values."""

import json

from fastapi.testclient import TestClient

from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_context_analyzer import LLMContextAnalyzer
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.main import create_app


def transaction():
    return HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "https://lab.test/?q=monkey"},
            "response": {
                "status_code": 200,
                "header_entries": [
                    {"name": "Content-Type", "value": "text/html"},
                    {"name": "Server", "value": "nginx/1.24.0 (Ubuntu)"},
                    {"name": "X-Powered-By", "value": "PHP/8.3.0"},
                ],
                "body": '<app-root ng-version="18.0.0"></app-root><p>monkey</p>',
            },
        }
    )


def transaction_without_technology():
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "https://unknown.test/login?next=/admin",
                "header_entries": [
                    {"name": "User-Agent", "value": "Burp Suite test agent"},
                    {"name": "Cookie", "value": "session=secret-value; theme=dark"},
                    {"name": "Accept", "value": "text/html"},
                ],
            },
            "response": {
                "status_code": 404,
                "response_time_ms": 231,
                "time_to_first_byte_ms": 87,
                "request_sent_at": "2026-10-05T10:30:00+07:00",
                "response_time_source": "captured_http_history",
                "header_entries": [
                    {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                    {"name": "Set-Cookie", "value": "sid=response-secret; HttpOnly"},
                    {"name": "Server-Timing", "value": "app;dur=12"},
                ],
                "body": "<html><body>No framework marker here.</body></html>",
            },
        }
    )


class CapturingClient(ConstrainedLLMClient):
    def __init__(self):
        self.prompt = ""

    def generate(self, prompt: str) -> str:
        raise AssertionError("Constrained client should be used")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        self.prompt = prompt
        return json.dumps(
            {
                "assessment": "insufficient_evidence",
                "evidence_ids": [],
                "reasoning_summary": "The observed marker alone does not prove XSS.",
                "next_test_hypothesis": (
                    "Test whether a distinctive marker follows this input."
                ),
                "limitations": [],
            }
        )


def test_qwen_packet_gets_bounded_direct_version_hints():
    client = CapturingClient()
    LLMContextAnalyzer(client, max_calls=1).analyze(transaction())
    packet = client.prompt.split("BEGIN_UNTRUSTED_XSS_PACKET_JSON\n", 1)[1].split(
        "\nEND_UNTRUSTED_XSS_PACKET_JSON", 1
    )[0]
    hints = json.loads(packet)["technologies"]
    assert {(item["technology"], item["version"]) for item in hints} >= {
        ("nginx", "1.24.0"),
        ("PHP", "8.3.0"),
        ("Angular", "18.0.0"),
    }
    assert all(item["source"] == "DIRECT" for item in hints)
    assert "nginx/1.24.0 (Ubuntu)" not in packet
    assert "not XSS evidence" in client.prompt
    assert "Do not" in client.prompt and "CVE" in client.prompt


def test_analyze_response_exposes_summary_for_burp_even_in_mock_mode():
    with TestClient(create_app(MockAnalyzer())) as client:
        response = client.post("/api/v1/analyze", json=transaction().model_dump())
    assert response.status_code == 200
    hints = response.json()["technologies"]
    nginx = next(item for item in hints if item["technology"] == "nginx")
    assert nginx["version"] == "1.24.0"
    assert nginx["version_state"] == "OBSERVED"
    assert nginx["version_evidence_rule_ids"] == ["nginx.server"]
    assert "matched_excerpt" not in json.dumps(hints)
    assert "Ubuntu" not in json.dumps(hints)
    assert any(item["source"] == "HTTP_METADATA" for item in hints)
    assert any(item["technology"] == "Request method: GET" for item in hints)
    assert all(
        not item["technology"].startswith("The LLM could not identify")
        for item in hints
    )


def test_technology_summary_is_independent_of_findings():
    class NoFindingsAnalyzer(Analyzer):
        def analyze(self, transaction):
            return []

    with TestClient(create_app(NoFindingsAnalyzer())) as client:
        response = client.post("/api/v1/analyze", json=transaction().model_dump())
    assert response.status_code == 200
    assert response.json()["findings"] == []
    assert any(
        item["technology"] == "nginx" for item in response.json()["technologies"]
    )


def test_analyze_response_exposes_http_metadata_when_no_technology_is_detected():
    with TestClient(create_app(MockAnalyzer())) as client:
        response = client.post(
            "/api/v1/analyze", json=transaction_without_technology().model_dump()
        )
    assert response.status_code == 200
    hints = response.json()["technologies"]
    rendered = json.dumps(hints)
    assert hints[0]["technology"] == (
        "The LLM could not identify the web technologies in use from this HTTP "
        "request and response."
    )
    assert {item["source"] for item in hints} == {"HTTP_METADATA"}
    assert any(item["technology"] == "Request method: POST" for item in hints)
    assert any(item["technology"] == "HTTP status code: 404" for item in hints)
    assert any(
        item["technology"] == "Request Cookie header: present (2 cookies)"
        for item in hints
    )
    assert any(
        item["technology"] == "Response Set-Cookie headers: present (1 header)"
        for item in hints
    )
    assert any(item["technology"] == "Captured response time: 231 ms" for item in hints)
    assert any(
        item["technology"] == "Captured time to first byte: 87 ms" for item in hints
    )
    assert any(
        item["technology"] == "Request sent at: 2026-10-05T10:30:00+07:00"
        for item in hints
    )
    assert "secret-value" not in rendered
    assert "response-secret" not in rendered

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.main import create_app
from app.services.analysis_service import AnalysisError

FIXTURE = Path(__file__).parent / "fixtures" / "transaction.json"


def test_mock_contract():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    with TestClient(create_app(MockAnalyzer())) as client:
        response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "success"
    assert len(body["findings"]) == 1
    finding = Finding.model_validate(body["findings"][0])
    assert finding.weakness == "Vertical Slice Test Finding"
    assert finding.severity.value == "info"
    assert finding.cwe is None
    assert finding.evidence[0].description == payload["request"]["url"]


@pytest.mark.parametrize("payload", [{}, {"request": {}}, {"response": None}])
def test_invalid_transaction(payload):
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_HTTP_TRANSACTION"


def test_invalid_json_does_not_echo_input():
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/analyze",
            content='{"password":"secret",',
            headers={"Content-Type": "application/json"},
        )
    assert response.status_code == 422
    assert response.json()["status"] == "error"
    assert "secret" not in response.text


class EmptyAnalyzer(Analyzer):
    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return []


def test_injected_analyzer_and_nullable_bodies():
    payload = {
        "request": {"method": "GET", "url": "http://lab.local/"},
        "response": {"status_code": 204},
    }
    with TestClient(create_app(EmptyAnalyzer())) as client:
        response = client.post("/api/v1/analyze", json=payload)
    body = response.json()
    assert body["status"] == "success"
    assert body["findings"] == []
    assert set(body) <= {"status", "findings", "analysis_scope", "technologies"}


@pytest.mark.parametrize(
    ("exception", "code"),
    [
        (AnalysisError("secret"), "ANALYSIS_FAILED"),
        (RuntimeError("secret"), "INTERNAL_ERROR"),
    ],
)
def test_analyzer_failure(exception, code):
    class FailingAnalyzer(Analyzer):
        def analyze(self, transaction: HttpTransaction) -> list[Finding]:
            raise exception

    with TestClient(
        create_app(FailingAnalyzer()), raise_server_exceptions=False
    ) as client:
        response = client.post(
            "/api/v1/analyze", json=json.loads(FIXTURE.read_text(encoding="utf-8"))
        )
    assert response.status_code == 500
    assert response.json()["error"]["code"] == code
    assert "secret" not in response.text

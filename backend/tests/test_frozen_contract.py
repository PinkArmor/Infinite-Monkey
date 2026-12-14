import json
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.technology_hint import TechnologyHint
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.main import create_app

CONTRACT = (
    Path(__file__).resolve().parents[2] / "docs/contracts/analyze-v0.0.openapi.json"
)
FIXTURE = Path(__file__).parent / "fixtures/transaction.json"
TECHNOLOGY_HINT = TypeAdapter(TechnologyHint)


def test_openapi_matches_frozen_v00_contract():
    expected = json.loads(CONTRACT.read_text(encoding="utf-8"))
    current = create_app(MockAnalyzer()).openapi()
    # Allow new endpoints while freezing Analyze and its schemas.
    assert current["info"] == expected["info"]
    assert current["paths"]["/api/v1/analyze"] == expected["paths"]["/api/v1/analyze"]
    for name, schema in expected["components"]["schemas"].items():
        assert current["components"]["schemas"][name] == schema


def test_all_enabled_analyzers_obey_the_same_wire_contract():
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    for analyzer in (MockAnalyzer(), RuleAnalyzer()):
        with TestClient(create_app(analyzer)) as client:
            response = client.post("/api/v1/analyze", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert {"status", "findings"} <= set(data)
        assert set(data) <= {"status", "findings", "analysis_scope", "technologies"}
        assert data["status"] == "success"
        for finding in data["findings"]:
            assert set(finding) == set(Finding.model_fields)
            Finding.model_validate(finding)
        for technology in data["technologies"]:
            TECHNOLOGY_HINT.validate_python(technology)


def test_analyzer_extension_boundary():
    # A team member's implementation must work without changing service/router.
    class TeamAnalyzer(Analyzer):
        def analyze(self, transaction: HttpTransaction) -> list[Finding]:
            return []

    with TestClient(create_app(TeamAnalyzer())) as client:
        response = client.post(
            "/api/v1/analyze", json=json.loads(FIXTURE.read_text(encoding="utf-8"))
        )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["findings"] == []
    assert set(data) <= {"status", "findings", "analysis_scope", "technologies"}

import pytest
from fastapi.testclient import TestClient

from app.domain.errors import AnalysisError
from app.domain.interfaces.analyzer import Analyzer
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.family_analyzer import FamilySuite
from app.infrastructure.analyzers.composite_analyzer import (
    CompositeAnalyzer,
    deduplicate,
)
from app.infrastructure.analyzers.injection.sql_injection import SqlInjectionAnalyzer
from app.main import create_app

TRANSACTION = HttpTransaction.model_validate(
    {
        "request": {"method": "GET", "url": "http://lab.local/x"},
        "response": {
            "status_code": 500,
            "headers": {"Content-Type": "text/plain"},
            "body": "SQLSTATE[HY000] general error",
        },
    }
)


def finding(weakness, cwe=None, location="response.body", description="x"):
    return Finding(
        weakness=weakness,
        cwe=cwe,
        severity=Severity.LOW,
        confidence=0.5,
        evidence=[Evidence(location=location, description=description)],
        explanation="x",
        recommendation="x",
    )


class Fixed(Analyzer):
    def __init__(self, *findings):
        self.findings = list(findings)

    def analyze(self, transaction):
        return self.findings


class Broken(Analyzer):
    def analyze(self, transaction):
        raise AnalysisError("model said nonsense")


class BrokenFamily(SqlInjectionAnalyzer):
    def rule_findings(self, features):
        raise RuntimeError("bug")


def test_generic_finding_covered_by_specific_one_is_dropped():
    generic = finding("Verbose server error indicator", description="SQLSTATE[HY000]")
    specific = finding(
        "Database error message disclosure",
        "CWE-209",
        description="Generic SQL error: SQLSTATE[HY000] general error",
    )
    assert deduplicate([generic, specific]) == [specific]


def test_unrelated_and_exact_duplicates():
    a = finding("A", description="one")
    b = finding("B", "CWE-1", description="two")
    other_location = finding("C", "CWE-2", location="request.url", description="one")
    assert deduplicate([a, a, b, other_location]) == [a, b, other_location]


def test_family_mode_reports_sql_error_once(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "family")
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/analyze", json=TRANSACTION.model_dump(mode="json")
        )
    weaknesses = [f["weakness"] for f in response.json()["findings"]]
    assert "Database error message disclosure" in weaknesses
    assert "Verbose server error indicator" not in weaknesses


def test_one_failing_analyzer_keeps_the_others():
    ok = finding("Kept", "CWE-1")
    findings = CompositeAnalyzer([Fixed(ok), Broken()]).analyze(TRANSACTION)
    assert findings[0] == ok
    assert findings[1].weakness == "Analysis incomplete (Broken)"
    assert findings[1].evidence[0].description == "AnalysisError"
    assert "model said" not in findings[1].model_dump_json()


def test_all_failing_raises_analysis_error():
    with pytest.raises(AnalysisError):
        CompositeAnalyzer([Broken(), Broken()]).analyze(TRANSACTION)


def test_family_suite_isolates_each_family():
    suite = FamilySuite([BrokenFamily(), SqlInjectionAnalyzer()])
    weaknesses = [f.weakness for f in suite.analyze(TRANSACTION)]
    assert weaknesses == [
        "Analysis incomplete (BrokenFamily)",
        "Database error message disclosure",
    ]

from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.main import create_app


def transaction(headers=None, body="", parameters=None):
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/",
                "parameters": parameters or {},
            },
            "response": {"status_code": 200, "headers": headers or {}, "body": body},
        }
    )


def test_positive_rules_and_unverified_reflection():
    findings = RuleAnalyzer().analyze(
        transaction(
            {"Content-Type": "text/html", "Server": "nginx/1.2.3"},
            "<h1>monkey</h1> SQLSTATE[42000]",
            {"q": "monkey"},
        )
    )
    assert len(findings) == 5
    reflected = next(f for f in findings if "Reflected" in f.weakness)
    assert reflected.cwe is None
    assert reflected.severity.value == "info"
    assert "not confirmed XSS" in reflected.explanation


def test_negative_and_case_insensitive_headers():
    findings = RuleAnalyzer().analyze(
        transaction(
            {
                "CONTENT-TYPE": "text/html; charset=utf-8",
                "CONTENT-SECURITY-POLICY": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "Server": "nginx",
            },
            "<p>safe</p>",
            {"q": "monkey", "empty": ""},
        )
    )
    assert findings == []


def test_non_html_and_missing_body_are_not_flagged_for_html_rules():
    assert (
        RuleAnalyzer().analyze(
            transaction(
                {"Content-Type": "application/json"}, '{"q":"monkey"}', {"q": "monkey"}
            )
        )
        == []
    )
    assert RuleAnalyzer().analyze(transaction(body=None)) == []


def test_rule_api_and_mode_selection(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "rule")
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/analyze",
            json=transaction({"Content-Type": "text/html"}).model_dump(),
        )
        assert response.status_code == 200
        assert len(response.json()["findings"]) == 2
    monkeypatch.setenv("ANALYZER_MODE", "mock")
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/analyze", json=transaction().model_dump())
        assert (
            response.json()["findings"][0]["weakness"] == "Vertical Slice Test Finding"
        )

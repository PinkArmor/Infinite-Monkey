import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.domain.errors import AnalysisError
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.llm_review import (
    PROMPT_DIR,
    LlmOutputError,
    LlmReviewer,
    parse_findings,
)
from app.infrastructure.analyzers.injection.sql_injection import SqlInjectionAnalyzer
from app.infrastructure.analyzers.registry import (
    FAMILY_ANALYZERS,
    build_family_analyzers,
)
from app.main import build_analyzer, create_app
from app.services.bug_boundary_service import BugBoundaryService

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "transaction.json").read_text()
)
TRANSACTION = HttpTransaction.model_validate(FIXTURE)
VALID = {
    "findings": [
        {
            "weakness": "Database error message disclosure",
            "cwe": "CWE-209",
            "severity": "low",
            "confidence": 0.5,
            "evidence": [{"location": "response.body", "description": "x"}],
            "explanation": "x",
            "recommendation": "x",
        }
    ]
}


class FakeClient(LLMClient):
    def __init__(self, answer: str = "", error: Exception | None = None):
        self.answer, self.error, self.prompts = answer, error, []

    def generate(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if self.error:
            raise self.error
        return self.answer


class FakeRetriever(Retriever):
    def __init__(self, error: Exception | None = None):
        self.error, self.queries = error, []

    def retrieve(self, query: str, top_k: int = 5) -> list[str]:
        self.queries.append((query, top_k))
        if self.error:
            raise self.error
        return ["OWASP: use parameterized queries."]


def test_family_mode_combines_rules_and_families(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "family")
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/analyze", json=FIXTURE)
    assert response.status_code == 200
    weaknesses = {f["weakness"] for f in response.json()["findings"]}
    assert "Missing Content-Security-Policy" in weaknesses


def test_family_mode_can_be_narrowed(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "family")
    monkeypatch.setenv("ANALYZER_FAMILIES", "mfa, sql_injection")
    _, suite = build_analyzer().analyzers
    assert [type(a).__name__ for a in suite.analyzers] == [
        "MfaAnalyzer",
        "SqlInjectionAnalyzer",
    ]
    monkeypatch.setenv("ANALYZER_FAMILIES", "nope")
    with pytest.raises(ValueError, match="Unknown analyzer family"):
        build_analyzer()


def test_unknown_mode_is_rejected(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "nope")
    with pytest.raises(ValueError, match="llm_context or family"):
        create_app()


@pytest.mark.parametrize("family", sorted(FAMILY_ANALYZERS))
def test_every_registered_family_has_its_prompt(family):
    assert (PROMPT_DIR / FAMILY_ANALYZERS[family].prompt_name).is_file()


def test_registry_builds_all_families_without_llm():
    assert set(build_family_analyzers()) == set(FAMILY_ANALYZERS)


def test_retriever_requires_llm():
    with pytest.raises(ValueError):
        SqlInjectionAnalyzer(retriever=FakeRetriever())


def test_irrelevant_transaction_skips_llm():
    client = FakeClient(json.dumps(VALID))
    assert SqlInjectionAnalyzer(client).analyze(TRANSACTION) == []
    assert client.prompts == []


def reviewer(client, retriever=None):
    return LlmReviewer(client, "sql_injection.md", {"CWE-89", "CWE-209"}, retriever)


def test_reviewer_parses_fenced_json_and_injects_context():
    client = FakeClient("```json\n" + json.dumps(VALID) + "\n```")
    retriever = FakeRetriever()
    findings = reviewer(client, retriever).review(TRANSACTION, {}, [], "SQL injection")
    assert findings[0].cwe == "CWE-209"
    assert retriever.queries == [("SQL injection", 5)]
    assert "OWASP: use parameterized queries." in client.prompts[0]
    assert "{{" not in client.prompts[0]


def test_prompt_redacts_secrets():
    secret = TRANSACTION.model_copy(deep=True)
    secret.request.headers["Cookie"] = "session=SECRET1"
    secret.request.parameters["password"] = "SECRET2"
    client = FakeClient(json.dumps({"findings": []}))
    features = {"inputs": [{"name": "password", "value": "SECRET3"}]}
    reviewer(client).review(secret, features, [])
    assert "SECRET" not in client.prompts[0]


@pytest.mark.parametrize(
    "answer",
    [
        "not json",
        "[]",
        '{"findings": [{"weakness": "x"}]}',
        json.dumps({"findings": [{**VALID["findings"][0], "cwe": "CWE-79"}]}),
        json.dumps({"findings": [{**VALID["findings"][0], "evidence": []}]}),
    ],
)
def test_malformed_model_output_is_an_error(answer):
    with pytest.raises(LlmOutputError):
        parse_findings(answer, {"CWE-89", "CWE-209"})


def test_empty_findings_is_valid():
    assert parse_findings('{"findings": []}', {"CWE-89"}) == []


@pytest.mark.parametrize(
    ("client", "retriever"),
    [
        (FakeClient(error=TimeoutError()), None),
        (FakeClient("{}"), FakeRetriever(error=ConnectionError())),
    ],
)
def test_provider_and_retrieval_failures_become_analysis_errors(client, retriever):
    with pytest.raises(AnalysisError):
        reviewer(client, retriever).review(TRANSACTION, {}, [], "SQL injection")


@pytest.mark.parametrize(
    ("url", "domain", "family"),
    [
        ("https://lab.test/login2", "authentication", "mfa"),
        ("https://lab.test/forgot-password", "authentication", "password_reset"),
        ("https://lab.test/admin", "authorization", "vertical_access_control"),
    ],
)
def test_triage_hints_point_to_supported_family_endpoints(url, domain, family):
    result = BugBoundaryService().triage(
        HttpTransaction.model_validate(
            {
                "request": {"method": "GET", "url": url},
                "response": {"status_code": 200, "headers": {}, "body": ""},
            }
        ),
        "family",
    )
    hint = next(h for h in result.bug_boundary.review_hints if h.family == family)
    assert (hint.domain, hint.support_status) == (domain, "supported_now")
    assert family in FAMILY_ANALYZERS

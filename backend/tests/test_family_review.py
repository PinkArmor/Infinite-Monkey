"""LLM review hardening: grounding, weakness scope, fallbacks and runtime wiring."""

import json

import pytest

from app.domain.interfaces.llm_client import LLMClient, LLMClientError
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.http import extract_inputs
from app.infrastructure.analyzers.common.llm_review import (
    FINDINGS_SCHEMA,
    Grounding,
    LlmOutputError,
    parse_findings,
)
from app.infrastructure.analyzers.composite_analyzer import is_diagnostic
from app.infrastructure.analyzers.injection.nosql_injection import (
    NOSQLI_AUTH_BYPASS,
    NoSqlInjectionAnalyzer,
)
from app.infrastructure.llm.family_review import family_review
from app.infrastructure.llm.ollama_client import OllamaClient
from app.main import build_analyzer

LOGIN = HttpTransaction.model_validate(
    {
        "request": {
            "method": "POST",
            "url": "http://lab.local/login?next=/home",
            "headers": {"Content-Type": "application/json", "X-Trace": "1"},
            "body": '{"username": "admin", "password": {"$ne": ""}}',
        },
        "response": {
            "status_code": 302,
            "headers": {"Location": "/my-account", "Set-Cookie": "session=abc"},
            "body": None,
        },
    }
)


def answer(weakness=NOSQLI_AUTH_BYPASS, location="body.password.$ne", **extra):
    finding = {
        "weakness": weakness,
        "cwe": "CWE-943",
        "severity": "high",
        "confidence": 0.9,
        "evidence": [{"location": location, "description": "operator"}],
        "explanation": "x",
        "recommendation": "x",
        **extra,
    }
    return json.dumps({"findings": [finding]})


class Fake(LLMClient):
    def __init__(self, text="", error=None):
        self.text, self.error, self.calls = text, error, 0

    def generate(self, prompt: str) -> str:
        self.calls += 1
        if self.error:
            raise self.error
        return self.text


@pytest.mark.parametrize(
    "location",
    [
        "body.password.$ne",
        "body.password",
        "parameter.username",
        "query.next",
        "request.headers.x-trace",
        "response.headers.Location",
        "response.body",
        "response.status_code",
    ],
)
def test_grounded_locations(location):
    assert Grounding(LOGIN, extract_inputs(LOGIN)).contains(location)


@pytest.mark.parametrize(
    "location",
    ["query.user_id", "body.pass", "request.headers.x-admin", "cookie.role", "db"],
)
def test_invented_locations_are_rejected(location):
    assert not Grounding(LOGIN, extract_inputs(LOGIN)).contains(location)


def test_parse_rejects_unknown_weakness_and_ungrounded_evidence():
    grounding = Grounding(LOGIN, extract_inputs(LOGIN))
    scope = ({"CWE-943"}, {NOSQLI_AUTH_BYPASS})
    with pytest.raises(LlmOutputError, match="weakness"):
        parse_findings(answer(weakness="Mongo bug"), *scope, grounding)
    with pytest.raises(LlmOutputError, match="location"):
        parse_findings(answer(location="query.role"), *scope, grounding)
    assert parse_findings(answer(), *scope, grounding)[0].confidence == 0.9


def test_grounding_failure_falls_back_to_rule_findings_with_a_marker():
    client = Fake(answer(location="query.invented"))
    findings = NoSqlInjectionAnalyzer(client).analyze(LOGIN)
    assert client.calls == 1
    assert [f.weakness for f in findings if not is_diagnostic(f)] == [
        NOSQLI_AUTH_BYPASS
    ]
    marker = next(f for f in findings if is_diagnostic(f))
    assert marker.weakness.startswith("LLM review rejected")
    assert "location" in marker.evidence[0].description


def test_typed_provider_errors_propagate_for_model_error_codes():
    with pytest.raises(LLMClientError):
        NoSqlInjectionAnalyzer(Fake(error=LLMClientError("down"))).analyze(LOGIN)


def test_model_cannot_drop_high_confidence_rule_findings():
    error_tx = LOGIN.model_copy(deep=True)
    error_tx.response.status_code = 500
    error_tx.response.body = "MongoServerError: unknown operator: $ne"
    findings = NoSqlInjectionAnalyzer(Fake('{"findings": []}')).analyze(error_tx)
    assert [f.weakness for f in findings] == ["NoSQL Injection (error-based indicator)"]


def test_rule_findings_survive_an_empty_model_answer():
    """The review may add or re-word, never silently delete a rule finding.

    Measured on the independent lab set of 2026-11-28: with qwen3.5:2b the review
    stage deleted true positives (sql_injection F1 0.29 -> 0.00) and removed no
    false positive, so the old 0.7 deletion threshold cost recall for nothing.
    """
    findings = NoSqlInjectionAnalyzer(Fake('{"findings": []}')).analyze(LOGIN)
    assert [f.weakness for f in findings] == [NOSQLI_AUTH_BYPASS]


def test_prompt_lists_the_allowed_weakness_names():
    class Capture(Fake):
        def generate(self, prompt):
            self.prompt = prompt
            return '{"findings": []}'

    client = Capture()
    NoSqlInjectionAnalyzer(client).analyze(LOGIN)
    assert json.dumps(NOSQLI_AUTH_BYPASS) in client.prompt


def test_findings_schema_wraps_finding_list():
    assert FINDINGS_SCHEMA["required"] == ["findings"]


def test_family_review_env(monkeypatch):
    monkeypatch.delenv("FAMILY_REVIEW", raising=False)
    assert family_review() == (None, None)
    monkeypatch.setenv("FAMILY_REVIEW", "llm")
    client, retrievers = family_review()
    assert isinstance(client, OllamaClient) and retrievers is None
    monkeypatch.setenv("FAMILY_REVIEW", "rag")
    client, retrievers = family_review()
    assert isinstance(client, OllamaClient) and callable(retrievers)
    monkeypatch.setenv("FAMILY_REVIEW", "embeddings")
    with pytest.raises(ValueError, match="FAMILY_REVIEW"):
        family_review()


def test_family_mode_with_review_builds_without_calling_the_model(monkeypatch):
    monkeypatch.setenv("FAMILY_REVIEW", "llm")
    monkeypatch.setenv("ANALYZER_FAMILIES", "nosql_injection")
    _, suite = build_analyzer("family").analyzers
    assert suite.analyzers[0].reviewer is not None


def test_inputs_keep_the_location_the_value_travels_in():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/2fa?otp=1234",
                "parameters": {"otp": "1234"},
            },
            "response": {"status_code": 200, "headers": {}, "body": ""},
        }
    )
    assert [i.location for i in extract_inputs(transaction)] == ["query.otp"]


def test_reset_without_any_token_is_reported():
    """Juice Shop accepts a new password with a security answer and no token."""
    from app.infrastructure.analyzers.authentication.password_reset import (
        PasswordResetAnalyzer,
    )
    from app.domain.models.http_transaction import HttpTransaction

    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "https://shop.test/rest/user/reset-password",
                "headers": {"Content-Type": "application/json"},
                "body": '{"email":"jim@shop.test","answer":"Samuel",'
                '"new":"Password123!","repeat":"Password123!"}',
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body": '{"user":{"id":2,"email":"jim@shop.test"}}',
            },
        }
    )
    weaknesses = [f.weakness for f in PasswordResetAnalyzer().analyze(transaction)]
    assert "Password reset accepted without a token" in weaknesses
    # The account-identifier finding needs a token beside the account, per the
    # weakness table; firing it here only added noise.
    assert "Password reset trusts client-supplied account identifier" not in weaknesses


def test_account_directory_in_the_response_is_administrative_output():
    """/api/Users has no admin marker in its path but returns everyone's identity."""
    from app.infrastructure.analyzers.access_control.vertical import (
        VerticalAccessControlAnalyzer,
    )
    from app.domain.models.http_transaction import HttpTransaction

    directory = {
        "status": "success",
        "data": [
            {"id": 1, "email": "admin@shop.test", "role": "admin"},
            {"id": 2, "email": "jim@shop.test", "role": "customer"},
            {"id": 3, "email": "bender@shop.test", "role": "customer"},
        ],
    }
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://shop.test/api/Users",
                "headers": {"Authorization": "Bearer customer-token"},
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps(directory),
            },
        }
    )
    findings = VerticalAccessControlAnalyzer().analyze(transaction)
    assert [f.weakness for f in findings] == [
        "Administrative function reachable without admin credentials"
    ]
    assert findings[0].confidence == 0.5

    own_record = dict(directory, data=[directory["data"][1]])
    single = transaction.model_copy(deep=True)
    single.response.body = json.dumps(own_record)
    assert VerticalAccessControlAnalyzer().analyze(single) == []

import json

import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.llm_review import build_prompt
from app.infrastructure.analyzers.common.redaction import (
    REDACTED,
    is_sensitive,
    redact_body,
    redact_features,
    redact_headers,
    redact_text,
    redact_url,
)


@pytest.mark.parametrize(
    "name",
    ["password", "new-password", "csrf_token", "mfa-code", "otp", "SESSIONID", "jwt"],
)
def test_sensitive_names(name):
    assert is_sensitive(name)


@pytest.mark.parametrize("name", ["username", "id", "category", "zipcode", "q"])
def test_non_sensitive_names(name):
    assert not is_sensitive(name)


def test_form_body():
    assert redact_body("username=wiener&password=S1&csrf=abc") == (
        f"username=wiener&password={REDACTED}&csrf=abc"
    )


def test_json_body_nested():
    body = json.dumps({"user": {"name": "a", "password": "S1"}, "token": "S2"})
    assert json.loads(redact_body(body)) == {
        "user": {"name": "a", "password": REDACTED},
        "token": REDACTED,
    }


def test_query_string():
    url = redact_url("http://lab.local/reset?token=S1&user=a")
    assert "S1" not in url and "user=a" in url


def test_headers():
    headers = redact_headers(
        {"Cookie": "session=S1", "X-CSRF-Token": "S2", "Accept": "text/html"}
    )
    assert headers == {
        "Cookie": REDACTED,
        "X-CSRF-Token": REDACTED,
        "Accept": "text/html",
    }


@pytest.mark.parametrize(
    "html",
    [
        '<input type="hidden" name="csrf_token" value="S1">',
        "<input value='S1' name='token' type='hidden'>",
    ],
)
def test_hidden_inputs(html):
    assert "S1" not in redact_text(html)


def test_quoted_pairs_in_non_json_text():
    assert "S1" not in redact_text("var cfg = {'apiKey': 'S1', 'page': 2}")


def test_features_and_marker_excerpts():
    features = {
        "inputs": [{"location": "body.password", "name": "password", "value": "S1"}],
        "markers": [{"location": "body.password", "kind": "k", "excerpt": "S2"}],
        "note": "mfa-code=S3",
    }
    assert "S" not in json.dumps(redact_features(features)).replace("[redacted]", "")


def test_prompt_contains_no_secret_from_any_location():
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://lab.local/login?token=SECRET1",
                "headers": {"Cookie": "session=SECRET2", "Content-Type": "x"},
                "body": "username=a&password=SECRET3",
                "parameters": {"username": "a", "password": "SECRET3"},
            },
            "response": {
                "status_code": 200,
                "headers": {"Set-Cookie": "session=SECRET4"},
                "body": '{"access_token": "SECRET5", "ok": true}',
            },
        }
    )
    features = {"inputs": [{"name": "password", "value": "SECRET3"}]}
    prompt = build_prompt(
        "{{transaction}}{{features}}{{candidates}}", transaction, features, []
    )
    assert "SECRET" not in prompt
    assert "username=a" in prompt  # non-sensitive data is kept for analysis

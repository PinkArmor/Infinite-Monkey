import json
import logging

import httpx
import pytest

from app.domain.interfaces.llm_client import LLMClient, LLMClientError
from app.infrastructure.llm.ollama_client import (
    OllamaClient,
    OllamaClientError,
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaOutputLimitError,
    OllamaResponseError,
    OllamaTimeoutError,
    OllamaTransportError,
)
from app.infrastructure.llm.ollama_config import OllamaConfig


def test_generate_sends_config_and_returns_text_unchanged():
    calls = []
    raw_text = '  {"arbitrary_model_text": "not a Finding"}\n'

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        assert str(request.url) == "http://localhost:12345/ollama/api/generate"
        assert request.method == "POST"
        assert request.headers["content-type"] == "application/json"
        payload = json.loads(request.content)
        assert payload == {
            "model": "test-model:tiny",
            "prompt": "Return exactly: hello",
            "stream": False,
            "think": False,
            "options": {"num_ctx": 4096, "num_predict": 512, "temperature": 0},
        }
        assert set(request.extensions["timeout"].values()) == {7.5}
        return httpx.Response(
            200,
            json={
                "done": True,
                "response": raw_text,
                "thinking": "not returned",
            },
        )

    client = OllamaClient(
        OllamaConfig("http://localhost:12345/ollama/", "test-model:tiny", 7.5),
        transport=httpx.MockTransport(handle),
    )
    assert isinstance(client, LLMClient)
    assert client.generate("Return exactly: hello") == raw_text
    assert len(calls) == 1


def test_ollama_errors_follow_the_llm_port_failure_contract():
    assert issubclass(OllamaClientError, LLMClientError)


def test_structured_generation_sends_injected_schema_without_repairing_text():
    schema = {
        "type": "object",
        "required": ["parameter"],
        "properties": {"parameter": {"type": "string"}},
    }

    def handle(request):
        payload = json.loads(request.content)
        assert payload["format"] == schema
        # Provider contract violations must still reach the strict downstream parser.
        return httpx.Response(200, json={"done": True, "response": "{}"})

    client = OllamaClient(
        OllamaConfig(), response_schema=schema, transport=httpx.MockTransport(handle)
    )
    assert client.generate("Return a JSON result") == "{}"


def test_per_call_schema_does_not_modify_default_or_retry():
    calls = []
    default = {"type": "object", "properties": {"evidence": {"type": "array"}}}
    constrained = {
        "type": "object",
        "properties": {"evidence": {"type": "array", "maxItems": 0}},
    }

    def handle(request):
        calls.append(json.loads(request.content)["format"])
        return httpx.Response(200, json={"done": True, "response": "{}"})

    client = OllamaClient(
        OllamaConfig(),
        response_schema=default,
        transport=httpx.MockTransport(handle),
    )
    assert client.generate_with_schema("Check limited output", constrained) == "{}"
    assert client.generate("Check normal output") == "{}"
    assert calls == [constrained, default]
    assert default["properties"]["evidence"] == {"type": "array"}
    assert client.response_schema == default


@pytest.mark.parametrize("status", [301, 400, 404, 429, 500, 503])
def test_http_errors_are_explicit_without_redirects_retries_or_body_leaks(status):
    calls = []

    def handle(request):
        calls.append(request)
        return httpx.Response(
            status,
            headers={"Location": "http://should-not-follow.invalid/"},
            json={"error": "secret prompt included by upstream"},
        )

    client = OllamaClient(OllamaConfig(), transport=httpx.MockTransport(handle))
    with pytest.raises(OllamaHTTPError) as caught:
        client.generate("private input")
    assert caught.value.status_code == status
    assert "secret" not in str(caught.value)
    assert "private" not in str(caught.value)
    assert len(calls) == 1


@pytest.mark.parametrize(
    "error,expected",
    [
        (httpx.ConnectTimeout, OllamaTimeoutError),
        (httpx.ReadTimeout, OllamaTimeoutError),
        (httpx.ConnectError, OllamaConnectionError),
        (httpx.RemoteProtocolError, OllamaTransportError),
    ],
)
def test_transport_failure_never_becomes_empty_success(error, expected):
    def handle(request):
        raise error("sensitive upstream details", request=request)

    client = OllamaClient(OllamaConfig(), transport=httpx.MockTransport(handle))
    with pytest.raises(expected) as caught:
        client.generate("Return exactly: hello")
    assert "sensitive" not in str(caught.value)


@pytest.mark.parametrize(
    "envelope",
    [
        [],
        None,
        {},
        {"done": True},
        {"done": True, "response": 12},
        {"done": True, "response": ""},
        {"done": True, "response": " \n"},
        {"done": False, "response": "partial"},
        {"done": "true", "response": "hello"},
        {"done": True, "response": "hello", "error": "upstream error"},
        {"done": True, "response": "truncated", "done_reason": "length"},
    ],
)
def test_incomplete_or_invalid_envelope_is_rejected(envelope):
    client = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=json.dumps(envelope)),
        ),
    )
    with pytest.raises(OllamaResponseError):
        client.generate("Return exactly: hello")


def test_non_json_http_body_is_rejected():
    client = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, text="<html>gateway error</html>"),
        ),
    )
    with pytest.raises(OllamaResponseError, match="invalid JSON envelope"):
        client.generate("Return exactly: hello")


def test_explicit_provider_generation_limit_has_its_own_typed_failure():
    client = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                json={"done": True, "response": "partial", "done_reason": "length"},
            )
        ),
    )
    with pytest.raises(OllamaOutputLimitError):
        client.generate("Return exactly: hello")


@pytest.mark.parametrize("prompt", ["", "  ", None, 42])
def test_invalid_prompt_does_not_call_transport(prompt):
    def handle(_):
        pytest.fail("Invalid prompt must not reach Ollama")

    client = OllamaClient(OllamaConfig(), transport=httpx.MockTransport(handle))
    with pytest.raises(ValueError):
        client.generate(prompt)


def test_config_reads_environment_explicitly(monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", "http://localhost:12345")
    monkeypatch.setenv("LLM_MODEL", "chosen-model:small")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "90.5")
    assert OllamaConfig.from_env() == OllamaConfig(
        "http://localhost:12345",
        "chosen-model:small",
        90.5,
    )


def test_generate_structured_logs_counts_without_the_prompt(caplog):
    def handle(request):
        body = json.loads(request.content)
        assert body["format"] == {"type": "object"}
        assert body["think"] is False
        return httpx.Response(
            200,
            json={
                "done": True,
                "response": '{"endpoint_function":"Checks a login."}',
                "done_reason": "stop",
                "prompt_eval_count": 12,
                "eval_count": 4,
            },
        )

    client = OllamaClient(OllamaConfig(), transport=httpx.MockTransport(handle))
    caplog.set_level(logging.INFO, logger="uvicorn.error")
    result = client.generate_structured("secret prompt text", {"type": "object"})
    assert result.text.startswith("{")
    assert result.prompt_eval_count == 12
    assert result.eval_count == 4
    assert result.done_reason == "stop"
    assert "prompt_eval_count=12" in caplog.text
    assert "eval_count=4" in caplog.text
    assert "done_reason=stop" in caplog.text
    assert "secret prompt text" not in caplog.text


def test_generate_structured_rejects_a_truncated_response(caplog):
    client = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200,
                json={
                    "done": True,
                    "response": '{"endpoint_function":',
                    "done_reason": "length",
                    "prompt_eval_count": 30,
                    "eval_count": 512,
                },
            )
        ),
    )
    caplog.set_level(logging.INFO, logger="uvicorn.error")
    with pytest.raises(OllamaOutputLimitError):
        client.generate_structured("secret prompt text", {"type": "object"})
    assert "eval_count=512" in caplog.text
    assert "secret prompt text" not in caplog.text
    assert '{"endpoint_function":' not in caplog.text


@pytest.mark.parametrize(
    "name,value",
    [
        ("LLM_MODEL", ""),
        ("LLM_MODEL", " model "),
        ("LLM_TIMEOUT_SECONDS", "0"),
        ("LLM_TIMEOUT_SECONDS", "-1"),
        ("LLM_TIMEOUT_SECONDS", "nan"),
        ("LLM_TIMEOUT_SECONDS", "inf"),
        ("LLM_TIMEOUT_SECONDS", "not-a-number"),
        ("LLM_BASE_URL", "ftp://localhost"),
        ("LLM_BASE_URL", ""),
        ("LLM_BASE_URL", "http://user:password@localhost"),
        ("LLM_BASE_URL", "http://localhost?key=secret"),
        ("LLM_BASE_URL", "http://localhost/#fragment"),
    ],
)
def test_bad_environment_fails_before_network(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        OllamaConfig.from_env()

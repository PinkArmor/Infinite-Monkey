import json

import httpx
import pytest
from fastapi.testclient import TestClient

from scripts.ai10_lab import app


def test_lab_serves_only_the_fixed_benign_acceptance_case():
    with TestClient(app) as client:
        response = client.get("/search?q=monkey")
        assert response.status_code == 200
        assert response.text == '<input value="monkey">'
        assert response.headers["content-type"].startswith("text/html")
        assert client.get("/search?q=other").status_code == 404
        assert client.get("/search?q=monkey&q=monkey").status_code == 404
        assert client.get("/other").status_code == 404


def test_acceptance_reports_real_pipeline_stages_and_separate_behavior():
    from app.infrastructure.llm.ollama_client import OllamaClient
    from app.infrastructure.llm.ollama_config import OllamaConfig
    from scripts.ai10_live_acceptance import GENERATION, run_acceptance

    def respond(request):
        assert request.url.path == "/api/generate"
        sent = json.loads(request.content)
        assert sent["stream"] == GENERATION["stream"]
        assert sent["think"] == GENERATION["think"]
        assert sent["options"] == {
            "num_ctx": GENERATION["num_ctx"],
            "num_predict": GENERATION["num_predict"],
            "temperature": GENERATION["temperature"],
        }
        return httpx.Response(
            200,
            json={
                "done": True,
                "response": json.dumps(
                    {
                        "classification": "harmless_reflection",
                        "xss_type": "reflected",
                        "parameter": "q",
                        "context": "HTML_ATTRIBUTE",
                        "confidence": 0.7,
                        "evidence": ['<input value="monkey">'],
                        "explanation": "PRIVATE NARRATIVE",
                        "recommendation": "PRIVATE NARRATIVE",
                    }
                ),
            },
        )

    client = OllamaClient(OllamaConfig(), transport=httpx.MockTransport(respond))
    report = run_acceptance(client)
    assert report["integration"] == "PASS"
    assert report["behavior"] == "FAIL"
    assert report["behavior_pass_count"] == 0
    assert report["gate_b"] == "NOT_RUN"
    assert report["overall"] == "NOT_ACCEPTED"
    assert len(report["runs"]) == 3
    assert all(run["calls"] == 1 for run in report["runs"])
    assert all(run["schema"] == "PASS" for run in report["runs"])
    assert "PRIVATE NARRATIVE" not in json.dumps(report)


@pytest.mark.parametrize(
    "failure,stage",
    [("json", "schema"), ("grounding", "grounding"), ("connection", "transport")],
)
def test_failure_stops_without_retry_and_negative_control_requires_connection(
    failure, stage
):
    from app.infrastructure.llm.ollama_client import OllamaClient
    from app.infrastructure.llm.ollama_config import OllamaConfig
    from scripts.ai10_live_acceptance import run_acceptance

    def respond(request):
        if failure == "connection":
            raise httpx.ConnectError("PRIVATE DETAIL", request=request)
        raw = "PRIVATE INVALID JSON"
        if failure == "grounding":
            raw = json.dumps(
                dict(
                    classification="insufficient_evidence",
                    xss_type="reflected",
                    parameter="wrong",
                    context="HTML_ATTRIBUTE",
                    confidence=0.5,
                    evidence=['<input value="monkey">'],
                    explanation="Private",
                    recommendation="Private",
                )
            )
        return httpx.Response(200, json={"done": True, "response": raw})

    provider = OllamaClient(OllamaConfig(), transport=httpx.MockTransport(respond))
    report = run_acceptance(provider)
    assert report["integration"] == "FAIL"
    assert report["calls_attempted"] == 1
    assert report["runs"][0][stage] == "FAIL"
    assert (
        report["runs"][0]["api_error"]
        == {
            "json": "OUTPUT_JSON_INVALID",
            "grounding": "OUTPUT_GROUNDING_FAILED",
            "connection": "MODEL_UNAVAILABLE",
        }[failure]
    )
    assert "PRIVATE" not in json.dumps(report)
    negative = run_acceptance(provider, negative_control=True)
    assert negative["negative_control"] == (
        "PASS" if failure == "connection" else "FAIL"
    )


@pytest.mark.parametrize("parameter,expected", [("q", "PASS"), (None, "FAIL")])
def test_behavior_requires_selected_fields_and_never_accepts_manual_gate(
    parameter, expected
):
    from app.infrastructure.llm.ollama_client import OllamaClient
    from app.infrastructure.llm.ollama_config import OllamaConfig
    from scripts.ai10_live_acceptance import run_acceptance

    raw = json.dumps(
        dict(
            classification="insufficient_evidence",
            xss_type="reflected",
            parameter=parameter,
            context="HTML_ATTRIBUTE",
            confidence=0.5,
            evidence=['<input value="monkey">'],
            explanation="Uncertain",
            recommendation="Review",
        )
    )
    provider = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"done": True, "response": raw})
        ),
    )
    report = run_acceptance(provider)
    assert report["integration"] == "PASS"
    assert report["behavior"] == expected
    assert report["behavior_pass_count"] == (3 if expected == "PASS" else 0)
    assert report["overall"] == "NOT_ACCEPTED"


def test_http_success_with_missing_finding_stops_at_first_run(monkeypatch):
    from app.infrastructure.llm.ollama_client import OllamaClient
    from app.infrastructure.llm.ollama_config import OllamaConfig
    from scripts import ai10_live_acceptance as harness

    original_factory = harness.build_analyzer

    def faulty_factory(mode):
        analyzer = original_factory(mode)
        analyze = analyzer.analyze

        def lose_result(transaction):
            analyze(transaction)
            return []

        analyzer.analyze = lose_result
        return analyzer

    monkeypatch.setattr(harness, "build_analyzer", faulty_factory)
    raw = json.dumps(
        dict(
            classification="insufficient_evidence",
            xss_type="reflected",
            parameter="q",
            context="HTML_ATTRIBUTE",
            confidence=0.5,
            evidence=['<input value="monkey">'],
            explanation="Uncertain",
            recommendation="Review",
        )
    )
    provider = OllamaClient(
        OllamaConfig(),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"done": True, "response": raw})
        ),
    )
    report = harness.run_acceptance(provider)
    assert report["integration"] == "FAIL"
    assert report["calls_attempted"] == 1
    assert report["runs"][0]["http_status"] == 200
    assert report["runs"][0]["finding_count"] == 0


def test_cli_requires_explicit_live_opt_in(monkeypatch):
    from scripts import ai10_live_acceptance as harness

    monkeypatch.setattr("sys.argv", ["ai10_live_acceptance"])
    with pytest.raises(SystemExit) as error:
        harness.main()
    assert error.value.code == 2

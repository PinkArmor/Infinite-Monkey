import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import app.main as main_module
from app.domain.interfaces.llm_client import LLMClient, LLMClientError
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.infrastructure.analyzers.mock_analyzer import MockAnalyzer
from app.infrastructure.analyzers.rule_analyzer import RuleAnalyzer
from app.infrastructure.llm.ollama_client import OllamaClient
from app.main import build_analyzer, create_app

FIXTURE = Path(__file__).parent / "fixtures" / "injection_transaction.json"


def result_json() -> str:
    return json.dumps(
        {
            "classification": "insufficient_evidence",
            "xss_type": "reflected",
            "parameter": "q",
            "context": "HTML_ATTRIBUTE",
            "confidence": 0.7,
            "evidence": ['<input value="monkey">'],
            "explanation": "fixture narrative",
            "recommendation": "fixture narrative",
        }
    )


def test_existing_runtime_modes_keep_their_analyzers(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "rule")
    assert isinstance(create_app().state.analysis_service.analyzer, RuleAnalyzer)

    monkeypatch.setenv("ANALYZER_MODE", "mock")
    assert isinstance(create_app().state.analysis_service.analyzer, MockAnalyzer)


def test_non_llm_modes_do_not_read_invalid_llm_environment(monkeypatch):
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "invalid-but-unused")
    assert isinstance(build_analyzer("rule"), RuleAnalyzer)
    assert isinstance(build_analyzer("mock"), MockAnalyzer)


def test_llm_mode_builds_all_dependencies_from_environment_without_network(
    monkeypatch,
):
    monkeypatch.setenv("ANALYZER_MODE", "llm")
    monkeypatch.setenv("LLM_BASE_URL", "http://localhost:12345/ollama")
    monkeypatch.setenv("LLM_MODEL", "runtime-test:2b")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "17.5")

    def no_http_client(*args, **kwargs):
        pytest.fail("Creating the llm runtime must not call the network")

    monkeypatch.setattr(httpx, "Client", no_http_client)
    analyzer = create_app().state.analysis_service.analyzer

    assert isinstance(analyzer, LLMAnalyzer)
    assert isinstance(analyzer.llm_client, OllamaClient)
    assert analyzer.llm_client.config.base_url == "http://localhost:12345/ollama"
    assert analyzer.llm_client.config.model == "runtime-test:2b"
    assert analyzer.llm_client.config.timeout_seconds == 17.5
    assert analyzer.llm_client.response_schema == XssAnalysisResult.model_json_schema()
    assert analyzer.max_model_calls == 20
    assert analyzer.normalizer.__class__.__name__ == "HttpNormalizer"
    assert analyzer.feature_extractor.__class__.__name__ == (
        "InjectionFeatureExtractor"
    )
    assert analyzer.input_builder.__class__.__name__ == "XssAnalysisInputBuilder"
    assert analyzer.prompt_builder.__class__.__name__ == "XssPromptBuilder"
    assert analyzer.output_parser.__class__.__name__ == "XssStructuredOutputParser"
    assert analyzer.finding_mapper.__class__.__name__ == "XssFindingMapper"


def test_llm_mode_can_run_the_api_with_injected_runtime_transport(monkeypatch):
    class RuntimeFakeClient(LLMClient):
        def __init__(self, config):
            self.config = config
            self.prompts = []

        def generate(self, prompt: str) -> str:
            self.prompts.append(prompt)
            return result_json()

    created = []

    def client_factory(config, *, response_schema):
        assert response_schema == XssAnalysisResult.model_json_schema()
        client = RuntimeFakeClient(config)
        created.append(client)
        return client

    monkeypatch.setenv("ANALYZER_MODE", "llm")
    monkeypatch.setenv("LLM_MODEL", "runtime-fake:2b")
    monkeypatch.setattr(main_module, "OllamaClient", client_factory)

    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 200
    assert len(response.json()["findings"]) == 3
    assert len(created) == 1
    assert created[0].config.model == "runtime-fake:2b"
    assert len(created[0].prompts) == 3


def test_bad_llm_environment_fails_during_startup_before_client_creation(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "llm")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "not-a-number")

    def unexpected_client(_):
        pytest.fail("Invalid config must fail before client construction")

    monkeypatch.setattr(main_module, "OllamaClient", unexpected_client)
    with pytest.raises(ValueError, match="must be a number"):
        create_app()


def test_invalid_mode_lists_all_supported_modes(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "rag")
    with pytest.raises(ValueError, match="rule, mock, llm, llm_context or family"):
        create_app()


def test_explicit_analyzer_still_overrides_invalid_environment(monkeypatch):
    monkeypatch.setenv("ANALYZER_MODE", "invalid")
    app = create_app(MockAnalyzer())
    assert isinstance(app.state.analysis_service.analyzer, MockAnalyzer)


@pytest.mark.parametrize(
    "failure",
    [
        LLMClientError("private-provider-detail"),
        main_module.LLMAnalysisLimitError("private-limit-detail"),
    ],
)
def test_expected_llm_runtime_failures_use_safe_analysis_error(failure):
    class FailingAnalyzer(RuleAnalyzer):
        def analyze(self, transaction):
            raise failure

    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    with TestClient(
        create_app(FailingAnalyzer()), raise_server_exceptions=False
    ) as client:
        response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 500
    assert response.json() == {
        "status": "error",
        "error": {
            "code": (
                "ANALYSIS_LIMIT_EXCEEDED"
                if isinstance(failure, main_module.LLMAnalysisLimitError)
                else "ANALYSIS_FAILED"
            ),
            "message": "Analysis could not complete.",
        },
    }
    assert "private" not in response.text


def test_build_analyzer_argument_is_explicit_and_does_not_mutate_environment(
    monkeypatch,
):
    monkeypatch.setenv("ANALYZER_MODE", "mock")
    assert isinstance(build_analyzer("rule"), RuleAnalyzer)
    assert main_module.os.environ["ANALYZER_MODE"] == "mock"

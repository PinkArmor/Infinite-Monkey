import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer

from eval.harness.runner import run_case, transaction_digest, verify_ready
from eval.schemas.models import (
    BaselineManifest,
    CaseAnnotations,
    CaseFixture,
    EvaluationCase,
    InputAnnotation,
    assemble_case,
)


class FakeClient(ConstrainedLLMClient):
    def generate(self, prompt: str) -> str:
        return json.dumps(
            {
                "classification": "insufficient_evidence",
                "xss_type": None,
                "parameter": None,
                "context": None,
                "confidence": 0.0,
                "evidence": [],
                "explanation": "Captured evidence is insufficient.",
                "recommendation": "Review more context.",
            }
        )

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        return self.generate(prompt)


def _case() -> EvaluationCase:
    return EvaluationCase(
        case_id="local_001",
        source_type="local",
        stage="pilot",
        transaction=HttpTransaction.model_validate(
            {
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:9000/search?q=monkey",
                    "headers": {},
                },
                "response": {
                    "status_code": 200,
                    "headers": {"Content-Type": "text/html"},
                    "body": '<input value="monkey">',
                },
            }
        ),
        annotations=[
            InputAnnotation(
                input_index=0,
                reflection_form="literal",
                final_label="insufficient_evidence",
                label_status="labeled",
                label_locked_at=datetime.now(timezone.utc),
            ),
            InputAnnotation(
                input_index=1,
                reflection_form="none",
                label_status="unknown",
                adjudication_reason="No response reflection in the fixture.",
                label_locked_at=datetime.now(timezone.utc),
            ),
        ],
        rubric_version="draft-1",
    )


def test_runner_delegates_and_restores_production_analyzer():
    analyzer = LLMAnalyzer(FakeClient())
    original_client = analyzer.llm_client
    original_parser = analyzer.output_parser
    result = run_case(_case(), analyzer, "a" * 40)
    assert analyzer.llm_client is original_client
    assert analyzer.output_parser is original_parser
    assert result.attempts[0].http_status == 200
    assert len(result.attempts[0].inputs) == 2
    observation = result.attempts[0].inputs[0]
    assert observation.selected
    assert observation.model_called
    assert observation.valid_output
    assert observation.actual_classification == "insufficient_evidence"
    assert observation.model_latency_ms is not None
    assert "monkey" not in result.model_dump_json()


def test_gate_rejects_unaccepted_ui_before_git_or_model(tmp_path: Path):
    case = _case()
    manifest = BaselineManifest(
        ui_exit_gate_passed=False,
        rubric_frozen=False,
        checkpoint_commit="a" * 40,
        rubric_version="draft-1",
        git_branch="main",
        model="qwen3.5:2b",
        llm_base_url="http://127.0.0.1:11434",
        llm_timeout_seconds=120,
        ollama_version="0.34.0",
        machine_summary="test machine",
        recorded_at=datetime.now(timezone.utc),
    )
    with pytest.raises(ValueError, match="UI Exit Gate"):
        verify_ready(case, manifest, tmp_path)
    assert len(transaction_digest(case)) == 64


def test_fixture_and_labels_remain_separate_until_ids_match():
    case = _case()
    fixture = CaseFixture(
        case_id=case.case_id,
        source_type=case.source_type,
        stage=case.stage,
        transaction=case.transaction,
    )
    labels = CaseAnnotations(
        case_id="other_001",
        rubric_version=case.rubric_version,
        annotations=case.annotations,
    )
    with pytest.raises(ValueError, match="do not match"):
        assemble_case(fixture, labels)
    labels.case_id = case.case_id
    assert assemble_case(fixture, labels) == case


def test_main_case_waits_for_rubric_freeze_before_git(tmp_path: Path):
    case = _case()
    case.stage = "main"
    manifest = BaselineManifest(
        ui_exit_gate_passed=True,
        rubric_frozen=False,
        checkpoint_commit="a" * 40,
        rubric_version="draft-1",
        git_branch="main",
        model="qwen3.5:2b",
        llm_base_url="http://127.0.0.1:11434",
        llm_timeout_seconds=120,
        ollama_version="0.34.0",
        machine_summary="test machine",
        recorded_at=datetime.now(timezone.utc),
    )
    with pytest.raises(ValueError, match="frozen rubric"):
        verify_ready(case, manifest, tmp_path)

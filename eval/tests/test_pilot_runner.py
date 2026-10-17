import json
from datetime import datetime, timezone
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer

from eval.harness.runner import verify_ready
from eval.pilot import blind, run_pilot
from eval.schemas.models import BaselineManifest, CaseResult
from eval.tests.test_pilot_protocol import make_assisted_pilot


class LocalModelDouble(ConstrainedLLMClient):
    def __init__(self):
        self.calls = 0
        self.interrupt = False
        self.config = SimpleNamespace(
            model="qwen3.5:2b", base_url="http://127.0.0.1:11434", timeout_seconds=120.0
        )

    def generate(self, prompt):
        raise AssertionError("Constrained generation is required")

    def generate_with_schema(self, prompt, schema):
        self.calls += 1
        if self.interrupt:
            raise KeyboardInterrupt
        # Include a real parser failure: the runner must preserve it without retry.
        if self.calls == 1:
            return "malformed response"
        return json.dumps(
            {
                "classification": "insufficient_evidence",
                "xss_type": None,
                "parameter": None,
                "context": None,
                "confidence": 0.0,
                "evidence": [],
                "explanation": "Insufficient captured evidence.",
                "recommendation": "Review the original transaction.",
            }
        )


def baseline():
    return BaselineManifest(
        ui_exit_gate_passed=True,
        rubric_frozen=False,
        checkpoint_commit=blind.BASELINE_COMMIT,
        rubric_version=blind.RUBRIC_VERSION,
        git_branch="main",
        model="qwen3.5:2b",
        llm_base_url="http://127.0.0.1:11434",
        llm_timeout_seconds=120.0,
        ollama_version="test-double",
        machine_summary="offline test",
        recorded_at=datetime.now(timezone.utc),
    )


def fake_git(args, **kwargs):
    stdout = "main\n" if args[1] == "branch" else ""
    return CompletedProcess(args, 0, stdout=stdout, stderr="")


def test_runner_consumes_assisted_lock_and_preserves_failed_attempt_without_retry(
    tmp_path, monkeypatch
):
    pilot = make_assisted_pilot(tmp_path)
    blind.lock_pilot(tmp_path)
    monkeypatch.setattr("eval.harness.runner.run", fake_git)
    model = LocalModelDouble()
    run_pilot.execute_pilot(tmp_path, baseline(), LLMAnalyzer(model))

    paths = sorted((pilot / "results").glob("*.attempt1.json"))
    results = [CaseResult.model_validate_json(p.read_text("utf-8")) for p in paths]
    assert len(results) == 10
    assert results[0].attempts[0].http_status == 500
    assert all(len(result.attempts) == 1 for result in results)
    assert all(
        result.annotation_method == "ai_assisted_human_review" for result in results
    )
    assert all(result.ground_truth_sha256 for result in results)
    calls_after_first_run = model.calls
    with pytest.raises(ValueError, match="result artifacts"):
        run_pilot.execute_pilot(tmp_path, baseline(), LLMAnalyzer(model))
    assert model.calls == calls_after_first_run


def test_one_case_gate_rejects_annotations_other_than_the_locked_ground_truth(
    tmp_path, monkeypatch
):
    make_assisted_pilot(tmp_path)
    blind.lock_pilot(tmp_path)
    monkeypatch.setattr("eval.harness.runner.run", fake_git)
    case = blind.load_locked_cases(tmp_path)[0]
    case.annotations[0].final_label = "reflected_xss_candidate"
    with pytest.raises(ValueError, match="differs from locked"):
        verify_ready(case, baseline(), tmp_path)


def test_interrupted_reservation_blocks_restart_before_any_model_call(
    tmp_path, monkeypatch
):
    pilot = make_assisted_pilot(tmp_path)
    blind.lock_pilot(tmp_path)
    monkeypatch.setattr("eval.harness.runner.run", fake_git)
    model = LocalModelDouble()

    def disk_interruption(fd):
        raise OSError("simulated interrupted disk sync")

    monkeypatch.setattr("eval.pilot.run_pilot.os.fsync", disk_interruption)
    with pytest.raises(OSError, match="simulated"):
        run_pilot.execute_pilot(tmp_path, baseline(), LLMAnalyzer(model))
    assert (pilot / "results/run_started.json").exists()
    with pytest.raises(ValueError, match="result artifacts"):
        run_pilot.execute_pilot(tmp_path, baseline(), LLMAnalyzer(model))
    assert model.calls == 0

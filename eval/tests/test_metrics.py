from datetime import datetime, timezone

import pytest

from eval.metrics import aggregate
from eval.schemas.models import (
    BenchmarkAttempt,
    CaseResult,
    InputObservation,
    SpanObservation,
)

BASELINE = "a" * 40


def _case(case_id: str, *inputs: InputObservation, status: int = 200) -> CaseResult:
    return CaseResult(
        case_id=case_id,
        source_type="local",
        stage="main",
        rubric_version="draft-1",
        baseline_commit=BASELINE,
        attempts=[
            BenchmarkAttempt(
                attempt=1,
                started_at=datetime.now(timezone.utc),
                http_status=status,
                analysis_latency_ms=100,
                inputs=list(inputs),
            )
        ],
    )


def test_metrics_keep_selection_model_failure_and_unknown_spans_separate():
    good = InputObservation(
        input_index=0,
        reflected_ground_truth=True,
        selected=True,
        expected_classification="insufficient_evidence",
        actual_classification="insufficient_evidence",
        expected_context="HTML_TEXT",
        actual_context=None,
        model_called=True,
        valid_output=True,
        model_latency_ms=90,
        observed_spans=[
            SpanObservation(
                offset=10,
                length=3,
                actual_context="HTML_TEXT",
                expected_context="HTML_TEXT",
                provenance="TRUE_REFLECTION",
            )
        ],
        selected_spans=[
            SpanObservation(
                offset=10,
                length=3,
                actual_context="HTML_TEXT",
                expected_context="HTML_TEXT",
                provenance="TRUE_REFLECTION",
            ),
            SpanObservation(
                offset=50,
                length=3,
                actual_context="URL",
                provenance="UNKNOWN",
            ),
        ],
    )
    missed = InputObservation(
        input_index=0,
        reflected_ground_truth=True,
        selected=False,
        expected_classification="harmless_reflection",
    )
    failed = InputObservation(
        input_index=0,
        reflected_ground_truth=True,
        selected=True,
        expected_classification="reflected_xss_candidate",
        model_called=True,
        valid_output=False,
        model_latency_ms=120,
        error_code="MODEL_TIMEOUT",
    )
    summary = aggregate(
        [
            _case("good", good),
            _case("missed", missed),
            _case("failed", failed, status=500),
        ]
    )
    assert summary.candidate_coverage == pytest.approx(2 / 3)
    assert summary.valid_output_rate == 0.5
    assert summary.classification_accuracy == 1.0
    assert summary.selected_input_correct_rate == 0.5
    assert summary.whole_pipeline_correct_rate == pytest.approx(1 / 3)
    assert summary.evidence_precision == 1.0
    assert summary.unknown_span_count == 1
    assert summary.unknown_span_rate == 0.5
    assert summary.model_context_coverage == 0.0
    assert summary.model_context_accuracy is None
    assert summary.abstention_counts["correct"] == 1
    assert summary.zero_candidate_transactions == 1
    assert not summary.three_class_headline_eligible


def test_metrics_zero_denominators_are_not_perfect_scores():
    summary = aggregate(
        [
            _case(
                "empty",
                InputObservation(
                    input_index=0, reflected_ground_truth=False, selected=False
                ),
            )
        ]
    )
    assert summary.candidate_coverage is None
    assert summary.valid_output_rate is None
    assert summary.classification_accuracy is None
    assert summary.evidence_precision is None
    assert summary.macro_f1 is None


def test_metrics_reject_pilot_and_mixed_baselines():
    pilot = _case("pilot")
    pilot.stage = "pilot"
    with pytest.raises(ValueError, match="Pilot"):
        aggregate([pilot])
    other = _case("other")
    other.baseline_commit = "b" * 40
    with pytest.raises(ValueError, match="Mixed"):
        aggregate([_case("one"), other])
    other = _case("other")
    other.rubric_version = "draft-2"
    with pytest.raises(ValueError, match="rubric"):
        aggregate([_case("one"), other])
    other = _case("other")
    other.baseline_manifest_sha256 = "b" * 64
    with pytest.raises(ValueError, match="runtime manifests"):
        aggregate([_case("one"), other])


def test_valid_internal_output_is_not_end_to_end_success_on_api_failure():
    observed = InputObservation(
        input_index=0,
        reflected_ground_truth=True,
        selected=True,
        expected_classification="insufficient_evidence",
        actual_classification="insufficient_evidence",
        model_called=True,
        valid_output=True,
    )
    summary = aggregate([_case("api_failed", observed, status=500)])
    assert summary.classification_accuracy == 1.0
    assert summary.selected_input_correct_rate == 0.0
    assert summary.whole_pipeline_correct_rate == 0.0


def test_attempt_two_requires_documented_external_failure():
    original = _case("retry")
    attempt = original.attempts[0].model_copy(
        update={"attempt": 2, "rerun_reason": "External interruption"}
    )
    with pytest.raises(ValueError, match="external environment failure"):
        CaseResult.model_validate(
            original.model_dump()
            | {"attempts": [original.attempts[0].model_dump(), attempt.model_dump()]}
        )

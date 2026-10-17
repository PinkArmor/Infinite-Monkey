"""Explicit units and labels for passive reflected-XSS evaluation."""

from datetime import datetime
from typing import Literal

from app.domain.models.http_transaction import HttpTransaction
from pydantic import BaseModel, ConfigDict, Field, model_validator

Classification = Literal[
    "reflected_xss_candidate", "harmless_reflection", "insufficient_evidence"
]
Context = Literal["HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT", "URL", "UNKNOWN"]
Provenance = Literal["TRUE_REFLECTION", "ACCIDENTAL_MATCH", "UNKNOWN"]
ReflectionForm = Literal["none", "literal", "encoded", "transformed"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class EvidenceSpanLabel(StrictModel):
    offset: int = Field(ge=0)
    length: int = Field(gt=0)
    provenance: Provenance
    expected_context: Context | None = None


class InputAnnotation(StrictModel):
    """Input index refers to HttpNormalizer's ordered normalized inputs."""

    input_index: int = Field(ge=0)
    reflection_form: ReflectionForm
    annotator_a_label: Classification | None = None
    annotator_b_label: Classification | None = None
    final_label: Classification | None = None
    label_status: Literal["labeled", "unknown"] | None = None
    adjudication_reason: str | None = None
    adjudicator: str | None = None
    label_locked_at: datetime | None = None
    expected_context: Context | None = None
    spans: list[EvidenceSpanLabel] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_label(self) -> "InputAnnotation":
        if self.label_status == "labeled" and self.final_label is None:
            raise ValueError("Labeled input requires final_label")
        if self.label_status == "unknown" and self.final_label is not None:
            raise ValueError("Unknown input must have null final_label")
        if self.label_status == "unknown" and not self.adjudication_reason:
            raise ValueError("Unknown input requires a reason")
        if self.reflection_form == "none" and any(
            label is not None
            for label in (
                self.annotator_a_label,
                self.annotator_b_label,
                self.final_label,
            )
        ):
            raise ValueError("Non-reflected input cannot have a model-call label")
        span_keys = [(span.offset, span.length) for span in self.spans]
        if len(span_keys) != len(set(span_keys)):
            raise ValueError("Evidence spans must have unique offsets and lengths")
        if self.label_locked_at is not None:
            if self.label_status is None:
                raise ValueError("Locked input requires label_status")
            if self.label_locked_at.utcoffset() is None:
                raise ValueError("Annotation lock time must include timezone")
            if (
                self.reflection_form != "none"
                and self.final_label is None
                and not self.adjudication_reason
            ):
                raise ValueError("Unknown locked labels require a reason")
            if self.annotator_a_label != self.annotator_b_label and not (
                self.adjudicator and self.adjudication_reason
            ):
                raise ValueError("Disagreement requires blind adjudication metadata")
            if (
                self.annotator_a_label == self.annotator_b_label
                and self.annotator_a_label is not None
                and self.final_label != self.annotator_a_label
                and not (self.adjudicator and self.adjudication_reason)
            ):
                raise ValueError("Changing an agreed label requires adjudication")
        return self


class EvaluationCase(StrictModel):
    case_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    source_type: Literal["local", "academy"]
    stage: Literal["pilot", "main"]
    transaction: HttpTransaction
    annotations: list[InputAnnotation]
    rubric_version: str = Field(min_length=1)
    sanitized_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def unique_indices(self) -> "EvaluationCase":
        indices = [annotation.input_index for annotation in self.annotations]
        if len(indices) != len(set(indices)):
            raise ValueError("Input annotations must have unique indices")
        if self.source_type == "academy" and self.sanitized_sha256 is None:
            raise ValueError("Academy fixtures require a sanitized SHA-256")
        return self


class CaseFixture(StrictModel):
    case_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    source_type: Literal["local", "academy"]
    stage: Literal["pilot", "main"]
    transaction: HttpTransaction
    sanitized_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def academy_digest_required(self) -> "CaseFixture":
        if self.source_type == "academy" and self.sanitized_sha256 is None:
            raise ValueError("Academy fixtures require a sanitized SHA-256")
        return self


class CaseAnnotations(StrictModel):
    case_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    rubric_version: str = Field(min_length=1)
    fixture_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    annotations: list[InputAnnotation]


def assemble_case(fixture: CaseFixture, labels: CaseAnnotations) -> EvaluationCase:
    if fixture.case_id != labels.case_id:
        raise ValueError("Fixture and annotation case IDs do not match")
    return EvaluationCase(
        case_id=fixture.case_id,
        source_type=fixture.source_type,
        stage=fixture.stage,
        transaction=fixture.transaction,
        annotations=labels.annotations,
        rubric_version=labels.rubric_version,
        sanitized_sha256=fixture.sanitized_sha256,
    )


class BaselineManifest(StrictModel):
    ui_exit_gate_passed: bool
    rubric_frozen: bool
    checkpoint_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    rubric_version: str = Field(min_length=1)
    git_branch: str = Field(min_length=1)
    analyzer_mode: Literal["llm"] = "llm"
    model: str = Field(min_length=1)
    llm_base_url: str = Field(min_length=1)
    llm_timeout_seconds: float = Field(gt=0)
    ai_request_timeout_seconds: float | None = Field(default=None, gt=0)
    ollama_version: str = Field(min_length=1)
    machine_summary: str = Field(min_length=1)
    recorded_at: datetime


class SpanObservation(StrictModel):
    offset: int = Field(ge=0)
    length: int = Field(gt=0)
    actual_context: Context
    expected_context: Context | None = None
    provenance: Provenance = "UNKNOWN"


class InputObservation(StrictModel):
    input_index: int = Field(ge=0)
    reflected_ground_truth: bool
    selected: bool
    expected_classification: Classification | None = None
    actual_classification: Classification | None = None
    expected_context: Context | None = None
    actual_context: Context | None = None
    model_called: bool = False
    valid_output: bool = False
    model_latency_ms: int | None = Field(default=None, ge=0)
    error_code: str | None = None
    observed_spans: list[SpanObservation] = Field(default_factory=list)
    selected_spans: list[SpanObservation] = Field(default_factory=list)


class BenchmarkAttempt(StrictModel):
    attempt: int = Field(ge=1)
    started_at: datetime
    http_status: int = Field(ge=100, le=599)
    error_code: str | None = None
    analysis_latency_ms: int = Field(ge=0)
    inputs: list[InputObservation]
    environment_failure: bool = False
    rerun_reason: str | None = None


class CaseResult(StrictModel):
    case_id: str
    source_type: Literal["local", "academy"]
    stage: Literal["pilot", "main"]
    rubric_version: str
    baseline_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    baseline_manifest_sha256: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$"
    )
    evaluation_code_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    annotation_method: Literal["independent_ab", "ai_assisted_human_review"] | None = (
        None
    )
    ground_truth_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    attempts: list[BenchmarkAttempt] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_attempts(self) -> "CaseResult":
        numbers = [attempt.attempt for attempt in self.attempts]
        if numbers != list(range(1, len(numbers) + 1)):
            raise ValueError("Attempts must be consecutive, starting with 1")
        for previous, attempt in zip(self.attempts, self.attempts[1:]):
            if not previous.environment_failure:
                raise ValueError("Only an external environment failure may be rerun")
            if not attempt.rerun_reason:
                raise ValueError("A rerun requires a reason")
        return self


class AggregateMetrics(StrictModel):
    baseline_commit: str | None
    baseline_manifest_sha256: str | None
    rubric_version: str | None
    evaluation_code_sha256: str | None
    case_count: int = Field(ge=0)
    input_count: int = Field(ge=0)
    candidate_coverage: float | None
    valid_output_rate: float | None
    classification_accuracy: float | None
    macro_f1: float | None
    three_class_headline_eligible: bool
    per_class: dict[str, dict[str, float | int | None]]
    selected_input_correct_rate: float | None
    whole_pipeline_correct_rate: float | None
    evidence_precision: float | None
    unknown_span_count: int = Field(ge=0)
    unknown_span_rate: float | None
    extractor_context_accuracy: float | None
    model_context_accuracy: float | None
    model_context_coverage: float | None
    model_context_null_rate: float | None
    abstention_rate: float | None
    abstention_counts: dict[str, int]
    confusion: dict[str, dict[str, int]]
    class_support: dict[str, int]
    zero_candidate_transactions: int = Field(ge=0)
    denominators: dict[str, int]
    model_latency_ms: dict[str, float | None]
    analysis_latency_ms: dict[str, float | None]

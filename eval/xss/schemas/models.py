"""XSS annotations and observations extend the common evaluation contract."""

from datetime import datetime
from typing import Literal

from pydantic import Field, field_validator, model_validator

from app.parsers.grounding_reason import GroundingReason

from eval.common.schemas.models import (
    CaseMetadata,
    HttpTransaction,
    ResultEnvelope,
    StrictModel,
    timezone_aware,
)

Classification = Literal[
    "reflected_xss_candidate", "harmless_reflection", "insufficient_evidence"
]
Context = Literal["HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT", "URL", "UNKNOWN"]
Provenance = Literal["TRUE_REFLECTION", "ACCIDENTAL_MATCH", "UNKNOWN"]
ReflectionForm = Literal["none", "literal", "encoded", "transformed"]


class XssCase(CaseMetadata):
    domain: Literal["injection"]
    task: Literal["reflected_xss"]
    transaction: HttpTransaction


class LegacyPilotFamily(StrictModel):
    case_id: str
    scenario_family_id: str = Field(min_length=1)
    rationale: str = Field(min_length=1)
    notable_mechanisms: list[str] = Field(default_factory=list)
    input_notes: list["LegacyPilotInputNote"] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_input_notes(self) -> "LegacyPilotFamily":
        indices = [note.input_index for note in self.input_notes]
        if len(indices) != len(set(indices)):
            raise ValueError("Duplicate pilot family input note")
        return self


class LegacyPilotInputNote(StrictModel):
    input_index: int = Field(ge=0)
    contexts: list[Context] = Field(default_factory=list)
    role: str = Field(min_length=1)


class LegacyPilotFamilyReview(StrictModel):
    status: Literal["approved"]
    reviewer_id: str = Field(min_length=1)
    reviewer_type: Literal["human"]
    reviewed_at: datetime

    @model_validator(mode="after")
    def aware_time(self) -> "LegacyPilotFamilyReview":
        timezone_aware(self.reviewed_at)
        return self


class LegacyPilotFamilyIndex(StrictModel):
    """Separate family audit for the historical pilot without editing its bytes."""

    schema_version: Literal["SEC-EVAL-FAMILY-1.0"]
    source_dataset: Literal["pilot"]
    pilot_lock_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    review: LegacyPilotFamilyReview
    cases: list[LegacyPilotFamily]

    @model_validator(mode="after")
    def unique_cases(self) -> "LegacyPilotFamilyIndex":
        ids = [item.case_id for item in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate legacy pilot case ID")
        return self


class EvidenceSpan(StrictModel):
    offset: int = Field(ge=0)
    length: int = Field(gt=0)
    expected_context: Context | None = None
    provenance: Provenance


class InputReview(StrictModel):
    status: Literal["pending", "reviewed"]
    decision: Literal["accepted", "edited"] | None = None
    reviewer_id: str | None = None
    reviewer_type: Literal["human"] | None = None
    reviewed_at: datetime | None = None

    @model_validator(mode="after")
    def review_rules(self) -> "InputReview":
        if self.status == "reviewed":
            if not (
                self.decision
                and self.reviewer_id
                and self.reviewer_type
                and self.reviewed_at
            ):
                raise ValueError("Reviewed input needs decision, reviewer and time")
            timezone_aware(self.reviewed_at)
        elif any(
            (self.decision, self.reviewer_id, self.reviewer_type, self.reviewed_at)
        ):
            raise ValueError("Pending review cannot claim a reviewer decision")
        return self


class XssAnnotation(StrictModel):
    input_index: int = Field(ge=0)
    reflection_form: ReflectionForm
    label_status: Literal["labeled", "unknown"]
    final_label: Classification | None = None
    reason: str = Field(min_length=1)
    expected_context: Context | None = None
    spans: list[EvidenceSpan] = Field(default_factory=list)
    review: InputReview
    annotator_a_label: Classification | None = None
    annotator_b_label: Classification | None = None
    adjudication_reason: str | None = None
    adjudicator: str | None = None

    @model_validator(mode="after")
    def annotation_rules(self) -> "XssAnnotation":
        if self.label_status == "labeled" and self.final_label is None:
            raise ValueError("Labeled input requires final_label")
        if self.label_status == "unknown" and self.final_label is not None:
            raise ValueError("Unknown input must have null final_label")
        if self.reflection_form == "none" and self.final_label is not None:
            raise ValueError("Non-reflected input cannot have model-call label")
        positions = [(span.offset, span.length) for span in self.spans]
        if len(positions) != len(set(positions)):
            raise ValueError("Duplicate evidence span")
        return self


class XssGroundTruth(StrictModel):
    schema_version: Literal["SEC-EVAL-1.0"]
    case_id: str
    dataset_split: Literal["dev", "pilot", "main", "prompt_example"]
    fixture_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rubric_version: str = Field(min_length=1)
    annotation_protocol: Literal[
        "ai_assisted_human_review", "independent_ab", "human_single"
    ]
    review_status: Literal["pending", "partially_reviewed", "fully_reviewed", "locked"]
    prepared_by: str = Field(min_length=1)
    ai_assistance: bool
    annotations: list[XssAnnotation]

    @model_validator(mode="after")
    def gt_rules(self) -> "XssGroundTruth":
        indices = [a.input_index for a in self.annotations]
        if len(indices) != len(set(indices)):
            raise ValueError("Duplicate normalized input index")
        reviewed = sum(a.review.status == "reviewed" for a in self.annotations)
        expected = (
            "fully_reviewed"
            if not self.annotations
            else "pending"
            if reviewed == 0
            else "fully_reviewed"
            if reviewed == len(self.annotations)
            else "partially_reviewed"
        )
        if self.review_status not in {expected, "locked"}:
            raise ValueError("Case review summary disagrees with input reviews")
        if self.review_status == "locked" and reviewed != len(self.annotations):
            raise ValueError("Locked GT requires every input reviewed")
        if self.annotation_protocol == "ai_assisted_human_review":
            if not self.ai_assistance:
                raise ValueError("Assisted protocol must disclose AI assistance")
            if any(
                a.annotator_a_label is not None or a.annotator_b_label is not None
                for a in self.annotations
            ):
                raise ValueError("Assisted review cannot invent independent A/B labels")
        if self.annotation_protocol == "human_single" and self.ai_assistance:
            raise ValueError("Human single protocol cannot claim AI assistance")
        if self.annotation_protocol == "human_single" and any(
            a.annotator_a_label is not None or a.annotator_b_label is not None
            for a in self.annotations
        ):
            raise ValueError("Human single review cannot invent A/B labels")
        if self.annotation_protocol == "independent_ab":
            for annotation in self.annotations:
                if annotation.final_label is not None and (
                    annotation.annotator_a_label is None
                    or annotation.annotator_b_label is None
                ):
                    raise ValueError("Labeled A/B input needs both independent labels")
                if (
                    annotation.review.status == "reviewed"
                    and (annotation.annotator_a_label != annotation.annotator_b_label)
                    and not (annotation.adjudicator and annotation.adjudication_reason)
                ):
                    raise ValueError("A/B disagreement needs adjudication")
                if (
                    annotation.annotator_a_label == annotation.annotator_b_label
                    and annotation.annotator_a_label is not None
                    and annotation.final_label != annotation.annotator_a_label
                    and not (annotation.adjudicator and annotation.adjudication_reason)
                ):
                    raise ValueError("Changing agreed A/B label needs adjudication")
        return self


class ObservedSpan(StrictModel):
    offset: int = Field(ge=0)
    length: int = Field(gt=0)
    actual_context: Context


class XssInputResult(StrictModel):
    input_index: int = Field(ge=0)
    selection_rank: int | None = Field(default=None, ge=1)
    candidate_selected: bool
    candidate_score: float | None = None
    model_called: bool
    execution_status: Literal[
        "not_selected", "selected_not_called", "completed", "failed"
    ]
    valid_output: bool
    actual_classification: Classification | Literal["no_xss"] | None = None
    actual_context: Context | None = None
    error_code: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{1,63}$")
    grounding_reason_code: GroundingReason | None = None
    model_latency_ms: int | None = Field(default=None, ge=0)
    observed_spans: list[ObservedSpan] = Field(default_factory=list)
    selected_spans: list[ObservedSpan] = Field(default_factory=list)
    extractor_truncated: bool
    evidence_sampled: bool

    @field_validator("grounding_reason_code", mode="before")
    @classmethod
    def reason_from_public_code(cls, value):
        if value is None or isinstance(value, GroundingReason):
            return value
        return GroundingReason(value)

    @model_validator(mode="after")
    def observation_rules(self) -> "XssInputResult":
        if self.candidate_selected != (self.selection_rank is not None):
            raise ValueError("Selection rank must exist exactly for selected input")
        if self.valid_output and not (self.model_called and self.candidate_selected):
            raise ValueError("Valid output requires selected model call")
        if self.execution_status == "not_selected" and (
            self.candidate_selected or self.model_called
        ):
            raise ValueError("Not-selected input cannot call model")
        if self.execution_status == "selected_not_called" and (
            not self.candidate_selected or self.model_called
        ):
            raise ValueError("Selected-not-called input cannot call model")
        if self.execution_status in {"completed", "failed"} and not self.model_called:
            raise ValueError("Completed/failed input requires model call")
        if self.valid_output != (self.execution_status == "completed"):
            raise ValueError("Completed means schema and grounding valid")
        if not self.model_called and self.model_latency_ms is not None:
            raise ValueError("Uncalled model cannot have latency")
        if self.actual_classification is not None and not self.valid_output:
            raise ValueError("Invalid output cannot have actual classification")
        if self.actual_context is not None and not self.valid_output:
            raise ValueError("Invalid output cannot have actual context")
        if self.valid_output and self.actual_classification is None:
            raise ValueError("Valid output requires actual classification")
        if self.execution_status == "failed" and not self.error_code:
            raise ValueError("Failed input requires error code")
        if self.execution_status != "failed" and self.error_code:
            raise ValueError("Only failed input may carry per-input error code")
        if self.grounding_reason_code and self.error_code != "OUTPUT_GROUNDING_FAILED":
            raise ValueError("Grounding reason requires grounding failure")
        if self.grounding_reason_code and self.execution_status != "failed":
            raise ValueError("Grounding reason requires failed input")
        return self


class XssCaseResult(ResultEnvelope):
    inputs: list[XssInputResult]

    @model_validator(mode="after")
    def result_inputs(self) -> "XssCaseResult":
        indices = [item.input_index for item in self.inputs]
        if len(indices) != len(set(indices)):
            raise ValueError("Duplicate input result index")
        ranks = [item.selection_rank for item in self.inputs if item.selection_rank]
        if len(ranks) != len(set(ranks)):
            raise ValueError("Duplicate selection rank")
        if self.status == "completed" and any(
            item.execution_status == "failed" for item in self.inputs
        ):
            raise ValueError("Case with failed input cannot be completed")
        return self

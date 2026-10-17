"""Internal Qwen assessment for one reflected-XSS candidate."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Limitation = Literal[
    "PARTIAL_BODY_SCAN",
    "CORRELATION_SAMPLED",
    "LLM_EVIDENCE_SAMPLED",
    "AMBIGUOUS_SHARED_VALUE",
    "UNKNOWN_ONLY_CONTEXT",
    "INCOMPLETE_INPUT_COVERAGE",
    "TARGET_VALUE_TRUNCATED",
]


class XssContextAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    assessment: Literal[
        "reflected_xss_candidate", "harmless_reflection", "insufficient_evidence"
    ]
    evidence_ids: list[str] = Field(max_length=8)
    # Diagnostic/eval prose only. Never render these fields in a public Finding
    # or pass them as authoritative input to a later analysis stage.
    reasoning_summary: str = Field(min_length=1, max_length=800)
    next_test_hypothesis: str = Field(min_length=1, max_length=800)
    limitations: list[Limitation] = Field(max_length=7)

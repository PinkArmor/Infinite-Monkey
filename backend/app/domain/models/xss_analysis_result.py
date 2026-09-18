from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field


class XssAnalysisResult(BaseModel):
    """Internal model-output shape, not a grounded result or public Finding.

    Nullable fields are still required. Source-evidence validation belongs to AI-05.
    """

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    classification: Literal[
        "reflected_xss_candidate",
        "harmless_reflection",
        "insufficient_evidence",
        "no_xss",
    ]
    xss_type: Literal["reflected"] | None
    parameter: str | None
    context: (
        Literal["HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT", "URL", "UNKNOWN"] | None
    )
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[Annotated[str, Field(min_length=1)]]
    explanation: str = Field(min_length=1)
    recommendation: str = Field(min_length=1)

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.domain.models.normalized_http_transaction import InputLocation


class _InputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class XssParameter(_InputModel):
    name: str
    value: str
    location: InputLocation
    occurrence: int = Field(ge=1)
    path: str | None = None


class XssReflectionLocation(_InputModel):
    context: Literal["HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT", "URL", "UNKNOWN"]
    offset: int = Field(ge=0)
    length: int = Field(gt=0)
    excerpt: str


class XssReflection(_InputModel):
    found: bool
    locations: list[XssReflectionLocation]
    truncated: bool
    observed_count: int | None = Field(default=None, ge=0)
    evidence_sampled: bool = False

    @model_validator(mode="after")
    def validate_found(self) -> "XssReflection":
        if self.found != bool(self.locations):
            raise ValueError("found must agree with reflection locations")
        if self.evidence_sampled and self.observed_count is None:
            raise ValueError("sampled evidence requires observed_count")
        if self.observed_count is not None:
            if self.observed_count < len(self.locations):
                raise ValueError("observed_count must include selected locations")
            if self.evidence_sampled != (len(self.locations) < self.observed_count):
                raise ValueError("evidence_sampled must agree with occurrence counts")
        return self


class XssResponseMetadata(_InputModel):
    status: int = Field(ge=100, le=599)
    content_type: str


class XssAnalysisInput(_InputModel):
    """Internal evidence for one explicitly selected input; not an XSS verdict."""

    method: str = Field(min_length=1)
    path: str
    parameter: XssParameter
    reflection: XssReflection
    response: XssResponseMetadata
    warnings: list[str]

"""Bounded, candidate-scoped evidence sent to the context XSS analyzer."""

from dataclasses import dataclass

from app.classification.models import InputReference
from app.domain.models.technology_hint import TechnologyHint


@dataclass(frozen=True)
class XssContextOccurrence:
    id: str
    response_offset_start: int
    response_offset_end: int
    match_type: str
    significance: str
    context: str
    subcontext: str | None
    excerpt: str


@dataclass(frozen=True)
class OccurrenceSampling:
    observed_in_scanned_regions: int
    retained_by_correlator: int
    emitted_to_llm: int
    correlation_sampled: bool
    llm_sampled: bool
    strategy: str = "context_diversity_then_offset"


@dataclass(frozen=True)
class XssLlmAnalysisInput:
    input: InputReference
    method: str
    path: str
    request_content_type: str
    response_content_type: str
    response_nosniff: bool
    target_value: str
    semantic_tags: tuple[str, ...]
    candidate_priority: str
    candidate_reasons: tuple[str, ...]
    candidate_signals: tuple[str, ...]
    correlation_resolution: str
    body_scan_status: str
    input_coverage: str
    occurrences: tuple[XssContextOccurrence, ...]
    sampling: OccurrenceSampling
    limitations: tuple[str, ...]
    technologies: tuple[TechnologyHint, ...] = ()

    @property
    def encoded_only(self) -> bool:
        return bool(self.occurrences) and all(
            item.match_type != "EXACT" for item in self.occurrences
        )

    @property
    def weak_only(self) -> bool:
        return bool(self.occurrences) and all(
            item.significance == "WEAK" for item in self.occurrences
        )

    @property
    def forced_insufficient(self) -> bool:
        return (
            self.encoded_only
            or self.weak_only
            or self.correlation_resolution == "AMBIGUOUS_SHARED_VALUE"
            or all(item.context == "UNKNOWN" for item in self.occurrences)
        )

    @property
    def harmless_eligible(self) -> bool:
        if self.forced_insufficient or self.body_scan_status != "COMPLETE":
            return False
        if self.sampling.correlation_sampled or self.sampling.llm_sampled:
            return False
        contexts = {item.context for item in self.occurrences}
        if contexts == {"JSON_STRING"}:
            return self.response_content_type == "application/json" or (
                self.response_content_type.endswith("+json")
            )
        return (
            contexts == {"PLAIN_TEXT"}
            and self.response_content_type == "text/plain"
            and self.response_nosniff
        )

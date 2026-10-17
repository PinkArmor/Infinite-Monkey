from dataclasses import dataclass

from app.classification.models import InputReference


@dataclass(frozen=True)
class ReflectionOccurrence:
    response_offset_start: int
    response_offset_end: int
    match_type: str
    significance: str
    context: str
    subcontext: str | None
    excerpt: str
    segment_index: int


@dataclass(frozen=True)
class InputResponseCorrelation:
    input: InputReference
    reflection_status: str
    resolution: str
    ambiguity_group: str | None
    occurrences: tuple[ReflectionOccurrence, ...]
    observed_in_scanned_regions: int = 0
    truncated: bool = False
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class InputResponseCorrelationResult:
    correlations: tuple[InputResponseCorrelation, ...]
    warnings: tuple[str, ...] = ()

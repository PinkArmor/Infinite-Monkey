"""Deterministic eligibility decisions for reflected LLM inputs."""

from dataclasses import dataclass

from app.domain.models.normalized_http_transaction import InputLocation
from app.features.injection_feature_extractor import InjectionFeatures, InputFeature
from app.features.reflection_context_classifier import ReflectionContext

_PRIMARY_LOCATIONS = frozenset(
    {InputLocation.QUERY, InputLocation.FORM, InputLocation.JSON, InputLocation.PATH}
)
_CONTEXT_SCORES = {
    ReflectionContext.HTML_ATTRIBUTE: 4,
    ReflectionContext.JAVASCRIPT: 4,
    ReflectionContext.URL: 3,
    ReflectionContext.HTML_TEXT: 2,
    ReflectionContext.UNKNOWN: 0,
}


def _observed_spread_ratio(feature: InputFeature, body_length: int) -> float | None:
    if body_length <= 0:
        return None
    offsets = []
    for match in feature.reflection_locations:
        if (
            match.offset < 0
            or match.length < 1
            or match.offset + match.length > body_length
        ):
            return None
        offsets.append(match.offset)
    if not offsets:
        return None
    return (max(offsets) - min(offsets)) / body_length


def _repeated_route_word(feature: InputFeature) -> bool:
    """A short path word repeated through the template is not an XSS input."""
    if feature.input.location != InputLocation.PATH:
        return False
    return len(feature.input.value) < 12 and len(feature.reflection_locations) >= 3


def _short_numeric_id(feature: InputFeature) -> bool:
    """A one or two digit id matches incidental numbers, not an XSS sink."""
    if feature.input.location not in {InputLocation.QUERY, InputLocation.PATH}:
        return False
    value = feature.input.value
    return value.isdigit() and len(value) <= 2


def _path_navigation_only(feature: InputFeature) -> bool:
    """A route repeated only in links/navigation is not XSS evidence."""
    if feature.input.location != InputLocation.PATH:
        return False
    contexts = {match.context for match in feature.reflection_locations}
    return ReflectionContext.URL in contexts and contexts <= {
        ReflectionContext.URL,
        ReflectionContext.JAVASCRIPT,
    }


@dataclass(frozen=True)
class CandidateScore:
    location_score: int
    context_score: int
    information_score: int
    concentration_score: int
    noise_penalty: int

    @property
    def total(self) -> int:
        return (
            self.location_score
            + self.context_score
            + self.information_score
            + self.concentration_score
            + self.noise_penalty
        )


@dataclass(frozen=True)
class CandidateDecision:
    input_index: int
    score: CandidateScore
    kept: bool


@dataclass(frozen=True)
class CandidateSelection:
    decisions: tuple[CandidateDecision, ...]
    kept: tuple[CandidateDecision, ...]

    @property
    def candidate_total(self) -> int:
        return len(self.decisions)

    @property
    def candidate_kept(self) -> int:
        return len(self.kept)

    @property
    def candidate_skipped(self) -> int:
        return self.candidate_total - self.candidate_kept


class CandidateSelector:
    def __init__(self, primary_threshold: int = 3, secondary_threshold: int = 7):
        for name, value in (
            ("primary_threshold", primary_threshold),
            ("secondary_threshold", secondary_threshold),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
            if value < 0:
                raise ValueError(f"{name} must be nonnegative")
        self.primary_threshold = primary_threshold
        self.secondary_threshold = secondary_threshold

    def select(self, features: InjectionFeatures) -> CandidateSelection:
        decisions: list[CandidateDecision] = []
        kept: list[CandidateDecision] = []
        for index, feature in enumerate(features.inputs):
            if not feature.reflected:
                continue
            if _path_navigation_only(feature):
                continue
            if _repeated_route_word(feature) or _short_numeric_id(feature):
                continue
            primary = feature.input.location in _PRIMARY_LOCATIONS
            value_length = len(feature.input.value)
            observed_spread_ratio = _observed_spread_ratio(
                feature, features.response.body_length
            )
            observed_count = len(feature.reflection_locations)
            concentration_score = 0
            if not feature.truncated and observed_spread_ratio is not None:
                if observed_count == 1:
                    concentration_score = 2
                elif observed_count in (2, 3) and observed_spread_ratio <= 0.05:
                    concentration_score = 1
            score = CandidateScore(
                location_score=5 if primary else 1,
                context_score=max(
                    _CONTEXT_SCORES.get(match.context, 0)
                    for match in feature.reflection_locations
                ),
                information_score=(
                    2 if value_length >= 8 else 1 if value_length >= 3 else -1
                ),
                concentration_score=concentration_score,
                noise_penalty=(
                    -3
                    if observed_count >= 4
                    and observed_spread_ratio is not None
                    and observed_spread_ratio >= 0.50
                    else 0
                ),
            )
            decision = CandidateDecision(
                input_index=index,
                score=score,
                kept=score.total
                >= (self.primary_threshold if primary else self.secondary_threshold),
            )
            decisions.append(decision)
            if decision.kept:
                kept.append(decision)
        kept.sort(
            key=lambda decision: (
                -decision.score.total,
                0
                if features.inputs[decision.input_index].input.location
                in _PRIMARY_LOCATIONS
                else 1,
                decision.input_index,
            )
        )
        return CandidateSelection(tuple(decisions), tuple(kept))

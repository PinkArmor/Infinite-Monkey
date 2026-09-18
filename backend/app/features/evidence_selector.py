"""Choose a bounded, context-diverse sample of observed literal matches."""

import re
from dataclasses import dataclass

from app.features.injection_feature_extractor import InputFeature, Reflection
from app.features.reflection_context_classifier import ReflectionContext

MAX_EVIDENCE_PER_CANDIDATE = 5
_CONTEXT_PRIORITY = {
    ReflectionContext.HTML_ATTRIBUTE: 4,
    ReflectionContext.JAVASCRIPT: 4,
    ReflectionContext.URL: 3,
    ReflectionContext.HTML_TEXT: 2,
    ReflectionContext.UNKNOWN: 0,
}
_ASCII_WORD = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)


@dataclass(frozen=True)
class EvidenceSelection:
    observed_count: int
    selected: tuple[Reflection, ...]
    contexts_observed: tuple[ReflectionContext, ...]
    contexts_selected: tuple[ReflectionContext, ...]

    @property
    def selected_count(self) -> int:
        return len(self.selected)

    @property
    def evidence_sampled(self) -> bool:
        return self.selected_count < self.observed_count


@dataclass(frozen=True)
class _Ranked:
    reflection: Reflection
    original_index: int
    standalone_score: int
    parameter_name_score: int

    @property
    def local_score(self) -> int:
        return self.standalone_score + self.parameter_name_score

    @property
    def total_score(self) -> int:
        return self.local_score + _CONTEXT_PRIORITY.get(self.reflection.context, 0)


def _standalone(body: str, offset: int, length: int) -> bool:
    before = offset == 0 or body[offset - 1] not in _ASCII_WORD
    after_offset = offset + length
    after = after_offset == len(body) or body[after_offset] not in _ASCII_WORD
    return before and after


def _has_parameter_name_hint(
    name_pattern: re.Pattern[str] | None, reflection: Reflection, body: str
) -> bool:
    if name_pattern is None:
        return False
    window_start = max(0, reflection.offset - 40)
    excerpt = reflection.excerpt
    if body[window_start : window_start + len(excerpt)] != excerpt:
        raise ValueError("Reflection excerpt does not match response body")
    value_start = reflection.offset
    value_end = reflection.offset + reflection.length
    for name_match in name_pattern.finditer(excerpt):
        name_start = window_start + name_match.start()
        name_end = window_start + name_match.end()
        bounded_before = name_start == 0 or body[name_start - 1] not in _ASCII_WORD
        bounded_after = name_end == len(body) or body[name_end] not in _ASCII_WORD
        if (
            bounded_before
            and bounded_after
            and (name_end <= value_start or name_start >= value_end)
        ):
            return True
    return False


class EvidenceSelector:
    """Rank exact extracted occurrences; never infer reflection provenance."""

    def select(self, feature: InputFeature, response_body: str) -> EvidenceSelection:
        if not isinstance(feature, InputFeature) or not isinstance(response_body, str):
            raise TypeError(
                "EvidenceSelector requires an InputFeature and response body"
            )
        name = feature.input.name
        name_pattern = None
        if len(name) >= 4:
            name_pattern = re.compile(re.escape(name), re.IGNORECASE)

        unique: list[tuple[int, Reflection]] = []
        seen: set[tuple[int, int, ReflectionContext, str]] = set()
        for original_index, reflection in enumerate(feature.reflection_locations):
            key = (
                reflection.offset,
                reflection.length,
                reflection.context,
                reflection.excerpt,
            )
            if key in seen:
                continue
            seen.add(key)
            if (
                reflection.offset < 0
                or reflection.length < 1
                or reflection.length != len(feature.input.value)
                or reflection.offset + reflection.length > len(response_body)
                or response_body[
                    reflection.offset : reflection.offset + reflection.length
                ]
                != feature.input.value
            ):
                raise ValueError("Reflection does not match response body")
            expected_excerpt = response_body[
                max(0, reflection.offset - 40) : reflection.offset
                + min(reflection.length, 120)
                + 40
            ]
            if reflection.excerpt != expected_excerpt:
                raise ValueError("Reflection excerpt does not match response offset")
            unique.append((original_index, reflection))

        ranked = [
            _Ranked(
                reflection=reflection,
                original_index=original_index,
                standalone_score=(
                    2
                    if _standalone(response_body, reflection.offset, reflection.length)
                    else 0
                ),
                parameter_name_score=(
                    2
                    if _has_parameter_name_hint(name_pattern, reflection, response_body)
                    else 0
                ),
            )
            for original_index, reflection in unique
        ]
        groups: dict[ReflectionContext, list[_Ranked]] = {}
        for item in ranked:
            groups.setdefault(item.reflection.context, []).append(item)
        if len(groups) > MAX_EVIDENCE_PER_CANDIDATE:
            raise ValueError("Observed contexts exceed the evidence cap")

        selected: list[_Ranked] = []
        for group in groups.values():
            selected.append(
                min(
                    group,
                    key=lambda item: (
                        -item.local_score,
                        item.reflection.offset,
                        item.original_index,
                    ),
                )
            )
        selected_indexes = {item.original_index for item in selected}
        remaining = [
            item for item in ranked if item.original_index not in selected_indexes
        ]
        remaining.sort(
            key=lambda item: (
                -item.total_score,
                item.reflection.offset,
                item.original_index,
            )
        )
        selected.extend(remaining[: MAX_EVIDENCE_PER_CANDIDATE - len(selected)])
        selected.sort(
            key=lambda item: (
                -item.total_score,
                item.reflection.offset,
                item.original_index,
            )
        )
        selected_reflections = tuple(item.reflection for item in selected)
        return EvidenceSelection(
            observed_count=len(unique),
            selected=selected_reflections,
            contexts_observed=tuple(groups),
            contexts_selected=tuple(
                dict.fromkeys(item.context for item in selected_reflections)
            ),
        )

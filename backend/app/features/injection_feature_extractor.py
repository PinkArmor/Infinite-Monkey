from dataclasses import dataclass

from app.domain.models.normalized_http_transaction import (
    NormalizedHttpTransaction,
    NormalizedInput,
)
from app.features.reflection_context_classifier import (
    ReflectionContext,
    ReflectionContextClassifier,
)

REFLECTION_LIMIT_WARNING = (
    "Reflection limit reached for some inputs; matches incomplete."
)


@dataclass(frozen=True)
class Reflection:
    offset: int
    length: int
    context: ReflectionContext
    excerpt: str


@dataclass(frozen=True)
class InputFeature:
    input: NormalizedInput
    reflection_locations: list[Reflection]
    truncated: bool = False

    @property
    def reflected(self) -> bool:
        return bool(self.reflection_locations)


@dataclass(frozen=True)
class ResponseMetadata:
    content_type: str
    status_code: int
    body_length: int


@dataclass(frozen=True)
class InjectionFeatures:
    inputs: list[InputFeature]
    response: ResponseMetadata
    warnings: list[str]


class InjectionFeatureExtractor:
    def __init__(
        self, max_reflections_per_input: int = 20, max_body_chars: int = 1_000_000
    ):
        if max_reflections_per_input < 1 or max_body_chars < 1:
            raise ValueError("Feature limits must be positive")
        self.max_reflections = max_reflections_per_input
        self.max_body_chars = max_body_chars

    def extract(self, transaction: NormalizedHttpTransaction) -> InjectionFeatures:
        original = transaction.response_body
        warnings = list(transaction.warnings)
        # Do not parse a truncated HTML document and then claim reliable context.
        body = original if len(original) <= self.max_body_chars else ""
        if len(original) > self.max_body_chars:
            warnings.append(
                "Response body limit exceeded; reflection analysis skipped."
            )
        classifier = ReflectionContextClassifier(body, transaction.content_type)
        features = []
        cache: dict[str, tuple[list[Reflection], bool]] = {}
        for parameter in transaction.inputs:
            value = parameter.value
            if value not in cache:
                matches = []
                cursor = 0
                truncated = False
                while value:
                    offset = body.find(value, cursor)
                    if offset < 0:
                        break
                    if len(matches) == self.max_reflections:
                        truncated = True
                        break
                    matches.append(
                        Reflection(
                            offset,
                            len(value),
                            classifier.classify(offset, len(value)),
                            body[
                                max(0, offset - 40) : offset + min(len(value), 120) + 40
                            ],
                        )
                    )
                    cursor = offset + 1  # Include overlapping literal matches.
                if truncated and len(value) <= 2 and value.isalnum():
                    # The earliest one-letter matches in HTML are often markup
                    # noise. Prefer complete visible tokens within a bounded scan,
                    # then fill the remaining slots with the early matches.
                    preferred = []
                    cursor = 0
                    scanned = 0
                    scan_limit = max(4096, self.max_reflections + 1)
                    while (
                        len(preferred) < self.max_reflections and scanned < scan_limit
                    ):
                        offset = body.find(value, cursor)
                        if offset < 0:
                            break
                        scanned += 1
                        cursor = offset + 1
                        before_is_word = offset > 0 and (
                            body[offset - 1].isalnum() or body[offset - 1] == "_"
                        )
                        after = offset + len(value)
                        after_is_word = after < len(body) and (
                            body[after].isalnum() or body[after] == "_"
                        )
                        if before_is_word or after_is_word:
                            continue
                        if (
                            classifier.classify(offset, len(value))
                            != ReflectionContext.HTML_TEXT
                        ):
                            continue
                        preferred.append(
                            Reflection(
                                offset,
                                len(value),
                                ReflectionContext.HTML_TEXT,
                                body[max(0, offset - 40) : offset + len(value) + 40],
                            )
                        )
                    preferred_offsets = {match.offset for match in preferred}
                    matches = (
                        preferred
                        + [
                            match
                            for match in matches
                            if match.offset not in preferred_offsets
                        ][: self.max_reflections - len(preferred)]
                    )
                cache[value] = (matches, truncated)
            matches, truncated = cache[value]
            features.append(InputFeature(parameter, list(matches), truncated))
        if any(feature.truncated for feature in features):
            warnings.append(REFLECTION_LIMIT_WARNING)
        return InjectionFeatures(
            features,
            ResponseMetadata(
                transaction.content_type, transaction.response_status, len(original)
            ),
            warnings,
        )

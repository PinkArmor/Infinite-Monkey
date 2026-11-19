"""Bounded, passive reflection matching against sanitized BodyScan segments."""

import hashlib
import heapq
import html
import json
import re
from collections import Counter
from urllib.parse import quote

from app.classification.models import InputReference
from app.correlation.context_classifier import ResponseContextClassifier
from app.correlation.models import (
    InputResponseCorrelation,
    InputResponseCorrelationResult,
    ReflectionOccurrence,
)
from app.correlation.selection import (
    priority_key,
    select_diverse,
)
from app.observation.models import ObservedInput, TargetObservation

MAX_REFLECTIONS_PER_INPUT = 32
MAX_MATCH_VALUE_CHARS = 2048
MAX_EXCERPT_CHARS = 160
_SCRIPT_BLOCK = re.compile(r"(?is)<script\b[^>]*>.*?</script>")
_COMMON = {"true", "false", "null", "yes", "no", "on", "off", "0", "1"}
_USER_LOCATIONS = {"QUERY", "FORM", "JSON", "PATH"}
_UUID = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def _reference(item: ObservedInput) -> InputReference:
    return InputReference(item.name, item.location, item.occurrence, item.path)


def _significance(value: str) -> str:
    plain = value.strip()
    if (
        len(plain) <= 3
        or plain.lower() in _COMMON
        or plain.isdecimal()
        or len(set(plain.lower())) <= 2
    ):
        return "WEAK"
    if _UUID.fullmatch(plain):
        return "MEANINGFUL"
    return "MEANINGFUL" if len(plain) >= 4 else "WEAK"


def _variants(value: str) -> tuple[tuple[str, str], ...]:
    candidates = (
        ("EXACT", value),
        ("HTML_ENCODED", html.escape(value, quote=True)),
        ("URL_ENCODED", quote(value, safe="")),
        ("JSON_ESCAPED", json.dumps(value, ensure_ascii=True)[1:-1]),
    )
    seen: set[str] = set()
    result = []
    for kind, representation in candidates:
        if representation and representation not in seen:
            result.append((kind, representation))
            seen.add(representation)
    return tuple(result)


def script_block_at(html: str, start: int, end: int, limit: int = 800) -> str | None:
    """Return the script element that contains this response offset."""
    if not html or start < 0 or end < start:
        return None
    for match in _SCRIPT_BLOCK.finditer(html):
        if match.start() <= start and end <= match.end():
            block = match.group(0).strip()
            if len(block) <= limit:
                return block
            pivot = max(0, start - match.start())
            left = max(0, pivot - limit // 2)
            return block[left : left + limit]
    return None


_SINK_NAMES = (
    ("document.write", re.compile(r"document\.write", re.IGNORECASE)),
    ("innerHTML", re.compile(r"\.innerHTML", re.IGNORECASE)),
    ("outerHTML", re.compile(r"\.outerHTML", re.IGNORECASE)),
    ("eval", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("attr", re.compile(r"\.attr\s*\(", re.IGNORECASE)),
)
_FOLLOWING_ELEMENT = re.compile(
    r"(?is)\s*<(section|div|p|a|h1|form|header)\b[^>]*>.*?</\1>"
)


def sink_name(text: str) -> str | None:
    """Name the browser sink in this snippet, when one is visible."""
    for name, pattern in _SINK_NAMES:
        if pattern.search(text or ""):
            return name
    return None


def shown_script(html: str, start: int, end: int) -> str | None:
    """Return the script that holds this offset, plus the next element.

    The short reflection window cuts sinks such as document.write mid-token.
    The displayed evidence keeps the whole script and the markup after it.
    """
    if not html or start < 0 or end < start:
        return None
    for match in _SCRIPT_BLOCK.finditer(html):
        if match.start() <= start and end <= match.end():
            stop = match.end()
            following = _FOLLOWING_ELEMENT.match(html, stop)
            if following is None:
                following = _FOLLOWING_ELEMENT.search(html, stop)
                if following is not None and following.start() - stop > 80:
                    following = None
            if following is not None:
                stop = following.end()
            piece = html[match.start() : stop].strip()
            if len(piece) <= 1800:
                return piece
            return script_block_at(html, start, end, 1200)
    return None


def script_block_for_value(html: str, value: str, limit: int = 800) -> str | None:
    """Return the script element that contains this reflected value."""
    if not html or not value:
        return None
    index = html.find(value)
    while index >= 0:
        block = script_block_at(html, index, index + len(value), limit)
        if block is not None:
            return block
        index = html.find(value, index + len(value))
    return None


def _excerpt(text: str, offset: int, length: int) -> str:
    half = max(0, (MAX_EXCERPT_CHARS - min(length, MAX_EXCERPT_CHARS)) // 2)
    return text[max(0, offset - half) : offset + length + half][:MAX_EXCERPT_CHARS]


class InputResponseCorrelator:
    def __init__(self, max_reflections_per_input: int = MAX_REFLECTIONS_PER_INPUT):
        if max_reflections_per_input < 1:
            raise ValueError("Reflection limit must be positive")
        self.max_reflections_per_input = max_reflections_per_input

    def correlate(
        self, observation: TargetObservation
    ) -> InputResponseCorrelationResult:
        scan = observation.response.body_scan
        inputs = [
            item
            for item in observation.request.inputs
            if item.location in _USER_LOCATIONS
        ]
        eligible = [
            item
            for item in inputs
            if item.value_state == "PRESENT"
            and item.sensitivity == "NORMAL"
            and item.value
            and "*" not in item.value
            and len(item.value) <= MAX_MATCH_VALUE_CHARS
        ]
        counts = Counter(item.value for item in eligible)
        classifiers = tuple(
            ResponseContextClassifier(
                segment.text,
                observation.response.content_type,
                partial_segment=scan.truncated and segment.start > 0,
            )
            for segment in scan.segments
        )
        correlations = []
        for item in inputs:
            reference = _reference(item)
            if item.sensitivity != "NORMAL" or item.value_state != "PRESENT":
                correlations.append(
                    InputResponseCorrelation(
                        reference, "SKIPPED_SENSITIVE", "NOT_APPLICABLE", None, ()
                    )
                )
                continue
            value = item.value or ""
            if not value or "*" in value:
                correlations.append(
                    InputResponseCorrelation(
                        reference, "SKIPPED_EMPTY_OR_MASKED", "NOT_APPLICABLE", None, ()
                    )
                )
                continue
            if len(value) > MAX_MATCH_VALUE_CHARS:
                correlations.append(
                    InputResponseCorrelation(
                        reference,
                        "SKIPPED_OVERSIZED",
                        "NOT_APPLICABLE",
                        None,
                        (),
                        warnings=("input_value_exceeds_reflection_match_limit",),
                    )
                )
                continue
            if scan.status in {"UNAVAILABLE", "UNSUPPORTED_MEDIA_TYPE"}:
                correlations.append(
                    InputResponseCorrelation(
                        reference, "UNAVAILABLE", "NOT_APPLICABLE", None, ()
                    )
                )
                continue
            observed_count = 0
            representatives: dict[
                tuple[str, str | None, str, str], ReflectionOccurrence
            ] = {}
            earliest: list[tuple[int, int, int, ReflectionOccurrence]] = []
            significance = _significance(value)
            for segment_index, segment in enumerate(scan.segments):
                for kind, representation in _variants(value):
                    cursor = 0
                    while True:
                        offset = segment.text.find(representation, cursor)
                        if offset < 0:
                            break
                        context, subcontext = classifiers[segment_index].classify(
                            offset, len(representation)
                        )
                        start = segment.start + offset
                        observed_count += 1
                        key = (context, subcontext, kind, significance)
                        heap_key = (
                            -start,
                            -(start + len(representation)),
                            -observed_count,
                        )
                        keep_earliest = (
                            len(earliest) < self.max_reflections_per_input
                            or heap_key > earliest[0][:3]
                        )
                        if key in representatives and not keep_earliest:
                            cursor = offset + 1
                            continue
                        occurrence = ReflectionOccurrence(
                            response_offset_start=start,
                            response_offset_end=start + len(representation),
                            match_type=kind,
                            significance=significance,
                            context=context,
                            subcontext=subcontext,
                            excerpt=_excerpt(segment.text, offset, len(representation)),
                            segment_index=segment_index,
                        )
                        if key not in representatives:
                            representatives[key] = occurrence
                        if len(earliest) < self.max_reflections_per_input:
                            heapq.heappush(earliest, (*heap_key, occurrence))
                        elif heap_key > earliest[0][:3]:
                            heapq.heapreplace(earliest, (*heap_key, occurrence))
                        cursor = offset + 1
            representative_pool = sorted(representatives.values(), key=priority_key)[
                : self.max_reflections_per_input
            ]
            occurrences = select_diverse(
                tuple(set((*(item[3] for item in earliest), *representative_pool))),
                self.max_reflections_per_input,
            )
            truncated = observed_count > len(occurrences)
            ambiguous = bool(occurrences) and counts[value] > 1
            group = (
                "shared:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
                if ambiguous
                else None
            )
            status = (
                "OBSERVED_REFLECTION"
                if occurrences
                else (
                    "NOT_OBSERVED_IN_SCANNED_REGION"
                    if scan.truncated
                    else "NOT_OBSERVED"
                )
            )
            correlations.append(
                InputResponseCorrelation(
                    input=reference,
                    reflection_status=status,
                    resolution="AMBIGUOUS_SHARED_VALUE" if ambiguous else "UNAMBIGUOUS",
                    ambiguity_group=group,
                    occurrences=occurrences,
                    observed_in_scanned_regions=observed_count,
                    truncated=truncated,
                    warnings=("reflection_limit_reached",) if truncated else (),
                )
            )
        warnings = (
            ("response_body_scan_partial; absence applies only to scanned regions",)
            if scan.truncated
            else ()
        )
        return InputResponseCorrelationResult(tuple(correlations), warnings)

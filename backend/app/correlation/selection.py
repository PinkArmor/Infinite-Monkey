"""Deterministic diversity sampling for bounded reflected evidence."""

from app.correlation.models import ReflectionOccurrence

CONTEXT_ORDER = {
    "JAVASCRIPT": 0,
    "HTML_ATTRIBUTE": 1,
    "HTML_TEXT": 3,
    "JSON_STRING": 4,
    "SCRIPT": 5,
    "PLAIN_TEXT": 6,
    "UNKNOWN": 7,
}
MATCH_ORDER = {"EXACT": 0, "HTML_ENCODED": 1, "URL_ENCODED": 2, "JSON_ESCAPED": 3}


def offset_key(item: ReflectionOccurrence) -> tuple[int, int, str]:
    return item.response_offset_start, item.response_offset_end, item.match_type


def priority_key(item: ReflectionOccurrence) -> tuple[int, int, int, int, str]:
    context = CONTEXT_ORDER.get(item.context, 7)
    if item.context == "HTML_ATTRIBUTE" and item.subcontext == "URL":
        context = 2
    return (
        context,
        MATCH_ORDER.get(item.match_type, 4),
        0 if item.significance == "MEANINGFUL" else 1,
        item.response_offset_start,
        item.match_type,
    )


def diversity_key(item: ReflectionOccurrence) -> tuple[str, str | None, str, str]:
    return item.context, item.subcontext, item.match_type, item.significance


def select_diverse(
    occurrences: tuple[ReflectionOccurrence, ...] | list[ReflectionOccurrence],
    limit: int,
) -> tuple[ReflectionOccurrence, ...]:
    if limit < 1:
        raise ValueError("Evidence limit must be positive")
    representatives: dict[tuple[str, str | None, str, str], ReflectionOccurrence] = {}
    for item in occurrences:
        key = diversity_key(item)
        if key not in representatives or offset_key(item) < offset_key(
            representatives[key]
        ):
            representatives[key] = item
    chosen = sorted(representatives.values(), key=priority_key)[:limit]
    selected = set(chosen)
    for item in sorted(occurrences, key=offset_key):
        if len(chosen) >= limit:
            break
        if item not in selected:
            chosen.append(item)
            selected.add(item)
    return tuple(sorted(chosen, key=offset_key))

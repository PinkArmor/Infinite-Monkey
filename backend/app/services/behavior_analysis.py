"""Behavior Analysis Engine: turns a baseline and the probe responses into observations.

Rules only (docs/workflow-redesign.md, section 7). An observation records what the
application did with one probe; it is never a finding. The composite probe and custom
payloads mix several characters, so they never name a vulnerability family: only the
split groups do, because only then is the cause of the reaction known.
"""

import html
import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from urllib.parse import quote, quote_plus

from app.domain.models.preliminary import BehaviorObservation
from app.infrastructure.analyzers.injection.features import (
    NOSQL_ERROR_PATTERNS,
    SQL_ERROR_PATTERNS,
)
from app.services.input_surface import MutatedRequest, SurfaceInput
from app.services.probe_transport import Observed

SAME_SIMILARITY = 0.98
DIFFERENT_SIMILARITY = 0.90
CONTENT_CHANGE_SIMILARITY = 0.95
MAX_UNITS = 6000
EXCERPT_CHARS = 200
EXPRESSION_RESULT = "1337"  # 191 * 7
TIMING_FACTOR = 5
TIMING_FLOOR_MS = 2000

TEMPLATE_ERROR_PATTERNS: dict[str, re.Pattern[str]] = {
    "Jinja2": re.compile(r"jinja2\.exceptions\.|jinja2\.\w+Error|TemplateSyntaxError"),
    "Twig": re.compile(r"Twig[\\_]Error|Twig\\Error\\|Twig_Error_Syntax"),
    "FreeMarker": re.compile(
        r"freemarker\.(?:core|template)\.|FreeMarker template error", re.IGNORECASE
    ),
    "Velocity": re.compile(r"org\.apache\.velocity\."),
    "Thymeleaf": re.compile(r"org\.thymeleaf\.|TemplateProcessingException"),
    "Spring EL": re.compile(r"Spel(?:Evaluation|Parse)Exception"),
    "Smarty": re.compile(r"Smarty(?:Compiler)?Exception|Smarty error", re.IGNORECASE),
    "Mako": re.compile(r"mako\.exceptions\."),
    "ERB": re.compile(r"\(erb\):\d+"),
    "Pebble": re.compile(r"com\.mitchellbosecke\.pebble|PebbleException"),
    "Handlebars": re.compile(r"Parse error on line \d+:[\s\S]{0,200}Expecting '"),
}

LEXICAL_NOTE = (
    "The reflection context is a lexical guess from the surrounding text, not a parse "
    "of the page."
)


@dataclass
class ProbeRecord:
    """One sent probe with everything needed to analyse its response."""

    number: int
    input: SurfaceInput | None
    profile_id: str
    probe_id: str
    payload: str
    sent_value: str
    token: str
    request: MutatedRequest
    observed: Observed


@dataclass
class AnalysisContext:
    baseline: Observed
    second_baseline: Observed | None
    stable: bool
    records: list[ProbeRecord] = field(default_factory=list)


# --- Comparison -------------------------------------------------------------


def _units(body: str, by_lines: bool) -> list[str]:
    if by_lines:
        units = body.splitlines()
    else:
        units = re.findall(r"<[^<>]*>|[^<>\s]+", body)
    return units[:MAX_UNITS]


class BodyComparator:
    """Similarity to the baseline that ignores what differs between two baselines."""

    def __init__(self, first: str, second: str | None = None):
        self.by_lines = first.count("\n") >= 20
        self.base = _units(first, self.by_lines)
        self.volatile: list[tuple[int, int]] = []
        self.raw_similarity = 1.0
        if second is not None:
            other = _units(second, self.by_lines)
            changed = 0
            for tag, i1, i2, j1, j2 in SequenceMatcher(
                None, self.base, other, autojunk=False
            ).get_opcodes():
                if tag != "equal":
                    self.volatile.append((i1, i2))
                    changed += max(i2 - i1, j2 - j1)
            self.raw_similarity = 1 - changed / max(len(self.base), len(other), 1)

    def _is_volatile(self, i1: int, i2: int) -> bool:
        return any(v1 <= i1 and i2 <= max(v2, v1) for v1, v2 in self.volatile)

    def _changes(
        self, other: list[str]
    ) -> tuple[tuple[int, int, tuple[str, ...]], ...]:
        if self.base == other:
            return ()
        return tuple(
            (i1, i2, tuple(other[j1:j2]))
            for tag, i1, i2, j1, j2 in SequenceMatcher(
                None, self.base, other, autojunk=False
            ).get_opcodes()
            if tag != "equal" and not self._is_volatile(i1, i2)
        )

    def delta(self, body: str) -> tuple[tuple[int, int, tuple[str, ...]], ...]:
        """Where ``body`` departs from the baseline, volatile parts left out.

        Two responses with the same delta are the same page as far as the baseline can
        tell, so a small difference that repeats can be told from noise.
        """
        return self._changes(_units(body, self.by_lines))

    def similarity(self, body: str) -> float:
        other = _units(body, self.by_lines)
        changed = sum(
            max(i2 - i1, len(units)) for i1, i2, units in self._changes(other)
        )
        return 1 - changed / max(len(self.base), len(other), 1)


def _variants(text: str) -> list[str]:
    forms = {
        text,
        html.escape(text, quote=True),
        html.escape(text, quote=False),
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;"),
        html.escape(text, quote=False).replace('"', "&quot;").replace("'", "&apos;"),
        quote(text, safe=""),
        quote_plus(text),
        json.dumps(text)[1:-1],
        json.dumps(text, ensure_ascii=False)[1:-1],
    }
    return sorted((form for form in forms if form), key=len, reverse=True)


def neutralize(body: str, sent_value: str, original_value: str, payload: str) -> str:
    """Puts the original value back where the page echoes what was sent.

    A page that prints its input differs from the baseline for that reason alone;
    this removes that difference before the bodies are compared.
    """
    if len(sent_value) >= 2:
        for form in _variants(sent_value):
            body = body.replace(form, original_value)
    if len(payload) >= 4 and payload != sent_value:
        for form in _variants(payload):
            body = body.replace(form, "")
    return body


def similarity_to_baseline(comparator: BodyComparator, record: ProbeRecord) -> float:
    original = record.input.value if record.input is not None else ""
    return comparator.similarity(
        neutralize(record.observed.body, record.sent_value, original, record.payload)
    )


# --- Signals ----------------------------------------------------------------


def signature_matches(
    body: str, patterns: dict[str, re.Pattern[str]]
) -> dict[str, tuple[int, int]]:
    found: dict[str, tuple[int, int]] = {}
    for kind, pattern in patterns.items():
        match = pattern.search(body)
        if match:
            found[kind] = (match.start(), match.end())
    return found


def new_signatures(
    body: str, baseline_body: str, patterns: dict[str, re.Pattern[str]]
) -> dict[str, tuple[int, int]]:
    """Signatures in ``body`` that the baseline does not already show."""
    before = signature_matches(baseline_body, patterns)
    return {
        kind: span
        for kind, span in signature_matches(body, patterns).items()
        if kind not in before
    }


def excerpt_at(body: str, start: int, end: int) -> str:
    left = max(0, start - 60)
    right = min(len(body), max(end, start) + 100)
    return body[left:right].strip()[:EXCERPT_CHARS]


def reflection_context(observed: Observed, position: int) -> str:
    body = observed.body
    content_type = observed.content_type
    if "json" in content_type or body.lstrip()[:1] in {"{", "["}:
        return "JSON"
    if content_type and "html" not in content_type and "xml" not in content_type:
        return "plain text"
    before = body[:position].lower()
    if before.rfind("<script") > before.rfind("</script"):
        return "script block"
    if before.rfind("<") > before.rfind(">"):
        return "HTML tag or attribute"
    if "html" in content_type or "<" in body:
        return "HTML text"
    return "plain text"


def is_html(observed: Observed) -> bool:
    content_type = observed.content_type
    return not content_type or "html" in content_type


def reacted(
    record: ProbeRecord, context: AnalysisContext, comparator: BodyComparator
) -> bool:
    """Whether a probe response is visibly different from the baseline."""
    observed, baseline = record.observed, context.baseline
    if observed.error is not None:
        return True
    if observed.status_code != baseline.status_code:
        return True
    if record.token and record.token in observed.body:
        return True
    for patterns in (SQL_ERROR_PATTERNS, NOSQL_ERROR_PATTERNS, TEMPLATE_ERROR_PATTERNS):
        if new_signatures(observed.body, baseline.body, patterns):
            return True
    return context.stable and (
        similarity_to_baseline(comparator, record) < CONTENT_CHANGE_SIMILARITY
    )


def describe(
    record: ProbeRecord, context: AnalysisContext, comparator: BodyComparator
) -> str:
    """One-line note for the exchange log."""
    observed, baseline = record.observed, context.baseline
    if observed.error is not None:
        return f"No response: {observed.error}"
    parts = [f"HTTP {observed.status_code} (baseline {baseline.status_code})"]
    for label, patterns in (
        ("database error signature", SQL_ERROR_PATTERNS),
        ("NoSQL error signature", NOSQL_ERROR_PATTERNS),
        ("template error signature", TEMPLATE_ERROR_PATTERNS),
    ):
        kinds = new_signatures(observed.body, baseline.body, patterns)
        if kinds:
            parts.append(f"{', '.join(sorted(kinds))} {label}")
    if record.token and record.token in observed.body:
        parts.append("marker reflected")
    if context.stable and observed.status_code == baseline.status_code:
        similarity = similarity_to_baseline(comparator, record)
        parts.append(
            "content matches baseline"
            if similarity >= SAME_SIMILARITY
            else f"content differs from baseline (similarity {similarity:.2f})"
        )
    if observed.truncated:
        parts.append("body truncated at 256 KB")
    return "; ".join(parts)


# --- Observations -----------------------------------------------------------


class BehaviorAnalyzer:
    def analyze(self, context: AnalysisContext) -> list[BehaviorObservation]:
        comparator = BodyComparator(
            context.baseline.body,
            context.second_baseline.body if context.second_baseline else None,
        )
        observations: list[BehaviorObservation] = []
        by_input: dict[str, list[ProbeRecord]] = {}
        reacted_inputs: set[str] = set()
        generic: dict[int, dict] = {}

        def add(
            record: ProbeRecord, kind: str, summary: str, detail: str, **extra
        ) -> None:
            observations.append(
                BehaviorObservation(
                    observation_id=f"obs-{len(observations) + 1}",
                    input_id=record.input.input_id if record.input else "",
                    kind=kind,
                    summary=summary,
                    detail=detail,
                    exchange_numbers=[record.number],
                    evidence_excerpt=extra.get("excerpt", ""),
                    possible_families=extra.get("families", []),
                    strength=extra.get("strength", "weak"),
                    limitations=extra.get("limitations", []),
                )
            )
            if "merge" in extra:
                generic[len(observations) - 1] = {
                    "key": (record.input.input_id, *extra["merge"]),
                    "probe": record.probe_id,
                    "label": _label(record.input),
                    "similarity": extra.get("similarity"),
                    "noted": extra.get("noted", ""),
                }
            if record.input is not None:
                reacted_inputs.add(record.input.input_id)

        for record in context.records:
            if record.input is None:
                continue
            by_input.setdefault(record.input.input_id, []).append(record)
            before = len(observations)
            self._analyze_record(record, context, comparator, add)
            specific = len(observations) > before
            self._side_signals(record, context, add)
            mixed = record.probe_id in {"marker", "composite"} or (
                record.probe_id.startswith("custom")
            )
            # The marker and the mixed-character probes always report how the
            # response changed; a focused probe does so only when its own rule
            # found nothing.
            if mixed or not specific:
                self._generic(record, context, comparator, add)

        observations = _merge_generic(observations, generic, context.baseline)
        for input_id, records in by_input.items():
            if input_id in reacted_inputs:
                continue
            answered = [r for r in records if r.observed.error is None]
            if not answered:
                continue
            observations.append(
                BehaviorObservation(
                    observation_id=f"obs-{len(observations) + 1}",
                    input_id=input_id,
                    kind="no_reaction",
                    summary=(
                        f"{_label(records[0].input)}: all {len(answered)} variants "
                        "returned the baseline response."
                    ),
                    detail=(
                        "Status and content matched the baseline for every probe sent "
                        "to this input, and no marker came back."
                        if context.stable
                        else "Status matched the baseline for every probe; content was "
                        "not compared because the baseline is not stable."
                    ),
                    exchange_numbers=[r.number for r in answered],
                    strength="weak",
                    limitations=[
                        "Only the probes listed were sent; other payload classes were "
                        "not tried."
                    ],
                )
            )
        observations.sort(key=lambda item: min(item.exchange_numbers, default=0))
        return [
            item.model_copy(update={"observation_id": f"obs-{index}"})
            for index, item in enumerate(observations, start=1)
        ]

    def _analyze_record(self, record, context, comparator, add) -> None:
        observed, baseline = record.observed, context.baseline
        if observed.error is not None:
            return
        label = _label(record.input)
        body = observed.body
        status = observed.status_code
        base_status = baseline.status_code
        probe = record.probe_id

        if probe == "marker":
            self._reflection(record, label, add)
            return

        if probe == "quote":
            sql = new_signatures(body, baseline.body, SQL_ERROR_PATTERNS)
            nosql = new_signatures(body, baseline.body, NOSQL_ERROR_PATTERNS)
            if sql:
                kind, span = next(iter(sorted(sql.items())))
                add(
                    record,
                    "error_signature",
                    f"A single quote on {label} returned HTTP {status} with a "
                    f"{', '.join(sorted(sql))} error; the baseline returned HTTP "
                    f"{base_status}.",
                    "The error text is not present in the baseline, so it was caused "
                    "by the quote.",
                    excerpt=excerpt_at(body, *span),
                    families=["sql_injection"],
                    strength="strong",
                    limitations=["An error message alone does not prove injection."],
                )
            if nosql:
                kind, span = next(iter(sorted(nosql.items())))
                add(
                    record,
                    "error_signature",
                    f"A single quote on {label} returned HTTP {status} with a "
                    f"{', '.join(sorted(nosql))} error; the baseline returned HTTP "
                    f"{base_status}.",
                    "The error text is not present in the baseline, so it was caused "
                    "by the quote.",
                    excerpt=excerpt_at(body, *span),
                    families=["nosql_injection"],
                    strength="strong",
                    limitations=["An error message alone does not prove injection."],
                )
            if (
                not sql
                and not nosql
                and _server_error(status)
                and not _server_error(base_status)
            ):
                summary = (
                    f"A single quote on {label} returned HTTP {status} without a "
                    f"database error message; the baseline returned HTTP {base_status}."
                )
                limits = [
                    "A server error after a quote can also be input validation or an "
                    "unrelated parsing failure."
                ]
                add(
                    record,
                    "status_differential",
                    summary,
                    "The quote may have broken a SQL statement.",
                    families=["sql_injection"],
                    strength="moderate",
                    limitations=limits,
                )
                add(
                    record,
                    "status_differential",
                    summary,
                    "The quote may have broken a NoSQL or JavaScript query expression.",
                    families=["nosql_injection"],
                    strength="weak",
                    limitations=limits,
                )
            return

        if probe == "markup":
            self._markup(record, label, add)
            return

        if probe == "expression":
            template = new_signatures(body, baseline.body, TEMPLATE_ERROR_PATTERNS)
            if EXPRESSION_RESULT in body and EXPRESSION_RESULT not in baseline.body:
                position = body.find(EXPRESSION_RESULT)
                add(
                    record,
                    "expression_evaluated",
                    f"The expression 191*7 sent in {label} came back as "
                    f"{EXPRESSION_RESULT}; the baseline does not contain that number.",
                    "A template or expression engine evaluated part of the input.",
                    excerpt=excerpt_at(body, position, position + 4),
                    families=["ssti"],
                    strength="strong",
                    limitations=[
                        "Which of the two syntaxes ({{ }} or ${ }) was evaluated is "
                        "not determined."
                    ],
                )
            elif template:
                kind, span = next(iter(sorted(template.items())))
                add(
                    record,
                    "error_signature",
                    f"A template expression on {label} returned HTTP {status} with a "
                    f"{', '.join(sorted(template))} error; the baseline returned HTTP "
                    f"{base_status}.",
                    "The template engine tried to parse the input.",
                    excerpt=excerpt_at(body, *span),
                    families=["ssti"],
                    strength="moderate",
                    limitations=["The expression was not shown to be evaluated."],
                )
            return

        if (
            probe in {"wrong_type", "negative"}
            and _server_error(status)
            and not _server_error(base_status)
        ):
            add(
                record,
                "type_validation",
                f"A value of the wrong type on {label} ({_short(record.sent_value)}) "
                f"returned HTTP {status}; the baseline returned HTTP {base_status}.",
                "The application did not reject the value cleanly.",
                strength="weak",
                limitations=[
                    "An unhandled type error is not a vulnerability by itself."
                ],
            )
            return

        if (
            probe in {"empty", "long"}
            and _server_error(status)
            and not _server_error(base_status)
        ):
            what = "An empty value" if probe == "empty" else "A 2,000-character value"
            add(
                record,
                "boundary",
                f"{what} on {label} returned HTTP {status}; the baseline returned "
                f"HTTP {base_status}.",
                "The application did not handle the boundary value cleanly.",
                strength="weak",
                limitations=[
                    "A server error on a boundary value is not a vulnerability by itself."
                ],
            )
            return

        if probe == "double_encoded_marker" and record.token:
            raw = f"<{record.token}>"
            if raw in body:
                position = body.find(raw)
                add(
                    record,
                    "transformation",
                    f"A double-URL-encoded marker on {label} came back decoded twice "
                    "and unencoded.",
                    "Something behind the first decoding step decodes the value again.",
                    excerpt=excerpt_at(body, position, position + len(raw)),
                    families=["xss"] if is_html(observed) else [],
                    strength="weak",
                    limitations=[LEXICAL_NOTE],
                )
            elif record.token in body:
                position = body.find(record.token)
                add(
                    record,
                    "reflection",
                    f"The double-URL-encoded marker on {label} is reflected without a "
                    "second decoding.",
                    "The value is echoed as the server received it after one decoding.",
                    excerpt=excerpt_at(body, position, position + len(record.token)),
                    strength="weak",
                    limitations=[LEXICAL_NOTE],
                )
            return

        if probe == "composite" or probe.startswith("custom"):
            # Mixed characters: report what changed, never a family.
            if record.token and record.token in body:
                self._reflection(record, label, add)
            elif (
                probe.startswith("custom")
                and len(record.payload) >= 3
                and record.payload in body
            ):
                position = body.find(record.payload)
                add(
                    record,
                    "reflection",
                    f"The custom string sent in {label} is reflected unchanged.",
                    f"Context: {reflection_context(observed, position)}.",
                    excerpt=excerpt_at(body, position, position + len(record.payload)),
                    strength="weak",
                    limitations=[LEXICAL_NOTE],
                )

    def _reflection(self, record, label, add) -> None:
        observed = record.observed
        position = _token_position(observed.body, record.token)
        if position < 0:
            return
        context = reflection_context(observed, position)
        add(
            record,
            "reflection",
            (
                f"The marker inside the {record.probe_id} string sent in {label} is "
                f"reflected in the response ({context})."
                if record.probe_id != "marker"
                else f"The marker sent in {label} is reflected in the response "
                f"({context})."
            ),
            f"Occurrences: {observed.body.count(record.token)}. First context: {context}.",
            excerpt=excerpt_at(observed.body, position, position + len(record.token)),
            strength="weak",
            limitations=[LEXICAL_NOTE],
        )

    def _markup(self, record, label, add) -> None:
        observed = record.observed
        body = observed.body
        token = record.token
        raw = record.payload
        if raw and raw in body:
            position = body.find(raw)
            if is_html(observed):
                add(
                    record,
                    "transformation",
                    f"A marker tag sent in {label} is returned unchanged in the HTML "
                    "response.",
                    "Angle brackets and quotes were not encoded "
                    f"({reflection_context(observed, position)}).",
                    excerpt=excerpt_at(body, position, position + len(raw)),
                    families=["xss"],
                    strength="strong",
                    limitations=[
                        "Script execution was not attempted; a browser check is needed.",
                        LEXICAL_NOTE,
                    ],
                )
            else:
                add(
                    record,
                    "transformation",
                    f"A marker tag sent in {label} is returned unchanged, but the "
                    f"response is {observed.content_type or 'not declared as HTML'}.",
                    "A browser does not render this content type as HTML.",
                    excerpt=excerpt_at(body, position, position + len(raw)),
                    families=["xss"],
                    strength="weak",
                    limitations=[LEXICAL_NOTE],
                )
            return
        if token and token in body:
            position = body.find(token)
            encoded = f"&lt;{token}" in body
            add(
                record,
                "transformation",
                (
                    f"A marker tag sent in {label} is reflected with its angle "
                    "brackets HTML-encoded."
                    if encoded
                    else f"A marker tag sent in {label} is reflected, but its markup "
                    "was removed or changed."
                ),
                "The application transforms markup before output.",
                excerpt=excerpt_at(body, position, position + len(token)),
                families=["xss"],
                strength="weak",
                limitations=[
                    "Other output contexts of the same value were not examined.",
                    LEXICAL_NOTE,
                ],
            )

    def _side_signals(self, record, context, add) -> None:
        observed, baseline = record.observed, context.baseline
        label = _label(record.input)
        if observed.error is not None:
            if "timed out" in observed.error:
                add(
                    record,
                    "timing_differential",
                    f"The {record.probe_id} probe on {label} got no response: "
                    f"{observed.error}.",
                    f"The baseline answered in {baseline.elapsed_ms} ms.",
                    strength="weak",
                    limitations=["A single slow response can be network noise."],
                )
            return
        if (
            observed.elapsed_ms is not None
            and baseline.elapsed_ms is not None
            and observed.elapsed_ms > TIMING_FLOOR_MS
            and observed.elapsed_ms > TIMING_FACTOR * max(baseline.elapsed_ms, 1)
        ):
            add(
                record,
                "timing_differential",
                f"The {record.probe_id} probe on {label} took {observed.elapsed_ms} ms; "
                f"the baseline took {baseline.elapsed_ms} ms.",
                "The response was more than five times slower than the baseline.",
                strength="weak",
                limitations=["A single slow response can be network noise."],
            )
        fresh = [
            n for n in observed.set_cookie_names if n not in baseline.set_cookie_names
        ]
        if fresh:
            add(
                record,
                "state_differential",
                f"The {record.probe_id} probe on {label} set cookies the baseline does "
                f"not set: {', '.join(fresh)}.",
                "The response changed session or application state.",
                strength="weak",
            )

    def _generic(self, record, context, comparator, add) -> None:
        observed, baseline = record.observed, context.baseline
        if observed.error is not None:
            if "timed out" not in observed.error:  # a timeout is a timing observation
                add(
                    record,
                    "status_differential",
                    f"The {record.probe_id} probe on {_label(record.input)} got no "
                    f"response: {observed.error}.",
                    "The request failed before a status was received.",
                    strength="weak",
                    merge=("error", observed.error),
                )
            return
        label = _label(record.input)
        noted = _noted_signatures(observed.body, baseline.body)
        if observed.status_code != baseline.status_code:
            add(
                record,
                "status_differential",
                f"The {record.probe_id} probe on {label} returned HTTP "
                f"{observed.status_code}; the baseline returned HTTP "
                f"{baseline.status_code}.",
                (f"The response also shows: {noted}. " if noted else "")
                + "This probe does not single out one cause, so no test is suggested "
                "from it.",
                strength="weak",
                limitations=["A different status can be input validation or routing."],
                merge=("status", observed.status_code),
                noted=noted,
            )
            return
        if not context.stable:
            return
        similarity = similarity_to_baseline(comparator, record)
        if similarity < CONTENT_CHANGE_SIMILARITY:
            add(
                record,
                "content_differential",
                f"The {record.probe_id} probe on {label} returned the same status with "
                f"different content (similarity {similarity:.2f}).",
                (f"The response also shows: {noted}. " if noted else "")
                + "The echoed input was removed before comparing.",
                strength="weak",
                limitations=[
                    "A content change can be an empty result set or a validation message."
                ],
                merge=("content",),
                similarity=similarity,
                noted=noted,
            )


def _token_position(body: str, token: str) -> int:
    """Where the marker starts, including the bracket the probe itself sent with it."""
    position = body.find(token)
    if position > 0 and body[position - 1] == "<":
        return position - 1
    if position >= 4 and body[position - 4 : position] == "&lt;":
        return position - 4
    return position


def _merge_generic(
    observations: list[BehaviorObservation],
    generic: dict[int, dict],
    baseline: Observed,
) -> list[BehaviorObservation]:
    """Folds identical differentials of one input into a single observation.

    Seven probes that all return the same 404 say one thing, not seven.
    """
    groups: dict[tuple, list[int]] = {}
    for index, info in generic.items():
        groups.setdefault(info["key"], []).append(index)
    dropped: set[int] = set()
    for key, indexes in groups.items():
        if len(indexes) < 2:
            continue
        info = generic[indexes[0]]
        probes = ", ".join(generic[index]["probe"] for index in indexes)
        count, label = len(indexes), info["label"]
        if key[1] == "status":
            summary = (
                f"{count} probes on {label} ({probes}) returned HTTP {key[2]}; the "
                f"baseline returned HTTP {baseline.status_code}."
            )
        elif key[1] == "content":
            values = [generic[index]["similarity"] for index in indexes]
            summary = (
                f"{count} probes on {label} ({probes}) returned the same status with "
                f"different content (similarity {min(values):.2f} to {max(values):.2f})."
            )
        else:
            summary = f"{count} probes on {label} ({probes}) got no response: {key[2]}."
        noted = sorted({generic[index]["noted"] for index in indexes} - {""})
        first = observations[indexes[0]]
        detail = first.detail
        if noted and key[1] != "error":
            base = (
                detail.split(". ", 1)[1]
                if detail.startswith("The response also shows")
                else detail
            )
            detail = f"Some responses also show: {'; '.join(noted)}. {base}"
        observations[indexes[0]] = first.model_copy(
            update={
                "summary": summary,
                "detail": detail,
                "exchange_numbers": [
                    number
                    for index in indexes
                    for number in observations[index].exchange_numbers
                ],
            }
        )
        dropped.update(indexes[1:])
    return [item for index, item in enumerate(observations) if index not in dropped]


def _noted_signatures(body: str, baseline_body: str) -> str:
    notes = []
    for label, patterns in (
        ("database error text", SQL_ERROR_PATTERNS),
        ("NoSQL error text", NOSQL_ERROR_PATTERNS),
        ("template error text", TEMPLATE_ERROR_PATTERNS),
    ):
        kinds = new_signatures(body, baseline_body, patterns)
        if kinds:
            notes.append(f"{', '.join(sorted(kinds))} {label}")
    return "; ".join(notes)


def _server_error(status: int | None) -> bool:
    return status is not None and status >= 500


def _label(target: SurfaceInput | None) -> str:
    if target is None:
        return "the request"
    if target.location == "path":
        return f"path segment {target.name}"
    return f"{target.name} ({target.location})"


def _short(value: str) -> str:
    return value if len(value) <= 40 else value[:37] + "..."

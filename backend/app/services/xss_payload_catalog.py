"""Central payload catalog and deterministic selector for active XSS.

The catalog is data (`xss_payload_catalog.json`); this module validates it,
renders representative payloads through the transform chain, and produces an
ordered plan of attempts from a response context. Nothing here decides whether
exploitation succeeded: the browser verifier remains the only arbiter.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Iterable, Sequence

TOKEN_VARIABLE = "token"
DEFAULT_CLOSING_TAG = "script"
EXECUTION_SIGNALS = frozenset({"console_marker", "window_marker", "dialog_marker"})
EMITTER_IDS = frozenset(
    {"console", "window", "dialog", "error", "template", "uri", "constructed"}
)
CONTEXTS = frozenset({"HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT", "URL", "UNKNOWN"})
_JS_IDENTIFIERS = ("console", "window", "alert", "document", "location", "eval")
_HTML_ENTITIES = {
    "<": "&#60;",
    ">": "&#62;",
    '"': "&#34;",
    "'": "&#39;",
}


class PayloadCatalogError(ValueError):
    """Raised when the payload catalog on disk is missing or malformed."""


class AttemptOutcome(StrEnum):
    NOT_REFLECTED = "NOT_REFLECTED"
    REFLECTED_UNCHANGED = "REFLECTED_UNCHANGED"
    REFLECTED_ENCODED = "REFLECTED_ENCODED"
    EXECUTED = "EXECUTED"


@dataclass(frozen=True)
class Representative:
    id: str
    emitter: str
    expected_signal: str
    payload_template: str
    requires_interaction: bool
    browser_events: tuple[str, ...]
    order: int


@dataclass(frozen=True)
class Family:
    id: str
    name: str
    contexts: tuple[str, ...]
    preconditions: tuple[str, ...]
    representatives: tuple[Representative, ...]
    transforms: tuple[str, ...]
    when_to_try: str
    when_to_stop: str
    deferred: bool
    priority: int
    source: str | None


@dataclass(frozen=True)
class DetectionProbe:
    probe_id: str
    family: str
    purpose: str
    template: str


@dataclass(frozen=True)
class Transform:
    id: str
    description: str


@dataclass(frozen=True)
class Attempt:
    family_id: str
    representative_id: str
    transform_id: str
    emitter: str
    expected_signal: str
    requires_interaction: bool
    browser_events: tuple[str, ...]
    payload: str


@dataclass(frozen=True)
class AttemptResult:
    attempt: Attempt
    outcome: AttemptOutcome


def render_payload(template: str, token: str, **extra: str) -> str:
    """Substitute the token (and optional extras such as closing_tag)."""
    return template.format(**{TOKEN_VARIABLE: token, **extra})


def apply_transform(payload: str, transform_id: str, token: str | None = None) -> str:
    """Apply one catalog transform. Deterministic and side-effect free."""
    if transform_id == "none":
        return payload
    if transform_id == "url_component":
        return _percent_encode(payload)
    if transform_id == "double_url":
        return _percent_encode(_percent_encode(payload))
    if transform_id == "html_entity":
        return "".join(_HTML_ENTITIES.get(char, char) for char in payload)
    if transform_id == "zero_padded_entity":
        return "".join(
            f"&#00000{ord(char)};" if char in _HTML_ENTITIES else char
            for char in payload
        )
    if transform_id == "mixed_case":
        return _mixed_case(payload, token)
    if transform_id == "js_comment_insert":
        return payload.replace(".", "/**/.")
    if transform_id == "js_unicode_identifier":
        return _unicode_identifiers(payload)
    if transform_id == "js_template_call":
        return _template_calls(payload)
    raise PayloadCatalogError(f"Unknown transform: {transform_id}")


def _percent_encode(payload: str) -> str:
    from urllib.parse import quote

    return quote(payload, safe="")


def _mixed_case(payload: str, token: str | None) -> str:
    # Never alter the runtime token: the execution signal must contain it verbatim.
    parts = payload.split(token) if token else [payload]
    toggled: list[str] = []
    upper = True
    for index, part in enumerate(parts):
        buffered: list[str] = []
        for char in part:
            if char.isascii() and char.isalpha():
                buffered.append(char.upper() if upper else char.lower())
                upper = not upper
            else:
                buffered.append(char)
        toggled.append("".join(buffered))
        if token and index < len(parts) - 1:
            toggled.append(token)
    return "".join(toggled)


def _unicode_identifiers(payload: str) -> str:
    for word in _JS_IDENTIFIERS:
        pattern = re.compile(rf"\b{word}\b")
        if pattern.search(payload):
            escaped = "\\u%04x" % ord(word[0]) + word[1:]
            payload = pattern.sub(lambda _match, value=escaped: value, payload, count=1)
    return payload


def _template_calls(payload: str) -> str:
    return re.sub(r"console\.log\('([^']*)'\)", r"console.log`\1`", payload)


def _validate_catalog(data: Any) -> None:
    if not isinstance(data, dict) or data.get("version") != 1:
        raise PayloadCatalogError("Unsupported payload catalog version")
    token_variable = data.get("token_variable")
    if token_variable != TOKEN_VARIABLE:
        raise PayloadCatalogError(f"Unsupported token variable: {token_variable!r}")
    placeholder = "{" + TOKEN_VARIABLE + "}"

    emitters = data.get("emitters")
    if (
        not isinstance(emitters, list)
        or not emitters
        or len(set(emitters)) != len(emitters)
        or not set(emitters) <= EMITTER_IDS
    ):
        raise PayloadCatalogError("Invalid emitter vocabulary")

    transforms = data.get("transforms")
    if not isinstance(transforms, list) or not transforms:
        raise PayloadCatalogError("Missing transform chain")
    transform_ids: list[str] = []
    for transform in transforms:
        if (
            not isinstance(transform, dict)
            or not isinstance(transform.get("id"), str)
            or not transform["id"]
            or not isinstance(transform.get("description"), str)
            or not transform["description"]
        ):
            raise PayloadCatalogError("Invalid transform entry")
        transform_ids.append(transform["id"])
    if len(set(transform_ids)) != len(transform_ids):
        raise PayloadCatalogError("Duplicate transform id")
    if transform_ids[0] != "none":
        raise PayloadCatalogError("Transform chain must start with 'none'")

    probes = data.get("detection_probes")
    if not isinstance(probes, list) or not probes:
        raise PayloadCatalogError("Missing detection probes")
    probe_ids: set[str] = set()
    for probe in probes:
        if (
            not isinstance(probe, dict)
            or not isinstance(probe.get("probe_id"), str)
            or not probe["probe_id"]
            or probe["probe_id"] in probe_ids
            or not isinstance(probe.get("family"), str)
            or not probe["family"]
            or not isinstance(probe.get("purpose"), str)
            or not probe["purpose"]
            or not isinstance(probe.get("template"), str)
            or placeholder not in probe["template"]
        ):
            raise PayloadCatalogError("Invalid detection probe")
        probe_ids.add(probe["probe_id"])

    families = data.get("families")
    if not isinstance(families, list) or not families:
        raise PayloadCatalogError("Missing families")
    family_ids: set[str] = set()
    representative_ids: set[str] = set()
    for family in families:
        _validate_family(
            family, transform_ids, placeholder, emitters, family_ids, representative_ids
        )


def _validate_family(
    family: Any,
    transform_ids: Sequence[str],
    placeholder: str,
    emitters: Sequence[str],
    family_ids: set[str],
    representative_ids: set[str],
) -> None:
    if not isinstance(family, dict):
        raise PayloadCatalogError("Invalid family entry")
    family_id = family.get("id")
    if not isinstance(family_id, str) or not family_id or family_id in family_ids:
        raise PayloadCatalogError(f"Invalid or duplicate family id: {family_id!r}")
    family_ids.add(family_id)
    if not isinstance(family.get("name"), str) or not family["name"]:
        raise PayloadCatalogError(f"Family {family_id} is missing a name")
    contexts = family.get("contexts")
    if not isinstance(contexts, list) or not contexts or not set(contexts) <= CONTEXTS:
        raise PayloadCatalogError(f"Family {family_id} has invalid contexts")
    if not isinstance(family.get("preconditions"), list):
        raise PayloadCatalogError(f"Family {family_id} has invalid preconditions")
    for key in ("when_to_try", "when_to_stop"):
        if not isinstance(family.get(key), str) or not family[key]:
            raise PayloadCatalogError(f"Family {family_id} is missing {key}")
    if not isinstance(family.get("priority"), int):
        raise PayloadCatalogError(f"Family {family_id} is missing a priority")
    if not isinstance(family.get("deferred"), bool):
        raise PayloadCatalogError(f"Family {family_id} is missing the deferred flag")
    family_transforms = family.get("transforms")
    if (
        not isinstance(family_transforms, list)
        or not family_transforms
        or not set(family_transforms) <= set(transform_ids)
    ):
        raise PayloadCatalogError(f"Family {family_id} has invalid transforms")
    representatives = family.get("representatives")
    if not isinstance(representatives, list):
        raise PayloadCatalogError(f"Family {family_id} has invalid representatives")
    if not family["deferred"] and not representatives:
        raise PayloadCatalogError(f"Family {family_id} needs a representative")
    for representative in representatives:
        _validate_representative(
            representative, family_id, placeholder, emitters, representative_ids
        )


def _validate_representative(
    representative: Any,
    family_id: str,
    placeholder: str,
    emitters: Sequence[str],
    representative_ids: set[str],
) -> None:
    if not isinstance(representative, dict):
        raise PayloadCatalogError(f"Family {family_id} has an invalid representative")
    rep_id = representative.get("id")
    if not isinstance(rep_id, str) or not rep_id or rep_id in representative_ids:
        raise PayloadCatalogError(f"Invalid or duplicate representative id: {rep_id!r}")
    representative_ids.add(rep_id)
    if representative.get("emitter") not in emitters:
        raise PayloadCatalogError(f"Representative {rep_id} has an unknown emitter")
    if representative.get("expected_signal") not in EXECUTION_SIGNALS:
        raise PayloadCatalogError(f"Representative {rep_id} has a non-execution signal")
    template = representative.get("payload_template")
    if not isinstance(template, str) or not template.strip():
        raise PayloadCatalogError(
            f"Representative {rep_id} is missing a payload template"
        )
    if "/*{token}*/" in template or placeholder in template:
        raise PayloadCatalogError(
            f"Representative {rep_id} must not carry a token comment"
        )
    if not isinstance(representative.get("requires_interaction"), bool):
        raise PayloadCatalogError(
            f"Representative {rep_id} is missing requires_interaction"
        )
    events = representative.get("browser_events")
    if not isinstance(events, list) or not all(
        isinstance(item, str) for item in events
    ):
        raise PayloadCatalogError(f"Representative {rep_id} has invalid browser_events")
    if not isinstance(representative.get("order"), int):
        raise PayloadCatalogError(f"Representative {rep_id} is missing an order")


class PayloadCatalog:
    def __init__(self, catalog_path: Path | None = None):
        path = catalog_path or Path(__file__).with_name("xss_payload_catalog.json")
        self.path = path
        data = json.loads(path.read_text(encoding="utf-8"))
        _validate_catalog(data)
        self.token_variable: str = data["token_variable"]
        self.transforms: tuple[Transform, ...] = tuple(
            Transform(item["id"], item["description"]) for item in data["transforms"]
        )
        self.detection_probes: tuple[DetectionProbe, ...] = tuple(
            DetectionProbe(
                item["probe_id"], item["family"], item["purpose"], item["template"]
            )
            for item in data["detection_probes"]
        )
        self.families: tuple[Family, ...] = tuple(
            Family(
                id=item["id"],
                name=item["name"],
                contexts=tuple(item["contexts"]),
                preconditions=tuple(item["preconditions"]),
                representatives=tuple(
                    Representative(
                        id=rep["id"],
                        emitter=rep["emitter"],
                        expected_signal=rep["expected_signal"],
                        payload_template=rep["payload_template"],
                        requires_interaction=rep["requires_interaction"],
                        browser_events=tuple(rep["browser_events"]),
                        order=rep["order"],
                    )
                    for rep in item["representatives"]
                ),
                transforms=tuple(item["transforms"]),
                when_to_try=item["when_to_try"],
                when_to_stop=item["when_to_stop"],
                deferred=item["deferred"],
                priority=item["priority"],
                source=item.get("source"),
            )
            for item in data["families"]
        )
        self._by_id = {family.id: family for family in self.families}
        self._representative_index = {
            representative.id: (family, representative)
            for family in self.families
            for representative in family.representatives
        }

    def family(self, family_id: str) -> Family:
        try:
            return self._by_id[family_id]
        except KeyError as error:
            raise PayloadCatalogError(f"Unknown family: {family_id}") from error

    def context_families(
        self, contexts: Iterable[str], *, include_deferred: bool = False
    ) -> tuple[Family, ...]:
        """Families whose index matches any context, ordered by priority.

        When nothing matches (or the context is UNKNOWN) every non-deferred
        family is returned so the loop can still make progress.
        """
        wanted = {context for context in contexts}
        candidates = [
            family
            for family in self.families
            if include_deferred or not family.deferred
        ]
        matched = [
            family
            for family in candidates
            if wanted & set(family.contexts) - {"UNKNOWN"}
        ]
        selected = matched or candidates
        return tuple(sorted(selected, key=lambda family: (family.priority, family.id)))

    def render(
        self,
        representative_id: str,
        token: str,
        transform_id: str = "none",
        **extra: str,
    ) -> str:
        family, representative = self._representative(representative_id)
        if transform_id not in family.transforms:
            raise PayloadCatalogError(
                f"Transform {transform_id} is not enabled for family {family.id}"
            )
        rendered = render_payload(representative.payload_template, token, **extra)
        return apply_transform(rendered, transform_id, token)

    def plan_family(
        self, family: Family, token: str, *, closing_tag: str = DEFAULT_CLOSING_TAG
    ) -> tuple[Attempt, ...]:
        """Auto-executing representatives first, then interaction-only ones.

        Plain representatives run first; the transform chain runs afterwards in
        catalog order.
        """
        representatives = sorted(
            family.representatives,
            key=lambda representative: (
                representative.requires_interaction,
                representative.order,
            ),
        )
        attempts: list[Attempt] = []
        for transform_id in family.transforms:
            for representative in representatives:
                attempts.append(
                    self._to_attempt(
                        family, representative, transform_id, token, closing_tag
                    )
                )
        return tuple(attempts)

    def plan_run(
        self,
        contexts: Iterable[str],
        token: str,
        *,
        include_deferred: bool = False,
        closing_tag: str = DEFAULT_CLOSING_TAG,
    ) -> tuple[Attempt, ...]:
        attempts: list[Attempt] = []
        for family in self.context_families(
            contexts, include_deferred=include_deferred
        ):
            attempts.extend(self.plan_family(family, token, closing_tag=closing_tag))
        return tuple(attempts)

    def _to_attempt(
        self,
        family: Family,
        representative: Representative,
        transform_id: str,
        token: str,
        closing_tag: str,
    ) -> Attempt:
        rendered = render_payload(
            representative.payload_template, token, closing_tag=closing_tag
        )
        return Attempt(
            family_id=family.id,
            representative_id=representative.id,
            transform_id=transform_id,
            emitter=representative.emitter,
            expected_signal=representative.expected_signal,
            requires_interaction=representative.requires_interaction,
            browser_events=representative.browser_events,
            payload=apply_transform(rendered, transform_id, token),
        )

    def _representative(self, representative_id: str) -> tuple[Family, Representative]:
        try:
            return self._representative_index[representative_id]
        except KeyError as error:
            raise PayloadCatalogError(
                f"Unknown representative: {representative_id}"
            ) from error


def _attempt_key(attempt: Attempt) -> tuple[str, str, str]:
    return (attempt.family_id, attempt.representative_id, attempt.transform_id)


def next_attempt(
    plan: Sequence[Attempt], history: Sequence[AttemptResult]
) -> Attempt | None:
    """Return the next attempt given prior outcomes.

    ``EXECUTED`` stops the plan. A ``REFLECTED_ENCODED`` outcome advances the
    transform chain for the same representative before anything else.
    """
    # Compare by equality, never by identity: outcomes crossing the HTTP wire are
    # plain strings and must still stop the run. ``AttemptOutcome`` is a StrEnum,
    # so ``==`` matches both enum members and their raw values.
    for result in history:
        if result.outcome == AttemptOutcome.EXECUTED:
            return None
    done = {_attempt_key(result.attempt) for result in history}
    if history:
        last = history[-1]
        if last.outcome == AttemptOutcome.REFLECTED_ENCODED:
            for attempt in plan:
                if (
                    attempt.family_id == last.attempt.family_id
                    and attempt.representative_id == last.attempt.representative_id
                    and _attempt_key(attempt) not in done
                ):
                    return attempt
    for attempt in plan:
        if _attempt_key(attempt) not in done:
            return attempt
    return None

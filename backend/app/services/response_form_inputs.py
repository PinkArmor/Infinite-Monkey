"""Form controls found in an HTML response, tagged by the input-name rules.

The active probe starts from the parameter the user selected. A page can also
contain the field that is actually stored or reflected, such as a comment box
on a request whose only query parameter is an id. These helpers extract that
form and keep identifier and token fields out of the probe choice.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin

from app.classification.input_semantics import InputSemanticClassifier
from app.observation.models import ObservedInput

_SKIP_CONTROLS = frozenset(
    {
        "submit",
        "button",
        "image",
        "reset",
        "file",
        "hidden",
        "checkbox",
        "radio",
        "password",
    }
)
_SKIP_TAGS = frozenset({"IDENTIFIER_LIKE", "TOKEN_LIKE", "SESSION_LIKE", "CODE_LIKE"})
_PREFER_TAGS = frozenset({"CONTENT_LIKE", "HTML_LIKE", "SEARCH_LIKE", "URL_LIKE"})
_CLASSIFIER = InputSemanticClassifier()


@dataclass(frozen=True)
class ResponseFormField:
    name: str
    control: str
    value: str
    form_method: str
    form_action: str
    tags: tuple[str, ...]
    matched_rule_ids: tuple[str, ...]
    excerpt: str = ""


@dataclass(frozen=True)
class ResponseFormProbe:
    method: str
    action: str
    target_name: str
    fields: tuple[tuple[str, str], ...]


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.current: dict | None = None
        self.textarea: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value or "" for name, value in attrs}
        if tag == "form":
            self.current = {
                "method": (values.get("method") or "GET").upper(),
                "action": values.get("action") or "",
                "fields": [],
            }
            self.forms.append(self.current)
            return
        if self.current is None:
            return
        if tag == "input":
            name = values.get("name") or ""
            control = (values.get("type") or "text").lower()
            if name and control not in {"submit", "button", "image", "reset", "file"}:
                self.current["fields"].append(
                    {
                        "name": name,
                        "control": control,
                        "value": values.get("value") or "",
                        "excerpt": (self.get_starttag_text() or "")[:500],
                    }
                )
        elif tag == "textarea" and values.get("name"):
            self.textarea = {
                "name": values["name"],
                "control": "textarea",
                "value": "",
                "excerpt": (self.get_starttag_text() or "")[:500],
            }

    def handle_data(self, data: str) -> None:
        if self.textarea is not None:
            self.textarea["value"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "textarea" and self.textarea is not None and self.current is not None:
            self.current["fields"].append(self.textarea)
            self.textarea = None
        elif tag == "form":
            self.current = None
            self.textarea = None


def parse_response_forms(html: str, page_url: str) -> list[ResponseFormField]:
    parser = _FormParser()
    try:
        parser.feed(html or "")
        parser.close()
    except (ValueError, AssertionError):
        return []
    fields: list[ResponseFormField] = []
    for form in parser.forms:
        action = urljoin(page_url, form["action"] or page_url)
        method = form["method"] if form["method"] in {"GET", "POST"} else "GET"
        for item in form["fields"]:
            semantic = _CLASSIFIER.classify_input(
                ObservedInput(
                    name=item["name"],
                    location="FORM",
                    occurrence=1,
                    path=None,
                    value=item["value"] or None,
                    sensitivity="NORMAL",
                    value_state="PRESENT" if item["value"] else "EMPTY",
                    secret_type=None,
                    tags=(),
                )
            )
            fields.append(
                ResponseFormField(
                    name=item["name"],
                    control=item["control"],
                    value=item["value"],
                    form_method=method,
                    form_action=action,
                    tags=semantic.tags,
                    matched_rule_ids=semantic.matched_rule_ids,
                    excerpt=item.get("excerpt") or "",
                )
            )
    return fields


def _rank(field: ResponseFormField) -> tuple[int, int, str]:
    tags = set(field.tags)
    if field.control in _SKIP_CONTROLS or tags & _SKIP_TAGS:
        return (9, 9, field.name)
    return (
        0 if tags & _PREFER_TAGS else 1,
        0 if field.control == "textarea" else 1,
        field.name,
    )


def reflection_candidates(fields: list[ResponseFormField]) -> list[ResponseFormField]:
    return sorted((field for field in fields if _rank(field)[0] == 0), key=_rank)


def parameter_rule_tags(name: str) -> frozenset[str]:
    """Catalog tags for one parameter name, without the generic user-controlled tag."""
    semantic = _CLASSIFIER.classify_input(
        ObservedInput(
            name=name,
            location="QUERY",
            occurrence=1,
            path=None,
            value=None,
            sensitivity="NORMAL",
            value_state="EMPTY",
            secret_type=None,
            tags=(),
        )
    )
    return frozenset(tag for tag in semantic.tags if tag != "USER_CONTROLLED")


def parameter_matches_xss_rule(name: str) -> bool:
    """True when the request parameter name is already a reflectable XSS input."""
    tags = parameter_rule_tags(name)
    return bool(tags & _PREFER_TAGS and not (tags & _SKIP_TAGS))


def parameter_blocked_for_xss(name: str) -> bool:
    """True when the catalog already marks this name as an identifier, token, session, or code."""
    return bool(parameter_rule_tags(name) & _SKIP_TAGS)


def rule_examples_for_prompt() -> dict[str, list[str]]:
    """Example names from the catalog, grouped for one short generalization prompt."""
    grouped: dict[str, list[str]] = {}
    for rule in _CLASSIFIER.catalog["name_rules"]:
        if rule["tag"] in _PREFER_TAGS or rule["tag"] in _SKIP_TAGS:
            grouped.setdefault(rule["tag"], []).extend(rule["names"])
    for rule in _CLASSIFIER.catalog["suffix_rules"]:
        if rule["tag"] in _PREFER_TAGS or rule["tag"] in _SKIP_TAGS:
            grouped.setdefault(rule["tag"], []).extend(rule["suffixes"])
    return grouped


def unknown_param_prompt(name: str) -> str:
    examples = rule_examples_for_prompt()
    lines = [f"{tag}: {', '.join(names)}" for tag, names in examples.items()]
    return (
        "META-PROMPT: XSS_PARAM_RULE_GENERALIZATION_V1\n"
        "Purpose: the parameter name matched none of the input-name rules. "
        "Decide whether it is the same kind of input as one reflectable rule.\n\n"
        "Reflectable tags are CONTENT_LIKE, HTML_LIKE, SEARCH_LIKE, and URL_LIKE.\n"
        "Identifier, token, session, and code tags are not reflectable XSS inputs.\n"
        "Use only the examples below. A plural or shortened form of an example "
        "can match that example's tag. A date, language, or counter name does not.\n\n"
        "Rule examples:\n" + "\n".join(lines) + f"\n\nParameter name: {name}\n\n"
        "Return strict JSON. reflectable is yes only when tag is one reflectable tag. "
        "Otherwise reflectable is no and tag is NONE.\n"
    )


def unknown_param_schema() -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "reflectable": {"type": "string", "enum": ["yes", "no"]},
            "tag": {
                "type": "string",
                "enum": sorted(_PREFER_TAGS | _SKIP_TAGS | {"NONE"}),
            },
            "reason": {"type": "string", "minLength": 1, "maxLength": 240},
        },
        "required": ["reflectable", "tag", "reason"],
    }


def generalization_is_reflectable(payload: dict) -> bool:
    return payload.get("reflectable") == "yes" and payload.get("tag") in _PREFER_TAGS


def should_replace_selected(
    selected_name: str, fields: list[ResponseFormField]
) -> bool:
    """Read the response only after the request parameter misses the XSS rules."""
    if parameter_matches_xss_rule(selected_name):
        return False
    return bool(reflection_candidates(fields))


def form_probe(
    chosen: ResponseFormField, fields: list[ResponseFormField]
) -> ResponseFormProbe:
    same = [
        field
        for field in fields
        if field.form_action == chosen.form_action
        and field.form_method == chosen.form_method
    ]
    return ResponseFormProbe(
        method=chosen.form_method,
        action=chosen.form_action,
        target_name=chosen.name,
        fields=tuple(
            (field.name, _companion_value(field, chosen.name)) for field in same
        ),
    )


def _companion_value(field: ResponseFormField, target_name: str) -> str:
    """Fill an empty companion control so a stored form will accept the probe."""
    if field.name == target_name or field.value or field.control == "hidden":
        return field.value
    if "EMAIL_LIKE" in field.tags or field.control == "email":
        return "im@example.com"
    if "URL_LIKE" in field.tags or field.control == "url":
        return "http://example.com/"
    if field.control in {"text", "textarea"}:
        return "im"
    return field.value

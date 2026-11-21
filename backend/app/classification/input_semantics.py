"""Classify observed inputs without making vulnerability claims."""

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from app.classification.models import InputReference, InputSemantic, InputSemanticResult
from app.observation.models import ObservedInput, TargetObservation

SEMANTIC_TAGS = frozenset(
    {
        "USER_CONTROLLED",
        "SEARCH_LIKE",
        "IDENTIFIER_LIKE",
        "URL_LIKE",
        "REDIRECT_LIKE",
        "CALLBACK_LIKE",
        "HOST_LIKE",
        "PORT_LIKE",
        "FILE_LIKE",
        "PATH_LIKE",
        "COMMAND_LIKE",
        "TEMPLATE_LIKE",
        "SSTI_LIKE",
        "HTML_LIKE",
        "CONTENT_LIKE",
        "FILTER_LIKE",
        "SORT_LIKE",
        "ORDER_LIKE",
        "USERNAME_LIKE",
        "EMAIL_LIKE",
        "ROLE_LIKE",
        "PERMISSION_LIKE",
        "PAGE_LIKE",
        "LIMIT_LIKE",
        "OFFSET_LIKE",
        "TOKEN_LIKE",
        "SESSION_LIKE",
        "CODE_LIKE",
        "AUTH_STATE_LIKE",
        "CREDENTIAL_LIKE",
    }
)
_HOST = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _canonical(name: str) -> str:
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return re.sub(r"[^a-zA-Z0-9]+", "_", split_camel).strip("_").lower()


def _value_is_url(value: str) -> bool:
    if len(value) > 2048:
        return False
    try:
        parts = urlsplit(value)
        return parts.scheme.lower() in {"http", "https"} and bool(parts.hostname)
    except ValueError:
        return False


def _value_is_host(value: str) -> bool:
    if len(value) > 253 or not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return _HOST.fullmatch(value) is not None


def _validate_catalog(catalog: dict) -> None:
    if not isinstance(catalog, dict) or catalog.get("version") != 1:
        raise ValueError("Unsupported input semantic catalog version")
    locations = catalog.get("user_controlled_locations")
    if not isinstance(locations, list) or not all(
        value in {"QUERY", "FORM", "JSON", "PATH"} for value in locations
    ):
        raise ValueError("Invalid user-controlled locations")
    ids: set[str] = set()
    for key, field in (("name_rules", "names"), ("suffix_rules", "suffixes")):
        rules = catalog.get(key)
        if not isinstance(rules, list):
            raise ValueError(f"Missing semantic {key}")
        for rule in rules:
            if (
                not isinstance(rule, dict)
                or not isinstance(rule.get("rule_id"), str)
                or not rule["rule_id"]
                or rule["rule_id"] in ids
                or rule.get("tag") not in SEMANTIC_TAGS
                or not isinstance(rule.get(field), list)
                or not rule[field]
                or not all(isinstance(value, str) and value for value in rule[field])
            ):
                raise ValueError(f"Invalid semantic rule in {key}")
            ids.add(rule["rule_id"])
            if key == "suffix_rules" and any(
                not value.startswith("_") for value in rule[field]
            ):
                raise ValueError("Semantic suffixes need a word boundary")


class InputSemanticClassifier:
    def __init__(self, catalog_path: Path | None = None):
        path = catalog_path or Path(__file__).with_name("input_semantic_rules.json")
        self.catalog = json.loads(path.read_text(encoding="utf-8"))
        _validate_catalog(self.catalog)

    def classify(self, observation: TargetObservation) -> InputSemanticResult:
        semantics = tuple(
            self.classify_input(item) for item in observation.request.inputs
        )
        warnings = (
            ("input_coverage_incomplete; semantic list may omit inputs",)
            if observation.request.input_coverage != "COMPLETE"
            else ()
        )
        return InputSemanticResult(semantics, warnings)

    def classify_input(self, item: ObservedInput) -> InputSemantic:
        tags: list[str] = []
        matched: list[str] = []

        def add(tag: str, rule_id: str) -> None:
            if tag not in tags:
                tags.append(tag)
            if rule_id not in matched:
                matched.append(rule_id)

        if item.location in self.catalog["user_controlled_locations"]:
            add("USER_CONTROLLED", "location.user_controlled")
        name = _canonical(item.name)
        compact = name.replace("_", "")
        for rule in self.catalog["name_rules"]:
            if any(
                name == _canonical(value)
                or compact == _canonical(value).replace("_", "")
                for value in rule["names"]
            ):
                add(rule["tag"], rule["rule_id"])
        for rule in self.catalog["suffix_rules"]:
            if any(
                name.endswith(value) and name != value[1:] for value in rule["suffixes"]
            ):
                add(rule["tag"], rule["rule_id"])
        if item.sensitivity == "NORMAL" and item.value_state == "PRESENT":
            value = (item.value or "").strip()
            if _value_is_url(value):
                add("URL_LIKE", "value.http_url")
            elif _value_is_host(value):
                add("HOST_LIKE", "value.host")
        return InputSemantic(
            input=InputReference(item.name, item.location, item.occurrence, item.path),
            tags=tuple(tags),
            matched_rule_ids=tuple(matched),
        )

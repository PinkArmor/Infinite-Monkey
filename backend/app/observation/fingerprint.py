"""Declarative fingerprint rules with deterministic confidence and provenance."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from app.observation.models import (
    BodySegment,
    TargetObservation,
    TechnologyConclusion,
    TechnologyEvidence,
    TechnologyFingerprintResult,
    TechnologyProvenance,
)

_SOURCES = {
    "REQUEST_HEADER",
    "RESPONSE_HEADER",
    "REQUEST_COOKIE",
    "RESPONSE_COOKIE",
    "REQUEST_PATH",
    "RESPONSE_BODY",
}
_MATCHERS = {
    "CASE_INSENSITIVE_EQUALS",
    "CASE_INSENSITIVE_PREFIX",
    "CASE_INSENSITIVE_CONTAINS",
    "CONTAINS",
    "REGEX",
    "HEADER_PRESENT",
    "WORDPRESS_META_GENERATOR",
    "ASP_NET_WEBFORMS_MARKERS",
}
_STRENGTH = {"WEAK": 1, "MEDIUM": 2, "STRONG": 3, "EXPLICIT": 4}
_CONFIDENCE = {"POSSIBLE": 1, "PROBABLE": 2, "HIGH": 3}
_CATEGORIES = {
    "RUNTIME",
    "BACKEND_FRAMEWORK",
    "FRONTEND_FRAMEWORK",
    "FULLSTACK_FRAMEWORK",
    "APPLICATION_SERVER",
    "WEB_SERVER",
    "REVERSE_PROXY",
    "CDN_WAF",
    "HOSTING_PLATFORM",
    "CMS",
    "DATABASE",
}
_RELATION_TYPES = {"REQUIRES", "BUILT_ON", "IMPLIES_ECOSYSTEM", "USES_FRAMEWORK"}
_WORDPRESS_META = re.compile(
    r"(?is)<meta\b"
    r"(?=[^>]*\bname\s*=\s*['\"]?generator\b)"
    r"(?=[^>]*\bcontent\s*=\s*['\"]?wordpress\b)[^>]*>"
)
_WEBFORMS_VIEW = re.compile(r"(?is)<input\b[^>]*\bname\s*=\s*['\"]?__VIEWSTATE\b[^>]*>")
_WEBFORMS_EVENT = re.compile(
    r"(?is)<input\b[^>]*\bname\s*=\s*['\"]?__EVENTVALIDATION\b[^>]*>"
)


@dataclass(frozen=True)
class MatchSpan:
    offset: int
    length: int


def _webforms_spans(text: str) -> dict[str, MatchSpan]:
    found = {}
    for marker, pattern in (
        ("__VIEWSTATE", _WEBFORMS_VIEW),
        ("__EVENTVALIDATION", _WEBFORMS_EVENT),
    ):
        match = pattern.search(text)
        if match:
            offset = match.start() + match.group(0).upper().find(marker)
            found[marker] = MatchSpan(offset, len(marker))
    return found


def _validate_catalog(catalog: dict[str, Any]) -> None:
    if catalog.get("version") != 1:
        raise ValueError("Unsupported fingerprint catalog version")
    if not isinstance(catalog.get("rules"), list) or not isinstance(
        catalog.get("relations"), list
    ):
        raise ValueError("Fingerprint catalog needs rule and relation lists")
    ids: set[str] = set()
    for rule in catalog["rules"]:
        required = {
            "rule_id",
            "technology",
            "category",
            "source",
            "matcher",
            "strength",
            "evidence_group",
        }
        if not isinstance(rule, dict) or not required <= rule.keys():
            raise ValueError("Fingerprint rule is incomplete")
        if rule["rule_id"] in ids:
            raise ValueError(f"Duplicate fingerprint rule: {rule['rule_id']}")
        ids.add(rule["rule_id"])
        if any(
            not isinstance(rule[key], str) or not rule[key]
            for key in (
                "rule_id",
                "technology",
                "category",
                "source",
                "strength",
                "evidence_group",
            )
        ):
            raise ValueError("Fingerprint rule has an empty identifier or field")
        matcher = rule["matcher"]
        if not isinstance(matcher, dict) or matcher.get("type") not in _MATCHERS:
            raise ValueError(f"Unknown matcher in {rule['rule_id']}")
        if matcher["type"] not in {
            "HEADER_PRESENT",
            "WORDPRESS_META_GENERATOR",
            "ASP_NET_WEBFORMS_MARKERS",
        } and (not isinstance(matcher.get("value"), str) or not matcher["value"]):
            raise ValueError(f"Missing matcher value in {rule['rule_id']}")
        if matcher["type"] == "REGEX":
            try:
                compiled = re.compile(matcher["value"])
            except re.error as exc:
                raise ValueError(f"Invalid regex in {rule['rule_id']}") from exc
            if compiled.search("") is not None:
                raise ValueError(f"Zero-length regex in {rule['rule_id']}")
        version_pattern = rule.get("version_pattern")
        if version_pattern is not None:
            if not isinstance(version_pattern, str) or len(version_pattern) > 256:
                raise ValueError(f"Invalid version pattern in {rule['rule_id']}")
            try:
                version_regex = re.compile(version_pattern)
            except re.error as exc:
                raise ValueError(
                    f"Invalid version pattern in {rule['rule_id']}"
                ) from exc
            if "version" not in version_regex.groupindex:
                raise ValueError(
                    f"Version pattern needs a version group: {rule['rule_id']}"
                )
            if rule["source"] not in {"RESPONSE_HEADER", "RESPONSE_BODY"}:
                raise ValueError(f"Version needs response evidence: {rule['rule_id']}")
        if (
            rule["source"] not in _SOURCES
            or rule["category"] not in _CATEGORIES
            or rule["strength"] not in _STRENGTH
        ):
            raise ValueError(f"Unknown source/category/strength in {rule['rule_id']}")
        if rule["source"].endswith("HEADER") and not isinstance(
            rule.get("locator"), str
        ):
            raise ValueError(f"Header rule needs locator: {rule['rule_id']}")
        if matcher["type"] == "HEADER_PRESENT" and not rule["source"].endswith(
            "HEADER"
        ):
            raise ValueError(
                f"Header-present matcher on non-header source: {rule['rule_id']}"
            )
        if (
            matcher["type"] in {"WORDPRESS_META_GENERATOR", "ASP_NET_WEBFORMS_MARKERS"}
            and rule["source"] != "RESPONSE_BODY"
        ):
            raise ValueError(f"Body matcher on non-body source: {rule['rule_id']}")
        if "media_types" in rule and (
            rule["source"] != "RESPONSE_BODY"
            or not isinstance(rule["media_types"], list)
            or not all(
                isinstance(value, str) and value for value in rule["media_types"]
            )
        ):
            raise ValueError(f"Invalid media types in {rule['rule_id']}")
    for relation in catalog["relations"]:
        required = {
            "rule_id",
            "source_technology",
            "source_category",
            "technology",
            "category",
            "relation_type",
        }
        if not isinstance(relation, dict) or not required <= relation.keys():
            raise ValueError("Technology relation is incomplete")
        if (
            relation["rule_id"] in ids
            or relation["category"] not in _CATEGORIES
            or relation["source_category"] not in _CATEGORIES
            or relation["relation_type"] not in _RELATION_TYPES
        ):
            raise ValueError("Duplicate or invalid technology relation")
        ids.add(relation["rule_id"])


def _match(text: str, matcher: dict[str, str]) -> tuple[MatchSpan, ...] | None:
    kind = matcher["type"]
    if kind == "HEADER_PRESENT":
        return (MatchSpan(0, 0),)
    if kind == "WORDPRESS_META_GENERATOR":
        match = _WORDPRESS_META.search(text)
        return (
            (MatchSpan(match.start(), match.end() - match.start()),) if match else None
        )
    if kind == "ASP_NET_WEBFORMS_MARKERS":
        spans = _webforms_spans(text)
        return tuple(spans.values()) if len(spans) == 2 else None
    if kind == "REGEX":
        match = re.search(matcher["value"], text)
        return (
            (MatchSpan(match.start(), match.end() - match.start()),) if match else None
        )
    value = matcher["value"]
    if kind.startswith("CASE_INSENSITIVE_"):
        text, value = text.lower(), value.lower()
    if kind.endswith("EQUALS"):
        return (MatchSpan(0, len(text)),) if text == value else None
    if kind.endswith("PREFIX"):
        return (MatchSpan(0, len(value)),) if text.startswith(value) else None
    offset = text.find(value)
    return (MatchSpan(offset, len(value)),) if offset >= 0 else None


def _evidence_for(
    rule: dict[str, Any], observation: TargetObservation
) -> TechnologyEvidence | None:
    source = rule["source"]
    matcher = rule["matcher"]
    if source.endswith("HEADER"):
        headers = (
            observation.request.headers
            if source == "REQUEST_HEADER"
            else observation.response.headers
        )
        for header in headers:
            if header.name.lower() != rule["locator"].lower():
                continue
            if _match(header.value or "", matcher) is not None:
                excerpt = (
                    "<present>"
                    if matcher["type"] == "HEADER_PRESENT"
                    else (header.value or "")[:120]
                )
                return _make_evidence(
                    rule, header.name, excerpt, version_subject=header.value
                )
        return None
    if source.endswith("COOKIE"):
        cookies = (
            observation.request.cookies
            if source == "REQUEST_COOKIE"
            else observation.response.cookies
        )
        for cookie in cookies:
            if _match(cookie.name, matcher) is not None:
                return _make_evidence(rule, cookie.name, f"{cookie.name}=<REDACTED>")
        return None
    if source == "REQUEST_PATH":
        match = _match(observation.request.path, matcher)
        return (
            _make_evidence(rule, "request.path", observation.request.path[:120])
            if match
            else None
        )
    if source == "RESPONSE_BODY":
        if (
            rule.get("media_types")
            and observation.response.content_type not in rule["media_types"]
        ):
            return None
        segments = observation.response.body_scan.segments
        if matcher["type"] == "ASP_NET_WEBFORMS_MARKERS":
            found: dict[str, tuple[BodySegment, MatchSpan]] = {}
            for segment in segments:
                for marker, span in _webforms_spans(segment.text).items():
                    found.setdefault(marker, (segment, span))
            if len(found) == 2:
                return _body_evidence(rule, tuple(found.values()))
            return None
        for segment in segments:
            result = _match(segment.text, matcher)
            if result is not None:
                return _body_evidence(rule, tuple((segment, span) for span in result))
    return None


def _evidences_for(
    rule: dict[str, Any], observation: TargetObservation
) -> tuple[tuple[TechnologyEvidence, ...], bool]:
    first = _evidence_for(rule, observation)
    if first is None:
        return (), False
    if rule["source"] != "RESPONSE_HEADER" or "version_pattern" not in rule:
        return (first,), False
    # Preserve repeated version-bearing headers so conflicts are not silently lost.
    found = []
    for header in observation.response.headers:
        if header.name.lower() != rule["locator"].lower():
            continue
        if _match(header.value or "", rule["matcher"]) is None:
            continue
        if len(found) >= 16:
            return tuple(found), True
        excerpt = (
            "<present>"
            if rule["matcher"]["type"] == "HEADER_PRESENT"
            else (header.value or "")[:120]
        )
        locator = header.name if not found else f"{header.name}[{len(found) + 1}]"
        found.append(
            _make_evidence(rule, locator, excerpt, version_subject=header.value)
        )
    return tuple(found), False


def _make_evidence(
    rule: dict[str, Any],
    locator: str,
    excerpt: str,
    locators: tuple[str, ...] | None = None,
    version_subject: str | None = None,
) -> TechnologyEvidence:
    observed_version = None
    if version_subject is not None and "version_pattern" in rule:
        match = re.search(rule["version_pattern"], version_subject)
        if match:
            candidate = match.group("version")
            next_char = version_subject[match.end("version") : match.end("version") + 1]
            if (
                candidate
                and len(candidate) <= 48
                and not re.fullmatch(r"[A-Za-z0-9._+~-]", next_char)
                and re.fullmatch(r"[0-9][A-Za-z0-9._+~-]*", candidate)
            ):
                observed_version = candidate
    return TechnologyEvidence(
        rule_id=rule["rule_id"],
        source=rule["source"],
        locator=locator,
        matched_excerpt=excerpt,
        technology=rule["technology"],
        category=rule["category"],
        strength=rule["strength"],
        evidence_group=rule["evidence_group"],
        locators=locators or (locator,),
        observed_version=observed_version,
    )


def _body_evidence(
    rule: dict[str, Any], matches: tuple[tuple[BodySegment, MatchSpan], ...]
) -> TechnologyEvidence:
    locators = tuple(
        f"response.body[{start}:{start + span.length}]"
        for segment, span in matches
        for start in (segment.start + span.offset,)
    )
    if len(matches) == 1:
        segment, span = matches[0]
        excerpt = segment.text[
            max(0, span.offset - 40) : span.offset + min(span.length, 40) + 40
        ][:120]
    else:
        excerpt = " + ".join(
            segment.text[span.offset : span.offset + span.length]
            for segment, span in matches
        )[:120]
    version_subject = (
        matches[0][0].text[
            matches[0][1].offset : matches[0][1].offset + matches[0][1].length
        ]
        if len(matches) == 1
        else None
    )
    return _make_evidence(rule, locators[0], excerpt, locators, version_subject)


def _confidence(items: list[TechnologyEvidence]) -> str:
    unique: dict[str, TechnologyEvidence] = {}
    for item in items:
        current = unique.get(item.evidence_group)
        if current is None or _STRENGTH[item.strength] > _STRENGTH[current.strength]:
            unique[item.evidence_group] = item
    evidence = list(unique.values())
    server = [item for item in evidence if not item.source.startswith("REQUEST_")]
    if not server:
        return "POSSIBLE"
    if any(item.strength == "EXPLICIT" for item in server):
        return "HIGH"
    strongest = max(_STRENGTH[item.strength] for item in evidence)
    if len(evidence) >= 2 and strongest >= _STRENGTH["STRONG"]:
        return "HIGH"
    if len(evidence) >= 2 and sum(item.strength == "MEDIUM" for item in evidence) >= 2:
        return "PROBABLE"
    if strongest >= _STRENGTH["STRONG"]:
        return "PROBABLE"
    return "POSSIBLE"


class TechnologyFingerprintEngine:
    def __init__(self, catalog_path: Path | None = None):
        path = catalog_path or Path(__file__).with_name("fingerprint_rules.json")
        self.catalog = json.loads(path.read_text(encoding="utf-8"))
        _validate_catalog(self.catalog)

    def fingerprint(
        self, observation: TargetObservation
    ) -> TechnologyFingerprintResult:
        found_evidence = []
        truncated_versions = set()
        for rule in self.catalog["rules"]:
            items, truncated = _evidences_for(rule, observation)
            found_evidence.extend(items)
            if truncated:
                truncated_versions.add((rule["technology"], rule["category"]))
        evidence = tuple(found_evidence)
        grouped: dict[tuple[str, str], list[TechnologyEvidence]] = defaultdict(list)
        for item in evidence:
            grouped[(item.technology, item.category)].append(item)
        direct = {}
        for (technology, category), items in sorted(grouped.items()):
            confidence = _confidence(items)
            versions = {
                item.observed_version for item in items if item.observed_version
            }
            version = next(iter(versions)) if len(versions) == 1 else None
            version_state = (
                "CONFLICT"
                if len(versions) > 1
                else "OBSERVED"
                if versions
                else "UNKNOWN"
            )
            if (technology, category) in truncated_versions:
                version = None
                version_state = "UNKNOWN"
            direct[(technology, category)] = TechnologyConclusion(
                technology=technology,
                category=category,
                confidence=confidence,
                provenance=(
                    TechnologyProvenance(type="DIRECT_EVIDENCE", confidence=confidence),
                ),
                evidence_rule_ids=tuple(dict.fromkeys(item.rule_id for item in items)),
                version=version,
                version_state=version_state,
                version_evidence_rule_ids=tuple(
                    dict.fromkeys(
                        item.rule_id for item in items if item.observed_version
                    )
                ),
            )
        conclusions = dict(direct)
        for relation in self.catalog["relations"]:
            source_key = (relation["source_technology"], relation["source_category"])
            target_key = (relation["technology"], relation["category"])
            source = direct.get(source_key)  # One hop: derived claims never propagate.
            if source is None:
                continue
            support = TechnologyProvenance(
                type="DERIVED_RELATION",
                confidence=source.confidence,
                rule_id=relation["rule_id"],
                source_technology=source.technology,
            )
            target = conclusions.get(target_key)
            if target is None:
                conclusions[target_key] = TechnologyConclusion(
                    technology=relation["technology"],
                    category=relation["category"],
                    confidence=source.confidence,
                    provenance=(support,),
                    evidence_rule_ids=(),
                )
            else:
                confidence = max(
                    (target.confidence, source.confidence),
                    key=_CONFIDENCE.__getitem__,
                )
                conclusions[target_key] = replace(
                    target,
                    confidence=confidence,
                    provenance=(*target.provenance, support),
                )
        server_values = {
            header.value
            for header in observation.response.headers
            if header.name.lower() == "server" and header.value
        }
        warnings = (
            ("conflicting_response_server_headers",) if len(server_values) > 1 else ()
        ) + tuple(
            f"version_evidence_truncated:{technology}"
            for technology, _ in sorted(truncated_versions)
        )
        return TechnologyFingerprintResult(
            evidence=evidence,
            conclusions=tuple(conclusions[key] for key in sorted(conclusions)),
            warnings=warnings,
        )

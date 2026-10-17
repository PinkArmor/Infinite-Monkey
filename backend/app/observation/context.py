from dataclasses import asdict, replace

from app.classification.input_semantics import InputSemanticClassifier
from app.classification.vulnerability_candidates import VulnerabilityCandidateEngine
from app.correlation.reflection import InputResponseCorrelator
from app.domain.models.http_transaction import HttpTransaction
from app.observation.builder import TargetObservationBuilder
from app.observation.fingerprint import TechnologyFingerprintEngine
from app.observation.models import (
    AnalysisContextPreview,
    HttpEvidencePreview,
    PreviewListCoverage,
)
from app.observation.secrets import SecretRedactor

EXCERPT_LIMIT_CHARS = 2048
MAX_INPUT_VALUE_CHARS = 512
MAX_HEADER_VALUE_CHARS = 512
MAX_URL_CHARS = 2048
MAX_NAME_CHARS = 256
MAX_PATH_CHARS = 1024
MAX_EVIDENCE_EXCERPT_CHARS = 120
MAX_HEADERS = 64
MAX_COOKIES = 64
MAX_INPUTS = 128
MAX_TECH_EVIDENCE = 128
MAX_TECH_CONCLUSIONS = 64
MAX_SEMANTICS = 128
MAX_CANDIDATES = 256
MAX_CORRELATIONS = 128
MAX_REFLECTIONS = 256
MAX_WARNINGS = 64


def _clip(value: str | None, limit: int, label: str, truncated: set[str]) -> str | None:
    if value is not None and len(value) > limit:
        truncated.add(label)
        return value[:limit]
    return value


def _take(items, limit: int, label: str, coverage: dict):
    count = len(items)
    emitted = min(count, limit)
    coverage[label] = PreviewListCoverage(count, emitted, count > limit)
    return items[:limit]


def _bounded_observation(observation, coverage: dict, truncated: set[str]) -> dict:
    payload = asdict(observation)
    request = payload["request"]
    response = payload["response"]
    request["method"] = _clip(request["method"], 32, "request.method", truncated)
    request["host"] = _clip(request["host"], MAX_NAME_CHARS, "request.host", truncated)
    request["path"] = _clip(request["path"], MAX_PATH_CHARS, "request.path", truncated)
    request["url"] = _clip(request["url"], MAX_URL_CHARS, "request.url", truncated)
    request["body_media_type"] = _clip(
        request["body_media_type"],
        MAX_HEADER_VALUE_CHARS,
        "request.body_media_type",
        truncated,
    )
    response["content_type"] = _clip(
        response["content_type"],
        MAX_HEADER_VALUE_CHARS,
        "response.content_type",
        truncated,
    )
    for side in ("request", "response"):
        item = payload[side]
        item["headers"] = _take(
            item["headers"], MAX_HEADERS, f"{side}.headers", coverage
        )
        for header in item["headers"]:
            header["name"] = _clip(
                header["name"], MAX_NAME_CHARS, f"{side}.headers.name", truncated
            )
            header["value"] = _clip(
                header["value"],
                MAX_HEADER_VALUE_CHARS,
                f"{side}.headers.value",
                truncated,
            )
        item["cookies"] = _take(
            item["cookies"], MAX_COOKIES, f"{side}.cookies", coverage
        )
        for cookie in item["cookies"]:
            cookie["name"] = _clip(
                cookie["name"], MAX_NAME_CHARS, f"{side}.cookies.name", truncated
            )
    request["inputs"] = _take(request["inputs"], MAX_INPUTS, "request.inputs", coverage)
    for entry in request["inputs"]:
        entry["name"] = _clip(
            entry["name"], MAX_NAME_CHARS, "request.inputs.name", truncated
        )
        entry["path"] = _clip(
            entry["path"], MAX_PATH_CHARS, "request.inputs.path", truncated
        )
        entry["value"] = _clip(
            entry["value"], MAX_INPUT_VALUE_CHARS, "request.inputs.value", truncated
        )
    payload["warnings"] = _take(
        payload["warnings"], MAX_WARNINGS, "observation.warnings", coverage
    )
    payload["warnings"] = tuple(
        _clip(value, MAX_HEADER_VALUE_CHARS, "observation.warnings", truncated)
        for value in payload["warnings"]
    )
    for segment in response["body_scan"]["segments"]:
        segment.pop("text")
    return payload


def _bounded_technology(technology, coverage: dict, truncated: set[str]):
    evidences = _take(
        technology.evidence, MAX_TECH_EVIDENCE, "technology.evidence", coverage
    )
    evidences = tuple(
        replace(
            item,
            locator=_clip(
                item.locator, MAX_PATH_CHARS, "technology.evidence.locator", truncated
            ),
            locators=tuple(
                _clip(value, MAX_PATH_CHARS, "technology.evidence.locators", truncated)
                for value in item.locators[:4]
            ),
            matched_excerpt=_clip(
                item.matched_excerpt,
                MAX_EVIDENCE_EXCERPT_CHARS,
                "technology.evidence.matched_excerpt",
                truncated,
            ),
        )
        for item in evidences
    )
    conclusions = _take(
        technology.conclusions,
        MAX_TECH_CONCLUSIONS,
        "technology.conclusions",
        coverage,
    )
    warnings = _take(technology.warnings, MAX_WARNINGS, "technology.warnings", coverage)
    return replace(
        technology,
        evidence=evidences,
        conclusions=tuple(conclusions),
        warnings=tuple(
            _clip(value, MAX_HEADER_VALUE_CHARS, "technology.warnings", truncated)
            for value in warnings
        ),
    )


def _bounded_candidates(candidates, coverage: dict, truncated: set[str]):
    semantics = _take(
        candidates.semantics, MAX_SEMANTICS, "candidates.semantics", coverage
    )
    visible_refs = {item.input for item in semantics}

    def bounded_reference(reference):
        return replace(
            reference,
            name=_clip(
                reference.name, MAX_NAME_CHARS, "candidates.input.name", truncated
            ),
            path=_clip(
                reference.path, MAX_PATH_CHARS, "candidates.input.path", truncated
            ),
        )

    bounded_semantics = tuple(
        replace(
            item,
            input=bounded_reference(item.input),
            matched_rule_ids=tuple(
                _clip(rule_id, MAX_NAME_CHARS, "candidates.rule_id", truncated)
                for rule_id in item.matched_rule_ids
            ),
        )
        for item in semantics
    )
    eligible = [item for item in candidates.candidates if item.input in visible_refs]
    chosen = eligible[:MAX_CANDIDATES]
    coverage["candidates.candidates"] = PreviewListCoverage(
        len(candidates.candidates),
        len(chosen),
        len(chosen) < len(candidates.candidates),
    )
    bounded_items = tuple(
        replace(
            item,
            input=bounded_reference(item.input),
            matched_rule_ids=tuple(
                _clip(rule_id, MAX_NAME_CHARS, "candidates.rule_id", truncated)
                for rule_id in item.matched_rule_ids
            ),
            reasons=tuple(
                _clip(reason, MAX_HEADER_VALUE_CHARS, "candidates.reason", truncated)
                for reason in item.reasons
            ),
        )
        for item in chosen
    )
    warnings = _take(candidates.warnings, MAX_WARNINGS, "candidates.warnings", coverage)
    return replace(
        candidates,
        semantics=bounded_semantics,
        candidates=bounded_items,
        warnings=tuple(
            _clip(value, MAX_HEADER_VALUE_CHARS, "candidates.warnings", truncated)
            for value in warnings
        ),
    )


def _bounded_correlations(correlations, coverage: dict, truncated: set[str]):
    chosen = _take(
        correlations.correlations,
        MAX_CORRELATIONS,
        "correlations.correlations",
        coverage,
    )
    original_occurrences = sum(
        len(item.occurrences) for item in correlations.correlations
    )
    remaining = MAX_REFLECTIONS
    bounded = []
    for item in chosen:
        occurrences = item.occurrences[:remaining]
        remaining -= len(occurrences)
        bounded.append(
            replace(
                item,
                input=replace(
                    item.input,
                    name=_clip(
                        item.input.name,
                        MAX_NAME_CHARS,
                        "correlations.input.name",
                        truncated,
                    ),
                    path=_clip(
                        item.input.path,
                        MAX_PATH_CHARS,
                        "correlations.input.path",
                        truncated,
                    ),
                ),
                occurrences=tuple(
                    replace(
                        occurrence,
                        excerpt=_clip(
                            occurrence.excerpt,
                            160,
                            "correlations.occurrence.excerpt",
                            truncated,
                        ),
                    )
                    for occurrence in occurrences
                ),
                warnings=tuple(
                    _clip(
                        warning,
                        MAX_HEADER_VALUE_CHARS,
                        "correlations.input.warnings",
                        truncated,
                    )
                    for warning in item.warnings[:MAX_WARNINGS]
                ),
            )
        )
    emitted_occurrences = MAX_REFLECTIONS - remaining
    coverage["correlations.occurrences"] = PreviewListCoverage(
        original_occurrences,
        emitted_occurrences,
        emitted_occurrences < original_occurrences,
    )
    warnings = _take(
        correlations.warnings, MAX_WARNINGS, "correlations.warnings", coverage
    )
    return replace(
        correlations,
        correlations=tuple(bounded),
        warnings=tuple(
            _clip(
                warning,
                MAX_HEADER_VALUE_CHARS,
                "correlations.warnings",
                truncated,
            )
            for warning in warnings
        ),
    )


def build_analysis_context_preview(
    transaction: HttpTransaction,
) -> AnalysisContextPreview:
    observation = TargetObservationBuilder().build(transaction)
    technology = TechnologyFingerprintEngine().fingerprint(observation)
    semantics = InputSemanticClassifier().classify(observation)
    correlations = InputResponseCorrelator().correlate(observation)
    candidates = VulnerabilityCandidateEngine().generate(
        observation, semantics, correlations
    )
    redactor = SecretRedactor(transaction)
    request = observation.request
    coverage: dict[str, PreviewListCoverage] = {}
    truncated: set[str] = set()
    observation_payload = _bounded_observation(observation, coverage, truncated)
    technology_payload = _bounded_technology(technology, coverage, truncated)
    correlation_payload = _bounded_correlations(correlations, coverage, truncated)
    candidate_payload = _bounded_candidates(candidates, coverage, truncated)
    header_lines = [
        f"{header['name']}: {header['value']}"
        for header in observation_payload["request"]["headers"]
    ]
    body_excerpt = (
        redactor.mask(transaction.request.body or "")
        if request.input_coverage == "COMPLETE"
        else "<REQUEST_BODY_INPUTS_NOT_FULLY_EXTRACTED>"
    )
    request_text = "\n".join(
        [
            (
                f"{observation_payload['request']['method']} "
                f"{observation_payload['request']['url']}"
            ),
            *header_lines,
            "",
            body_excerpt,
        ]
    )
    request_excerpt = request_text[:EXCERPT_LIMIT_CHARS]
    segments = observation.response.body_scan.segments
    if len(segments) == 2:
        separator = "\n<UNSCANNED_BODY_REGION>\n"
        side_limit = (EXCERPT_LIMIT_CHARS - len(separator)) // 2
        response_excerpt = (
            segments[0].text[:side_limit] + separator + segments[1].text[-side_limit:]
        )
    else:
        response_excerpt = segments[0].text[:EXCERPT_LIMIT_CHARS] if segments else ""
    return AnalysisContextPreview(
        observation=observation_payload,
        technology=technology_payload,
        correlations=correlation_payload,
        candidates=candidate_payload,
        http_evidence=HttpEvidencePreview(
            request_excerpt=request_excerpt,
            response_excerpt=response_excerpt,
            request_excerpt_truncated=len(request_text) > EXCERPT_LIMIT_CHARS,
            response_excerpt_truncated=(
                observation.response.body_scan.original_length_chars
                > len(response_excerpt)
            ),
        ),
        preview_lists=coverage,
        preview_truncated_fields=tuple(sorted(truncated)),
    )

"""Passive, deterministic routing hints; never a vulnerability verdict."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from app.classification.input_semantics import SEMANTIC_TAGS, InputSemanticClassifier
from app.correlation.reflection import InputResponseCorrelator
from app.domain.models.bug_boundary import (
    BackendCapabilities,
    BoundaryActions,
    BoundaryEvidence,
    BugBoundary,
    BugTriageRequest,
    FamilyCapability,
    ReviewHint,
    TriageAction,
    TriageResponse,
)
from app.observation.builder import TargetObservationBuilder
from app.observation.fingerprint import TechnologyFingerprintEngine
from app.observation.technology_summary import (
    MAX_RESPONSE_TECHNOLOGIES,
    summarize_http_metadata,
    summarize_technologies,
)
from app.rag.context_access_query import extract_context_access_signals
from app.rag.jwt_oauth_query import extract_jwt_locations, extract_oauth_params
from app.services.http_normalizer import header_entries
from app.services.ssti_signals import suggest_opened_family, technology_hint

_DOMAINS = {"injection", "authentication", "authorization"}
_STATUSES = {"supported_now", "triage_only", "planned", "future"}
_MAX_EVIDENCE = 12


def _catalog(path: Path) -> tuple[dict, ...]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("version") != 1 or not isinstance(payload.get("families"), list):
        raise ValueError("Invalid Bug Boundary catalog")
    ids = set()
    for rule in payload["families"]:
        if not isinstance(rule, dict):
            raise ValueError("Invalid Bug Boundary rule")
        rule_id = rule.get("rule_id")
        if (
            not isinstance(rule_id, str)
            or not rule_id
            or rule_id in ids
            or rule.get("domain") not in _DOMAINS
            or rule.get("support_status") not in _STATUSES
            or rule.get("kind")
            not in {
                "correlation",
                "semantic",
                "path",
                "body_signature",
                "jwt_oauth",
                "context_access_control",
            }
            or rule.get("confidence") not in {"low", "medium", "high"}
            or rule.get("action") not in {"run_xss_analysis", "review_hint"}
            or not isinstance(rule.get("family"), str)
            or not rule["family"]
            or not isinstance(rule.get("reason"), str)
            or not rule["reason"]
        ):
            raise ValueError(f"Invalid Bug Boundary rule: {rule_id}")
        ids.add(rule_id)
        if rule["action"] == "run_xss_analysis" and (
            rule["kind"] != "correlation"
            or rule["family"] != "xss"
            or rule["support_status"] != "supported_now"
        ):
            raise ValueError(f"Invalid active action in {rule_id}")
        if rule["kind"] == "correlation" and rule["action"] != "run_xss_analysis":
            raise ValueError(f"Correlation rule needs an active action: {rule_id}")
        if rule["kind"] == "correlation" and (
            not isinstance(rule.get("allowed_locations"), list)
            or not set(rule["allowed_locations"]) <= {"QUERY", "FORM", "JSON", "PATH"}
            or not isinstance(rule.get("allowed_contexts"), list)
            or not set(rule["allowed_contexts"])
            <= {"HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT", "URL", "UNKNOWN"}
            or rule.get("require_complete_scan") is not True
            or rule.get("require_unambiguous") is not True
            or not isinstance(rule.get("max_observed_occurrences"), int)
            or not 1 <= rule["max_observed_occurrences"] <= 32
            or not isinstance(rule.get("max_evidence"), int)
            or not 1 <= rule["max_evidence"] <= _MAX_EVIDENCE
        ):
            raise ValueError(f"Invalid correlation policy in {rule_id}")
        for field in ("semantic_tags", "path_semantic_tags"):
            if field in rule and (
                not isinstance(rule[field], list)
                or not set(rule[field]) <= SEMANTIC_TAGS
            ):
                raise ValueError(f"Invalid {field}: {rule_id}")
        for field in ("path_segments", "input_names"):
            if field in rule and (
                not isinstance(rule[field], list)
                or not all(isinstance(value, str) and value for value in rule[field])
            ):
                raise ValueError(f"Invalid {field}: {rule_id}")
    return tuple(payload["families"])


class BugBoundaryService:
    def __init__(self, catalog_path: Path | None = None):
        self.rules = _catalog(
            catalog_path or Path(__file__).with_name("bug_boundary_rule_catalog.json")
        )
        self.builder = TargetObservationBuilder()
        self.fingerprints = TechnologyFingerprintEngine()
        self.semantics = InputSemanticClassifier()
        self.correlator = InputResponseCorrelator()

    def triage(
        self, transaction: BugTriageRequest, analyzer_mode: str = "unknown"
    ) -> TriageResponse:
        observation = self.builder.build(transaction)
        fingerprints = self.fingerprints.fingerprint(observation)
        semantics = self.semantics.classify(observation)
        correlations = (
            self.correlator.correlate(observation)
            if transaction.response is not None
            else None
        )
        evidence: list[BoundaryEvidence] = []
        hints: list[ReviewHint] = []
        xss_ids: list[str] = []
        semantic_by_input = {item.input: item for item in semantics.semantics}
        try:
            path = urlsplit(transaction.request.url).path.lower()
        except ValueError:
            path = ""
        segments = set(path.strip("/").split("/"))

        def add_evidence(source: str, description: str) -> str | None:
            if len(evidence) >= _MAX_EVIDENCE:
                return None
            identifier = f"b{len(evidence) + 1}"
            evidence.append(
                BoundaryEvidence(id=identifier, source=source, description=description)
            )
            return identifier

        for rule in self.rules:
            if rule["kind"] == "correlation":
                if correlations is None or (
                    rule["require_complete_scan"]
                    and observation.response.body_scan.status != "COMPLETE"
                ):
                    continue
                for correlation in correlations.correlations:
                    ref = correlation.input
                    semantic = semantic_by_input.get(ref)
                    if (
                        ref.location not in rule["allowed_locations"]
                        or (
                            rule["require_unambiguous"]
                            and correlation.resolution != "UNAMBIGUOUS"
                        )
                        or correlation.truncated
                        or correlation.observed_in_scanned_regions
                        > rule["max_observed_occurrences"]
                        or (
                            ref.location == "PATH"
                            and (
                                semantic is None
                                or not set(semantic.tags).intersection(
                                    rule["path_semantic_tags"]
                                )
                            )
                        )
                    ):
                        continue
                    for occurrence in correlation.occurrences:
                        if (
                            occurrence.significance != "MEANINGFUL"
                            or occurrence.context not in rule["allowed_contexts"]
                        ):
                            continue
                        input_name = ref.name[:64]
                        description = (
                            f"Input {ref.location.lower()}:{input_name!r} "
                            f"occurrence={ref.occurrence} "
                            f"matched {occurrence.match_type} "
                            f"in {occurrence.context} at characters "
                            f"{occurrence.response_offset_start}-"
                            f"{occurrence.response_offset_end}."
                        )
                        identifier = add_evidence(
                            "response.body",
                            description,
                        )
                        if identifier is not None:
                            xss_ids.append(identifier)
                        if len(xss_ids) >= rule["max_evidence"]:
                            break
                    if len(xss_ids) >= rule["max_evidence"]:
                        break
                if xss_ids:
                    hints.append(
                        ReviewHint(
                            rule_id=rule["rule_id"],
                            domain=rule["domain"],
                            family=rule["family"],
                            confidence=rule["confidence"],
                            support_status=rule["support_status"],
                            reason=rule["reason"],
                            evidence_ids=xss_ids,
                        )
                    )
                continue
            if rule["kind"] == "body_signature":
                body = transaction.request.body or ""
                content_types = {
                    item.value.split(";", 1)[0].strip().lower()
                    for item in header_entries(transaction.request)
                    if item.name.lower() == "content-type"
                }
                xml_media_type = len(content_types) == 1 and (
                    next(iter(content_types)) in {"application/xml", "text/xml"}
                    or next(iter(content_types)).endswith("+xml")
                )
                xml_body = bool(
                    re.match(
                        r"\s*(?:<\?xml\b[^?]*\?>\s*)?<([A-Za-z_][\w.:-]*)(?:\s|>)",
                        body,
                    )
                    and not re.match(
                        r"\s*(?:<\?xml\b[^?]*\?>\s*)?<html(?:\s|>)", body, re.I
                    )
                )
                if not body.strip() or not (xml_media_type or xml_body):
                    continue
                identifier = add_evidence(
                    "request.body",
                    "The request body has an XML media type or XML document signature; external entity resolution is not established.",
                )
                hints.append(
                    ReviewHint(
                        rule_id=rule["rule_id"],
                        domain=rule["domain"],
                        family=rule["family"],
                        confidence=rule["confidence"],
                        support_status=rule["support_status"],
                        reason=rule["reason"],
                        evidence_ids=[identifier] if identifier else [],
                    )
                )
                continue
            if rule["kind"] == "jwt_oauth":
                jwt_locs = extract_jwt_locations(transaction)
                oauth_params = extract_oauth_params(transaction)
                strong_oauth_keys = {
                    "redirect_uri",
                    "client_id",
                    "client_secret",
                    "code_challenge",
                    "code_challenge_method",
                    "code_verifier",
                    "grant_type",
                    "response_type",
                    "id_token",
                }
                strong_paths = {"oauth", "oauth2", "authorize", "jwks"}
                matched_paths = sorted(
                    segments.intersection(rule.get("path_segments", []))
                )
                has_strong_oauth = bool(strong_oauth_keys.intersection(oauth_params))
                has_oauth_path_combo = bool(
                    matched_paths and (oauth_params or jwt_locs)
                )
                if not (
                    jwt_locs
                    or has_strong_oauth
                    or segments.intersection(strong_paths)
                    or has_oauth_path_combo
                ):
                    continue
                parts: list[str] = []
                if jwt_locs:
                    parts.append(
                        "JWT locations: "
                        + ", ".join(item.location for item in jwt_locs[:4])
                    )
                if oauth_params:
                    parts.append(
                        "OAuth parameters: " + ", ".join(sorted(oauth_params)[:5])
                    )
                if matched_paths:
                    parts.append("path segment /" + matched_paths[0])
                identifier = add_evidence(
                    "request.auth",
                    "Detected JWT/OAuth protocol signals (" + "; ".join(parts) + ").",
                )
            elif rule["kind"] == "context_access_control":
                ctx = extract_context_access_signals(transaction)
                matched_paths = sorted(
                    segments.intersection(rule.get("path_segments", []))
                )
                strong_ip_headers = [
                    h for h in ctx.provenance_headers if h not in {"referer", "origin"}
                ]
                has_strong_signal = bool(
                    ctx.override_headers
                    or matched_paths
                    or ctx.workflow_params
                    or ctx.state_params
                    or ctx.client_attr_params
                    or strong_ip_headers
                )
                if not has_strong_signal:
                    continue
                parts = []
                if matched_paths:
                    parts.append("workflow segment /" + matched_paths[0])
                ctx_params = sorted(
                    list(ctx.workflow_params)
                    + list(ctx.state_params)
                    + list(ctx.client_attr_params)
                )
                if ctx_params:
                    parts.append("context parameters: " + ", ".join(ctx_params[:4]))
                if ctx.override_headers:
                    parts.append(
                        "override headers: " + ", ".join(ctx.override_headers[:3])
                    )
                if ctx.provenance_headers:
                    parts.append(
                        "provenance headers: " + ", ".join(ctx.provenance_headers[:3])
                    )
                identifier = add_evidence(
                    "request.context",
                    "Detected context-dependent access signals ("
                    + "; ".join(parts)
                    + ").",
                )
            elif rule["kind"] == "path":
                matched = sorted(segments.intersection(rule["path_segments"]))
                if not matched:
                    continue
                identifier = add_evidence(
                    "request.url", f"Request path contains /{matched[0]} segment."
                )
            else:
                matched_semantic = next(
                    (
                        item
                        for item in semantics.semantics
                        if item.input.location in {"QUERY", "FORM", "JSON", "PATH"}
                        and set(item.tags).intersection(rule["semantic_tags"])
                        and (
                            "input_names" not in rule
                            or item.input.name.lower() in rule["input_names"]
                        )
                    ),
                    None,
                )
                if matched_semantic is None:
                    continue
                ref = matched_semantic.input
                routing_tags = sorted(
                    set(matched_semantic.tags).intersection(rule["semantic_tags"])
                )
                description = (
                    f"Input {ref.location.lower()}:{ref.name[:64]!r} "
                    f"occurrence={ref.occurrence} has routing tags "
                    f"{', '.join(routing_tags)}."
                )
                identifier = add_evidence(
                    "request.input",
                    description,
                )
            hints.append(
                ReviewHint(
                    rule_id=rule["rule_id"],
                    domain=rule["domain"],
                    family=rule["family"],
                    confidence=rule["confidence"],
                    support_status=rule["support_status"],
                    reason=rule["reason"],
                    evidence_ids=[identifier] if identifier else [],
                )
            )

        has_response = transaction.response is not None
        run_action = TriageAction(
            state="enabled" if xss_ids else "disabled",
            reason_code=(
                "xss_correlation_found"
                if xss_ids
                else "no_response"
                if not has_response
                else "weak_correlation"
            ),
            reason=(
                "A meaningful input-to-response correlation was observed."
                if xss_ids
                else "Capture a response before XSS analysis."
                if not has_response
                else "No sufficiently grounded XSS correlation was observed."
            ),
            requires_confirmation=False,
            evidence_ids=xss_ids,
        )
        override_action = TriageAction(
            state="enabled" if has_response else "disabled",
            reason_code="manual_override_available" if has_response else "no_response",
            reason=(
                "Manual XSS analysis is available for this captured response."
                if has_response
                else "Capture a response before XSS analysis."
            ),
            requires_confirmation=True,
        )
        mode = (
            analyzer_mode
            if analyzer_mode in {"rule", "mock", "llm", "llm_context", "family"}
            else "unknown"
        )
        metadata = (
            summarize_http_metadata(
                transaction,
                include_no_technology_message=not fingerprints.conclusions,
            )
            if has_response
            else ()
        )
        technologies = summarize_technologies(
            fingerprints,
            limit=max(0, MAX_RESPONSE_TECHNOLOGIES - len(metadata)),
        )
        ssti_param = any(item.family == "ssti" for item in hints)
        hint = technology_hint(transaction.response)
        suggested_family = suggest_opened_family(
            hints,
            xss_enabled=bool(xss_ids),
            ssti_param=ssti_param,
            hint=hint,
        )
        catalog = {}
        for rule in self.rules:
            catalog.setdefault(
                (rule["domain"], rule["family"]),
                FamilyCapability(
                    domain=rule["domain"],
                    family=rule["family"],
                    support_status=rule["support_status"],
                ),
            )
        return TriageResponse(
            technologies=list(technologies + metadata),
            family_catalog=list(catalog.values()),
            bug_boundary=BugBoundary(
                review_hints=hints,
                evidence=evidence,
                actions=BoundaryActions(
                    run_xss_analysis=run_action,
                    analyze_xss_anyway=override_action,
                ),
                suggested_family=suggested_family,
            ),
            backend_capabilities=BackendCapabilities(analyzer_mode=mode),
        )

"""Experimental candidate-scoped XSS analyzer; legacy LLMAnalyzer stays intact."""

import os
import time
from copy import deepcopy

from app.classification.input_semantics import InputSemanticClassifier
from app.classification.models import InputReference, VulnerabilityCandidate
from app.classification.vulnerability_candidates import VulnerabilityCandidateEngine
from app.correlation.models import InputResponseCorrelation
from app.correlation.reflection import InputResponseCorrelator, script_block_at
from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClient
from app.domain.models.analysis_outcome import AnalysisOutcome, AnalysisScope
from app.domain.models.finding import Evidence, Finding, Severity
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_context_result import XssContextAssessment
from app.observation.builder import TargetObservationBuilder
from app.observation.fingerprint import TechnologyFingerprintEngine
from app.parsers.xss_context_output_parser import XssContextOutputParser
from app.parsers.xss_structured_output_parser import XssOutputGroundingError
from app.prompts.xss_context_prompt_builder import XssContextPromptBuilder
from app.services.analysis_trace import stage_event
from app.services.response_form_inputs import (
    parameter_blocked_for_xss,
    parameter_matches_xss_rule,
    parse_response_forms,
    reflection_candidates,
)
from app.services.xss_context_finding_mapper import XssContextFindingMapper
from app.services.xss_context_input_builder import XssContextInputBuilder
from app.services.xss_hidden_parameter import (
    dom_script_finding,
    hidden_parameter_finding,
)
from app.services.xss_lab_sheet import (
    dom_sink_parameters,
    dom_source_excerpt,
    hidden_added_parameter,
)

_PRIORITY = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_LOCATION_RANK = {"QUERY": 0, "FORM": 1, "JSON": 2, "PATH": 3}


def _observed_value(observation, reference: InputReference) -> str | None:
    for item in observation.request.inputs:
        if (
            item.name == reference.name
            and item.location == reference.location
            and item.occurrence == reference.occurrence
            and item.path == reference.path
        ):
            return item.value
    return None


def _passive_review_candidate(
    candidate: VulnerabilityCandidate,
    correlation: InputResponseCorrelation,
    *,
    value: str | None,
) -> bool:
    if candidate.vulnerability != "XSS":
        return False
    if candidate.input.location not in {"QUERY", "FORM", "JSON"}:
        return False
    if (
        correlation.reflection_status != "OBSERVED_REFLECTION"
        or not correlation.occurrences
    ):
        return False
    if any(item.significance == "MEANINGFUL" for item in correlation.occurrences):
        return False
    if "xss.weak_short_review" in candidate.matched_rule_ids:
        return False
    return value is not None and len(value) >= 4


def _passive_reflection_finding(
    candidate: VulnerabilityCandidate,
    correlation: InputResponseCorrelation,
    html: str = "",
) -> Finding:
    risky_context = any(
        item.context == "JAVASCRIPT"
        or (item.context == "HTML_ATTRIBUTE" and item.subcontext != "URL")
        for item in correlation.occurrences
    )
    cited = sorted(
        correlation.occurrences,
        key=lambda item: (item.response_offset_start, item.response_offset_end),
    )[:3]
    evidence = [
        Evidence(
            location="response.body",
            description=(
                f"passive; input {candidate.input.location}:{candidate.input.name!r} "
                f"occurrence={candidate.input.occurrence}, path={candidate.input.path}; "
                f"context={item.context}, match={item.match_type}, "
                f"significance={item.significance}, character="
                f"{item.response_offset_start}-{item.response_offset_end}:\n"
                f"{_shown_excerpt(html, item)}"
            ),
        )
        for item in cited
    ]
    return Finding(
        weakness="Reflected Input Observed (Passive XSS Review)",
        cwe="CWE-79" if risky_context else None,
        severity=Severity.MEDIUM if risky_context else Severity.INFO,
        confidence=0.45 if risky_context else 0.35,
        evidence=evidence,
        explanation=(
            "The selected input was observed in the captured response, but the "
            "passive signal is weak or noisy, so Qwen was not called for this "
            "finding. This is reflection evidence only; it does not confirm browser "
            "execution. Use Active Agent or Bypass Loop when the target is authorized "
            "and the request is worth probing."
        ),
        recommendation=(
            "Review the output context and apply context-appropriate output encoding. "
            "If this is an authorized lab or target, continue with active verification "
            "to determine whether the reflection can execute."
        ),
    )


def _hidden_parameter_finding(
    transaction: HttpTransaction, observation
) -> Finding | None:
    """Name a query parameter that exists only in the response script."""
    html = transaction.response.body if transaction.response else ""
    request_names = {
        item.name
        for item in observation.request.inputs
        if item.location in {"QUERY", "FORM"}
    }
    return hidden_parameter_finding(html or "", request_names)


def _dom_url_review(transaction: HttpTransaction, observation) -> Finding | None:
    """Report a URL parameter the page script reads and writes in the browser."""
    html = transaction.response.body if transaction.response else ""
    hidden = hidden_added_parameter(html or "")
    names: list[str] = []
    for item in observation.request.inputs:
        if item.location not in {"QUERY", "FORM"}:
            continue
        if parameter_matches_xss_rule(item.name) and item.name not in names:
            names.append(item.name)
    for name in dom_sink_parameters(html or ""):
        if name not in names:
            names.append(name)
    for name in names:
        if hidden is not None and name == hidden.parameter:
            continue
        excerpt = dom_source_excerpt(html or "", name)
        if not excerpt:
            continue
        return Finding(
            weakness="DOM URL Input May Reflect",
            cwe="CWE-79",
            severity=Severity.INFO,
            confidence=0.55,
            evidence=[
                Evidence(
                    location=transaction.request.url,
                    description=(
                        f"Page script reads {name} from the URL and writes it "
                        f"in the browser:\n{excerpt}"
                    ),
                )
            ],
            explanation=(
                f"The parameter {name} is an XSS input. Its value is not "
                "required to appear in the HTTP body, because this script reads "
                f"it from the URL and writes it into the page: {excerpt}"
            ),
            recommendation=(
                "On an authorized target, probe this parameter with the active "
                "agent and confirm execution in the browser."
            ),
        )
    return None


def _response_form_review(transaction: HttpTransaction, observation) -> Finding | None:
    """Name a response form field when every request parameter is a non-XSS catalog name."""
    inputs = [
        item
        for item in observation.request.inputs
        if item.location in {"QUERY", "FORM"}
    ]
    if not inputs or any(parameter_matches_xss_rule(item.name) for item in inputs):
        return None
    if any(not parameter_blocked_for_xss(item.name) for item in inputs):
        return None
    html = transaction.response.body if transaction.response else ""
    chosen = reflection_candidates(
        parse_response_forms(html or "", transaction.request.url)
    )
    if not chosen:
        return None
    field = chosen[0]
    tags = (
        ", ".join(tag for tag in field.tags if tag != "USER_CONTROLLED")
        or "text control"
    )
    excerpt = field.excerpt.strip() or f'<{field.control} name="{field.name}">'
    return Finding(
        weakness="Response Form Input May Reflect",
        cwe="CWE-79",
        severity=Severity.INFO,
        confidence=0.4,
        evidence=[
            Evidence(
                location=field.form_action,
                description=(
                    f"HTML control that receives input:\n{excerpt}\n"
                    f"Field {field.name} ({tags}) on "
                    f"{field.form_method} {field.form_action}."
                ),
            )
        ],
        explanation=(
            "No request parameter matched an XSS input rule. "
            f"The HTML control that can receive and reflect or store input is "
            f"{field.name} ({tags}): {excerpt}"
        ),
        recommendation=(
            "On an authorized target, probe this response form field with the "
            "active agent."
        ),
    )


def _shown_excerpt(html: str, item) -> str:
    if item.context == "JAVASCRIPT":
        block = script_block_at(
            html, item.response_offset_start, item.response_offset_end
        )
        if block:
            return block
    return item.excerpt


def max_calls_from_env() -> int:
    raw = os.getenv("LLM_CONTEXT_MAX_CALLS_PER_JOB", "3")
    try:
        value = int(raw)
    except ValueError:
        raise ValueError("LLM_CONTEXT_MAX_CALLS_PER_JOB must be positive") from None
    if value < 1:
        raise ValueError("LLM_CONTEXT_MAX_CALLS_PER_JOB must be positive")
    return value


def _candidate_key(item: VulnerabilityCandidate) -> tuple:
    reference: InputReference = item.input
    review_only = any(
        rule_id in item.matched_rule_ids
        for rule_id in ("xss.encoded_reflection_review", "xss.weak_short_review")
    )
    return (
        review_only,
        _PRIORITY[item.priority],
        _LOCATION_RANK.get(reference.location, len(_LOCATION_RANK)),
        reference.path or "",
        reference.name,
        reference.occurrence,
    )


class LLMContextAnalyzer(Analyzer):
    def __init__(self, llm_client: LLMClient, *, max_calls: int = 3):
        if (
            isinstance(max_calls, bool)
            or not isinstance(max_calls, int)
            or max_calls < 1
        ):
            raise ValueError("max_calls must be a positive integer")
        self.llm_client = llm_client
        self.max_calls = max_calls
        self.input_builder = XssContextInputBuilder()
        self.prompt_builder = XssContextPromptBuilder()
        self.output_parser = XssContextOutputParser()
        self.finding_mapper = XssContextFindingMapper()

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        return self.analyze_with_scope(transaction).findings

    def analyze_with_scope(self, transaction: HttpTransaction) -> AnalysisOutcome:
        selection_started = time.perf_counter()
        observation = TargetObservationBuilder().build(transaction)
        technology = TechnologyFingerprintEngine().fingerprint(observation)
        semantics = InputSemanticClassifier().classify(observation)
        correlations = InputResponseCorrelator().correlate(observation)
        candidates = VulnerabilityCandidateEngine().generate(
            observation, semantics, correlations
        )
        semantic_by_ref = {item.input: item for item in semantics.semantics}
        correlation_by_ref = {item.input: item for item in correlations.correlations}
        eligible = [
            candidate
            for candidate in candidates.candidates
            if candidate.vulnerability == "XSS"
            and candidate.input in correlation_by_ref
            and correlation_by_ref[candidate.input].reflection_status
            == "OBSERVED_REFLECTION"
            and (
                any(
                    occurrence.significance == "MEANINGFUL"
                    for occurrence in correlation_by_ref[candidate.input].occurrences
                )
                or "xss.weak_short_review" in candidate.matched_rule_ids
            )
        ]
        eligible.sort(key=_candidate_key)
        selected = eligible[: self.max_calls]
        selected_inputs = {candidate.input for candidate in selected}
        passive_findings = [
            _passive_reflection_finding(
                candidate,
                correlation_by_ref[candidate.input],
                transaction.response.body if transaction.response else "",
            )
            for candidate in candidates.candidates
            if candidate.input not in selected_inputs
            and candidate.input in correlation_by_ref
            and _passive_review_candidate(
                candidate,
                correlation_by_ref[candidate.input],
                value=_observed_value(observation, candidate.input),
            )
        ]
        omitted = len(eligible) - len(selected)
        scope = AnalysisScope(
            eligible_candidates=len(eligible),
            analyzed_candidates=len(selected),
            omitted_candidates=omitted,
            truncated=omitted > 0,
            reason="MODEL_CALL_BUDGET" if omitted else None,
        )
        stage_event(
            "llm_context_selection",
            "success",
            selection_started,
            candidate_total=len(eligible),
            candidate_kept=len(selected),
            candidate_skipped=omitted,
            candidate_limit=self.max_calls,
        )
        findings = list(passive_findings)
        for candidate in selected:
            packet = self.input_builder.build(
                observation,
                semantic_by_ref[candidate.input],
                candidate,
                correlation_by_ref[candidate.input],
                technology,
            )
            prompt = self.prompt_builder.build(packet)
            call_started = time.perf_counter()
            try:
                if isinstance(self.llm_client, ConstrainedLLMClient):
                    schema = deepcopy(XssContextAssessment.model_json_schema())
                    schema["properties"]["limitations"] = {
                        "type": "array",
                        "const": list(packet.limitations),
                    }
                    if packet.forced_insufficient:
                        schema["properties"]["assessment"] = {
                            "type": "string",
                            "const": "insufficient_evidence",
                        }
                    raw = self.llm_client.generate_with_schema(prompt, schema)
                else:
                    raw = self.llm_client.generate(prompt)
            except Exception as exc:
                from app.services.error_codes import error_code

                stage_event(
                    "llm_call",
                    "failed",
                    call_started,
                    error_code=error_code(exc),
                )
                raise
            stage_event("llm_call", "success", call_started)
            parse_started = time.perf_counter()
            try:
                result = self.output_parser.parse(raw, packet)
            except Exception as exc:
                from app.services.error_codes import error_code

                failed_stage = (
                    "grounding"
                    if isinstance(exc, XssOutputGroundingError)
                    else "output_parse"
                )
                stage_event(
                    failed_stage,
                    "failed",
                    parse_started,
                    error_code=error_code(exc),
                    reason_code=(
                        exc.reason_code
                        if isinstance(exc, XssOutputGroundingError)
                        else None
                    ),
                )
                raise
            stage_event("grounding", "success", parse_started)
            findings.append(self.finding_mapper.map(result, packet))
        hidden = _hidden_parameter_finding(transaction, observation)
        script = None
        if hidden is None:
            script = dom_script_finding(
                transaction.response.body or "" if transaction.response else "",
                [
                    (item.name, item.value or "")
                    for item in observation.request.inputs
                    if item.location in {"QUERY", "FORM"}
                ],
            )
        if hidden is not None:
            findings.insert(0, hidden)
        elif script is not None:
            findings.insert(0, script)
        if not eligible and hidden is None and script is None:
            review = _dom_url_review(transaction, observation) or _response_form_review(
                transaction, observation
            )
            if review is not None:
                findings.append(review)
        return AnalysisOutcome(findings, scope)

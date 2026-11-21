import time
from copy import deepcopy

from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import ConstrainedLLMClient, LLMClient
from app.domain.models.finding import Finding
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.features.candidate_selector import CandidateSelector
from app.features.evidence_selector import EvidenceSelector
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssStructuredOutputParser,
)
from app.prompts.xss_prompt_builder import XssPromptBuilder
from app.services.analysis_trace import stage_event
from app.services.dom_script_evidence import enrich_dom_scripts
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder
from app.services.xss_finding_mapper import XssFindingMapper
from app.services.xss_hidden_parameter import (
    dom_script_finding,
    hidden_parameter_finding,
    stored_comment_finding,
)
from app.services.xss_lab_sheet import match_static


class LLMAnalysisLimitError(RuntimeError):
    """The transaction would require more model calls than this analyzer allows."""


def _schema_for_analysis_input(analysis_input: XssAnalysisInput) -> dict:
    """Constrain citations to excerpts supplied for this selected input."""
    schema = deepcopy(XssAnalysisResult.model_json_schema())
    properties = schema["properties"]
    excerpts = list(
        dict.fromkeys(item.excerpt for item in analysis_input.reflection.locations)
    )
    if excerpts:
        properties["evidence"]["items"] = {
            "type": "string",
            "enum": excerpts,
        }
        properties["evidence"]["maxItems"] = len(excerpts)
    else:
        properties["evidence"]["maxItems"] = 0
    if analysis_input.reflection.truncated or (
        analysis_input.reflection.locations
        and all(
            item.context == "UNKNOWN" for item in analysis_input.reflection.locations
        )
    ):
        properties["classification"] = {
            "type": "string",
            "const": "insufficient_evidence",
        }
        for name in ("xss_type", "parameter", "context"):
            properties[name] = {"type": "null"}
        properties["evidence"]["maxItems"] = 0
    elif analysis_input.reflection.evidence_sampled:
        properties["classification"] = {
            "type": "string",
            "enum": ["reflected_xss_candidate", "insufficient_evidence"],
        }
    return schema


class LLMAnalyzer(Analyzer):
    """Coordinate reflected-XSS components; runtime wiring remains opt-in."""

    def __init__(
        self,
        llm_client: LLMClient,
        *,
        normalizer: HttpNormalizer | None = None,
        feature_extractor: InjectionFeatureExtractor | None = None,
        candidate_selector: CandidateSelector | None = None,
        evidence_selector: EvidenceSelector | None = None,
        input_builder: XssAnalysisInputBuilder | None = None,
        prompt_builder: XssPromptBuilder | None = None,
        output_parser: XssStructuredOutputParser | None = None,
        finding_mapper: XssFindingMapper | None = None,
        max_model_calls: int = 20,
    ):
        if isinstance(max_model_calls, bool) or not isinstance(max_model_calls, int):
            raise TypeError("max_model_calls must be an integer")
        if max_model_calls < 1:
            raise ValueError("max_model_calls must be positive")
        self.llm_client = llm_client
        self.normalizer = normalizer if normalizer is not None else HttpNormalizer()
        self.feature_extractor = (
            feature_extractor
            if feature_extractor is not None
            else InjectionFeatureExtractor()
        )
        self.candidate_selector = (
            candidate_selector
            if candidate_selector is not None
            else CandidateSelector()
        )
        self.evidence_selector = (
            evidence_selector if evidence_selector is not None else EvidenceSelector()
        )
        self.input_builder = (
            input_builder if input_builder is not None else XssAnalysisInputBuilder()
        )
        self.prompt_builder = (
            prompt_builder if prompt_builder is not None else XssPromptBuilder()
        )
        self.output_parser = (
            output_parser if output_parser is not None else XssStructuredOutputParser()
        )
        self.finding_mapper = (
            finding_mapper if finding_mapper is not None else XssFindingMapper()
        )
        self.max_model_calls = max_model_calls

    def analyze(self, transaction: HttpTransaction) -> list[Finding]:
        normalized = self.normalizer.normalize(transaction)
        features = self.feature_extractor.extract(normalized)
        findings: list[Finding] = []
        selection_started = time.perf_counter()
        selection = self.candidate_selector.select(features)
        stage_event(
            "candidate_selection",
            "success",
            selection_started,
            candidate_total=selection.candidate_total,
            candidate_kept=selection.candidate_kept,
            candidate_skipped=selection.candidate_skipped,
            candidate_limit=self.max_model_calls,
        )
        if selection.candidate_kept > self.max_model_calls:
            raise LLMAnalysisLimitError(
                "Eligible candidate count exceeds the per-transaction model-call limit."
            )

        # A model cannot add evidence when no literal reflection exists. Avoid sending
        # every path/header/cookie to the model; candidates are score-ordered.
        for candidate in selection.kept:
            evidence_started = time.perf_counter()
            evidence_selection = self.evidence_selector.select(
                features.inputs[candidate.input_index], normalized.response_body
            )
            stage_event(
                "evidence_selection",
                "success",
                evidence_started,
                total_occurrences=evidence_selection.observed_count,
                selected_occurrences=evidence_selection.selected_count,
                contexts_observed=evidence_selection.contexts_observed,
                contexts_selected=evidence_selection.contexts_selected,
                evidence_sampled=evidence_selection.evidence_sampled,
                extractor_truncated=features.inputs[candidate.input_index].truncated,
            )
            analysis_input = self.input_builder.build(
                transaction,
                normalized,
                features,
                input_index=candidate.input_index,
                evidence_selection=evidence_selection,
            )
            prompt = self.prompt_builder.build(analysis_input)
            call_started = time.perf_counter()
            model = getattr(getattr(self.llm_client, "config", None), "model", None)
            try:
                if isinstance(self.llm_client, ConstrainedLLMClient):
                    raw_response = self.llm_client.generate_with_schema(
                        prompt, _schema_for_analysis_input(analysis_input)
                    )
                else:
                    raw_response = self.llm_client.generate(prompt)
            except Exception as exc:
                from app.services.error_codes import error_code

                stage_event(
                    "llm_call",
                    "failed",
                    call_started,
                    model=model,
                    error_code=error_code(exc),
                )
                raise
            stage_event("llm_call", "success", call_started, model=model)
            parse_started = time.perf_counter()
            try:
                result = self.output_parser.parse(raw_response, analysis_input)
            except Exception as exc:
                from app.services.error_codes import error_code

                stage = (
                    "grounding"
                    if isinstance(exc, XssOutputGroundingError)
                    else "output_parse"
                )
                stage_event(
                    stage,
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
            findings.append(
                self.finding_mapper.map(
                    result, analysis_input, normalized.response_body
                )
            )

        request_names = {
            item.name
            for item in normalized.inputs
            if item.location in {InputLocation.QUERY, InputLocation.FORM}
        }
        html = normalized.response_body or ""
        hidden = hidden_parameter_finding(html, request_names)
        script = None
        if hidden is None:
            script = dom_script_finding(
                html,
                [
                    (item.name, item.value)
                    for item in normalized.inputs
                    if item.location in {InputLocation.QUERY, InputLocation.FORM}
                ],
            )
        if hidden is not None:
            findings.insert(0, hidden)
        elif script is not None:
            findings.insert(0, script)
        lab = match_static(html)
        if lab is None:
            stored = stored_comment_finding(html)
            if stored is not None:
                findings.insert(0, stored)
                return findings
        return enrich_dom_scripts(findings, html, normalized.url)

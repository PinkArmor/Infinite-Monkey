"""Construct a sanitized packet for one eligible XSS candidate."""

from app.classification.models import InputSemantic, VulnerabilityCandidate
from app.correlation.models import InputResponseCorrelation
from app.correlation.selection import select_diverse
from app.domain.models.xss_context_input import (
    OccurrenceSampling,
    XssContextOccurrence,
    XssLlmAnalysisInput,
)
from app.observation.models import TargetObservation, TechnologyFingerprintResult
from app.observation.technology_summary import (
    MAX_PROMPT_TECHNOLOGIES,
    summarize_technologies,
)

MAX_LLM_OCCURRENCES_PER_INPUT = 8
MAX_TARGET_VALUE_CHARS = 512
MAX_PATH_CHARS = 1024


class XssContextInputBuilder:
    def build(
        self,
        observation: TargetObservation,
        semantic: InputSemantic,
        candidate: VulnerabilityCandidate,
        correlation: InputResponseCorrelation,
        technology: TechnologyFingerprintResult | None = None,
    ) -> XssLlmAnalysisInput:
        if (
            candidate.vulnerability != "XSS"
            or candidate.input != semantic.input
            or candidate.input != correlation.input
            or correlation.reflection_status != "OBSERVED_REFLECTION"
            or not correlation.occurrences
        ):
            raise ValueError(
                "XSS context packet requires one aligned reflected candidate"
            )
        target = next(
            (
                item
                for item in observation.request.inputs
                if (item.name, item.location, item.occurrence, item.path)
                == (
                    candidate.input.name,
                    candidate.input.location,
                    candidate.input.occurrence,
                    candidate.input.path,
                )
            ),
            None,
        )
        if (
            target is None
            or target.sensitivity != "NORMAL"
            or target.value_state != "PRESENT"
        ):
            raise ValueError("Selected input is unavailable or sensitive")
        selected = select_diverse(
            correlation.occurrences, MAX_LLM_OCCURRENCES_PER_INPUT
        )
        occurrences = tuple(
            XssContextOccurrence(
                id=f"r{index}",
                response_offset_start=item.response_offset_start,
                response_offset_end=item.response_offset_end,
                match_type=item.match_type,
                significance=item.significance,
                context=item.context,
                subcontext=item.subcontext,
                excerpt=item.excerpt,
            )
            for index, item in enumerate(selected, 1)
        )
        sampling = OccurrenceSampling(
            observed_in_scanned_regions=correlation.observed_in_scanned_regions,
            retained_by_correlator=len(correlation.occurrences),
            emitted_to_llm=len(occurrences),
            correlation_sampled=correlation.truncated,
            llm_sampled=len(occurrences) < len(correlation.occurrences),
        )
        limitations = []
        if observation.response.body_scan.truncated:
            limitations.append("PARTIAL_BODY_SCAN")
        if sampling.correlation_sampled:
            limitations.append("CORRELATION_SAMPLED")
        if sampling.llm_sampled:
            limitations.append("LLM_EVIDENCE_SAMPLED")
        if correlation.resolution == "AMBIGUOUS_SHARED_VALUE":
            limitations.append("AMBIGUOUS_SHARED_VALUE")
        if all(item.context == "UNKNOWN" for item in occurrences):
            limitations.append("UNKNOWN_ONLY_CONTEXT")
        if observation.request.input_coverage != "COMPLETE":
            limitations.append("INCOMPLETE_INPUT_COVERAGE")
        if len(target.value or "") > MAX_TARGET_VALUE_CHARS:
            limitations.append("TARGET_VALUE_TRUNCATED")
        nosniff = any(
            header.name.lower() == "x-content-type-options"
            and (header.value or "").strip().lower() == "nosniff"
            for header in observation.response.headers
        )
        return XssLlmAnalysisInput(
            input=candidate.input,
            method=observation.request.method[:32],
            path=observation.request.path[:MAX_PATH_CHARS],
            request_content_type=observation.request.body_media_type[:128],
            response_content_type=observation.response.content_type[:128],
            response_nosniff=nosniff,
            target_value=(target.value or "")[:MAX_TARGET_VALUE_CHARS],
            semantic_tags=semantic.tags,
            candidate_priority=candidate.priority,
            candidate_reasons=candidate.reasons,
            candidate_signals=candidate.supporting_signals,
            correlation_resolution=correlation.resolution,
            body_scan_status=observation.response.body_scan.status,
            input_coverage=observation.request.input_coverage,
            occurrences=occurrences,
            sampling=sampling,
            limitations=tuple(limitations),
            technologies=(
                summarize_technologies(
                    technology,
                    limit=MAX_PROMPT_TECHNOLOGIES,
                    direct_only=True,
                )
                if technology is not None
                else ()
            ),
        )

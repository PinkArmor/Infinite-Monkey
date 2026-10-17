"""Deterministic eligibility, allowed options and final LLM-02 plan mapping."""

from dataclasses import dataclass

from app.domain.models.xss_context_input import XssContextOccurrence
from app.domain.models.xss_test_plan import (
    HypothesisType,
    XssPlanningOutcome,
    XssTestPlan,
    XssTestPlanningInput,
)

_KNOWN = {"HTML_TEXT", "HTML_ATTRIBUTE", "JAVASCRIPT"}
_MAPPING: dict[str, tuple[str, str, str]] = {
    "DISTINCTIVE_MARKER_CONFIRMATION": (
        "DISTINCTIVE_MARKER",
        "ATTRIBUTION_CONFIRMED",
        "WEAK_ATTRIBUTION_NEEDS_CONFIRMATION",
    ),
    "HTML_TEXT_DELIMITER_HANDLING": (
        "HTML_DELIMITERS",
        "REPRESENTATION_CHANGE",
        "MEANINGFUL_HTML_TEXT_REFLECTION",
    ),
    "HTML_ATTRIBUTE_DELIMITER_HANDLING": (
        "ATTRIBUTE_QUOTES",
        "REPRESENTATION_CHANGE",
        "MEANINGFUL_ATTRIBUTE_REFLECTION",
    ),
    "JAVASCRIPT_DELIMITER_HANDLING": (
        "JAVASCRIPT_STRING_DELIMITERS",
        "REPRESENTATION_CHANGE",
        "MEANINGFUL_JAVASCRIPT_REFLECTION",
    ),
    "URL_ATTRIBUTE_HANDLING": (
        "URL_SCHEME_AND_ENCODING",
        "REPRESENTATION_CHANGE",
        "MEANINGFUL_URL_ATTRIBUTE_REFLECTION",
    ),
    "ENCODING_DIFFERENTIAL": (
        "ENCODING_BEHAVIOR",
        "ENCODING_CHANGE",
        "ENCODED_REPRESENTATION_OBSERVED",
    ),
    "CONTEXT_DIFFERENTIAL": (
        "OUTPUT_CONTEXT",
        "CONTEXT_CHANGE",
        "OUTPUT_CONTEXT_COMPARISON",
    ),
}


def _context(item: XssContextOccurrence) -> str | None:
    if item.context not in _KNOWN:
        return None
    return item.context


def _compatible(item: XssContextOccurrence, hypothesis: str) -> bool:
    if hypothesis == "DISTINCTIVE_MARKER_CONFIRMATION":
        return (
            item.match_type == "EXACT"
            and item.significance == "WEAK"
            and item.context in _KNOWN
        )
    if hypothesis == "ENCODING_DIFFERENTIAL":
        return item.match_type in {"HTML_ENCODED", "URL_ENCODED", "JSON_ESCAPED"}
    if hypothesis == "CONTEXT_DIFFERENTIAL":
        return _context(item) is not None
    if item.match_type != "EXACT" or item.significance != "MEANINGFUL":
        return False
    return {
        "HTML_TEXT_DELIMITER_HANDLING": item.context == "HTML_TEXT",
        "HTML_ATTRIBUTE_DELIMITER_HANDLING": (
            item.context == "HTML_ATTRIBUTE" and item.subcontext != "URL"
        ),
        "JAVASCRIPT_DELIMITER_HANDLING": item.context == "JAVASCRIPT",
        "URL_ATTRIBUTE_HANDLING": (
            item.context == "HTML_ATTRIBUTE" and item.subcontext == "URL"
        ),
    }.get(hypothesis, False)


@dataclass(frozen=True)
class PlanningDecision:
    allowed_hypotheses: tuple[HypothesisType, ...] = ()
    available_evidence_ids: tuple[str, ...] = ()
    evidence_source: str | None = None
    no_plan_reason: str | None = None
    next_step_code: str | None = None

    @property
    def is_no_plan(self) -> bool:
        return self.no_plan_reason is not None


class XssTestPolicy:
    @staticmethod
    def schema_ids(
        planning: XssTestPlanningInput,
        hypothesis: HypothesisType,
        available_ids: tuple[str, ...],
    ) -> tuple[str, ...]:
        """Narrow schema IDs to those individually relevant to a hypothesis."""
        by_id = {item.id: item for item in planning.packet.occurrences}
        return tuple(
            id_
            for id_ in available_ids
            if id_ in by_id and _compatible(by_id[id_], hypothesis)
        )

    def decide(self, planning: XssTestPlanningInput) -> PlanningDecision:
        packet = planning.packet
        if not packet.occurrences:
            return PlanningDecision(no_plan_reason="POLICY_HAS_NO_VALID_TEST")
        if all(item.context == "UNKNOWN" for item in packet.occurrences):
            return PlanningDecision(
                no_plan_reason="CONTEXT_UNCLEAR",
                next_step_code="COLLECT_CLEARER_OUTPUT_CONTEXT",
            )
        if planning.grounded_assessment == "harmless_reflection":
            return PlanningDecision(no_plan_reason="HARMLESS_REFLECTION")
        if packet.correlation_resolution == "AMBIGUOUS_SHARED_VALUE":
            return PlanningDecision(no_plan_reason="GENERIC_INSUFFICIENT_EVIDENCE")
        cited = tuple(
            item
            for item in packet.occurrences
            if item.id in planning.grounded_evidence_ids
        )
        if planning.grounded_assessment == "insufficient_evidence":
            if self._weak_short(packet):
                return self._special(
                    cited, packet.occurrences, "DISTINCTIVE_MARKER_CONFIRMATION"
                )
            if packet.encoded_only:
                return self._encoded(planning, cited)
            return PlanningDecision(no_plan_reason="GENERIC_INSUFFICIENT_EVIDENCE")
        if planning.grounded_assessment != "reflected_xss_candidate":
            raise ValueError("Unsupported grounded LLM-01 assessment")
        if not cited:
            return PlanningDecision(no_plan_reason="MISSING_GROUNDED_EVIDENCE")
        return self._options(cited)

    @staticmethod
    def _weak_short(packet) -> bool:
        return (
            packet.weak_only
            and len(packet.target_value) == 3
            and packet.target_value.isascii()
            and packet.target_value.isalpha()
            and len(packet.occurrences) == 1
            and packet.occurrences[0].match_type == "EXACT"
            and packet.occurrences[0].context in _KNOWN
            and packet.body_scan_status == "COMPLETE"
            and not packet.sampling.correlation_sampled
            and not packet.sampling.llm_sampled
        )

    @staticmethod
    def _special(
        cited: tuple[XssContextOccurrence, ...],
        occurrences: tuple[XssContextOccurrence, ...],
        hypothesis: HypothesisType,
    ) -> PlanningDecision:
        relevant = tuple(item.id for item in cited if _compatible(item, hypothesis))
        if relevant:
            return PlanningDecision((hypothesis,), relevant, "LLM01_CITED")
        if cited:
            return PlanningDecision(no_plan_reason="POLICY_HAS_NO_VALID_TEST")
        relevant = tuple(
            item.id for item in occurrences if _compatible(item, hypothesis)
        )
        if len(relevant) == 1:
            return PlanningDecision((hypothesis,), relevant, "BACKEND_SELECTED")
        return PlanningDecision(no_plan_reason="MISSING_GROUNDED_EVIDENCE")

    def _encoded(
        self,
        planning: XssTestPlanningInput,
        cited: tuple[XssContextOccurrence, ...],
    ) -> PlanningDecision:
        if cited:
            return self._options(cited, encoded_only=True)
        packet = planning.packet
        known_encoded = tuple(
            item
            for item in packet.occurrences
            if _compatible(item, "ENCODING_DIFFERENTIAL") and _context(item)
        )
        if (
            len({_context(item) for item in known_encoded}) == 1
            and packet.body_scan_status == "COMPLETE"
            and not packet.sampling.correlation_sampled
            and not packet.sampling.llm_sampled
        ):
            return PlanningDecision(
                ("ENCODING_DIFFERENTIAL",),
                (known_encoded[0].id,),
                "BACKEND_SELECTED",
            )
        return PlanningDecision(no_plan_reason="MISSING_GROUNDED_EVIDENCE")

    @staticmethod
    def _options(
        cited: tuple[XssContextOccurrence, ...], *, encoded_only: bool = False
    ) -> PlanningDecision:
        candidates: tuple[HypothesisType, ...] = (
            ("ENCODING_DIFFERENTIAL",)
            if encoded_only
            else (
                "HTML_TEXT_DELIMITER_HANDLING",
                "HTML_ATTRIBUTE_DELIMITER_HANDLING",
                "JAVASCRIPT_DELIMITER_HANDLING",
                "URL_ATTRIBUTE_HANDLING",
                "ENCODING_DIFFERENTIAL",
            )
        )
        allowed = tuple(
            kind
            for kind in candidates
            if any(_compatible(item, kind) for item in cited)
        )
        if len({_context(item) for item in cited if _context(item)}) >= 2:
            allowed += ("CONTEXT_DIFFERENTIAL",)
        if not allowed:
            return PlanningDecision(no_plan_reason="POLICY_HAS_NO_VALID_TEST")
        return PlanningDecision(
            allowed,
            tuple(item.id for item in cited),
            "LLM01_CITED",
        )

    @staticmethod
    def compatible_selection(
        planning: XssTestPlanningInput,
        hypothesis: HypothesisType,
        evidence_ids: tuple[str, ...],
    ) -> bool:
        selected = tuple(
            item for item in planning.packet.occurrences if item.id in evidence_ids
        )
        if len(selected) != len(evidence_ids):
            return False
        if not all(_compatible(item, hypothesis) for item in selected):
            return False
        if hypothesis == "CONTEXT_DIFFERENTIAL":
            return len({_context(item) for item in selected}) >= 2
        return True

    @staticmethod
    def make_plan(
        planning: XssTestPlanningInput,
        hypothesis: HypothesisType,
        evidence_ids: tuple[str, ...],
        *,
        plan_source: str,
        evidence_source: str,
    ) -> XssPlanningOutcome:
        dimension, observation, reason = _MAPPING[hypothesis]
        packet = planning.packet
        return XssPlanningOutcome.ready(
            XssTestPlan(
                input=packet.input,
                hypothesis_type=hypothesis,
                evidence_ids=evidence_ids,
                test_dimension=dimension,
                expected_observation=observation,
                reason_code=reason,
                requires_active_request=True,
                plan_source=plan_source,
                evidence_source=evidence_source,
                limitations=planning.limitations,
                correlation_sampled=packet.sampling.correlation_sampled,
                llm_sampled=packet.sampling.llm_sampled,
            )
        )

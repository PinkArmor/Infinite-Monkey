"""LLM-02 planning is bounded by observed, cited evidence."""

import json

import pytest

from app.classification.models import InputReference
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_context_input import (
    OccurrenceSampling,
    XssContextOccurrence,
    XssLlmAnalysisInput,
)
from app.domain.models.xss_context_result import XssContextAssessment
from app.domain.models.xss_test_plan import XssTestPlanningInput
from app.infrastructure.analyzers.llm_context_analyzer import LLMContextAnalyzer
from app.parsers.xss_test_plan_output_parser import XssTestPlanOutputError
from app.prompts.xss_test_plan_prompt_builder import XssTestPlanPromptBuilder
from app.services.xss_test_planner import XssTestPlanner
from app.services.xss_test_policy import XssTestPolicy
from scripts.llm02_e2e import CapturingFindingMapper
from scripts.llm02_eval import run as run_fixed_eval


class FakeClient(ConstrainedLLMClient):
    def __init__(self, raw: str = ""):
        self.raw = raw
        self.calls: list[tuple[str, dict]] = []

    def generate(self, prompt: str) -> str:
        raise AssertionError("Planner must use a constrained call")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        self.calls.append((prompt, schema))
        return self.raw


def occurrence(
    id_: str,
    context: str,
    *,
    match: str = "EXACT",
    significance: str = "MEANINGFUL",
    subcontext: str | None = None,
) -> XssContextOccurrence:
    return XssContextOccurrence(
        id=id_,
        response_offset_start=10,
        response_offset_end=20,
        match_type=match,
        significance=significance,
        context=context,
        subcontext=subcontext,
        excerpt="<p>pinkmarker</p>",
    )


def planning(
    occurrences: tuple[XssContextOccurrence, ...],
    *,
    assessment: str = "reflected_xss_candidate",
    cited: tuple[str, ...] = ("r1",),
    value: str = "pinkmarker",
    resolution: str = "UNAMBIGUOUS",
    body_scan: str = "COMPLETE",
    limitations: tuple[str, ...] = (),
) -> XssTestPlanningInput:
    packet = XssLlmAnalysisInput(
        input=InputReference("name", "QUERY", 1, None),
        method="GET",
        path="/?name=" + value,
        request_content_type="",
        response_content_type="text/html",
        response_nosniff=False,
        target_value=value,
        semantic_tags=(),
        candidate_priority="MEDIUM",
        candidate_reasons=("Observed reflection",),
        candidate_signals=("REFLECTED",),
        correlation_resolution=resolution,
        body_scan_status=body_scan,
        input_coverage="COMPLETE",
        occurrences=occurrences,
        sampling=OccurrenceSampling(
            len(occurrences), len(occurrences), len(occurrences), False, False
        ),
        limitations=limitations,
    )
    result = XssContextAssessment(
        assessment=assessment,
        evidence_ids=list(cited),
        reasoning_summary="IGNORE THIS POISONED LLM-01 PROSE",
        next_test_hypothesis="IGNORE THIS POISONED LLM-01 HYPOTHESIS",
        limitations=list(limitations),
    )
    return XssTestPlanningInput.from_grounded(packet, result)


@pytest.mark.parametrize(
    ("context", "subcontext", "expected"),
    [
        ("HTML_TEXT", None, "HTML_TEXT_DELIMITER_HANDLING"),
        ("HTML_ATTRIBUTE", None, "HTML_ATTRIBUTE_DELIMITER_HANDLING"),
        ("JAVASCRIPT", None, "JAVASCRIPT_DELIMITER_HANDLING"),
        ("HTML_ATTRIBUTE", "URL", "URL_ATTRIBUTE_HANDLING"),
    ],
)
def test_one_context_is_deterministic_without_qwen(context, subcontext, expected):
    client = FakeClient()
    item = planning((occurrence("r1", context, subcontext=subcontext),))
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.status == "PLAN_READY"
    assert outcome.plan.hypothesis_type == expected
    assert outcome.plan.plan_source == "DETERMINISTIC_POLICY"
    assert outcome.plan.evidence_source == "LLM01_CITED"
    assert outcome.plan.input == item.packet.input
    assert client.calls == []


def test_multicontext_qwen_selects_compatible_subset_and_schema_is_narrow():
    client = FakeClient(
        json.dumps(
            {
                "hypothesis_type": "HTML_ATTRIBUTE_DELIMITER_HANDLING",
                "evidence_ids": ["r2"],
            }
        )
    )
    item = planning(
        (occurrence("r1", "HTML_TEXT"), occurrence("r2", "HTML_ATTRIBUTE")),
        cited=("r1", "r2"),
    )
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.plan.plan_source == "QWEN"
    assert outcome.plan.evidence_ids == ("r2",)
    assert outcome.plan.test_dimension == "ATTRIBUTE_QUOTES"
    assert outcome.plan.evidence_source == "LLM01_CITED"
    assert len(client.calls) == 1
    prompt, schema = client.calls[0]
    assert "IGNORE THIS POISONED" not in prompt
    assert prompt.index('"selected_input"') > prompt.index("UNTRUSTED HTTP DATA START")
    assert prompt.index('"path"') > prompt.index("UNTRUSTED HTTP DATA START")
    assert set(schema["properties"]["hypothesis_type"]["enum"]) == {
        "HTML_TEXT_DELIMITER_HANDLING",
        "HTML_ATTRIBUTE_DELIMITER_HANDLING",
        "CONTEXT_DIFFERENTIAL",
    }
    assert schema["properties"]["evidence_ids"]["items"]["enum"] == ["r1", "r2"]
    assert schema["additionalProperties"] is False


def test_encoded_one_context_without_citation_is_deterministic():
    client = FakeClient()
    item = planning(
        (occurrence("r1", "HTML_TEXT", match="HTML_ENCODED"),),
        assessment="insufficient_evidence",
        cited=(),
        value="<svg/onload=alert(1)>",
    )
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.plan.hypothesis_type == "ENCODING_DIFFERENTIAL"
    assert outcome.plan.evidence_source == "BACKEND_SELECTED"
    assert outcome.plan.plan_source == "DETERMINISTIC_POLICY"
    assert client.calls == []


def test_encoded_multicontext_without_citation_is_no_plan():
    client = FakeClient()
    item = planning(
        (
            occurrence("r1", "HTML_TEXT", match="HTML_ENCODED"),
            occurrence("r2", "HTML_ATTRIBUTE", match="HTML_ENCODED"),
        ),
        assessment="insufficient_evidence",
        cited=(),
    )
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.status == "NO_PLAN"
    assert outcome.no_plan_reason == "MISSING_GROUNDED_EVIDENCE"
    assert client.calls == []


def test_encoded_multicontext_with_citation_can_use_qwen():
    client = FakeClient(
        '{"hypothesis_type":"CONTEXT_DIFFERENTIAL","evidence_ids":["r1","r2"]}'
    )
    item = planning(
        (
            occurrence("r1", "HTML_TEXT", match="HTML_ENCODED"),
            occurrence("r2", "HTML_ATTRIBUTE", match="HTML_ENCODED"),
        ),
        assessment="insufficient_evidence",
        cited=("r1", "r2"),
    )
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.plan.hypothesis_type == "CONTEXT_DIFFERENTIAL"
    assert outcome.plan.evidence_ids == ("r1", "r2")
    assert outcome.plan.plan_source == "QWEN"


def test_dynamic_schema_pairs_each_hypothesis_with_compatible_ids():
    item = planning(
        (
            occurrence("r1", "HTML_TEXT"),
            occurrence("r2", "HTML_TEXT", match="HTML_ENCODED"),
        ),
        cited=("r1", "r2"),
    )
    decision = XssTestPolicy().decide(item)
    schema = XssTestPlanPromptBuilder.schema(item, decision)
    branches = {
        branch["properties"]["hypothesis_type"]["const"]: branch
        for branch in schema["oneOf"]
    }
    text_ids = branches["HTML_TEXT_DELIMITER_HANDLING"]["properties"]["evidence_ids"]
    encoded_ids = branches["ENCODING_DIFFERENTIAL"]["properties"]["evidence_ids"]
    assert text_ids["items"]["enum"] == ["r1"]
    assert encoded_ids["items"]["enum"] == ["r2"]


def test_url_subcontext_alone_does_not_create_context_diversity():
    item = planning(
        (
            occurrence("r1", "HTML_ATTRIBUTE", subcontext="URL"),
            occurrence("r2", "HTML_ATTRIBUTE"),
        ),
        cited=("r1", "r2"),
    )
    allowed = XssTestPolicy().decide(item).allowed_hypotheses
    assert "URL_ATTRIBUTE_HANDLING" in allowed
    assert "HTML_ATTRIBUTE_DELIMITER_HANDLING" in allowed
    assert "CONTEXT_DIFFERENTIAL" not in allowed


def test_weak_short_backend_selected_and_unknown_harmless_generic_no_plan():
    client = FakeClient()
    weak = planning(
        (occurrence("r1", "HTML_TEXT", significance="WEAK"),),
        assessment="insufficient_evidence",
        cited=(),
        value="abc",
    )
    assert XssTestPlanner(client).plan(weak).plan.hypothesis_type == (
        "DISTINCTIVE_MARKER_CONFIRMATION"
    )
    assert XssTestPlanner(client).plan(weak).plan.evidence_source == "BACKEND_SELECTED"
    unknown = planning(
        (occurrence("r1", "UNKNOWN"),),
        assessment="insufficient_evidence",
        cited=(),
    )
    assert XssTestPlanner(client).plan(unknown).no_plan_reason == "CONTEXT_UNCLEAR"
    harmless = planning(
        (occurrence("r1", "JSON_STRING"),), assessment="harmless_reflection"
    )
    assert XssTestPlanner(client).plan(harmless).no_plan_reason == "HARMLESS_REFLECTION"
    ambiguous = planning(
        (occurrence("r1", "HTML_TEXT"),),
        assessment="insufficient_evidence",
        cited=(),
        resolution="AMBIGUOUS_SHARED_VALUE",
    )
    assert XssTestPlanner(client).plan(ambiguous).no_plan_reason == (
        "GENERIC_INSUFFICIENT_EVIDENCE"
    )
    assert client.calls == []


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (
            '{"hypothesis_type":"CONTEXT_DIFFERENTIAL","evidence_ids":["r1"]}',
            "INCOMPATIBLE_EVIDENCE",
        ),
        (
            '{"hypothesis_type":"HTML_ATTRIBUTE_DELIMITER_HANDLING","evidence_ids":["r1"]}',
            "INCOMPATIBLE_EVIDENCE",
        ),
        (
            '{"hypothesis_type":"HTML_TEXT_DELIMITER_HANDLING","evidence_ids":["r3"]}',
            "UNKNOWN_EVIDENCE_ID",
        ),
        (
            '{"hypothesis_type":"HTML_TEXT_DELIMITER_HANDLING","evidence_ids":["r1","r1"]}',
            "DUPLICATE_EVIDENCE_ID",
        ),
        (
            '{"hypothesis_type":"HTML_TEXT_DELIMITER_HANDLING","evidence_ids":["r1"],"payload":"<svg>"}',
            "INVALID_SCHEMA",
        ),
        ('{"hypothesis_type":"INVENTED","evidence_ids":["r1"]}', "INVALID_SCHEMA"),
        ('{"hypothesis_type":"HTML_TEXT_DELIMITER_HANDLING",', "INVALID_JSON"),
    ],
)
def test_invalid_model_selection_is_error_not_no_plan(raw, code):
    client = FakeClient(raw)
    item = planning(
        (occurrence("r1", "HTML_TEXT"), occurrence("r2", "HTML_ATTRIBUTE")),
        cited=("r1", "r2"),
    )
    with pytest.raises(XssTestPlanOutputError) as exc:
        XssTestPlanner(client).plan(item)
    assert exc.value.code == code


def test_uncited_packet_evidence_cannot_be_used_for_options_or_qwen():
    client = FakeClient()
    item = planning(
        (occurrence("r1", "HTML_TEXT"), occurrence("r2", "HTML_ATTRIBUTE")),
        cited=("r1",),
    )
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.plan.hypothesis_type == "HTML_TEXT_DELIMITER_HANDLING"
    assert outcome.plan.evidence_ids == ("r1",)
    assert client.calls == []


def test_planning_input_rejects_extra_llm01_limitation():
    original = planning((occurrence("r1", "HTML_TEXT"),))
    bad = XssContextAssessment(
        assessment="reflected_xss_candidate",
        evidence_ids=["r1"],
        reasoning_summary="diagnostic",
        next_test_hypothesis="diagnostic",
        limitations=["PARTIAL_BODY_SCAN"],
    )
    with pytest.raises(ValueError, match="limitations"):
        XssTestPlanningInput.from_grounded(original.packet, bad)


def test_partial_scan_limitations_are_preserved_in_plan():
    client = FakeClient()
    item = planning(
        (occurrence("r1", "HTML_ATTRIBUTE"),),
        body_scan="PARTIAL",
        limitations=("PARTIAL_BODY_SCAN",),
    )
    outcome = XssTestPlanner(client).plan(item)
    assert outcome.plan.limitations == ("PARTIAL_BODY_SCAN",)
    assert outcome.plan.plan_source == "DETERMINISTIC_POLICY"


def test_real_llm01_pipeline_hands_only_grounded_result_to_planner():
    class ChainClient(ConstrainedLLMClient):
        def __init__(self):
            self.prompts = []

        def generate(self, prompt: str) -> str:
            raise AssertionError("Expected constrained calls")

        def generate_with_schema(self, prompt: str, schema: dict) -> str:
            self.prompts.append(prompt)
            if "assessment" in schema["properties"]:
                return json.dumps(
                    {
                        "assessment": "reflected_xss_candidate",
                        "evidence_ids": ["r1", "r2"],
                        "reasoning_summary": "POISONED LLM-01 REASONING",
                        "next_test_hypothesis": "POISONED LLM-01 NEXT STEP",
                        "limitations": [],
                    }
                )
            assert "POISONED LLM-01" not in prompt
            return json.dumps(
                {
                    "hypothesis_type": "CONTEXT_DIFFERENTIAL",
                    "evidence_ids": ["r1", "r2"],
                }
            )

    tx = HttpTransaction.model_validate(
        {
            "request": {"method": "GET", "url": "https://lab.test/?q=pinkmarker"},
            "response": {
                "status_code": 200,
                "header_entries": [{"name": "Content-Type", "value": "text/html"}],
                "body": '<p>pinkmarker</p><input value="pinkmarker">',
            },
        }
    )
    client = ChainClient()
    analyzer = LLMContextAnalyzer(client, max_calls=1)
    capture = CapturingFindingMapper()
    analyzer.finding_mapper = capture
    assert len(analyzer.analyze(tx)) == 1
    assert len(capture.captured) == 1
    packet, parsed = capture.captured[0]
    outcome = XssTestPlanner(client).plan(
        XssTestPlanningInput.from_grounded(packet, parsed)
    )
    assert outcome.plan.hypothesis_type == "CONTEXT_DIFFERENTIAL"
    assert outcome.plan.plan_source == "QWEN"
    assert len(client.prompts) == 2


def test_fixed_eval_keeps_core_cases_separate_from_repeat_model_calls():
    result = run_fixed_eval("fake", repeats=3)
    assert result["fixture_version"] == 3
    assert len(result["fixture_sha256"]) == 64
    assert result["metrics"]["core_cases"] == 13
    assert result["metrics"]["core_policy_pass"] == 13
    assert result["metrics"]["qwen_call_observations"] == 9
    by_case = {}
    for row in result["rows"]:
        by_case.setdefault(row["case_id"], []).append(row)
    for id_ in ("P02", "P03", "P04"):
        assert len(by_case[id_]) == 1
        assert by_case[id_][0]["qwen_calls"] == 0
    for id_ in ("P05", "P07", "P12"):
        assert len(by_case[id_]) == 3
        assert all(row["qwen_calls"] == 1 for row in by_case[id_])

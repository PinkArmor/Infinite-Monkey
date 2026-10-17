"""LLM-02 orchestration; deliberately separate from the passive public API."""

from itertools import combinations

from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.xss_test_plan import (
    XssPlanningOutcome,
    XssTestPlanningInput,
)
from app.parsers.xss_test_plan_output_parser import XssTestPlanOutputParser
from app.prompts.xss_test_plan_prompt_builder import XssTestPlanPromptBuilder
from app.services.xss_test_policy import XssTestPolicy


class XssTestPlanner:
    def __init__(self, llm_client: ConstrainedLLMClient):
        self.llm_client = llm_client
        self.policy = XssTestPolicy()
        self.prompt_builder = XssTestPlanPromptBuilder()
        self.output_parser = XssTestPlanOutputParser()

    def plan(self, planning: XssTestPlanningInput) -> XssPlanningOutcome:
        decision = self.policy.decide(planning)
        if decision.is_no_plan:
            return XssPlanningOutcome.no_plan(
                decision.no_plan_reason, decision.next_step_code
            )
        if len(decision.allowed_hypotheses) == 1:
            hypothesis = decision.allowed_hypotheses[0]
            ids = decision.available_evidence_ids
            if not self.policy.compatible_selection(planning, hypothesis, ids):
                ids = next(
                    (
                        choice
                        for size in range(1, len(ids) + 1)
                        for choice in combinations(ids, size)
                        if self.policy.compatible_selection(
                            planning, hypothesis, choice
                        )
                    ),
                    (),
                )
            if not ids:
                return XssPlanningOutcome.no_plan("POLICY_HAS_NO_VALID_TEST")
            return self.policy.make_plan(
                planning,
                hypothesis,
                ids,
                plan_source="DETERMINISTIC_POLICY",
                evidence_source=decision.evidence_source,
            )
        # Prompt technique: Prompt Chaining. This is a second, separate model
        # call after a parsed LLM-01 result; free-form LLM-01 prose is excluded.
        prompt = self.prompt_builder.build(planning, decision)
        schema = self.prompt_builder.schema(planning, decision)
        raw = self.llm_client.generate_with_schema(prompt, schema)
        selection = self.output_parser.parse(raw, planning, decision)
        return self.policy.make_plan(
            planning,
            selection.hypothesis_type,
            tuple(selection.evidence_ids),
            plan_source="QWEN",
            evidence_source="LLM01_CITED",
        )

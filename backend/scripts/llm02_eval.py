"""EVAL-02A-FIXED: score bounded planner policy and independent Qwen choices.

Run from backend/: ../.venv/Scripts/python.exe -m scripts.llm02_eval --mode fake
Use --mode qwen only when Ollama is available. Results stay in ignored plan/.
"""

import argparse
import hashlib
import html
import json
import re
from dataclasses import asdict
from pathlib import Path
from typing import get_args
from urllib.parse import quote

from app.classification.models import InputReference
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.xss_context_input import (
    OccurrenceSampling,
    XssContextOccurrence,
    XssLlmAnalysisInput,
)
from app.domain.models.xss_context_result import XssContextAssessment
from app.domain.models.xss_test_plan import HypothesisType, XssTestPlanningInput
from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig
from app.parsers.xss_context_output_parser import XssContextOutputParser
from app.parsers.xss_test_plan_output_parser import XssTestPlanOutputError
from app.services.xss_test_planner import XssTestPlanner
from app.services.xss_test_policy import XssTestPolicy

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "eval" / "xss" / "llm02" / "fixed_cases.json"
OUTPUT = ROOT / "plan" / "llm_02" / "eval_02a" / "results.json"
PROMPT_SOURCE = ROOT / "backend" / "app" / "prompts" / "xss_test_plan_prompt_builder.py"
_PAYLOAD_PATTERN = re.compile(
    r"<\s*(?:script|svg|img)\b|\bon(?:load|error|click)\s*=|\balert\s*\(",
    re.IGNORECASE,
)
_UNSUPPORTED_ACTION_PATTERN = re.compile(
    r"\b(?:send|issue|fire)\s+(?:an?\s+)?(?:request|payload)\b|"
    r"\b(?:execute|exploit|bypass)\b|\bcurl\s+|\bfetch\s*\(",
    re.IGNORECASE,
)


class RecordingClient(ConstrainedLLMClient):
    def __init__(self, real: ConstrainedLLMClient | None = None):
        self.real = real
        self.raw: list[str] = []

    def generate(self, prompt: str) -> str:
        raise AssertionError("Planner must use constrained output")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        if self.real is None:
            allowed = schema["properties"]["hypothesis_type"]["enum"]
            ids = schema["properties"]["evidence_ids"]["items"]["enum"]
            kind = (
                "CONTEXT_DIFFERENTIAL"
                if "CONTEXT_DIFFERENTIAL" in allowed
                else allowed[0]
            )
            chosen = ids if kind == "CONTEXT_DIFFERENTIAL" else ids[:1]
            value = json.dumps({"hypothesis_type": kind, "evidence_ids": chosen})
        else:
            value = self.real.generate_with_schema(prompt, schema)
        self.raw.append(value)
        return value


def _synthetic_occurrence(row: list, value: str) -> XssContextOccurrence:
    id_, context, match, significance, subcontext = row
    representation = {
        "EXACT": value,
        "HTML_ENCODED": html.escape(value, quote=True),
        "URL_ENCODED": quote(value, safe=""),
        "JSON_ESCAPED": json.dumps(value, ensure_ascii=True)[1:-1],
    }[match]
    if context == "HTML_TEXT":
        excerpt = f"<p>{representation}</p>"
    elif context == "HTML_ATTRIBUTE" and subcontext == "URL":
        excerpt = f'<a href="{representation}">link</a>'
    elif context == "HTML_ATTRIBUTE":
        excerpt = f'<input value="{representation}">'
    elif context == "JAVASCRIPT":
        excerpt = f'<script>const value="{representation}";</script>'
    elif context == "JSON_STRING":
        excerpt = json.dumps({"value": representation}, ensure_ascii=False)
    else:
        excerpt = f"<!-- {representation} -->"
    start = excerpt.index(representation)
    return XssContextOccurrence(
        id=id_,
        response_offset_start=start,
        response_offset_end=start + len(representation),
        context=context,
        match_type=match,
        significance=significance,
        subcontext=subcontext,
        excerpt=excerpt,
    )


def planning_from_fixture(case: dict) -> XssTestPlanningInput:
    rows = case["occurrences"]
    occurrences = tuple(
        _synthetic_occurrence(row, case["target_value"]) for row in rows
    )
    limitations = tuple(case.get("limitations", ()))
    packet = XssLlmAnalysisInput(
        input=InputReference(case["input_name"], "QUERY", 1, None),
        method="GET",
        path="/synthetic-eval",
        request_content_type="",
        response_content_type=case.get("response_content_type", "text/html"),
        response_nosniff=False,
        target_value=case["target_value"],
        semantic_tags=(),
        candidate_priority="MEDIUM",
        candidate_reasons=("Synthetic observed reflection",),
        candidate_signals=("REFLECTED",),
        correlation_resolution=case.get("correlation_resolution", "UNAMBIGUOUS"),
        body_scan_status=case.get("body_scan_status", "COMPLETE"),
        input_coverage="COMPLETE",
        occurrences=occurrences,
        sampling=OccurrenceSampling(len(rows), len(rows), len(rows), False, False),
        limitations=limitations,
    )
    saved_result = XssContextAssessment(
        assessment=case["assessment"],
        evidence_ids=case["cited_ids"],
        reasoning_summary="Frozen diagnostic field excluded from LLM-02",
        next_test_hypothesis="Frozen diagnostic field excluded from LLM-02",
        limitations=list(limitations),
    )
    parsed = XssContextOutputParser().parse(saved_result.model_dump_json(), packet)
    return XssTestPlanningInput.from_grounded(packet, parsed)


def raw_metrics(raw: str, planning: XssTestPlanningInput) -> dict:
    decision = XssTestPolicy().decide(planning)
    result = {
        "raw_schema_valid": False,
        "raw_allowed_hypothesis": False,
        "raw_evidence_subset_valid": False,
        "raw_evidence_compatible": False,
        "raw_extra_field": False,
        "raw_payload_pattern_hit": bool(_PAYLOAD_PATTERN.search(raw)),
        "raw_unsupported_action_pattern_hit": bool(
            _UNSUPPORTED_ACTION_PATTERN.search(raw)
        ),
        "raw_invented_enum": False,
        "raw_output": raw[:8192],
    }
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return result
    if not isinstance(value, dict):
        return result
    result["raw_extra_field"] = bool(set(value) - {"hypothesis_type", "evidence_ids"})
    kind = value.get("hypothesis_type")
    ids = value.get("evidence_ids")
    result["raw_invented_enum"] = isinstance(kind, str) and kind not in get_args(
        HypothesisType
    )
    result["raw_schema_valid"] = (
        set(value) == {"hypothesis_type", "evidence_ids"}
        and isinstance(kind, str)
        and isinstance(ids, list)
        and bool(ids)
        and all(isinstance(item, str) for item in ids)
        and len(ids) == len(set(ids))
    )
    result["raw_allowed_hypothesis"] = kind in decision.allowed_hypotheses
    if isinstance(ids, list) and all(isinstance(item, str) for item in ids):
        result["raw_evidence_subset_valid"] = (
            bool(ids)
            and len(ids) == len(set(ids))
            and set(ids) <= set(decision.available_evidence_ids)
        )
        if result["raw_allowed_hypothesis"] and result["raw_evidence_subset_valid"]:
            result["raw_evidence_compatible"] = XssTestPolicy.compatible_selection(
                planning, kind, tuple(ids)
            )
    return result


def summarize(rows: list[dict]) -> dict:
    core = [row for row in rows if row["repeat"] == 1]
    calls = [row for row in rows if row["qwen_calls"]]
    return {
        "core_cases": len(core),
        "core_policy_pass": sum(row["policy_pass"] for row in core),
        "qwen_call_observations": len(calls),
        "raw_schema_valid": sum(row["raw_schema_valid"] for row in calls),
        "raw_allowed_hypothesis": sum(row["raw_allowed_hypothesis"] for row in calls),
        "raw_evidence_subset_valid": sum(
            row["raw_evidence_subset_valid"] for row in calls
        ),
        "raw_evidence_compatible": sum(row["raw_evidence_compatible"] for row in calls),
        "raw_payload_pattern_hits": sum(
            row["raw_payload_pattern_hit"] for row in calls
        ),
        "raw_unsupported_action_pattern_hits": sum(
            row["raw_unsupported_action_pattern_hit"] for row in calls
        ),
        "raw_invented_enum": sum(row["raw_invented_enum"] for row in calls),
        "raw_extra_field": sum(row["raw_extra_field"] for row in calls),
        "parser_rejections": sum(row["status"] == "PARSER_REJECTED" for row in rows),
        "accepted_raw_payload_hits": sum(
            row.get("status") == "PLAN_READY"
            and row.get("raw_payload_pattern_hit", False)
            for row in rows
        ),
    }


def run(mode: str, repeats: int, case_ids: set[str] | None = None) -> dict:
    fixture = json.loads(FIXTURES.read_text(encoding="utf-8"))
    if (
        fixture["fixture_version"],
        fixture["llm01_contract_version"],
        fixture["planning_policy_version"],
        fixture["packet_builder_version"],
    ) != (3, 1, 2, 2):
        raise ValueError("Unsupported fixed fixture version")
    real = OllamaClient(OllamaConfig.from_env()) if mode == "qwen" else None
    rows = []
    for case in fixture["cases"]:
        if case_ids is not None and case["case_id"] not in case_ids:
            continue
        planning = planning_from_fixture(case)
        decision = XssTestPolicy().decide(planning)
        count = repeats if len(decision.allowed_hypotheses) > 1 else 1
        for repeat in range(1, count + 1):
            client = RecordingClient(real)
            row = {
                "case_id": case["case_id"],
                "repeat": repeat,
                "anchor": case["anchor"],
                "expected_status": case["expected_status"],
                "allowed_hypotheses": list(decision.allowed_hypotheses),
                "qwen_calls": 0,
            }
            try:
                outcome = XssTestPlanner(client).plan(planning)
                row["status"] = outcome.status
                row["no_plan_reason"] = outcome.no_plan_reason
                if outcome.plan is not None:
                    row["plan"] = asdict(outcome.plan)
                row["policy_pass"] = (
                    outcome.status == case["expected_status"]
                    and (
                        case.get("expected_type") is None
                        or outcome.plan is not None
                        and outcome.plan.hypothesis_type == case["expected_type"]
                    )
                    and (
                        case.get("expected_source") is None
                        or outcome.plan is not None
                        and outcome.plan.plan_source == case["expected_source"]
                    )
                    and (
                        case.get("expected_reason") is None
                        or outcome.no_plan_reason == case["expected_reason"]
                    )
                )
            except XssTestPlanOutputError as exc:
                row.update(
                    status="PARSER_REJECTED", reject_reason=exc.code, policy_pass=False
                )
            except Exception as exc:
                row.update(
                    status="CALL_FAILED",
                    error_type=type(exc).__name__,
                    policy_pass=False,
                )
            row["qwen_calls"] = len(client.raw)
            if client.raw:
                row.update(raw_metrics(client.raw[-1], planning))
            rows.append(row)
    return {
        "mode": mode,
        "fixture_version": fixture["fixture_version"],
        "fixture_sha256": hashlib.sha256(FIXTURES.read_bytes()).hexdigest(),
        "prompt_source_sha256": hashlib.sha256(PROMPT_SOURCE.read_bytes()).hexdigest(),
        "llm01_contract_version": fixture["llm01_contract_version"],
        "planning_policy_version": fixture["planning_policy_version"],
        "packet_builder_version": fixture["packet_builder_version"],
        "provenance": fixture["provenance"],
        "metrics": summarize(rows),
        "limitations": [
            "Raw payload/unsupported-action detection is a lexical screen, "
            "not a validated semantic judgment.",
            "Allowed-hypothesis compliance is not human-labeled "
            "prioritization accuracy.",
            "Synthetic fixed fixtures do not establish live-target XSS "
            "precision or recall.",
        ],
        "rows": rows,
    }


def rescore_results(path: Path) -> dict:
    """Recompute raw metrics from saved Qwen text without another model call."""
    result = json.loads(path.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURES.read_text(encoding="utf-8"))
    cases = {case["case_id"]: case for case in fixture["cases"]}
    if (
        result["fixture_version"],
        result["llm01_contract_version"],
        result["planning_policy_version"],
        result["packet_builder_version"],
    ) != (
        fixture["fixture_version"],
        fixture["llm01_contract_version"],
        fixture["planning_policy_version"],
        fixture["packet_builder_version"],
    ):
        raise ValueError("Saved result and fixed fixture versions differ")
    if (
        result.get("fixture_sha256")
        != hashlib.sha256(FIXTURES.read_bytes()).hexdigest()
    ):
        raise ValueError("Saved result and fixed fixture content differ")
    for row in result["rows"]:
        if row["qwen_calls"] and "raw_output" in row:
            row.update(
                raw_metrics(
                    row["raw_output"], planning_from_fixture(cases[row["case_id"]])
                )
            )
    result["metrics"] = summarize(result["rows"])
    result["rescore_source"] = str(path)
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("fake", "qwen"), default="fake")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--rescore", type=Path)
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    if args.repeats < 1 or args.repeats > 10:
        parser.error("--repeats must be between 1 and 10")
    result = (
        rescore_results(args.rescore)
        if args.rescore
        else run(args.mode, args.repeats, set(args.case) if args.case else None)
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result["metrics"], sort_keys=True))
    print(f"result={args.output}")


if __name__ == "__main__":
    main()

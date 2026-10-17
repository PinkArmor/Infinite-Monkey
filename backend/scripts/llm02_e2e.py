"""EVAL-02A-E2E smoke: real LLM-01 → parsed packet/result → LLM-02.

This uses a local synthetic HTTP fixture. It sends no request to the fixture's
target host and does not alter the public analyze API or Burp extension.
"""

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_test_plan import XssTestPlanningInput
from app.infrastructure.analyzers.llm_context_analyzer import LLMContextAnalyzer
from app.infrastructure.llm.ollama_client import OllamaClient
from app.infrastructure.llm.ollama_config import OllamaConfig
from app.services.xss_context_finding_mapper import XssContextFindingMapper
from app.services.xss_test_planner import XssTestPlanner

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURE = ROOT / "plan" / "eval_01a" / "fixtures" / "c4.json"
DEFAULT_OUTPUT = ROOT / "plan" / "llm_02" / "eval_02a" / "e2e_smoke.json"


class CapturingFindingMapper:
    def __init__(self):
        self.original = XssContextFindingMapper()
        self.captured = []

    def map(self, result, packet):
        self.captured.append((packet, result))
        return self.original.map(result, packet)


def run(fixture_path: Path) -> dict:
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    tx = HttpTransaction.model_validate(fixture["transaction"])
    client = OllamaClient(OllamaConfig.from_env())
    analyzer = LLMContextAnalyzer(client, max_calls=1)
    capture = CapturingFindingMapper()
    analyzer.finding_mapper = capture
    outcome = analyzer.analyze_with_scope(tx)
    if len(capture.captured) != 1:
        raise RuntimeError("E2E smoke requires exactly one grounded LLM-01 candidate")
    packet, parsed = capture.captured[0]
    planning = XssTestPlanningInput.from_grounded(packet, parsed)
    planned = XssTestPlanner(client).plan(planning)
    return {
        "fixture_id": fixture.get("case_id"),
        "fixture_provenance": fixture.get("notes", "Synthetic local fixture"),
        "llm01_assessment": parsed.assessment,
        "llm01_evidence_ids": parsed.evidence_ids,
        "llm01_finding_count": len(outcome.findings),
        "planning_status": planned.status,
        "no_plan_reason": planned.no_plan_reason,
        "plan": asdict(planned.plan) if planned.plan else None,
        "note": "Smoke verifies sequential wiring, not XSS accuracy or exploitability.",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = run(args.fixture)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "fixture_id": result["fixture_id"],
                "llm01_assessment": result["llm01_assessment"],
                "planning_status": result["planning_status"],
                "plan_source": (
                    result["plan"]["plan_source"] if result["plan"] else None
                ),
            }
        )
    )
    print(f"result={args.output}")


if __name__ == "__main__":
    main()

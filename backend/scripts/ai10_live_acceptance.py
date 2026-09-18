"""Explicit live Gate A: python -m scripts.ai10_live_acceptance --live.

FastAPI runs in-process; Ollama uses real HTTP. Gate B remains a manual Burp check.
No raw prompts, generated narrative or arbitrary transactions are persisted.
"""

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any

from fastapi.testclient import TestClient

from app.domain.interfaces.llm_client import LLMClient
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.infrastructure.llm.ollama_client import OllamaClient, generation_options
from app.main import build_analyzer, create_app
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssOutputJsonError,
    XssOutputSchemaError,
    XssOutputSizeError,
    XssStructuredOutputParser,
)

TRANSACTION = {
    "request": {
        "method": "GET",
        "url": "http://127.0.0.1:9000/search?q=monkey",
        "headers": {},
        "header_entries": [],
        "parameters": {},
        "body": None,
    },
    "response": {
        "status_code": 200,
        "headers": {"Content-Type": "text/html"},
        "body": '<input value="monkey">',
    },
}

# Verified against the real adapter's outgoing request by the offline harness test.
GENERATION = dict(
    stream=False, think=False, **generation_options(), seed="provider default"
)


class ObservedClient(LLMClient):
    def __init__(self, delegate: LLMClient, record: dict[str, Any]) -> None:
        self.delegate = delegate
        self.record = record

    def generate(self, prompt: str) -> str:
        self.record["calls"] += 1
        try:
            raw = self.delegate.generate(prompt)
        except Exception as exc:
            self.record["transport"] = "FAIL"
            self.record["error_category"] = type(exc).__name__
            raise
        self.record["transport"] = "PASS"
        return raw


class ObservedParser(XssStructuredOutputParser):
    def __init__(self, record: dict[str, Any]) -> None:
        super().__init__()
        self.record = record

    def parse(
        self, raw_response: str, analysis_input: XssAnalysisInput
    ) -> XssAnalysisResult:
        try:
            result = super().parse(raw_response, analysis_input)
        except (XssOutputJsonError, XssOutputSizeError, XssOutputSchemaError) as exc:
            self.record["schema"] = "FAIL"
            self.record["error_category"] = type(exc).__name__
            raise
        except XssOutputGroundingError as exc:
            self.record["schema"] = "PASS"
            self.record["grounding"] = "FAIL"
            self.record["error_category"] = type(exc).__name__
            raise
        self.record.update(
            schema="PASS",
            grounding="PASS",
            classification=result.classification,
            confidence=result.confidence,
            selected_fields_match=(
                result.parameter == "q"
                and result.context == "HTML_ATTRIBUTE"
                and result.evidence == ['<input value="monkey">']
            ),
        )
        return result


def integration_passed(record: dict[str, Any]) -> bool:
    return (
        record["calls"] == 1
        and record["http_status"] == 200
        and record["finding_count"] == 1
        and record["transport"] == record["schema"] == record["grounding"] == "PASS"
    )


def run_acceptance(
    provider: OllamaClient, *, negative_control: bool = False
) -> dict[str, Any]:
    """Exercise FastAPI; offline tests replace only provider HTTP transport."""
    runs = []
    for number in range(1, 2 if negative_control else 4):
        record = dict(
            run=number,
            calls=0,
            transport="NOT_RUN",
            schema="NOT_RUN",
            grounding="NOT_RUN",
            classification=None,
            confidence=None,
            selected_fields_match=False,
            error_category=None,
        )
        analyzer = build_analyzer("llm")
        # Acceptance-only instrumentation of the production composition root.
        # Observers delegate; they never replace model responses or parser decisions.
        analyzer.llm_client = ObservedClient(provider, record)
        analyzer.output_parser = ObservedParser(record)
        started = time.perf_counter()
        with TestClient(create_app(analyzer), raise_server_exceptions=False) as client:
            response = client.post("/api/v1/analyze", json=TRANSACTION)
        record["latency_seconds"] = round(time.perf_counter() - started, 3)
        record["http_status"] = response.status_code
        data = response.json()
        record["api_error"] = data.get("error", {}).get("code")
        record["finding_count"] = len(data.get("findings", []))
        runs.append(record)
        # Stop honestly at the first failing boundary. No silent retries.
        if not integration_passed(record):
            break

    integration = len(runs) == 3 and all(integration_passed(r) for r in runs)
    behavior_pass_count = sum(
        r["classification"] == "insufficient_evidence" and r["selected_fields_match"]
        for r in runs
    )
    behavior = integration and behavior_pass_count == 3
    negative_pass = negative_control and all(
        r["calls"] == 1
        and r["error_category"] == "OllamaConnectionError"
        and r["http_status"] == 500
        and r["api_error"] == "MODEL_UNAVAILABLE"
        and r["finding_count"] == 0
        for r in runs
    )
    latencies = [r["latency_seconds"] for r in runs]
    return dict(
        timestamp=datetime.now(timezone.utc).isoformat(),
        api_transport="FastAPI TestClient (in-process)",
        provider=type(provider).__name__,
        model=provider.config.model,
        llm_timeout_seconds=provider.config.timeout_seconds,
        timeout_is_total_deadline=False,
        runs=runs,
        calls_attempted=sum(r["calls"] for r in runs),
        behavior_pass_count=behavior_pass_count,
        generation={
            **GENERATION,
            "format": "json_schema"
            if provider.response_schema is not None
            else "unconstrained",
        },
        stage_pass_counts={
            stage: sum(r[stage] == "PASS" for r in runs)
            for stage in ("transport", "schema", "grounding")
        },
        latency=dict(min=min(latencies), max=max(latencies), average=mean(latencies)),
        integration="NOT_RUN"
        if negative_control
        else ("PASS" if integration else "FAIL"),
        behavior="NOT_RUN" if negative_control else ("PASS" if behavior else "FAIL"),
        negative_control=("PASS" if negative_pass else "FAIL")
        if negative_control
        else "NOT_RUN",
        gate_b="NOT_RUN",
        overall="NOT_ACCEPTED",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", required=True)
    parser.add_argument(
        "--negative-control",
        action="store_true",
        help="Run once with Ollama already stopped; never stops a process.",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    try:
        analyzer = build_analyzer("llm")
        provider = analyzer.llm_client
        if provider.config.base_url.rstrip("/") != "http://127.0.0.1:11434":
            raise ValueError("Acceptance requires the fixed local Ollama endpoint")
        if provider.config.model != "qwen3.5:2b":
            raise ValueError("Acceptance requires qwen3.5:2b")
        if provider.config.timeout_seconds != 120:
            raise ValueError("Acceptance requires LLM_TIMEOUT_SECONDS=120")
        report = run_acceptance(provider, negative_control=args.negative_control)
    except ValueError:
        print("Acceptance configuration invalid; check local endpoint/model/timeout.")
        return 1
    report["source_sha256"] = {
        name: hashlib.sha256((root / name).read_bytes()).hexdigest()
        for name in (
            "backend/app/infrastructure/llm/ollama_client.py",
            "backend/app/prompts/xss_prompt_builder.py",
            "backend/app/parsers/xss_structured_output_parser.py",
        )
    }
    report_dir = root / "plan" / "ai10_runs"
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json"
    )
    rendered = json.dumps(report, indent=2)
    path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    print(f"Report: {path}")
    if args.negative_control:
        return 0 if report["negative_control"] == "PASS" else 1
    return 0 if report["integration"] == report["behavior"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Replay one saved transaction against the production API composition.

Only evaluation-local wrappers observe calls and parsed results. They delegate
to the original Ollama client and parser without altering returned values.
"""

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from subprocess import run
from typing import Any
from urllib.parse import urlsplit

from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.domain.models.xss_analysis_result import XssAnalysisResult
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.main import create_app
from app.parsers.xss_structured_output_parser import XssStructuredOutputParser
from fastapi.testclient import TestClient

from eval.schemas.models import (
    BaselineManifest,
    BenchmarkAttempt,
    CaseResult,
    EvaluationCase,
    InputObservation,
    SpanObservation,
)


def transaction_digest(case: EvaluationCase) -> str:
    """Hash the exact sanitized transaction content supplied to the analyzer."""
    canonical = json.dumps(
        case.transaction.model_dump(mode="json"),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ready(
    case: EvaluationCase,
    manifest: BaselineManifest,
    repo_root: Path,
    *,
    pilot_lock_verified: bool = False,
) -> None:
    """Fail closed until the human UI gate and reviewed commit are recorded."""
    if not manifest.ui_exit_gate_passed:
        raise ValueError("UI Exit Gate has not passed")
    if case.stage == "pilot" and not pilot_lock_verified:
        from eval.pilot.blind import load_locked_cases

        locked = {item.case_id: item for item in load_locked_cases(repo_root)}
        if locked.get(case.case_id) != case:
            raise ValueError("Supplied pilot case differs from locked ground truth")
    if case.stage == "main" and not manifest.rubric_frozen:
        raise ValueError("Main benchmark requires a frozen rubric")
    endpoint = urlsplit(manifest.llm_base_url)
    if endpoint.scheme != "http" or endpoint.hostname not in {
        "127.0.0.1",
        "localhost",
        "::1",
    }:
        raise ValueError("Evaluation model endpoint must be local")
    if case.rubric_version != manifest.rubric_version:
        raise ValueError("Case rubric does not match frozen baseline manifest")
    if case.source_type == "academy" and case.sanitized_sha256 != transaction_digest(
        case
    ):
        raise ValueError("Academy sanitized transaction checksum mismatch")
    if any(item.label_locked_at is None for item in case.annotations):
        raise ValueError("All annotation decisions must be locked before model run")
    if any(
        item.label_locked_at > datetime.now(timezone.utc) for item in case.annotations
    ):
        raise ValueError("Annotation lock time cannot be in the future")
    production_diff = run(
        [
            "git",
            "diff",
            "--quiet",
            manifest.checkpoint_commit,
            "--",
            "backend/app",
            "backend/requirements.txt",
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if production_diff.returncode != 0:
        raise ValueError("Production code differs from the frozen baseline")
    untracked = run(
        ["git", "ls-files", "--others", "--exclude-standard", "--", "backend/app"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if untracked:
        raise ValueError("Untracked production code exists")
    branch = run(
        ["git", "branch", "--show-current"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if branch != manifest.git_branch:
        raise ValueError("Current Git branch differs from baseline manifest")


class _TimedClient(ConstrainedLLMClient):
    def __init__(self, delegate: ConstrainedLLMClient) -> None:
        self.delegate = delegate
        self.config = getattr(delegate, "config", None)
        self.calls: list[int] = []

    def _observe(self, function, *args) -> str:
        started = time.perf_counter()
        try:
            return function(*args)
        finally:
            self.calls.append(round((time.perf_counter() - started) * 1000))

    def generate(self, prompt: str) -> str:
        return self._observe(self.delegate.generate, prompt)

    def generate_with_schema(self, prompt: str, schema: dict[str, Any]) -> str:
        return self._observe(self.delegate.generate_with_schema, prompt, schema)


class _RecordingParser(XssStructuredOutputParser):
    def __init__(self, delegate: XssStructuredOutputParser) -> None:
        self.delegate = delegate
        self.results: list[XssAnalysisResult | None] = []

    def parse(
        self, raw_response: str, analysis_input: XssAnalysisInput
    ) -> XssAnalysisResult:
        self.results.append(None)
        result = self.delegate.parse(raw_response, analysis_input)
        self.results[-1] = result
        return result


def run_case(
    case: EvaluationCase,
    analyzer: LLMAnalyzer,
    baseline_commit: str,
) -> CaseResult:
    """Observe a single attempt; never write, retry, or modify the fixture."""
    normalized = analyzer.normalizer.normalize(case.transaction)
    features = analyzer.feature_extractor.extract(normalized)
    selection = analyzer.candidate_selector.select(features)
    selected = {item.input_index: rank for rank, item in enumerate(selection.kept)}
    if {item.input_index for item in case.annotations} != set(
        range(len(normalized.inputs))
    ):
        raise ValueError("Annotate every normalized input exactly once")
    original_client = analyzer.llm_client
    original_parser = analyzer.output_parser
    if not isinstance(original_client, ConstrainedLLMClient):
        raise TypeError("Evaluation requires the production constrained client")
    timed_client = _TimedClient(original_client)
    recording_parser = _RecordingParser(original_parser)
    analyzer.llm_client = timed_client
    analyzer.output_parser = recording_parser
    started_at = datetime.now(timezone.utc)
    started = time.perf_counter()
    try:
        with TestClient(create_app(analyzer), raise_server_exceptions=False) as client:
            response = client.post(
                "/api/v1/analyze", json=case.transaction.model_dump(mode="json")
            )
    finally:
        analyzer.llm_client = original_client
        analyzer.output_parser = original_parser
    duration = round((time.perf_counter() - started) * 1000)
    error_code = (
        response.json().get("error", {}).get("code")
        if response.status_code != 200
        else None
    )
    input_results = []
    for annotation in sorted(case.annotations, key=lambda item: item.input_index):
        index = annotation.input_index
        rank = selected.get(index)
        feature = features.inputs[index]
        span_labels = {(span.offset, span.length): span for span in annotation.spans}

        def observe_span(span) -> SpanObservation:
            label = span_labels.get((span.offset, span.length))
            return SpanObservation(
                offset=span.offset,
                length=span.length,
                actual_context=span.context.value,
                expected_context=label.expected_context if label else None,
                provenance=label.provenance if label else "UNKNOWN",
            )

        observed_spans = [observe_span(span) for span in feature.reflection_locations]
        selected_spans = []
        if rank is not None:
            selected_spans = [
                observe_span(span)
                for span in analyzer.evidence_selector.select(
                    feature, normalized.response_body
                ).selected
            ]
        result = (
            recording_parser.results[rank]
            if rank is not None and rank < len(recording_parser.results)
            else None
        )
        called = rank is not None and rank < len(timed_client.calls)
        input_results.append(
            InputObservation(
                input_index=index,
                reflected_ground_truth=annotation.reflection_form != "none",
                selected=rank is not None,
                expected_classification=annotation.final_label,
                actual_classification=result.classification if result else None,
                expected_context=annotation.expected_context,
                actual_context=result.context if result else None,
                model_called=called,
                valid_output=result is not None,
                model_latency_ms=timed_client.calls[rank] if called else None,
                error_code=error_code if called and result is None else None,
                observed_spans=observed_spans,
                selected_spans=selected_spans,
            )
        )
    return CaseResult(
        case_id=case.case_id,
        source_type=case.source_type,
        stage=case.stage,
        rubric_version=case.rubric_version,
        baseline_commit=baseline_commit,
        attempts=[
            BenchmarkAttempt(
                attempt=1,
                started_at=started_at,
                http_status=response.status_code,
                error_code=error_code,
                analysis_latency_ms=duration,
                inputs=input_results,
            )
        ],
    )

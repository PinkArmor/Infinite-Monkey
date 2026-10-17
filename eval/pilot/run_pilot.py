"""Run exactly one canonical attempt for each fully locked pilot case."""

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.main import build_analyzer

from eval.harness.run import _evaluation_digest
from eval.harness.runner import run_case, verify_ready
from eval.pilot.blind import check_blind_state, load_locked_cases
from eval.schemas.models import (
    BaselineManifest,
)


def execute_pilot(
    root: Path, baseline: BaselineManifest, analyzer: LLMAnalyzer
) -> None:
    """Replay a valid locked pilot once, independent of its annotation method."""
    root = root.resolve()
    pilot = check_blind_state(root, require_locked=True)
    cases = load_locked_cases(root)
    if (
        baseline.rubric_version != pilot.rubric_version
        or baseline.checkpoint_commit != pilot.baseline_commit
    ):
        raise ValueError("Pilot and runtime baseline manifests disagree")
    if not isinstance(analyzer, LLMAnalyzer):
        raise TypeError("Expected production LLM analyzer")
    config = analyzer.llm_client.config
    if (config.model, config.base_url.rstrip("/"), config.timeout_seconds) != (
        baseline.model,
        baseline.llm_base_url.rstrip("/"),
        baseline.llm_timeout_seconds,
    ):
        raise ValueError("Runtime model configuration differs from baseline")
    # Preflight the entire roster before the first real model call.
    for case in cases:
        verify_ready(case, baseline, root, pilot_lock_verified=True)
    manifest_digest = hashlib.sha256(
        json.dumps(
            baseline.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    code_digest = _evaluation_digest(root)
    lock_digest = hashlib.sha256(
        (root / "eval/pilot/ground_truth.lock.json").read_bytes()
    ).hexdigest()
    result_dir = root / "eval/pilot/results"
    result_dir.mkdir(parents=True, exist_ok=True)
    # Exclusive run reservation prevents concurrent runners and unrecorded reruns
    # after interruption. Even a model failure remains the canonical attempt.
    with (result_dir / "run_started.json").open("x", encoding="utf-8") as stream:
        json.dump(
            {
                "started_at": datetime.now(timezone.utc).isoformat(),
                "annotation_method": pilot.annotation_method,
                "ground_truth_sha256": lock_digest,
                "baseline_manifest_sha256": manifest_digest,
                "evaluation_code_sha256": code_digest,
                "case_ids": [case.case_id for case in cases],
            },
            stream,
            indent=2,
        )
        stream.flush()
        os.fsync(stream.fileno())
    for case in cases:
        output = result_dir / f"{case.case_id}.attempt1.json"
        with output.open("x+", encoding="utf-8", newline="\n") as stream:
            json.dump(
                {
                    "case_id": case.case_id,
                    "attempt": 1,
                    "status": "started",
                    "started_at": datetime.now(timezone.utc).isoformat(),
                },
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())
            result = run_case(case, analyzer, baseline.checkpoint_commit)
            result.baseline_manifest_sha256 = manifest_digest
            result.evaluation_code_sha256 = code_digest
            result.annotation_method = pilot.annotation_method
            result.ground_truth_sha256 = lock_digest
            stream.seek(0)
            json.dump(result.model_dump(mode="json"), stream, indent=2)
            stream.write("\n")
            stream.truncate()
            stream.flush()
            os.fsync(stream.fileno())
        print(
            f"{case.case_id}: HTTP {result.attempts[0].http_status}, model_calls="
            f"{sum(item.model_called for item in result.attempts[0].inputs)}",
            flush=True,
        )
    with (result_dir / "run_completed.json").open("x", encoding="utf-8") as stream:
        json.dump(
            {
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "case_count": len(cases),
                "ground_truth_sha256": lock_digest,
            },
            stream,
            indent=2,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--baseline", type=Path, default=Path("plan/eval_01_baseline_manifest.json")
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    baseline = BaselineManifest.model_validate_json(args.baseline.read_text("utf-8"))
    analyzer = build_analyzer("llm")
    execute_pilot(root, baseline, analyzer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

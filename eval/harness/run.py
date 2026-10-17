"""Guarded one-case replay; never fetches a target URL or modifies a fixture."""

import argparse
import hashlib
import json
from pathlib import Path

from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.main import build_analyzer

from eval.harness.runner import run_case, verify_ready
from eval.schemas.models import (
    BaselineManifest,
    CaseAnnotations,
    CaseFixture,
    assemble_case,
)


def _evaluation_digest(repo_root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted((repo_root / "eval").rglob("*.py")):
        if "tests" in path.parts:
            continue
        digest.update(path.relative_to(repo_root).as_posix().encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--annotations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[2]
    manifest = BaselineManifest.model_validate_json(args.manifest.read_text("utf-8"))
    fixture = CaseFixture.model_validate_json(args.fixture.read_text("utf-8"))
    labels = CaseAnnotations.model_validate_json(args.annotations.read_text("utf-8"))
    case = assemble_case(fixture, labels)
    verify_ready(case, manifest, repo_root)
    if args.output.exists():
        raise FileExistsError("Attempt artifact already exists; refusing to rerun")
    analyzer = build_analyzer("llm")
    if not isinstance(analyzer, LLMAnalyzer):
        raise RuntimeError("Expected the production LLM analyzer")
    if analyzer.llm_client.config.model != manifest.model:
        raise ValueError("Configured model differs from baseline manifest")
    if analyzer.llm_client.config.base_url.rstrip("/") != manifest.llm_base_url.rstrip(
        "/"
    ):
        raise ValueError("Ollama endpoint differs from baseline manifest")
    if analyzer.llm_client.config.timeout_seconds != manifest.llm_timeout_seconds:
        raise ValueError("LLM timeout differs from baseline manifest")
    result = run_case(case, analyzer, manifest.checkpoint_commit)
    result.baseline_manifest_sha256 = hashlib.sha256(
        json.dumps(
            manifest.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    result.evaluation_code_sha256 = _evaluation_digest(repo_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result.model_dump(mode="json"), output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(
        json.dumps(
            {
                "case_id": result.case_id,
                "http_status": result.attempts[0].http_status,
                "model_calls": sum(
                    item.model_called for item in result.attempts[0].inputs
                ),
                "output": str(args.output),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

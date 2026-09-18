"""Summarize saved main-case results without rerunning Qwen or touching targets."""

import argparse
import json
from pathlib import Path

from eval.metrics import aggregate
from eval.schemas.models import CaseResult


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-result", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError("Report already exists; refusing to overwrite")
    cases = [
        CaseResult.model_validate_json(path.read_text("utf-8"))
        for path in args.case_result
    ]
    summary = aggregate(cases)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(summary.model_dump(mode="json"), output, indent=2)
        output.write("\n")
    print(
        json.dumps(
            {
                "cases": summary.case_count,
                "baseline_commit": summary.baseline_commit,
                "three_class_headline_eligible": summary.three_class_headline_eligible,
                "output": str(args.output),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

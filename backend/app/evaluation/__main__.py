"""Command line: ``python -m app.evaluation`` from ``backend/``.

Runs the labelled fixtures through the passive family analyzers and prints a
TP/FP/FN table; ``--json`` writes the per-case results for the report.
"""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from app.evaluation.cases import DEFAULT_CASES_DIR, load_cases
from app.evaluation.metrics import FamilySummary, evaluate
from app.infrastructure.analyzers.registry import build_family_analyzers


def _fmt(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def render(summaries: dict[str, FamilySummary], verbose: bool) -> str:
    lines = [
        f"{'family':<18}{'cases':>6}{'TP':>5}{'FP':>5}{'FN':>5}{'TN':>5}"
        f"{'err':>5}{'prec':>7}{'recall':>8}{'F1':>6}{'avg ms':>9}{'max ms':>9}"
    ]
    for s in summaries.values():
        lines.append(
            f"{s.family:<18}{len(s.results):>6}{s.tp:>5}{s.fp:>5}{s.fn:>5}{s.tn:>5}"
            f"{s.errors:>5}{_fmt(s.precision):>7}{_fmt(s.recall):>8}{_fmt(s.f1):>6}"
            f"{s.avg_ms:>9.2f}{s.max_ms:>9.2f}"
        )
        if verbose:
            for r in s.results:
                if not r.passed:
                    lines.append(
                        f"  FAIL {r.case_id}: expected={sorted(r.expected)} "
                        f"predicted={sorted(r.predicted)} error={r.error}"
                    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.evaluation")
    parser.add_argument("--cases-dir", type=Path, default=DEFAULT_CASES_DIR)
    parser.add_argument("--family", action="append", help="limit to a family")
    parser.add_argument("--json", type=Path, help="write per-case results here")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    cases = load_cases(args.cases_dir, args.family)
    if not cases:
        print(f"No test cases found under {args.cases_dir}")
        return 1
    summaries = evaluate(cases, build_family_analyzers(args.family))
    print(render(summaries, args.verbose))
    if args.json:
        payload = {
            name: [asdict(r) for r in s.results] for name, s in summaries.items()
        }
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())

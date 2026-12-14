"""Compare modes on one fixed Tài dataset; default execution is offline rule only."""

import argparse
import csv
import json
from pathlib import Path

from app.domain.interfaces.llm_client import LLMClient
from app.evaluation.__main__ import CountingClient, load_factory, result_payload
from app.evaluation.cases import DEFAULT_CASES_DIR, load_cases
from app.evaluation.metrics import evaluate
from app.infrastructure.analyzers.registry import (
    FAMILY_ANALYZERS,
    build_family_analyzers,
)
from app.rag.bm25 import knowledge_base_retrievers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.evaluation.compare")
    parser.add_argument("--cases-dir", type=Path, default=DEFAULT_CASES_DIR)
    parser.add_argument(
        "--dataset", choices=("regression", "lab_capture", "juice_shop")
    )
    parser.add_argument("--family", action="append", choices=sorted(FAMILY_ANALYZERS))
    parser.add_argument(
        "--modes", nargs="+", choices=("rule", "llm", "rag"), default=["rule"]
    )
    parser.add_argument("--llm", metavar="MODULE:FACTORY")
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out_dir.exists():
        parser.error("--out-dir already exists; use a new run directory")
    if len(set(args.modes)) != len(args.modes):
        parser.error("Each mode may appear only once")
    if any(mode != "rule" for mode in args.modes) and not args.llm:
        parser.error("LLM/RAG runs need an explicit --llm factory")
    cases = load_cases(args.cases_dir, args.family, args.dataset)
    if not cases:
        parser.error("No matching cases; no experiment was run")

    runs = []
    rows = []
    for mode in args.modes:
        client = CountingClient(load_factory(args.llm)) if mode != "rule" else None
        if client and not isinstance(client.inner, LLMClient):
            parser.error("--llm factory must return an LLMClient")
        retrievers = knowledge_base_retrievers() if mode == "rag" else None
        analyzers = build_family_analyzers(args.family, client, retrievers)
        # Each mode receives the same labelled snapshot, including provenance;
        # an analyzer cannot modify another mode's cases.
        snapshot = [case.model_copy(deep=True) for case in cases]
        summaries = evaluate(snapshot, analyzers)
        payload = result_payload(cases, summaries, analyzers, mode, client)
        if client:
            config = getattr(client.inner, "config", None)
            payload["model"] = getattr(config, "model", None)
            payload["timeout_seconds"] = getattr(config, "timeout_seconds", None)
        runs.append(payload)
        for family, summary in payload["summaries"].items():
            rows.append(
                {
                    "requested_mode": mode,
                    "actual_mode": payload["family_modes"][family],
                    "family": family,
                    **summary,
                }
            )
        print(
            f"{mode}: {len(cases)} cases; "
            f"errors={sum(s.errors for s in summaries.values())}; "
            f"diagnostics={sum(s.diagnostics for s in summaries.values())}"
        )

    args.out_dir.mkdir(parents=True, exist_ok=False)
    report = {
        "counting": "TP/FP/FN count weakness names; TN and passed_cases count cases.",
        "latency": "Measured per case; p95 uses nearest rank; no warm-up excluded.",
        "runs": runs,
    }
    with (args.out_dir / "results.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    with (args.out_dir / "summary.csv").open(
        "x", newline="", encoding="utf-8"
    ) as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(
        "Saved results.json and summary.csv; dataset sources: "
        + json.dumps(runs[0]["dataset"]["sources"])
    )
    return 2 if any(row["errors"] or row["diagnostics"] for row in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())

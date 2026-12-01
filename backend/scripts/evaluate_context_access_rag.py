"""Evaluate Context-Dependent Access Control FAISS retrieval Recall@K."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.rag.context_access_analysis_service import ContextAccessAnalysisService
from app.rag.context_access_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_analysis,
    score_retrieval,
)
from app.rag.context_access_retrieval import ContextAccessRetrievalService


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--with-llm", action="store_true")
    parser.add_argument(
        "--out",
        default=str(
            Path(__file__).resolve().parents[1]
            / "data"
            / "evaluations"
            / "context_access_control"
            / "results.json"
        ),
    )
    args = parser.parse_args()

    retrieval = ContextAccessRetrievalService()
    retrieval_rows = []
    analysis_rows = []
    analyzer = ContextAccessAnalysisService(retrieval) if args.with_llm else None

    for case in CASES:
        tx = as_transaction(case)
        hits = retrieval.retrieve(tx, top_k=5)
        retrieval_rows.append(score_retrieval(case, [h.logic_id for h in hits]))
        if analyzer is not None:
            analysis_rows.append(score_analysis(case, analyzer.analyze(tx)))

    report = {
        "retrieval_summary": retrieval_summary(retrieval_rows),
        "retrieval_cases": retrieval_rows,
        "analysis_cases": analysis_rows,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["retrieval_summary"], indent=2))


if __name__ == "__main__":
    main()

"""Evaluate JWT/OAuth FAISS retrieval Recall@K and optionally grounded LLM output."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.rag.jwt_oauth_analysis_service import JwtOauthAnalysisService
from app.rag.jwt_oauth_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_analysis,
    score_retrieval,
)
from app.rag.jwt_oauth_retrieval import JwtOauthRetrievalService


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--with-llm", action="store_true")
    parser.add_argument(
        "--out",
        default=str(
            Path(__file__).resolve().parents[1]
            / "data"
            / "evaluations"
            / "jwt_oauth"
            / "results.json"
        ),
    )
    args = parser.parse_args()

    retrieval = JwtOauthRetrievalService()
    retrieval_rows = []
    analysis_rows = []
    analyzer = JwtOauthAnalysisService(retrieval) if args.with_llm else None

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

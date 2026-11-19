"""Score Authentication retrieval. LLM scoring is opt-in.

From backend:
..\\.venv\\Scripts\\python.exe -m scripts.evaluate_authentication_rag
..\\.venv\\Scripts\\python.exe -m scripts.evaluate_authentication_rag --llm

The dataset labels are fixed in app.rag.auth_eval. This script does not
rewrite them from the search result. It does not send LAB_MODE.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.rag.auth_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_analysis,
    score_retrieval,
)
from app.rag.auth_query import build_observation_query

_REPORT = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "evaluations"
    / "authentication"
    / "retrieval.json"
)


def retrieval_rows(service) -> list[dict]:
    rows = []
    for case in CASES:
        transaction = as_transaction(case)
        observation = build_observation_query(transaction)
        if "lab_mode" in observation.lower():
            raise RuntimeError(f"{case['case_id']} leaked lab_mode")
        hits = service.retrieve(transaction)
        row = score_retrieval(case, [hit.logic_id for hit in hits])
        row["observation"] = observation
        rows.append(row)
    return rows


def _llm_rows() -> dict:
    from app.rag.auth_analysis_service import AuthenticationAnalysisService
    from app.rag.auth_retrieval import AuthenticationRetrievalService

    service = AuthenticationAnalysisService(AuthenticationRetrievalService())
    rows = []
    for case in CASES:
        try:
            body = service.analyze(as_transaction(case))
        except Exception as exc:
            rows.append(
                {
                    "case_id": case["case_id"],
                    "passed": False,
                    "problems": [f"{type(exc).__name__}: {exc}"],
                }
            )
            continue
        row = score_analysis(case, body)
        row["endpoint_function"] = body.get("endpoint_function", "")
        row["hypothesis_types"] = [
            item.get("type") for item in body.get("hypotheses") or []
        ]
        rows.append(row)
    passed = sum(1 for row in rows if row["passed"])
    return {"passed": passed, "failed": len(rows) - passed, "cases": rows}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--llm",
        action="store_true",
        help="Also score one Ollama call per case. Requires Ollama.",
    )
    args = parser.parse_args()
    from app.rag.auth_retrieval import AuthenticationRetrievalService

    rows = retrieval_rows(AuthenticationRetrievalService())
    report = {"retrieval": retrieval_summary(rows), "cases": rows}
    if args.llm:
        report["llm"] = _llm_rows()
    _REPORT.parent.mkdir(parents=True, exist_ok=True)
    _REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["retrieval"], indent=2))
    if "llm" in report:
        llm = report["llm"]
        print(
            "llm",
            f"passed={llm['passed']}",
            f"failed={llm['failed']}",
            llm.get("blocker", ""),
        )
    print(f"wrote {_REPORT}")


if __name__ == "__main__":
    main()

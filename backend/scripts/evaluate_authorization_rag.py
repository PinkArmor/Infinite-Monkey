"""Evaluate Authorization retrieval without calling an LLM."""

from __future__ import annotations

import json
from pathlib import Path

from app.rag.authorization_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_retrieval,
)
from app.rag.authorization_retrieval import AuthorizationRetrievalService

_REPORT = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "evaluations"
    / "authorization"
    / "retrieval.json"
)


def main() -> None:
    service = AuthorizationRetrievalService()
    rows = []
    for case in CASES:
        hits = service.retrieve(as_transaction(case))
        row = score_retrieval(case, [hit.logic_id for hit in hits])
        rows.append(row)
        print(
            row["case_id"],
            "hit@5=" + str(row["hit_at_5"]),
            ",".join(row["retrieved_logic_ids"]),
        )
    summary = retrieval_summary(rows)
    report = {"retrieval": summary, "cases": rows}
    _REPORT.parent.mkdir(parents=True, exist_ok=True)
    _REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"wrote {_REPORT}")


if __name__ == "__main__":
    main()

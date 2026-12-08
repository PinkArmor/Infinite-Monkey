"""Phần F: đo truy xuất của bốn kho ghi chú logic, không ghi đè backend/data/evaluations/.

    cd backend && ../.venv/bin/python ../docs/do-luong/2026-12-08-danh-gia-lai/scripts/f_truy_xuat.py <tag>

Bốn script có sẵn (`backend/scripts/evaluate_{authentication,authorization,jwt_oauth,
context_access}_rag.py`) ghi kết quả vào `backend/data/evaluations/`, hai script trong đó
không có tham số đổi đường dẫn. Script này gọi đúng các hàm và bộ truy vấn (CASES) mà bốn
script đó dùng, theo đúng cách chúng gọi, rồi ghi sang raw/F_<kho>_<tag>.json. Không gọi mô
hình ngôn ngữ. Kho năm họ đo bằng lệnh có sẵn `python -m app.rag.evaluate --json <tệp>`.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT.parents[2] / "backend"
sys.path.insert(0, str(BACKEND))


def authentication() -> dict:
    from app.rag.auth_eval import retrieval_summary
    from app.rag.auth_retrieval import AuthenticationRetrievalService
    from scripts.evaluate_authentication_rag import retrieval_rows

    rows = retrieval_rows(AuthenticationRetrievalService())
    return {"retrieval": retrieval_summary(rows), "cases": rows}


def authorization() -> dict:
    from app.rag.authorization_eval import (CASES, as_transaction, retrieval_summary,
                                            score_retrieval)
    from app.rag.authorization_retrieval import AuthorizationRetrievalService

    service = AuthorizationRetrievalService()
    rows = [score_retrieval(case, [hit.logic_id for hit in service.retrieve(as_transaction(case))])
            for case in CASES]
    return {"retrieval": retrieval_summary(rows), "cases": rows}


def jwt_oauth() -> dict:
    from app.rag.jwt_oauth_eval import CASES, as_transaction, retrieval_summary, score_retrieval
    from app.rag.jwt_oauth_retrieval import JwtOauthRetrievalService

    service = JwtOauthRetrievalService()
    rows = [score_retrieval(case, [h.logic_id for h in service.retrieve(as_transaction(case), top_k=5)])
            for case in CASES]
    return {"retrieval": retrieval_summary(rows), "cases": rows}


def context_access() -> dict:
    from app.rag.context_access_eval import (CASES, as_transaction, retrieval_summary,
                                             score_retrieval)
    from app.rag.context_access_retrieval import ContextAccessRetrievalService

    service = ContextAccessRetrievalService()
    rows = [score_retrieval(case, [h.logic_id for h in service.retrieve(as_transaction(case), top_k=5)])
            for case in CASES]
    return {"retrieval": retrieval_summary(rows), "cases": rows}


def main() -> None:
    tag = sys.argv[1]
    for name, run in (("authentication", authentication), ("authorization", authorization),
                      ("jwt_oauth", jwt_oauth), ("context_access", context_access)):
        out = ROOT / "raw" / f"F_{name}_{tag}.json"
        if out.exists():
            raise SystemExit(f"{out} đã có; chọn tag khác")
        report = run()
        out.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        print(name, json.dumps(report["retrieval"]))


if __name__ == "__main__":
    main()

from app.rag.authorization_eval import CASES, as_transaction, score_retrieval
from app.rag.authorization_retrieval import AuthorizationRetrievalService


def test_authorization_retrieval_recall_at_five():
    service = AuthorizationRetrievalService()
    failures = []
    for case in CASES:
        hits = service.retrieve(as_transaction(case))
        row = score_retrieval(case, [hit.logic_id for hit in hits])
        if row["hit_at_5"] == 0.0:
            failures.append(
                f"{case['case_id']}: expected={row['expected_logic_ids']} "
                f"retrieved={row['retrieved_logic_ids']}"
            )
    assert not failures, "\n".join(failures)

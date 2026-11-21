import json

from app.rag.auth_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_analysis,
    score_retrieval,
)
from app.rag.auth_query import build_observation_query
from app.rag.logic_notes import load_logic_notes


def test_observation_states_a_missing_password_and_a_repeated_session():
    by_id = {case["case_id"]: case for case in CASES}
    empty = build_observation_query(as_transaction(by_id["parser-empty-login"]))
    fixation = build_observation_query(as_transaction(by_id["session-fixation"]))
    assert "The password field is absent." in empty
    assert "empty-secret" not in empty
    assert "The response repeats the request session id." in fixation
    assert "preauth-session" not in fixation
    workflow = build_observation_query(as_transaction(by_id["workflow-skip"]))
    assert "The token field is absent." in workflow
    php_missing = build_observation_query(
        as_transaction(by_id["gateway-php-missing-password"])
    )
    php_empty = build_observation_query(as_transaction(by_id["gateway-php-empty-body"]))
    assert "POST /php/login." in php_missing
    assert "The password field is absent." in php_missing
    assert "POST /php/login." in php_empty
    assert "Empty body." in php_empty
    reset = build_observation_query(
        as_transaction(
            {
                "transaction": {
                    "method": "POST",
                    "path": "/php/reset-password/complete",
                    "body": "username=alice",
                    "status": 200,
                    "response_body": "ok",
                }
            }
        )
    )
    assert "POST /php/reset-password/complete." in reset
    assert "The token field is absent." in reset


def test_dataset_labels_exist_and_requests_omit_lab_mode():
    known = {note.logic_id for note in load_logic_notes()}
    assert any(case["expected_logic_ids"] for case in CASES)
    assert any(not case["expected_logic_ids"] for case in CASES)
    for case in CASES:
        assert set(case["expected_logic_ids"]) <= known
        encoded = json.dumps(case["transaction"]).lower()
        assert "lab_mode" not in encoded
        observation = build_observation_query(as_transaction(case))
        assert "lab_mode" not in observation.lower()


def test_hit_and_mrr_ignore_negative_cases():
    rows = [
        score_retrieval(
            {"case_id": "labeled", "expected_logic_ids": ("LOGIC-ENUM-001",)},
            ["LOGIC-PARSER-001", "LOGIC-ENUM-001"],
        ),
        score_retrieval(
            {"case_id": "negative", "expected_logic_ids": ()},
            ["LOGIC-PARSER-001"],
        ),
    ]
    assert rows[0]["hit_at_1"] == 0.0
    assert rows[0]["hit_at_3"] == 1.0
    assert rows[0]["mrr"] == 0.5
    assert rows[1]["hit_at_5"] is None
    summary = retrieval_summary(rows)
    assert summary["labeled_cases"] == 1
    assert summary["negative_cases"] == 1
    assert summary["mrr"] == 0.5


def test_analysis_score_catches_a_false_positive_and_a_miss():
    case = {"case_id": "method-gate", "expect_hypotheses": "empty"}
    false_positive = score_analysis(
        case,
        {
            "needs_verification": True,
            "observed": "GET /admin. Status 200.",
            "retrieved_sources": [{"category": "parser_content_type"}],
            "hypotheses": [
                {
                    "type": "parser_content_type",
                    "evidence": ["GET /admin."],
                }
            ],
        },
    )
    assert "false_positive" in false_positive["problems"]
    missed = score_analysis(
        {
            "case_id": "workflow-skip",
            "expect_hypotheses": "authentication_workflow",
        },
        {
            "needs_verification": True,
            "observed": "Status 200.",
            "retrieved_sources": [{"category": "authentication_workflow"}],
            "hypotheses": [],
        },
    )
    assert missed["problems"] == ["missed_type"]
    logout = score_analysis(
        {"case_id": "logout-only", "expect_hypotheses": "unconfirmed"},
        {
            "needs_verification": True,
            "observed": "POST /logout. Status 200.",
            "retrieved_sources": [{"category": "session_invalidation"}],
            "endpoint_function": "Logout returned ok.",
            "hypotheses": [
                {
                    "type": "session_invalidation",
                    "reason": "The old id is still accepted.",
                    "evidence": ["POST /logout."],
                    "missing_information": [],
                    "recommended_checks": [],
                }
            ],
        },
    )
    assert "confirmed_claim" in logout["problems"]

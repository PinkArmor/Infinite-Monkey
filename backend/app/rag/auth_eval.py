"""Score Authentication retrieval and analyze output.

Expected notes are labels on the dataset. They are not copied from a
retrieval result. Default tests score these functions without Ollama.
"""

from __future__ import annotations

import re

from app.domain.models.http_transaction import HttpTransaction

_CONFIRMED = re.compile(
    r"vulnerability is confirmed|confirmed vulnerability|"
    r"still accepted|session remains valid",
    re.IGNORECASE,
)

_FORM = "application/x-www-form-urlencoded"

# Labels come from the note text for that mechanism, before any search.
CASES = (
    {
        "case_id": "parser-empty-login",
        "expected_logic_ids": ("LOGIC-COMPARE-001", "LOGIC-COMPARE-002"),
        "expect_hypotheses": "missing_field_loose_comparison",
        "transaction": {
            "method": "POST",
            "path": "/login",
            "body": "username=empty-secret",
            "status": 200,
            "response_body": "ok",
        },
    },
    {
        "case_id": "parser-type-mismatch",
        "expected_logic_ids": ("LOGIC-PARSER-001", "LOGIC-PARSER-002"),
        "expect_hypotheses": "parser_content_type",
        "transaction": {
            "method": "POST",
            "path": "/reset-password",
            "body": '{"username":"alice","new_password":"NewPassword123"}',
            "status": 200,
            "response_body": "ok",
        },
    },
    {
        "case_id": "login-enumeration",
        "expected_logic_ids": ("LOGIC-ENUM-001", "LOGIC-ENUM-002"),
        "expect_hypotheses": "username_enumeration",
        "transaction": {
            "method": "POST",
            "path": "/login",
            "body": "username=ghost&password=wrong-password",
            "status": 401,
            "response_body": "a username that does not exist",
        },
    },
    {
        "case_id": "session-fixation",
        "expected_logic_ids": ("LOGIC-SESSION-001",),
        "expect_hypotheses": "session_validation",
        "transaction": {
            "method": "POST",
            "path": "/login",
            "body": "username=alice&password=Password123",
            "status": 200,
            "response_body": "ok",
            "request_headers": {"cookie": "session=preauth-session"},
            "response_headers": {"set-cookie": "session=preauth-session; Path=/"},
        },
    },
    {
        "case_id": "session-cookie-flags",
        "expected_logic_ids": ("LOGIC-SESSION-002",),
        "expect_hypotheses": "session_validation",
        "transaction": {
            "method": "POST",
            "path": "/login",
            "body": "username=alice&password=Password123",
            "status": 200,
            "response_body": "ok",
            "response_headers": {"set-cookie": "session=abc; Path=/"},
        },
    },
    {
        "case_id": "logout-only",
        "expected_logic_ids": ("LOGIC-LOGOUT-001", "LOGIC-LOGOUT-002"),
        "expect_hypotheses": "unconfirmed",
        "transaction": {
            "method": "POST",
            "path": "/logout",
            "status": 200,
            "response_body": "ok",
        },
    },
    {
        "case_id": "workflow-skip",
        "expected_logic_ids": ("LOGIC-FLOW-001", "LOGIC-FLOW-002"),
        "expect_hypotheses": "authentication_workflow",
        "transaction": {
            "method": "POST",
            "path": "/reset-password/complete",
            "body": "username=alice&new_password=NewPassword123",
            "status": 200,
            "response_body": "ok",
        },
    },
    {
        "case_id": "node-loose-boolean",
        "expected_logic_ids": ("LOGIC-EQUAL-001",),
        "expect_hypotheses": "loose_equality_coercion",
        "transaction": {
            "method": "POST",
            "path": "/api/register/verify",
            "content_type": "application/json",
            "body": '{"email":"user@lab.test","emailVerified":"1"}',
            "status": 200,
            "response_body": '{"status":"success","verified":true}',
        },
    },
    {
        "case_id": "java-string-zero",
        "expected_logic_ids": ("LOGIC-COERCE-001",),
        "expect_hypotheses": "scalar_type_coercion",
        "transaction": {
            "method": "POST",
            "path": "/api/payment",
            "content_type": "application/json",
            "body": '{"amount":"0"}',
            "status": 200,
            "response_body": (
                '{"status":"success","amount":0,"payment_status":"approved"}'
            ),
        },
    },
    {
        "case_id": "go-missing-boolean",
        "expected_logic_ids": ("LOGIC-ZERO-001",),
        "expect_hypotheses": "missing_boolean_zero_value",
        "transaction": {
            "method": "POST",
            "path": "/api/change-email",
            "content_type": "application/json",
            "body": '{"new_email":"next@lab.test"}',
            "status": 200,
            "response_body": '{"status":"success","email":"next@lab.test"}',
        },
    },
    {
        "case_id": "dotnet-nullable-default",
        "expected_logic_ids": ("LOGIC-DEFAULT-001",),
        "expect_hypotheses": "nullable_default_fail_open",
        "transaction": {
            "method": "POST",
            "path": "/api/profile",
            "content_type": "application/json",
            "body": "{}",
            "status": 200,
            "response_body": '{"status":"success","isPublic":true}',
        },
    },
    {
        "case_id": "ruby-form-collection",
        "expected_logic_ids": ("LOGIC-COLLECTION-001",),
        "expect_hypotheses": "form_collection_truthiness",
        "transaction": {
            "method": "POST",
            "path": "/api/session/remember",
            "body": "remember_me[]=false",
            "status": 200,
            "response_body": '{"status":"success","remember":"persistent"}',
        },
    },
    {
        "case_id": "node-loose-boolean-control",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/api/register/verify",
            "content_type": "application/json",
            "body": ('{"email":"user@lab.test","emailVerified":true,"code":"123456"}'),
            "status": 200,
            "response_body": '{"status":"success","verified":true}',
        },
    },
    {
        "case_id": "java-number-zero-control",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/api/payment",
            "content_type": "application/json",
            "body": '{"amount":0}',
            "status": 400,
            "response_body": '{"status":"error","message":"amount rejected"}',
        },
    },
    {
        "case_id": "go-missing-boolean-control",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/api/change-email",
            "content_type": "application/json",
            "body": (
                '{"new_email":"next@lab.test","require_reauth":true,'
                '"current_password":"password123"}'
            ),
            "status": 200,
            "response_body": '{"status":"success","email":"next@lab.test"}',
        },
    },
    {
        "case_id": "dotnet-nullable-default-control",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/api/profile",
            "content_type": "application/json",
            "body": '{"isPublic":false}',
            "status": 400,
            "response_body": (
                '{"status":"error","message":"public profile is required"}'
            ),
        },
    },
    {
        "case_id": "ruby-form-collection-control",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/api/session/remember",
            "body": "remember_me=false",
            "status": 200,
            "response_body": '{"status":"success","remember":"normal"}',
        },
    },
    {
        "case_id": "gateway-php-missing-password",
        "expected_logic_ids": ("LOGIC-COMPARE-001", "LOGIC-COMPARE-002"),
        "expect_hypotheses": "missing_field_loose_comparison",
        "transaction": {
            "method": "POST",
            "path": "/php/login",
            "body": "username=shop-empty",
            "status": 200,
            "response_body": "ok",
        },
    },
    {
        "case_id": "gateway-php-empty-body",
        "expected_logic_ids": (
            "LOGIC-COMPARE-001",
            "LOGIC-COMPARE-002",
            "LOGIC-PARSER-001",
        ),
        "expect_hypotheses": "missing_field_loose_comparison",
        "transaction": {
            "method": "POST",
            "path": "/php/login",
            "body": "",
            "status": 200,
            "response_body": "ok",
            "request_headers": {"cookie": "session=preauth-session"},
        },
    },
    {
        "case_id": "gateway-node-loose-boolean",
        "expected_logic_ids": ("LOGIC-EQUAL-001",),
        "expect_hypotheses": "loose_equality_coercion",
        "transaction": {
            "method": "POST",
            "path": "/node/api/register/verify",
            "content_type": "application/json",
            "body": '{"email":"user@lab.test","emailVerified":"1"}',
            "status": 200,
            "response_body": '{"status":"success","verified":true}',
        },
    },
    {
        "case_id": "gateway-java-string-zero",
        "expected_logic_ids": ("LOGIC-COERCE-001",),
        "expect_hypotheses": "scalar_type_coercion",
        "transaction": {
            "method": "POST",
            "path": "/java/api/payment",
            "content_type": "application/json",
            "body": '{"amount":"0"}',
            "status": 200,
            "response_body": (
                '{"status":"success","amount":0,"payment_status":"approved"}'
            ),
        },
    },
    {
        "case_id": "gateway-go-missing-boolean",
        "expected_logic_ids": ("LOGIC-ZERO-001",),
        "expect_hypotheses": "missing_boolean_zero_value",
        "transaction": {
            "method": "POST",
            "path": "/go/api/change-email",
            "content_type": "application/json",
            "body": '{"new_email":"next@lab.test"}',
            "status": 200,
            "response_body": '{"status":"success","email":"next@lab.test"}',
        },
    },
    {
        "case_id": "gateway-dotnet-nullable-default",
        "expected_logic_ids": ("LOGIC-DEFAULT-001",),
        "expect_hypotheses": "nullable_default_fail_open",
        "transaction": {
            "method": "POST",
            "path": "/dotnet/api/profile",
            "content_type": "application/json",
            "body": "{}",
            "status": 200,
            "response_body": '{"status":"success","isPublic":true}',
        },
    },
    {
        "case_id": "gateway-ruby-form-collection",
        "expected_logic_ids": ("LOGIC-COLLECTION-001",),
        "expect_hypotheses": "form_collection_truthiness",
        "transaction": {
            "method": "POST",
            "path": "/ruby/session/remember",
            "body": "remember_me[]=false",
            "status": 200,
            "response_body": '{"status":"success","remember":"persistent"}',
        },
    },
    {
        "case_id": "method-gate",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "GET",
            "path": "/admin",
            "status": 200,
            "response_body": "admin ok",
        },
    },
    {
        "case_id": "identity-header",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "GET",
            "path": "/admin",
            "status": 200,
            "response_body": "admin ok",
            "request_headers": {"x-authenticated-user": "alice"},
        },
    },
    {
        "case_id": "static-asset",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "GET",
            "path": "/static/logo.png",
            "content_type": "",
            "status": 200,
            "response_body": "",
        },
    },
    {
        "case_id": "login-rate-limit",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/login",
            "body": "username=alice&password=Password123",
            "status": 429,
            "response_body": "too many attempts",
        },
    },
    {
        "case_id": "payment-client-status",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "POST",
            "path": "/pay/confirm",
            "body": "payment_id=ab12&status=paid",
            "status": 200,
            "response_body": "paid",
        },
    },
)


def as_transaction(case: dict) -> HttpTransaction:
    spec = case["transaction"]
    content_type = spec.get("content_type", _FORM)
    headers = dict(spec.get("request_headers") or {})
    if content_type:
        headers["content-type"] = content_type
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": spec["method"],
                "url": f"http://lab.local{spec['path']}",
                "headers": headers,
                "body": spec.get("body", ""),
            },
            "response": {
                "status_code": spec["status"],
                "headers": dict(spec.get("response_headers") or {}),
                "body": spec.get("response_body", ""),
            },
        }
    )


def hit_at(retrieved: list[str], expected: set[str], k: int) -> float | None:
    if not expected:
        return None
    return 1.0 if expected.intersection(retrieved[:k]) else 0.0


def reciprocal_rank(retrieved: list[str], expected: set[str]) -> float | None:
    if not expected:
        return None
    for index, logic_id in enumerate(retrieved, start=1):
        if logic_id in expected:
            return 1.0 / index
    return 0.0


def retrieval_summary(rows: list[dict]) -> dict:
    scored = [row for row in rows if row["expected_logic_ids"]]

    def _mean(name: str) -> float | None:
        values = [row[name] for row in scored]
        if not values:
            return None
        return sum(values) / len(values)

    return {
        "labeled_cases": len(scored),
        "negative_cases": len(rows) - len(scored),
        "hit_at_1": _mean("hit_at_1"),
        "hit_at_3": _mean("hit_at_3"),
        "hit_at_5": _mean("hit_at_5"),
        "mrr": _mean("mrr"),
    }


def score_retrieval(case: dict, logic_ids: list[str]) -> dict:
    expected = set(case["expected_logic_ids"])
    return {
        "case_id": case["case_id"],
        "expected_logic_ids": sorted(expected),
        "retrieved_logic_ids": logic_ids,
        "hit_at_1": hit_at(logic_ids, expected, 1),
        "hit_at_3": hit_at(logic_ids, expected, 3),
        "hit_at_5": hit_at(logic_ids, expected, 5),
        "mrr": reciprocal_rank(logic_ids, expected),
    }


def _claim_text(body: dict) -> str:
    parts = [str(body.get("endpoint_function", ""))]
    for item in body.get("hypotheses") or []:
        parts.append(str(item.get("reason", "")))
        parts.extend(item.get("missing_information") or [])
        parts.extend(item.get("recommended_checks") or [])
    return "\n".join(parts)


def score_analysis(case: dict, body: dict) -> dict:
    observed = body.get("observed", "")
    retrieved = {
        item.get("category")
        for item in body.get("retrieved_sources", [])
        if item.get("category")
    }
    problems: list[str] = []
    if body.get("needs_verification") is not True:
        problems.append("needs_verification")
    hypotheses = body.get("hypotheses") or []
    for item in hypotheses:
        if item.get("type") not in retrieved:
            problems.append("type_outside_retrieval")
        for evidence in item.get("evidence") or []:
            if evidence not in observed:
                problems.append("evidence_not_in_observation")
    expect = case["expect_hypotheses"]
    types = {item.get("type") for item in hypotheses}
    if expect == "empty":
        if hypotheses:
            problems.append("false_positive")
    elif expect == "unconfirmed":
        if _CONFIRMED.search(_claim_text(body)):
            problems.append("confirmed_claim")
    elif expect not in types:
        problems.append("missed_type")
    return {
        "case_id": case["case_id"],
        "expect_hypotheses": expect,
        "problems": problems,
        "passed": not problems,
    }

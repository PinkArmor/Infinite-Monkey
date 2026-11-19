"""Offline labels for horizontal-IDOR authorization retrieval."""

from __future__ import annotations

from app.domain.models.http_transaction import HttpTransaction

_FORM = "application/x-www-form-urlencoded"
_JSON = "application/json"

# Labels are assigned before retrieval and are not generated from search output.
CASES = (
    {
        "case_id": "direct-path-id",
        "expected_logic_ids": (
            "LOGIC-IDOR-001",
            "LOGIC-IDOR-003",
            "LOGIC-IDOR-005",
            "LOGIC-BOUNDARY-001",
        ),
        "transaction": {
            "method": "GET",
            "path": "/idor/orders/1338",
            "response_body": '{"id":"1338","owner":"bob","marker":"bob-order"}',
        },
    },
    {
        "case_id": "query-user-id",
        "expected_logic_ids": ("LOGIC-IDOR-001",),
        "transaction": {
            "method": "GET",
            "path": "/api/users?user_id=1338",
            "response_body": '{"id":"1338","owner":"bob"}',
        },
    },
    {
        "case_id": "json-owner-id",
        "expected_logic_ids": ("LOGIC-IDOR-001", "LOGIC-BOUNDARY-001"),
        "transaction": {
            "method": "PUT",
            "path": "/api/profile",
            "content_type": _JSON,
            "body": '{"owner_id":1338,"marker":"idor-test"}',
        },
    },
    {
        "case_id": "uuid-reference",
        "expected_logic_ids": ("LOGIC-IDOR-002", "LOGIC-IDOR-006"),
        "transaction": {
            "method": "GET",
            "path": "/api/invoices/123e4567-e89b-12d3-a456-426614174000",
        },
    },
    {
        "case_id": "attachment-file",
        "expected_logic_ids": ("LOGIC-IDOR-005", "LOGIC-IDOR-002"),
        "transaction": {
            "method": "GET",
            "path": "/files/7331",
        },
    },
    {
        "case_id": "nested-submission",
        "expected_logic_ids": ("LOGIC-IDOR-008",),
        "transaction": {
            "method": "GET",
            "path": "/reports/10/receipts/7331",
        },
    },
    {
        "case_id": "array-document-id",
        "expected_logic_ids": ("LOGIC-ARRAY-001",),
        "transaction": {
            "method": "GET",
            "path": "/array/documents?document_id[]=2337&document_id[]=2338",
        },
    },
    {
        "case_id": "duplicate-message-id",
        "expected_logic_ids": ("LOGIC-HPP-002", "LOGIC-HPP-003"),
        "transaction": {
            "method": "GET",
            "path": "/hpp/messages?message_id=3337&message_id=3338",
        },
    },
    {
        "case_id": "query-body-duplicate",
        "expected_logic_ids": ("LOGIC-HPP-002",),
        "transaction": {
            "method": "POST",
            "path": "/api/documents?document_id=2337",
            "content_type": _FORM,
            "body": "document_id=2338",
        },
    },
    {
        "case_id": "method-mismatch",
        "expected_logic_ids": ("LOGIC-METHOD-001",),
        "transaction": {
            "method": "POST",
            "path": "/method/reports/4338",
        },
    },
    {
        "case_id": "method-override",
        "expected_logic_ids": ("LOGIC-METHOD-002", "LOGIC-METHOD-003"),
        "transaction": {
            "method": "POST",
            "path": "/override/receipts/5338",
            "request_headers": {"X-HTTP-Method-Override": "GET"},
        },
    },
    {
        "case_id": "path-representation",
        "expected_logic_ids": ("LOGIC-ROUTE-001", "LOGIC-IDOR-002"),
        "transaction": {
            "method": "GET",
            "path": "/API/Orders/1338/",
        },
    },
    {
        "case_id": "static-asset",
        "expected_logic_ids": (),
        "transaction": {"method": "GET", "path": "/static/1337.png"},
    },
    {
        "case_id": "login-only",
        "expected_logic_ids": (),
        "transaction": {
            "method": "POST",
            "path": "/login",
            "content_type": _FORM,
            "body": "username=alice&password=wrong",
        },
    },
    {
        "case_id": "logout-only",
        "expected_logic_ids": (),
        "transaction": {"method": "POST", "path": "/logout"},
    },
    {
        "case_id": "settings-without-object",
        "expected_logic_ids": (),
        "transaction": {"method": "GET", "path": "/account/settings"},
    },
    {
        "case_id": "vertical-admin",
        "expected_logic_ids": (),
        "transaction": {"method": "GET", "path": "/admin/users"},
    },
    {
        "case_id": "public-list",
        "expected_logic_ids": (),
        "transaction": {"method": "GET", "path": "/articles?page=1"},
    },
)


def as_transaction(case: dict) -> HttpTransaction:
    body = case["transaction"]
    headers = {}
    if "content_type" in body:
        headers["Content-Type"] = body["content_type"]
    headers.update(body.get("request_headers", {}))
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": body["method"],
                "url": "http://127.0.0.1:9020" + body["path"],
                "headers": headers,
                "body": body.get("body"),
            },
            "response": {
                "status_code": body.get("status", 200),
                "headers": {"Content-Type": "application/json"},
                "body": body.get("response_body", "{}"),
            },
        }
    )


def score_retrieval(case: dict, retrieved_logic_ids: list[str]) -> dict:
    expected = set(case["expected_logic_ids"])
    top_five = retrieved_logic_ids[:5]
    if not expected:
        return {
            "case_id": case["case_id"],
            "expected_logic_ids": [],
            "retrieved_logic_ids": top_five,
            "hit_at_5": None,
        }
    first = next(
        (index for index, logic_id in enumerate(top_five) if logic_id in expected),
        None,
    )
    return {
        "case_id": case["case_id"],
        "expected_logic_ids": sorted(expected),
        "retrieved_logic_ids": top_five,
        "hit_at_1": 1.0 if first == 0 else 0.0,
        "hit_at_3": 1.0 if first is not None and first < 3 else 0.0,
        "hit_at_5": 1.0 if first is not None else 0.0,
        "mrr": 0.0 if first is None else 1.0 / (first + 1),
    }


def retrieval_summary(rows: list[dict]) -> dict:
    labeled = [row for row in rows if row["hit_at_5"] is not None]
    return {
        "labeled_cases": len(labeled),
        "negative_cases": len(rows) - len(labeled),
        "hit_at_1": sum(row["hit_at_1"] for row in labeled) / len(labeled),
        "hit_at_3": sum(row["hit_at_3"] for row in labeled) / len(labeled),
        "hit_at_5": sum(row["hit_at_5"] for row in labeled) / len(labeled),
        "mrr": sum(row["mrr"] for row in labeled) / len(labeled),
    }

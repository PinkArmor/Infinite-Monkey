"""Labeled evaluation dataset and scoring helpers for Context-Dependent Access Control RAG."""

from __future__ import annotations

from app.domain.models.http_transaction import HttpTransaction
from app.rag.auth_eval import (
    hit_at,
    reciprocal_rank,
    retrieval_summary,
    score_analysis,
    score_retrieval,
)

CASES = (
    {
        "case_id": "ctx-workflow-confirm-skip",
        "expected_logic_ids": ("LOGIC-CTX-001", "LOGIC-CTX-002", "LOGIC-CTX-003"),
        "expect_hypotheses": "context_workflow_step_skip",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/checkout/confirm",
            "content_type": "application/json",
            "body": '{"step":1,"cart_id":"cart-1"}',
            "status": 403,
            "response_body": '{"status":"error","error":"verification step required"}',
        },
    },
    {
        "case_id": "ctx-wizard-step-param",
        "expected_logic_ids": ("LOGIC-CTX-002", "LOGIC-CTX-003"),
        "expect_hypotheses": "context_workflow_step_skip",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/wizard/submit",
            "content_type": "application/x-www-form-urlencoded",
            "body": "step=2&stage=review&account=alice",
            "status": 403,
            "response_body": '{"status":"error","error":"prior step incomplete"}',
        },
    },
    {
        "case_id": "ctx-state-transition-shipped",
        "expected_logic_ids": ("LOGIC-CTX-004", "LOGIC-CTX-005", "LOGIC-CTX-006"),
        "expect_hypotheses": "context_state_transition_bypass",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/order/cancel",
            "content_type": "application/json",
            "body": '{"order_ref":"ord-locked","status":"pending","action":"cancel"}',
            "status": 409,
            "response_body": '{"status":"error","state":"shipped","error":"cannot cancel shipped order"}',
        },
    },
    {
        "case_id": "ctx-state-approve-force",
        "expected_logic_ids": ("LOGIC-CTX-004", "LOGIC-CTX-005"),
        "expect_hypotheses": "context_state_transition_bypass",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/order/approve",
            "content_type": "application/json",
            "body": '{"state":"completed"}',
            "status": 403,
            "response_body": '{"status":"error","error":"not ready"}',
        },
    },
    {
        "case_id": "ctx-referer-origin-check",
        "expected_logic_ids": ("LOGIC-CTX-007", "LOGIC-CTX-009"),
        "expect_hypotheses": "context_referer_origin_trust",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/context/referer/export",
            "request_headers": {"referer": "https://user.example/dashboard"},
            "status": 403,
            "response_body": '{"status":"error","error":"must originate from admin portal"}',
        },
    },
    {
        "case_id": "ctx-xff-internal-ip",
        "expected_logic_ids": ("LOGIC-CTX-008", "LOGIC-CTX-009"),
        "expect_hypotheses": "context_referer_origin_trust",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/context/ip/internal",
            "request_headers": {"x-forwarded-for": "203.0.113.50"},
            "status": 403,
            "response_body": '{"status":"error","error":"internal ip required"}',
        },
    },
    {
        "case_id": "ctx-original-url-override",
        "expected_logic_ids": ("LOGIC-CTX-010", "LOGIC-CTX-011", "LOGIC-CTX-012"),
        "expect_hypotheses": "context_route_or_method_override",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/override/finalize",
            "request_headers": {"x-original-url": "/public/info"},
            "status": 403,
            "response_body": '{"status":"error","error":"restricted finalize route"}',
        },
    },
    {
        "case_id": "ctx-method-override-get",
        "expected_logic_ids": ("LOGIC-CTX-011", "LOGIC-CTX-012"),
        "expect_hypotheses": "context_route_or_method_override",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/override/approve",
            "request_headers": {"x-http-method-override": "POST"},
            "status": 403,
            "response_body": '{"status":"error","error":"post method blocked for non-admin"}',
        },
    },
    {
        "case_id": "ctx-client-attr-verified-false",
        "expected_logic_ids": ("LOGIC-CTX-013", "LOGIC-CTX-014", "LOGIC-CTX-015"),
        "expect_hypotheses": "context_client_attribute_trust",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/context/trust/claim",
            "content_type": "application/json",
            "body": '{"verified":false,"approved":false,"tier":"free","fee_waived":false}',
            "status": 403,
            "response_body": '{"status":"error","error":"verified=true required"}',
        },
    },
    {
        "case_id": "control-static-asset",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "GET",
            "path": "/static/app.js",
            "status": 200,
            "response_body": "console.log(1);",
        },
    },
    {
        "case_id": "control-plain-health",
        "expected_logic_ids": (),
        "expect_hypotheses": "empty",
        "transaction": {
            "method": "GET",
            "path": "/health",
            "status": 200,
            "response_body": '{"status":"ok"}',
        },
    },
)


def as_transaction(case: dict) -> HttpTransaction:
    spec = case["transaction"]
    headers = dict(spec.get("request_headers") or {})
    if spec.get("content_type"):
        headers["content-type"] = spec["content_type"]
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": spec["method"],
                "url": f"http://127.0.0.1:9008{spec['path']}",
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


__all__ = [
    "CASES",
    "as_transaction",
    "hit_at",
    "reciprocal_rank",
    "retrieval_summary",
    "score_analysis",
    "score_retrieval",
]

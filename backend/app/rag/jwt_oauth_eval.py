"""Labeled evaluation dataset and scoring helpers for JWT and OAuth RAG."""

from __future__ import annotations

import base64
import json

from app.domain.models.http_transaction import HttpTransaction
from app.rag.auth_eval import (
    hit_at,
    reciprocal_rank,
    retrieval_summary,
    score_analysis,
    score_retrieval,
)


def _make_jwt(header: dict, payload: dict, sig: str = "sigbytes") -> str:
    h = (
        base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode())
        .rstrip(b"=")
        .decode()
    )
    p = (
        base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{h}.{p}.{sig}"


_USER_HS256_JWT = _make_jwt(
    {"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "role": "user", "exp": 1999999999}
)
_KID_JWT = _make_jwt(
    {"alg": "HS256", "typ": "JWT", "kid": "default"},
    {"sub": "alice", "role": "user", "exp": 1999999999},
)
_NOEXP_JWT = _make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "alice", "role": "user"})

CASES = (
    {
        "case_id": "jwt-alg-none-header",
        "expected_logic_ids": ("LOGIC-JWT-001", "LOGIC-JWT-002"),
        "expect_hypotheses": "jwt_alg_none",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/jwt/alg-none/admin",
            "request_headers": {"authorization": f"Bearer {_USER_HS256_JWT}"},
            "status": 403,
            "response_body": '{"status":"error","error":"admin role required"}',
        },
    },
    {
        "case_id": "jwt-unverified-signature",
        "expected_logic_ids": ("LOGIC-JWT-003", "LOGIC-JWT-004"),
        "expect_hypotheses": "jwt_unverified_signature",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/jwt/unverified/admin",
            "request_headers": {"authorization": f"Bearer {_USER_HS256_JWT}"},
            "status": 403,
            "response_body": '{"status":"error","error":"admin role required"}',
        },
    },
    {
        "case_id": "jwt-weak-hmac-hs256",
        "expected_logic_ids": ("LOGIC-JWT-005", "LOGIC-JWT-006"),
        "expect_hypotheses": "jwt_weak_hmac_or_alg_confusion",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/jwt/weak-hmac/admin",
            "request_headers": {"authorization": f"Bearer {_USER_HS256_JWT}"},
            "status": 403,
            "response_body": '{"status":"error","error":"admin role required"}',
        },
    },
    {
        "case_id": "jwt-kid-header-injection",
        "expected_logic_ids": ("LOGIC-JWT-007", "LOGIC-JWT-008"),
        "expect_hypotheses": "jwt_header_injection",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/jwt/kid/admin",
            "request_headers": {"authorization": f"Bearer {_KID_JWT}"},
            "status": 403,
            "response_body": '{"status":"error","error":"admin role required"}',
        },
    },
    {
        "case_id": "jwt-missing-exp-claim",
        "expected_logic_ids": ("LOGIC-JWT-009",),
        "expect_hypotheses": "jwt_claim_validation",
        "transaction": {
            "method": "GET",
            "path": "/api/profile",
            "request_headers": {"authorization": f"Bearer {_NOEXP_JWT}"},
            "status": 200,
            "response_body": '{"status":"success","user":"alice"}',
        },
    },
    {
        "case_id": "oauth-redirect-uri-bypass",
        "expected_logic_ids": ("LOGIC-OAUTH-001", "LOGIC-OAUTH-002"),
        "expect_hypotheses": "oauth_redirect_uri_bypass",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/oauth/authorize?client_id=demo-client&redirect_uri=http://127.0.0.1:9007/callback&response_type=code&state=xyz",
            "status": 302,
            "response_headers": {
                "location": "http://127.0.0.1:9007/callback?code=abc&state=xyz"
            },
        },
    },
    {
        "case_id": "oauth-missing-state-csrf",
        "expected_logic_ids": ("LOGIC-OAUTH-003", "LOGIC-OAUTH-004"),
        "expect_hypotheses": "oauth_missing_state_csrf",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/oauth/callback?code=lab-auth-code-123",
            "status": 200,
            "response_body": '{"status":"success","authenticated":true}',
        },
    },
    {
        "case_id": "oauth-pkce-code-exchange",
        "expected_logic_ids": ("LOGIC-OAUTH-005", "LOGIC-OAUTH-006"),
        "expect_hypotheses": "oauth_code_pkce_replay",
        "transaction": {
            "method": "POST",
            "path": "/vulnerable/oauth/token",
            "content_type": "application/x-www-form-urlencoded",
            "body": "grant_type=authorization_code&code=lab-auth-code-123&client_id=demo-client",
            "status": 200,
            "response_body": '{"status":"success","token_type":"Bearer"}',
        },
    },
    {
        "case_id": "oauth-scope-escalation",
        "expected_logic_ids": ("LOGIC-OAUTH-007", "LOGIC-OAUTH-008"),
        "expect_hypotheses": "oauth_scope_client_trust",
        "transaction": {
            "method": "GET",
            "path": "/vulnerable/oauth/authorize?client_id=demo-client&redirect_uri=http://127.0.0.1:9007/cb&response_type=token&scope=openid+profile&state=abc",
            "status": 302,
            "response_headers": {
                "location": "http://127.0.0.1:9007/cb#access_token=tok"
            },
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
                "url": f"http://127.0.0.1:9007{spec['path']}",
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

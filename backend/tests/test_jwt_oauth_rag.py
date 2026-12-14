"""Tests for JWT and OAuth 2.0 RAG retrieval, redaction, grounded analysis, and routes."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.main as main_module
from app.domain.models.http_transaction import HttpTransaction
from app.rag.jwt_oauth_analysis_service import (
    JwtOauthAnalysisService,
    JwtOauthOutputError,
    parse_jwt_oauth_output,
)
from app.rag.jwt_oauth_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_retrieval,
)
from app.rag.jwt_oauth_prompt import build_jwt_oauth_prompt
from app.rag.jwt_oauth_query import (
    build_jwt_oauth_observation,
    extract_jwt_locations,
    extract_oauth_params,
    has_jwt_oauth_signal,
)
from app.rag.jwt_oauth_retrieval import JwtOauthRetrievalService
from app.rag.logic_notes import jwt_oauth_corpus, load_logic_notes


def _make_jwt(header: dict, payload: dict, sig: str = "secret_sig_bytes_999") -> str:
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


def _tx(
    method: str = "GET",
    url: str = "http://127.0.0.1:9007/vulnerable/jwt/alg-none/admin",
    headers: dict[str, str] | None = None,
    body: str = "",
    status_code: int = 403,
    response_headers: dict[str, str] | None = None,
    response_body: str = '{"status":"error","error":"admin role required"}',
) -> HttpTransaction:
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": url,
                "headers": headers or {},
                "body": body,
            },
            "response": {
                "status_code": status_code,
                "headers": response_headers or {},
                "body": response_body,
            },
        }
    )


@dataclass
class _FakeHit:
    logic_id: str
    category: str
    text: str
    source_url: str
    score: float


class _FakeRetrieval:
    def __init__(self, hits):
        self.hits = list(hits)
        self.calls = 0

    def retrieve(self, transaction: HttpTransaction, top_k: int = 5):
        del transaction
        self.calls += 1
        return self.hits[:top_k]


class _FakeModel:
    def __init__(self, payload: dict):
        self.payload = payload
        self.calls = 0

    def generate_structured(self, prompt: str, schema: dict):
        del prompt, schema
        self.calls += 1
        return SimpleNamespace(text=json.dumps(self.payload), model="fake-qwen")


def test_jwt_oauth_notes_have_unique_ids_and_real_urls():
    corpus = jwt_oauth_corpus()
    notes = load_logic_notes(corpus.notes_dir)
    assert len(notes) == 17
    ids = [note.logic_id for note in notes]
    assert len(ids) == len(set(ids))
    assert all(
        note.source_url.startswith("https://")
        and any(
            host in note.source_url
            for host in (
                "portswigger.net",
                "cheatsheetseries.owasp.org",
                "datatracker.ietf.org",
                "oauth.net",
            )
        )
        for note in notes
    )


def test_observation_extracts_decoded_claims_and_redacts_raw_tokens_and_secrets():
    raw_jwt = _make_jwt(
        {"alg": "HS256", "typ": "JWT", "kid": "default"},
        {"sub": "alice", "role": "user", "exp": 1999999999},
        sig="SECRET_SIGNATURE_SHOULD_NOT_LEAK",
    )
    tx = _tx(
        method="POST",
        url="http://127.0.0.1:9007/oauth/token?client_secret=super-secret-value&state=abc123",
        headers={
            "authorization": f"Bearer {raw_jwt}",
            "content-type": "application/x-www-form-urlencoded",
        },
        body="grant_type=authorization_code&code=my_code&client_id=demo&code_verifier=my_secret_verifier",
        response_headers={"set-cookie": "session=dontleakme; HttpOnly"},
    )
    assert [item.location for item in extract_jwt_locations(tx)] == [
        "header:Authorization"
    ]
    assert "grant_type" in extract_oauth_params(tx)
    obs = build_jwt_oauth_observation(tx)
    assert "SECRET_SIGNATURE_SHOULD_NOT_LEAK" not in obs
    assert "super-secret-value" not in obs
    assert "my_secret_verifier" not in obs
    assert "dontleakme" not in obs
    assert "alg=HS256" in obs
    assert "JWT header parameter kid present." in obs
    assert "JWT claim role: user." in obs
    assert has_jwt_oauth_signal(obs)


def test_lazy_retrieval_does_not_load_model_at_init():
    service = JwtOauthRetrievalService(
        index_dir=Path("/nonexistent/dir"),
        notes_dir=jwt_oauth_corpus().notes_dir,
    )
    assert service._index is None


def test_saved_jwt_oauth_index_achieves_perfect_recall_at_5():
    retrieval = JwtOauthRetrievalService()
    rows = []
    for case in CASES:
        hits = retrieval.retrieve(as_transaction(case), top_k=5)
        rows.append(score_retrieval(case, [h.logic_id for h in hits]))
    summary = retrieval_summary(rows)
    assert summary["labeled_cases"] == 9
    assert summary["negative_cases"] == 2
    assert summary["hit_at_5"] == 1.0
    assert summary["hit_at_3"] >= 0.75


def test_parse_output_enforces_exact_observation_evidence_and_allows_empty_abstain():
    obs = "Request: GET /vulnerable/jwt/alg-none/admin\nJWT header alg=HS256."
    abstain = parse_jwt_oauth_output(
        json.dumps({"endpoint_function": "Health check.", "hypotheses": []}),
        obs,
        {"jwt_alg_none"},
    )
    assert abstain.hypotheses == ()

    try:
        parse_jwt_oauth_output(
            json.dumps(
                {
                    "endpoint_function": "Admin endpoint.",
                    "hypotheses": [
                        {
                            "type": "jwt_alg_none",
                            "reason": "Alg none accepted.",
                            "evidence": ["This quote is not in observation"],
                            "missing_information": [],
                            "recommended_checks": ["Test alg=none."],
                        }
                    ],
                }
            ),
            obs,
            {"jwt_alg_none"},
        )
        raised = False
    except JwtOauthOutputError:
        raised = True
    assert raised


def test_analysis_service_abstains_without_llm_call_for_static_traffic():
    retrieval = _FakeRetrieval(
        [
            _FakeHit(
                "LOGIC-JWT-001",
                "jwt_alg_none",
                "JWT alg none note",
                "https://portswigger.net/web-security/jwt",
                0.2,
            )
        ]
    )
    model = _FakeModel({"endpoint_function": "Should not be called", "hypotheses": []})
    service = JwtOauthAnalysisService(retrieval, model=model)
    result = service.analyze(
        _tx(
            url="http://127.0.0.1:9007/static/app.js",
            status_code=200,
            response_body="console.log(1);",
        )
    )
    assert model.calls == 0
    assert result["category"] == "jwt_oauth"
    assert result["hypotheses"] == []
    assert result["needs_verification"] is True


def test_analysis_service_and_routes_return_grounded_hypotheses():
    raw_jwt = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"sub": "alice", "role": "user", "exp": 1999999999},
    )
    tx = _tx(headers={"authorization": f"Bearer {raw_jwt}"})
    obs = build_jwt_oauth_observation(tx)
    quote = "JWT token present in header:Authorization."
    assert quote in obs
    hits = [
        _FakeHit(
            "LOGIC-JWT-001",
            "jwt_alg_none",
            "Server accepts alg=none unsigned tokens.",
            "https://portswigger.net/web-security/jwt",
            0.85,
        )
    ]
    prompt, schema = build_jwt_oauth_prompt(obs, hits)
    assert "jwt_alg_none" in prompt
    assert "Server accepts alg=none unsigned tokens." in prompt
    assert schema["properties"]["hypotheses"]["items"]["properties"]["type"][
        "enum"
    ] == ["jwt_alg_none"]

    retrieval = _FakeRetrieval(hits)
    model = _FakeModel(
        {
            "endpoint_function": "Admin route authenticated with Bearer JWT.",
            "hypotheses": [
                {
                    "type": "jwt_alg_none",
                    "reason": "Bearer HS256 JWT may accept unsigned alg=none.",
                    "evidence": [quote],
                    "missing_information": [
                        "Server JWT signature verification behavior"
                    ],
                    "recommended_checks": [
                        "Replay token with alg=none and role=admin."
                    ],
                }
            ],
        }
    )

    old_retrieval = main_module.app.state.jwt_oauth_retrieval
    old_analysis = main_module.app.state.jwt_oauth_analysis
    main_module.app.state.jwt_oauth_retrieval = retrieval
    main_module.app.state.jwt_oauth_analysis = JwtOauthAnalysisService(
        retrieval, model=model
    )
    try:
        with TestClient(main_module.app) as client:
            ret_resp = client.post(
                "/api/v1/jwt-oauth/retrieve", json=tx.model_dump(mode="json")
            )
            assert ret_resp.status_code == 200
            assert ret_resp.json()["category"] == "jwt_oauth"
            assert ret_resp.json()["retrieved_notes"][0]["logic_id"] == "LOGIC-JWT-001"

            ana_resp = client.post(
                "/api/v1/jwt-oauth/analyze", json=tx.model_dump(mode="json")
            )
            assert ana_resp.status_code == 200
            body = ana_resp.json()
            assert body["category"] == "jwt_oauth"
            assert body["hypotheses"][0]["type"] == "jwt_alg_none"
            assert body["needs_verification"] is True
    finally:
        main_module.app.state.jwt_oauth_retrieval = old_retrieval
        main_module.app.state.jwt_oauth_analysis = old_analysis

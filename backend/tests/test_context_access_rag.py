"""Tests for Context-Dependent Access Control RAG retrieval, masking, analysis, and routes."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.main as main_module
from app.domain.models.http_transaction import HttpTransaction
from app.rag.context_access_analysis_service import (
    ContextAccessAnalysisService,
    ContextAccessOutputError,
    parse_context_access_output,
)
from app.rag.context_access_eval import (
    CASES,
    as_transaction,
    retrieval_summary,
    score_retrieval,
)
from app.rag.context_access_prompt import build_context_access_prompt
from app.rag.context_access_query import (
    build_context_access_observation,
    extract_context_access_signals,
    has_context_access_signal,
)
from app.rag.context_access_retrieval import ContextAccessRetrievalService
from app.rag.logic_notes import context_access_control_corpus, load_logic_notes


def _tx(
    method: str = "POST",
    url: str = "http://127.0.0.1:9008/vulnerable/context/checkout/confirm",
    headers: dict[str, str] | None = None,
    body: str = "",
    status_code: int = 403,
    response_headers: dict[str, str] | None = None,
    response_body: str = '{"status":"error","error":"verification step required"}',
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

    def retrieve(self, transaction: HttpTransaction, top_k: int = 5):
        del transaction
        return self.hits[:top_k]


class _FakeModel:
    def __init__(self, payload: dict):
        self.payload = payload
        self.calls = 0

    def generate_structured(self, prompt: str, schema: dict):
        del prompt, schema
        self.calls += 1
        return SimpleNamespace(text=json.dumps(self.payload), model="fake-qwen")


def test_context_access_notes_have_unique_ids_and_real_urls():
    corpus = context_access_control_corpus()
    notes = load_logic_notes(corpus.notes_dir)
    assert len(notes) == 15
    ids = [note.logic_id for note in notes]
    assert len(ids) == len(set(ids))
    assert all(
        note.source_url.startswith("https://")
        and any(
            host in note.source_url
            for host in (
                "portswigger.net",
                "owasp.org",
                "cheatsheetseries.owasp.org",
                "cwe.mitre.org",
            )
        )
        for note in notes
    )


def test_observation_extracts_context_cues_and_masks_secrets():
    tx = _tx(
        method="POST",
        url="http://127.0.0.1:9008/vulnerable/context/checkout/confirm?token=super_secret_tok_999",
        headers={
            "content-type": "application/json",
            "authorization": "Bearer TOP_SECRET_BEARER_888",
            "referer": "https://user.example/step1",
            "x-original-url": "/public/info",
        },
        body='{"step":1,"approved":false,"password":"MY_RAW_PASSWORD_777"}',
        response_headers={"set-cookie": "session=SECRET_COOKIE_555; HttpOnly"},
    )
    signals = extract_context_access_signals(tx)
    assert "checkout" in signals.workflow_segments
    assert "confirm" in signals.workflow_segments
    assert signals.workflow_params["step"] == "1"
    assert signals.client_attr_params["approved"] == "false"
    assert "referer" in signals.provenance_headers
    assert "x-original-url" in signals.override_headers

    obs = build_context_access_observation(tx)
    assert "TOP_SECRET_BEARER_888" not in obs
    assert "MY_RAW_PASSWORD_777" not in obs
    assert "SECRET_COOKIE_555" not in obs
    assert "super_secret_tok_999" not in obs
    assert "Context workflow parameters: step=1." in obs
    assert "Context client attributes: approved=false." in obs
    assert has_context_access_signal(obs)


def test_lazy_retrieval_does_not_load_model_at_init():
    service = ContextAccessRetrievalService(
        index_dir=Path("/nonexistent/dir"),
        notes_dir=context_access_control_corpus().notes_dir,
    )
    assert service._index is None


def test_saved_context_access_index_achieves_perfect_recall_at_5():
    retrieval = ContextAccessRetrievalService()
    rows = []
    for case in CASES:
        hits = retrieval.retrieve(as_transaction(case), top_k=5)
        rows.append(score_retrieval(case, [h.logic_id for h in hits]))
    summary = retrieval_summary(rows)
    assert summary["labeled_cases"] == 9
    assert summary["negative_cases"] == 2
    assert summary["hit_at_3"] == 1.0
    assert summary["hit_at_5"] == 1.0


def test_parse_output_enforces_exact_observation_evidence_and_abstain():
    obs = "POST /vulnerable/context/checkout/confirm. Workflow path stages: checkout, confirm."
    abstain = parse_context_access_output(
        json.dumps({"endpoint_function": "Static endpoint.", "hypotheses": []}),
        obs,
        {"context_workflow_step_skip"},
    )
    assert abstain.hypotheses == ()

    try:
        parse_context_access_output(
            json.dumps(
                {
                    "endpoint_function": "Checkout confirmation.",
                    "hypotheses": [
                        {
                            "type": "context_workflow_step_skip",
                            "reason": "Direct step jump accepted.",
                            "evidence": ["Invented quote not in observation"],
                            "missing_information": [],
                            "recommended_checks": ["Send step=3."],
                        }
                    ],
                }
            ),
            obs,
            {"context_workflow_step_skip"},
        )
        raised = False
    except ContextAccessOutputError:
        raised = True
    assert raised


def test_analysis_service_abstains_without_llm_call_for_static_asset():
    retrieval = _FakeRetrieval(
        [
            _FakeHit(
                "LOGIC-CTX-001",
                "context_workflow_step_skip",
                "Multi-step skip note",
                "https://portswigger.net/web-security/access-control#multi-step-processes",
                0.2,
            )
        ]
    )
    model = _FakeModel({"endpoint_function": "Static asset.", "hypotheses": []})
    service = ContextAccessAnalysisService(retrieval, model=model)
    result = service.analyze(
        _tx(
            method="GET",
            url="http://127.0.0.1:9008/static/app.js",
            status_code=200,
            response_body="console.log(1);",
        )
    )
    assert model.calls == 0
    assert result["category"] == "context_access_control"
    assert result["hypotheses"] == []
    assert result["needs_verification"] is True


def test_analysis_service_and_routes_return_grounded_hypotheses():
    tx = _tx(
        headers={"content-type": "application/json"},
        body='{"step":1,"cart_id":"c1"}',
    )
    obs = build_context_access_observation(tx)
    quote = "Context workflow parameters: step=1."
    assert quote in obs
    hits = [
        _FakeHit(
            "LOGIC-CTX-001",
            "context_workflow_step_skip",
            "Confirm endpoint trusts client step parameter.",
            "https://portswigger.net/web-security/access-control#multi-step-processes",
            0.91,
        )
    ]
    prompt, schema = build_context_access_prompt(obs, hits)
    assert "context_workflow_step_skip" in prompt
    assert schema["properties"]["hypotheses"]["items"]["properties"]["type"][
        "enum"
    ] == ["context_workflow_step_skip"]

    retrieval = _FakeRetrieval(hits)
    model = _FakeModel(
        {
            "endpoint_function": "Checkout step confirmation handler.",
            "hypotheses": [
                {
                    "type": "context_workflow_step_skip",
                    "reason": "Workflow handler may accept client-supplied step=3 directly.",
                    "evidence": [quote],
                    "missing_information": ["Server workflow session validation"],
                    "recommended_checks": ["Submit step=3 with stage=final."],
                }
            ],
        }
    )

    old_ret = main_module.app.state.context_access_retrieval
    old_ana = main_module.app.state.context_access_analysis
    main_module.app.state.context_access_retrieval = retrieval
    main_module.app.state.context_access_analysis = ContextAccessAnalysisService(
        retrieval, model=model
    )
    try:
        with TestClient(main_module.app) as client:
            ret_resp = client.post(
                "/api/v1/context-access/retrieve", json=tx.model_dump(mode="json")
            )
            assert ret_resp.status_code == 200
            assert ret_resp.json()["category"] == "context_access_control"
            assert ret_resp.json()["retrieved_notes"][0]["logic_id"] == "LOGIC-CTX-001"

            ana_resp = client.post(
                "/api/v1/context-access/analyze", json=tx.model_dump(mode="json")
            )
            assert ana_resp.status_code == 200
            body = ana_resp.json()
            assert body["category"] == "context_access_control"
            assert body["hypotheses"][0]["type"] == "context_workflow_step_skip"
            assert body["needs_verification"] is True
    finally:
        main_module.app.state.context_access_retrieval = old_ret
        main_module.app.state.context_access_analysis = old_ana

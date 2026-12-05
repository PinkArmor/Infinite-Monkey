"""Tests for Context-Dependent Access Control active planning, confirmation, replay, lab, and triage."""

from __future__ import annotations

import json
from dataclasses import dataclass
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.main as main_module
from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.http_transaction import HttpTransaction
from app.rag.logic_notes import context_access_control_corpus, load_logic_notes
from app.services.bug_boundary_service import BugBoundaryService
from app.services.context_access_active_service import (
    ContextAccessActiveError,
    ContextAccessActiveService,
)
from labs.context_access import app as lab_app


@dataclass(frozen=True)
class _FakeHit:
    logic_id: str
    category: str
    text: str
    source_url: str
    score: float


class _NoteRetrieval:
    """Fast in-memory retrieval using loaded LOGIC-CTX notes."""

    def __init__(self):
        notes = load_logic_notes(context_access_control_corpus().notes_dir)
        self._hits_by_cat: dict[str, list[_FakeHit]] = {}
        self._all_hits: list[_FakeHit] = []
        for note in notes:
            hit = _FakeHit(
                logic_id=note.logic_id,
                category=note.category,
                text=note.text,
                source_url=note.source_url,
                score=0.9,
            )
            self._hits_by_cat.setdefault(note.category, []).append(hit)
            self._all_hits.append(hit)

    def retrieve(self, transaction: HttpTransaction, top_k: int = 5):
        url = transaction.request.url.lower()
        mapping = {
            "checkout": "context_workflow_step_skip",
            "cancel": "context_state_transition_bypass",
            "referer": "context_referer_origin_trust",
            "override": "context_route_or_method_override",
            "trust": "context_client_attribute_trust",
        }
        preferred = []
        for key, cat in mapping.items():
            if key in url:
                preferred.extend(self._hits_by_cat.get(cat, []))
        preferred.extend(self._all_hits)
        seen = set()
        deduped = []
        for hit in preferred:
            if hit.logic_id not in seen:
                seen.add(hit.logic_id)
                deduped.append(hit)
        return deduped[:top_k]


class _FakePlannerModel:
    """Selects candidate matching bug_type + valid variant and cited note."""

    def __init__(self, preferred_bug: str | None = None):
        self.preferred_bug = preferred_bug

    def generate_structured(self, prompt: str, schema: dict):
        del prompt
        cand_enum = schema["properties"]["candidate_id"]["enum"]
        chosen_cand = cand_enum[0]
        if self.preferred_bug:
            for item in cand_enum:
                if item.startswith(self.preferred_bug):
                    chosen_cand = item
                    break
        var_enum = schema["properties"]["variant_ids"]["items"]["enum"]
        chosen_variants = [v for v in var_enum if v.startswith(chosen_cand + "-")][
            :3
        ] or [var_enum[0]]
        logic_enum = schema["properties"]["used_logic_ids"]["items"]["enum"]
        return SimpleNamespace(
            text=json.dumps(
                {
                    "candidate_id": chosen_cand,
                    "variant_ids": chosen_variants,
                    "used_logic_ids": [logic_enum[0]],
                    "hypothesis": "Endpoint may fail to enforce server-side context-dependent access control.",
                    "reason": f"Selected {chosen_cand} grounded in {logic_enum[0]}.",
                }
            ),
            model="fake-qwen",
        )


def _make_tx(
    *,
    method: str = "POST",
    url: str,
    headers: dict[str, str] | None = None,
    body: str = "",
    status_code: int = 403,
    response_headers: dict[str, str] | None = None,
    response_body: str = '{"status":"error","error":"denied"}',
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


def _service_with_lab(preferred_bug: str | None = None) -> ContextAccessActiveService:
    lab_client = TestClient(lab_app, follow_redirects=False)
    return ContextAccessActiveService(
        sender=lab_client,
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug=preferred_bug),
    )


def test_triage_suggests_context_access_and_keeps_idor_and_login_distinct():
    service = BugBoundaryService()

    ctx_triage = service.triage(
        BugTriageRequest(
            request={
                "method": "POST",
                "url": "http://127.0.0.1:9008/vulnerable/context/checkout/confirm",
                "headers": {"content-type": "application/json"},
                "body": '{"step":1,"cart_id":"c1"}',
            },
            response={
                "status_code": 403,
                "headers": {},
                "body": '{"error":"verification required"}',
            },
        ),
        "llm_context",
    )
    assert ctx_triage.bug_boundary.suggested_family == "context_access_control"
    assert any(
        h.family == "context_access_control"
        for h in ctx_triage.bug_boundary.review_hints
    )

    idor_triage = service.triage(
        BugTriageRequest(
            request={
                "method": "GET",
                "url": "http://127.0.0.1:9000/orders/1337?account_id=42",
                "headers": {"referer": "https://user.example/dashboard"},
            },
            response={"status_code": 200, "headers": {}, "body": "Order #1337"},
        ),
        "llm_context",
    )
    assert idor_triage.bug_boundary.suggested_family == "authorization_logic"


def test_loopback_and_confirmation_guards():
    service = _service_with_lab()
    external_tx = _make_tx(
        url="https://example.com/checkout/confirm",
        headers={"content-type": "application/json"},
        body='{"step":1}',
    )
    try:
        service.create_plan(external_tx, ["context_workflow_step_skip"])
        assert False, "Expected CONTEXT_ACCESS_ACTIVE_LOCAL_ONLY"
    except ContextAccessActiveError as exc:
        assert exc.code == "CONTEXT_ACCESS_ACTIVE_LOCAL_ONLY"

    local_tx = _make_tx(
        url="http://127.0.0.1:9008/vulnerable/context/checkout/confirm",
        headers={"content-type": "application/json"},
        body='{"step":1}',
    )
    plan = service.create_plan(local_tx, ["context_workflow_step_skip"])
    try:
        service.start_run(
            plan.plan_id, plan.selected_candidate_id, user_confirmed=False
        )
        assert False, "Expected CONTEXT_ACCESS_ACTIVE_CONFIRMATION_REQUIRED"
    except ContextAccessActiveError as exc:
        assert exc.code == "CONTEXT_ACCESS_ACTIVE_CONFIRMATION_REQUIRED"


def test_all_five_context_access_mechanisms_confirm_vulnerable_and_reject_patched():
    cases = [
        (
            "context_workflow_step_skip",
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/vulnerable/context/checkout/confirm",
                headers={"content-type": "application/json"},
                body='{"step":1,"cart_id":"cart-1"}',
            ),
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/patched/context/checkout/confirm",
                headers={"content-type": "application/json"},
                body='{"step":1,"cart_id":"cart-1"}',
            ),
        ),
        (
            "context_state_transition_bypass",
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/vulnerable/context/order/cancel",
                headers={"content-type": "application/json"},
                body='{"state":"shipped","status":"shipped","action":"cancel"}',
                status_code=409,
            ),
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/patched/context/order/cancel",
                headers={"content-type": "application/json"},
                body='{"state":"shipped","status":"shipped","action":"cancel"}',
                status_code=409,
            ),
        ),
        (
            "context_referer_origin_trust",
            _make_tx(
                method="GET",
                url="http://127.0.0.1:9008/vulnerable/context/referer/export",
                headers={"referer": "https://user.example/profile"},
            ),
            _make_tx(
                method="GET",
                url="http://127.0.0.1:9008/patched/context/referer/export",
                headers={"referer": "https://user.example/profile"},
            ),
        ),
        (
            "context_route_or_method_override",
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/vulnerable/context/override/finalize",
                headers={"x-original-url": "/public/info"},
            ),
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/patched/context/override/finalize",
                headers={"x-original-url": "/public/info"},
            ),
        ),
        (
            "context_client_attribute_trust",
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/vulnerable/context/trust/claim",
                headers={"content-type": "application/json"},
                body='{"verified":false,"approved":false,"tier":"free","fee_waived":false}',
            ),
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9008/patched/context/trust/claim",
                headers={"content-type": "application/json"},
                body='{"verified":false,"approved":false,"tier":"free","fee_waived":false}',
            ),
        ),
    ]
    for bug_type, vuln_tx, patched_tx in cases:
        service = _service_with_lab(preferred_bug=bug_type)
        plan = service.create_plan(vuln_tx, [bug_type])
        assert plan.selected_candidate_id.startswith(bug_type)
        run = service.start_run(
            plan.plan_id, plan.selected_candidate_id, user_confirmed=True
        )
        assert run.state == "COMPLETED"
        assert run.result is not None
        assert run.result.final_classification == "confirmed_bypass", (
            f"{bug_type}: {run.result.explanation}"
        )

        confirm = service.confirm(run.run_id)
        assert confirm.confirmed is True
        assert confirm.classification == "confirmed_bypass"

        patched_plan = service.create_plan(patched_tx, [bug_type])
        patched_run = service.start_run(
            patched_plan.plan_id,
            patched_plan.selected_candidate_id,
            user_confirmed=True,
        )
        assert patched_run.state == "COMPLETED"
        assert patched_run.result is not None
        assert patched_run.result.final_classification == "not_confirmed"


def test_active_http_routes_plan_run_get_and_confirm():
    service = _service_with_lab(preferred_bug="context_workflow_step_skip")
    old_active = main_module.app.state.context_access_active_service
    main_module.app.state.context_access_active_service = service
    tx = _make_tx(
        url="http://127.0.0.1:9008/vulnerable/context/checkout/confirm",
        headers={"content-type": "application/json"},
        body='{"step":1,"cart_id":"cart-1"}',
    )
    try:
        with TestClient(main_module.app) as client:
            plan_resp = client.post(
                "/api/v1/context-access/active/plan",
                json={
                    "transaction": tx.model_dump(mode="json"),
                    "hypothesis_types": ["context_workflow_step_skip"],
                },
            )
            assert plan_resp.status_code == 200
            plan = plan_resp.json()
            assert plan["status"] == "success"

            run_resp = client.post(
                "/api/v1/context-access/active/runs",
                json={
                    "plan_id": plan["plan_id"],
                    "candidate_id": plan["selected_candidate_id"],
                    "user_confirmed": True,
                },
            )
            assert run_resp.status_code == 200
            run = run_resp.json()
            assert run["state"] == "COMPLETED"
            assert run["result"]["final_classification"] == "confirmed_bypass"

            get_resp = client.get(f"/api/v1/context-access/active/runs/{run['run_id']}")
            assert get_resp.status_code == 200
            assert get_resp.json()["run_id"] == run["run_id"]

            confirm_resp = client.post(
                f"/api/v1/context-access/active/runs/{run['run_id']}/confirm"
            )
            assert confirm_resp.status_code == 200
            confirm = confirm_resp.json()
            assert confirm["confirmed"] is True
            assert confirm["bug_type"] == "context_workflow_step_skip"
    finally:
        main_module.app.state.context_access_active_service = old_active


def test_academy_target_allowed_and_external_rejected():
    import httpx

    service = ContextAccessActiveService(
        sender=httpx.Client(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(403, text="Access denied")
            )
        ),
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug="context_route_or_method_override"),
    )
    academy_tx = _make_tx(url="https://demo123.web-security-academy.net/admin")
    plan = service.create_plan(academy_tx, ["context_route_or_method_override"])
    assert plan.selected_candidate_id.startswith("context_route_or_method_override")

    for bad_url in (
        "https://example.com/admin",
        "http://demo123.web-security-academy.net/admin",
    ):
        bad_tx = _make_tx(url=bad_url)
        try:
            service.create_plan(bad_tx, ["context_route_or_method_override"])
            assert False, f"Expected CONTEXT_ACCESS_ACTIVE_LOCAL_ONLY for {bad_url}"
        except ContextAccessActiveError as exc:
            assert exc.code == "CONTEXT_ACCESS_ACTIVE_LOCAL_ONLY"


def test_academy_root_x_original_url_and_referer_html_bypass():
    import httpx

    def academy_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        orig_url = request.headers.get("x-original-url", "")
        referer = request.headers.get("referer", "")
        if path == "/" and orig_url == "/admin":
            return httpx.Response(
                200,
                text="<html><h1>Admin panel</h1><a href='/admin/delete?username=carlos'>Delete</a></html>",
            )
        if path == "/admin-roles" and referer.endswith("/admin"):
            return httpx.Response(
                302,
                headers={"Location": "/admin"},
                text="",
            )
        if path == "/admin-roles":
            return httpx.Response(
                401, text="<html><p>Invalid Referer header</p></html>"
            )
        return httpx.Response(403, text="<html><p>Access denied</p></html>")

    route_service = ContextAccessActiveService(
        sender=httpx.Client(transport=httpx.MockTransport(academy_handler)),
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug="context_route_or_method_override"),
    )
    route_tx = _make_tx(url="https://demo123.web-security-academy.net/admin")
    route_plan = route_service.create_plan(
        route_tx, ["context_route_or_method_override"]
    )
    route_run = route_service.start_run(
        route_plan.plan_id, route_plan.selected_candidate_id, user_confirmed=True
    )
    assert route_run.state == "COMPLETED"
    assert route_run.result is not None
    assert route_run.result.final_classification == "confirmed_bypass"

    ref_service = ContextAccessActiveService(
        sender=httpx.Client(transport=httpx.MockTransport(academy_handler)),
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug="context_referer_origin_trust"),
    )
    ref_tx = _make_tx(
        method="POST",
        url="https://demo123.web-security-academy.net/admin-roles",
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "referer": "https://demo123.web-security-academy.net/my-account",
        },
        body="username=wiener&action=upgrade",
        status_code=401,
    )
    ref_plan = ref_service.create_plan(ref_tx, ["context_referer_origin_trust"])
    ref_run = ref_service.start_run(
        ref_plan.plan_id, ref_plan.selected_candidate_id, user_confirmed=True
    )
    assert ref_run.state == "COMPLETED"
    assert ref_run.result is not None
    assert ref_run.result.final_classification == "confirmed_bypass"

"""Tests for JWT and OAuth 2.0 active planning, confirmation, replay, lab, and triage."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.main as main_module
from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.http_transaction import HttpTransaction
from app.rag.logic_notes import jwt_oauth_corpus, load_logic_notes
from app.services.bug_boundary_service import BugBoundaryService
from app.services.jwt_oauth_active_service import (
    JwtOauthActiveError,
    JwtOauthActiveService,
)
from labs.jwt_oauth import app as lab_app
from labs.jwt_oauth import sign_hs256


@dataclass(frozen=True)
class _FakeHit:
    logic_id: str
    category: str
    text: str
    source_url: str
    score: float


class _NoteRetrieval:
    """Fast in-memory retrieval using loaded LOGIC notes (no embedding startup)."""

    def __init__(self):
        notes = load_logic_notes(jwt_oauth_corpus().notes_dir)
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
        preferred = []
        mapping = {
            "alg-none": "jwt_alg_none",
            "unverified": "jwt_unverified_signature",
            "weak-hmac": "jwt_weak_hmac_or_alg_confusion",
            "kid": "jwt_header_injection",
            "authorize": "oauth_redirect_uri_bypass",
            "callback": "oauth_missing_state_csrf",
            "token": "oauth_code_pkce_replay",
        }
        for key, cat in mapping.items():
            if key in url:
                preferred.extend(self._hits_by_cat.get(cat, []))
        preferred.extend(self._hits_by_cat.get("oauth_scope_client_trust", []))
        preferred.extend(self._all_hits)
        seen = set()
        deduped = []
        for hit in preferred:
            if hit.logic_id not in seen:
                seen.add(hit.logic_id)
                deduped.append(hit)
        return deduped[:top_k]


class _FakePlannerModel:
    """Selects candidate matching bug_type or first allowed candidate + valid cited notes."""

    def __init__(self, preferred_bug: str | None = None):
        self.preferred_bug = preferred_bug

    def generate_structured(self, prompt: str, schema: dict):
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
                    "hypothesis": "Endpoint may fail to validate JWT or OAuth trust boundaries.",
                    "reason": f"Selected {chosen_cand} grounded in {logic_enum[0]}.",
                }
            ),
            model="fake-qwen",
        )


def _make_tx(
    *,
    method: str = "GET",
    url: str,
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


def _service_with_lab(preferred_bug: str | None = None) -> JwtOauthActiveService:
    lab_client = TestClient(lab_app, follow_redirects=False)
    lab_client.post("http://127.0.0.1:9007/reset")
    return JwtOauthActiveService(
        sender=lab_client,
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug=preferred_bug),
    )


def _user_jwt(
    secret: bytes = b"lab-only-strong-hs256-key-2026", kid: str | None = None
) -> str:
    return sign_hs256(
        {"sub": "alice", "role": "user", "exp": int(time.time()) + 3600},
        secret,
        kid=kid,
    )


def test_triage_suggests_jwt_oauth_and_keeps_generic_login_separate():
    service = BugBoundaryService()

    jwt_triage = service.triage(
        BugTriageRequest(
            request={
                "method": "GET",
                "url": "http://127.0.0.1:9007/vulnerable/jwt/alg-none/admin",
                "headers": {"authorization": f"Bearer {_user_jwt()}"},
            },
            response={
                "status_code": 403,
                "headers": {},
                "body": '{"error":"admin required"}',
            },
        ),
        "llm_context",
    )
    assert jwt_triage.bug_boundary.suggested_family == "jwt_oauth"
    assert any(h.family == "jwt_oauth" for h in jwt_triage.bug_boundary.review_hints)

    oauth_triage = service.triage(
        BugTriageRequest(
            request={
                "method": "GET",
                "url": "http://127.0.0.1:9007/vulnerable/oauth/authorize?client_id=demo-client&redirect_uri=http://127.0.0.1:9007/callback&response_type=code",
                "headers": {},
            },
            response={
                "status_code": 302,
                "headers": {"location": "http://127.0.0.1:9007/callback?code=abc"},
                "body": "",
            },
        ),
        "llm_context",
    )
    assert oauth_triage.bug_boundary.suggested_family == "jwt_oauth"

    generic_login = service.triage(
        BugTriageRequest(
            request={
                "method": "POST",
                "url": "http://127.0.0.1:9000/login",
                "headers": {"content-type": "application/x-www-form-urlencoded"},
                "body": "username=alice&password=secret",
            },
            response={"status_code": 200, "headers": {}, "body": "Welcome"},
        ),
        "llm_context",
    )
    assert generic_login.bug_boundary.suggested_family == "authentication_logic"


def test_loopback_and_confirmation_guards():
    service = _service_with_lab()
    external_tx = _make_tx(
        url="https://example.com/api/admin",
        headers={"authorization": f"Bearer {_user_jwt()}"},
    )
    try:
        service.create_plan(external_tx, ["jwt_alg_none"])
        assert False, "Expected JWT_OAUTH_ACTIVE_LOCAL_ONLY"
    except JwtOauthActiveError as exc:
        assert exc.code == "JWT_OAUTH_ACTIVE_LOCAL_ONLY"

    local_tx = _make_tx(
        url="http://127.0.0.1:9007/vulnerable/jwt/alg-none/admin",
        headers={"authorization": f"Bearer {_user_jwt()}"},
    )
    plan = service.create_plan(local_tx, ["jwt_alg_none"])
    try:
        service.start_run(
            plan.plan_id, plan.selected_candidate_id, user_confirmed=False
        )
        assert False, "Expected JWT_OAUTH_ACTIVE_CONFIRMATION_REQUIRED"
    except JwtOauthActiveError as exc:
        assert exc.code == "JWT_OAUTH_ACTIVE_CONFIRMATION_REQUIRED"


def test_jwt_alg_none_unverified_weak_hmac_and_kid_active_and_patched():
    cases = [
        (
            "jwt_alg_none",
            "/vulnerable/jwt/alg-none/admin",
            _user_jwt(),
            "/patched/jwt/alg-none/admin",
        ),
        (
            "jwt_unverified_signature",
            "/vulnerable/jwt/unverified/admin",
            _user_jwt(),
            "/patched/jwt/unverified/admin",
        ),
        (
            "jwt_weak_hmac_or_alg_confusion",
            "/vulnerable/jwt/weak-hmac/admin",
            _user_jwt(b"secret"),
            "/patched/jwt/weak-hmac/admin",
        ),
        (
            "jwt_header_injection",
            "/vulnerable/jwt/kid/admin",
            _user_jwt(kid="default"),
            "/patched/jwt/kid/admin",
        ),
    ]
    for bug_type, vuln_path, tok, patched_path in cases:
        service = _service_with_lab(preferred_bug=bug_type)
        vuln_tx = _make_tx(
            url=f"http://127.0.0.1:9007{vuln_path}",
            headers={"authorization": f"Bearer {tok}"},
        )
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
        assert run.result.winning_variant_id is not None

        confirm = service.confirm(run.run_id)
        assert confirm.confirmed is True
        assert confirm.classification == "confirmed_bypass"

        patched_tx = _make_tx(
            url=f"http://127.0.0.1:9007{patched_path}",
            headers={"authorization": f"Bearer {tok}"},
        )
        patched_plan = service.create_plan(patched_tx, [bug_type])
        patched_run = service.start_run(
            patched_plan.plan_id,
            patched_plan.selected_candidate_id,
            user_confirmed=True,
        )
        assert patched_run.state == "COMPLETED"
        assert patched_run.result is not None
        assert patched_run.result.final_classification == "not_confirmed"


def test_oauth_redirect_state_pkce_and_scope_active_and_patched():
    oauth_cases = [
        (
            "oauth_redirect_uri_bypass",
            _make_tx(
                url="http://127.0.0.1:9007/vulnerable/oauth/authorize?client_id=demo-client&redirect_uri=http://127.0.0.1:9007/patched/oauth/callback&response_type=code&state=s1",
                status_code=302,
                response_headers={
                    "location": "http://127.0.0.1:9007/patched/oauth/callback?code=lab-auth-code-123&state=s1"
                },
                response_body="",
            ),
            _make_tx(
                url="http://127.0.0.1:9007/patched/oauth/authorize?client_id=demo-client&redirect_uri=http://127.0.0.1:9007/patched/oauth/callback&response_type=code&state=s1",
                status_code=302,
                response_headers={
                    "location": "http://127.0.0.1:9007/patched/oauth/callback?code=lab-auth-code-123&state=s1"
                },
                response_body="",
            ),
        ),
        (
            "oauth_missing_state_csrf",
            _make_tx(
                url="http://127.0.0.1:9007/vulnerable/oauth/callback?code=lab-auth-code-123&state=lab-valid-csrf-state",
                status_code=200,
                response_body='{"status":"success","authenticated":true}',
            ),
            _make_tx(
                url="http://127.0.0.1:9007/patched/oauth/callback?code=lab-auth-code-123&state=lab-valid-csrf-state",
                status_code=200,
                response_body='{"status":"success","authenticated":true}',
            ),
        ),
        (
            "oauth_code_pkce_replay",
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9007/vulnerable/oauth/token",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body="grant_type=authorization_code&code=lab-auth-code-123&code_verifier=lab-pkce-verifier-xyz",
                status_code=200,
                response_body='{"status":"success","token_type":"Bearer"}',
            ),
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9007/patched/oauth/token",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body="grant_type=authorization_code&code=lab-auth-code-123&code_verifier=lab-pkce-verifier-xyz",
                status_code=200,
                response_body='{"status":"success","token_type":"Bearer"}',
            ),
        ),
        (
            "oauth_scope_client_trust",
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9007/vulnerable/oauth/token",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body="grant_type=authorization_code&code=lab-auth-code-123&scope=openid%20profile&code_verifier=lab-pkce-verifier-xyz",
                status_code=200,
                response_body='{"status":"success","scope":"openid profile"}',
            ),
            _make_tx(
                method="POST",
                url="http://127.0.0.1:9007/patched/oauth/token",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body="grant_type=authorization_code&code=lab-auth-code-123&scope=openid%20profile&code_verifier=lab-pkce-verifier-xyz",
                status_code=200,
                response_body='{"status":"success","scope":"openid profile"}',
            ),
        ),
    ]
    for bug_type, vuln_tx, patched_tx in oauth_cases:
        service = _service_with_lab(preferred_bug=bug_type)
        plan = service.create_plan(vuln_tx, [bug_type])
        run = service.start_run(
            plan.plan_id, plan.selected_candidate_id, user_confirmed=True
        )
        assert run.state == "COMPLETED"
        assert run.result is not None
        assert run.result.final_classification == "confirmed_bypass", (
            f"{bug_type}: {run.result.explanation}"
        )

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
    service = _service_with_lab(preferred_bug="jwt_alg_none")
    old_active = main_module.app.state.jwt_oauth_active_service
    main_module.app.state.jwt_oauth_active_service = service
    tx = _make_tx(
        url="http://127.0.0.1:9007/vulnerable/jwt/alg-none/admin",
        headers={"authorization": f"Bearer {_user_jwt()}"},
    )
    try:
        with TestClient(main_module.app) as client:
            plan_resp = client.post(
                "/api/v1/jwt-oauth/active/plan",
                json={
                    "transaction": tx.model_dump(mode="json"),
                    "hypothesis_types": ["jwt_alg_none"],
                },
            )
            assert plan_resp.status_code == 200
            plan = plan_resp.json()
            assert plan["status"] == "success"

            run_resp = client.post(
                "/api/v1/jwt-oauth/active/runs",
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

            get_resp = client.get(f"/api/v1/jwt-oauth/active/runs/{run['run_id']}")
            assert get_resp.status_code == 200
            assert get_resp.json()["run_id"] == run["run_id"]

            confirm_resp = client.post(
                f"/api/v1/jwt-oauth/active/runs/{run['run_id']}/confirm"
            )
            assert confirm_resp.status_code == 200
            confirm = confirm_resp.json()
            assert confirm["confirmed"] is True
            assert confirm["bug_type"] == "jwt_alg_none"
    finally:
        main_module.app.state.jwt_oauth_active_service = old_active


def test_academy_target_allowed_and_external_rejected():
    import httpx

    service = JwtOauthActiveService(
        sender=httpx.Client(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(401, text="Unauthorized")
            )
        ),
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug="jwt_weak_hmac_or_alg_confusion"),
    )
    academy_tx = _make_tx(
        url="https://demo123.web-security-academy.net/admin",
        headers={"cookie": f"session={sign_hs256({'sub': 'wiener'}, b'secret1')}"},
    )
    plan = service.create_plan(academy_tx, ["jwt_weak_hmac_or_alg_confusion"])
    assert plan.selected_candidate_id.startswith("jwt_weak_hmac_or_alg_confusion")

    for bad_url in (
        "https://example.com/admin",
        "http://demo123.web-security-academy.net/admin",
    ):
        bad_tx = _make_tx(
            url=bad_url,
            headers={"cookie": f"session={_user_jwt()}"},
        )
        try:
            service.create_plan(bad_tx, ["jwt_alg_none"])
            assert False, f"Expected JWT_OAUTH_ACTIVE_LOCAL_ONLY for {bad_url}"
        except JwtOauthActiveError as exc:
            assert exc.code == "JWT_OAUTH_ACTIVE_LOCAL_ONLY"


def test_academy_html_jwt_sub_administrator_and_offline_secret1():
    import httpx

    from app.rag.jwt_oauth_query import _b64url_decode_json

    def academy_handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        token = cookie.split("session=", 1)[-1].split(";", 1)[0]
        parts = token.split(".")
        payload = _b64url_decode_json(parts[1]) if len(parts) == 3 else {}
        expected = sign_hs256(payload or {}, b"secret1").split(".")[2]
        if len(parts) == 3 and parts[2] == expected:
            sub = (payload or {}).get("sub")
            if str(request.url).endswith("/my-account"):
                if sub == "administrator":
                    return httpx.Response(
                        200,
                        text="<html><p>Your username is: administrator</p><a href='/admin'>Admin panel</a></html>",
                    )
                return httpx.Response(
                    200, text="<html><p>Your username is: wiener</p></html>"
                )
            if sub == "administrator":
                return httpx.Response(
                    200,
                    text="<html><h1>Admin panel</h1><a href='/admin/delete?username=carlos'>Delete</a></html>",
                )
        return httpx.Response(
            401,
            text="<html><p>Admin interface only available if logged in as an administrator</p></html>",
        )

    service = JwtOauthActiveService(
        sender=httpx.Client(transport=httpx.MockTransport(academy_handler)),
        retrieval=_NoteRetrieval(),
        llm_client=_FakePlannerModel(preferred_bug="jwt_weak_hmac_or_alg_confusion"),
    )
    wiener_tok = sign_hs256(
        {"iss": "portswigger", "exp": int(time.time()) + 3600, "sub": "wiener"},
        b"secret1",
    )

    for path in ("/admin", "/my-account"):
        tx = _make_tx(
            url=f"https://demo123.web-security-academy.net{path}",
            headers={"cookie": f"session={wiener_tok}"},
            status_code=401 if path == "/admin" else 200,
            response_body="",
        )
        plan = service.create_plan(tx, ["jwt_weak_hmac_or_alg_confusion"])
        run = service.start_run(plan.plan_id, plan.selected_candidate_id, True)
        assert run.state == "COMPLETED"
        assert run.result is not None
        assert run.result.final_classification == "confirmed_bypass", (
            f"{path}: {run.result.explanation}"
        )
        assert run.result.winning_variant_id == "jwt_weak_hmac_or_alg_confusion-1-v1"

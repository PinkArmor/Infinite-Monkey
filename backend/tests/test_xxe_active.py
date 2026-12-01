import json
import re
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from app.api.xxe_active import router as xxe_router
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.bug_boundary import BugTriageRequest
from app.domain.models.http_transaction import HttpRequestData
from app.domain.models.xxe_active import (
    XxeActivePlanRequest,
    XxeActiveRequest,
    XxeActiveRunRequest,
)
from app.services.bug_boundary_service import BugBoundaryService
from app.services.xxe_active_service import XxeActiveError, XxeActiveService

XML = '<?xml version="1.0"?><message><text>hello</text></message>'


def active_request(
    url="http://127.0.0.1:9006/vulnerable/xml", confirmed=True, run_id=None
):
    return XxeActiveRequest(
        run_id=run_id or str(uuid4()),
        request=HttpRequestData(
            method="POST",
            url=url,
            headers={"Content-Type": "application/xml", "Cookie": "lab=one"},
            body=XML,
        ),
        user_confirmed=confirmed,
    )


def service_with_callbacks(callback_count=2):
    service = None
    callback_urls = []

    def handle(request):
        body = request.content.decode()
        callback = re.search(
            r"http://127\.0\.0\.1:8011/api/v1/xxe/active/callback/([a-f0-9]{32})", body
        )
        if callback:
            token = callback.group(1)
            callback_urls.append(token)
            if len(callback_urls) <= callback_count:
                assert service.observe_callback(token)
            return httpx.Response(200, text=f"IMXXE-{token}", request=request)
        control = re.search(r'<!ENTITY imxxe "([A-Z0-9]+)">', body)
        text = control.group(1) if control else "baseline"
        return httpx.Response(200, text=text, request=request)

    service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        transport=httpx.MockTransport(handle),
        callback_wait_seconds=0,
    )
    return service, callback_urls


def test_two_independent_callbacks_confirm_xxe_and_record_four_exchanges():
    service, callback_urls = service_with_callbacks(2)

    finding = service.analyze(active_request())

    assert finding.weakness == "XXE — confirmed external entity resolution"
    assert finding.cwe == "CWE-611"
    assert finding.confidence == 0.95
    assert len(finding.evidence) == 4
    assert len(set(callback_urls)) == 2
    assert all(
        "callback_observed=True" in item.description for item in finding.evidence[2:]
    )


def test_one_callback_is_unconfirmed_and_no_callback_is_not_safe_verdict():
    partial_service, _ = service_with_callbacks(1)
    partial = partial_service.analyze(active_request())
    assert partial.severity == "low"
    assert partial.weakness.startswith("Potential XXE")

    quiet_service, _ = service_with_callbacks(0)
    quiet = quiet_service.analyze(active_request())
    assert quiet.severity == "info"
    assert quiet.weakness.startswith("XXE not confirmed")
    assert "does not prove" in quiet.explanation


@pytest.mark.parametrize(
    ("url", "confirmed", "code"),
    [
        ("http://example.test/xml", True, "XXE_TARGET_NOT_LOOPBACK"),
        ("http://127.0.0.1:9006/xml", False, "XXE_CONFIRMATION_REQUIRED"),
    ],
)
def test_active_xxe_enforces_confirmation_and_loopback(url, confirmed, code):
    service, _ = service_with_callbacks()
    with pytest.raises(XxeActiveError) as error:
        service.analyze(active_request(url=url, confirmed=confirmed))
    assert error.value.code == code


def test_existing_dtd_is_rejected_without_sending_a_probe():
    service, _ = service_with_callbacks()
    request = active_request()
    request.request.body = '<!DOCTYPE x [<!ENTITY x "y">]><x>&x;</x>'
    with pytest.raises(XxeActiveError) as error:
        service.analyze(request)
    assert error.value.code == "XXE_EXISTING_DTD_UNSUPPORTED"


def test_cancellation_before_run_sends_no_target_requests():
    requests = []
    service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        transport=httpx.MockTransport(
            lambda request: requests.append(request)
            or httpx.Response(200, text="ok", request=request)
        ),
    )
    request = active_request()

    assert service.cancel(request.run_id).cancellation_requested
    finding = service.analyze(request)

    assert finding.weakness == "XXE active check cancelled"
    assert not requests
    assert not service.cancel(request.run_id).cancellation_requested


def test_cancel_api_marks_the_run_for_cancellation():
    service = XxeActiveService(callback_base_url="http://127.0.0.1:8011")
    app = FastAPI()
    app.state.xxe_active_service = service
    app.include_router(xxe_router)
    run_id = str(uuid4())

    response = TestClient(app).post(f"/api/v1/xxe/active/runs/{run_id}/cancel")

    assert response.status_code == 200
    assert response.json() == {"run_id": run_id, "cancellation_requested": True}


def test_cancellation_during_baseline_stops_before_the_next_probe():
    requests = []
    request = active_request()
    service = None

    def handle(http_request):
        requests.append(http_request)
        service.cancel(request.run_id)
        return httpx.Response(200, text="baseline", request=http_request)

    service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        transport=httpx.MockTransport(handle),
    )
    finding = service.analyze(request)

    assert finding.weakness == "XXE active check cancelled"
    assert len(requests) == 1
    assert len(finding.evidence) == 1
    assert "baseline" in finding.evidence[0].description


def test_cancellation_interrupts_callback_wait_and_skips_second_external_probe():
    requests = []
    request = active_request()
    service = None

    def handle(http_request):
        requests.append(http_request)
        if b"SYSTEM" in http_request.content:
            service.cancel(request.run_id)
        return httpx.Response(200, text="ok", request=http_request)

    service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        callback_wait_seconds=10,
        transport=httpx.MockTransport(handle),
    )
    finding = service.analyze(request)

    assert finding.weakness == "XXE active check cancelled"
    assert len(requests) == 3
    assert len(finding.evidence) == 3


def test_captured_cookie_is_used_and_updated_set_cookie_is_replayed():
    requests = []

    def handle(request):
        requests.append(request)
        response = httpx.Response(200, text="ok", request=request)
        if len(requests) == 1:
            response.headers["Set-Cookie"] = "lab=two; Path=/"
        return response

    service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        callback_wait_seconds=0,
        transport=httpx.MockTransport(handle),
    )
    service.analyze(active_request())

    assert len(requests) == 4
    assert requests[0].headers["cookie"] == "lab=one"
    assert all(request.headers["cookie"] == "lab=two" for request in requests[1:])


def test_triage_detects_xml_body_and_opens_supported_xxe_hint():
    result = BugBoundaryService().triage(
        BugTriageRequest.model_validate(
            {
                "request": {
                    "method": "POST",
                    "url": "http://127.0.0.1:9006/vulnerable/xml",
                    "headers": {"Content-Type": "application/xml"},
                    "body": XML,
                },
                "response": {"status_code": 200, "body": "hello"},
            }
        ),
        "rule",
    )
    hint = next(
        item for item in result.bug_boundary.review_hints if item.family == "xxe"
    )
    assert hint.support_status == "supported_now"
    assert hint.evidence_ids
    assert result.bug_boundary.suggested_family == "xxe"
    assert (
        next(
            item for item in result.family_catalog if item.family == "xxe"
        ).support_status
        == "supported_now"
    )


class _FakeXxePlanner(ConstrainedLLMClient):
    def __init__(self, response):
        self._response = response

    def generate(self, prompt: str) -> str:
        raise AssertionError("Expected schema-constrained generation.")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        if isinstance(self._response, Exception):
            raise self._response
        return (
            self._response
            if isinstance(self._response, str)
            else json.dumps(self._response)
        )


def test_create_plan_lists_text_tail_and_untestable_attributes_with_qwen_and_fallback():
    xml_body = (
        '<?xml version="1.0"?>'
        '<envelope mode="sync" apiKey="secret123">'
        "<note>plain</note>"
        "<query>lookup</query>"
        "tailtext"
        "</envelope>"
    )
    req = XxeActivePlanRequest(
        request=HttpRequestData(
            method="POST",
            url="http://127.0.0.1:9006/vulnerable/xml",
            headers={"Content-Type": "application/xml"},
            body=xml_body,
        )
    )

    rule_service = XxeActiveService(callback_base_url="http://127.0.0.1:8011")
    rule_plan = rule_service.create_plan(req)
    assert rule_plan.planner_source == "rule"
    assert rule_plan.request_budget_total == 4
    attrs = [c for c in rule_plan.candidates if c.location == "XML_ATTRIBUTE"]
    assert len(attrs) == 2
    assert all(not c.testable and c.reason for c in attrs)
    secret_attr = next(c for c in attrs if "apiKey" in c.path)
    assert secret_attr.masked_value_preview == "••••••"
    note_cand = next(c for c in rule_plan.candidates if c.element == "note")

    qwen_service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        llm_client_factory=lambda: _FakeXxePlanner(
            {"candidate_id": note_cand.candidate_id, "reason": "Pick note."}
        ),
    )
    qwen_plan = qwen_service.create_plan(req)
    assert qwen_plan.planner_source == "qwen"
    assert qwen_plan.recommended_candidate_id == note_cand.candidate_id
    assert qwen_plan.candidates[0].candidate_id == note_cand.candidate_id

    fallback_service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        llm_client_factory=lambda: _FakeXxePlanner(RuntimeError("offline")),
    )
    fallback_plan = fallback_service.create_plan(req)
    assert fallback_plan.planner_source == "rule"


def test_run_plan_rejects_untestable_attribute_unconfirmed_expired_and_bad_method():
    xml_body = '<?xml version="1.0"?><msg attr="v"><text>hello</text></msg>'
    service = XxeActiveService(callback_base_url="http://127.0.0.1:8011")
    plan = service.create_plan(
        XxeActivePlanRequest(
            request=HttpRequestData(
                method="POST",
                url="http://127.0.0.1:9006/vulnerable/xml",
                headers={"Content-Type": "application/xml"},
                body=xml_body,
            )
        )
    )
    attr_id = next(c.candidate_id for c in plan.candidates if not c.testable)
    text_id = next(c.candidate_id for c in plan.candidates if c.testable)

    with pytest.raises(XxeActiveError) as unconfirmed:
        service.run_plan(
            XxeActiveRunRequest(
                run_id=str(uuid4()),
                plan_id=plan.plan_id,
                candidate_id=text_id,
                user_confirmed=False,
            )
        )
    assert unconfirmed.value.code == "XXE_CONFIRMATION_REQUIRED"

    with pytest.raises(XxeActiveError) as unsupported_attr:
        service.run_plan(
            XxeActiveRunRequest(
                run_id=str(uuid4()),
                plan_id=plan.plan_id,
                candidate_id=attr_id,
                user_confirmed=True,
            )
        )
    assert unsupported_attr.value.code == "XXE_CANDIDATE_UNSUPPORTED"

    expired_service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011", plan_ttl_seconds=-1
    )
    expired_plan = expired_service.create_plan(
        XxeActivePlanRequest(
            request=HttpRequestData(
                method="POST",
                url="http://127.0.0.1:9006/vulnerable/xml",
                headers={"Content-Type": "application/xml"},
                body=xml_body,
            )
        )
    )
    with pytest.raises(XxeActiveError) as missing_plan:
        expired_service.run_plan(
            XxeActiveRunRequest(
                run_id=str(uuid4()),
                plan_id=expired_plan.plan_id,
                candidate_id=expired_plan.recommended_candidate_id,
                user_confirmed=True,
            )
        )
    assert missing_plan.value.code == "XXE_PLAN_NOT_FOUND"

    with pytest.raises(XxeActiveError) as bad_method:
        service.create_plan(
            XxeActivePlanRequest(
                request=HttpRequestData(
                    method="GET",
                    url="http://127.0.0.1:9006/vulnerable/xml",
                    headers={"Content-Type": "application/xml"},
                    body=xml_body,
                )
            )
        )
    assert bad_method.value.code == "XXE_HTTP_METHOD_UNSUPPORTED"

    with pytest.raises(XxeActiveError) as bad_ct:
        service.create_plan(
            XxeActivePlanRequest(
                request=HttpRequestData(
                    method="POST",
                    url="http://127.0.0.1:9006/vulnerable/xml",
                    headers={"Content-Type": "text/plain"},
                    body=xml_body,
                )
            )
        )
    assert bad_ct.value.code == "XXE_XML_CONTENT_TYPE_REQUIRED"


def test_xxe_router_plan_run_and_callback_endpoint():
    service: XxeActiveService
    app = FastAPI()

    @app.exception_handler(XxeActiveError)
    async def handle_err(_req, exc: XxeActiveError):
        return JSONResponse(
            status_code=422,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    client = TestClient(app)

    def target_handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        match = re.search(
            r"http://127\.0\.0\.1:8011/api/v1/xxe/active/callback/([a-f0-9]{32})",
            body,
        )
        if match:
            cb_res = client.get(f"/api/v1/xxe/active/callback/{match.group(1)}")
            assert cb_res.status_code == 200
            return httpx.Response(200, text=cb_res.text, request=request)
        return httpx.Response(200, text="ok", request=request)

    service = XxeActiveService(
        callback_base_url="http://127.0.0.1:8011",
        callback_wait_seconds=0,
        transport=httpx.MockTransport(target_handler),
    )
    app.state.xxe_active_service = service
    app.include_router(xxe_router)

    # Unknown and malformed tokens must return 404
    assert client.get("/api/v1/xxe/active/callback/not-a-hex-token").status_code == 404
    assert client.get(f"/api/v1/xxe/active/callback/{'a' * 32}").status_code == 404

    plan_res = client.post(
        "/api/v1/xxe/active/plan",
        json={
            "request": {
                "method": "POST",
                "url": "http://127.0.0.1:9006/vulnerable/xml",
                "headers": {"Content-Type": "application/xml"},
                "body": XML,
            }
        },
    )
    assert plan_res.status_code == 200
    plan_data = plan_res.json()

    run_res = client.post(
        "/api/v1/xxe/active/runs",
        json={
            "run_id": str(uuid4()),
            "plan_id": plan_data["plan_id"],
            "candidate_id": plan_data["recommended_candidate_id"],
            "user_confirmed": True,
        },
    )
    assert run_res.status_code == 200
    findings = run_res.json()["findings"]
    assert len(findings) == 1
    assert findings[0]["weakness"] == "XXE — confirmed external entity resolution"

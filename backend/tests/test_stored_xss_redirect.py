import json
import time
from urllib.parse import parse_qs

import httpx
from fastapi.testclient import TestClient

from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.http_transaction import HeaderEntry, HttpTransaction
from app.domain.models.normalized_http_transaction import InputLocation, NormalizedInput
from app.domain.models.xss_active import BrowserSignalType
from app.main import create_app
from app.services.xss_active_service import (
    ActiveHttpSender,
    XssActiveService,
    _ProbeResponse,
)
from app.services.xss_browser_verification_service import (
    BrowserPayloadAttemptExecutor,
    BrowserPayloadCandidate,
    BrowserRunResult,
)


class _StopClient(ConstrainedLLMClient):
    def generate(self, prompt: str) -> str:
        raise AssertionError("unused")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        return json.dumps(
            {
                "next_action": "STOP",
                "payload_id": None,
                "evidence_ids": [],
                "reason": "Stop after the stored reflection was recorded.",
                "stop_reason": "test",
            }
        )


def _transaction() -> HttpTransaction:
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": "POST",
                "url": "http://127.0.0.1:9001/comment",
                "header_entries": [
                    {
                        "name": "Content-Type",
                        "value": "application/x-www-form-urlencoded",
                    },
                    {"name": "Cookie", "value": "session=abc"},
                ],
                "body": "comment=hello",
            },
            "response": {
                "status_code": 302,
                "header_entries": [
                    {"name": "Content-Type", "value": "text/html"},
                    {"name": "Location", "value": "/post/1"},
                ],
                "body": "",
            },
        }
    )


def _target() -> NormalizedInput:
    return NormalizedInput("comment", "hello", InputLocation.FORM, 1)


def test_post_302_follows_to_the_stored_page_and_keeps_the_cookie():
    seen: list[tuple[str, str, str | None]] = []
    posted_body: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.headers.get("cookie")))
        if request.method == "POST":
            posted_body["raw"] = parse_qs(request.content.decode())["comment"][0]
            return httpx.Response(302, headers={"Location": "/post/1"})
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=f"<html><body><p>{posted_body['raw']}</p></body></html>",
        )

    sender = ActiveHttpSender(transport=httpx.MockTransport(handler))
    response = sender.send(_transaction(), _target(), "<stored>")

    assert seen == [
        ("POST", "/comment", "session=abc"),
        ("GET", "/post/1", "session=abc"),
    ]
    assert response.status_code == 200
    assert response.redirect_hops == 1
    assert response.final_url == "http://127.0.0.1:9001/post/1"
    assert "<stored>" in response.body
    assert response.request_method == "POST"
    assert response.request_url.endswith("/comment")
    assert "comment=" in response.request_body


def test_post_200_stays_on_the_reflected_response():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.method)
        comment = parse_qs(request.content.decode())["comment"][0]
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=f"<html><body><p>{comment}</p></body></html>",
        )

    response = ActiveHttpSender(transport=httpx.MockTransport(handler)).send(
        _transaction(), _target(), "<reflected>"
    )

    assert seen == ["POST"]
    assert response.redirect_hops == 0
    assert response.final_url == ""
    assert "<reflected>" in response.body


def test_off_origin_redirect_is_not_followed():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host or "")
        return httpx.Response(302, headers={"Location": "https://evil.test/phish"})

    response = ActiveHttpSender(transport=httpx.MockTransport(handler)).send(
        _transaction(), _target(), "<stored>"
    )

    assert seen == ["127.0.0.1"]
    assert response.status_code == 302
    assert response.redirect_hops == 0


def test_active_run_records_the_stored_render_url():
    class _Sender:
        def send(self, transaction, target, payload, form=None):
            return _ProbeResponse(
                status_code=200,
                headers=(HeaderEntry(name="Content-Type", value="text/html"),),
                body=f"<html><body><p>Hello {payload}</p></body></html>",
                content_type="text/html",
                final_url="http://127.0.0.1:9001/post/1",
                redirect_hops=1,
                request_method="POST",
                request_url="http://127.0.0.1:9001/comment",
                request_body="comment=marker",
            )

    service = XssActiveService(_StopClient(), sender=_Sender())
    with TestClient(create_app(xss_active_service=service)) as client:
        created = client.post(
            "/api/v1/xss/active/plan",
            json={"transaction": _transaction().model_dump()},
        )
        assert created.status_code == 200, created.text
        plan = created.json()
        started = client.post(
            "/api/v1/xss/active/runs",
            json={
                "plan_id": plan["plan_id"],
                "candidate_id": plan["candidates"][0]["candidate_id"],
                "user_confirmed": True,
            },
        )
        assert started.status_code == 200, started.text
        run_id = started.json()["run_id"]
        for _ in range(100):
            body = client.get(f"/api/v1/xss/active/runs/{run_id}").json()
            if body["state"] in {
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                "STOPPED_BY_LIMIT",
            }:
                break
            time.sleep(0.02)
        else:
            raise AssertionError("active run did not finish")

    assert body["state"] == "COMPLETED"
    assert body["evidence"][0]["render_url"] == "http://127.0.0.1:9001/post/1"
    assert "stored page" in body["steps"][0]["observation"]
    exchange = service.get_probe_exchange(run_id)
    assert exchange is not None
    assert exchange.method == "POST"
    assert exchange.final_url == "http://127.0.0.1:9001/post/1"
    assert exchange.response_body.startswith("<html>")


def test_browser_replay_posts_between_baseline_and_the_stored_page():
    class _Runner:
        def __init__(self):
            self.calls: list[tuple[str, str]] = []

        def is_available(self) -> bool:
            return True

        def unavailable_message(self) -> str:
            return ""

        def run(
            self,
            *,
            original_url,
            attack_url,
            cookie_header,
            token,
            timeout_ms,
            before_attack=None,
        ):
            self.calls.append(("baseline", original_url))
            attack = before_attack() if before_attack else attack_url
            self.calls.append(("attack", attack))
            return BrowserRunResult((), ())

    class _Sender:
        def send(self, transaction, target, payload, form=None):
            return _ProbeResponse(
                status_code=200,
                headers=(),
                body=payload,
                content_type="text/html",
                final_url="http://127.0.0.1:9001/post/1",
                redirect_hops=1,
            )

    runner = _Runner()
    executor = BrowserPayloadAttemptExecutor(runner, http_sender=_Sender())
    result = executor.execute(
        transaction=_transaction(),
        target=_target(),
        candidate=BrowserPayloadCandidate(
            payload_id="stored",
            target_parameter="comment",
            payload_template="<img src=x onerror=alert(document.domain)>",
            context_assumption="html_text",
            required_encoding="none",
            expected_signal=BrowserSignalType.DIALOG_MARKER,
            rationale="stored replay",
        ),
        attempt_number=1,
        render_url="http://127.0.0.1:9001/post/1",
    )

    assert result.executed is True
    assert runner.calls == [
        ("baseline", "http://127.0.0.1:9001/post/1"),
        ("attack", "http://127.0.0.1:9001/post/1"),
    ]

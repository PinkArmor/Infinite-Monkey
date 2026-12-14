import json
import re
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from app.api.command_injection_active import router as command_injection_router
from app.domain.interfaces.llm_client import ConstrainedLLMClient
from app.domain.models.command_injection_active import (
    CommandInjectionPlanRequest,
    CommandInjectionState,
    CommandInjectionVerdict,
)
from app.domain.models.http_transaction import (
    HeaderEntry,
    HttpRequestData,
)
from app.services.command_injection_active_service import (
    CommandInjectionActiveError,
    CommandInjectionActiveService,
)


class _FakePlanner(ConstrainedLLMClient):
    def __init__(self, responses):
        self._responses = list(responses)
        self.prompts: list[str] = []

    def generate(self, prompt: str) -> str:
        raise AssertionError("Expected schema-constrained generation.")

    def generate_with_schema(self, prompt: str, schema: dict) -> str:
        self.prompts.append(prompt)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, str) else json.dumps(item)


def _wait_terminal(service: CommandInjectionActiveService, run_id: str):
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        run = service.get_run(run_id)
        if run.state not in {
            CommandInjectionState.QUEUED,
            CommandInjectionState.RUNNING,
        }:
            return run
        time.sleep(0.01)
    raise AssertionError("Command injection run did not finish in time.")


def _extract_posix_marker(payload: str) -> str | None:
    match = re.search(r"printf '%s' '([A-Z0-9]+)''([A-Z0-9]+)'", payload)
    if match:
        return match.group(1) + match.group(2)
    return None


def _extract_windows_markers(payload: str) -> tuple[str, str] | None:
    match = re.search(r"echo ([A-Z0-9]+)&echo ([A-Z0-9]+)", payload)
    if match:
        return match.group(1), match.group(2)
    return None


def test_create_plan_extracts_query_form_json_masks_secrets_and_prioritizes():
    service = CommandInjectionActiveService()
    plan = service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="POST",
                url="http://127.0.0.1:9003/run?token=secret123&cmd=status",
                headers={"Content-Type": "application/json"},
                body='{"nested":{"host":"127.0.0.1"},"password":"pw1","tag":"a","tag":"b"}',
            ),
            response=None,
            technology_hint="Linux POSIX",
        )
    )

    assert plan.planner_source == "rule"
    assert plan.recommended_probe_ids == [
        "posix_semicolon_printf",
        "posix_pipe_printf",
    ]
    by_name = [(c.source, c.name, c.occurrence, c) for c in plan.candidates]
    assert any(
        src == "QUERY" and name == "cmd" and c.priority == "high"
        for src, name, _, c in by_name
    )
    assert any(
        src == "JSON" and name == "host" and c.priority == "normal"
        for src, name, _, c in by_name
    )
    token_cand = next(c for c in plan.candidates if c.name == "token")
    pw_cand = next(c for c in plan.candidates if c.name == "password")
    assert token_cand.masked_value_preview == "••••••"
    assert pw_cand.masked_value_preview == "••••••"
    tag_occurrences = sorted(c.occurrence for c in plan.candidates if c.name == "tag")
    assert tag_occurrences == [1, 2]


def test_create_plan_rejects_no_mutable_input_and_invalid_origin():
    service = CommandInjectionActiveService()
    with pytest.raises(CommandInjectionActiveError) as no_input:
        service.create_plan(
            CommandInjectionPlanRequest(
                request=HttpRequestData(
                    method="GET", url="http://127.0.0.1:9003/health"
                )
            )
        )
    assert no_input.value.code == "COMMAND_INJECTION_NO_MUTABLE_INPUT"

    with pytest.raises(CommandInjectionActiveError) as bad_origin:
        service.create_plan(
            CommandInjectionPlanRequest(
                request=HttpRequestData(
                    method="GET", url="http://user:pass@127.0.0.1:9003/run?cmd=id"
                )
            )
        )
    assert bad_origin.value.code == "COMMAND_INJECTION_ORIGIN_NOT_ALLOWED"


def test_qwen_planner_selection_and_invalid_output_fallback():
    request = HttpRequestData(
        method="GET", url="http://127.0.0.1:9003/run?note=hello&cmd=ping"
    )
    # Build plan first using rule to capture exact candidate IDs
    probe_service = CommandInjectionActiveService()
    baseline_plan = probe_service.create_plan(
        CommandInjectionPlanRequest(request=request, technology_hint="Linux")
    )
    note_id = next(c.candidate_id for c in baseline_plan.candidates if c.name == "note")
    cmd_id = next(c.candidate_id for c in baseline_plan.candidates if c.name == "cmd")

    good_service = CommandInjectionActiveService(
        llm_client_factory=lambda: _FakePlanner(
            [
                {
                    "candidate_order": [note_id, cmd_id],
                    "probe_ids": ["posix_pipe_printf", "posix_semicolon_printf"],
                    "reason": "Rank note first.",
                }
            ]
        )
    )
    qwen_plan = good_service.create_plan(
        CommandInjectionPlanRequest(request=request, technology_hint="Linux")
    )
    assert qwen_plan.planner_source == "qwen"
    assert qwen_plan.candidates[0].candidate_id == note_id
    assert qwen_plan.recommended_probe_ids == [
        "posix_pipe_printf",
        "posix_semicolon_printf",
    ]

    # Invalid probe (Windows probe when technology_hint explicitly says Linux) -> fallback to rule
    bad_service = CommandInjectionActiveService(
        llm_client_factory=lambda: _FakePlanner(
            [
                {
                    "candidate_order": [note_id, cmd_id],
                    "probe_ids": ["windows_ampersand_echo", "windows_pipe_echo"],
                    "reason": "Wrong OS.",
                }
            ]
        )
    )
    fallback_plan = bad_service.create_plan(
        CommandInjectionPlanRequest(request=request, technology_hint="Linux")
    )
    assert fallback_plan.planner_source == "rule"
    assert fallback_plan.recommended_probe_ids == [
        "posix_semicolon_printf",
        "posix_pipe_printf",
    ]


def test_start_run_requires_confirmation_valid_plan_and_expiry():
    service = CommandInjectionActiveService(plan_ttl_seconds=-1)
    expired = service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(method="GET", url="http://127.0.0.1:9003/run?cmd=x")
        )
    )
    cand_id = expired.candidates[0].candidate_id

    with pytest.raises(CommandInjectionActiveError) as unconfirmed:
        service.start_run(expired.plan_id, cand_id, False)
    assert unconfirmed.value.code == "COMMAND_INJECTION_CONFIRMATION_REQUIRED"

    with pytest.raises(CommandInjectionActiveError) as missing_plan:
        service.start_run(str(uuid4()), cand_id, True)
    assert missing_plan.value.code == "COMMAND_INJECTION_PLAN_NOT_FOUND"

    with pytest.raises(CommandInjectionActiveError) as expired_err:
        service.start_run(expired.plan_id, cand_id, True)
    assert expired_err.value.code == "COMMAND_INJECTION_PLAN_EXPIRED"

    active_service = CommandInjectionActiveService()
    valid_plan = active_service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(method="GET", url="http://127.0.0.1:9003/run?cmd=x")
        )
    )
    with pytest.raises(CommandInjectionActiveError) as bad_cand:
        active_service.start_run(valid_plan.plan_id, "missing-candidate", True)
    assert bad_cand.value.code == "COMMAND_INJECTION_CANDIDATE_NOT_FOUND"


def test_output_confirmation_posix_duplicate_json_cookies_and_redaction():
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        body = request.content.decode()
        # Preserve duplicate keys by checking raw JSON pairs
        pairs = json.loads(body, object_pairs_hook=list)
        second_tag = [v for k, v in pairs if k == "tag"][1]
        marker = _extract_posix_marker(second_tag)
        response_text = (
            f"secret_token_val out={marker}" if marker else "baseline secret_token_val"
        )
        resp = httpx.Response(200, text=response_text, request=request)
        if len(sent) == 1:
            resp.headers["Set-Cookie"] = "sid=rotated; Path=/"
        return resp

    service = CommandInjectionActiveService(transport=httpx.MockTransport(handler))
    plan = service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="POST",
                url="http://127.0.0.1:9003/run?api_key=k12345",
                headers={
                    "Content-Type": "application/json",
                    "Cookie": "sid=initial; bad cookie syntax",
                    "X-Auth-Token": "secret_token_val",
                },
                header_entries=[
                    HeaderEntry(name="Content-Type", value="application/json"),
                    HeaderEntry(name="Cookie", value="sid=initial"),
                    HeaderEntry(name="X-Auth-Token", value="secret_token_val"),
                ],
                body='{"tag":"first","tag":"second","token":"secret_token_val"}',
            )
        )
    )
    second_tag = next(
        c
        for c in plan.candidates
        if c.source == "JSON" and c.name == "tag" and c.occurrence == 2
    )
    started = service.start_run(plan.plan_id, second_tag.candidate_id, True)
    run = _wait_terminal(service, started.run_id)

    assert run.state == CommandInjectionState.COMPLETED
    assert run.request_budget_used == 3
    assert run.result is not None
    assert run.result.verdict == CommandInjectionVerdict.CONFIRMED_OUTPUT
    assert run.result.confidence == 0.9
    assert len(sent) == 3
    # First request uses initial cookie; follow-ups replay rotated Set-Cookie
    assert sent[0].headers["cookie"] == "sid=initial"
    assert sent[1].headers["cookie"] == "sid=rotated"
    assert sent[2].headers["cookie"] == "sid=rotated"
    # Verify first "tag" occurrence stayed "first"
    probe_pairs = json.loads(sent[1].content.decode(), object_pairs_hook=list)
    assert [v for k, v in probe_pairs if k == "tag"][0] == "first"
    # Verify URL/body/response redaction
    assert all("k12345" not in ex.url for ex in run.exchanges)
    assert all(
        "secret_token_val" not in (ex.request_body or "") for ex in run.exchanges
    )
    assert all(
        "secret_token_val" not in ex.response_body_excerpt for ex in run.exchanges
    )


def test_windows_output_confirmation_query_and_form():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            value = parse_qs(
                urlsplit(str(request.url)).query, keep_blank_values=True
            ).get("ref", [""])[0]
        else:
            value = parse_qs(request.content.decode(), keep_blank_values=True).get(
                "asset", [""]
            )[0]
        markers = _extract_windows_markers(value)
        if markers:
            return httpx.Response(
                200, text=f"{markers[0]}\r\n{markers[1]}\r\n", request=request
            )
        return httpx.Response(200, text="ok", request=request)

    service = CommandInjectionActiveService(transport=httpx.MockTransport(handler))
    query_plan = service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="GET", url="http://127.0.0.1:9005/win?ref=one"
            ),
            technology_hint="Windows cmd.exe",
        )
    )
    assert query_plan.recommended_probe_ids == [
        "windows_ampersand_echo",
        "windows_pipe_echo",
    ]
    run_q = _wait_terminal(
        service,
        service.start_run(
            query_plan.plan_id, query_plan.candidates[0].candidate_id, True
        ).run_id,
    )
    assert run_q.result is not None
    assert run_q.result.verdict == CommandInjectionVerdict.CONFIRMED_OUTPUT

    form_plan = service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="POST",
                url="http://127.0.0.1:9005/win",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body="asset=two",
            ),
            technology_hint="Windows cmd.exe",
        )
    )
    run_f = _wait_terminal(
        service,
        service.start_run(
            form_plan.plan_id, form_plan.candidates[0].candidate_id, True
        ).run_id,
    )
    assert run_f.result is not None
    assert run_f.result.verdict == CommandInjectionVerdict.CONFIRMED_OUTPUT


def test_timing_verification_confirmed_and_qwen_stop_and_variance_rejection(
    monkeypatch,
):
    # Deterministic clock for fast, jitter-free timing test
    clock = {"now": 100.0}

    def fake_perf_counter():
        return clock["now"]

    monkeypatch.setattr(
        "app.services.command_injection_active_service.time.perf_counter",
        fake_perf_counter,
    )

    def blind_handler(request: httpx.Request) -> httpx.Response:
        cmd = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
            "cmd", [""]
        )[0]
        if ";sleep 1" in cmd:
            clock["now"] += 1.02
        else:
            clock["now"] += 0.01
        return httpx.Response(200, text="completed", request=request)

    # 1. The timing check is scheduled by rule (ADR 007): a planner that would answer
    #    "stop" is not asked, so a blind delay is still found.
    stop_planner = _FakePlanner(
        [
            ValueError("skip planning"),
            {"action": "stop", "reason": "No output signal."},
        ]
    )
    stop_service = CommandInjectionActiveService(
        llm_client_factory=lambda: stop_planner,
        transport=httpx.MockTransport(blind_handler),
    )
    plan_stop = stop_service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="GET", url="http://127.0.0.1:9003/blind?cmd=1"
            )
        )
    )
    run_stop = _wait_terminal(
        stop_service,
        stop_service.start_run(
            plan_stop.plan_id, plan_stop.candidates[0].candidate_id, True
        ).run_id,
    )
    assert run_stop.request_budget_used == 9
    assert run_stop.result is not None
    assert run_stop.result.verdict == CommandInjectionVerdict.CONFIRMED_TIME
    assert len(stop_planner.prompts) == 1
    assert [
        item.source for item in run_stop.decision_trace if item.stage == "next_step"
    ] == ["rule"]

    # 2. Qwen selects run_timing -> 9 requests, confirms blind timing
    time_planner = _FakePlanner(
        [
            ValueError("skip planning"),
            {"action": "run_timing", "reason": "Check blind delay."},
        ]
    )
    time_service = CommandInjectionActiveService(
        llm_client_factory=lambda: time_planner,
        transport=httpx.MockTransport(blind_handler),
    )
    plan_time = time_service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="GET", url="http://127.0.0.1:9003/blind?cmd=1"
            )
        )
    )
    run_time = _wait_terminal(
        time_service,
        time_service.start_run(
            plan_time.plan_id, plan_time.candidates[0].candidate_id, True
        ).run_id,
    )
    assert run_time.request_budget_used == 9
    assert run_time.result is not None
    assert run_time.result.verdict == CommandInjectionVerdict.CONFIRMED_TIME
    assert run_time.result.confidence == 0.85

    # 3. High variance (MAD > 350ms) does not confirm timing
    deltas = iter([0.2, 1.0, 2.5])

    def noisy_handler(request: httpx.Request) -> httpx.Response:
        cmd = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
            "cmd", [""]
        )[0]
        if ";sleep 1" in cmd:
            clock["now"] += next(deltas)
        else:
            clock["now"] += 0.01
        return httpx.Response(200, text="completed", request=request)

    noisy_service = CommandInjectionActiveService(
        transport=httpx.MockTransport(noisy_handler)
    )
    plan_noisy = noisy_service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="GET", url="http://127.0.0.1:9003/blind?cmd=1"
            )
        )
    )
    run_noisy = _wait_terminal(
        noisy_service,
        noisy_service.start_run(
            plan_noisy.plan_id, plan_noisy.candidates[0].candidate_id, True
        ).run_id,
    )
    assert run_noisy.request_budget_used == 9
    assert run_noisy.result is not None
    assert run_noisy.result.verdict == CommandInjectionVerdict.NO_OUTPUT_SIGNAL


def test_auth_failure_stops_early_and_cancel_marks_cancelled():
    service = CommandInjectionActiveService(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(401, text="unauthorized", request=req)
        )
    )
    plan = service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(method="GET", url="http://127.0.0.1:9003/run?cmd=1")
        )
    )
    run = _wait_terminal(
        service,
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True).run_id,
    )
    assert run.request_budget_used == 1
    assert run.result is not None
    assert run.result.verdict == CommandInjectionVerdict.INCONCLUSIVE

    # Cancel during baseline prevents follow-up probes
    import threading

    captured: list[httpx.Request] = []
    in_baseline = threading.Event()
    release_baseline = threading.Event()

    def cancel_handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        in_baseline.set()
        assert release_baseline.wait(timeout=2.0)
        return httpx.Response(200, text="ok", request=request)

    cancel_service = CommandInjectionActiveService(
        transport=httpx.MockTransport(cancel_handler)
    )
    cancel_plan = cancel_service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(method="GET", url="http://127.0.0.1:9003/run?cmd=1")
        )
    )
    started = cancel_service.start_run(
        cancel_plan.plan_id, cancel_plan.candidates[0].candidate_id, True
    )
    assert in_baseline.wait(timeout=2.0)
    cancel_res = cancel_service.cancel(started.run_id)
    assert cancel_res.state == CommandInjectionState.CANCELLED
    release_baseline.set()
    cancelled = _wait_terminal(cancel_service, started.run_id)
    assert cancelled.state == CommandInjectionState.CANCELLED
    assert len(captured) == 1


def test_command_injection_router_plan_run_poll_and_error_handling():
    def handler(request: httpx.Request) -> httpx.Response:
        val = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
            "storeId", [""]
        )[0]
        marker = _extract_posix_marker(val)
        return httpx.Response(200, text=marker or "clean", request=request)

    service = CommandInjectionActiveService(transport=httpx.MockTransport(handler))
    app = FastAPI()
    app.state.command_injection_active_service = service
    app.include_router(command_injection_router)

    @app.exception_handler(CommandInjectionActiveError)
    async def handle_err(_req, exc: CommandInjectionActiveError):
        return JSONResponse(
            status_code=422,
            content={
                "status": "error",
                "error": {"code": exc.code, "message": str(exc)},
            },
        )

    client = TestClient(app)
    plan_res = client.post(
        "/api/v1/command-injection/active/plan",
        json={"request": {"method": "GET", "url": "http://127.0.0.1:9003/v?storeId=1"}},
    )
    assert plan_res.status_code == 200
    plan_data = plan_res.json()
    cand_id = plan_data["candidates"][0]["candidate_id"]

    unconfirmed = client.post(
        "/api/v1/command-injection/active/runs",
        json={
            "plan_id": plan_data["plan_id"],
            "candidate_id": cand_id,
            "user_confirmed": False,
        },
    )
    assert unconfirmed.status_code == 422
    assert (
        unconfirmed.json()["error"]["code"] == "COMMAND_INJECTION_CONFIRMATION_REQUIRED"
    )

    start_res = client.post(
        "/api/v1/command-injection/active/runs",
        json={
            "plan_id": plan_data["plan_id"],
            "candidate_id": cand_id,
            "user_confirmed": True,
        },
    )
    assert start_res.status_code == 200
    run_id = start_res.json()["run_id"]
    run_data = _wait_terminal(service, run_id)
    polled = client.get(f"/api/v1/command-injection/active/runs/{run_id}")
    assert polled.status_code == 200
    assert polled.json()["result"]["verdict"] == "confirmed_output"
    assert run_data.state == CommandInjectionState.COMPLETED


def test_posix_ampersand_comment_probe_for_mid_command_injection():
    def mid_command_handler(request: httpx.Request) -> httpx.Response:
        email = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
            "email", [""]
        )[0]
        # Only echoes marker when payload uses trailing '#' to comment out trailing shell args
        if "&printf '%s'" in email and email.endswith("#"):
            marker = _extract_posix_marker(email)
            return httpx.Response(200, text=marker or "sent", request=request)
        return httpx.Response(200, text="sent", request=request)

    req = HttpRequestData(
        method="GET",
        url="https://demo123.web-security-academy.net/feedback/submit?email=a@b.com",
    )
    baseline_plan = CommandInjectionActiveService(
        transport=httpx.MockTransport(mid_command_handler)
    ).create_plan(CommandInjectionPlanRequest(request=req, technology_hint="Linux"))
    email_id = baseline_plan.candidates[0].candidate_id

    planner = _FakePlanner(
        [
            {
                "candidate_order": [email_id],
                "probe_ids": [
                    "posix_ampersand_comment_printf",
                    "posix_semicolon_printf",
                ],
                "reason": "Inject &...# mid-command for trailing shell arguments.",
            },
            {"action": "stop", "reason": "One probe matched; skip timing in test."},
        ]
    )
    service = CommandInjectionActiveService(
        llm_client_factory=lambda: planner,
        transport=httpx.MockTransport(mid_command_handler),
    )
    plan = service.create_plan(
        CommandInjectionPlanRequest(request=req, technology_hint="Linux")
    )
    assert plan.planner_source == "qwen"
    assert any(
        probe.probe_id == "posix_ampersand_comment_printf"
        for probe in plan.probe_catalog
    )
    run = _wait_terminal(
        service,
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True).run_id,
    )
    assert run.state == CommandInjectionState.COMPLETED
    assert any(
        ex.probe_id == "posix_ampersand_comment_printf"
        and ex.marker_is_new_vs_baseline is True
        for ex in run.exchanges
    )


def _windows_only_handler(request: httpx.Request) -> httpx.Response:
    """A target that runs cmd.exe: POSIX payloads come back as literal text."""
    value = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
        "ref", [""]
    )[0]
    markers = _extract_windows_markers(value)
    if markers:
        return httpx.Response(
            200, text=f"one\r\n{markers[0]}\r\n{markers[1]}\r\n", request=request
        )
    return httpx.Response(200, text=value + "\r\n", request=request)


def _plan_without_platform(service: CommandInjectionActiveService, hint: str | None):
    return service.create_plan(
        CommandInjectionPlanRequest(
            request=HttpRequestData(
                method="GET", url="http://127.0.0.1:9005/win?ref=one"
            ),
            technology_hint=hint,
        )
    )


def test_unknown_platform_falls_back_to_the_other_platform_output_probes():
    service = CommandInjectionActiveService(
        transport=httpx.MockTransport(_windows_only_handler)
    )
    # "Uvicorn" is what triage reports for a lab that never names its operating system.
    plan = _plan_without_platform(service, "Uvicorn")
    assert plan.recommended_probe_ids == [
        "posix_semicolon_printf",
        "posix_pipe_printf",
    ]
    assert "names no platform" in plan.preview
    run = _wait_terminal(
        service,
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True).run_id,
    )
    assert [item.probe_id for item in run.exchanges] == [
        None,
        "posix_semicolon_printf",
        "windows_ampersand_echo",
        "windows_pipe_echo",
    ]
    assert run.request_budget_used == 4
    assert run.result is not None
    assert run.result.verdict == CommandInjectionVerdict.CONFIRMED_OUTPUT


def test_named_platform_never_sends_the_other_platform_probes():
    service = CommandInjectionActiveService(
        transport=httpx.MockTransport(_windows_only_handler)
    )
    plan = _plan_without_platform(service, "Linux nginx")
    assert "names no platform" not in plan.preview
    run = _wait_terminal(
        service,
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True).run_id,
    )
    assert run.request_budget_used == 9
    assert all(
        not (item.probe_id or "").startswith("windows") for item in run.exchanges
    )
    assert run.result is not None
    assert run.result.verdict == CommandInjectionVerdict.NO_OUTPUT_SIGNAL


def test_unverified_fallback_marker_is_inconclusive_within_budget():
    def one_marker_handler(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
            "ref", [""]
        )[0]
        markers = _extract_windows_markers(value)
        if markers and value.startswith("&echo"):
            return httpx.Response(
                200, text=f"{markers[0]}\r\n{markers[1]}\r\n", request=request
            )
        return httpx.Response(200, text="one", request=request)

    service = CommandInjectionActiveService(
        transport=httpx.MockTransport(one_marker_handler)
    )
    plan = _plan_without_platform(service, None)
    run = _wait_terminal(
        service,
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True).run_id,
    )
    assert run.request_budget_used == 4
    assert run.result is not None
    assert run.result.verdict == CommandInjectionVerdict.INCONCLUSIVE
    assert not any(item.kind == "timing_probe" for item in run.exchanges)


def test_unknown_platform_blind_delay_is_found_with_the_fallback_delay(monkeypatch):
    clock = {"now": 100.0}
    monkeypatch.setattr(
        "app.services.command_injection_active_service.time.perf_counter",
        lambda: clock["now"],
    )

    def blind_windows_handler(request: httpx.Request) -> httpx.Response:
        value = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True).get(
            "ref", [""]
        )[0]
        clock["now"] += 1.05 if "&waitfor /t 1" in value else 0.01
        return httpx.Response(200, text="completed", request=request)

    service = CommandInjectionActiveService(
        transport=httpx.MockTransport(blind_windows_handler)
    )
    plan = _plan_without_platform(service, "Uvicorn")
    run = _wait_terminal(
        service,
        service.start_run(plan.plan_id, plan.candidates[0].candidate_id, True).run_id,
    )
    assert run.request_budget_used == 9
    timing = [item.probe_id for item in run.exchanges if item.kind == "timing_probe"]
    assert timing == ["posix_sleep_1s", "windows_waitfor_1s", "windows_waitfor_1s"]
    assert run.result is not None
    assert run.result.verdict == CommandInjectionVerdict.CONFIRMED_TIME
    assert run.result.confidence == 0.8
    assert any(item.stage == "timing_platform" for item in run.decision_trace)

    # A patched target shows no delay with either platform's probe.
    quiet = CommandInjectionActiveService(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, text="completed", request=request)
        )
    )
    quiet_plan = _plan_without_platform(quiet, "Uvicorn")
    quiet_run = _wait_terminal(
        quiet,
        quiet.start_run(
            quiet_plan.plan_id, quiet_plan.candidates[0].candidate_id, True
        ).run_id,
    )
    assert quiet_run.request_budget_used == 9
    assert quiet_run.result is not None
    assert quiet_run.result.verdict == CommandInjectionVerdict.NO_OUTPUT_SIGNAL

"""Preliminary Test Engine: confirmation, budget, cancellation, run lifecycle and API."""

import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from probe_support import LAB, TERMINAL, Recorder, lab_respond, transaction, wait_for

from app.domain.models.preliminary import PreliminaryRunStartRequest
from app.main import create_app
from app.services.bug_boundary_service import BugBoundaryService
from app.services.preliminary_test_service import (
    PreliminaryError,
    PreliminaryTestService,
)

URL = f"{LAB}/vulnerable/product?productId=1"
INPUT = "query:productId:1"


def make(respond=lab_respond):
    recorder = Recorder(respond)
    service = PreliminaryTestService(
        BugBoundaryService(), "rule", transport=recorder.transport
    )
    return service, recorder


def start_request(captured: dict, **overrides) -> PreliminaryRunStartRequest:
    data = {
        "transaction": captured,
        "input_ids": [INPUT],
        "profiles": ["reflection", "special_characters", "type_validation"],
        "user_confirmed": True,
    }
    data.update(overrides)
    return PreliminaryRunStartRequest.model_validate(data)


def test_input_surface_lists_inputs_profiles_and_budget_without_sending():
    service, recorder = make()
    captured = transaction(URL, lab_respond)
    recorder.requests.clear()

    surface = service.map_inputs(start_request(captured).transaction)

    assert recorder.requests == []
    assert [item.model_dump() for item in surface.inputs] == [
        {
            "input_id": INPUT,
            "location": "query",
            "name": "productId",
            "value_preview": "1",
            "data_type": "integer",
            "occurrence": 1,
            "testable": True,
            "suggested": True,
            "note": None,
        }
    ]
    assert [p.profile_id for p in surface.profiles] == [
        "reflection",
        "special_characters",
        "type_validation",
        "encoding",
        "boundary",
    ]
    assert [p.default for p in surface.profiles] == [True, True, True, False, False]
    assert [p.max_requests_per_input for p in surface.profiles] == [1, 4, 2, 1, 2]
    assert (
        surface.request_budget_default,
        surface.request_budget_min,
        surface.request_budget_max,
    ) == (12, 3, 40)


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"user_confirmed": False}, "PRELIMINARY_NOT_CONFIRMED"),
        ({"input_ids": []}, "PRELIMINARY_INPUT_INVALID"),
        ({"input_ids": ["query:missing:1"]}, "PRELIMINARY_INPUT_INVALID"),
        ({"profiles": [], "custom_payloads": []}, "PRELIMINARY_NOTHING_TO_RUN"),
        ({"profiles": ["everything"]}, "PRELIMINARY_PROFILE_INVALID"),
        ({"custom_payloads": ["x"] * 6}, "PRELIMINARY_CUSTOM_PAYLOAD_INVALID"),
        ({"custom_payloads": ["x" * 201]}, "PRELIMINARY_CUSTOM_PAYLOAD_INVALID"),
        ({"request_budget": 2}, "PRELIMINARY_BUDGET_INVALID"),
        ({"request_budget": 41}, "PRELIMINARY_BUDGET_INVALID"),
    ],
)
def test_rejected_start_sends_nothing(overrides, code):
    service, recorder = make()
    captured = transaction(URL, lab_respond)
    recorder.requests.clear()

    with pytest.raises(PreliminaryError) as raised:
        service.start(start_request(captured, **overrides))

    assert raised.value.code == code
    assert raised.value.status_code == 422
    time.sleep(0.05)
    assert recorder.requests == []


def test_untestable_input_and_bad_target_are_rejected():
    service, recorder = make()
    xml = {
        "request": {
            "method": "POST",
            "url": f"{LAB}/stock",
            "headers": {"Content-Type": "application/xml"},
            "body": "<stockCheck><productId>1</productId></stockCheck>",
        }
    }
    with pytest.raises(PreliminaryError) as raised:
        service.start(start_request(xml, input_ids=["xml:productId:1"]))
    assert raised.value.code == "PRELIMINARY_INPUT_INVALID"

    ftp = {"request": {"method": "GET", "url": "ftp://lab.test/x?productId=1"}}
    with pytest.raises(PreliminaryError) as raised:
        service.start(start_request(ftp))
    assert raised.value.code == "PRELIMINARY_TARGET_NOT_ALLOWED"
    assert recorder.requests == []


def test_run_order_exchange_log_and_terminal_results():
    service, recorder = make()
    captured = transaction(URL, lab_respond)
    recorder.requests.clear()

    started = service.start(start_request(captured))
    assert started.state in {"QUEUED", "RUNNING", "COMPLETED"}
    run = wait_for(service, started.run_id)

    assert run.status == "success" and run.state == "COMPLETED" and run.error is None
    assert [(e.number, e.profile_id, e.probe_id) for e in run.exchanges] == [
        (1, "baseline", "baseline_1"),
        (2, "baseline", "baseline_2"),
        (3, "reflection", "marker"),
        (4, "special_characters", "composite"),
        (5, "special_characters", "quote"),
        (6, "special_characters", "markup"),
        (7, "special_characters", "expression"),
        (8, "type_validation", "wrong_type"),
        (9, "type_validation", "negative"),
    ]
    assert [e.input_id for e in run.exchanges] == [None, None] + [INPUT] * 7
    assert run.request_budget_total == 12
    assert run.request_budget_used == len(recorder.requests) == 9
    quote = run.exchanges[4]
    assert quote.payload == "'" and quote.sent_value == "1'"
    assert quote.request_line == "GET /vulnerable/product?productId=1%27"
    assert (
        quote.status_code == 500 and quote.length and quote.response_time_ms is not None
    )
    assert quote.observation.startswith("HTTP 500 (baseline 200); SQLite")
    assert run.baseline.model_dump() == {
        "status_code": 200,
        "length": run.exchanges[0].length,
        "content_type": "text/html",
        "response_time_ms": run.baseline.response_time_ms,
        "redirect_location": None,
        "set_cookie_names": [],
        "stable": True,
        "note": None,
    }
    assert [o.observation_id for o in run.observations] == [
        f"obs-{index}" for index in range(1, len(run.observations) + 1)
    ]
    assert len(run.recommendations) == 13
    # Every request went to the captured host and path; only the one input changed.
    assert {request.url.host for request in recorder.requests} == {"127.0.0.1"}
    assert {request.url.path for request in recorder.requests} == {
        "/vulnerable/product"
    }


def test_budget_is_never_exceeded_and_the_stop_is_explained():
    url = f"{LAB}/vulnerable/product?productId=1&second=2&third=3"
    for budget in (3, 4, 7, 12):
        service, recorder = make()
        captured = transaction(url, lab_respond)
        recorder.requests.clear()
        started = service.start(
            start_request(
                captured,
                input_ids=["query:productId:1", "query:second:1", "query:third:1"],
                request_budget=budget,
            )
        )
        run = wait_for(service, started.run_id)

        assert len(recorder.requests) == budget == run.request_budget_used
        assert run.state == "STOPPED_BY_LIMIT"
        assert any(f"budget of {budget}" in item for item in run.limitations)
        # What was collected is still analysed.
        assert len(run.recommendations) == 13


def test_cancel_stops_before_the_next_request():
    service, recorder = make()
    captured = transaction(URL, lab_respond)
    recorder.requests.clear()
    recorder.gate = threading.Event()

    started = service.start(start_request(captured))
    deadline = time.monotonic() + 2
    while not recorder.requests and time.monotonic() < deadline:
        time.sleep(0.005)
    assert len(recorder.requests) == 1  # the first baseline is in flight
    cancelled = service.cancel(started.run_id)
    assert cancelled.status == "success" and cancelled.run_id == started.run_id
    recorder.gate.set()
    run = wait_for(service, started.run_id)

    assert run.state == "CANCELLED"
    assert len(recorder.requests) == 1 == run.request_budget_used
    assert any("cancelled" in item for item in run.limitations)
    # Cancelling a finished run changes nothing.
    assert service.cancel(started.run_id).state == "CANCELLED"


def test_results_are_empty_lists_until_the_run_is_terminal():
    service, recorder = make()
    captured = transaction(URL, lab_respond)
    recorder.requests.clear()
    recorder.gate = threading.Event()

    started = service.start(start_request(captured))
    deadline = time.monotonic() + 2
    while not recorder.requests and time.monotonic() < deadline:
        time.sleep(0.005)
    running = service.get(started.run_id)
    assert running.state == "RUNNING"
    assert running.observations == [] and running.recommendations == []
    recorder.gate.set()
    assert wait_for(service, started.run_id).observations


def test_unreachable_target_fails_the_run_with_a_reason():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    service, _ = make(refuse)
    captured = {"request": {"method": "GET", "url": URL}}
    run = wait_for(service, service.start(start_request(captured)).run_id)

    assert run.state == "FAILED"
    assert "baseline request got no response" in run.error
    assert run.observations == [] and run.recommendations == []


def test_slow_probe_is_recorded_as_a_timing_observation():
    def slow(request: httpx.Request) -> httpx.Response:
        if "'" in request.url.query.decode() or "%27" in request.url.query.decode():
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>ok</h1>"
        )

    service, _ = make(slow)
    captured = transaction("http://lab.test/item?id=abc", slow)
    run = wait_for(
        service,
        service.start(
            start_request(
                captured, input_ids=["query:id:1"], profiles=["special_characters"]
            )
        ).run_id,
    )

    assert run.state == "COMPLETED"
    assert {o.kind for o in run.observations} == {"timing_differential"}
    assert all(o.possible_families == [] for o in run.observations)
    timed_out = [e for e in run.exchanges if e.status_code is None]
    assert timed_out and all("timed out" in e.observation for e in timed_out)


def test_set_cookie_is_a_state_observation_and_does_not_leak_into_later_requests():
    def sets_cookie(request: httpx.Request) -> httpx.Response:
        headers = {"content-type": "text/html"}
        if "im" in request.url.query.decode():
            headers["set-cookie"] = "tracking=1; Path=/"
        return httpx.Response(200, headers=headers, text="<h1>ok</h1>")

    service, recorder = make(sets_cookie)
    captured = transaction("http://lab.test/item?id=abc", sets_cookie)
    recorder.requests.clear()
    run = wait_for(
        service,
        service.start(
            start_request(
                captured,
                input_ids=["query:id:1"],
                profiles=["reflection", "type_validation"],
                custom_payloads=["plain"],
            )
        ).run_id,
    )

    assert any(
        o.kind == "state_differential" and "tracking" in o.summary
        for o in run.observations
    )
    assert all("cookie" not in request.headers for request in recorder.requests)


def test_sensitive_cookie_value_is_not_written_to_the_exchange_log():
    def page(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>ok</h1>"
        )

    service, recorder = make(page)
    captured = transaction("http://lab.test/home", page)
    captured["request"]["headers"] = {"Cookie": "session=s3cr3t-value"}
    recorder.requests.clear()
    run = wait_for(
        service,
        service.start(
            start_request(
                captured, input_ids=["cookie:session:1"], profiles=["reflection"]
            )
        ).run_id,
    )

    marker = run.exchanges[-1]
    assert marker.sent_value.startswith("[original value]im")
    assert "s3cr3t-value" not in run.model_dump_json()
    # The request itself did carry the real value plus the marker.
    assert recorder.requests[-1].headers["cookie"].startswith("session=s3cr3t-valueim")


def test_run_not_found():
    service, _ = make()
    for call in (service.get, service.cancel):
        with pytest.raises(PreliminaryError) as raised:
            call("missing")
        assert raised.value.code == "PRELIMINARY_RUN_NOT_FOUND"
        assert raised.value.status_code == 404


def poll(client: TestClient, run_id: str) -> dict:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        body = client.get(f"/api/v1/preliminary/runs/{run_id}").json()
        if body["state"] in TERMINAL:
            return body
        time.sleep(0.01)
    raise AssertionError("run did not finish")


def test_api_end_to_end_and_error_shapes():
    recorder = Recorder(lab_respond)
    app = create_app()
    app.state.preliminary_test_service = PreliminaryTestService(
        app.state.triage_service, "rule", transport=recorder.transport
    )
    captured = transaction(URL, lab_respond)
    recorder.requests.clear()
    body = {
        "transaction": captured,
        "input_ids": [INPUT],
        "profiles": ["special_characters"],
        "custom_payloads": [],
        "custom_mode": "append",
        "request_budget": 12,
        "user_confirmed": True,
    }
    with TestClient(app) as client:
        surface = client.post(
            "/api/v1/preliminary/inputs", json={"transaction": captured}
        )
        assert recorder.requests == []
        unconfirmed = client.post(
            "/api/v1/preliminary/runs", json={**body, "user_confirmed": False}
        )
        omitted = client.post(
            "/api/v1/preliminary/runs",
            json={k: v for k, v in body.items() if k != "user_confirmed"},
        )
        nothing = client.post("/api/v1/preliminary/runs", json={**body, "profiles": []})
        bad_input = client.post(
            "/api/v1/preliminary/runs", json={**body, "input_ids": ["x"]}
        )
        malformed = client.post(
            "/api/v1/preliminary/runs", json={**body, "surprise": True}
        )
        assert recorder.requests == []
        started = client.post("/api/v1/preliminary/runs", json=body)
        finished = poll(client, started.json()["run_id"])
        cancel = client.post(f"/api/v1/preliminary/runs/{finished['run_id']}/cancel")
        missing = client.get("/api/v1/preliminary/runs/nope")
        missing_cancel = client.post("/api/v1/preliminary/runs/nope/cancel")

    assert surface.status_code == 200
    assert surface.json()["inputs"][0]["input_id"] == INPUT
    assert surface.json()["request_budget_default"] == 12
    for response, code in (
        (unconfirmed, "PRELIMINARY_NOT_CONFIRMED"),
        (omitted, "PRELIMINARY_NOT_CONFIRMED"),
        (nothing, "PRELIMINARY_NOTHING_TO_RUN"),
        (bad_input, "PRELIMINARY_INPUT_INVALID"),
    ):
        assert response.status_code == 422
        assert response.json()["status"] == "error"
        assert response.json()["error"]["code"] == code
        assert response.json()["error"]["message"]
    assert malformed.status_code == 422
    assert malformed.json()["error"]["code"] == "INVALID_HTTP_TRANSACTION"
    assert started.status_code == 200
    assert started.json()["state"] in {"QUEUED", "RUNNING", "COMPLETED"}
    assert finished["state"] == "COMPLETED"
    assert finished["exchanges"][0]["input_id"] is None
    assert finished["request_budget_used"] == len(recorder.requests) == 6
    sql = next(r for r in finished["recommendations"] if r["family"] == "sql_injection")
    assert sql["priority"] == "recommended" and sql["analyzer_available"] is True
    assert set(sql) == {
        "family",
        "domain",
        "priority",
        "reason",
        "supporting_observations",
        "required_context",
        "analyzer_available",
        "verification_requirement",
    }
    assert cancel.status_code == 200
    assert cancel.json() == {
        "status": "success",
        "run_id": finished["run_id"],
        "state": "COMPLETED",
    }
    for response in (missing, missing_cancel):
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "PRELIMINARY_RUN_NOT_FOUND"

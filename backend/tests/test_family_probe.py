"""Specialised SQL/NoSQL probes: confirmation needs a control, never a lone error."""

import itertools

import httpx
import pytest
from fastapi.testclient import TestClient
from probe_support import (
    LAB,
    Recorder,
    demo_target_respond,
    lab_respond,
    nosql_respond,
    query_of,
    transaction,
)

from app.domain.models.preliminary import FamilyProbeRequest
from app.main import create_app
from app.services.family_probe_service import (
    INPUT_LOCATION,
    NOSQLI_BOOLEAN,
    SQLI_BOOLEAN,
    FamilyProbeError,
    FamilyProbeService,
)

ALLOWED_PROBE_IDS = {
    "baseline",
    "quote",
    "quote_repair",
    "boolean_true",
    "boolean_false",
    "numeric_true",
    "numeric_false",
    "js_true",
    "js_false",
}


def run(url: str, respond, family: str = "sql_injection", **extra):
    recorder = Recorder(respond)
    service = FamilyProbeService(transport=recorder.transport)
    request = FamilyProbeRequest(
        transaction=transaction(url, respond), user_confirmed=True, **extra
    )
    return service.run(family, request), recorder


def locations(finding) -> list[str]:
    return [item.location for item in finding.evidence]


def assert_evidence_shape(finding) -> None:
    """probe.request items, then the tested input, then controls/confirmation last."""
    order = locations(finding)
    assert order[0] == "probe.request"
    requests = list(itertools.takewhile(lambda item: item == "probe.request", order))
    assert INPUT_LOCATION.match(order[len(requests)]), order
    tail = [item for item in order if item in {"probe.control", "probe.confirmation"}]
    assert order[-len(tail) :] == tail
    assert "probe.request" not in order[len(requests) :]


def test_numeric_context_is_confirmed_by_the_boolean_pair():
    result, recorder = run(f"{LAB}/vulnerable/product?productId=1", lab_respond)

    assert [f.weakness for f in result.findings] == [
        "SQL Injection (error-based indicator)"
    ]
    finding = result.findings[0]
    assert finding.severity.value == "high" and finding.cwe == "CWE-89"
    assert_evidence_shape(finding)
    assert "probe.confirmation" in locations(finding)
    # The doubled quote still failed, and the report says so.
    assert "probe.control" in locations(finding)
    assert "query.productId" in locations(finding)
    confirmation = finding.evidence[-1]
    assert confirmation.location == "probe.confirmation"
    assert "TRUE condition" in confirmation.description
    assert "Confirm with" not in finding.explanation
    assert result.probe.inputs[0].reaction.startswith(
        "Confirmed: TRUE/FALSE pair (numeric"
    )
    assert [e.probe_id for e in result.probe.exchanges] == [
        "baseline",
        "quote",
        "quote_repair",
        "numeric_true",
        "numeric_false",
    ]
    assert result.probe.requests_used == len(recorder.requests) == 5
    assert result.probe.exchanges[0].input_id is None
    assert {e.profile_id for e in result.probe.exchanges} == {"sql_injection"}


def test_string_context_is_confirmed_by_quote_parity_in_three_requests():
    result, recorder = run(f"{LAB}/vulnerable/search?category=Gifts", lab_respond)

    finding = result.findings[0]
    assert finding.weakness == "SQL Injection (error-based indicator)"
    assert_evidence_shape(finding)
    assert locations(finding)[-1] == "probe.confirmation"
    assert "probe.control" not in locations(finding)
    assert "quote parity" in finding.evidence[-1].description
    assert "Confirm with a boolean" not in finding.explanation
    assert finding.confidence >= 0.9
    assert (
        result.probe.inputs[0].reaction == "Confirmed: the error follows quote parity"
    )
    assert len(recorder.requests) == 3


def boolean_only_respond(request: httpx.Request) -> httpx.Response:
    """Injectable, but errors are swallowed: only the condition changes the page."""
    value = query_of(request).get("id", "")
    html = {"content-type": "text/html"}
    if value in {"7", "7 AND 1=1"}:
        return httpx.Response(
            200, headers=html, text="<h1>Item seven</h1>\n<p>In stock</p>"
        )
    return httpx.Response(200, headers=html, text="<h1>No such item</h1>")


def test_blind_boolean_injection_gets_its_own_weakness():
    result, _ = run("http://lab.test/item?id=7", boolean_only_respond)

    finding = result.findings[0]
    assert finding.weakness == SQLI_BOOLEAN
    assert finding.cwe == "CWE-89" and finding.severity.value == "high"
    assert_evidence_shape(finding)
    order = locations(finding)
    assert order[:2] == ["probe.request", "probe.request"]
    assert order[2] == "query.id"
    assert finding.evidence[2].description == (
        "Condition appended to the value: 7 AND 1=1 (true) / 7 AND 1=2 (false)"
    )
    # The string pair ran first and did not confirm; that is recorded as a control.
    assert "probe.control" in order and order[-1] == "probe.confirmation"


@pytest.mark.parametrize(
    "path",
    [
        "/patched/product?productId=1",
        "/patched/search?category=Gifts",
        "/patched/echo?msg=hi",
    ],
)
def test_patched_routes_yield_no_finding(path):
    result, recorder = run(f"{LAB}{path}", lab_respond)

    assert result.findings == []
    assert result.probe.inputs[0].tested
    assert result.probe.inputs[0].reaction == "No reaction to the probes"
    assert result.probe.requests_used == len(recorder.requests) <= 12


def test_error_on_every_quote_is_reported_but_not_confirmed():
    # scripts/tai_demo_target.py answers 500 to any quote, doubled or not.
    result, _ = run("http://127.0.0.1:9000/product?productId=1", demo_target_respond)

    finding = result.findings[0]
    assert finding.weakness == "SQL Injection (error-based indicator)"
    assert_evidence_shape(finding)
    assert "probe.confirmation" not in locations(finding)
    assert locations(finding).count("probe.control") >= 2
    assert "did not confirm" in finding.explanation
    assert "Verify manually" in finding.explanation
    assert result.probe.inputs[0].reaction == (
        "Error on a single quote; controls did not confirm"
    )


def test_baseline_that_already_errors_produces_no_finding():
    def always_broken(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            headers={"content-type": "text/plain"},
            text="You have an error in your SQL syntax (MySQL)",
        )

    result, _ = run("http://lab.test/p?id=1", always_broken)

    assert result.findings == []


def test_unstable_page_cannot_be_confirmed_by_a_boolean_pair():
    counter = itertools.count()

    def unstable(request: httpx.Request) -> httpx.Response:
        value = query_of(request).get("id", "")
        if value == "7 AND 1=2" or "'" in value:
            body = "<h1>No such item</h1>"
        else:
            body = "\n".join(f"<p>row {next(counter)}</p>" for _ in range(6))
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    result, _ = run("http://lab.test/item?id=7", unstable)

    assert result.findings == []
    assert any("cannot confirm" in item for item in result.probe.limitations)
    assert [e.probe_id for e in result.probe.exchanges][:2] == ["baseline", "baseline"]


def test_nosql_javascript_pair_confirms_and_lone_error_does_not():
    result, _ = run(
        "http://lab.test/filter?category=Gifts", nosql_respond, family="nosql_injection"
    )

    finding = result.findings[0]
    assert finding.weakness == "NoSQL Injection (error-based indicator)"
    assert finding.cwe == "CWE-943"
    assert_evidence_shape(finding)
    assert locations(finding)[-1] == "probe.confirmation"
    assert [e.probe_id for e in result.probe.exchanges] == [
        "baseline",
        "quote",
        "js_true",
        "js_false",
    ]

    def error_only(request: httpx.Request) -> httpx.Response:
        if "'" in query_of(request).get("category", ""):
            return httpx.Response(
                500, text="MongoServerError: SyntaxError: unterminated string literal"
            )
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>Products</h1>"
        )

    result, _ = run(
        "http://lab.test/filter?category=Gifts", error_only, family="nosql_injection"
    )
    finding = result.findings[0]
    assert "probe.confirmation" not in locations(finding)
    assert "probe.control" in locations(finding)

    def blind(request: httpx.Request) -> httpx.Response:
        value = query_of(request).get("category", "")
        shown = value in {"Gifts", "Gifts' && 1 && 'x"}
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<h1>Products</h1>" + ("<li>Gift card</li>" if shown else ""),
        )

    result, _ = run(
        "http://lab.test/filter?category=Gifts", blind, family="nosql_injection"
    )
    assert [f.weakness for f in result.findings] == [NOSQLI_BOOLEAN]
    assert result.findings[0].evidence[2].location == "query.category"


def test_budget_is_a_hard_cap_and_partial_results_are_kept():
    url = "http://127.0.0.1:9000/product?productId=1&b=2&c=3"
    result, recorder = run(url, demo_target_respond, request_budget=3)

    assert len(recorder.requests) == 3 == result.probe.requests_used
    # baseline, quote, doubled quote: the error is reported with what could not run.
    finding = result.findings[0]
    assert any("budget" in item.description for item in finding.evidence)
    assert [item.tested for item in result.probe.inputs] == [True, False, False]
    assert any("budget" in item for item in result.probe.limitations)


def test_all_probe_ids_are_from_the_documented_set():
    for url, respond, family in (
        (f"{LAB}/vulnerable/product?productId=1", lab_respond, "sql_injection"),
        (f"{LAB}/patched/product?productId=1", lab_respond, "sql_injection"),
        ("http://lab.test/filter?category=Gifts", nosql_respond, "nosql_injection"),
    ):
        result, _ = run(url, respond, family=family)
        assert {e.probe_id for e in result.probe.exchanges} <= ALLOWED_PROBE_IDS


def test_selected_inputs_and_non_query_locations():
    def cookie_injectable(request: httpx.Request) -> httpx.Response:
        if "lang=en'" in request.headers.get(
            "cookie", ""
        ) and "lang=en''" not in request.headers.get("cookie", ""):
            return httpx.Response(
                500, text="You have an error in your SQL syntax (MySQL)"
            )
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>Home</h1>"
        )

    recorder = Recorder(cookie_injectable)
    service = FamilyProbeService(transport=recorder.transport)
    captured = transaction("http://lab.test/home?x=1", cookie_injectable)
    captured["request"]["headers"] = {"Cookie": "lang=en; theme=dark"}
    result = service.run(
        "sql_injection",
        FamilyProbeRequest(
            transaction=captured, input_ids=["cookie:lang:1"], user_confirmed=True
        ),
    )

    finding = result.findings[0]
    assert_evidence_shape(finding)
    assert "cookie.lang" in locations(finding)
    assert locations(finding)[-1] == "probe.confirmation"
    assert [item.input_id for item in result.probe.inputs] == ["cookie:lang:1"]
    # Only the cookie changed; the query stayed as captured.
    assert all(str(request.url).endswith("?x=1") for request in recorder.requests)


def test_rejections_send_nothing():
    recorder = Recorder(lab_respond)
    service = FamilyProbeService(transport=recorder.transport)
    captured = transaction(f"{LAB}/vulnerable/product?productId=1", lab_respond)
    recorder.requests.clear()

    cases = {
        "FAMILY_PROBE_NOT_CONFIRMED": {"user_confirmed": False},
        "FAMILY_PROBE_INPUT_INVALID": {
            "user_confirmed": True,
            "input_ids": ["query:nope:1"],
        },
        "FAMILY_PROBE_BUDGET_INVALID": {"user_confirmed": True, "request_budget": 99},
    }
    for code, extra in cases.items():
        with pytest.raises(FamilyProbeError) as raised:
            service.run(
                "sql_injection", FamilyProbeRequest(transaction=captured, **extra)
            )
        assert raised.value.code == code
    bad_target = dict(
        captured, request={"method": "GET", "url": "ftp://lab.test/x?a=1"}
    )
    with pytest.raises(FamilyProbeError) as raised:
        service.run(
            "sql_injection",
            FamilyProbeRequest(transaction=bad_target, user_confirmed=True),
        )
    assert raised.value.code == "FAMILY_PROBE_TARGET_NOT_ALLOWED"
    no_inputs = dict(
        captured, request={"method": "GET", "url": "http://lab.test/plain"}
    )
    with pytest.raises(FamilyProbeError) as raised:
        service.run(
            "sql_injection",
            FamilyProbeRequest(transaction=no_inputs, user_confirmed=True),
        )
    assert raised.value.code == "FAMILY_PROBE_NOTHING_TO_RUN"
    assert recorder.requests == []


def test_api_route_runs_the_probe_and_reports_errors_in_the_project_shape():
    recorder = Recorder(lab_respond)
    app = create_app()
    app.state.family_probe_service = FamilyProbeService(transport=recorder.transport)
    captured = transaction(f"{LAB}/vulnerable/search?category=Gifts", lab_respond)
    recorder.requests.clear()
    with TestClient(app) as client:
        ok = client.post(
            "/api/v1/family/sql_injection/probe",
            json={"transaction": captured, "user_confirmed": True},
        )
        unconfirmed = client.post(
            "/api/v1/family/sql_injection/probe",
            json={"transaction": captured, "user_confirmed": False},
        )
        unknown_family = client.post(
            "/api/v1/family/mfa/probe",
            json={"transaction": captured, "user_confirmed": True},
        )
        extra_field = client.post(
            "/api/v1/family/sql_injection/probe",
            json={"transaction": captured, "user_confirmed": True, "surprise": 1},
        )

    assert ok.status_code == 200
    body = ok.json()
    assert body["status"] == "success"
    assert body["probe"]["family"] == "sql_injection"
    assert body["probe"]["requests_used"] == 3
    assert body["probe"]["exchanges"][0]["input_id"] is None
    assert body["findings"][0]["evidence"][-1]["location"] == "probe.confirmation"
    assert set(body["findings"][0]) == {
        "weakness",
        "cwe",
        "severity",
        "confidence",
        "evidence",
        "explanation",
        "recommendation",
    }
    assert unconfirmed.status_code == 422
    assert unconfirmed.json() == {
        "status": "error",
        "error": {
            "code": "FAMILY_PROBE_NOT_CONFIRMED",
            "message": "The probe sends requests and needs explicit confirmation.",
        },
    }
    assert unknown_family.status_code == 422
    assert unknown_family.json()["error"]["code"] == "INVALID_HTTP_TRANSACTION"
    assert extra_field.status_code == 422
    assert len(recorder.requests) == 3

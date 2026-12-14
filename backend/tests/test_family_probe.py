"""Specialised SQL/NoSQL probes: confirmation needs a control, never a lone error."""

import itertools
import json
import re
import time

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
    NO_REACTION,
    NOSQLI_BOOLEAN,
    SQLI_BOOLEAN,
    FamilyProbeError,
    FamilyProbeService,
)

ALLOWED_PROBE_IDS = (
    {
        "baseline",
        "quote",
        "quote_repair",
        "quote_triple",
        "quote_quadruple",
        "boolean_true",
        "boolean_false",
        "numeric_true",
        "numeric_false",
        "js_true",
        "js_false",
        "operator_ne",
        "operator_eq",
        "time_delay",
        "time_control",
        "time_repeat",
    }
    | {
        f"{pair}_{half}_repeat"
        for pair in ("boolean", "numeric", "js")
        for half in ("true", "false")
    }
    | {"operator_ne_repeat", "operator_eq_repeat"}
)
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
STOCK_XML = (
    '<?xml version="1.0" encoding="UTF-8"?><stockCheck><productId>1</productId>'
    "<storeId>1</storeId></stockCheck>"
)


def run(url: str, respond, family: str = "sql_injection", capture=None, **extra):
    """``capture`` holds method, headers and body of a request that is not a plain GET."""
    recorder = Recorder(respond)
    service = FamilyProbeService(transport=recorder.transport)
    request = FamilyProbeRequest(
        transaction=transaction(url, respond, **(capture or {})),
        user_confirmed=True,
        **extra,
    )
    return service.run(family, request), recorder


def probe_ids(result, input_id: str | None = None) -> list[str]:
    return [
        e.probe_id
        for e in result.probe.exchanges
        if input_id is None or e.input_id == input_id
    ]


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


# --- Controls that need no database error text -------------------------------------


def test_bare_server_error_is_confirmed_when_quote_parity_holds_twice():
    # A failed login: the condition pair cannot show anything, and the 500 page
    # names no database.
    capture = {
        "method": "POST",
        "headers": FORM,
        "body": "username=administrator&password=guess",
    }
    result, recorder = run(f"{LAB}/vulnerable/login", lab_respond, capture=capture)

    finding = result.findings[0]
    assert finding.weakness == "Possible SQL Injection (server error after SQL payload)"
    assert finding.severity.value == "high" and finding.confidence >= 0.9
    assert_evidence_shape(finding)
    assert "body.username" in locations(finding)
    assert "parity twice" in finding.evidence[-1].description
    assert probe_ids(result, "form:username:1") == [
        "quote",
        "quote_repair",
        "boolean_true",
        "boolean_false",
        "quote_triple",
        "quote_quadruple",
    ]
    assert result.probe.inputs[0].reaction == (
        "Confirmed: the server error follows quote parity twice"
    )
    # The password value never appears in the exchange log.
    assert all("guess" not in e.sent_value for e in result.probe.exchanges)
    assert len(recorder.requests) <= 12


def test_valid_login_is_confirmed_by_the_condition_pair_on_both_fields():
    capture = {
        "method": "POST",
        "headers": FORM,
        "body": "username=wiener&password=peter",
    }
    result, _ = run(f"{LAB}/vulnerable/login", lab_respond, capture=capture)

    assert [item.reaction for item in result.probe.inputs] == [
        "Confirmed: TRUE/FALSE pair (string context)"
    ] * 2
    assert {locations(f)[-1] for f in result.findings} == {"probe.confirmation"}


def test_error_on_odd_quotes_only_once_is_not_confirmed():
    def flaky(request: httpx.Request) -> httpx.Response:
        value = query_of(request).get("q", "")
        if value == "a'":
            return httpx.Response(500, text="Internal Server Error")
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<p>ok</p>"
        )

    result, _ = run("http://lab.test/s?q=a", flaky)

    finding = result.findings[0]
    assert "probe.confirmation" not in locations(finding)
    assert any("three quotes" in item.description for item in finding.evidence)


@pytest.mark.parametrize(
    "path, capture",
    [
        (
            "/patched/login",
            {
                "method": "POST",
                "headers": FORM,
                "body": "username=wiener&password=peter",
            },
        ),
        (
            "/patched/login",
            {
                "method": "POST",
                "headers": FORM,
                "body": "username=administrator&password=guess",
            },
        ),
        (
            "/patched/track",
            {"headers": {"Cookie": "TrackingId=k3Yx9QmTt1pZ; session=s1"}},
        ),
        (
            "/patched/stock",
            {
                "method": "POST",
                "headers": {"Content-Type": "application/xml"},
                "body": STOCK_XML,
            },
        ),
    ],
)
def test_patched_twins_of_the_new_routes_yield_no_finding(path, capture):
    result, recorder = run(f"{LAB}{path}", lab_respond, capture=capture)

    assert result.findings == []
    assert {item.reaction for item in result.probe.inputs} == {NO_REACTION}
    assert {e.probe_id for e in result.probe.exchanges} <= ALLOWED_PROBE_IDS
    assert len(recorder.requests) <= 12


def test_a_one_line_difference_is_confirmed_only_after_it_repeats():
    capture = {"headers": {"Cookie": "TrackingId=k3Yx9QmTt1pZ; session=s1"}}
    result, recorder = run(f"{LAB}/vulnerable/track", lab_respond, capture=capture)

    # The tracking cookie is probed by default; the session cookie is left alone.
    assert [item.input_id for item in result.probe.inputs] == ["cookie:TrackingId:1"]
    finding = result.findings[0]
    assert finding.weakness == SQLI_BOOLEAN
    assert_evidence_shape(finding)
    assert "cookie.TrackingId" in locations(finding)
    assert "sent again with other constants" in finding.evidence[-1].description
    assert probe_ids(result)[1:] == [
        "quote",
        "boolean_true",
        "boolean_false",
        "boolean_true_repeat",
        "boolean_false_repeat",
    ]
    # Spaces travel as typed, so a server that does not decode cookies sees them.
    assert (
        "TrackingId=k3Yx9QmTt1pZ' AND '1'='1;" in recorder.requests[2].headers["cookie"]
    )


def test_small_difference_that_does_not_repeat_is_rejected():
    counter = itertools.count()

    def noisy(request: httpx.Request) -> httpx.Response:
        value = query_of(request).get("id", "")
        lines = [f"<p>line {n}</p>" for n in range(40)]
        # One line changes on every FALSE-looking value, differently each time.
        if value.endswith(("'1'='2", "'2'='3")):
            lines[7] = f"<p>ad {next(counter)}</p>"
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="\n".join(lines)
        )

    result, _ = run("http://lab.test/item?id=abc", noisy, time_based=False)

    assert result.findings == []
    assert "boolean_false_repeat" in probe_ids(result)


def test_filtered_xml_value_is_resent_as_character_references():
    capture = {
        "method": "POST",
        "headers": {"Content-Type": "application/xml"},
        "body": STOCK_XML,
    }
    result, recorder = run(f"{LAB}/vulnerable/stock", lab_respond, capture=capture)

    finding = result.findings[0]
    assert finding.weakness == SQLI_BOOLEAN
    assert "xml.productId" in locations(finding)
    assert result.probe.inputs[0].reaction == (
        "Confirmed: TRUE/FALSE pair (numeric context)"
    )
    assert any("XML character references" in item for item in result.probe.limitations)
    # Only the first probe travelled in the clear; the filter saw nothing after it.
    bodies = [request.content.decode() for request in recorder.requests[1:]]
    assert "<productId>1'</productId>" in bodies[0]
    assert all("&#x" in body for body in bodies[1:])
    statuses = [e.status_code for e in result.probe.exchanges]
    assert statuses.count(403) == 1


# --- Time delays -------------------------------------------------------------------


@pytest.fixture
def short_delay(monkeypatch):
    monkeypatch.setattr("app.services.family_probe_service.DELAY_SECONDS", 0.3)
    return 0.3


def sleeping_respond(engine_function: str, honour_zero: bool = True):
    """A blind target: nothing changes but the time an injected sleep takes."""
    pattern = re.compile(re.escape(engine_function) + r"\(([\d.]+)\)")

    def respond(request: httpx.Request) -> httpx.Response:
        found = pattern.search(request.headers.get("cookie", ""))
        if found and (float(found.group(1)) > 0 or not honour_zero):
            time.sleep(float(found.group(1)) or 0.3)
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text="<h1>Shop</h1>"
        )

    return respond


def test_time_delay_is_confirmed_by_a_zero_delay_control_and_a_repeat(short_delay):
    capture = {"headers": {"Cookie": "TrackingId=abc; session=s1"}}
    result, _ = run("http://lab.test/", sleeping_respond("pg_sleep"), capture=capture)

    finding = result.findings[0]
    assert finding.weakness == "Injection confirmed by a time delay"
    assert finding.cwe == "CWE-89"
    assert_evidence_shape(finding)
    assert "zero delay" in finding.evidence[-1].description
    assert probe_ids(result)[-3:] == ["time_delay", "time_control", "time_repeat"]
    assert result.probe.inputs[0].reaction == (
        "Confirmed: time delay (PostgreSQL syntax)"
    )


def test_second_engine_syntax_is_tried_when_the_first_does_not_delay(short_delay):
    capture = {"headers": {"Cookie": "TrackingId=abc"}}
    result, _ = run("http://lab.test/", sleeping_respond("SLEEP"), capture=capture)

    assert result.probe.inputs[0].reaction == "Confirmed: time delay (MySQL syntax)"
    assert probe_ids(result).count("time_delay") == 2


def test_delay_that_ignores_the_requested_duration_is_not_confirmed(short_delay):
    capture = {"headers": {"Cookie": "TrackingId=abc"}}
    slow_anyway = sleeping_respond("pg_sleep", honour_zero=False)
    result, _ = run("http://lab.test/", slow_anyway, capture=capture)

    assert result.findings == []
    assert result.probe.inputs[0].reaction == NO_REACTION


def test_time_delays_can_be_switched_off(short_delay):
    capture = {"headers": {"Cookie": "TrackingId=abc"}}
    result, _ = run(
        "http://lab.test/",
        sleeping_respond("pg_sleep"),
        capture=capture,
        time_based=False,
    )

    assert result.findings == []
    assert "time_delay" not in probe_ids(result)


# --- NoSQL operators ---------------------------------------------------------------

JSON_BODY = {"Content-Type": "application/json"}


def mongo_login(request: httpx.Request) -> httpx.Response:
    """A login that passes the parsed JSON body straight into a find() filter."""
    users = {"wiener": "peter", "carlos": "s3cret"}
    body = json.loads(request.content)

    def matches(condition, actual: str) -> bool:
        if isinstance(condition, dict):
            if set(condition) - {"$ne", "$eq"}:
                raise ValueError("unknown operator")
            return all(
                (actual != value) if operator == "$ne" else (actual == value)
                for operator, value in condition.items()
            )
        return condition == actual

    try:
        found = [
            name
            for name, password in users.items()
            if matches(body["username"], name) and matches(body["password"], password)
        ]
    except ValueError:
        return httpx.Response(500, text="Internal Server Error")
    html = {"content-type": "text/html"}
    page = ["<h1>Login</h1>"] + [f"<p>row {n}</p>" for n in range(30)]
    if found == ["carlos"]:
        page.append("<p>Account locked: please reset your password</p>")
        return httpx.Response(200, headers=html, text="\n".join(page))
    if found:
        return httpx.Response(302, headers={"location": f"/my-account?id={found[0]}"})
    page.append("<p>Invalid username or password</p>")
    return httpx.Response(200, headers=html, text="\n".join(page))


def json_login(username: str, password: str) -> dict:
    return {
        "method": "POST",
        "headers": JSON_BODY,
        "body": json.dumps({"username": username, "password": password}),
    }


def test_operator_pair_confirms_on_an_accepted_login():
    result, _ = run(
        "http://lab.test/login",
        mongo_login,
        family="nosql_injection",
        capture=json_login("wiener", "peter"),
    )

    assert [f.weakness for f in result.findings] == [NOSQLI_BOOLEAN, NOSQLI_BOOLEAN]
    finding = result.findings[0]
    assert finding.cwe == "CWE-943"
    assert_evidence_shape(finding)
    assert "json.username" in locations(finding)
    assert '{"$ne":' in finding.evidence[2].description
    assert probe_ids(result, "json:/username:1") == [
        "quote",
        "operator_ne",
        "operator_eq",
    ]
    assert result.probe.inputs[0].reaction == "Confirmed: $ne/$eq operator pair"


def test_operator_pair_confirms_a_small_repeating_difference_on_a_refused_login():
    # $eq reproduces the refusal; $ne reaches the account and changes one line.
    result, _ = run(
        "http://lab.test/login",
        mongo_login,
        family="nosql_injection",
        capture=json_login("carlos", "invalid"),
    )

    confirmed = [f for f in result.findings if "json.password" in locations(f)]
    assert len(confirmed) == 1 and confirmed[0].weakness == NOSQLI_BOOLEAN
    assert "($eq of an unused value) returned the baseline page" in (
        confirmed[0].evidence[-1].description
    )
    assert "operator_ne_repeat" in probe_ids(result, "json:/password:1")
    # The username operator changes nothing here and is not reported.
    assert not any("json.username" in locations(f) for f in result.findings)


def test_application_that_rejects_objects_is_not_reported():
    def strict(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if not all(isinstance(value, str) for value in body.values()):
            return httpx.Response(400, text="Bad Request")
        ok = body == {"username": "wiener", "password": "peter"}
        return httpx.Response(302 if ok else 401, text="" if ok else "Invalid")

    result, _ = run(
        "http://lab.test/login",
        strict,
        family="nosql_injection",
        capture=json_login("wiener", "peter"),
    )

    assert result.findings == []


def test_bracket_operators_are_tried_on_query_inputs():
    def lookup(request: httpx.Request) -> httpx.Response:
        query = query_of(request)
        html = {"content-type": "text/html"}
        if "user[$ne]" in query:
            return httpx.Response(200, headers=html, text="<p>administrator</p>")
        if query.get("user") == "wiener":
            return httpx.Response(200, headers=html, text="<p>wiener</p>")
        return httpx.Response(200, headers=html, text="<p>Could not find user</p>")

    result, recorder = run(
        "http://lab.test/lookup?user=wiener", lookup, family="nosql_injection"
    )

    # $ne returned another user's page and $eq the not-found page: neither is the
    # baseline, so nothing is confirmed from this pair alone.
    assert result.findings == []
    assert any("user%5B%24ne%5D=" in url for url in recorder.urls)


def test_probe_route_returns_the_notes_of_the_confirmed_technique():
    recorder = Recorder(lab_respond)
    app = create_app()
    app.state.family_probe_service = FamilyProbeService(transport=recorder.transport)
    captured = transaction(
        f"{LAB}/vulnerable/track",
        lab_respond,
        headers={"Cookie": "TrackingId=k3Yx9QmTt1pZ; session=s1"},
    )
    with TestClient(app) as client:
        body = client.post(
            "/api/v1/family/sql_injection/probe",
            json={"transaction": captured, "user_confirmed": True},
        ).json()

    assert body["findings"][0]["weakness"] == SQLI_BOOLEAN
    assert body["knowledge_retriever"] == "bm25"
    assert body["knowledge"][0]["logic_id"].startswith("sql_injection/boolean-blind#")

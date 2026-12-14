import pytest
from pydantic import ValidationError

from app.domain.models.sequence_analysis import SequenceAnalysisRequest
from app.services.sequence_analysis_service import (
    INJECTION_CONDITION_ORACLE,
    INJECTION_TIME_ORACLE,
    VERTICAL_CONTROL_BYPASS_PAIR,
    VERTICAL_LOW_PRIVILEGE_ACCESS,
    SequenceAnalysisService,
)


def transaction(url, status=200, request_headers=None, response_headers=None, body=""):
    return {
        "request": {
            "method": "GET",
            "url": url,
            "headers": request_headers or {},
        },
        "response": {
            "status_code": status,
            "headers": response_headers or {},
            "body": body,
        },
    }


def analyze(payload):
    request = SequenceAnalysisRequest.model_validate(payload)
    return SequenceAnalysisService().analyze(request)


def test_mfa_sequence_confirms_protected_access_before_second_factor():
    payload = {
        "family": "mfa",
        "items": [
            {
                "step": 1,
                "transaction": transaction(
                    "https://lab.test/login",
                    302,
                    response_headers={
                        "Set-Cookie": "session=preauth123; HttpOnly",
                        "Location": "/login2",
                    },
                ),
            },
            {
                "step": 2,
                "transaction": transaction(
                    "https://lab.test/my-account",
                    request_headers={"Cookie": "session=preauth123"},
                    body="<h1>My account</h1><a>Log out</a>",
                ),
            },
        ],
    }
    finding = analyze(payload)[0].model_dump(mode="json")
    assert (
        finding["weakness"]
        == "Session issued before second factor (verify enforcement)"
    )
    assert finding["confidence"] == 0.9
    assert all("preauth123" not in str(item) for item in finding["evidence"])


def test_mfa_sequence_rejects_a_denied_protected_request():
    payload = {
        "family": "mfa",
        "items": [
            {
                "step": 1,
                "transaction": transaction(
                    "https://lab.test/login",
                    302,
                    response_headers={
                        "Set-Cookie": "session=preauth123",
                        "Location": "/login2",
                    },
                ),
            },
            {
                "step": 2,
                "transaction": transaction(
                    "https://lab.test/my-account",
                    403,
                    request_headers={"Cookie": "session=preauth123"},
                    body="Access denied",
                ),
            },
        ],
    }
    assert analyze(payload) == []


def test_mfa_sequence_requires_the_same_preauth_session_value():
    payload = {
        "family": "mfa",
        "items": [
            {
                "step": 1,
                "transaction": transaction(
                    "https://lab.test/login",
                    302,
                    response_headers={
                        "Set-Cookie": "session=preauth123",
                        "Location": "/login2",
                    },
                ),
            },
            {
                "step": 2,
                "transaction": transaction(
                    "https://lab.test/my-account",
                    request_headers={"Cookie": "session=different-session"},
                    body="<h1>My account</h1><a>Log out</a>",
                ),
            },
        ],
    }
    assert analyze(payload) == []


def test_vertical_sequence_compares_low_and_high_role_responses():
    admin_body = "<h1>Administrator panel</h1><a>Manage users</a>"
    payload = {
        "family": "vertical_access_control",
        "items": [
            {
                "role": "low",
                "transaction": transaction(
                    "https://lab.test/admin",
                    request_headers={"Cookie": "session=low-user"},
                    body=admin_body,
                ),
            },
            {
                "role": "high",
                "transaction": transaction(
                    "https://lab.test/admin",
                    request_headers={"Cookie": "session=admin-user"},
                    body=admin_body,
                ),
            },
        ],
    }
    finding = analyze(payload)[0].model_dump(mode="json")
    assert finding["weakness"] == VERTICAL_LOW_PRIVILEGE_ACCESS
    assert finding["severity"] == "high"
    assert "low-user" not in str(finding)
    assert "admin-user" not in str(finding)


def test_vertical_sequence_requires_the_same_admin_endpoint():
    payload = {
        "family": "vertical_access_control",
        "items": [
            {
                "role": "low",
                "transaction": transaction(
                    "https://lab.test/profile",
                    body="<h1>Profile</h1> ordinary user page",
                ),
            },
            {
                "role": "high",
                "transaction": transaction(
                    "https://lab.test/admin",
                    body="<h1>Administrator panel</h1> Manage users",
                ),
            },
        ],
    }
    assert analyze(payload) == []


def test_sequence_contract_requires_two_to_ten_items():
    payload = {
        "family": "mfa",
        "items": [{"step": 1, "transaction": transaction("https://lab.test/login")}],
    }
    with pytest.raises(ValidationError):
        SequenceAnalysisRequest.model_validate(payload)


def mfa_sequence():
    return {
        "family": "mfa",
        "items": [
            {
                "step": 1,
                "transaction": transaction(
                    "https://lab.test/login",
                    302,
                    response_headers={
                        "Set-Cookie": "session=preauth123",
                        "Location": "/login2",
                    },
                ),
            },
            {
                "step": 3,
                "transaction": transaction(
                    "https://lab.test/my-account",
                    request_headers={"Cookie": "session=preauth123"},
                    body="<h1>My account</h1><a>Log out</a>",
                ),
            },
        ],
    }


@pytest.mark.parametrize(
    "other_url",
    [
        "https://other.test/my-account",
        "http://lab.test/my-account",
        "https://lab.test:8443/my-account",
    ],
)
def test_mfa_does_not_correlate_cookies_across_origins(other_url):
    payload = mfa_sequence()
    payload["items"][1]["transaction"]["request"]["url"] = other_url
    assert analyze(payload) == []


def test_mfa_completed_second_factor_is_not_a_bypass():
    payload = mfa_sequence()
    completed = transaction("https://lab.test/login2", 302)
    completed["request"]["method"] = "POST"
    payload["items"].insert(1, {"step": 2, "transaction": completed})
    assert analyze(payload) == []


def test_mfa_ignores_empty_session_deletion_and_login_pages():
    payload = mfa_sequence()
    payload["items"][0]["transaction"]["response"]["headers"]["Set-Cookie"] = (
        "session=; Max-Age=0"
    )
    payload["items"][1]["transaction"]["request"]["headers"]["Cookie"] = "session="
    assert analyze(payload) == []
    payload = mfa_sequence()
    payload["items"][1]["transaction"]["response"]["body"] += '<input type="password">'
    assert analyze(payload) == []


def vertical_sequence():
    body = "<h1>Administrator panel</h1><a>Manage users</a>"
    return {
        "family": "vertical_access_control",
        "items": [
            {
                "role": role,
                "transaction": transaction(
                    "https://lab.test/admin",
                    request_headers={"Cookie": f"session={role}"},
                    body=body,
                ),
            }
            for role in ("low", "high")
        ],
    }


@pytest.mark.parametrize(
    "mutation",
    [
        "different_origin",
        "different_query",
        "different_body",
        "same_credentials",
        "missing_credentials",
        "shared_login_page",
        "generic_success_page",
        "denied_high",
    ],
)
def test_vertical_requires_comparable_admin_requests_and_distinct_sessions(mutation):
    payload = vertical_sequence()
    low, high = [item["transaction"] for item in payload["items"]]
    if mutation == "different_origin":
        high["request"]["url"] = "https://other.test/admin"
    elif mutation == "different_query":
        high["request"]["url"] += "?action=read-only"
    elif mutation == "different_body":
        high["request"]["body"] = "action=read-only"
    elif mutation == "same_credentials":
        high["request"]["headers"] = low["request"]["headers"].copy()
    elif mutation == "missing_credentials":
        low["request"]["headers"] = {}
    elif mutation == "shared_login_page":
        for tx in (low, high):
            tx["response"]["body"] += '<input type="password">'
    elif mutation == "generic_success_page":
        for tx in (low, high):
            tx["response"]["body"] = "<html>Welcome to our public website</html>"
    elif mutation == "denied_high":
        high["response"]["body"] += " Access denied"
    assert analyze(payload) == []


def test_vertical_bearer_credentials_work_without_exposing_the_tokens():
    payload = vertical_sequence()
    for item in payload["items"]:
        item["transaction"]["request"]["headers"] = {
            "Authorization": f"Bearer secret-{item['role']}"
        }
    finding = analyze(payload)[0]
    assert "secret-low" not in finding.model_dump_json()
    assert "secret-high" not in finding.model_dump_json()


def test_vertical_tracking_cookie_differences_do_not_prove_distinct_sessions():
    payload = vertical_sequence()
    for index, item in enumerate(payload["items"]):
        item["transaction"]["request"]["headers"] = {
            "Cookie": f"session=same-user; tracking={index}; csrftoken={index}"
        }
    assert analyze(payload) == []


def injected(cookie, status=200, body="", response_time_ms=None):
    """A GET to one endpoint whose tracking cookie carries the payload."""
    item = transaction("https://lab.test/", status, {"Cookie": cookie}, body=body)
    item["response"]["response_time_ms"] = response_time_ms
    return item


def test_condition_oracle_confirms_blind_sqli_from_a_true_false_pair():
    findings = analyze(
        {
            "family": "sql_injection",
            "items": [
                {
                    "step": 1,
                    "transaction": injected(
                        "TrackingId=abc' AND '1'='1", body="<p>Welcome back!</p>"
                    ),
                },
                {
                    "step": 2,
                    "transaction": injected(
                        "TrackingId=abc' AND '1'='2", body="<p>Home</p>"
                    ),
                },
            ],
        }
    )
    assert [f.weakness for f in findings] == [INJECTION_CONDITION_ORACLE]
    assert findings[0].cwe == "CWE-89"
    assert findings[0].confidence == 0.8


def test_condition_oracle_reads_percent_encoded_payloads():
    """A payload on the wire is encoded: %26%26 must still read as &&."""
    findings = analyze(
        {
            "family": "nosql_injection",
            "items": [
                {
                    "transaction": transaction(
                        "https://lab.test/user/lookup?user=carlos%27%20%26%26%20"
                        "this.password.length%20%3D%3D%208",
                        body='{"username": "carlos"}',
                    )
                },
                {
                    "transaction": transaction(
                        "https://lab.test/user/lookup?user=carlos%27%20%26%26%20"
                        "this.password.length%20%3D%3D%2099",
                        body='{"message": "Could not find user"}',
                    )
                },
            ],
        }
    )
    assert [f.weakness for f in findings] == [INJECTION_CONDITION_ORACLE]
    assert findings[0].cwe == "CWE-943"


def test_wording_only_difference_is_reported_but_not_as_proof():
    # A real page is mostly identical markup; only the message changes.
    shell = "<html><head><title>Lab</title></head><body>" + "<div>shop</div>" * 60
    findings = analyze(
        {
            "family": "nosql_injection",
            "items": [
                {
                    "transaction": injected(
                        "body=$where", body=shell + "<p>Account locked</p></body>"
                    )
                },
                {
                    "transaction": injected(
                        "body=$ne", body=shell + "<p>Invalid username</p></body>"
                    )
                },
            ],
        }
    )
    assert [f.weakness for f in findings] == [INJECTION_CONDITION_ORACLE]
    assert findings[0].confidence == 0.6


def test_volatile_tokens_alone_are_not_a_difference():
    findings = analyze(
        {
            "family": "sql_injection",
            "items": [
                {
                    "transaction": injected(
                        "TrackingId=abc' AND '1'='1",
                        body="<input name=csrf value=9f3c2b17aa41de5099cc1b2e4d7f8a60>",
                    )
                },
                {
                    "transaction": injected(
                        "TrackingId=abc' AND '1'='2",
                        body="<input name=csrf value=11aa22bb33cc44dd55ee66ff77001122>",
                    )
                },
            ],
        }
    )
    assert findings == []


def test_pair_without_a_payload_is_not_an_oracle():
    findings = analyze(
        {
            "family": "sql_injection",
            "items": [
                {"transaction": injected("TrackingId=abc", body="<p>Home</p>")},
                {
                    "transaction": injected(
                        "TrackingId=def", body="<p>Welcome back!</p>"
                    )
                },
            ],
        }
    )
    assert findings == []


def test_time_delay_needs_the_measurement_and_a_baseline():
    items = [
        {
            "transaction": injected(
                "TrackingId=abc'||pg_sleep(10)--", response_time_ms=11213
            )
        },
        {"transaction": injected("TrackingId=abc", response_time_ms=1189)},
    ]
    findings = analyze({"family": "sql_injection", "items": items})
    assert [f.weakness for f in findings] == [INJECTION_TIME_ORACLE]
    assert "11213 ms" in " ".join(e.description for e in findings[0].evidence)

    without_timing = [
        {"transaction": injected("TrackingId=abc'||pg_sleep(10)--")},
        {"transaction": injected("TrackingId=abc")},
    ]
    assert analyze({"family": "sql_injection", "items": without_timing}) == []

    small_gap = [
        {
            "transaction": injected(
                "TrackingId=abc'||pg_sleep(10)--", response_time_ms=1400
            )
        },
        {"transaction": injected("TrackingId=abc", response_time_ms=1100)},
    ]
    assert analyze({"family": "sql_injection", "items": small_gap}) == []


def action(method, url, cookie, status, headers=None, body="", request_headers=None):
    item = transaction(
        url, status, {"Cookie": cookie, **(request_headers or {})}, headers or {}, body
    )
    item["request"]["method"] = method
    return {"transaction": item}


def test_control_bypass_confirmed_when_the_method_changes():
    findings = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                action(
                    "POST",
                    "https://lab.test/admin-roles",
                    "session=wiener1",
                    401,
                    body="Unauthorized",
                ),
                action(
                    "GET",
                    "https://lab.test/admin-roles?username=wiener&action=upgrade",
                    "session=wiener1",
                    302,
                    {"Location": "/admin"},
                ),
            ],
        }
    )
    assert [f.weakness for f in findings] == [VERTICAL_CONTROL_BYPASS_PAIR]
    assert "method" in " ".join(e.description for e in findings[0].evidence)


def test_control_bypass_confirmed_when_a_referer_is_added():
    findings = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                action(
                    "GET",
                    "https://lab.test/admin-roles?username=wiener",
                    "session=wiener1",
                    401,
                    body="Unauthorized",
                ),
                action(
                    "GET",
                    "https://lab.test/admin-roles?username=wiener",
                    "session=wiener1",
                    302,
                    {"Location": "/admin"},
                    request_headers={"Referer": "https://lab.test/admin"},
                ),
            ],
        }
    )
    assert [f.weakness for f in findings] == [VERTICAL_CONTROL_BYPASS_PAIR]
    assert "Referer" in " ".join(e.description for e in findings[0].evidence)


def test_control_bypass_confirmed_when_a_step_parameter_is_added():
    findings = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                action(
                    "POST",
                    "https://lab.test/admin-roles",
                    "session=wiener1",
                    401,
                    body="Unauthorized",
                ),
                action(
                    "POST",
                    "https://lab.test/admin-roles?confirmed=true",
                    "session=wiener1",
                    302,
                    {"Location": "/admin"},
                ),
            ],
        }
    )
    assert [f.weakness for f in findings] == [VERTICAL_CONTROL_BYPASS_PAIR]
    assert "confirmed" in " ".join(e.description for e in findings[0].evidence)


def test_control_bypass_needs_the_same_session_and_a_real_refusal():
    other_session = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                action(
                    "POST",
                    "https://lab.test/admin-roles",
                    "session=wiener1",
                    401,
                    body="Unauthorized",
                ),
                action(
                    "GET",
                    "https://lab.test/admin-roles",
                    "session=admin9",
                    302,
                    {"Location": "/admin"},
                ),
            ],
        }
    )
    assert other_session == []

    both_accepted = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                action(
                    "GET",
                    "https://lab.test/admin",
                    "session=admin9",
                    200,
                    body="<h1>Admin panel</h1>",
                ),
                action(
                    "POST",
                    "https://lab.test/admin",
                    "session=admin9",
                    302,
                    {"Location": "/admin"},
                ),
            ],
        }
    )
    assert both_accepted == []


def _directory(count: int) -> str:
    """A JSON account directory, the shape /api/Users serves."""
    import json as _json

    rows = [
        {"id": index, "email": f"nguoi{index}@shop.test", "role": "customer"}
        for index in range(1, count + 1)
    ]
    return _json.dumps({"status": "success", "data": rows})


def test_role_comparison_confirms_an_account_directory_without_an_admin_path():
    """A JSON API never says "admin panel": the records are the signal.

    Juice Shop serves its 24-account directory from /api/Users, so the pair that
    confirms the crossing has neither an admin-looking path nor admin wording.
    """
    findings = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                {
                    "role": "low",
                    **action(
                        "GET",
                        "https://shop.test/api/Users",
                        "token=customer1",
                        200,
                        body=_directory(24),
                    ),
                },
                {
                    "role": "high",
                    **action(
                        "GET",
                        "https://shop.test/api/Users",
                        "token=admin9",
                        200,
                        body=_directory(24),
                    ),
                },
            ],
        }
    )
    assert [f.weakness for f in findings] == [VERTICAL_LOW_PRIVILEGE_ACCESS]
    assert findings[0].confidence == 0.9


def test_two_roles_reading_a_public_catalogue_is_not_a_crossing():
    """Both roles may read a product list; only privileged output counts."""
    import json as _json

    catalogue = _json.dumps(
        {"data": [{"id": n, "name": f"san pham {n}", "price": n} for n in range(1, 30)]}
    )
    both_read = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                {
                    "role": "low",
                    **action(
                        "GET",
                        "https://shop.test/api/Products",
                        "token=customer1",
                        200,
                        body=catalogue,
                    ),
                },
                {
                    "role": "high",
                    **action(
                        "GET",
                        "https://shop.test/api/Products",
                        "token=admin9",
                        200,
                        body=catalogue,
                    ),
                },
            ],
        }
    )
    assert both_read == []

    # The administrator listing the directory twice: no low-privileged item, so
    # the single-transaction hypothesis stays unconfirmed instead of becoming a
    # finding about legitimate administrative traffic.
    admin_only = analyze(
        {
            "family": "vertical_access_control",
            "items": [
                {
                    "role": "high",
                    **action(
                        "GET",
                        "https://shop.test/api/Users",
                        "token=admin9",
                        200,
                        body=_directory(24),
                    ),
                },
                {
                    "role": "high",
                    **action(
                        "GET",
                        "https://shop.test/api/Users",
                        "token=admin9",
                        200,
                        body=_directory(24),
                    ),
                },
            ],
        }
    )
    assert admin_only == []

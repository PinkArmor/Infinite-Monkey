from fastapi.testclient import TestClient

from app.main import create_app
from app.services.sequence_analysis_service import VERTICAL_LOW_PRIVILEGE_ACCESS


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
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/sequence/analyze", json=payload)

    assert response.status_code == 200
    finding = response.json()["findings"][0]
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
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/sequence/analyze", json=payload)
    assert response.status_code == 200
    assert response.json()["findings"] == []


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
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/sequence/analyze", json=payload)
    assert response.status_code == 200
    assert response.json()["findings"] == []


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
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/sequence/analyze", json=payload)

    assert response.status_code == 200
    finding = response.json()["findings"][0]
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
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/sequence/analyze", json=payload)
    assert response.status_code == 200
    assert response.json()["findings"] == []


def test_sequence_contract_requires_two_to_ten_items():
    payload = {
        "family": "mfa",
        "items": [{"step": 1, "transaction": transaction("https://lab.test/login")}],
    }
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/sequence/analyze", json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_HTTP_TRANSACTION"

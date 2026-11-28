from fastapi.testclient import TestClient

from app.main import create_app


def sql_transaction() -> dict:
    return {
        "request": {
            "method": "GET",
            "url": "https://lab.test/product",
            "parameters": {"id": "1'"},
        },
        "response": {
            "status_code": 500,
            "headers": {"Content-Type": "text/plain"},
            "body": "You have an error in your SQL syntax near id",
        },
    }


def test_family_endpoint_runs_only_the_selected_analyzer():
    with TestClient(create_app()) as client:
        sql = client.post(
            "/api/v1/family/sql_injection/analyze", json=sql_transaction()
        )
        mfa = client.post("/api/v1/family/mfa/analyze", json=sql_transaction())

    assert sql.status_code == 200
    assert [item["weakness"] for item in sql.json()["findings"]] == [
        "SQL Injection (error-based indicator)"
    ]
    assert mfa.status_code == 200
    assert mfa.json()["findings"] == []


def test_unknown_family_is_rejected_without_running_analyzer():
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/family/not_real/analyze", json=sql_transaction()
        )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "INVALID_HTTP_TRANSACTION"


def test_triage_advertises_implemented_family_endpoints():
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/triage", json=sql_transaction())

    assert response.status_code == 200
    body = response.json()
    supported = {
        item["family"]
        for item in body["family_catalog"]
        if item["support_status"] == "supported_now"
    }
    assert {
        "xss",
        "sql_injection",
        "nosql_injection",
        "mfa",
        "password_reset",
        "vertical_access_control",
    } <= supported
    assert body["backend_capabilities"]["family_analysis_supported"] is True

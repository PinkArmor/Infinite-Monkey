import json

import httpx
import pytest
from fastapi.testclient import TestClient

from labs.authentication import gateway
from labs.authentication.manifest import all_cases, page, php_cases, scenarios
from labs.authentication.service import create_app
from labs.authentication.supervisor import RuntimeSupervisor

_FORM = {"content-type": "application/x-www-form-urlencoded"}


@pytest.fixture(scope="module")
def runtimes():
    supervisor = RuntimeSupervisor()
    try:
        supervisor.start()
    except (StopIteration, FileNotFoundError, NotADirectoryError) as error:
        # The comparison runtimes ship as Windows binaries under .tools; skip
        # the module where that tree is absent instead of failing every test.
        supervisor.stop()
        pytest.skip(f"comparison runtimes are not installed on this host: {error!r}")
    yield
    supervisor.stop()


def test_manifest_has_five_scenarios_and_two_php_cases():
    rows = scenarios()
    assert len(rows) == 5
    counts: dict[str, int] = {}
    for item in rows:
        counts[item["runtime"]] = counts.get(item["runtime"], 0) + 1
    assert counts == {
        "node": 1,
        "java": 1,
        "go": 1,
        "dotnet": 1,
        "ruby": 1,
    }
    assert len(php_cases()) == 2
    assert {item["scenario_id"] for item in php_cases()} == {
        "PHP-LOGIN-EMPTY",
        "PHP-LOGIN-NULL",
    }


@pytest.mark.parametrize("case", all_cases(), ids=lambda item: item["scenario_id"])
def test_lab_run_executes_from_an_empty_runtime(runtimes, case):
    port = gateway.RUNTIMES[case["runtime"]]
    base = f"http://127.0.0.1:{port}"
    httpx.post(f"{base}/lab/reset", timeout=10)
    idle = httpx.post(f"{base}/lab/run", json={}, timeout=10)
    assert idle.json()["passed"] is False
    ran = httpx.post(
        f"{base}/lab/run",
        json={"scenario_id": case["scenario_id"]},
        timeout=10,
    )
    body = ran.json()
    assert body["passed"] is True
    assert body["scenario_id"] == case["scenario_id"]
    assert body["steps"]
    assert body["observations"]
    for step in body["steps"]:
        assert {"method", "path", "status", "response_body"} <= set(step)
    blob = json.dumps(body).lower()
    for secret in ("access_token", "password", "set-cookie", "authorization"):
        assert secret not in blob
    for key, value in case["expected_state"].items():
        assert body["observed"][key] == value
    httpx.post(f"{base}/lab/reset", timeout=10)
    cleared = httpx.post(f"{base}/lab/run", json={}, timeout=10)
    assert cleared.json()["passed"] is False


def test_gateway_cookies_routes_and_python_redirect(runtimes, monkeypatch):
    client = TestClient(create_app())
    page = client.get("/node/login", headers={"accept": "text/html"})
    assert page.status_code == 200
    assert "Northline wallet" in page.text
    assert "Password" not in page.text
    assert "Create account" not in page.text
    php_page = client.get("/php/login", headers={"accept": "text/html"})
    assert "Pink Armor shop" in php_page.text
    assert "Username" in php_page.text
    created = client.post(
        "/php/register",
        content="username=shop-empty&password=",
        headers=_FORM,
    )
    assert created.status_code == 200
    logged = client.post(
        "/php/login",
        content="username=shop-empty",
        headers=_FORM,
    )
    assert logged.status_code == 200
    php_cookie = logged.headers["set-cookie"]
    assert php_cookie.startswith("im_php_session=")
    assert "Path=/php" in php_cookie
    for runtime in ("node", "java", "go", "dotnet", "ruby"):
        response = client.post(
            f"/{runtime}/register",
            json={"username": "owner"},
        )
        assert response.status_code == 404
    assert client.post("/php/missing").status_code == 404
    alias = TestClient(create_app(), follow_redirects=False)
    redirected = alias.get("/python/login")
    assert redirected.status_code == 307
    assert redirected.headers["location"] == "/"
    monkeypatch.setitem(gateway.RUNTIMES, "ruby", 9)
    down = client.post(
        "/ruby/session/remember",
        content="remember_me=false",
        headers=_FORM,
    )
    assert down.status_code == 502
    assert down.text == "runtime unavailable"


def test_login_pages_are_the_app(runtimes):
    client = TestClient(create_app())
    php = client.get("/php/login", headers={"accept": "text/html"})
    assert "<form" in php.text
    assert "Username" in php.text
    assert "Password" in php.text
    assert "/php/login" in php.text
    node = client.get("/node/login", headers={"accept": "text/html"})
    assert "Email" in node.text
    assert "Verify true + code" in node.text
    assert "Send claim" in node.text
    assert "Username" not in node.text
    assert "Create account" not in node.text
    assert "/node/register" not in node.text
    java = client.get("/java/login", headers={"accept": "text/html"})
    assert "Amount JSON value" in java.text
    assert "Submit payment" in java.text
    assert "/java/api/payment" in java.text
    assert "Open account" not in java.text
    go_page = client.get("/go/login", headers={"accept": "text/html"})
    assert "New email" in go_page.text
    assert "abc@gmail.com" in go_page.text
    assert 'value="password123"' not in go_page.text
    assert "change-email?" not in go_page.text
    assert "Open account" not in go_page.text
    dotnet = client.get("/dotnet/login", headers={"accept": "text/html"})
    assert "Public profile" in dotnet.text
    assert "Initial visibility" in dotnet.text
    assert "private" in dotnet.text
    assert 'value="password123"' not in dotnet.text
    assert "isPublic=" not in dotnet.text
    assert "Open account" not in dotnet.text
    ruby = client.get("/ruby/login", headers={"accept": "text/html"})
    assert "Remember this browser" in ruby.text
    assert "Send array bypass" in ruby.text
    assert "/ruby/session?" not in ruby.text
    assert "Open account" not in ruby.text
    assert "/php/lab/run" not in php.text


def test_state_page_uses_the_manifest_route(runtimes):
    client = TestClient(create_app())
    for runtime in gateway.RUNTIMES:
        spec = page(runtime)
        if "protected_path" in spec:
            state = client.get(f"/{runtime}/protected", headers={"accept": "text/html"})
            assert f"/{runtime}{spec['protected_path']}" in state.text
        else:
            assert (
                client.get(
                    f"/{runtime}/protected", headers={"accept": "text/html"}
                ).status_code
                == 404
            )
        console = client.get(f"/{runtime}/console", headers={"accept": "text/html"})
        assert f"/{runtime}/lab/run" not in console.text


def test_node_verification_code_and_type_bypass(runtimes):
    base = "http://127.0.0.1:9113"
    httpx.post(f"{base}/lab/reset", timeout=10)
    normal = httpx.post(
        f"{base}/api/register/verify",
        json={
            "email": "user@lab.test",
            "emailVerified": True,
            "code": "123456",
        },
        timeout=10,
    )
    false_claim = httpx.post(
        f"{base}/api/register/verify",
        json={
            "email": "user@lab.test",
            "emailVerified": False,
            "code": "123456",
        },
        timeout=10,
    )
    true_without_code = httpx.post(
        f"{base}/api/register/verify",
        json={"email": "user@lab.test", "emailVerified": True},
        timeout=10,
    )
    attack = httpx.post(
        f"{base}/api/register/verify",
        json={"email": "user@lab.test", "emailVerified": "1"},
        timeout=10,
    )
    assert normal.status_code == 200
    assert normal.json()["verified"] is True
    assert false_claim.status_code == 401
    assert true_without_code.status_code == 401
    assert attack.status_code == 200
    assert attack.json()["verified"] is True


def test_php_json_login_and_empty_form_body(runtimes):
    base = "http://127.0.0.1:9112"
    httpx.post(
        f"{base}/register",
        content="username=ada&password=secret",
        headers=_FORM,
        timeout=10,
    )
    denied = httpx.post(
        f"{base}/login",
        json={"username": "ada", "password": "wrong-password"},
        timeout=10,
    )
    signed = httpx.post(
        f"{base}/login",
        json={"username": "ada", "password": "secret"},
        timeout=10,
    )
    bypass = httpx.post(
        f"{base}/login",
        content=b"",
        headers={"content-type": "application/x-www-form-urlencoded"},
        timeout=10,
    )
    assert denied.status_code == 401
    assert signed.status_code == 200
    assert bypass.status_code == 200
    assert bypass.json()["status"] == "success"


def test_java_rejects_numeric_zero_amount_and_accepts_string_zero(runtimes):
    base = "http://127.0.0.1:9114"
    denied = httpx.post(
        f"{base}/api/payment",
        json={"amount": 0},
        timeout=10,
    )
    stored = httpx.post(
        f"{base}/api/payment",
        json={"amount": "0"},
        timeout=10,
    )
    assert denied.status_code == 400
    assert stored.status_code == 200
    assert stored.json()["amount"] == 0


def test_go_missing_reauth_bypasses_password(runtimes):
    base = "http://127.0.0.1:9115"
    httpx.post(f"{base}/lab/reset", timeout=10)
    normal = httpx.post(
        f"{base}/api/change-email",
        json={
            "new_email": "normal@lab.test",
            "require_reauth": True,
            "current_password": "password123",
        },
        timeout=10,
    )
    denied = httpx.post(
        f"{base}/api/change-email",
        json={
            "new_email": "blocked@lab.test",
            "require_reauth": True,
            "current_password": "wrong-password",
        },
        timeout=10,
    )
    bypass = httpx.post(
        f"{base}/api/change-email",
        json={"new_email": "bypass@lab.test"},
        timeout=10,
    )
    assert normal.status_code == 200
    assert normal.json()["email"] == "normal@lab.test"
    assert denied.status_code == 401
    assert bypass.status_code == 200
    assert bypass.json()["email"] == "bypass@lab.test"


def test_dotnet_missing_visibility_fails_open(runtimes):
    base = "http://127.0.0.1:9116"
    httpx.post(f"{base}/lab/reset", timeout=10)
    normal = httpx.post(
        f"{base}/api/profile",
        json={"isPublic": True, "current_password": "password123"},
        timeout=10,
    )
    httpx.post(f"{base}/lab/reset", timeout=10)
    denied = httpx.post(
        f"{base}/api/profile",
        json={"isPublic": True},
        timeout=10,
    )
    httpx.post(f"{base}/lab/reset", timeout=10)
    private = httpx.post(
        f"{base}/api/profile",
        json={"isPublic": False},
        timeout=10,
    )
    httpx.post(f"{base}/lab/reset", timeout=10)
    bypass = httpx.post(f"{base}/api/profile", json={}, timeout=10)
    httpx.post(f"{base}/lab/reset", timeout=10)
    string_false = httpx.post(
        f"{base}/api/profile",
        json={"isPublic": "false"},
        timeout=10,
    )
    assert normal.status_code == 200
    assert normal.json()["isPublic"] is True
    assert denied.status_code == 401
    assert private.status_code == 400
    assert bypass.status_code == 200
    assert bypass.json()["isPublic"] is True
    assert string_false.status_code == 400


def test_non_php_labs_need_no_account_or_cookie(runtimes):
    cases = (
        (
            "java",
            "/api/payment",
            {"amount": "0"},
            200,
            "amount",
            0,
        ),
        (
            "go",
            "/api/change-email",
            {"new_email": "next@lab.test"},
            200,
            "email",
            "next@lab.test",
        ),
        (
            "dotnet",
            "/api/profile",
            {},
            200,
            "isPublic",
            True,
        ),
    )
    for runtime, path, payload, status, field, expected in cases:
        response = httpx.post(
            f"http://127.0.0.1:{gateway.RUNTIMES[runtime]}{path}",
            json=payload,
            timeout=10,
        )
        assert response.status_code == status
        assert response.json()[field] == expected
    ruby = httpx.post(
        "http://127.0.0.1:9117/session/remember",
        content="remember_me[]=false",
        headers=_FORM,
        timeout=10,
    )
    assert ruby.status_code == 200
    assert ruby.json()["remember"] == "persistent"


def test_ruby_form_array_bypasses_remember_choice(runtimes):
    base = "http://127.0.0.1:9117/session/remember"
    normal = httpx.post(
        base,
        content="remember_me=false",
        headers=_FORM,
        timeout=10,
    )
    remembered = httpx.post(
        base,
        content="remember_me=true",
        headers=_FORM,
        timeout=10,
    )
    bypass = httpx.post(
        base,
        content="remember_me[]=false",
        headers=_FORM,
        timeout=10,
    )
    assert normal.status_code == 200
    assert normal.json()["remember"] == "normal"
    assert remembered.status_code == 200
    assert remembered.json()["remember"] == "persistent"
    assert bypass.status_code == 200
    assert bypass.json()["remember"] == "persistent"

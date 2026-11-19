from fastapi.testclient import TestClient

from labs.authentication.service import create_app

_FORM = "application/x-www-form-urlencoded"


def _client() -> TestClient:
    return TestClient(create_app())


def _login(client: TestClient, body: str, cookie: str | None = None):
    headers = {"content-type": _FORM}
    if cookie:
        headers["cookie"] = cookie
    return client.post("/login", content=body, headers=headers)


def _session_id(response) -> str:
    pair = response.headers["set-cookie"].split(";", 1)[0]
    name, value = pair.split("=", 1)
    assert name == "session"
    return value


def test_console_runs_the_vulnerable_lab_without_a_mode_header():
    client = _client()
    assert "Authentication Lab" in client.get("/").text
    meta = client.get("/lab/meta")
    assert "mode" not in meta.json()
    assert len(meta.json()["scenarios"]) == 10
    run = client.post("/lab/run", json={"scenario_id": "parser-empty-login"})
    body = run.json()
    assert body["result"]["steps"][0]["status"] == 200
    headers = body["result"]["steps"][0]["request_headers"]
    assert "lab_mode" not in {key.lower() for key in headers}


def test_health_and_reset_are_lab_controls():
    client = _client()
    assert client.get("/lab/health").text == "ok"
    assert client.post("/lab/reset").text == "ok"


def test_missing_password_matches_an_empty_stored_secret():
    response = _login(_client(), "username=empty-secret")
    assert response.status_code == 200
    assert _session_id(response)


def test_empty_password_matches_an_empty_stored_secret_and_a_wrong_type_does_not():
    client = _client()
    empty = _login(client, "username=empty-secret&password=")
    assert empty.status_code == 200
    wrong_type = client.post(
        "/login",
        content='{"username":"empty-secret","password":0}',
        headers={"content-type": "application/json"},
    )
    assert wrong_type.status_code == 401
    assert "set-cookie" not in wrong_type.headers


def test_parser_mismatch_issues_a_reset_token_without_changing_the_password():
    client = _client()
    accepted = client.post(
        "/reset-password",
        content='{"username":"alice","new_password":"NewPassword123"}',
        headers={"content-type": _FORM},
    )
    assert accepted.status_code == 200
    assert accepted.text.startswith("reset ")
    assert _login(client, "username=alice&password=Password123").status_code == 200


def test_login_enumeration_uses_the_two_phrases():
    client = _client()
    missing = _login(client, "username=ghost&password=wrong-password")
    wrong = _login(client, "username=alice&password=wrong-password")
    assert missing.text == "a username that does not exist"
    assert wrong.text == "a username that exists with a wrong password"


def test_login_keeps_the_supplied_session_without_cookie_flags():
    response = _login(
        _client(),
        "username=alice&password=Password123",
        cookie="session=preauth-session",
    )
    assert _session_id(response) == "preauth-session"
    header = response.headers["set-cookie"]
    assert "Secure" not in header
    assert "HttpOnly" not in header
    assert "SameSite" not in header
    account = _client()
    account.app.state.lab.sessions["preauth-session"] = "alice"
    opened = account.get("/account", headers={"cookie": "session=preauth-session"})
    assert opened.status_code == 200


def test_logout_keeps_the_session():
    client = _client()
    login = _login(client, "username=alice&password=Password123")
    cookie = f"session={_session_id(login)}"
    assert client.post("/logout", headers={"cookie": cookie}).status_code == 200
    assert client.get("/account", headers={"cookie": cookie}).text == "account ok"


def test_reset_without_a_token_changes_the_password():
    client = _client()
    response = client.post(
        "/reset-password/complete",
        content="username=alice&new_password=NewPassword123",
        headers={"content-type": _FORM},
    )
    assert response.status_code == 200
    assert _login(client, "username=alice&password=NewPassword123").status_code == 200


def test_blank_new_password_is_rejected():
    client = _client()
    issued = client.post(
        "/reset-password",
        content="username=alice",
        headers={"content-type": _FORM},
    )
    token = issued.text.split(" ", 1)[1]
    blank = client.post(
        "/reset-password/complete",
        content=f"username=alice&token={token}&new_password=",
        headers={"content-type": _FORM},
    )
    assert blank.status_code == 400
    assert _login(client, "username=alice&password=Password123").status_code == 200


def test_unknown_reset_user_is_rejected():
    response = _client().post(
        "/reset-password",
        content="username=ghost",
        headers={"content-type": _FORM},
    )
    assert response.status_code == 400
    assert response.text == "bad request"


def test_post_admin_is_open_and_the_identity_header_is_trusted():
    client = _client()
    assert client.get("/admin").status_code == 401
    assert client.post("/admin").text == "admin ok"
    header = client.get("/admin", headers={"x-authenticated-user": "alice"})
    assert header.status_code == 200
    assert header.text == "admin ok"


def test_repeated_failures_do_not_block_the_right_password():
    client = _client()
    for _ in range(4):
        failed = _login(client, "username=alice&password=wrong-password")
        assert failed.status_code == 401
    assert _login(client, "username=alice&password=Password123").status_code == 200


def test_payment_capture_skips_confirmation_and_trusts_another_user():
    client = _client()
    alice = _login(client, "username=alice&password=Password123")
    alice_cookie = f"session={_session_id(alice)}"
    opened = client.post(
        "/pay",
        content="amount=10",
        headers={"content-type": _FORM, "cookie": alice_cookie},
    )
    payment = opened.text.split(" ", 1)[1]
    bob = _login(client, "username=bob&password=Password123")
    foreign = client.post(
        "/pay/confirm",
        content=f"payment={payment}&status=paid",
        headers={"content-type": _FORM, "cookie": f"session={_session_id(bob)}"},
    )
    assert foreign.text == "paid"
    captured = client.post(
        "/pay/capture",
        content=f"payment={payment}",
        headers={"content-type": _FORM, "cookie": alice_cookie},
    )
    assert captured.text == "captured"
    assert (
        _client()
        .post("/pay", content="amount=10", headers={"content-type": _FORM})
        .status_code
        == 401
    )


def test_browser_pages_keep_the_plain_api():
    client = _client()
    assert "Pink Armor" in client.get("/shop").text
    assert "Sign in" in client.get("/login").text
    assert client.get("/admin", headers={"accept": "text/html"}).status_code == 200
    assert client.get("/admin").status_code == 401
    account = client.get(
        "/account", headers={"accept": "text/html"}, follow_redirects=False
    )
    assert account.status_code == 303


def test_login_page_omits_an_empty_password_field():
    page = _client().get("/login")
    assert 'data-omit-empty="true"' in page.text


def test_reset_page_links_the_issued_token():
    page = _client().get("/reset-password")
    assert "local lab convenience" in page.text
    assert "/reset-password/complete?token=" in page.text


def test_console_reports_the_mismatch_and_does_not_lock_login():
    client = _client()
    mismatch = client.post("/lab/run", json={"scenario_id": "parser-type-mismatch"})
    assert mismatch.json()["result"]["steps"][0]["response_body"].startswith("reset ")
    limited = client.post("/lab/run", json={"scenario_id": "login-rate-limit"})
    statuses = [step["status"] for step in limited.json()["result"]["steps"]]
    assert statuses == [401, 401, 401, 200, 200]

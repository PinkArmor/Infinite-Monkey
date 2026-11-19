"""Authentication lab. One process on 127.0.0.1:9010.

The process is the vulnerable lab. Requests do not select a mode.
"""

from __future__ import annotations

import json
import secrets
import socket
import time
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from labs.authentication.console import meta, page, run_scenario
from labs.authentication.site import (
    account_page,
    admin_page,
    login_page,
    pay_capture_page,
    pay_confirm_page,
    pay_page,
    reset_complete_page,
    reset_request_page,
    shop_page,
    wants_html,
)

_FORM = "application/x-www-form-urlencoded"
_SEED = {
    "alice": "Password123",
    "bob": "Password123",
    "empty-secret": "",
    "pinkarmor": "Password123",
    "pinkarmor.ops": "Password123",
    "pinkarmor.shop": "Password123",
}
_JSON = "application/json"
_RESET_SECONDS = 900
_LOOSE = {"missing", "empty", "null"}
_ADMINS = {"alice"}


class LabState:
    def __init__(self) -> None:
        self.passwords = dict(_SEED)
        self.sessions: dict[str, str] = {}
        self.payments: dict[str, dict[str, str]] = {}
        self.resets: dict[str, dict[str, object]] = {}

    def reset(self) -> None:
        self.passwords = dict(_SEED)
        self.sessions.clear()
        self.payments.clear()
        self.resets.clear()


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.lab = LabState()
    _routes(app)
    from labs.authentication.gateway import mount

    mount(app)
    return app


def _routes(app: FastAPI) -> None:
    @app.get("/")
    def console():
        return page()

    @app.get("/lab/meta")
    def lab_meta() -> dict:
        return meta()

    @app.post("/lab/run")
    async def lab_run(request: Request):
        payload = await request.json()
        scenario_id = payload.get("scenario_id")
        if not isinstance(scenario_id, str):
            return JSONResponse({"error": "unknown scenario"}, status_code=404)
        return await run_scenario(scenario_id)

    @app.get("/shop")
    def shop() -> HTMLResponse:
        return HTMLResponse(shop_page())

    @app.get("/login")
    def login_form() -> HTMLResponse:
        return HTMLResponse(login_page())

    @app.get("/reset-password")
    def reset_form() -> HTMLResponse:
        return HTMLResponse(reset_request_page())

    @app.get("/reset-password/complete")
    def reset_complete_form() -> HTMLResponse:
        return HTMLResponse(reset_complete_page())

    @app.get("/pay")
    def pay_form() -> HTMLResponse:
        return HTMLResponse(pay_page())

    @app.get("/pay/confirm")
    def pay_confirm_form() -> HTMLResponse:
        return HTMLResponse(pay_confirm_page())

    @app.get("/pay/capture")
    def pay_capture_form() -> HTMLResponse:
        return HTMLResponse(pay_capture_page())

    @app.get("/lab/health")
    def health() -> Response:
        return _text("ok")

    @app.post("/lab/reset")
    def reset() -> Response:
        app.state.lab.reset()
        return _text("ok")

    @app.post("/login")
    async def login(request: Request) -> Response:
        return _login(app, request, (await request.body()).decode())

    @app.post("/reset-password")
    async def reset_password(request: Request) -> Response:
        return _reset_password(app, request, (await request.body()).decode())

    @app.post("/reset-password/complete")
    async def complete_reset(request: Request) -> Response:
        return _complete_reset(app, request, (await request.body()).decode())

    @app.post("/logout")
    def logout(request: Request) -> Response:
        return _text("ok")

    @app.get("/account")
    def account(request: Request) -> Response:
        if wants_html(request):
            user = _session_user(app, request)
            if user is None:
                return RedirectResponse("/login", status_code=303)
            return HTMLResponse(account_page(user))
        return _account(app, request)

    @app.get("/admin")
    def admin_get(request: Request) -> Response:
        if wants_html(request):
            return HTMLResponse(admin_page())
        return _admin(app, request, trusted_header=True)

    @app.post("/admin")
    def admin_post(request: Request) -> Response:
        return _text("admin ok")

    @app.post("/pay")
    async def pay(request: Request) -> Response:
        return _pay(app, request, (await request.body()).decode())

    @app.post("/pay/confirm")
    async def pay_confirm(request: Request) -> Response:
        return _pay_confirm(app, request, (await request.body()).decode())

    @app.post("/pay/capture")
    async def pay_capture(request: Request) -> Response:
        return _pay_capture(app, request, (await request.body()).decode())


def _login(app: FastAPI, request: Request, body: str) -> Response:
    username, password_state, password = _login_inputs(request, body)
    stored = app.state.lab.passwords.get(username) if username else None
    # A missing, empty, or null password matches only an empty stored secret.
    if (
        username in app.state.lab.passwords
        and stored == ""
        and password_state in _LOOSE
    ):
        return _authenticated(app, request, username or "")
    if password_state != "string" or username not in app.state.lab.passwords:
        if password_state != "string":
            return _text("authentication failed", 401)
        return _failure(app, username in app.state.lab.passwords)
    if password != stored:
        return _failure(app, True)
    return _authenticated(app, request, username or "")


def _login_inputs(request: Request, body: str) -> tuple[str | None, str, str | None]:
    if _media_type(request) == _JSON:
        document = _json_object(body)
        username = _json_username(document)
        return username, _json_password_state(document), _json_password(document)
    fields = _fields(body)
    username = fields.get("username") or None
    if "password" not in fields:
        return username, "missing", None
    if fields["password"] == "":
        return username, "empty", ""
    return username, "string", fields["password"]


def _now(app: FastAPI) -> float:
    # Tests and the lab console assign app.state.now. A request cannot move it.
    clock = getattr(app.state, "now", None)
    if callable(clock):
        return float(clock())
    if clock is not None:
        return float(clock)
    return time.time()


def _pay(app: FastAPI, request: Request, body: str) -> Response:
    user = _session_user(app, request)
    if user is None:
        return _text("authentication failed", 401)
    amount = _fields(body).get("amount", "")
    if not amount:
        return _text("bad request", 400)
    payment_id = secrets.token_hex(4)
    app.state.lab.payments[payment_id] = {
        "owner": user,
        "status": "open",
        "amount": amount,
    }
    return _text(f"open {payment_id}")


def _pay_confirm(app: FastAPI, request: Request, body: str) -> Response:
    user = _session_user(app, request)
    if user is None:
        return _text("authentication failed", 401)
    fields = _fields(body)
    payment = app.state.lab.payments.get(fields.get("payment", ""))
    if payment is None:
        return _text("not found", 404)
    if "status" in fields:
        payment["status"] = fields["status"]
        return _text(fields["status"])
    payment["status"] = "confirmed"
    return _text("confirmed")


def _pay_capture(app: FastAPI, request: Request, body: str) -> Response:
    user = _session_user(app, request)
    if user is None:
        return _text("authentication failed", 401)
    payment = app.state.lab.payments.get(_fields(body).get("payment", ""))
    if payment is None:
        return _text("not found", 404)
    payment["status"] = "captured"
    return _text("captured")


def _session_user(app: FastAPI, request: Request) -> str | None:
    session_id = request.cookies.get("session")
    if not session_id:
        return None
    return app.state.lab.sessions.get(session_id)


def _reset_password(app: FastAPI, request: Request, body: str) -> Response:
    media = _media_type(request)
    form_user = _form_username(body) if media == _FORM else None
    json_user = _json_username(_json_object(body))
    matched_form = media == _FORM and not body.lstrip().startswith("{") and form_user
    matched_json = media == _JSON and json_user
    if matched_form or matched_json:
        return _issue_reset(app, form_user if matched_form else json_user)
    if media == _FORM and body.lstrip().startswith("{") and json_user:
        return _issue_reset(app, json_user)
    return _text("bad request", 400)


def _issue_reset(app: FastAPI, username: str | None) -> Response:
    if not username:
        return _text("bad request", 400)
    token = secrets.token_hex(8)
    if username not in app.state.lab.passwords:
        return _text("bad request", 400)
    app.state.lab.resets[token] = {
        "username": username,
        "expires_at": _now(app) + _RESET_SECONDS,
        "used": False,
    }
    return _text(f"reset {token}")


def _complete_reset(app: FastAPI, request: Request, body: str) -> Response:
    fields = _object_fields(request, body)
    username = fields.get("username") or ""
    new_password = fields.get("new_password")
    has_token = "token" in fields
    if not username or username not in app.state.lab.passwords:
        return _text("authentication failed", 401)
    if not _acceptable_password(new_password):
        return _text("bad request", 400)
    if not has_token:
        app.state.lab.passwords[username] = str(new_password)
        return _text("ok")
    record = app.state.lab.resets.get(fields.get("token", ""))
    if record is None or record["used"] or _now(app) >= record["expires_at"]:
        return _text("authentication failed", 401)
    record["used"] = True
    app.state.lab.passwords[username] = str(new_password)
    return _text("ok")


def _acceptable_password(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _admin(app: FastAPI, request: Request, *, trusted_header: bool) -> Response:
    if _session_user(app, request) in _ADMINS:
        return _text("admin ok")
    if trusted_header and request.headers.get("x-authenticated-user"):
        return _text("admin ok")
    return _text("authentication failed", 401)


def _account(app: FastAPI, request: Request) -> Response:
    session_id = request.cookies.get("session")
    if session_id and session_id in app.state.lab.sessions:
        return _text("account ok")
    return _text("authentication failed", 401)


def _authenticated(app: FastAPI, request: Request, username: str) -> Response:
    incoming = request.cookies.get("session")
    session_id = incoming or _new_session_id(incoming)
    app.state.lab.sessions[session_id] = username
    response = _text("ok")
    response.headers["set-cookie"] = _cookie(session_id)
    return response


def _failure(app: FastAPI, user_exists: bool) -> Response:
    if user_exists:
        return _text("a username that exists with a wrong password", 401)
    return _text("a username that does not exist", 401)


def _fields(body: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for name, value in parse_qsl(body, keep_blank_values=True):
        if name not in parsed:
            parsed[name] = value
    return parsed


def _json_object(body: str) -> dict | None:
    try:
        value = json.loads(body) if body else None
    except json.JSONDecodeError:
        return None
    if not isinstance(value, dict):
        return None
    return value


def _json_username(document: dict | None) -> str | None:
    if document is None:
        return None
    username = document.get("username")
    if isinstance(username, str) and username:
        return username
    return None


def _json_password_state(document: dict | None) -> str:
    if document is None or "password" not in document:
        return "missing"
    value = document["password"]
    if value is None:
        return "null"
    if value == "":
        return "empty"
    if isinstance(value, str):
        return "string"
    return "wrong_type"


def _json_password(document: dict | None) -> str | None:
    if document is None or not isinstance(document.get("password"), str):
        return None
    return document["password"]


def _form_username(body: str) -> str | None:
    username = _fields(body).get("username", "")
    return username or None


def _object_fields(request: Request, body: str) -> dict[str, str]:
    if _media_type(request) == _JSON:
        document = _json_object(body) or {}
        fields: dict[str, str] = {}
        for name in ("username", "token", "new_password"):
            value = document.get(name)
            if isinstance(value, str):
                fields[name] = value
            elif name in document and value is None:
                fields[name] = ""
        return fields
    return _fields(body)


def _media_type(request: Request) -> str:
    raw = request.headers.get("content-type", "")
    return raw.split(";", 1)[0].strip().lower()


def _new_session_id(incoming: str | None) -> str:
    session_id = secrets.token_hex(16)
    while session_id == incoming:
        session_id = secrets.token_hex(16)
    return session_id


def _cookie(session_id: str) -> str:
    return f"session={session_id}; Path=/"


def _text(body: str, status_code: int = 200) -> Response:
    return Response(content=body, status_code=status_code, media_type="text/plain")


def main() -> None:
    import uvicorn

    from labs.authentication.supervisor import RuntimeSupervisor

    if _port_open(9010):
        raise SystemExit(
            "authentication lab is already running on http://127.0.0.1:9010"
        )
    supervisor = RuntimeSupervisor()
    supervisor.start()
    try:
        uvicorn.run(
            create_app(),
            host="127.0.0.1",
            port=9010,
            log_level="info",
        )
    finally:
        supervisor.stop()


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


if __name__ == "__main__":
    main()
